"""Host-owned allocation networking. Never accepts rules or commands from RPC."""
import hashlib
import ipaddress
import os
import json
import subprocess
import threading
from dataclasses import replace
from .systemd_driver import NativeHost, DriverError

# D-NET-1: cell classes pick a pool big enough for their approved door count
# (cell-s /24, cell-m /23, cell-l /22) out of the platform-internal 10.252/16.
MINIMUM_PREFIX = 16
MAXIMUM_PREFIX = 29
RESERVED_POOL_ADDRESSES = 3
# D-NET-2: the cell shares one ip/ip6 table and dispatches by map lookup, so
# per-packet cost no longer grows with the number of resident endpoints.
SHARED_TABLE = 'lakeon'
EVERY_ENDPOINT_LINK = 'lv*'
_BWRAP_HAS_CLEARENV = None


def bwrap_supports_clearenv(binary='/usr/bin/bwrap'):
    global _BWRAP_HAS_CLEARENV
    if _BWRAP_HAS_CLEARENV is None:
        try:
            result = subprocess.run([binary, '--help'], capture_output=True,
                                    text=True, timeout=10)
            _BWRAP_HAS_CLEARENV = '--clearenv' in (result.stdout + result.stderr)
        except (OSError, subprocess.SubprocessError):
            _BWRAP_HAS_CLEARENV = False
    return _BWRAP_HAS_CLEARENV


NFT_LAYOUTS = ('table', 'vmap')
PRIVATE_RANGES = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
PRIVATE_DNS_RANGES = PRIVATE_RANGES + ('100.64.0.0/10',)
# Shared-table creation and element updates are serialized independently of per-endpoint locks.
_TABLE_LOCK = threading.RLock()


def no_new_privileges():
    """Sticky Linux PR_SET_NO_NEW_PRIVS, shared by preflight/native test probes."""
    import ctypes
    if ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)!=0:
        raise RuntimeError('NO_NEW_PRIVILEGES_REQUIRED')


class Sandbox:
    def __init__(self,manifest,host=None):
        self.manifest=manifest
        self.host=host or NativeHost()
        self.network=ipaddress.IPv4Network(manifest['subnet'])
        self.layout=manifest.get('nft_layout','table')
        if self.layout not in NFT_LAYOUTS:
            raise ValueError('Unknown nftables layout')
        address=ipaddress.IPv4Address(manifest['private_address'])
        if not any(address in ipaddress.IPv4Network(cidr) for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
            raise ValueError('Private host address required')
        if not MINIMUM_PREFIX<=self.network.prefixlen<=MAXIMUM_PREFIX or not self.network.is_private:
            raise ValueError('Explicit private /16-/29 required')
        capacity=self.network.num_addresses-RESERVED_POOL_ADDRESSES
        host_cfg=manifest.get('host')
        declared=host_cfg.get('max_slots') if isinstance(host_cfg,dict) else None
        if declared is None:
            self.slot_capacity=capacity
        else:
            if type(declared) is not int or not 0<=declared:
                raise ValueError('Approved host capacity required')
            if declared>capacity:
                raise ValueError('Address pool too small for approved slots')
            self.slot_capacity=declared
        allow_cidr = bool(manifest.get('allow_cidr_pg_sources'))
        for address in manifest['pg_sources']:
            net=ipaddress.IPv4Network(address,strict=True)
            if allow_cidr:
                if not (net.is_private or net.is_loopback) or net.prefixlen<16: raise ValueError('Private source required')
            else:
                if net.prefixlen!=32: raise ValueError('Exact source required')
        if not manifest['pg_sources'] or not manifest['egress']: raise ValueError('Explicit ACL required')
        for rule in manifest['egress']:
            destination=ipaddress.IPv4Address(rule['address'])
            if destination.is_link_local or destination.is_loopback or destination in self.network or str(destination)==manifest['private_address']:
                raise ValueError('Instance/metadata/host management destinations forbidden')
            if rule['protocol'] not in ('tcp','udp') or type(rule['port']) is not int or not 1<=rule['port']<=65535:
                raise ValueError('Invalid destination')
        servers=manifest.get('dns_servers')
        if not isinstance(servers,list) or not 1<=len(servers)<=3 or len(set(servers))!=len(servers):
            raise ValueError('Explicit bounded DNS servers required')
        for server in servers:
            address=ipaddress.IPv4Address(server)
            if not any(address in ipaddress.IPv4Network(cidr) for cidr in PRIVATE_DNS_RANGES) or address in self.network:
                raise ValueError('Private non-stub DNS required')
            if not all(any(rule==dict(address=server,protocol=protocol,port=53) for rule in manifest['egress']) for protocol in ('udp','tcp')):
                raise ValueError('DNS requires explicit TCP and UDP egress')
        self._ipv6_verified = False

    @staticmethod
    def namespace_in_view(path):
        """True when `path` is a live network namespace in our mount namespace."""
        try:
            candidate=os.stat(path)
            reference=os.stat('/proc/self/ns/net')
        except OSError:
            return False
        return candidate.st_dev==reference.st_dev and candidate.st_ino!=reference.st_ino

    def _is_real_native_host(self):
        return type(self.host) is NativeHost and 'unittest.mock' not in type(self.host.run).__module__

    def live_namespaces(self):
        """Return active `lakeon-*` network namespaces without forking `ip netns list` when possible."""
        if self._is_real_native_host() and os.path.isdir('/run/netns'):
            try:
                return {
                    name for name in os.listdir('/run/netns')
                    if name.startswith('lakeon-') and self.namespace_in_view('/run/netns/' + name)
                }
            except OSError:
                pass
        return {
            line.split()[0]
            for line in self.host.run(['ip', 'netns', 'list']).stdout.splitlines()
            if line.strip() and line.split()[0].startswith('lakeon-')
        }

    def ensure_namespace(self,identity,slot,port,net_key=None):
        """Rebuild this endpoint's network if the agent no longer sees it."""
        ns,veth,_,_,_=self.names(identity,slot,net_key=net_key)
        path='/run/netns/'+ns
        if self.namespace_in_view(path):
            if not self._is_real_native_host() or os.path.exists('/sys/class/net/'+veth):
                return False
        try:
            if os.path.exists(path):
                os.unlink(path)
        except OSError:
            pass
        try:
            self.cleanup(identity,slot,net_key=net_key)
        except DriverError:
            pass
        self.prepare(identity,slot,port,net_key=net_key)
        return True

    def names(self,identity,slot,net_key=None):
        if type(slot) is not int or not 0<=slot<self.slot_capacity:
            raise ValueError('Approved slot required')
        seed = str(net_key) if net_key else (identity.allocation_id+':'+identity.incarnation)
        suffix=hashlib.sha256(seed.encode()).hexdigest()[:16]
        return 'lakeon-'+suffix,'lv'+suffix[:12],'ln'+suffix[:12], 'lakeon_'+suffix, str(self.network.network_address+slot+2)

    def _run_ip_batch(self, lines, netns=None):
        argv = ['ip', '-n', netns, '-batch', '-'] if netns else ['ip', '-batch', '-']
        try:
            res = subprocess.run(argv, input='\n'.join(lines) + '\n',
                                 text=True, capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as err:
            raise DriverError('HOST_COMMAND_FAILED') from err
        if res.returncode != 0:
            raise DriverError('HOST_COMMAND_FAILED')

    def prepare(self,identity,slot,port,net_key=None):
        ns,veth,peer,table,address=self.names(identity,slot,net_key=net_key)
        gateway=str(self.network.network_address+1)
        run=self.host.run
        if ns in self.live_namespaces():
            raise DriverError('NETWORK_PARTIAL_PREPARATION_REQUIRES_STOP')
        use_batch = self._is_real_native_host()
        if use_batch:
            self._run_ip_batch([
                f'netns add {ns}',
                f'link add {veth} type veth peer name {peer}',
                f'link set {peer} netns {ns}',
            ])
        else:
            run(['ip','netns','add',ns])
            run(['ip','link','add',veth,'type','veth','peer','name',peer])
            run(['ip','link','set',peer,'netns',ns])
        # Deny IPv6 before either end is brought up, including link-local.
        if self.layout=='vmap':
            created_v6 = self.shared_ipv6_table()
            if created_v6 or not self._ipv6_verified or not use_batch:
                self.verify_ipv6(SHARED_TABLE,EVERY_ENDPOINT_LINK)
                self._ipv6_verified = True
        else:
            self.rules(f'''table ip6 {table} {{
          chain input {{ type filter hook input priority -20; policy accept; iifname "{veth}" drop; }}
          chain output {{ type filter hook output priority -20; policy accept; oifname "{veth}" drop; }}
          chain forward {{ type filter hook forward priority -20; policy accept; iifname "{veth}" drop; oifname "{veth}" drop; }}
        }}''')
            self.verify_ipv6(table,veth)
        if use_batch:
            self._run_ip_batch([
                f'addr add {gateway}/32 dev {veth}',
                f'link set {veth} up',
                f'route replace {address}/32 dev {veth}',
            ])
            self._run_ip_batch([
                f'addr add {address}/32 dev {peer}',
                f'link set {peer} up',
                'link set lo up',
                f'route add {gateway}/32 dev {peer}',
                f'route add default via {gateway}',
            ], netns=ns)
        else:
            run(['ip','addr','add',gateway+'/32','dev',veth])
            run(['ip','link','set',veth,'up'])
            run(['ip','route','add',address+'/32','dev',veth])
            for argv in (['ip','addr','add',address+'/32','dev',peer],['ip','link','set',peer,'up'],
                         ['ip','link','set','lo','up'],['ip','route','add',gateway+'/32','dev',peer],
                         ['ip','route','add','default','via',gateway]):
                run(['ip','netns','exec',ns]+argv)
        if self.layout=='vmap':
            self.shared_table()
            self.install_endpoint(veth,address,port)
            return
        sources=', '.join(self.manifest['pg_sources'])
        host=self.manifest['private_address']
        egress=[]
        for rule in self.manifest['egress']:
            egress.append(f'iifname "{veth}" meta l4proto {rule["protocol"]} '
                          f'ct original ip daddr {rule["address"]} ct original proto-dst {rule["port"]} accept;')
        lines=[f'table ip {table} {{']
        for header,rules in (
            ('chain prerouting { type nat hook prerouting priority -100; policy accept;',
             [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
            ('chain output_nat { type nat hook output priority -100; policy accept;',
             [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
            ('chain output { type filter hook output priority -10; policy accept;',
             [f'ip daddr {address} ip saddr {{ {sources} }} tcp dport 55433 accept;',
              f'meta skuid 0 ip daddr {address} tcp dport 55434 accept;',
              f'ip daddr {address} drop;']),
            ('chain input { type filter hook input priority -10; policy accept;',
             [f'iifname "{veth}" ct state established,related accept;',
              f'iifname "{veth}" drop;']),
            ('chain forward { type filter hook forward priority -10; policy accept;',
             [f'oifname "{veth}" ct state established,related accept;',
              f'iifname "{veth}" ct state established,related accept;',
              f'oifname "{veth}" ip saddr {{ {sources} }} tcp dport 55433 accept;'] + egress +
             [f'iifname "{veth}" drop;',f'oifname "{veth}" drop;']),
            ('chain postrouting { type nat hook postrouting priority 100; policy accept;',
             [f'ip saddr {address} masquerade;'])):
            lines.append('  '+header)
            lines.extend('    '+rule for rule in rules)
            lines.append('  }')
        lines.append('}')
        self.rules('\n'.join(lines))

    # ----------------------------------------------------------- D-NET-2 (vmap)
    def _tables(self):
        return set(self.host.run(['nft','list','tables']).stdout.splitlines())
    def _ensure_table(self,family,name,script,required=(),upgrade_output_rule=None):
        """Create the shared table once, and upgrade root control-port rule in place without flushing maps."""
        with _TABLE_LOCK:
            if 'table '+family+' '+name in self._tables():
                listing=self.host.run(['nft','list','table',family,name],check=False).stdout
                if all(('chain '+chain) in listing for chain in required):
                    if upgrade_output_rule and '55434' not in listing:
                        self.host.run(['nft','insert','rule',family,name,'output',*upgrade_output_rule],check=False)
                    return False
                self.host.run(['nft','delete','table',family,name],check=False)
            self.rules(script)
            return True
    def shared_ipv6_table(self):
        """One ip6 table denies IPv6 on every endpoint link, present and future."""
        return self._ensure_table('ip6',SHARED_TABLE,'\n'.join([
          f'table ip6 {SHARED_TABLE} {{',
          '  chain input {',
          '    type filter hook input priority -20; policy accept;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" drop;',
          '  }',
          '  chain output {',
          '    type filter hook output priority -20; policy accept;',
          f'    oifname "{EVERY_ENDPOINT_LINK}" drop;',
          '  }',
          '  chain forward {',
          '    type filter hook forward priority -20; policy accept;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" drop;',
          f'    oifname "{EVERY_ENDPOINT_LINK}" drop;',
          '  }',
          '}']),required=('input','output','forward'))
    def shared_table(self):
        """Create the fixed cell table once; endpoints only add map elements."""
        has_cidr=any(ipaddress.IPv4Network(source).prefixlen<32 for source in self.manifest['pg_sources'])
        sources=', '.join(str(ipaddress.IPv4Network(source)) if has_cidr else str(ipaddress.IPv4Network(source).network_address)
                          for source in self.manifest['pg_sources'])
        host=self.manifest['private_address']
        pool=str(self.network)
        set_lines=['  set pg_sources {','    type ipv4_addr;']
        if has_cidr: set_lines.append('    flags interval;')
        set_lines.extend([f'    elements = {{ {sources} }}','  }'])
        return self._ensure_table('ip',SHARED_TABLE,'\n'.join([
          f'table ip {SHARED_TABLE} {{',
          *set_lines,
          '  map dnat_map {',
          '    type inet_service : ipv4_addr . inet_service;',
          '  }',
          '  map fwd_map {',
          '    type ifname : verdict;',
          '  }',
          '  chain prerouting {',
          '    type nat hook prerouting priority -100; policy accept;',
          f'    ip daddr {host} ip saddr @pg_sources dnat ip to tcp dport map @dnat_map;',
          '  }',
          '  chain output_nat {',
          '    type nat hook output priority -100; policy accept;',
          f'    ip daddr {host} ip saddr @pg_sources dnat ip to tcp dport map @dnat_map;',
          '  }',
          '  chain output {',
          '    type filter hook output priority -10; policy accept;',
          f'    ip daddr {pool} ip saddr @pg_sources tcp dport 55433 accept;',
          f'    meta skuid 0 ip daddr {pool} tcp dport 55434 accept;',
          f'    ip daddr {pool} drop;',
          '  }',
          '  chain input {',
          '    type filter hook input priority -10; policy accept;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" ct state established,related accept;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" drop;',
          '  }',
          '  chain forward {',
          '    type filter hook forward priority -10; policy accept;',
          f'    oifname "{EVERY_ENDPOINT_LINK}" ct state established,related accept;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" ct state established,related accept;',
          f'    oifname "{EVERY_ENDPOINT_LINK}" ip saddr @pg_sources tcp dport 55433 accept;',
          '    iifname vmap @fwd_map;',
          f'    iifname "{EVERY_ENDPOINT_LINK}" drop;',
          f'    oifname "{EVERY_ENDPOINT_LINK}" drop;',
          '  }',
          '  chain postrouting {',
          '    type nat hook postrouting priority 100; policy accept;',
          f'    ip saddr {pool} masquerade;',
          '  }',
          '}']),required=('prerouting','output_nat','output','input','forward','postrouting'),
          upgrade_output_rule=('meta','skuid','0','ip','daddr',pool,'tcp','dport','55434','accept'))
    def endpoint_chain(self,veth):
        return 'ep_'+veth[2:]
    def install_endpoint(self,veth,address,port):
        """Publish exactly one endpoint: its egress chain, a DNAT element, a dispatch entry."""
        chain=self.endpoint_chain(veth)
        lines=[f'table ip {SHARED_TABLE} {{','  chain '+chain+' {']
        for rule in self.manifest['egress']:
            lines.append(f'    meta l4proto {rule["protocol"]} '
                         f'ct original ip daddr {rule["address"]} ct original proto-dst {rule["port"]} accept;')
        lines.extend(['  }','}',
                      f'add element ip {SHARED_TABLE} dnat_map {{ {port} : {address} . 55433 }}',
                      f'add element ip {SHARED_TABLE} fwd_map {{ "{veth}" : jump {chain} }}'])
        self.rules('\n'.join(lines))
    def remove_endpoint(self,veth,port):
        chain=self.endpoint_chain(veth)
        with _TABLE_LOCK:
            if 'table ip '+SHARED_TABLE not in self._tables():
                return
            for argv in (['nft','delete','element','ip',SHARED_TABLE,'fwd_map','{','"'+veth+'"','}'],
                         ['nft','delete','chain','ip',SHARED_TABLE,chain],
                         ['nft','delete','element','ip',SHARED_TABLE,'dnat_map','{',str(port),'}']):
                self.host.run(argv,check=False)
    def verify_ipv6(self,table,match):
        try:
            document=json.loads(self.host.run(['nft','-j','list','table','ip6',table]).stdout)
            hooks={}
            drops=set()
            for entry in document['nftables']:
                chain=entry.get('chain')
                if chain and chain.get('family')=='ip6' and chain.get('table')==table:
                    hooks[chain['name']]=chain.get('hook')
                rule=entry.get('rule')
                if not rule or rule.get('family')!='ip6' or rule.get('table')!=table: continue
                expressions=rule['expr']
                if not any('drop' in item for item in expressions): continue
                for item in expressions:
                    match_item=item.get('match',{})
                    key=match_item.get('left',{}).get('meta',{}).get('key')
                    if match_item.get('op')=='==' and match_item.get('right')==match:
                        drops.add((rule['chain'],key))
            if any(hooks.get(name)!=name for name in ('input','output','forward')) or not {
                ('input','iifname'),('output','oifname'),('forward','iifname'),('forward','oifname')}<=drops:
                raise ValueError()
        except (ValueError,KeyError,TypeError):
            raise DriverError('IPV6_DEFAULT_DENIAL_UNVERIFIED') from None

    def rules(self,script):
        with _TABLE_LOCK:
            result=subprocess.run(['nft','-f','-'],input=script,text=True,capture_output=True,timeout=10)
            if result.returncode: raise DriverError('NETWORK_RULE_INSTALL_FAILED')
    def conntrack_entries(self,address):
        """Live conntrack entries sourced from one endpoint address (D-NET-3)."""
        result=self.host.run(['conntrack','-L','-s',address],check=False)
        if result.returncode:
            raise DriverError('CONNTRACK_OBSERVATION_INCOMPLETE')
        return [line for line in result.stdout.splitlines()
                if line.strip() and not line.startswith('conntrack v')]
    def conntrack_flush(self,address):
        """Drop NAT state for a slot before its address can be handed to another."""
        self.host.run(['conntrack','-D','-s',address],check=False)
        if self.conntrack_entries(address):
            raise DriverError('CONNTRACK_CLEANUP_UNCERTAIN')
    def cleanup(self,identity,slot,net_key=None):
        ns,veth,peer,table,address=self.names(identity,slot,net_key=net_key)
        real_host = self._is_real_native_host()
        namespaces=lambda:self.live_namespaces() if real_host else {
            line.split()[0] for line in self.host.run(['ip','netns','list']).stdout.splitlines() if line.strip()
        }
        links=lambda:{row['ifname'] for row in json.loads(self.host.run(['ip','-j','link','show']).stdout)}
        if ns in namespaces():
            if self.host.run(['ip','netns','pids',ns]).stdout.strip():
                raise DriverError('NETWORK_NAMESPACE_STILL_OCCUPIED')
        if real_host:
            # Check link existence via sysfs in O(1) instead of dumping all 280 veths as JSON.
            link_exists = lambda name: os.path.exists(f'/sys/class/net/{name}')
        else:
            link_exists = lambda name: name in links()
        if link_exists(veth): self.host.run(['ip','link','delete',veth])
        if link_exists(veth): raise DriverError('NETWORK_CONNECTIVITY_STILL_PRESENT')
        if ns in namespaces(): self.host.run(['ip','netns','delete',ns])
        if ns in namespaces(): raise DriverError('NETWORK_NAMESPACE_CLEANUP_UNCERTAIN')
        if self.layout=='vmap':
            self.remove_endpoint(veth,self.manifest['pg_port_base']+slot)
        else:
            for family in ('ip','ip6'):
                tables=self.host.run(['nft','list','tables']).stdout.splitlines()
                if 'table '+family+' '+table in tables:
                    self.host.run(['nft','delete','table',family,table])
            tables=self.host.run(['nft','list','tables']).stdout.splitlines()
            if any('table '+family+' '+table in tables for family in ('ip','ip6')):
                raise DriverError('NETWORK_CLEANUP_UNCERTAIN')
        self.conntrack_flush(address)
        return dict(namespace=ns,veth=veth,address=address,
                    process_absent=True,network_absent=True,conntrack_absent=True)
    def rekey_namespace(self,old_identity,new_identity,slot,port):
        """Legacy fallback for pre-net_key provisional slots."""
        old_ns,old_veth,_,old_table,address=self.names(old_identity,slot)
        new_ns,new_veth,_,new_table,new_address=self.names(new_identity,slot)
        if address!=new_address:
            raise DriverError('NETWORK_REKEY_ADDRESS_MISMATCH')
        old_path='/run/netns/'+old_ns
        new_path='/run/netns/'+new_ns
        run=self.host.run
        if old_ns!=new_ns:
            if not self.namespace_in_view(old_path):
                raise DriverError('NETWORK_REKEY_SOURCE_MISSING')
            if self.namespace_in_view(new_path):
                raise DriverError('NETWORK_REKEY_TARGET_EXISTS')
            fd=os.open(new_path,os.O_CREAT|os.O_WRONLY,0o444)
            os.close(fd)
            try:
                run(['mount','--bind',old_path,new_path])
            except BaseException:
                try: os.unlink(new_path)
                except OSError: pass
                raise
            run(['umount',old_path],check=False)
            try: os.unlink(old_path)
            except OSError: pass
        if old_veth!=new_veth:
            run(['ip','link','set',old_veth,'down'])
            run(['ip','link','set',old_veth,'name',new_veth])
            run(['ip','link','set',new_veth,'up'])
            run(['ip','route','replace',address+'/32','dev',new_veth])
        if self.layout=='vmap':
            self.shared_table()
            old_chain=self.endpoint_chain(old_veth)
            new_chain=self.endpoint_chain(new_veth)
            with _TABLE_LOCK:
                run(['nft','delete','element','ip',SHARED_TABLE,'fwd_map','{','"'+old_veth+'"','}'],check=False)
                run(['nft','delete','chain','ip',SHARED_TABLE,old_chain],check=False)
                lines=[f'table ip {SHARED_TABLE} {{','  chain '+new_chain+' {']
                for rule in self.manifest['egress']:
                    lines.append(f'    meta l4proto {rule["protocol"]} '
                                 f'ct original ip daddr {rule["address"]} ct original proto-dst {rule["port"]} accept;')
                lines.extend(['  }','}',
                              f'add element ip {SHARED_TABLE} fwd_map {{ "{new_veth}" : jump {new_chain} }}'])
                self.rules('\n'.join(lines))
        else:
            for family in ('ip','ip6'):
                run(['nft','delete','table',family,old_table],check=False)
            self.rules(f'''table ip6 {new_table} {{
              chain input {{ type filter hook input priority -20; policy accept; iifname "{new_veth}" drop; }}
              chain output {{ type filter hook output priority -20; policy accept; oifname "{new_veth}" drop; }}
              chain forward {{ type filter hook forward priority -20; policy accept; iifname "{new_veth}" drop; oifname "{new_veth}" drop; }}
            }}''')
            self.verify_ipv6(new_table,new_veth)
            sources=', '.join(self.manifest['pg_sources'])
            host=self.manifest['private_address']
            egress=[f'iifname "{new_veth}" meta l4proto {rule["protocol"]} '
                    f'ct original ip daddr {rule["address"]} ct original proto-dst {rule["port"]} accept;'
                    for rule in self.manifest['egress']]
            lines=[f'table ip {new_table} {{']
            for header,rules in (
                ('chain prerouting { type nat hook prerouting priority -100; policy accept;',
                 [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
                ('chain output_nat { type nat hook output priority -100; policy accept;',
                 [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
                ('chain output { type filter hook output priority -10; policy accept;',
                 [f'ip daddr {address} ip saddr {{ {sources} }} tcp dport 55433 accept;',
                  f'meta skuid 0 ip daddr {address} tcp dport 55434 accept;',
                  f'ip daddr {address} drop;']),
                ('chain input { type filter hook input priority -10; policy accept;',
                 [f'iifname "{new_veth}" ct state established,related accept;',
                  f'iifname "{new_veth}" drop;']),
                ('chain forward { type filter hook forward priority -10; policy accept;',
                 [f'oifname "{new_veth}" ct state established,related accept;',
                  f'iifname "{new_veth}" ct state established,related accept;',
                  f'oifname "{new_veth}" ip saddr {{ {sources} }} tcp dport 55433 accept;'] + egress +
                 [f'iifname "{new_veth}" drop;',f'oifname "{new_veth}" drop;']),
                ('chain postrouting { type nat hook postrouting priority 100; policy accept;',
                 [f'ip saddr {address} masquerade;'])):
                lines.append('  '+header)
                lines.extend('    '+rule for rule in rules)
                lines.append('  }')
            lines.append('}')
            self.rules('\n'.join(lines))
        return dict(namespace=new_ns,veth=new_veth,address=address)

    def unit(self,launch,slot,rootfs,*,private_work_mount=False,private_audit_mounts=False,
             runtime_bundle='',extra_env=(),net_key=None):
        ns,*_=self.names(launch.identity,slot,net_key=net_key)
        unit=launch.unit_spec()
        work_mount = ('--tmpfs', self.manifest['work_root']) if private_work_mount else ()
        path = launch.artifacts_directory+'/bin:/usr/bin:/bin'
        runtime_mount = (('--ro-bind', runtime_bundle, '/opt/neon')
                         if runtime_bundle and os.path.exists(os.path.join(rootfs, 'opt', 'neon')) else ())
        audit_mounts = ()
        if private_audit_mounts:
            audit_mounts = ('--perms','0700','--size','1048576','--tmpfs','/etc/rsyslog.d',
                            '--perms','0700','--size','1048576','--tmpfs','/run/rsyslogd')
            path += ':/usr/sbin'
        extra_env_args = ()
        for k, v in extra_env:
            extra_env_args += ('--setenv', str(k), str(v))
        argv=(('/usr/bin/bwrap','--unshare-pid','--unshare-ipc','--unshare-uts',
               '--ro-bind',rootfs,'/','--tmpfs','/mnt','--proc','/proc','--dev','/dev','--tmpfs','/tmp')
              + work_mount + audit_mounts + runtime_mount
              + ('--bind',launch.work_directory,launch.work_directory,
                 '--ro-bind',launch.config_path,launch.config_path,
                 '--ro-bind',launch.work_directory.rsplit('/',1)[0]+'/passwd','/etc/passwd',
                 '--ro-bind',launch.work_directory.rsplit('/',1)[0]+'/group','/etc/group',
                 '--ro-bind',launch.work_directory.rsplit('/',1)[0]+'/resolv.conf','/etc/resolv.conf',
                 '--chdir',launch.work_directory,
                 '--cap-drop','ALL')
              + (('--clearenv',) if bwrap_supports_clearenv() else ())
              + ('--setenv','PATH',path,
                 '--setenv','LD_LIBRARY_PATH',launch.artifacts_directory+'/lib:'+launch.artifacts_directory+'/v17/lib',
                 '--setenv','HOME','/nonexistent',
                 '--setenv','TOKIO_WORKER_THREADS','2')
              + extra_env_args
              + ('--',)
              + unit.argv)
        return replace(unit,argv=argv,network_namespace='/run/netns/'+ns,slice_name='lakeon-compute.slice')
