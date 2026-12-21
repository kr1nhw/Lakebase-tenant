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
# Three addresses per pool are unusable: the network address, the gateway and
# the broadcast address. D-NET-1 states the bound as `max_slots + 2 <= capacity`
# (network + gateway); deriving the broadcast address for the last slot is the
# same off-by-one that let slot 254 escape a /24, so it is excluded too.
RESERVED_POOL_ADDRESSES = 3
# D-NET-2: the cell shares one ip/ip6 table and dispatches by map lookup, so
# per-packet cost no longer grows with the number of resident endpoints.
SHARED_TABLE = 'lakeon'
# Wildcards used by the shared static chains.
EVERY_ENDPOINT_LINK = 'lv*'
# `--clearenv` landed in bubblewrap after 0.4.0 (Rocky 8, and therefore every
# image built on that base, ships 0.4.0). It is not load-bearing here: the fixed
# launcher execs bubblewrap with exactly {'PATH': '/usr/bin:/bin'}
# (cgroup_launch.py:68) and the argv then sets PATH, LD_LIBRARY_PATH and HOME, so
# the sandboxed child sees the same three variables with or without the flag.
# Asserting it made the whole cell refuse to start on a compliant image
# ("bwrap: Unknown option --clearenv" in <work_root>/<slot>/start.err, surfaced
# as PROCESS_EXITED_DURING_START); probed once per process instead.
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
# Private address space for the cell's own pool and endpoints.
PRIVATE_RANGES = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
# Resolvers may additionally live in RFC 6598 shared address space: Huawei
# Cloud VPC DNS is 100.125.0.0/16, so a cell on that platform has no private
# resolver in the classic ranges. The check still requires each resolver to be
# listed explicitly and to carry both a TCP and a UDP egress rule, so no public
# or stub resolver can slip in this way.
PRIVATE_DNS_RANGES = PRIVATE_RANGES + ('100.64.0.0/10',)
# Shared-table creation is the only global rule mutation, so it is serialized
# independently of the per-endpoint coordination locks.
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
        # A /24 only holds 254 endpoints, so the old fixed check silently
        # overflowed at slot 254/255 into the neighbouring pool.
        if not MINIMUM_PREFIX<=self.network.prefixlen<=MAXIMUM_PREFIX or not self.network.is_private:
            raise ValueError('Explicit private /16-/29 required')
        # The pool must hold two reserved addresses plus one address per
        # approved slot: a /24 holds 254 endpoints, so the old fixed /24 check
        # let slot 254/255 derive an address in the neighbouring pool.
        capacity=self.network.num_addresses-RESERVED_POOL_ADDRESSES
        host=manifest.get('host')
        declared=host.get('max_slots') if isinstance(host,dict) else None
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
    @staticmethod
    def namespace_in_view(path):
        """True when `path` is a live network namespace in our mount namespace.

        `ip netns add` creates a plain file on the shared filesystem and bind
        mounts the namespace over it *in the caller's mount namespace*. After the
        agent restarts, its mount namespace is gone: the bind mount is gone with
        it and all that is left at that path is the empty file, on which setns
        answers EINVAL. Comparing the filesystem device against an nsfs
        descriptor (\)proc/self/ns/net) tells the two apart.
        """
        try:
            candidate=os.stat(path)
            reference=os.stat('/proc/self/ns/net')
        except OSError:
            return False
        return candidate.st_dev==reference.st_dev and candidate.st_ino!=reference.st_ino

    def ensure_namespace(self,identity,slot,port):
        """Rebuild this endpoint's network if the agent no longer sees it.

        A prepared descriptor outlives the agent process that prepared it, so
        the netns, veth pair and nft elements may all be stale or absent. Tear
        the old fabric down (tolerating its absence) and build it again.
        """
        ns,_,_,_,_=self.names(identity,slot)
        path='/run/netns/'+ns
        if self.namespace_in_view(path):
            return False
        try:
            if os.path.exists(path):
                os.unlink(path)   # stale regular file from an earlier generation
        except OSError:
            pass
        try:
            self.cleanup(identity,slot)
        except DriverError:
            pass
        self.prepare(identity,slot,port)
        return True

    def names(self,identity,slot):
        if type(slot) is not int or not 0<=slot<self.slot_capacity:
            raise ValueError('Approved slot required')
        suffix=hashlib.sha256((identity.allocation_id+':'+identity.incarnation).encode()).hexdigest()[:16]
        return 'lakeon-'+suffix,'lv'+suffix[:12],'ln'+suffix[:12], 'lakeon_'+suffix, str(self.network.network_address+slot+2)
    def prepare(self,identity,slot,port):
        ns,veth,peer,table,address=self.names(identity,slot)
        gateway=str(self.network.network_address+1)
        # Namespace exists only after durable reservation. On partial failure stop
        # removes the exact owned names; prepare never adopts another namespace.
        run=self.host.run
        exists=run(['ip','netns','list']).stdout.splitlines()
        if any(line.split()[0]==ns for line in exists):
            raise DriverError('NETWORK_PARTIAL_PREPARATION_REQUIRES_STOP')
        run(['ip','netns','add',ns])
        run(['ip','link','add',veth,'type','veth','peer','name',peer])
        run(['ip','link','set',peer,'netns',ns])
        # Deny IPv6 before either end is brought up, including link-local.
        if self.layout=='vmap':
            self.shared_ipv6_table()
            self.verify_ipv6(SHARED_TABLE,EVERY_ENDPOINT_LINK)
        else:
            self.rules(f'''table ip6 {table} {{
          chain input {{ type filter hook input priority -20; policy accept; iifname "{veth}" drop; }}
          chain output {{ type filter hook output priority -20; policy accept; oifname "{veth}" drop; }}
          chain forward {{ type filter hook forward priority -20; policy accept; iifname "{veth}" drop; oifname "{veth}" drop; }}
        }}''')
            self.verify_ipv6(table,veth)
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
            # Service NAT may translate the address and port before FORWARD. Compare
            # exactly the destination requested by the allocation in either case.
            egress.append(f'iifname "{veth}" meta l4proto {rule["protocol"]} '
                          f'ct original ip daddr {rule["address"]} ct original proto-dst {rule["port"]} accept;')
        # Every closing brace sits on its own line: nft requires a newline or a
        # semicolon before it, so a one-line chain body is a syntax error on
        # current nftables even though older releases accepted it.
        lines=[f'table ip {table} {{']
        for header,rules in (
            ('chain prerouting { type nat hook prerouting priority -100; policy accept;',
             [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
            ('chain output_nat { type nat hook output priority -100; policy accept;',
             [f'ip daddr {host} ip saddr {{ {sources} }} tcp dport {port} dnat to {address}:55433;']),
            ('chain output { type filter hook output priority -10; policy accept;',
             [f'ip daddr {address} ip saddr {{ {sources} }} tcp dport 55433 accept;',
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
    def _ensure_table(self,family,name,script,required=()):
        """Create the shared table once, and only if it is complete.

        Existence alone is not enough: a table that was flushed by something else
        keeps its name while losing its rules, and every later endpoint would
        then be published into a table with no hooks - a door that silently
        refuses. When a required chain is missing the table is rebuilt.
        """
        with _TABLE_LOCK:
            if 'table '+family+' '+name in self._tables():
                listing=self.host.run(['nft','list','table',family,name],check=False).stdout
                if all(('chain '+chain) in listing for chain in required):
                    return False
                self.host.run(['nft','delete','table',family,name],check=False)
            self.rules(script)
            return True
    def shared_ipv6_table(self):
        """One ip6 table denies IPv6 on every endpoint link, present and future."""
        self._ensure_table('ip6',SHARED_TABLE,'\n'.join([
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
        """Create the fixed cell table once; endpoints only add map elements.

        Every closing brace sits on its own line: nft requires a newline or a
        semicolon before it, so a compact one-line chain body is a syntax error.
        """
        # Numeric priorities: `priority dstnat` is rejected for a nat output
        # chain on current nftables, and -100/+100 is what the names mean.
        # nft set elements are comma separated: a space-joined list is a syntax
        # error as soon as there is more than one source.
        has_cidr=any(ipaddress.IPv4Network(source).prefixlen<32 for source in self.manifest['pg_sources'])
        sources=', '.join(str(ipaddress.IPv4Network(source)) if has_cidr else str(ipaddress.IPv4Network(source).network_address)
                          for source in self.manifest['pg_sources'])
        host=self.manifest['private_address']
        pool=str(self.network)
        set_lines=['  set pg_sources {','    type ipv4_addr;']
        if has_cidr: set_lines.append('    flags interval;')
        set_lines.extend([f'    elements = {{ {sources} }}','  }'])
        self._ensure_table('ip',SHARED_TABLE,'\n'.join([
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
          '}']),required=('prerouting','output_nat','output','input','forward','postrouting'))
    def endpoint_chain(self,veth):
        return 'ep_'+veth[2:]
    def install_endpoint(self,veth,address,port):
        """Publish exactly one endpoint: its egress chain, a DNAT element, a dispatch entry.

        Every packet is dispatched by one map lookup, so cost no longer grows
        with the number of resident endpoints and adding one never rebuilds the
        ruleset. The chain is declared first because fwd_map refers to it, and
        the two `add element` statements stay at the top level: an element
        cannot be declared inside a table block.
        """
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
        if 'table ip '+SHARED_TABLE not in self._tables():
            return
        # Dispatch first: a packet must never resolve to a removed chain.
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
    def cleanup(self,identity,slot):
        ns,veth,peer,table,address=self.names(identity,slot)
        # Occupancy failures must leave all ACLs intact. Detach connectivity and
        # verify it before deleting namespace handles or either family of rules.
        namespaces=lambda:{line.split()[0] for line in self.host.run(['ip','netns','list']).stdout.splitlines()}
        links=lambda:{row['ifname'] for row in json.loads(self.host.run(['ip','-j','link','show']).stdout)}
        if ns in namespaces():
            if self.host.run(['ip','netns','pids',ns]).stdout.strip():
                raise DriverError('NETWORK_NAMESPACE_STILL_OCCUPIED')
        if veth in links(): self.host.run(['ip','link','delete',veth])
        if veth in links(): raise DriverError('NETWORK_CONNECTIVITY_STILL_PRESENT')
        if ns in namespaces(): self.host.run(['ip','netns','delete',ns])
        if ns in namespaces(): raise DriverError('NETWORK_NAMESPACE_CLEANUP_UNCERTAIN')
        if self.layout=='vmap':
            # The shared table outlives every endpoint: remove only this one's
            # dispatch entry, egress chain and DNAT element.
            self.remove_endpoint(veth,self.manifest['pg_port_base']+slot)
        else:
            for family in ('ip','ip6'):
                tables=self.host.run(['nft','list','tables']).stdout.splitlines()
                if 'table '+family+' '+table in tables:
                    self.host.run(['nft','delete','table',family,table])
            tables=self.host.run(['nft','list','tables']).stdout.splitlines()
            if any('table '+family+' '+table in tables for family in ('ip','ip6')):
                raise DriverError('NETWORK_CLEANUP_UNCERTAIN')
        # Third part of the cleanup proof: no process, no namespace, no conntrack.
        self.conntrack_flush(address)
        return dict(namespace=ns,veth=veth,address=address,
                    process_absent=True,network_absent=True,conntrack_absent=True)
    def rekey_namespace(self,old_identity,new_identity,slot,port):
        """Re-key a live provisional slot's netns, host veth, and nftables entries to a tenant identity.

        Because slot (and therefore address and port) stays identical, the process inside the
        network namespace keeps its peer interface, IP, and loopback untouched while the host-side
        netns handle, veth name, and nftables vmap entries match the claimed tenant identity.
        """
        old_ns,old_veth,_,old_table,address=self.names(old_identity,slot)
        new_ns,new_veth,_,new_table,new_address=self.names(new_identity,slot)
        if address!=new_address:
            raise DriverError('NETWORK_REKEY_ADDRESS_MISMATCH')
        old_path='/run/netns/'+old_ns
        new_path='/run/netns/'+new_ns
        run=self.host.run
        # 1. Bind-mount the live nsfs at the new netns path, then unmount/unlink the old handle.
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
        # 2. Rename host veth (requires down -> rename -> up -> restore host route).
        if old_veth!=new_veth:
            run(['ip','link','set',old_veth,'down'])
            run(['ip','link','set',old_veth,'name',new_veth])
            run(['ip','link','set',new_veth,'up'])
            run(['ip','route','replace',address+'/32','dev',new_veth])
        # 3. Re-key nftables entries.
        if self.layout=='vmap':
            self.shared_table()
            old_chain=self.endpoint_chain(old_veth)
            new_chain=self.endpoint_chain(new_veth)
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
             runtime_bundle='',extra_env=()):
        ns,*_=self.names(launch.identity,slot)
        unit=launch.unit_spec()
        # Older descriptors must reproduce their original unit digest for exact stop.
        work_mount = ('--tmpfs', self.manifest['work_root']) if private_work_mount else ()
        path = launch.artifacts_directory+'/bin:/usr/bin:/bin'
        # A per-endpoint runtime bundle is mounted at /opt/neon when that mountpoint
        # exists in the rootfs; otherwise the bundle is already read-only at runtime_bundle
        # under rootfs and launch.artifacts_directory points directly to it.
        runtime_mount = (('--ro-bind', runtime_bundle, '/opt/neon')
                         if runtime_bundle and os.path.exists(os.path.join(rootfs, 'opt', 'neon')) else ())
        audit_mounts = ()
        if private_audit_mounts:
            # compute_ctl writes its config and starts its own rsyslogd inside this PID namespace.
            # The image has both mountpoints; their contents live only for this allocation.
            audit_mounts = ('--perms','0700','--size','1048576','--tmpfs','/etc/rsyslog.d',
                            '--perms','0700','--size','1048576','--tmpfs','/run/rsyslogd')
            path += ':/usr/sbin'
        extra_env_args = ()
        for k, v in extra_env:
            extra_env_args += ('--setenv', str(k), str(v))
        # No --die-with-parent: that sets PR_SET_PDEATHSIG, which would kill every
        # running postmaster the moment the cell-agent re-execs itself for a hot
        # reload (G0.14). Leak protection comes from the endpoint's own cgroup
        # subtree instead: the agent reattaches to it after the exec, and the
        # stop path reaps the whole tree with cgroup.kill.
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
