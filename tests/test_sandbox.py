import unittest
from dataclasses import replace
from lakeon_compute_agent.sandbox import Sandbox
from lakeon_compute_agent.model import ComputeIdentity
from lakeon_compute_agent.neon import NeonLaunch
from lakeon_compute_agent.resources import ResourceLimits
from lakeon_compute_agent.supervisor import execution_digest

class Host:
    def __init__(self):self.commands=[]
    def run(self,argv,**kwargs):
        from types import SimpleNamespace
        self.commands.append(argv)
        if argv[:5]==['nft','-j','list','table','ip6']:
            import json
            table=argv[5]
            veth='lv'+table[7:19]
            entries=[]
            for chain,key in (('input','iifname'),('output','oifname'),('forward','iifname'),('forward','oifname')):
                entries.append({'chain':dict(family='ip6',table=table,name=chain,hook=chain)})
                entries.append({'rule':dict(family='ip6',table=table,chain=chain,expr=[{'match':{'op':'==','left':{'meta':{'key':key}},'right':veth}},{'drop':None}])})
            return SimpleNamespace(stdout=json.dumps({'nftables':entries}),returncode=0)
        return SimpleNamespace(stdout='',returncode=0)

class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.manifest=dict(subnet='10.252.1.0/24',private_address='192.168.3.1',pg_sources=['192.168.3.2/32'],
            dns_servers=['192.168.3.53'],egress=[dict(address='192.168.3.3',protocol='tcp',port=6400),dict(address='192.168.3.53',protocol='udp',port=53),dict(address='192.168.3.53',protocol='tcp',port=53)])
        self.identity=ComputeIdentity('a','i','h','b',1)
    def test_rules_cover_output_forward_and_host_metadata(self):
        host=Host()
        sandbox=Sandbox(self.manifest,host)
        scripts=[]
        sandbox.rules=scripts.append
        sandbox.prepare(self.identity,0,20000)
        rules="\n".join(scripts)
        # -100 is what the `dstnat` priority name means; the name itself is
        # rejected for a nat output chain on current nftables.
        self.assertIn('type nat hook output priority -100',rules)
        self.assertIn('hook forward',rules)
        self.assertIn('ip daddr 10.252.1.2 drop',rules)
        self.assertIn('ip saddr { 192.168.3.2/32 }',rules)
        self.assertIn('meta l4proto tcp ct original ip daddr 192.168.3.3 ct original proto-dst 6400 accept', rules)
        for protocol in ('udp', 'tcp'):
            self.assertIn(f'meta l4proto {protocol} ct original ip daddr 192.168.3.53 ct original proto-dst 53 accept', rules)
        self.assertNotIn('169.254.169.254 accept',rules)
        self.assertIn('ct state established,related accept',rules)
    def test_fixed_namespace_boundary_changes_execution_digest(self):
        sandbox=Sandbox(self.manifest,Host())
        launch=NeonLaunch(self.identity,10000,10000,'/usr/local/neon','/mnt/paas/lakeon-compute/0/work',
            '/mnt/paas/lakeon-compute/0/config.json',55433,55434,55435,55436,
            ResourceLimits(1000,640*1024**2,2*1024**3,512),'10.252.1.2')
        unit=sandbox.unit(launch,0,'/opt/rootfs')
        self.assertEqual('/usr/bin/bwrap',unit.argv[0])
        for flag in ('--unshare-pid','--unshare-ipc','--cap-drop','--ro-bind'):
            self.assertIn(flag,unit.argv)
        self.assertTrue(unit.network_namespace.startswith('/run/netns/lakeon-'))
        self.assertNotEqual(execution_digest(launch.unit_spec()),execution_digest(unit))
        self.assertNotEqual(execution_digest(unit),execution_digest(replace(unit,network_namespace='/run/netns/lakeon-'+'f'*16)))
    def test_wide_source_rejected(self):
        manifest=dict(self.manifest,pg_sources=['192.168.3.0/24'])
        with self.assertRaises(ValueError):Sandbox(manifest,Host())

    def test_ipv6_is_default_denied_on_all_packet_paths(self):
        sandbox=Sandbox(self.manifest,Host())
        scripts=[]
        sandbox.rules=scripts.append
        sandbox.prepare(self.identity,0,20000)
        rules='\n'.join(scripts)
        self.assertIn('table ip6 ',rules)
        for hook in ('input','output','forward'):
            self.assertIn('hook '+hook,rules)
        self.assertNotIn('meta nfproto ipv6',rules)
    def test_occupied_cleanup_keeps_acl(self):
        from types import SimpleNamespace
        identity=self.identity
        sandbox=Sandbox(self.manifest,Host())
        ns,veth,peer,table,address=sandbox.names(identity,0)
        class Occupied(Host):
            def run(self,argv,**kwargs):
                self.commands.append(argv)
                value=''
                if argv==['ip','netns','list']:value=ns+'\n'
                if argv==['ip','netns','pids',ns]:value='123\n'
                if argv==['nft','list','tables']:value='table ip '+table+'\n'
                return SimpleNamespace(stdout=value,returncode=0)
        host=Occupied()
        sandbox.host=host
        with self.assertRaises(Exception):sandbox.cleanup(identity,0)
        self.assertFalse(any(command[:3]==['nft','delete','table'] for command in host.commands))

    def test_dns_requires_explicit_non_stub_nameservers_and_both_egress_protocols(self):
        missing=dict(self.manifest)
        missing.pop('dns_servers',None)
        with self.assertRaises(ValueError):Sandbox(missing,Host())
        with self.assertRaises(ValueError):Sandbox(dict(self.manifest,dns_servers=['127.0.0.53']),Host())
        # RFC 6598 shared space is accepted for resolvers only: Huawei Cloud VPC
        # DNS lives there and a cell on that platform has no other private DNS.
        shared=dict(self.manifest,dns_servers=['100.125.1.250'],egress=[
            dict(address='100.125.1.250',protocol='udp',port=53),
            dict(address='100.125.1.250',protocol='tcp',port=53)])
        Sandbox(shared,Host())
        # ... and it still requires both transport protocols to be declared.
        with self.assertRaises(ValueError):
            Sandbox(dict(shared,egress=[dict(address='100.125.1.250',protocol='udp',port=53)]),Host())
        missing_tcp=dict(self.manifest,egress=[rule for rule in self.manifest['egress'] if not (rule['port']==53 and rule['protocol']=='tcp')])
        with self.assertRaises(ValueError):Sandbox(missing_tcp,Host())
        sandbox=Sandbox(self.manifest,Host())
        launch=NeonLaunch(self.identity,10000,10000,'/usr/local/neon','/mnt/paas/lakeon-compute/0/work',
            '/mnt/paas/lakeon-compute/0/config.json',55433,55434,55435,55436,
            ResourceLimits(1000,640*1024**2,2*1024**3,512),'10.252.1.2')
        argv=sandbox.unit(launch,0,'/opt/rootfs').argv
        self.assertIn('/etc/resolv.conf',argv)
        self.assertIn('/mnt/paas/lakeon-compute/0/resolv.conf',argv)

    def test_cleanup_failure_detaching_link_retains_both_acls(self):
        from types import SimpleNamespace
        sandbox=Sandbox(self.manifest,Host())
        ns,veth,peer,table,address=sandbox.names(self.identity,0)
        class Stuck(Host):
            def run(self,argv,**kwargs):
                self.commands.append(argv)
                value=''
                if argv==['ip','netns','list']:value=ns+'\n'
                if argv==['ip','-j','link','show']:value='[{"ifname":"'+veth+'"}]'
                return SimpleNamespace(stdout=value,returncode=0)
        host=Stuck()
        sandbox.host=host
        with self.assertRaises(Exception):sandbox.cleanup(self.identity,0)
        self.assertIn(['ip','link','delete',veth],host.commands)
        self.assertFalse(any(command[:3]==['nft','delete','table'] for command in host.commands))
    def test_cleanup_retry_removes_acls_only_after_link_and_namespace_absence(self):
        from types import SimpleNamespace
        import json
        sandbox=Sandbox(self.manifest,Host())
        ns,veth,peer,table,address=sandbox.names(self.identity,0)
        class State(Host):
            def __init__(self):super().__init__();self.link=True;self.namespace=True;self.tables={'ip','ip6'}
            def run(self,argv,**kwargs):
                self.commands.append(argv)
                value=''
                if argv==['ip','netns','list']:value=ns+'\n' if self.namespace else ''
                if argv==['ip','-j','link','show']:value=json.dumps([dict(ifname=veth)] if self.link else [])
                if argv==['ip','link','delete',veth]:self.link=False
                if argv==['ip','netns','delete',ns]:self.namespace=False
                if argv==['nft','list','tables']:value='\n'.join('table '+family+' '+table for family in self.tables)
                if argv[:3]==['nft','delete','table']:
                    assert not self.link and not self.namespace
                    self.tables.remove(argv[3])
                return SimpleNamespace(stdout=value,returncode=0)
        host=State()
        sandbox.host=host
        sandbox.cleanup(self.identity,0)
        sandbox.cleanup(self.identity,0)
        self.assertFalse(host.tables)
    def test_missing_effective_ipv6_guard_fails_closed_before_link_up(self):
        from types import SimpleNamespace
        class Broken(Host):
            def run(self,argv,**kwargs):
                self.commands.append(argv)
                return SimpleNamespace(stdout='{"nftables":[]}' if argv[0]=='nft' else '',returncode=0)
        host=Broken()
        sandbox=Sandbox(self.manifest,host)
        sandbox.rules=lambda script:None
        with self.assertRaises(Exception):sandbox.prepare(self.identity,0,20000)
        self.assertFalse(any(command[:3]==['ip','link','set'] and command[-1]=='up' for command in host.commands))

    def test_native_probe_preserves_nnp_and_reports_safe_failure_details(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from functional_sandbox_linux import run_probe
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=1,stderr='bwrap: permission denied')) as run:
            with self.assertRaisesRegex(RuntimeError,'returncode=1.*permission denied'):
                run_probe(['/usr/bin/bwrap','--version'])
            self.assertTrue(callable(run.call_args.kwargs['preexec_fn']))
