import tempfile
import unittest
from pathlib import Path
from lakeon_compute_agent.runtime import Catalog, Reconciliation, ProcessLock
from lakeon_compute_agent.model import HostIdentity

class RuntimeTests(unittest.TestCase):
    def test_missing_catalog_is_not_recreated(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(Exception): Catalog(Path(directory)/'catalog.db')
            self.assertFalse((Path(directory)/'catalog.db').exists())
    def test_reconciliation_starts_closed_and_requires_exact_live_inventory(self):
        host=HostIdentity('h','b',1,'overcommitted','p',24)
        clock=[1000]
        inventory=lambda: {'revision':3,'allocations':[{'identity':{'allocation_id':'a'},'state':'STARTING'}]}
        gate=Reconciliation(host,'session',inventory,lambda:clock[0])
        self.assertFalse(gate.healthy())
        request=dict(api_version=1,host=host.__dict__,session_id='session',minimum_revision=3,
                     issued_at_ms=1000,expires_at_ms=2000,allocations=[])
        with self.assertRaises(Exception): gate.accept(request)
        request['allocations']=inventory()['allocations']
        gate.accept(request)
        self.assertTrue(gate.healthy())
        clock[0]=2000
        self.assertFalse(gate.healthy())
    def test_whole_process_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            with ProcessLock(Path(directory)/'lock'):
                with self.assertRaises(Exception):
                    with ProcessLock(Path(directory)/'lock'): pass

class CatalogTests(unittest.TestCase):
    def test_never_prepared_cancellation_survives_restart_and_fences_late_prepare(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'catalog.db'
            Catalog.initialize(path)
            allocation={'identity':{'allocation_id':'cancelled','incarnation':'once'}}
            receipt=Catalog(path).cancel_missing(allocation, lambda:None)
            self.assertEqual('STOPPED',receipt['state'])
            self.assertEqual(receipt,Catalog(path).cancel_missing(allocation,lambda:None))
            with self.assertRaises(Exception):Catalog(path).reserve('cancelled','late',1,lambda slot:self.fail('late reservation'))
            with self.assertRaises(Exception):Catalog(path).cancel_missing({'identity':{'allocation_id':'cancelled','incarnation':'other'}},lambda:None)
            self.assertEqual([],Catalog(path).inventory()['allocations'])

    def test_reservations_conflict_and_tombstones_are_permanent(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'catalog.db'
            Catalog.initialize(path)
            catalog=Catalog(path)
            build=lambda slot:dict(slot=slot,allocation={'identity':{'allocation_id':'a'}})
            first=catalog.reserve('a','hash',1,build)
            self.assertEqual('PREPARING',first['state'])
            self.assertEqual(first,catalog.reserve('a','hash',1,build))
            with self.assertRaises(Exception):catalog.reserve('a','different',1,build)
            with self.assertRaises(Exception):catalog.reserve('b','hash',1,build)
            catalog.transition('a','STOPPED')
            with self.assertRaises(Exception):catalog.reserve('a','hash',1,build)
            self.assertEqual(0,catalog.reserve('b','hash',1,build)['slot'])
    def test_prepare_deadline_and_partial_recovery(self):
        # Reconciliation authority must expire even if the clock goes backwards.
        host=HostIdentity('h','b',1,'overcommitted','p',24)
        now=[1000]
        inventory=lambda:dict(revision=1,allocations=[])
        gate=Reconciliation(host,'s',inventory,lambda:now[0])
        gate.accept(dict(api_version=1,host=host.__dict__,session_id='s',minimum_revision=1,
                         issued_at_ms=1000,expires_at_ms=2000,allocations=[]))
        now[0]=500
        self.assertFalse(gate.healthy())

class ContinuousPlacementTests(unittest.TestCase):
    def test_partition_loss_and_cgroupfs_kubepods_drift_take_host_out_of_admission(self):
        from lakeon_compute_agent.daemon import cpu_placement, approved_placement
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ('lakeon.slice','lakeon.slice/lakeon-compute.slice'):
                path=root/name;path.mkdir(parents=True,exist_ok=True)
                (path/'cpuset.cpus.partition').write_text('root')
                (path/'cpuset.cpus.exclusive.effective').write_text('1-7')
            for peer in ('system.slice','kubepods','reserved.slice'):
                path=root/peer;path.mkdir();(path/'cpuset.cpus.effective').write_text('0')
            cpus=list(range(1,8))
            def safe():
                return approved_placement(cpus,'guaranteed',{'allowed_cpus':cpus,'cpu_placement':cpu_placement(root)})
            self.assertTrue(safe())
            (root/'kubepods/cpuset.cpus.effective').write_text('0-7')
            self.assertFalse(safe())
            (root/'kubepods/cpuset.cpus.effective').write_text('0')
            (root/'lakeon.slice/cpuset.cpus.partition').write_text('root invalid (no cpu)')
            self.assertFalse(safe())
            (root/'lakeon.slice/cpuset.cpus.partition').write_text('root')
            (root/'lakeon.slice/lakeon-compute.slice/cpuset.cpus.exclusive.effective').write_text('1-6')
            self.assertFalse(safe())

class PreparationTests(unittest.TestCase):
    def test_prepare_is_private_idempotent_and_exact_stop_recovers_partial(self):
        from unittest.mock import patch
        from lakeon_compute_agent.daemon import NativeProtocol
        from lakeon_compute_agent.journal import AgentJournal
        from lakeon_compute_agent.sandbox import Sandbox
        import json
        import os
        from dataclasses import asdict
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            host=HostIdentity('h','b',1,'overcommitted','p',24)
            AgentJournal.initialize(root/'journal',host)
            Catalog.initialize(root/'catalog')
            (root/'locks').mkdir(mode=0o700)
            (root/'work').mkdir(mode=0o700)
            manifest=dict(subnet='10.252.1.0/24',pg_sources=['192.168.1.1/32'],dns_servers=['192.168.1.53'],egress=[dict(address='192.168.1.2',protocol='tcp',port=6400),dict(address='192.168.1.53',protocol='udp',port=53),dict(address='192.168.1.53',protocol='tcp',port=53)],
                private_address='192.168.1.3',uid_base=os.getuid() or 10000,pg_port_base=20000,work_root=str(root/'work'),
                runtime_rootfs='/opt/rootfs',runtime_artifacts='/usr/local/neon',compute_cpus=[1,2,3,4,5,6,7])
            sandbox=Sandbox(manifest)
            protocol=NativeProtocol(manifest,AgentJournal(root/'journal',host),Catalog(root/'catalog'),sandbox,root/'locks')
            protocol.gate.clock_healthy=lambda:True
            protocol.gate.reconciled=lambda:True
            protocol.pressure_safe=lambda:True
            now=protocol.gate.now_ms()
            allocation=dict(identity=dict(allocation_id='a',incarnation='i',host_id='h',boot_id='b',agent_epoch=1),
                neon_tenant_id='a'*32,neon_timeline_id='b'*32,mode='PRIMARY',owner_id='o',compute_class='overcommitted',policy_version='p')
            request=dict(api_version=1,command_id='c',issued_at_ms=now,expires_at_ms=now+60000,allocation=allocation,
                compute_config=dict(spec=dict(mode='Primary',tenant_id='a'*32,timeline_id='b'*32,cluster=dict(settings=[])),compute_ctl_config={}))
            with patch.object(sandbox,'prepare') as network,patch('os.chown'),patch('os.fchown'):
                result=protocol.prepare('a',json.dumps(request).encode(),lambda:None)
                again=protocol.prepare('a',json.dumps(request).encode(),lambda:None)
            # A separate allocation receives only fixed, typed private exporter material.
            request['allocation']['identity']['allocation_id']='alloc-b'
            request['compute_config']['spec']['audit_log_level']='Metadata'
            request['compute_config']['spec']['lakeon_index_export']={'enabled':True}
            request['compute_config']['runtime_services']=dict(api_version=1,audit_endpoint='collector.example:5000',
                exporter=dict(endpoint='https://obs.example',bucket='tenant-index',region='region-1',
                              access_key='per-instance-key',secret_key='per-instance-secret'))
            with patch.object(sandbox,'prepare'),patch('os.chown'),patch('os.fchown'):
                secured=protocol.prepare('alloc-b',json.dumps(request).encode(),lambda:None)
                request['compute_config']['runtime_services']['exporter']['secret_key']='changed-secret'
                with self.assertRaises(Exception):protocol.prepare('alloc-b',json.dumps(request).encode(),lambda:None)
            private_file=root/'work'/'1'/'services.json'
            self.assertEqual(0o600,private_file.stat().st_mode & 0o777)
            self.assertEqual('per-instance-secret',json.loads(private_file.read_bytes())['exporter']['secret_key'])
            for public_data in (json.dumps(secured),str(protocol.unit(secured)),(root/'work'/'1'/'config.json').read_text()):
                self.assertNotIn('per-instance-secret',public_data)
            # The runtime image is read-only. New bind destinations must be built
            # on a private mount before exposing the allocation's files.
            argv = protocol.unit(secured).argv
            mounts = list(zip(argv, argv[1:]))
            self.assertIn(('--tmpfs', str(root/'work')), mounts[:argv.index('--bind')])
            for destination in ('/etc/rsyslog.d','/run/rsyslogd'):
                self.assertIn(('--tmpfs',destination),mounts)
            self.assertNotIn(('--tmpfs','/etc'),mounts)
            self.assertNotIn(('--tmpfs','/run'),mounts)
            self.assertIn('/usr/sbin',argv[argv.index('PATH')+1].split(':'))
            # The saved digest is the authority for an older allocation's later exact STOP.
            old_services=dict(secured)
            old_services.pop('audit_mount_version')
            old_argv=protocol.unit(old_services).argv
            self.assertNotIn('/etc/rsyslog.d',old_argv)
            self.assertNotIn('/run/rsyslogd',old_argv)
            self.assertEqual('/usr/local/neon/bin:/usr/bin:/bin',old_argv[old_argv.index('PATH')+1])
            self.assertNotIn('audit_mount_version',result)
            self.assertNotIn('/etc/rsyslog.d',protocol.unit(result).argv)
            self.assertNotIn(('--bind', str(root/'work')), mounts)
            legacy = dict(secured)
            legacy.pop('work_mount_version', None)
            self.assertNotIn(('--tmpfs', str(root/'work')), list(zip(protocol.unit(legacy).argv,protocol.unit(legacy).argv[1:])))
            self.assertEqual(result,again)
            self.assertEqual('PREPARED',result['state'])
            self.assertEqual(1,network.call_count)
            self.assertEqual('nameserver 192.168.1.53\noptions timeout:1 attempts:2\n',(root/'work'/'0'/'resolv.conf').read_text())
            import stat
            for filename in ('passwd','group','resolv.conf'):
                self.assertEqual(0o444,stat.S_IMODE((root/'work'/'0'/filename).stat().st_mode))
            self.assertNotIn('compute_config',result)
            self.assertEqual('192.168.1.3',result['pg_host'])
            launch=protocol.launch(result)
            self.assertEqual(55433,launch.pg_port)
            self.assertNotEqual(launch.listen_address,result['pg_host'])
            from types import SimpleNamespace
            with patch.object(protocol.journal,'records',side_effect=AssertionError('history scan')),patch('os.uname',return_value=SimpleNamespace(sysname='Darwin')):
                snapshot=protocol.inventory()
                health=protocol.health()
            self.assertEqual(2,len(snapshot['allocations']))
            self.assertEqual(protocol.session_id,health['session_id'])

class ReconciliationRollbackTests(unittest.TestCase):
    def test_observed_revision_floor_survives_stale_request(self):
        host=HostIdentity('h','b',1,'overcommitted','p',24)
        revision=[10]
        gate=Reconciliation(host,'s',lambda:dict(revision=revision[0],allocations=[]),lambda:1000)
        request=dict(api_version=1,host=host.__dict__,session_id='s',minimum_revision=3,
                     issued_at_ms=1000,expires_at_ms=2000,allocations=[])
        self.assertEqual(10,gate.accept(request)['revision'])
        revision[0]=8
        with self.assertRaises(Exception):gate.accept(request)
        self.assertFalse(gate.healthy())

    def test_cp_floor_cannot_decrease_even_when_local_revision_is_unchanged(self):
        host=HostIdentity('h','b',1,'overcommitted','p',24)
        gate=Reconciliation(host,'s',lambda:dict(revision=10,allocations=[]),lambda:1000)
        request=dict(api_version=1,host=host.__dict__,session_id='s',minimum_revision=8,
                     issued_at_ms=1000,expires_at_ms=2000,allocations=[])
        gate.accept(request)
        request['minimum_revision']=3
        with self.assertRaises(Exception):gate.accept(request)
        self.assertFalse(gate.healthy())
    def test_negative_cp_floor_is_rejected(self):
        host=HostIdentity('h','b',1,'overcommitted','p',24)
        gate=Reconciliation(host,'s',lambda:dict(revision=10,allocations=[]),lambda:1000)
        request=dict(api_version=1,host=host.__dict__,session_id='s',minimum_revision=-1,
                     issued_at_ms=1000,expires_at_ms=2000,allocations=[])
        with self.assertRaises(Exception):gate.accept(request)
