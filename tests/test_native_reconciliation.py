from dataclasses import asdict
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lakeon_compute_agent.daemon import NativeProtocol
from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import HostIdentity
from lakeon_compute_agent.runtime import Catalog
from lakeon_compute_agent.sandbox import Sandbox
from test_systemd_driver import SimulatedHost


class NativeReconciliationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.host = HostIdentity('host-a', 'boot-a', 1, 'overcommitted', 'v1', 2)
        self.manifest = dict(subnet='10.252.1.0/24', pg_sources=['192.168.1.1/32'],
            dns_servers=['192.168.1.53'], egress=[dict(address='192.168.1.53', protocol=p, port=53) for p in ('udp', 'tcp')], private_address='192.168.1.3',
            uid_base=os.getuid() or 10000, pg_port_base=20000, work_root=str(self.root/'work'),
            runtime_rootfs='/opt/rootfs', runtime_artifacts='/usr/local/neon', compute_cpus=list(range(1, 8)))
        (self.root/'locks').mkdir(mode=0o700)
        (self.root/'work').mkdir(mode=0o700)
        AgentJournal.initialize(self.root/'journal', self.host)
        Catalog.initialize(self.root/'catalog')
        self.sandbox = Sandbox(self.manifest)
        for mock in (patch.object(self.sandbox, 'prepare'), patch.object(self.sandbox, 'cleanup'),
                     patch.object(self.sandbox.host, 'run'), patch('os.chown'), patch('os.fchown')):
            self.addCleanup(mock.stop)
            mock.start()
        self.restart()
        self.grant()
        self.first = self.prepare('first')
        self.kernel = SimulatedHost(self.protocol.unit(self.first))
        self.protocol.driver.driver.host = self.kernel
        self.listening = True
        self.kernel.namespace_listener = lambda namespace, port: self.listening

    def restart(self):
        self.protocol = NativeProtocol(self.manifest, AgentJournal(self.root/'journal', self.host),
            Catalog(self.root/'catalog'), self.sandbox, self.root/'locks')
        self.protocol.gate.clock_healthy = lambda: True
        self.protocol.pressure_safe = lambda: True

    def grant(self):
        view = self.protocol.reconciliation_view()
        now = self.protocol.gate.now_ms()
        ack = self.protocol.reconcile(dict(api_version=1, host=asdict(self.host),
            session_id=view['session_id'], minimum_revision=view['revision'], allocations=view['allocations'],
            issued_at_ms=now, expires_at_ms=now+5000), lambda: None)
        self.assertEqual(self.protocol.session_id, ack['session_id'])
        return view['allocations']

    def prepare(self, key):
        now = self.protocol.gate.now_ms()
        identity = dict(allocation_id=key, incarnation='inc-'+key, host_id='host-a', boot_id='boot-a', agent_epoch=1)
        allocation = dict(identity=identity, neon_tenant_id='a'*32, neon_timeline_id='b'*32,
            mode='PRIMARY', owner_id=key, compute_class='overcommitted', policy_version='v1')
        config = dict(spec=dict(mode='Primary', tenant_id='a'*32, timeline_id='b'*32,
            cluster=dict(settings=[])), compute_ctl_config={})
        request = dict(api_version=1, command_id='prepare', issued_at_ms=now, expires_at_ms=now+60000,
            allocation=allocation, compute_config=config)
        return self.protocol.prepare(key, json.dumps(request).encode(), lambda: None)

    def stop(self):
        now = self.protocol.gate.now_ms()
        command = dict(api_version=1, action='STOP', command_id='stop', issued_at_ms=now,
            expires_at_ms=now+60000, execution_ref=self.first['execution_ref'], allocation=self.first['allocation'])
        return self.protocol.execute('STOP', 'first', json.dumps(command).encode(), lambda: None)

    def test_crash_before_journal_completion_fences_slot_and_new_session_can_finish(self):
        with patch.object(self.protocol.journal, 'complete_stop', side_effect=RuntimeError('crash')):
            with self.assertRaisesRegex(RuntimeError, 'crash'):
                self.stop()
        other = self.prepare('other')
        self.assertNotEqual(self.first['slot'], other['slot'])
        old = self.protocol.session_id
        self.restart()
        self.protocol.driver.driver.host = self.kernel
        self.assertNotEqual(old, self.protocol.session_id)
        self.grant()
        proof = self.stop()
        self.assertEqual('STOPPED', proof['state'])
        self.assertEqual(self.first['allocation']['identity'], proof['identity'])
        self.assertEqual(proof, self.stop())
        self.assertEqual(self.first['slot'], self.prepare('next')['slot'])
        self.assertTrue((self.root/'work'/str(other['slot'])/'config.json').exists())

    def test_crash_after_journal_commit_replays_slot_release_and_original_proof(self):
        with patch.object(self.protocol.catalog, 'transition', side_effect=RuntimeError('crash')):
            with self.assertRaisesRegex(RuntimeError, 'crash'):
                self.stop()
        proof = self.protocol.journal.inspect('first')
        self.assertEqual('STOPPED', proof['state'])
        self.restart()
        self.assertEqual([], self.grant())
        self.assertEqual(proof, self.stop())
        self.assertEqual(self.first['slot'], self.prepare('next')['slot'])

    def test_legacy_split_stop_after_restart_preserves_new_slot_owner(self):
        with patch.object(self.protocol.journal, 'complete_stop', side_effect=RuntimeError('crash')):
            with self.assertRaisesRegex(RuntimeError, 'crash'):
                self.stop()
        self.protocol.catalog.transition('first', 'STOPPED')  # Previous daemon released this slot first.
        # Model a new owner admitted by the old allocator in the crash window.
        with patch.object(self.protocol.journal, 'live_snapshot', return_value={'allocations': []}):
            other = self.prepare('other')
        self.assertEqual(self.first['slot'], other['slot'])
        self.restart()
        self.protocol.driver.driver.host = self.kernel
        self.grant()
        proof = self.stop()
        self.assertEqual(proof['identity'], self.first['allocation']['identity'])
        self.assertTrue((self.root/'work'/str(other['slot'])/'config.json').exists())

    def test_exit_observation_requires_physical_evidence_and_never_releases_capacity(self):
        from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity
        data = dict(self.first['allocation'])
        self.protocol.journal.claim(AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data))
        self.kernel.active = self.kernel.exists = self.kernel.populated = True
        self.assertEqual('STARTING', self.grant()[0]['state'])
        self.listening = False
        self.assertEqual('PG_NO_LISTENER', self.grant()[0]['state'])
        self.kernel.active = self.kernel.populated = False
        self.kernel.failed = True
        self.assertEqual('EXITED', self.grant()[0]['state'])
        self.assertEqual('STARTING', self.protocol.journal.inspect('first')['state'])
