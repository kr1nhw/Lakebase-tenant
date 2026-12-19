from dataclasses import asdict, replace
import json
from pathlib import Path
import tempfile
import unittest

from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import canonical
from lakeon_compute_agent.protocol import AgentProtocol, CommandGate, ProtocolError, parse_command
import test_supervisor


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.host, self.unit, self.allocation = test_supervisor.process_fixtures()
        self.now = 100_000
        self.healthy = self.reconciled = True
        AgentJournal.initialize(self.root/'journal.sqlite', self.host)
        self.journal = AgentJournal(self.root/'journal.sqlite', self.host)
        self.driver = test_supervisor.RecordingDriver(self.journal)
        (self.root/'locks').mkdir(mode=0o700)
        self.gate = CommandGate(self.host, lambda:self.now, lambda:self.healthy, lambda:self.reconciled)
        self.protocol = AgentProtocol(self.journal, self.driver, self.root/'locks',
                                      lambda ref, allocation:self.unit, self.gate)

    def body(self, action='START', **changes):
        result = dict(api_version=1, command_id='cmd-1', action=action,
                      execution_ref=self.allocation.spec_digest, issued_at_ms=99_000, expires_at_ms=120_000,
                      allocation=asdict(self.allocation))
        result.update(changes)
        return canonical(result).encode()

    def test_native_start_and_readiness_recheck_placement_but_stop_remains_available(self):
        import threading
        from unittest.mock import patch
        from lakeon_compute_agent.daemon import NativeProtocol
        native=NativeProtocol.__new__(NativeProtocol)
        from unittest.mock import Mock
        native.catalog=Mock()
        safe=[False]
        AgentProtocol.__init__(native,self.journal,self.driver,self.root/'locks',lambda ref,allocation:self.unit,
                               self.gate,lambda allocation:(None,None),lambda:safe[0])
        # A6: one striped lock per endpoint plus a membership fence, replacing
        # the single global prepare lock.
        native.membership_lock=threading.RLock()
        native.endpoint_locks=[threading.RLock() for _ in range(4)]
        native.driver_name='systemd'
        native.draining=False
        native.manifest_path=''
        native.pg_launch='compute_ctl'
        with self.assertRaisesRegex(ProtocolError,'HOST_PRESSURE_UNSAFE'):
            native.execute('START','ca_1',self.body())
        self.assertEqual(0,self.driver.starts)
        safe[0]=True
        native.execute('START','ca_1',self.body())
        def drift_during_sql(*args):
            safe[0]=False
            return {'pg':{}}
        with patch('lakeon_compute_agent.neon.inspect_ready',side_effect=drift_during_sql):
            with self.assertRaisesRegex(ProtocolError,'HOST_PRESSURE_UNSAFE'):
                native.execute('READY','ca_1',self.body('READY'))
        self.assertFalse(native.health()['health']['pressure_safe'])
        self.assertEqual('STOPPED',native.execute('STOP','ca_1',self.body('STOP'))['state'])

    def test_start_and_stop_use_durable_supervisor_without_exposing_spec(self):
        x = self.protocol.execute('START', 'ca_1', self.body())
        self.assertEqual('STARTING', x['state'])
        self.assertEqual(asdict(self.unit.identity), x['identity'])
        stopped = self.protocol.execute('STOP', 'ca_1', self.body('STOP'))
        self.assertEqual('STOPPED', stopped['state'])
        self.assertEqual(stopped, self.protocol.execute('STOP', 'ca_1', self.body('STOP')))
        self.assertNotIn('argv', json.dumps(stopped))
        self.assertNotIn('allocation', stopped)
        self.assertEqual(1,self.driver.starts)
        self.assertEqual(1,self.driver.stops)

    def test_stop_before_start_prevents_late_start(self):
        self.protocol.execute('STOP','ca_1',self.body('STOP'))
        with self.assertRaises(Exception):
            self.protocol.execute('START','ca_1',self.body())
        self.assertEqual(0,self.driver.starts)

    def test_unknown_fields_duplicate_keys_and_bad_numbers_rejected(self):
        for body in [self.body(argv=['/bin/sh']),self.body(api_version=True),self.body(issued_at_ms=True),
                     self.body(expires_at_ms=160_001),self.body(execution_ref='other'),
                     b'{"api_version":1,"api_version":1}',b'{"bad":NaN}']:
            with self.subTest(body=body), self.assertRaises(ProtocolError):
                self.protocol.execute('START','ca_1',body)
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_wrong_target_or_storage_identity_has_no_side_effect(self):
        for changes in [dict(host_id='other'),dict(boot_id='other'),dict(agent_epoch=2)]:
            allocation=replace(self.allocation,identity=replace(self.unit.identity,**changes))
            with self.assertRaises(ProtocolError):
                self.protocol.execute('START','ca_1',self.body(allocation=asdict(allocation)))
        with self.assertRaises(ProtocolError):
            self.protocol.execute('START','ca_2',self.body())
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_start_requires_clock_health_reconciliation_and_fresh_command(self):
        for attr in ('healthy','reconciled'):
            setattr(self,attr,False)
            with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
            setattr(self,attr,True)
        self.now=120_000
        with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_expiry_is_rechecked_at_execution_and_keeps_reservation(self):
        original=self.driver.start
        def delayed(unit,admission_check):
            self.now=120_000
            return original(unit,admission_check)
        self.driver.start=delayed
        with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
        self.assertEqual('STARTING',self.journal.inspect('ca_1')['state'])
        self.assertFalse(self.driver.live)

    def test_safety_stop_does_not_need_start_reconciliation_or_clock_health(self):
        self.protocol.execute('START','ca_1',self.body())
        self.healthy=self.reconciled=False
        self.assertEqual('STOPPED',self.protocol.execute('STOP','ca_1',self.body('STOP'))['state'])

    def test_resolver_must_match_content_addressed_execution_identity(self):
        self.protocol.resolver=lambda ref,allocation:replace(self.unit,argv=('/bin/sleep','99'))
        with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_stop_waiting_for_lock_rechecks_deadline_before_revocation(self):
        import concurrent.futures,threading
        from lakeon_compute_agent.supervisor import ComputeSupervisor
        self.protocol.execute('START','ca_1',self.body())
        checked=threading.Event();original=self.gate.check
        def observe(command):
            original(command)
            if command.action=='STOP':checked.set()
        self.gate.check=observe
        supervisor=ComputeSupervisor(self.journal,self.driver,self.root/'locks',lambda allocation:None)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            with supervisor._locked(self.unit):
                future=pool.submit(self.protocol.execute,'STOP','ca_1',self.body('STOP'))
                self.assertTrue(checked.wait(2))
                self.now=120_000
            with self.assertRaises(ProtocolError):future.result(timeout=3)
        self.assertEqual('STARTING',self.journal.inspect('ca_1')['state'])
        self.assertTrue(self.driver.live)

    def test_systemd_observation_cannot_move_actual_launch_past_expiration(self):
        from lakeon_compute_agent.systemd_driver import SystemdDriver
        from test_systemd_driver import SimulatedHost
        host=SimulatedHost(self.unit)
        original=host.run
        def delayed(argv,**kwargs):
            result=original(argv,**kwargs)
            if argv[:2]==['systemctl','show']:self.now=120_000
            return result
        host.run=delayed
        (self.root/'driver').mkdir(mode=0o700)
        self.protocol.driver=SystemdDriver(self.host,self.root/'driver',host=host)
        with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
        self.assertFalse(host.active)
        self.assertEqual('STARTING',self.journal.inspect('ca_1')['state'])

    def test_final_journal_check_cannot_hide_expired_start_authority(self):
        from lakeon_compute_agent.systemd_driver import SystemdDriver
        from test_systemd_driver import SimulatedHost
        host=SimulatedHost(self.unit)
        (self.root/'driver').mkdir(mode=0o700)
        self.protocol.driver=SystemdDriver(self.host,self.root/'driver',host=host)
        original=self.journal.claim;count=[0]
        def slow_claim(allocation):
            result=original(allocation);count[0]+=1
            if count[0]==3:self.now=120_000
            return result
        self.journal.claim=slow_claim
        with self.assertRaises(ProtocolError):self.protocol.execute('START','ca_1',self.body())
        self.assertFalse(host.active)

    def test_time_is_checked_after_clock_and_reconciliation_probes(self):
        command=parse_command(self.body())
        def slow_reconcile():self.now=120_000;return True
        self.gate.reconciled=slow_reconcile
        with self.assertRaises(ProtocolError):self.gate.check(command)
