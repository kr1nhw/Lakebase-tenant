from dataclasses import replace
import hashlib
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest

from lakeon_compute_agent.journal import AgentJournal, JournalError
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity
from lakeon_compute_agent.resources import ResourceLimits, UnitSpec
from lakeon_compute_agent.supervisor import ComputeSupervisor, SupervisorError, execution_digest


def process_fixtures():
    host = HostIdentity('host-a', 'boot-a', 1, 'overcommitted', 'v1', 1)
    unit = UnitSpec(ComputeIdentity('ca_1', 'inc-1', 'host-a', 'boot-a', 1),
                    65534, 65534, ('/usr/bin/sleep', '60'), '/var/lib/owned',
                    ResourceLimits(50, 48*1024**2, 64*1024**2, 64))
    allocation = AllocationSpec(unit.identity, '1'*32, '2'*32, 'PRIMARY',
                                'branch-1', 'overcommitted', 'v1', execution_digest(unit))
    return host, unit, allocation


def lifecycle_worker(root_string, mode, entered, release):
    """Separate process, real journal and flock; file stands in for OS executor."""
    root = Path(root_string)
    host, unit, allocation = process_fixtures()
    journal = AgentJournal(root/'agent.sqlite', host)
    class FileDriver:
        def start(self, unit, admission_check):
            admission_check()
            entered.set()
            if mode == 'crash-start':
                (root/'live').touch()
                os._exit(73)
            if not release.wait(10):
                raise RuntimeError('test synchronization timeout')
            (root/'live').touch()
            with (root/'events').open('a') as stream:
                stream.write('start\n')

        def stop(self, unit):
            assert journal.inspect('ca_1')['state'] == 'REVOKED'
            (root/'live').unlink(missing_ok=True)
            with (root/'events').open('a') as stream:
                stream.write('stop\n')
            return {'evidence_digest': 'a'*64}

    supervisor = ComputeSupervisor(journal, FileDriver(), root/'coordination', lambda allocation: None)
    if mode == 'stop':
        entered.set()
        supervisor.stop(unit)
    else:
        supervisor.start(allocation, unit)


class RecordingDriver:
    def __init__(self, journal):
        self.journal = journal
        self.live = False
        self.starts = 0
        self.stops = 0
        self.fail_start = False
        self.fail_stop = False

    def start(self, unit, admission_check):
        admission_check()
        assert self.journal.inspect(unit.identity.allocation_id)['state'] == 'STARTING'
        self.starts += not self.live
        self.live = True
        if self.fail_start:
            raise RuntimeError('uncertain start')
        return 'process-receipt'

    def stop(self, unit):
        assert self.journal.inspect(unit.identity.allocation_id)['state'] == 'REVOKED'
        self.stops += 1
        if self.fail_stop:
            raise RuntimeError('uncertain exit')
        self.live = False
        return {'evidence_digest': hashlib.sha256(str(self.stops).encode()).hexdigest()}


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / 'agent.sqlite'
        self.host = HostIdentity('host-a', 'boot-a', 1, 'overcommitted', 'v1', 1)
        AgentJournal.initialize(self.path, self.host)
        self.journal = AgentJournal(self.path, self.host)
        self.driver = RecordingDriver(self.journal)
        self.lock_root = self.root / 'coordination'
        self.lock_root.mkdir(mode=0o700)
        self.authorizations = []
        self.supervisor = self.reopen()
        self.unit = UnitSpec(ComputeIdentity('ca_1', 'inc-1', 'host-a', 'boot-a', 1),
                             65534, 65534, ('/usr/bin/sleep', '60'), '/var/lib/owned',
                             ResourceLimits(50, 48*1024**2, 64*1024**2, 64))
        self.allocation = AllocationSpec(self.unit.identity, '1'*32, '2'*32, 'PRIMARY',
                                         'branch-1', 'overcommitted', 'v1', execution_digest(self.unit))

    def reopen(self):
        return ComputeSupervisor(AgentJournal(self.path, self.host), self.driver, self.lock_root,
                                 lambda allocation: self.authorizations.append(allocation.identity))

    def test_intent_precedes_execution_and_repeated_start_is_idempotent(self):
        self.assertEqual('process-receipt', self.supervisor.start(self.allocation, self.unit))
        self.assertEqual('process-receipt', self.reopen().start(self.allocation, self.unit))
        self.assertEqual(1, self.driver.starts)
        self.assertEqual(4, len(self.authorizations))

    def test_revoke_precedes_exit_proof_and_repeated_stop_returns_stored_proof(self):
        self.supervisor.start(self.allocation, self.unit)
        result = self.supervisor.stop(self.unit)
        self.assertEqual('STOPPED', result['state'])
        self.assertEqual(result, self.reopen().stop(self.unit))
        self.assertEqual(1, self.driver.stops)
        with self.assertRaises(JournalError):
            self.supervisor.start(self.allocation, self.unit)
        self.assertFalse(self.driver.live)

    def test_uncertain_start_keeps_reservation_and_can_be_stopped(self):
        self.driver.fail_start = True
        with self.assertRaises(RuntimeError):
            self.supervisor.start(self.allocation, self.unit)
        self.assertEqual('STARTING', self.journal.inspect('ca_1')['state'])
        self.assertEqual('STOPPED', self.supervisor.stop(self.unit)['state'])

    def test_uncertain_stop_retains_slot_and_recovery_retries(self):
        self.supervisor.start(self.allocation, self.unit)
        self.driver.fail_stop = True
        with self.assertRaises(RuntimeError):
            self.supervisor.stop(self.unit)
        self.assertEqual('REVOKED', self.journal.inspect('ca_1')['state'])
        other = replace(self.allocation, identity=replace(self.unit.identity, allocation_id='ca_2'),
                        neon_timeline_id='3'*32)
        with self.assertRaises(JournalError) as error:
            self.journal.claim(other)
        self.assertEqual('HOST_CAPACITY_UNAVAILABLE', error.exception.code)
        self.driver.fail_stop = False
        result = self.reopen().recover_stops(lambda record: self.unit)
        self.assertEqual([{'allocation_id': 'ca_1', 'state': 'STOPPED'}], result)
        self.assertEqual('STOPPED', self.journal.inspect('ca_1')['state'])

    def test_crash_after_exit_before_journal_commit_is_recoverable(self):
        self.supervisor.start(self.allocation, self.unit)
        original = self.supervisor.journal.complete_stop
        self.supervisor.journal.complete_stop = lambda *args: (_ for _ in ()).throw(RuntimeError('crash'))
        with self.assertRaises(RuntimeError):
            self.supervisor.stop(self.unit)
        self.assertFalse(self.driver.live)
        self.assertEqual('REVOKED', self.journal.inspect('ca_1')['state'])
        self.supervisor.journal.complete_stop = original
        self.reopen().recover_stops(lambda record: self.unit)
        self.assertEqual('STOPPED', self.journal.inspect('ca_1')['state'])

    def test_unknown_stop_tombstone_blocks_late_start(self):
        self.assertEqual('STOPPED', self.supervisor.stop(self.unit)['state'])
        with self.assertRaises(JournalError):
            self.supervisor.start(self.allocation, self.unit)
        self.assertEqual(0, self.driver.starts)

    def test_digest_and_identity_mismatch_have_no_side_effects(self):
        bad = replace(self.unit, argv=('/usr/bin/sleep', '61'))
        with self.assertRaises(SupervisorError):
            self.supervisor.start(self.allocation, bad)
        self.assertIsNone(self.journal.inspect('ca_1'))
        self.supervisor.start(self.allocation, self.unit)
        with self.assertRaises(SupervisorError):
            self.supervisor.stop(bad)
        self.assertEqual('STARTING', self.journal.inspect('ca_1')['state'])
        self.assertTrue(self.driver.live)

    def test_authorization_failure_prevents_claim_and_rechecks_before_exec(self):
        def deny(allocation):
            raise RuntimeError('control plane unavailable')
        s = ComputeSupervisor(self.journal, self.driver, self.lock_root, deny)
        with self.assertRaises(RuntimeError):
            s.start(self.allocation, self.unit)
        self.assertIsNone(self.journal.inspect('ca_1'))
        calls = []
        def deny_second(allocation):
            calls.append(1)
            if len(calls) == 2:
                deny(allocation)
        s = ComputeSupervisor(self.journal, self.driver, self.lock_root, deny_second)
        with self.assertRaises(RuntimeError):
            s.start(self.allocation, self.unit)
        self.assertEqual('STARTING', self.journal.inspect('ca_1')['state'])
        self.assertFalse(self.driver.live)

    def test_recovery_does_not_restart_starting_and_reports_failed_stop(self):
        self.supervisor.start(self.allocation, self.unit)
        self.assertEqual([], self.reopen().recover_stops(lambda record: self.unit))
        self.journal.revoke(self.unit.identity)
        self.driver.fail_stop = True
        result = self.reopen().recover_stops(lambda record: self.unit)
        self.assertEqual('REVOKED', result[0]['state'])
        self.assertEqual('RECOVERY_STOP_FAILED', result[0]['error'])
        self.assertNotIn('uncertain exit', str(result))

    def test_quarantined_journal_blocks_start_but_allows_safety_stop(self):
        self.supervisor.start(self.allocation, self.unit)
        with self.assertRaises(JournalError):
            self.journal.assert_revision_at_least(999)
        with self.assertRaises(JournalError):
            self.reopen().start(self.allocation, self.unit)
        self.assertEqual('STOPPED', self.reopen().stop(self.unit)['state'])

    def test_cross_process_start_stop_cannot_reorder_into_live_revoked_process(self):
        ctx = multiprocessing.get_context('spawn')
        entered, release, stopping = ctx.Event(), ctx.Event(), ctx.Event()
        start = ctx.Process(target=lifecycle_worker, args=(str(self.root), 'start', entered, release))
        stop = ctx.Process(target=lifecycle_worker, args=(str(self.root), 'stop', stopping, release))
        def cleanup():
            release.set()
            for child in (start, stop):
                if child.pid is not None:
                    child.join(3)
                    if child.is_alive():
                        child.terminate()
                        child.join(3)
        self.addCleanup(cleanup)
        start.start()
        self.assertTrue(entered.wait(5))
        stop.start()
        self.assertTrue(stopping.wait(5))
        # Parent attempts the same lock nonblocking: the start must still own it.
        import fcntl
        with (self.lock_root/(self.unit.unit_name+'.supervisor.lock')).open('r') as stream:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release.set()
        start.join(5)
        stop.join(5)
        self.assertEqual(0, start.exitcode)
        self.assertEqual(0, stop.exitcode)
        self.assertEqual(['start', 'stop'], (self.root/'events').read_text().splitlines())
        self.assertFalse((self.root/'live').exists())
        self.assertEqual('STOPPED', self.journal.inspect('ca_1')['state'])

    def test_process_exit_releases_lock_and_preserves_start_intent(self):
        ctx = multiprocessing.get_context('spawn')
        entered, release = ctx.Event(), ctx.Event()
        child = ctx.Process(target=lifecycle_worker, args=(str(self.root), 'crash-start', entered, release))
        child.start()
        child.join(5)
        if child.is_alive():
            child.terminate()
            child.join(3)
        self.assertEqual(73, child.exitcode)
        self.assertTrue((self.root/'live').exists())
        self.assertEqual('STARTING', self.journal.inspect('ca_1')['state'])
        stopper = ctx.Process(target=lifecycle_worker, args=(str(self.root), 'stop', entered, release))
        stopper.start()
        stopper.join(5)
        if stopper.is_alive():
            stopper.terminate()
            stopper.join(3)
        self.assertEqual(0, stopper.exitcode)
        self.assertFalse((self.root/'live').exists())
        self.assertEqual('STOPPED', self.journal.inspect('ca_1')['state'])

    def test_recovery_cannot_stop_a_different_resolved_identity(self):
        self.journal.revoke(self.unit.identity)
        other = replace(self.unit, identity=replace(self.unit.identity, allocation_id='ca_2'))
        result = self.supervisor.recover_stops(lambda record: other)
        self.assertEqual('RECOVERY_STOP_FAILED', result[0]['error'])
        self.assertEqual(0, self.driver.stops)
        self.assertIsNone(self.journal.inspect('ca_2'))

    def test_failed_revocation_never_calls_executor(self):
        self.supervisor.start(self.allocation, self.unit)
        self.supervisor.journal.revoke = lambda identity: (_ for _ in ()).throw(RuntimeError('disk full'))
        with self.assertRaises(RuntimeError):
            self.supervisor.stop(self.unit)
        self.assertEqual(0, self.driver.stops)
        self.assertEqual('STARTING', self.journal.inspect('ca_1')['state'])

    def test_coordinator_refuses_symlink_lock_and_insecure_directory(self):
        target = self.root/'target'
        target.touch(mode=0o600)
        lock = self.lock_root/(self.unit.unit_name+'.supervisor.lock')
        lock.symlink_to(target)
        with self.assertRaises(SupervisorError):
            self.supervisor.start(self.allocation, self.unit)
        lock.unlink()
        self.lock_root.chmod(0o755)
        with self.assertRaises(SupervisorError):
            self.supervisor.start(self.allocation, self.unit)
        self.assertIsNone(self.journal.inspect('ca_1'))
