import concurrent.futures
import hashlib
from pathlib import Path
import tempfile
import unittest
import sqlite3
import subprocess
import sys
import json

from lakeon_compute_agent.model import HostIdentity, ComputeIdentity, AllocationSpec
from lakeon_compute_agent.journal import AgentJournal, JournalError


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'agent.sqlite'
        self.host = HostIdentity('host-a', 'boot-a', 1, 'guaranteed', 'v1', 2)
        AgentJournal.initialize(self.path, self.host)
        self.journal = AgentJournal(self.path, self.host)

    def spec(self, n=1, **changes):
        values = dict(identity=ComputeIdentity('ca_' + str(n), 'inc-' + str(n), 'host-a', 'boot-a', 1),
                      neon_tenant_id='1' * 32, neon_timeline_id=f'{n:032x}', mode='PRIMARY',
                      owner_id='branch-' + str(n), compute_class='guaranteed', policy_version='v1',
                      spec_digest=hashlib.sha256(str(n).encode()).hexdigest())
        values.update(changes)
        return AllocationSpec(**values)

    def assertCode(self, code, fn):
        with self.assertRaises(JournalError) as ctx:
            fn()
        self.assertEqual(code, ctx.exception.code)

    def test_restart_preserves_identity_and_idempotency(self):
        original = self.journal.claim(self.spec())
        restarted = AgentJournal(self.path, self.host)
        self.assertEqual(original, restarted.claim(self.spec()))
        self.assertEqual(original, restarted.inspect('ca_1'))
        self.assertCode('HOST_IDENTITY_MISMATCH', lambda: AgentJournal(
            self.path, HostIdentity('host-a', 'new-boot', 1, 'guaranteed', 'v1', 2)))

    def test_stop_before_start_leaves_persistent_tombstone(self):
        identity = self.spec().identity
        revoked = self.journal.revoke(identity)
        self.assertEqual('REVOKED', revoked['state'])
        restarted = AgentJournal(self.path, self.host)
        self.assertCode('ALLOCATION_REVOKED', lambda: restarted.claim(self.spec()))
        self.assertEqual(revoked, restarted.revoke(identity))

    def test_revoke_is_not_exit_proof_and_does_not_release_slot(self):
        self.journal.claim(self.spec(1))
        self.journal.claim(self.spec(2))
        self.journal.revoke(self.spec(1).identity)
        self.assertCode('HOST_CAPACITY_UNAVAILABLE', lambda: self.journal.claim(self.spec(3)))
        stopped = self.journal.complete_stop(self.spec(1).identity, 'a' * 64)
        self.assertEqual('STOPPED', stopped['state'])
        self.assertEqual(stopped, self.journal.complete_stop(self.spec(1).identity, 'a' * 64))
        self.assertEqual('STARTING', self.journal.claim(self.spec(3))['state'])
        self.assertCode('ALLOCATION_REVOKED', lambda: self.journal.claim(self.spec(1)))

    def test_concurrent_claims_cannot_oversell_or_duplicate_writers(self):
        def claim(n):
            try:
                AgentJournal(self.path, self.host).claim(self.spec(n))
                return True
            except JournalError as e:
                self.assertEqual('HOST_CAPACITY_UNAVAILABLE', e.code)
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(2, sum(pool.map(claim, range(1, 13))))

    def test_primary_alias_cannot_claim_another_writer(self):
        self.journal.claim(self.spec())
        alias = self.spec(2, neon_timeline_id=f'{1:032x}', owner_id='endpoint-alias')
        self.assertCode('OWNER_ALREADY_ALLOCATED', lambda: self.journal.claim(alias))

    def test_request_mutation_and_wrong_identity_are_rejected(self):
        self.journal.claim(self.spec())
        self.assertCode('ALLOCATION_REQUEST_CONFLICT', lambda: self.journal.claim(self.spec(owner_id='other')))
        wrong = ComputeIdentity('ca_1', 'inc-1', 'host-a', 'boot-a', 2)
        self.assertCode('HOST_IDENTITY_MISMATCH', lambda: self.journal.revoke(wrong))
        self.assertCode('STOP_NOT_REQUESTED', lambda: self.journal.complete_stop(self.spec().identity, 'a' * 64))

    def test_revision_never_decreases_and_old_snapshot_is_quarantined(self):
        first = self.journal.claim(self.spec())
        revoked = self.journal.revoke(self.spec().identity)
        self.assertGreater(revoked['revision'], first['revision'])
        self.journal.assert_revision_at_least(revoked['revision'])
        self.assertCode('JOURNAL_REVISION_BEHIND', lambda: self.journal.assert_revision_at_least(revoked['revision'] + 1))

    def test_missing_or_unsafe_journal_is_not_silently_recreated(self):
        missing = self.path.with_name('missing.sqlite')
        self.assertCode('JOURNAL_UNAVAILABLE', lambda: AgentJournal(missing, self.host))
        self.assertFalse(missing.exists())
        link = self.path.with_name('link.sqlite')
        link.symlink_to(self.path)
        self.assertCode('JOURNAL_UNSAFE_PATH', lambda: AgentJournal(link, self.host))
        self.path.chmod(0o644)
        self.assertCode('JOURNAL_UNSAFE_PATH', lambda: AgentJournal(self.path, self.host))

    def test_initialization_and_reads_close_sqlite_file_handles(self):
        self.assertFalse(self.path.with_name(self.path.name + '-wal').exists())

    def test_detected_rollback_stays_quarantined_across_restart_and_revocation(self):
        self.journal.claim(self.spec(1))
        self.assertCode('JOURNAL_REVISION_BEHIND', lambda: self.journal.assert_revision_at_least(2))
        restarted = AgentJournal(self.path, self.host)
        self.assertCode('JOURNAL_QUARANTINED', lambda: restarted.claim(self.spec(2)))
        restarted.revoke(self.spec(1).identity)  # Safety shutdown is still permitted.
        self.assertCode('JOURNAL_QUARANTINED', lambda: restarted.assert_revision_at_least(2))
        self.assertCode('JOURNAL_QUARANTINED', lambda: restarted.claim(self.spec(2)))

    def test_readable_but_corrupt_row_is_not_accepted_as_a_valid_claim(self):
        self.journal.claim(self.spec())
        with sqlite3.connect(self.path) as connection:
            connection.execute('PRAGMA ignore_check_constraints=ON')
            connection.execute("UPDATE allocations SET state='BROKEN'")
        self.assertCode('JOURNAL_UNAVAILABLE', lambda: AgentJournal(self.path, self.host))
        self.assertCode('JOURNAL_UNAVAILABLE', lambda: self.journal.claim(self.spec()))

    def test_committed_tombstone_survives_a_process_exiting_without_cleanup(self):
        script = '''
import os,sys
from lakeon_compute_agent.model import HostIdentity,ComputeIdentity
from lakeon_compute_agent.journal import AgentJournal
j=AgentJournal(sys.argv[1],HostIdentity('host-a','boot-a',1,'guaranteed','v1',2))
j.revoke(ComputeIdentity('ca_1','inc-1','host-a','boot-a',1))
os._exit(0)
'''
        subprocess.run([sys.executable, '-c', script, str(self.path)], check=True, timeout=10)
        restarted = AgentJournal(self.path, self.host)
        self.assertCode('ALLOCATION_REVOKED', lambda: restarted.claim(self.spec()))

    def test_uncommitted_revocation_is_rolled_back_after_process_exit(self):
        self.journal.claim(self.spec())
        script = '''
import os,sqlite3,sys
c=sqlite3.connect(sys.argv[1],isolation_level=None)
c.execute('BEGIN IMMEDIATE')
c.execute("UPDATE allocations SET state='REVOKED'")
os._exit(0)
'''
        subprocess.run([sys.executable, '-c', script, str(self.path)], check=True, timeout=10)
        self.assertEqual('STARTING', AgentJournal(self.path, self.host).inspect('ca_1')['state'])

    def test_valid_sqlite_with_inconsistent_identity_fails_closed(self):
        self.journal.claim(self.spec())
        with sqlite3.connect(self.path) as connection:
            raw = connection.execute('SELECT identity_json FROM allocations').fetchone()[0]
            changed = json.loads(raw)
            changed['incarnation'] = 'wrong-incarnation'
            connection.execute('UPDATE allocations SET identity_json=?', (json.dumps(changed),))
        self.assertCode('JOURNAL_UNAVAILABLE', lambda: self.journal.claim(self.spec()))
        self.assertCode('JOURNAL_UNAVAILABLE', lambda: self.journal.claim(self.spec(2)))


if __name__ == '__main__':
    unittest.main()

class LiveSnapshotTests(unittest.TestCase):
    def test_live_snapshot_never_validates_or_loads_stopped_history(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from lakeon_compute_agent.journal import AgentJournal
        from lakeon_compute_agent.model import HostIdentity, ComputeIdentity
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'journal'
            host=HostIdentity('h','b',1,'overcommitted','p',24)
            AgentJournal.initialize(path,host)
            journal=AgentJournal(path,host)
            for index in range(30):
                identity=ComputeIdentity('old-'+str(index),'i','h','b',1)
                journal.revoke(identity)
                journal.complete_stop(identity,'a'*64)
            live=ComputeIdentity('live','i','h','b',1)
            journal.revoke(live)
            original=journal._validate_row
            validated=[]
            def validate(row,revision):
                validated.append(row['id'])
                return original(row,revision)
            with patch.object(journal,'_validate_row',side_effect=validate):
                snapshot=journal.live_snapshot()
            self.assertEqual(['live'],validated)
            self.assertEqual(61,snapshot['revision'])
            self.assertEqual(['live'],[row['identity']['allocation_id'] for row in snapshot['allocations']])
            with journal._transaction() as db:
                query=db.execute("EXPLAIN QUERY PLAN SELECT * FROM allocations WHERE state<>'STOPPED' ORDER BY id LIMIT 25").fetchall()
                self.assertIn('journal_live',str([tuple(row) for row in query]))
