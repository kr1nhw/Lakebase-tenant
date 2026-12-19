"""Local durable intent only. It never asserts that an OS process has exited.

complete_stop is an internal execution-layer boundary, not an HTTP action accepting
client supplied proofs. Future systemd integration must prove exit before calling it.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import stat

from .model import AllocationSpec, ComputeIdentity, HostIdentity, canonical, digest, identifier

# STARTING -> REVOKED -> STOPPED is the allocation lifecycle. A cell additionally
# parks endpoints without releasing them: HIBERNATED keeps PGDATA and the LFC
# directory on node-local storage so the next STARTING reuses them in place, and
# SUSPENDED has cleared that local state (the endpoint survives only in the
# pageserver) without writing a revocation tombstone.
STATE_CLAUSE = "CHECK(state IN ('STARTING','REVOKED','STOPPED','HIBERNATED','SUSPENDED'))"
EVIDENCE_CLAUSE = ("CHECK(state NOT IN ('STOPPED','HIBERNATED','SUSPENDED')"
                   " OR evidence_digest IS NOT NULL)")
LIVE_STATES = ('STARTING', 'REVOKED', 'HIBERNATED', 'SUSPENDED')


def _runtime_digest(row):
    """Read the runtime digest column, tolerating a pre-A5 schema."""
    try:
        return row['runtime_digest']
    except (IndexError, KeyError):
        return None


class JournalError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class AgentJournal:
    @staticmethod
    def _safe_parent(path):
        parent = path.parent
        try:
            info = parent.lstat()
        except OSError as error:
            raise JournalError('JOURNAL_UNSAFE_PATH') from error
        if (not path.is_absolute() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise JournalError('JOURNAL_UNSAFE_PATH')

    @classmethod
    def initialize(cls, path, host):
        """Explicit operator enrollment only; opening a missing journal never enrolls."""
        if not isinstance(host, HostIdentity):
            raise ValueError('Host identity required')
        path = Path(path)
        cls._safe_parent(path)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            cls(path, host)  # Idempotent only for a complete, matching registration.
            return
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            with closing(sqlite3.connect(path, isolation_level=None)) as connection:
                connection.execute('PRAGMA journal_mode=WAL')
                connection.execute('PRAGMA synchronous=FULL')
                connection.execute('PRAGMA fullfsync=ON')
                connection.executescript('''
                    BEGIN IMMEDIATE;
                    CREATE TABLE metadata (
                        id INTEGER PRIMARY KEY CHECK(id=1), host_json TEXT NOT NULL,
                        revision INTEGER NOT NULL CHECK(revision>=0),
                        quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1)));
                    CREATE TABLE allocations (
                        id TEXT PRIMARY KEY, identity_json TEXT NOT NULL,
                        spec_json TEXT, request_digest TEXT, owner_key TEXT,
                        state TEXT NOT NULL ''' + STATE_CLAUSE + ''',
                        revision INTEGER NOT NULL, evidence_digest TEXT,
                        runtime_digest TEXT,
                        ''' + EVIDENCE_CLAUSE + ''');
                    CREATE UNIQUE INDEX live_owner ON allocations(owner_key)
                        WHERE owner_key IS NOT NULL AND state<>'STOPPED';
                ''')
                connection.execute('INSERT INTO metadata VALUES(1,?,0,0)', (canonical(asdict(host)),))
                connection.execute('COMMIT')
            cls._sync_directory(path.parent)
        except (sqlite3.Error, OSError) as error:
            # Do not delete/recreate a partially initialized journal after a crash.
            raise JournalError('JOURNAL_UNAVAILABLE') from error

    def __init__(self, path, host):
        if not isinstance(host, HostIdentity):
            raise ValueError('Host identity required')
        self.path = Path(path)
        self.host = host
        with self._transaction() as connection:
            self._evolve(connection)
            # One-time schema evolution at open, outside periodic command paths.
            connection.execute("CREATE INDEX IF NOT EXISTS journal_live ON allocations(id) WHERE state<>'STOPPED'")

    @staticmethod
    def _evolve(connection):
        """Widen the state CHECK in place so older journals can park endpoints.

        SQLite cannot alter a CHECK constraint, so the table is rebuilt inside
        the open IMMEDIATE transaction. Rows are copied verbatim: a journal that
        only ever saw STARTING/REVOKED/STOPPED reopens byte-identical.
        """
        row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='allocations'").fetchone()
        if row is None or row['sql'] is None:
            return
        if 'HIBERNATED' in row['sql'] and 'runtime_digest' in row['sql']:
            return
        # A5 also adds runtime_digest (the PG read-only runtime an endpoint was
        # started on), so the rebuild covers both evolutions in one transaction.
        columns = {info[1] for info in connection.execute('PRAGMA table_info(allocations)')}
        carried = 'runtime_digest' if 'runtime_digest' in columns else 'NULL'
        connection.execute('DROP TABLE IF EXISTS allocations_evolving')
        connection.execute('''CREATE TABLE allocations_evolving (
            id TEXT PRIMARY KEY, identity_json TEXT NOT NULL,
            spec_json TEXT, request_digest TEXT, owner_key TEXT,
            state TEXT NOT NULL ''' + STATE_CLAUSE + ''',
            revision INTEGER NOT NULL, evidence_digest TEXT, runtime_digest TEXT,
            ''' + EVIDENCE_CLAUSE + ''')''')
        connection.execute(f'''INSERT INTO allocations_evolving
            (id,identity_json,spec_json,request_digest,owner_key,state,revision,evidence_digest,runtime_digest)
            SELECT id,identity_json,spec_json,request_digest,owner_key,state,revision,evidence_digest,
                   {carried}
            FROM allocations''')
        if connection.execute('SELECT count(*) FROM allocations').fetchone()[0] != \
                connection.execute('SELECT count(*) FROM allocations_evolving').fetchone()[0]:
            raise JournalError('JOURNAL_UNAVAILABLE')
        connection.execute('DROP TABLE allocations')
        connection.execute('ALTER TABLE allocations_evolving RENAME TO allocations')
        connection.execute("CREATE UNIQUE INDEX live_owner ON allocations(owner_key) "
                           "WHERE owner_key IS NOT NULL AND state<>'STOPPED'")

    @staticmethod
    def _sync_directory(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @contextmanager
    def _transaction(self, full_verify=True):
        self._safe_parent(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise JournalError('JOURNAL_UNSAFE_PATH')
        connection = None
        try:
            connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                                         timeout=5, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute('PRAGMA synchronous=FULL')
            connection.execute('PRAGMA fullfsync=ON')
            connection.execute('BEGIN IMMEDIATE')
            if full_verify and [row[0] for row in connection.execute('PRAGMA integrity_check')] != ['ok']:
                raise JournalError('JOURNAL_UNAVAILABLE')
            row = connection.execute('SELECT host_json,revision FROM metadata WHERE id=1').fetchone()
            if row is None:
                raise JournalError('JOURNAL_UNAVAILABLE')
            if row['host_json'] != canonical(asdict(self.host)):
                raise JournalError('HOST_IDENTITY_MISMATCH')
            if type(row['revision']) is not int or row['revision'] < 0:
                raise JournalError('JOURNAL_UNAVAILABLE')
            if full_verify:
                for allocation in connection.execute('SELECT * FROM allocations'):
                    self._validate_row(allocation, row['revision'])
            yield connection
            connection.execute('COMMIT')
        except sqlite3.Error as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        finally:
            if connection is not None:
                connection.close()  # Any failed transaction is rolled back, never auto-committed.

    def _check_identity(self, identity):
        if not isinstance(identity, ComputeIdentity):
            raise ValueError('Compute identity required')
        if (identity.host_id, identity.boot_id, identity.agent_epoch) != (
                self.host.host_id, self.host.boot_id, self.host.agent_epoch):
            raise JournalError('HOST_IDENTITY_MISMATCH')

    def _validate_row(self, row, current_revision):
        """SQLite integrity alone does not check JSON/identity/digest consistency."""
        try:
            identity = ComputeIdentity(**json.loads(row['identity_json']))
            self._check_identity(identity)
            if row['id'] != identity.allocation_id or row['state'] not in LIVE_STATES + ('STOPPED',):
                raise ValueError('Invalid allocation record')
            if type(row['revision']) is not int or not 1 <= row['revision'] <= current_revision:
                raise ValueError('Invalid allocation revision')
            if row['state'] in ('STOPPED', 'HIBERNATED', 'SUSPENDED'):
                digest(row['evidence_digest'])
            elif row['evidence_digest'] is not None:
                raise ValueError('Premature stop evidence')
            # A journal opened from a pre-A5 schema has no column yet: the
            # rebuild in _evolve adds it, and validation runs before that.
            if _runtime_digest(row) is not None:
                digest(_runtime_digest(row))
            if row['spec_json'] is None:
                if row['state'] == 'STARTING' or row['owner_key'] is not None or row['request_digest'] is not None:
                    raise ValueError('Incomplete allocation record')
            else:
                data = json.loads(row['spec_json'])
                if not isinstance(data, dict):
                    raise ValueError('Allocation specification must be an object')
                spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                if (spec.identity != identity or spec.owner_key != row['owner_key']
                        or spec.request_digest != row['request_digest']
                        or (spec.compute_class, spec.policy_version) != (self.host.compute_class, self.host.policy_version)):
                    raise ValueError('Inconsistent allocation record')
        except (ValueError, TypeError, KeyError, JournalError) as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error

    @staticmethod
    def _next_revision(connection):
        connection.execute('UPDATE metadata SET revision=revision+1 WHERE id=1')
        return connection.execute('SELECT revision FROM metadata WHERE id=1').fetchone()['revision']

    @staticmethod
    def _get(connection, allocation_id):
        return connection.execute('SELECT * FROM allocations WHERE id=?', (allocation_id,)).fetchone()

    @staticmethod
    def _result(row):
        if row is None:
            return None
        return dict(identity=json.loads(row['identity_json']), state=row['state'],
                    revision=row['revision'], evidence_digest=row['evidence_digest'],
                    runtime_digest=_runtime_digest(row))

    @staticmethod
    def _same_identity(row, identity):
        if row['identity_json'] != canonical(asdict(identity)):
            raise JournalError('ALLOCATION_IDENTITY_MISMATCH')

    def claim(self, spec, runtime_digest=None):
        """Claim an allocation, optionally pinning the PG runtime it runs on."""
        if not isinstance(spec, AllocationSpec):
            raise ValueError('Allocation specification required')
        if runtime_digest is not None:
            digest(runtime_digest)
        self._check_identity(spec.identity)
        if (spec.compute_class, spec.policy_version) != (self.host.compute_class, self.host.policy_version):
            raise JournalError('HOST_POLICY_MISMATCH')
        with self._transaction() as connection:
            if connection.execute('SELECT quarantined FROM metadata WHERE id=1').fetchone()[0]:
                raise JournalError('JOURNAL_QUARANTINED')
            row = self._get(connection, spec.identity.allocation_id)
            if row is not None:
                if row['state'] in ('REVOKED', 'STOPPED'):
                    raise JournalError('ALLOCATION_REVOKED')
                if row['state'] in ('HIBERNATED', 'SUSPENDED'):
                    # Wake in place. The endpoint owns the same owner key and
                    # slot, but its plan or compute config may have changed
                    # while it slept, so the request digest is refreshed.
                    if row['owner_key'] != spec.owner_key:
                        raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
                    revision = self._next_revision(connection)
                    # The wake is the lazy version-switch boundary: the endpoint
                    # re-reads its target runtime digest when it comes back.
                    connection.execute(
                        "UPDATE allocations SET state='STARTING',revision=?,spec_json=?,"
                        "request_digest=?,evidence_digest=NULL,"
                        "runtime_digest=COALESCE(?,runtime_digest) WHERE id=?",
                        (revision, canonical(asdict(spec)), spec.request_digest,
                         runtime_digest, spec.identity.allocation_id))
                    return self._result(self._get(connection, spec.identity.allocation_id))
                if row['request_digest'] != spec.request_digest:
                    raise JournalError('ALLOCATION_REQUEST_CONFLICT')
                return self._result(row)
            if connection.execute("SELECT 1 FROM allocations WHERE owner_key=? AND state<>'STOPPED'",
                                  (spec.owner_key,)).fetchone():
                raise JournalError('OWNER_ALREADY_ALLOCATED')
            used = connection.execute("SELECT count(*) FROM allocations WHERE spec_json IS NOT NULL AND state<>'STOPPED'").fetchone()[0]
            if used >= self.host.max_slots:
                raise JournalError('HOST_CAPACITY_UNAVAILABLE')
            revision = self._next_revision(connection)
            connection.execute(
                "INSERT INTO allocations (id,identity_json,spec_json,request_digest,owner_key,"
                "state,revision,evidence_digest,runtime_digest) VALUES(?,?,?,?,?,'STARTING',?,NULL,?)", (
                    spec.identity.allocation_id, canonical(asdict(spec.identity)), canonical(asdict(spec)),
                    spec.request_digest, spec.owner_key, revision, runtime_digest))
            return self._result(self._get(connection, spec.identity.allocation_id))

    def revoke(self, identity):
        self._check_identity(identity)
        with self._transaction() as connection:
            row = self._get(connection, identity.allocation_id)
            if row is not None:
                self._same_identity(row, identity)
                if row['state'] in ('REVOKED', 'STOPPED'):
                    return self._result(row)
                revision = self._next_revision(connection)
                # A parked endpoint's hibernate proof is superseded: REVOKED must
                # carry no evidence so the pending stop can record its own.
                connection.execute(
                    "UPDATE allocations SET state='REVOKED',revision=?,evidence_digest=NULL WHERE id=?",
                    (revision, identity.allocation_id))
            else:
                revision = self._next_revision(connection)
                connection.execute(
                    "INSERT INTO allocations (id,identity_json,spec_json,request_digest,owner_key,"
                    "state,revision,evidence_digest,runtime_digest) VALUES(?,?,NULL,NULL,NULL,'REVOKED',?,NULL,NULL)",
                    (identity.allocation_id, canonical(asdict(identity)), revision))
            return self._result(self._get(connection, identity.allocation_id))

    def park(self, identity, evidence_digest, state='HIBERNATED'):
        """Record that the process tree exited but the allocation is retained.

        HIBERNATED keeps node-local PGDATA/LFC for an in-place wake; SUSPENDED
        has cleared them. Neither writes a revocation tombstone, so the same
        allocation can be claimed again.
        """
        if state not in ('HIBERNATED', 'SUSPENDED'):
            raise ValueError('Invalid park state')
        self._check_identity(identity)
        digest(evidence_digest)
        with self._transaction() as connection:
            row = self._get(connection, identity.allocation_id)
            if row is None:
                raise JournalError('ALLOCATION_NOT_OBSERVED')
            self._same_identity(row, identity)
            if row['state'] == state:
                if row['evidence_digest'] != evidence_digest:
                    raise JournalError('PARK_EVIDENCE_CONFLICT')
                return self._result(row)
            allowed = {'STARTING': ('HIBERNATED', 'SUSPENDED'),
                       'HIBERNATED': ('SUSPENDED',)}
            if state not in allowed.get(row['state'], ()):
                raise JournalError('PARK_TRANSITION_INVALID')
            revision = self._next_revision(connection)
            connection.execute(
                'UPDATE allocations SET state=?,revision=?,evidence_digest=? WHERE id=?',
                (state, revision, evidence_digest, identity.allocation_id))
            return self._result(self._get(connection, identity.allocation_id))

    def complete_stop(self, identity, evidence_digest):
        """Trusted execution-layer use only, after kernel exit and pending-job checks."""
        self._check_identity(identity)
        digest(evidence_digest)
        with self._transaction() as connection:
            row = self._get(connection, identity.allocation_id)
            if row is None:
                raise JournalError('STOP_NOT_REQUESTED')
            self._same_identity(row, identity)
            if row['state'] == 'STOPPED':
                if row['evidence_digest'] != evidence_digest:
                    raise JournalError('STOP_EVIDENCE_CONFLICT')
                return self._result(row)
            if row['state'] != 'REVOKED':
                raise JournalError('STOP_NOT_REQUESTED')
            revision = self._next_revision(connection)
            connection.execute("UPDATE allocations SET state='STOPPED',revision=?,evidence_digest=? WHERE id=?",
                               (revision, evidence_digest, identity.allocation_id))
            return self._result(self._get(connection, identity.allocation_id))

    def record_runtime(self, identity, runtime_digest):
        """Pin the PG runtime an endpoint currently runs on (A5).

        Written when an endpoint is started and again when it is migrated to a
        newer runtime at a sleep boundary, so a cell-agent that re-execs itself
        can tell which PG build is under each slot.
        """
        self._check_identity(identity)
        digest(runtime_digest)
        with self._transaction() as connection:
            row = self._get(connection, identity.allocation_id)
            if row is None:
                raise JournalError('ALLOCATION_NOT_OBSERVED')
            self._same_identity(row, identity)
            if row['state'] in ('STOPPED', 'REVOKED'):
                raise JournalError('ALLOCATION_REVOKED')
            if row['runtime_digest'] == runtime_digest:
                return self._result(row)
            revision = self._next_revision(connection)
            connection.execute('UPDATE allocations SET runtime_digest=?,revision=? WHERE id=?',
                               (runtime_digest, revision, identity.allocation_id))
            return self._result(self._get(connection, identity.allocation_id))

    def inspect(self, allocation_id):
        identifier(allocation_id)
        with self._transaction() as connection:
            return self._result(self._get(connection, allocation_id))

    def live_snapshot(self):
        """Indexed bounded live rows plus revision from one SQLite snapshot.

        Full integrity/history audit is performed at startup, not on this
        periodic path. SQLite read errors and live-row corruption fail closed.
        """
        with self._transaction(full_verify=False) as connection:
            metadata=connection.execute('SELECT revision,quarantined FROM metadata WHERE id=1').fetchone()
            if metadata['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            rows=connection.execute("SELECT * FROM allocations INDEXED BY journal_live WHERE state<>'STOPPED' ORDER BY id LIMIT ?",
                                    (self.host.max_slots+1,)).fetchall()
            if len(rows)>self.host.max_slots:
                raise JournalError('JOURNAL_LIVE_CAPACITY_INVALID')
            result=[]
            for row in rows:
                self._validate_row(row,metadata['revision'])
                record=self._result(row)
                spec=None
                if row['spec_json'] is not None:
                    data=json.loads(row['spec_json'])
                    spec=AllocationSpec(identity=ComputeIdentity(**data.pop('identity')),**data)
                record['allocation']=spec
                result.append(record)
            return dict(revision=metadata['revision'],allocations=result)

    def records(self):
        """Consistent local recovery view, not permission to launch a process.

        No credentials or execution argv are stored here. Callers must recheck
        each record under their lifecycle coordination lock before acting.
        """
        with self._transaction() as connection:
            result = []
            for row in connection.execute('SELECT * FROM allocations ORDER BY id'):
                record = self._result(row)
                spec = None
                if row['spec_json'] is not None:
                    data = json.loads(row['spec_json'])
                    spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                record['allocation'] = spec
                result.append(record)
            return result

    def assert_revision_at_least(self, expected):
        if type(expected) is not int or expected < 0:
            raise ValueError('Invalid expected revision')
        with self._transaction() as connection:
            row = connection.execute('SELECT revision,quarantined FROM metadata WHERE id=1').fetchone()
            if row['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            behind = row['revision'] < expected
            if behind:
                connection.execute('UPDATE metadata SET quarantined=1 WHERE id=1')
        # Commit the quarantine before raising: a rolled-back flag would allow later writes to erase the symptom.
        if behind:
            raise JournalError('JOURNAL_REVISION_BEHIND')
