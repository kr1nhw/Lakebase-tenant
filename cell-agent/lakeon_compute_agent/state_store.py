"""Unified SQLite WAL state store (`cell_state.sqlite`) for shared compute cells.

Consolidates `Catalog`, `AgentJournal`, and `ProvisionalPool` into a single embedded
SQLite WAL file with persistent connections (1 mutex-guarded writer + thread-local
query-only MVCC snapshot readers) and a per-slot `cell_slots` state machine governing
OS network namespaces and cgroups without in-memory `_in_flight_namespaces` locks.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time

from .journal import JournalError, LIVE_STATES
from .model import AllocationSpec, ComputeIdentity, HostIdentity, canonical, digest, identifier
from .protocol import ProtocolError

SLOT_STATES = (
    'FREE',
    'PROV_PROVISIONING',
    'PROV_IDLE',
    'PROV_CLAIMING',
    'PROV_RECYCLING',
    'PREPARING',
    'PREPARED',
    'ACTIVE',
    'RESIDENT_IDLE',
    'HIBERNATED',
    'SUSPENDED',
    'STOPPING',
)

CATALOG_STATES = ('PREPARING', 'PREPARED', 'STOPPED')
JOURNAL_STATES = ('STARTING', 'REVOKED', 'STOPPED', 'HIBERNATED', 'SUSPENDED')


class CellStateStore:
    """Single-file SQLite WAL store governing slots, fencing allocations, and OS resources."""

    @staticmethod
    def _safe_parent(path: Path):
        parent = path.parent
        try:
            info = parent.lstat()
        except OSError as error:
            raise JournalError('JOURNAL_UNSAFE_PATH') from error
        if (not path.is_absolute() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise JournalError('JOURNAL_UNSAFE_PATH')

    @staticmethod
    def sync_directory(path: Path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def initialize(cls, path, host: HostIdentity):
        """Idempotently enroll `cell_state.sqlite` and pre-seed `0..max_slots-1` rows."""
        if not isinstance(host, HostIdentity):
            raise ValueError('Host identity required')
        path = Path(path)
        cls._safe_parent(path)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            store = cls(path, host)
            store.close()
            return
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            with closing(sqlite3.connect(path, isolation_level=None)) as conn:
                conn.execute('PRAGMA journal_mode=WAL')
                conn.execute('PRAGMA synchronous=NORMAL')
                conn.executescript(f'''
                    BEGIN IMMEDIATE;
                    CREATE TABLE host_metadata (
                        id INTEGER PRIMARY KEY CHECK(id=1),
                        host_json TEXT NOT NULL,
                        catalog_revision INTEGER NOT NULL CHECK(catalog_revision>=0),
                        journal_revision INTEGER NOT NULL CHECK(journal_revision>=0),
                        quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1))
                    );
                    CREATE TABLE cell_slots (
                        slot INTEGER PRIMARY KEY CHECK(slot>=0),
                        state TEXT NOT NULL CHECK(state IN {SLOT_STATES!r}),
                        slot_epoch INTEGER NOT NULL DEFAULT 0 CHECK(slot_epoch>=0),
                        prov_id TEXT,
                        prov_incarnation TEXT,
                        runtime_digest TEXT,
                        net_key TEXT,
                        prov_ns TEXT,
                        target_ns TEXT,
                        pid INTEGER,
                        allocation_id TEXT,
                        request_hash TEXT,
                        descriptor_json TEXT,
                        created_at_ms INTEGER,
                        claiming_since_ms INTEGER,
                        last_active_ms INTEGER,
                        s2_since_ms INTEGER
                    );
                    CREATE UNIQUE INDEX idx_cell_slots_alloc
                        ON cell_slots(allocation_id) WHERE allocation_id IS NOT NULL;
                    CREATE UNIQUE INDEX idx_cell_slots_prov
                        ON cell_slots(prov_id) WHERE prov_id IS NOT NULL;
                    CREATE INDEX idx_cell_slots_state_fifo
                        ON cell_slots(state, created_at_ms, slot);

                    CREATE TABLE allocations (
                        id TEXT PRIMARY KEY,
                        slot INTEGER,
                        request_hash TEXT,
                        descriptor_json TEXT,
                        catalog_state TEXT CHECK(catalog_state IS NULL OR catalog_state IN {CATALOG_STATES!r}),
                        identity_json TEXT,
                        spec_json TEXT,
                        request_digest TEXT,
                        owner_key TEXT,
                        journal_state TEXT CHECK(journal_state IS NULL OR journal_state IN {JOURNAL_STATES!r}),
                        journal_revision INTEGER,
                        evidence_digest TEXT,
                        runtime_digest TEXT,
                        CHECK(journal_state IS NULL
                              OR journal_state NOT IN ('STOPPED','HIBERNATED','SUSPENDED')
                              OR evidence_digest IS NOT NULL)
                    );
                    CREATE UNIQUE INDEX idx_alloc_live_owner
                        ON allocations(owner_key)
                        WHERE owner_key IS NOT NULL AND journal_state IS NOT NULL AND journal_state<>'STOPPED';
                    CREATE INDEX idx_alloc_catalog_live
                        ON allocations(id) WHERE catalog_state IS NOT NULL AND catalog_state<>'STOPPED';
                    CREATE INDEX idx_alloc_journal_live
                        ON allocations(id) WHERE journal_state IS NOT NULL AND journal_state<>'STOPPED';

                    CREATE TABLE cancellations (
                        allocation_id TEXT PRIMARY KEY,
                        allocation TEXT NOT NULL,
                        receipt TEXT NOT NULL
                    );
                ''')
                conn.execute(
                    'INSERT INTO host_metadata(id,host_json,catalog_revision,journal_revision,quarantined) '
                    'VALUES(1,?,0,0,0)',
                    (canonical(asdict(host)),),
                )
                conn.executemany(
                    "INSERT INTO cell_slots(slot,state,slot_epoch) VALUES(?,'FREE',0)",
                    [(slot,) for slot in range(host.max_slots)],
                )
                conn.execute('COMMIT')
            cls.sync_directory(path.parent)
        except (sqlite3.Error, OSError) as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error

    def __init__(self, path, host: HostIdentity):
        if not isinstance(host, HostIdentity):
            raise ValueError('Host identity required')
        self.path = Path(path)
        self.host = host
        self._safe_parent(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise JournalError('JOURNAL_UNSAFE_PATH')

        self._write_lock = threading.RLock()
        self._readers = threading.local()
        self._reader_conns: list[sqlite3.Connection] = []
        self._reader_list_lock = threading.Lock()
        self._closed = False
        try:
            self._writer = sqlite3.connect(
                self.path.as_uri() + '?mode=rw',
                uri=True,
                timeout=10.0,
                isolation_level=None,
                check_same_thread=False,
            )
            self._writer.row_factory = sqlite3.Row
            self._writer.execute('PRAGMA journal_mode=WAL')
            self._writer.execute('PRAGMA synchronous=NORMAL')
            self._writer.execute('PRAGMA wal_autocheckpoint=1000')
            self._writer.execute('PRAGMA mmap_size=67108864')
            self._writer.execute('PRAGMA temp_store=MEMORY')
            self._startup_verify()
        except sqlite3.Error as error:
            self.close()
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        except BaseException:
            self.close()
            raise

    def close(self):
        self._closed = True
        with self._reader_list_lock:
            readers = list(self._reader_conns)
            self._reader_conns.clear()
        for conn in readers:
            try:
                conn.close()
            except Exception:
                pass
        writer = getattr(self, '_writer', None)
        if writer is not None:
            with self._write_lock:
                try:
                    writer.close()
                except Exception:
                    pass
                self._writer = None

    def _get_reader(self) -> sqlite3.Connection:
        conn = getattr(self._readers, 'conn', None)
        if conn is not None:
            return conn
        self._safe_parent(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError as error:
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise JournalError('JOURNAL_UNSAFE_PATH')
        conn = sqlite3.connect(
            self.path.as_uri() + '?mode=rw',
            uri=True,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA query_only=ON')
        conn.execute('PRAGMA mmap_size=67108864')
        conn.execute('PRAGMA temp_store=MEMORY')
        with self._reader_list_lock:
            self._reader_conns.append(conn)
        self._readers.conn = conn
        return conn

    @contextmanager
    def write_tx(self):
        with self._write_lock:
            if self._writer is None:
                raise JournalError('JOURNAL_UNAVAILABLE')
            if self._writer.in_transaction:
                yield self._writer
                return
            self._writer_owner = threading.get_ident()
            try:
                self._writer.execute('BEGIN IMMEDIATE')
                yield self._writer
                self._writer.execute('COMMIT')
            except sqlite3.Error as error:
                if self._writer.in_transaction:
                    try:
                        self._writer.execute('ROLLBACK')
                    except sqlite3.Error:
                        pass
                raise JournalError('JOURNAL_UNAVAILABLE') from error
            except BaseException:
                if self._writer.in_transaction:
                    try:
                        self._writer.execute('ROLLBACK')
                    except sqlite3.Error:
                        pass
                raise
            finally:
                self._writer_owner = None

    @contextmanager
    def read_tx(self):
        if getattr(self, '_writer_owner', None) == threading.get_ident() and self._writer is not None and self._writer.in_transaction:
            yield self._writer
            return
        conn = self._get_reader()
        if conn.in_transaction:
            yield conn
            return
        try:
            conn.execute('BEGIN')
            yield conn
            conn.execute('COMMIT')
        except sqlite3.Error as error:
            if conn.in_transaction:
                try:
                    conn.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
            raise JournalError('JOURNAL_UNAVAILABLE') from error
        except BaseException:
            if conn.in_transaction:
                try:
                    conn.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
            raise

    # ------------------------------------------------- startup & validation
    def _check_identity(self, identity: ComputeIdentity):
        if not isinstance(identity, ComputeIdentity):
            raise ValueError('Compute identity required')
        if (identity.host_id, identity.boot_id, identity.agent_epoch) != (
                self.host.host_id, self.host.boot_id, self.host.agent_epoch):
            raise JournalError('HOST_IDENTITY_MISMATCH')

    def _validate_journal_row(self, row, current_revision: int):
        try:
            identity = ComputeIdentity(**json.loads(row['identity_json']))
            self._check_identity(identity)
            jstate = row['journal_state']
            if row['id'] != identity.allocation_id or jstate not in LIVE_STATES + ('STOPPED',):
                raise ValueError('Invalid allocation record')
            jrev = row['journal_revision']
            if type(jrev) is not int or not 1 <= jrev <= current_revision:
                raise ValueError('Invalid allocation revision')
            if jstate in ('STOPPED', 'HIBERNATED', 'SUSPENDED'):
                digest(row['evidence_digest'])
            elif row['evidence_digest'] is not None:
                raise ValueError('Premature stop evidence')
            if row['runtime_digest'] is not None:
                digest(row['runtime_digest'])
            if row['spec_json'] is None:
                if jstate == 'STARTING' or row['owner_key'] is not None or row['request_digest'] is not None:
                    raise ValueError('Incomplete allocation record')
            else:
                data = json.loads(row['spec_json'])
                if not isinstance(data, dict):
                    raise ValueError('Allocation specification must be an object')
                spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                if (spec.identity != identity or spec.owner_key != row['owner_key']
                        or spec.request_digest != row['request_digest']):
                    raise ValueError('Allocation specification mismatch')
        except (ValueError, TypeError, KeyError, JournalError) as error:
            if isinstance(error, JournalError) and error.code == 'HOST_IDENTITY_MISMATCH':
                raise
            raise JournalError('JOURNAL_UNAVAILABLE') from error

    def _startup_verify(self):
        with self.write_tx() as db:
            if [r[0] for r in db.execute('PRAGMA integrity_check')] != ['ok']:
                raise JournalError('JOURNAL_UNAVAILABLE')
            meta = db.execute(
                'SELECT host_json,catalog_revision,journal_revision FROM host_metadata WHERE id=1'
            ).fetchone()
            if meta is None:
                raise JournalError('JOURNAL_UNAVAILABLE')
            if meta['host_json'] != canonical(asdict(self.host)):
                raise JournalError('HOST_IDENTITY_MISMATCH')
            if (type(meta['catalog_revision']) is not int or meta['catalog_revision'] < 0
                    or type(meta['journal_revision']) is not int or meta['journal_revision'] < 0):
                raise JournalError('JOURNAL_UNAVAILABLE')

            self._evolve_cell_slots(db)

            existing_slots = {r[0] for r in db.execute('SELECT slot FROM cell_slots')}
            missing = [(s,) for s in range(self.host.max_slots) if s not in existing_slots]
            if missing:
                db.executemany(
                    "INSERT INTO cell_slots(slot,state,slot_epoch) VALUES(?,'FREE',0)",
                    missing,
                )

            jrev = meta['journal_revision']
            for row in db.execute('SELECT * FROM allocations WHERE journal_state IS NOT NULL'):
                self._validate_journal_row(row, jrev)
                # Reconcile second-commit drift if daemon died after journaling STOPPED.
                if row['journal_state'] == 'STOPPED' and row['catalog_state'] not in (None, 'STOPPED'):
                    if row['descriptor_json'] is not None:
                        desc_ident = json.loads(row['descriptor_json'])['allocation']['identity']
                        if desc_ident != json.loads(row['identity_json']):
                            raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
                    db.execute("UPDATE allocations SET catalog_state='STOPPED' WHERE id=?", (row['id'],))
                    db.execute('UPDATE host_metadata SET catalog_revision=catalog_revision+1 WHERE id=1')
                    self._clear_slot_for_allocation(db, row['id'])

    @staticmethod
    def _evolve_cell_slots(db: sqlite3.Connection):
        """Upgrade pre-P0.4 `cell_slots` tables in place to widen CHECK(state) for `RESIDENT_IDLE`."""
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='cell_slots'"
        ).fetchone()
        if row is None or row['sql'] is None:
            return
        sql = row['sql']
        if 'RESIDENT_IDLE' in sql and 'last_active_ms' in sql and 's2_since_ms' in sql:
            return
        cols = {info[1] for info in db.execute('PRAGMA table_info(cell_slots)')}
        last_active_expr = 'last_active_ms' if 'last_active_ms' in cols else 'NULL'
        s2_since_expr = 's2_since_ms' if 's2_since_ms' in cols else 'NULL'
        db.execute('DROP TABLE IF EXISTS cell_slots_evolving')
        db.execute(f'''
            CREATE TABLE cell_slots_evolving (
                slot INTEGER PRIMARY KEY CHECK(slot>=0),
                state TEXT NOT NULL CHECK(state IN {SLOT_STATES!r}),
                slot_epoch INTEGER NOT NULL DEFAULT 0 CHECK(slot_epoch>=0),
                prov_id TEXT,
                prov_incarnation TEXT,
                runtime_digest TEXT,
                net_key TEXT,
                prov_ns TEXT,
                target_ns TEXT,
                pid INTEGER,
                allocation_id TEXT,
                request_hash TEXT,
                descriptor_json TEXT,
                created_at_ms INTEGER,
                claiming_since_ms INTEGER,
                last_active_ms INTEGER,
                s2_since_ms INTEGER
            )
        ''')
        db.execute(f'''
            INSERT INTO cell_slots_evolving (
                slot, state, slot_epoch, prov_id, prov_incarnation, runtime_digest,
                net_key, prov_ns, target_ns, pid, allocation_id, request_hash,
                descriptor_json, created_at_ms, claiming_since_ms, last_active_ms, s2_since_ms
            )
            SELECT
                slot, state, slot_epoch, prov_id, prov_incarnation, runtime_digest,
                net_key, prov_ns, target_ns, pid, allocation_id, request_hash,
                descriptor_json, created_at_ms, claiming_since_ms,
                {last_active_expr}, {s2_since_expr}
            FROM cell_slots
        ''')
        if db.execute('SELECT count(*) FROM cell_slots').fetchone()[0] != \
                db.execute('SELECT count(*) FROM cell_slots_evolving').fetchone()[0]:
            raise JournalError('JOURNAL_UNAVAILABLE')
        db.execute('DROP INDEX IF EXISTS idx_cell_slots_alloc')
        db.execute('DROP INDEX IF EXISTS idx_cell_slots_prov')
        db.execute('DROP INDEX IF EXISTS idx_cell_slots_state_fifo')
        db.execute('DROP TABLE cell_slots')
        db.execute('ALTER TABLE cell_slots_evolving RENAME TO cell_slots')
        db.execute('CREATE UNIQUE INDEX idx_cell_slots_alloc ON cell_slots(allocation_id) WHERE allocation_id IS NOT NULL')
        db.execute('CREATE UNIQUE INDEX idx_cell_slots_prov ON cell_slots(prov_id) WHERE prov_id IS NOT NULL')
        db.execute('CREATE INDEX idx_cell_slots_state_fifo ON cell_slots(state, created_at_ms, slot)')

    @staticmethod
    def _clear_slot_for_allocation(db: sqlite3.Connection, allocation_id: str):
        db.execute(
            """
            UPDATE cell_slots
               SET state='FREE',
                   slot_epoch=slot_epoch+1,
                   prov_id=NULL,
                   prov_incarnation=NULL,
                   runtime_digest=NULL,
                   net_key=NULL,
                   prov_ns=NULL,
                   target_ns=NULL,
                   pid=NULL,
                   allocation_id=NULL,
                   request_hash=NULL,
                   descriptor_json=NULL,
                   created_at_ms=NULL,
                   claiming_since_ms=NULL,
                   last_active_ms=NULL,
                   s2_since_ms=NULL
             WHERE allocation_id=?
            """,
            (allocation_id,),
        )

    @staticmethod
    def _next_catalog_revision(db: sqlite3.Connection) -> int:
        db.execute('UPDATE host_metadata SET catalog_revision=catalog_revision+1 WHERE id=1')
        return int(db.execute('SELECT catalog_revision FROM host_metadata WHERE id=1').fetchone()[0])

    @staticmethod
    def _next_journal_revision(db: sqlite3.Connection) -> int:
        db.execute('UPDATE host_metadata SET journal_revision=journal_revision+1 WHERE id=1')
        return int(db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()[0])

    @staticmethod
    def _journal_result(row) -> dict | None:
        if row is None or row['journal_state'] is None:
            return None
        return dict(
            identity=json.loads(row['identity_json']),
            state=row['journal_state'],
            revision=row['journal_revision'],
            evidence_digest=row['evidence_digest'],
            runtime_digest=row['runtime_digest'],
        )

    # --------------------------------------------------------- Catalog API
    def catalog_get(self, allocation_id: str) -> dict:
        with self.read_tx() as db:
            row = db.execute(
                'SELECT descriptor_json,catalog_state FROM allocations WHERE id=? AND catalog_state IS NOT NULL',
                (allocation_id,),
            ).fetchone()
            if row is None:
                raise ProtocolError('ALLOCATION_NOT_PREPARED', 404)
            return dict(json.loads(row['descriptor_json']), state=row['catalog_state'])

    def catalog_cancel_missing(self, allocation: dict, authorize) -> dict | None:
        allocation_id = allocation['identity']['allocation_id']
        encoded = canonical(allocation)
        with self.write_tx() as db:
            authorize()
            prepared = db.execute(
                'SELECT descriptor_json FROM allocations WHERE id=? AND catalog_state IS NOT NULL',
                (allocation_id,),
            ).fetchone()
            if prepared is not None:
                saved = json.loads(prepared['descriptor_json'])['allocation']
                if {k: v for k, v in saved.items() if k != 'spec_digest'} != allocation:
                    raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                return None
            previous = db.execute(
                'SELECT allocation,receipt FROM cancellations WHERE allocation_id=?',
                (allocation_id,),
            ).fetchone()
            if previous is not None:
                if previous['allocation'] != encoded:
                    raise ProtocolError('CANCELLATION_IDENTITY_CONFLICT')
                return json.loads(previous['receipt'])
            revision = self._next_catalog_revision(db)
            evidence = hashlib.sha256(canonical(['never-prepared', allocation, revision]).encode()).hexdigest()
            receipt = dict(
                identity=allocation['identity'],
                state='STOPPED',
                revision=revision,
                evidence_digest=evidence,
            )
            db.execute(
                'INSERT INTO cancellations(allocation_id,allocation,receipt) VALUES(?,?,?)',
                (allocation_id, encoded, canonical(receipt)),
            )
            return receipt

    def catalog_reserve(self, allocation_id: str, request_hash: str, max_slots: int,
                        build, held_slots=(), target_ns_fn=None) -> dict:
        excluded = set(held_slots or ())
        with self.write_tx() as db:
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?', (allocation_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED')
            existing = db.execute(
                'SELECT request_hash,descriptor_json,catalog_state,journal_state FROM allocations WHERE id=?',
                (allocation_id,),
            ).fetchone()
            if existing is not None:
                if existing['journal_state'] in ('REVOKED', 'STOPPED'):
                    raise ProtocolError('ALLOCATION_REVOKED')
                if existing['catalog_state'] is not None:
                    if existing['request_hash'] != request_hash:
                        raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                    if existing['catalog_state'] == 'STOPPED':
                        raise ProtocolError('ALLOCATION_REVOKED')
                    return dict(json.loads(existing['descriptor_json']), state=existing['catalog_state'])

            slot = None
            for row in db.execute(
                "SELECT slot FROM cell_slots WHERE state='FREE' AND slot<? ORDER BY RANDOM()",
                (max_slots,),
            ):
                candidate = int(row['slot'])
                if candidate not in excluded:
                    slot = candidate
                    break
            if slot is None:
                raise ProtocolError('HOST_CAPACITY_EXHAUSTED')

            descriptor = build(slot)
            encoded_desc = canonical(descriptor)
            target_ns = target_ns_fn(slot, descriptor) if callable(target_ns_fn) else None
            db.execute(
                """
                UPDATE cell_slots
                   SET state='PREPARING',
                       slot_epoch=slot_epoch+1,
                       allocation_id=?,
                       request_hash=?,
                       descriptor_json=?,
                       target_ns=?,
                       runtime_digest=?
                 WHERE slot=? AND state='FREE'
                """,
                (allocation_id, request_hash, encoded_desc, target_ns,
                 descriptor.get('runtime_digest'), slot),
            )
            if existing is None:
                db.execute(
                    """
                    INSERT INTO allocations(id,slot,request_hash,descriptor_json,catalog_state)
                    VALUES(?,?,?,?,'PREPARING')
                    """,
                    (allocation_id, slot, request_hash, encoded_desc),
                )
            else:
                db.execute(
                    """
                    UPDATE allocations
                       SET slot=?,request_hash=?,descriptor_json=?,catalog_state='PREPARING'
                     WHERE id=?
                    """,
                    (slot, request_hash, encoded_desc, allocation_id),
                )
            self._next_catalog_revision(db)
            return dict(descriptor, state='PREPARING')

    def catalog_used_slots(self) -> set[int]:
        with self.read_tx() as db:
            return {
                int(row['slot'])
                for row in db.execute(
                    "SELECT slot FROM allocations INDEXED BY idx_alloc_catalog_live "
                    "WHERE catalog_state IS NOT NULL AND catalog_state<>'STOPPED' AND slot IS NOT NULL"
                )
            }

    def catalog_reserve_at_slot(self, allocation_id: str, request_hash: str,
                                slot: int, build, target_ns: str | None = None) -> dict:
        with self.write_tx() as db:
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?', (allocation_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED')
            existing = db.execute(
                'SELECT request_hash,descriptor_json,catalog_state,journal_state FROM allocations WHERE id=?',
                (allocation_id,),
            ).fetchone()
            if existing is not None:
                if existing['journal_state'] in ('REVOKED', 'STOPPED') and existing['catalog_state'] is None:
                    raise ProtocolError('ALLOCATION_REVOKED')
                if existing['catalog_state'] is not None:
                    if existing['request_hash'] != request_hash:
                        raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                    if existing['catalog_state'] == 'STOPPED':
                        raise ProtocolError('ALLOCATION_REVOKED')
                    return dict(json.loads(existing['descriptor_json']), state=existing['catalog_state'])

            slot_row = db.execute('SELECT state,allocation_id FROM cell_slots WHERE slot=?', (slot,)).fetchone()
            if slot_row is None:
                raise ProtocolError('HOST_CAPACITY_EXHAUSTED')
            if slot_row['state'] not in ('FREE', 'PROV_CLAIMING') or (
                slot_row['allocation_id'] not in (None, allocation_id)
            ):
                raise ProtocolError('HOST_CAPACITY_EXHAUSTED')

            descriptor = build(slot)
            encoded_desc = canonical(descriptor)
            db.execute(
                """
                UPDATE cell_slots
                   SET state='PREPARED',
                       slot_epoch=slot_epoch+1,
                       prov_id=NULL,
                       prov_incarnation=NULL,
                       allocation_id=?,
                       request_hash=?,
                       descriptor_json=?,
                       target_ns=COALESCE(?, target_ns),
                       claiming_since_ms=NULL
                 WHERE slot=?
                """,
                (allocation_id, request_hash, encoded_desc, target_ns, slot),
            )
            if existing is None:
                db.execute(
                    """
                    INSERT INTO allocations(id,slot,request_hash,descriptor_json,catalog_state)
                    VALUES(?,?,?,?,'PREPARED')
                    """,
                    (allocation_id, slot, request_hash, encoded_desc),
                )
            else:
                db.execute(
                    """
                    UPDATE allocations
                       SET slot=?,request_hash=?,descriptor_json=?,catalog_state='PREPARED'
                     WHERE id=?
                    """,
                    (slot, request_hash, encoded_desc, allocation_id),
                )
            self._next_catalog_revision(db)
            return dict(descriptor, state='PREPARED')

    def catalog_transition(self, allocation_id: str, state: str):
        if state not in ('PREPARED', 'STOPPED'):
            raise ValueError('Invalid catalog state')
        with self.write_tx() as db:
            changed = db.execute(
                'UPDATE allocations SET catalog_state=? WHERE id=? AND catalog_state IS NOT NULL AND catalog_state<>?',
                (state, allocation_id, state),
            ).rowcount
            if changed:
                self._next_catalog_revision(db)
                if state == 'PREPARED':
                    db.execute(
                        "UPDATE cell_slots SET state='PREPARED', slot_epoch=slot_epoch+1 "
                        "WHERE allocation_id=? AND state='PREPARING'",
                        (allocation_id,),
                    )
                else:
                    self._clear_slot_for_allocation(db, allocation_id)

    def catalog_inventory(self) -> dict:
        with self.read_tx() as db:
            rev = int(db.execute('SELECT catalog_revision FROM host_metadata WHERE id=1').fetchone()[0])
            rows = db.execute(
                "SELECT descriptor_json,catalog_state FROM allocations INDEXED BY idx_alloc_catalog_live "
                "WHERE catalog_state IS NOT NULL AND catalog_state<>'STOPPED' ORDER BY id"
            ).fetchall()
            return dict(
                revision=rev,
                allocations=[
                    dict(identity=json.loads(r['descriptor_json'])['allocation']['identity'], state=r['catalog_state'])
                    for r in rows
                ],
            )

    def catalog_live_descriptors(self) -> dict:
        with self.read_tx() as db:
            rev = int(db.execute('SELECT catalog_revision FROM host_metadata WHERE id=1').fetchone()[0])
            rows = db.execute(
                "SELECT id,descriptor_json,catalog_state FROM allocations INDEXED BY idx_alloc_catalog_live "
                "WHERE catalog_state IS NOT NULL AND catalog_state<>'STOPPED' ORDER BY id"
            ).fetchall()
            descriptors = {}
            allocations = []
            for r in rows:
                desc = dict(json.loads(r['descriptor_json']), state=r['catalog_state'])
                descriptors[r['id']] = desc
                allocations.append(dict(identity=desc['allocation']['identity'], state=r['catalog_state']))
            return dict(revision=rev, allocations=allocations, descriptors=descriptors)

    # --------------------------------------------------------- Journal API
    def journal_claim(self, spec: AllocationSpec, runtime_digest: str | None = None) -> dict:
        if not isinstance(spec, AllocationSpec):
            raise ValueError('Allocation specification required')
        if runtime_digest is not None:
            digest(runtime_digest)
        self._check_identity(spec.identity)
        if (spec.compute_class, spec.policy_version) != (self.host.compute_class, self.host.policy_version):
            raise JournalError('HOST_POLICY_MISMATCH')
        alloc_id = spec.identity.allocation_id
        with self.write_tx() as db:
            meta = db.execute('SELECT journal_revision,quarantined FROM host_metadata WHERE id=1').fetchone()
            if meta['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            row = db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone()
            if row is not None and row['journal_state'] is not None:
                self._validate_journal_row(row, meta['journal_revision'])
                jstate = row['journal_state']
                if jstate in ('REVOKED', 'STOPPED'):
                    raise JournalError('ALLOCATION_REVOKED')
                if jstate in ('HIBERNATED', 'SUSPENDED'):
                    if row['owner_key'] != spec.owner_key:
                        raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
                    revision = self._next_journal_revision(db)
                    db.execute(
                        """
                        UPDATE allocations
                           SET journal_state='STARTING',
                               journal_revision=?,
                               spec_json=?,
                               request_digest=?,
                               evidence_digest=NULL,
                               runtime_digest=COALESCE(?, runtime_digest)
                         WHERE id=?
                        """,
                        (revision, canonical(asdict(spec)), spec.request_digest, runtime_digest, alloc_id),
                    )
                    now_ms = int(time.time() * 1000)
                    db.execute(
                        "UPDATE cell_slots SET state='ACTIVE', slot_epoch=slot_epoch+1, "
                        "last_active_ms=?, s2_since_ms=NULL WHERE allocation_id=?",
                        (now_ms, alloc_id),
                    )
                    return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())
                if row['request_digest'] != spec.request_digest:
                    raise JournalError('ALLOCATION_REQUEST_CONFLICT')
                return self._journal_result(row)

            if db.execute(
                "SELECT 1 FROM allocations INDEXED BY idx_alloc_live_owner "
                "WHERE owner_key=? AND journal_state IS NOT NULL AND journal_state<>'STOPPED'",
                (spec.owner_key,),
            ).fetchone():
                raise JournalError('OWNER_ALREADY_ALLOCATED')
            used = db.execute(
                "SELECT count(*) FROM allocations INDEXED BY idx_alloc_journal_live "
                "WHERE journal_state IS NOT NULL AND spec_json IS NOT NULL AND journal_state<>'STOPPED'"
            ).fetchone()[0]
            if used >= self.host.max_slots:
                raise JournalError('HOST_CAPACITY_UNAVAILABLE')
            revision = self._next_journal_revision(db)
            ident_json = canonical(asdict(spec.identity))
            spec_json = canonical(asdict(spec))
            if row is None:
                db.execute(
                    """
                    INSERT INTO allocations(
                        id,identity_json,spec_json,request_digest,owner_key,
                        journal_state,journal_revision,evidence_digest,runtime_digest
                    ) VALUES(?,?,?,?,?,'STARTING',?,NULL,?)
                    """,
                    (alloc_id, ident_json, spec_json, spec.request_digest, spec.owner_key, revision, runtime_digest),
                )
            else:
                db.execute(
                    """
                    UPDATE allocations
                       SET identity_json=?,spec_json=?,request_digest=?,owner_key=?,
                           journal_state='STARTING',journal_revision=?,evidence_digest=NULL,runtime_digest=?
                     WHERE id=?
                    """,
                    (ident_json, spec_json, spec.request_digest, spec.owner_key, revision, runtime_digest, alloc_id),
                )
            now_ms = int(time.time() * 1000)
            db.execute(
                "UPDATE cell_slots SET state='ACTIVE', slot_epoch=slot_epoch+1, "
                "runtime_digest=COALESCE(?, runtime_digest), last_active_ms=?, s2_since_ms=NULL "
                "WHERE allocation_id=?",
                (runtime_digest, now_ms, alloc_id),
            )
            return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())

    def journal_revoke(self, identity: ComputeIdentity) -> dict:
        self._check_identity(identity)
        alloc_id = identity.allocation_id
        ident_json = canonical(asdict(identity))
        with self.write_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            row = db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone()
            if row is not None and row['journal_state'] is not None:
                self._validate_journal_row(row, meta['journal_revision'])
                if row['identity_json'] != ident_json:
                    raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
                if row['journal_state'] in ('REVOKED', 'STOPPED'):
                    db.execute(
                        "UPDATE cell_slots SET state='STOPPING', slot_epoch=slot_epoch+1 "
                        "WHERE allocation_id=? AND state IN ('PREPARING','PREPARED','ACTIVE','RESIDENT_IDLE','HIBERNATED','SUSPENDED')",
                        (alloc_id,),
                    )
                    return self._journal_result(row)
                revision = self._next_journal_revision(db)
                db.execute(
                    "UPDATE allocations SET journal_state='REVOKED',journal_revision=?,evidence_digest=NULL WHERE id=?",
                    (revision, alloc_id),
                )
            elif row is not None:
                revision = self._next_journal_revision(db)
                db.execute(
                    "UPDATE allocations SET identity_json=?,journal_state='REVOKED',"
                    "journal_revision=?,evidence_digest=NULL WHERE id=?",
                    (ident_json, revision, alloc_id),
                )
            else:
                revision = self._next_journal_revision(db)
                db.execute(
                    "INSERT INTO allocations(id,identity_json,journal_state,journal_revision) "
                    "VALUES(?,?,'REVOKED',?)",
                    (alloc_id, ident_json, revision),
                )
            db.execute(
                "UPDATE cell_slots SET state='STOPPING', slot_epoch=slot_epoch+1 "
                "WHERE allocation_id=? AND state IN ('PREPARING','PREPARED','ACTIVE','RESIDENT_IDLE','HIBERNATED','SUSPENDED')",
                (alloc_id,),
            )
            return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())

    def journal_park(self, identity: ComputeIdentity, evidence_digest: str, state: str = 'HIBERNATED') -> dict:
        if state not in ('HIBERNATED', 'SUSPENDED'):
            raise ValueError('Invalid park state')
        self._check_identity(identity)
        digest(evidence_digest)
        alloc_id = identity.allocation_id
        ident_json = canonical(asdict(identity))
        with self.write_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            row = db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone()
            if row is None or row['journal_state'] is None:
                raise JournalError('ALLOCATION_NOT_OBSERVED')
            self._validate_journal_row(row, meta['journal_revision'])
            if row['identity_json'] != ident_json:
                raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
            if row['journal_state'] == state:
                if row['evidence_digest'] != evidence_digest:
                    raise JournalError('PARK_EVIDENCE_CONFLICT')
                return self._journal_result(row)
            allowed = {'STARTING': ('HIBERNATED', 'SUSPENDED'), 'HIBERNATED': ('SUSPENDED',)}
            if state not in allowed.get(row['journal_state'], ()):
                raise JournalError('PARK_TRANSITION_INVALID')
            revision = self._next_journal_revision(db)
            db.execute(
                'UPDATE allocations SET journal_state=?,journal_revision=?,evidence_digest=? WHERE id=?',
                (state, revision, evidence_digest, alloc_id),
            )
            db.execute(
                'UPDATE cell_slots SET state=?, slot_epoch=slot_epoch+1, s2_since_ms=NULL WHERE allocation_id=?',
                (state, alloc_id),
            )
            return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())

    def journal_complete_stop(self, identity: ComputeIdentity, evidence_digest: str) -> dict:
        self._check_identity(identity)
        digest(evidence_digest)
        alloc_id = identity.allocation_id
        ident_json = canonical(asdict(identity))
        with self.write_tx() as db:
            return self._complete_stop_in_tx(db, alloc_id, ident_json, evidence_digest, also_catalog=False)

    def commit_stop_atomic(self, identity: ComputeIdentity, evidence_digest: str) -> dict:
        """Atomically complete journal STOP, catalog STOPPED, and free the physical `cell_slots` row."""
        self._check_identity(identity)
        digest(evidence_digest)
        alloc_id = identity.allocation_id
        ident_json = canonical(asdict(identity))
        with self.write_tx() as db:
            return self._complete_stop_in_tx(db, alloc_id, ident_json, evidence_digest, also_catalog=True)

    def _complete_stop_in_tx(self, db: sqlite3.Connection, alloc_id: str,
                             ident_json: str, evidence_digest: str, also_catalog: bool) -> dict:
        meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
        row = db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone()
        if row is None or row['journal_state'] is None:
            raise JournalError('STOP_NOT_REQUESTED')
        self._validate_journal_row(row, meta['journal_revision'])
        if row['identity_json'] != ident_json:
            raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
        if row['journal_state'] == 'STOPPED':
            if row['evidence_digest'] != evidence_digest:
                raise JournalError('STOP_EVIDENCE_CONFLICT')
            if also_catalog and row['catalog_state'] not in (None, 'STOPPED'):
                db.execute("UPDATE allocations SET catalog_state='STOPPED' WHERE id=?", (alloc_id,))
                self._next_catalog_revision(db)
            self._clear_slot_for_allocation(db, alloc_id)
            return self._journal_result(row)
        if row['journal_state'] != 'REVOKED':
            raise JournalError('STOP_NOT_REQUESTED')
        revision = self._next_journal_revision(db)
        if also_catalog and row['catalog_state'] not in (None, 'STOPPED'):
            db.execute(
                "UPDATE allocations SET journal_state='STOPPED',journal_revision=?,evidence_digest=?,"
                "catalog_state='STOPPED' WHERE id=?",
                (revision, evidence_digest, alloc_id),
            )
            self._next_catalog_revision(db)
        else:
            db.execute(
                "UPDATE allocations SET journal_state='STOPPED',journal_revision=?,evidence_digest=? WHERE id=?",
                (revision, evidence_digest, alloc_id),
            )
        self._clear_slot_for_allocation(db, alloc_id)
        return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())

    def begin_stop_slot(self, allocation_id: str, target_ns: str | None = None):
        """Fence physical slot in `STOPPING` state before OS cgroup/netns teardown."""
        with self.write_tx() as db:
            db.execute(
                """
                UPDATE cell_slots
                   SET state='STOPPING',
                       slot_epoch=slot_epoch+1,
                       target_ns=COALESCE(?, target_ns)
                 WHERE allocation_id=? AND state<>'FREE'
                """,
                (target_ns, allocation_id),
            )

    def journal_record_runtime(self, identity: ComputeIdentity, runtime_digest: str) -> dict:
        self._check_identity(identity)
        digest(runtime_digest)
        alloc_id = identity.allocation_id
        ident_json = canonical(asdict(identity))
        with self.write_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            row = db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone()
            if row is None or row['journal_state'] is None:
                raise JournalError('ALLOCATION_NOT_OBSERVED')
            self._validate_journal_row(row, meta['journal_revision'])
            if row['identity_json'] != ident_json:
                raise JournalError('ALLOCATION_IDENTITY_MISMATCH')
            if row['journal_state'] in ('STOPPED', 'REVOKED'):
                raise JournalError('ALLOCATION_REVOKED')
            if row['runtime_digest'] == runtime_digest:
                return self._journal_result(row)
            revision = self._next_journal_revision(db)
            db.execute(
                'UPDATE allocations SET runtime_digest=?,journal_revision=? WHERE id=?',
                (runtime_digest, revision, alloc_id),
            )
            db.execute(
                'UPDATE cell_slots SET runtime_digest=? WHERE allocation_id=?',
                (runtime_digest, alloc_id),
            )
            return self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())

    def journal_inspect(self, allocation_id: str) -> dict | None:
        identifier(allocation_id)
        with self.read_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            row = db.execute('SELECT * FROM allocations WHERE id=?', (allocation_id,)).fetchone()
            if row is None or row['journal_state'] is None:
                return None
            self._validate_journal_row(row, meta['journal_revision'])
            return self._journal_result(row)

    def journal_inspect_record(self, allocation_id: str) -> dict | None:
        identifier(allocation_id)
        with self.read_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            row = db.execute('SELECT * FROM allocations WHERE id=?', (allocation_id,)).fetchone()
            if row is None or row['journal_state'] is None:
                return None
            self._validate_journal_row(row, meta['journal_revision'])
            record = self._journal_result(row)
            spec = None
            if row['spec_json'] is not None:
                data = json.loads(row['spec_json'])
                spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
            record['allocation'] = spec
            return record

    def journal_live_snapshot(self) -> dict:
        with self.read_tx() as db:
            meta = db.execute('SELECT journal_revision,quarantined FROM host_metadata WHERE id=1').fetchone()
            if meta['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            rows = db.execute(
                "SELECT * FROM allocations INDEXED BY idx_alloc_journal_live "
                "WHERE journal_state IS NOT NULL AND journal_state<>'STOPPED' ORDER BY id LIMIT ?",
                (self.host.max_slots + 1,),
            ).fetchall()
            if len(rows) > self.host.max_slots:
                raise JournalError('JOURNAL_LIVE_CAPACITY_INVALID')
            result = []
            for row in rows:
                self._validate_journal_row(row, meta['journal_revision'])
                record = self._journal_result(row)
                spec = None
                if row['spec_json'] is not None:
                    data = json.loads(row['spec_json'])
                    spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                record['allocation'] = spec
                result.append(record)
            return dict(revision=meta['journal_revision'], allocations=result)

    def journal_records(self) -> list[dict]:
        with self.read_tx() as db:
            meta = db.execute('SELECT journal_revision FROM host_metadata WHERE id=1').fetchone()
            result = []
            for row in db.execute('SELECT * FROM allocations WHERE journal_state IS NOT NULL ORDER BY id'):
                self._validate_journal_row(row, meta['journal_revision'])
                record = self._journal_result(row)
                spec = None
                if row['spec_json'] is not None:
                    data = json.loads(row['spec_json'])
                    spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                record['allocation'] = spec
                result.append(record)
            return result

    def journal_assert_revision_at_least(self, expected: int):
        if type(expected) is not int or expected < 0:
            raise ValueError('Invalid expected revision')
        with self.write_tx() as db:
            meta = db.execute('SELECT journal_revision,quarantined FROM host_metadata WHERE id=1').fetchone()
            if meta['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            behind = meta['journal_revision'] < expected
            if behind:
                db.execute('UPDATE host_metadata SET quarantined=1 WHERE id=1')
        if behind:
            raise JournalError('JOURNAL_REVISION_BEHIND')

    # ------------------------ Provisional Pool & Two-Phase Fast-Start API
    @staticmethod
    def _prov_row_dict(row) -> dict:
        return dict(
            prov_id=row['prov_id'],
            slot=int(row['slot']),
            slot_epoch=int(row['slot_epoch']),
            incarnation=row['prov_incarnation'],
            runtime_digest=row['runtime_digest'] or '',
            state=row['state'],
            created_at_ms=row['created_at_ms'],
            claiming_since_ms=row['claiming_since_ms'],
            claimed_by=row['allocation_id'],
            pid=row['pid'],
            net_key=row['net_key'],
            prov_ns=row['prov_ns'],
            target_ns=row['target_ns'],
        )

    def prov_reserve_free_slot(self, prov_id: str, incarnation: str, runtime_digest: str,
                               net_key_fn, prov_ns_fn, created_at_ms: int) -> dict | None:
        with self.write_tx() as db:
            row = db.execute(
                "SELECT slot,slot_epoch FROM cell_slots WHERE state='FREE' AND slot<? ORDER BY RANDOM() LIMIT 1",
                (self.host.max_slots,),
            ).fetchone()
            if row is None:
                return None
            slot = int(row['slot'])
            new_epoch = int(row['slot_epoch']) + 1
            net_key = net_key_fn(slot)
            prov_ns = prov_ns_fn(slot, net_key)
            updated = db.execute(
                """
                UPDATE cell_slots
                   SET state='PROV_PROVISIONING',
                       slot_epoch=?,
                       prov_id=?,
                       prov_incarnation=?,
                       runtime_digest=?,
                       net_key=?,
                       prov_ns=?,
                       target_ns=NULL,
                       pid=NULL,
                       allocation_id=NULL,
                       request_hash=NULL,
                       descriptor_json=NULL,
                       created_at_ms=?,
                       claiming_since_ms=NULL
                 WHERE slot=? AND slot_epoch=? AND state='FREE'
                """,
                (new_epoch, prov_id, incarnation, runtime_digest, net_key, prov_ns,
                 created_at_ms, slot, row['slot_epoch']),
            ).rowcount
            if not updated:
                return None
            return dict(
                prov_id=prov_id,
                slot=slot,
                slot_epoch=new_epoch,
                incarnation=incarnation,
                runtime_digest=runtime_digest,
                net_key=net_key,
                prov_ns=prov_ns,
                created_at_ms=created_at_ms,
            )

    def prov_mark_idle(self, prov_id: str, pid: int) -> bool:
        with self.write_tx() as db:
            return db.execute(
                "UPDATE cell_slots SET state='PROV_IDLE', slot_epoch=slot_epoch+1, pid=? "
                "WHERE prov_id=? AND state='PROV_PROVISIONING'",
                (pid, prov_id),
            ).rowcount > 0

    def prov_claim(self, allocation_id: str, target_digest: str | None,
                   now_ms: int, owner_key: str | None = None,
                   target_ns_fn=None) -> dict | None:
        """Micro-Tx 1 of `start_fast`: pop random `PROV_IDLE` slot & fence `target_ns` in `cell_slots`."""
        with self.write_tx() as db:
            meta = db.execute('SELECT quarantined FROM host_metadata WHERE id=1').fetchone()
            if meta['quarantined']:
                raise ProtocolError('JOURNAL_QUARANTINED', 409)
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?', (allocation_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED', 409)
            existing = db.execute(
                'SELECT catalog_state,journal_state FROM allocations WHERE id=?',
                (allocation_id,),
            ).fetchone()
            if existing is not None:
                if existing['journal_state'] in ('REVOKED', 'STOPPED') or existing['catalog_state'] == 'STOPPED':
                    raise ProtocolError('ALLOCATION_REVOKED', 409)
                if existing['journal_state'] is not None or existing['catalog_state'] is not None:
                    raise ProtocolError('NO_PROVISIONAL_SLOT', 409)
            if owner_key is not None and db.execute(
                "SELECT 1 FROM allocations INDEXED BY idx_alloc_live_owner "
                "WHERE owner_key=? AND journal_state IS NOT NULL AND journal_state<>'STOPPED'",
                (owner_key,),
            ).fetchone():
                raise ProtocolError('OWNER_ALREADY_ALLOCATED', 409)

            if target_digest:
                row = db.execute(
                    "SELECT * FROM cell_slots INDEXED BY idx_cell_slots_state_fifo "
                    "WHERE state='PROV_IDLE' AND runtime_digest=? ORDER BY RANDOM() LIMIT 1",
                    (target_digest,),
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT * FROM cell_slots INDEXED BY idx_cell_slots_state_fifo "
                    "WHERE state='PROV_IDLE' ORDER BY RANDOM() LIMIT 1"
                ).fetchone()
            if row is None:
                return None

            slot = int(row['slot'])
            new_epoch = int(row['slot_epoch']) + 1
            target_ns = target_ns_fn(slot, row['net_key']) if callable(target_ns_fn) else None
            updated = db.execute(
                """
                UPDATE cell_slots
                   SET state='PROV_CLAIMING',
                       slot_epoch=?,
                       claiming_since_ms=?,
                       allocation_id=?,
                       target_ns=?
                 WHERE slot=? AND slot_epoch=? AND state='PROV_IDLE'
                """,
                (new_epoch, now_ms, allocation_id, target_ns, slot, row['slot_epoch']),
            ).rowcount
            if not updated:
                return None
            record = self._prov_row_dict(row)
            record['state'] = 'PROV_CLAIMING'
            record['slot_epoch'] = new_epoch
            record['claiming_since_ms'] = now_ms
            record['claimed_by'] = allocation_id
            record['target_ns'] = target_ns
            return record

    def commit_fast_start(self, spec: AllocationSpec, request_hash: str, slot: int,
                          expected_epoch: int, prov_id: str, descriptor: dict,
                          target_ns: str | None, runtime_digest: str | None = None,
                          peer_check=None) -> tuple[dict, dict]:
        """Micro-Tx 2 of `start_fast`: atomically commit Catalog + Journal + `cell_slots` in 1 WAL write."""
        if not isinstance(spec, AllocationSpec):
            raise ValueError('Allocation specification required')
        if runtime_digest is not None:
            digest(runtime_digest)
        self._check_identity(spec.identity)
        if (spec.compute_class, spec.policy_version) != (self.host.compute_class, self.host.policy_version):
            raise JournalError('HOST_POLICY_MISMATCH')
        alloc_id = spec.identity.allocation_id
        encoded_desc = canonical(descriptor)
        ident_json = canonical(asdict(spec.identity))
        spec_json = canonical(asdict(spec))

        with self.write_tx() as db:
            if callable(peer_check):
                peer_check()
            meta = db.execute('SELECT quarantined FROM host_metadata WHERE id=1').fetchone()
            if meta['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?', (alloc_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED', 409)
            existing = db.execute(
                'SELECT catalog_state,journal_state FROM allocations WHERE id=?',
                (alloc_id,),
            ).fetchone()
            if existing is not None:
                if existing['journal_state'] in ('REVOKED', 'STOPPED') or existing['catalog_state'] == 'STOPPED':
                    raise ProtocolError('ALLOCATION_REVOKED', 409)
                raise ProtocolError('PREPARATION_IDENTITY_CONFLICT', 409)
            if db.execute(
                "SELECT 1 FROM allocations INDEXED BY idx_alloc_live_owner "
                "WHERE owner_key=? AND journal_state IS NOT NULL AND journal_state<>'STOPPED'",
                (spec.owner_key,),
            ).fetchone():
                raise JournalError('OWNER_ALREADY_ALLOCATED')

            slot_row = db.execute('SELECT * FROM cell_slots WHERE slot=?', (slot,)).fetchone()
            if (slot_row is None or slot_row['state'] != 'PROV_CLAIMING'
                    or int(slot_row['slot_epoch']) != int(expected_epoch)
                    or slot_row['prov_id'] != prov_id
                    or slot_row['allocation_id'] != alloc_id):
                raise ProtocolError('PROVISIONAL_SLOT_LOST', 409)

            self._next_catalog_revision(db)
            jrev = self._next_journal_revision(db)

            now_ms = int(time.time() * 1000)
            effective_runtime = runtime_digest or slot_row['runtime_digest']
            db.execute(
                """
                UPDATE cell_slots
                   SET state='ACTIVE',
                       slot_epoch=slot_epoch+1,
                       prov_id=NULL,
                       prov_incarnation=NULL,
                       prov_ns=CASE WHEN net_key IS NOT NULL THEN prov_ns ELSE NULL END,
                       target_ns=COALESCE(?, target_ns),
                       request_hash=?,
                       descriptor_json=?,
                       runtime_digest=?,
                       claiming_since_ms=NULL,
                       last_active_ms=?,
                       s2_since_ms=NULL
                 WHERE slot=? AND slot_epoch=?
                """,
                (target_ns, request_hash, encoded_desc, effective_runtime, now_ms, slot, expected_epoch),
            )
            db.execute(
                """
                INSERT INTO allocations(
                    id,slot,request_hash,descriptor_json,catalog_state,
                    identity_json,spec_json,request_digest,owner_key,
                    journal_state,journal_revision,evidence_digest,runtime_digest
                ) VALUES(?,?,?,?,'PREPARED',?,?,?,?,'STARTING',?,NULL,?)
                """,
                (alloc_id, slot, request_hash, encoded_desc, ident_json, spec_json,
                 spec.request_digest, spec.owner_key, jrev, runtime_digest),
            )
            jrecord = self._journal_result(db.execute('SELECT * FROM allocations WHERE id=?', (alloc_id,)).fetchone())
            return dict(descriptor, state='PREPARED'), jrecord

    def prov_mark_claimed(self, prov_id: str, allocation_id: str):
        now_ms = int(time.time() * 1000)
        with self.write_tx() as db:
            db.execute(
                """
                UPDATE cell_slots
                   SET state='ACTIVE',
                       slot_epoch=slot_epoch+1,
                       prov_id=NULL,
                       prov_incarnation=NULL,
                       allocation_id=?,
                       claiming_since_ms=NULL,
                       last_active_ms=?,
                       s2_since_ms=NULL
                 WHERE prov_id=?
                """,
                (allocation_id, now_ms, prov_id),
            )

    def prov_begin_recycle(self, prov_id: str, expected_state: str | None = None) -> bool:
        with self.write_tx() as db:
            if expected_state is not None:
                return db.execute(
                    "UPDATE cell_slots SET state='PROV_RECYCLING', slot_epoch=slot_epoch+1 "
                    "WHERE prov_id=? AND state=?",
                    (prov_id, expected_state),
                ).rowcount > 0
            return db.execute(
                "UPDATE cell_slots SET state='PROV_RECYCLING', slot_epoch=slot_epoch+1 "
                "WHERE prov_id=? AND state IN ('PROV_PROVISIONING','PROV_IDLE','PROV_CLAIMING','STOPPING')",
                (prov_id,),
            ).rowcount > 0

    def prov_finish_release(self, prov_id: str):
        with self.write_tx() as db:
            db.execute(
                """
                UPDATE cell_slots
                   SET state='FREE',
                       slot_epoch=slot_epoch+1,
                       prov_id=NULL,
                       prov_incarnation=NULL,
                       runtime_digest=NULL,
                       net_key=NULL,
                       prov_ns=NULL,
                       target_ns=NULL,
                       pid=NULL,
                       allocation_id=NULL,
                       request_hash=NULL,
                        descriptor_json=NULL,
                        created_at_ms=NULL,
                        claiming_since_ms=NULL,
                        last_active_ms=NULL,
                        s2_since_ms=NULL
                  WHERE prov_id=? AND state NOT IN ('ACTIVE','RESIDENT_IDLE')
                 """,
                 (prov_id,),
             )

    # ------------------------- S1 <-> S2 Warm-Idle & Tier Accounting API (P0.4)
    def slot_state(self, allocation_id: str) -> str | None:
        with self.read_tx() as db:
            row = db.execute(
                'SELECT state FROM cell_slots WHERE allocation_id=?',
                (allocation_id,),
            ).fetchone()
            return str(row['state']) if row is not None else None

    def slot_transition_s2(self, allocation_id: str, now_ms: int) -> bool:
        """Atomically transition an `ACTIVE` (S1) slot into `RESIDENT_IDLE` (S2)."""
        with self.write_tx() as db:
            return db.execute(
                """
                UPDATE cell_slots
                   SET state='RESIDENT_IDLE',
                       s2_since_ms=?,
                       slot_epoch=slot_epoch+1
                 WHERE allocation_id=? AND state='ACTIVE'
                """,
                (int(now_ms), allocation_id),
            ).rowcount > 0

    def slot_promote_s1(self, allocation_id: str, now_ms: int) -> bool:
        """Atomically promote a `RESIDENT_IDLE` (S2) slot back to `ACTIVE` (S1)."""
        with self.write_tx() as db:
            return db.execute(
                """
                UPDATE cell_slots
                   SET state='ACTIVE',
                       last_active_ms=?,
                       s2_since_ms=NULL,
                       slot_epoch=slot_epoch+1
                 WHERE allocation_id=? AND state='RESIDENT_IDLE'
                """,
                (int(now_ms), allocation_id),
            ).rowcount > 0

    def slot_touch_active(self, allocation_id: str, now_ms: int, force: bool = False) -> bool:
        """Refresh `last_active_ms` on an `ACTIVE` slot (rate-limited to >=1s unless forced)."""
        ts = int(now_ms)
        with self.write_tx() as db:
            if force:
                return db.execute(
                    "UPDATE cell_slots SET last_active_ms=? WHERE allocation_id=? AND state='ACTIVE'",
                    (ts, allocation_id),
                ).rowcount > 0
            return db.execute(
                """
                UPDATE cell_slots
                   SET last_active_ms=?
                 WHERE allocation_id=? AND state='ACTIVE'
                   AND (last_active_ms IS NULL OR ? - last_active_ms >= 1000)
                """,
                (ts, allocation_id, ts),
            ).rowcount > 0

    def resident_slot_rows(self) -> list[dict]:
        """Return all resident tenant slots (`ACTIVE` S1 and `RESIDENT_IDLE` S2)."""
        with self.read_tx() as db:
            rows = db.execute(
                """
                SELECT slot, state, slot_epoch, allocation_id, descriptor_json,
                       last_active_ms, s2_since_ms
                  FROM cell_slots
                 WHERE state IN ('ACTIVE', 'RESIDENT_IDLE')
                 ORDER BY COALESCE(s2_since_ms, last_active_ms, 0) ASC, slot ASC
                """
            ).fetchall()
            return [
                dict(
                    slot=int(r['slot']),
                    state=str(r['state']),
                    slot_epoch=int(r['slot_epoch']),
                    allocation_id=r['allocation_id'],
                    descriptor_json=r['descriptor_json'],
                    last_active_ms=r['last_active_ms'],
                    s2_since_ms=r['s2_since_ms'],
                )
                for r in rows
            ]

    def tier_state_counts(self) -> dict[str, int]:
        """Return canonical S1/S2/S3 endpoint counts from `cell_slots`."""
        counts = {
            's1_active_count': 0,
            's2_resident_idle_count': 0,
            's3_hibernated_count': 0,
        }
        mapping = {
            'ACTIVE': 's1_active_count',
            'RESIDENT_IDLE': 's2_resident_idle_count',
            'HIBERNATED': 's3_hibernated_count',
        }
        with self.read_tx() as db:
            for state, cnt in db.execute(
                "SELECT state, COUNT(*) FROM cell_slots "
                "WHERE state IN ('ACTIVE','RESIDENT_IDLE','HIBERNATED') GROUP BY state"
            ).fetchall():
                key = mapping.get(state)
                if key:
                    counts[key] = int(cnt)
        return counts

    def prov_non_released_rows(self) -> list[dict]:
        with self.read_tx() as db:
            rows = db.execute(
                "SELECT * FROM cell_slots WHERE state IN ('PROV_PROVISIONING','PROV_IDLE','PROV_CLAIMING','PROV_RECYCLING') "
                "ORDER BY created_at_ms ASC, slot ASC"
            ).fetchall()
            return [self._prov_row_dict(r) for r in rows]

    def prov_idle_rows(self) -> list[dict]:
        with self.read_tx() as db:
            rows = db.execute(
                "SELECT * FROM cell_slots INDEXED BY idx_cell_slots_state_fifo "
                "WHERE state='PROV_IDLE' ORDER BY created_at_ms ASC, slot ASC"
            ).fetchall()
            return [self._prov_row_dict(r) for r in rows]

    def prov_stuck_claiming_rows(self, now_ms: int, claiming_ttl_ms: int) -> list[dict]:
        with self.read_tx() as db:
            rows = db.execute(
                "SELECT * FROM cell_slots WHERE state='PROV_CLAIMING' "
                "AND claiming_since_ms IS NOT NULL AND ? - claiming_since_ms > ?",
                (now_ms, claiming_ttl_ms),
            ).fetchall()
            return [self._prov_row_dict(r) for r in rows]

    def prov_state_counts(self) -> dict[str, int]:
        counts = {'provisioning': 0, 'idle': 0, 'claiming': 0, 'recycling': 0}
        mapping = {
            'PROV_PROVISIONING': 'provisioning',
            'PROV_IDLE': 'idle',
            'PROV_CLAIMING': 'claiming',
            'PROV_RECYCLING': 'recycling',
        }
        with self.read_tx() as db:
            for state, cnt in db.execute(
                "SELECT state, COUNT(*) FROM cell_slots "
                "WHERE state IN ('PROV_PROVISIONING','PROV_IDLE','PROV_CLAIMING','PROV_RECYCLING') GROUP BY state"
            ).fetchall():
                key = mapping.get(state)
                if key:
                    counts[key] = int(cnt)
        return counts

    def prov_active_slots(self) -> set[int]:
        with self.read_tx() as db:
            return {
                int(r[0]) for r in db.execute(
                    "SELECT slot FROM cell_slots "
                    "WHERE state IN ('PROV_PROVISIONING','PROV_IDLE','PROV_CLAIMING','PROV_RECYCLING')"
                ).fetchall()
            }

    def active_slot_namespaces(self) -> set[str]:
        """All legal kernel network namespaces across live, provisional, claiming, and stopping slots."""
        out: set[str] = set()
        with self.read_tx() as db:
            for row in db.execute("SELECT prov_ns, target_ns FROM cell_slots WHERE state<>'FREE'"):
                if row['prov_ns']:
                    out.add(row['prov_ns'])
                if row['target_ns']:
                    out.add(row['target_ns'])
        return out

    def snapshot_for_inventory(self) -> tuple[dict, dict, set[str]]:
        """Single lock-free WAL MVCC snapshot returning (cat_live, journal_snapshot, slot_namespaces)."""
        with self.read_tx() as db:
            meta = db.execute(
                'SELECT catalog_revision,journal_revision,quarantined FROM host_metadata WHERE id=1'
            ).fetchone()
            if meta['quarantined']:
                raise JournalError('JOURNAL_QUARANTINED')

            cat_rows = db.execute(
                "SELECT id,descriptor_json,catalog_state FROM allocations INDEXED BY idx_alloc_catalog_live "
                "WHERE catalog_state IS NOT NULL AND catalog_state<>'STOPPED' ORDER BY id"
            ).fetchall()
            descriptors = {}
            cat_allocs = []
            for r in cat_rows:
                desc = dict(json.loads(r['descriptor_json']), state=r['catalog_state'])
                descriptors[r['id']] = desc
                cat_allocs.append(dict(identity=desc['allocation']['identity'], state=r['catalog_state']))
            cat_live = dict(revision=int(meta['catalog_revision']), allocations=cat_allocs, descriptors=descriptors)

            j_rows = db.execute(
                "SELECT * FROM allocations INDEXED BY idx_alloc_journal_live "
                "WHERE journal_state IS NOT NULL AND journal_state<>'STOPPED' ORDER BY id LIMIT ?",
                (self.host.max_slots + 1,),
            ).fetchall()
            if len(j_rows) > self.host.max_slots:
                raise JournalError('JOURNAL_LIVE_CAPACITY_INVALID')
            j_allocs = []
            jrev = int(meta['journal_revision'])
            for row in j_rows:
                self._validate_journal_row(row, jrev)
                rec = self._journal_result(row)
                spec = None
                if row['spec_json'] is not None:
                    data = json.loads(row['spec_json'])
                    spec = AllocationSpec(identity=ComputeIdentity(**data.pop('identity')), **data)
                rec['allocation'] = spec
                j_allocs.append(rec)
            journal_snap = dict(revision=jrev, allocations=j_allocs)

            slot_ns: set[str] = set()
            for row in db.execute("SELECT prov_ns, target_ns FROM cell_slots WHERE state<>'FREE'"):
                if row['prov_ns']:
                    slot_ns.add(row['prov_ns'])
                if row['target_ns']:
                    slot_ns.add(row['target_ns'])

            return cat_live, journal_snap, slot_ns
