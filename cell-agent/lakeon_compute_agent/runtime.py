"""Durable private preparation and session-bound reconciliation primitives."""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time

from .model import canonical, HostIdentity
from .protocol import ProtocolError


class ProcessLock:
    def __init__(self,path): self.path=Path(path)
    def __enter__(self):
        parent=self.path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or stat.S_IMODE(parent.st_mode)&0o077:
            raise RuntimeError('PROCESS_LOCK_PARENT_UNSAFE')
        self.fd=os.open(self.path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        info=os.fstat(self.fd)
        try:
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
                raise RuntimeError('PROCESS_LOCK_UNSAFE')
            fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:
            os.close(self.fd)
            raise
        return self
    def __exit__(self,*args): os.close(self.fd)


class Reconciliation:
    def __init__(self,host,session_id,inventory,now_ms):
        self.host,self.session_id,self.inventory,self.now_ms=host,session_id,inventory,now_ms
        self.deadline=0
        self.minimum_revision=0
        self.requested_revision=0
        self.issued=0
        self.monotonic_deadline=0
        self.lock=threading.RLock()
    def healthy(self):
        with self.lock: return self.issued<=self.now_ms()<self.deadline and time.monotonic()<self.monotonic_deadline
    def accept(self,request):
        with self.lock:
            self.deadline=0
            try:
                if set(request)!={'api_version','host','session_id','minimum_revision','issued_at_ms','expires_at_ms','allocations'}:
                    raise ValueError()
                now=self.now_ms()
                if (type(request['api_version']) is not int or request['api_version']!=1 or request['host']!=asdict(self.host)
                        or request['session_id']!=self.session_id
                        or type(request['minimum_revision']) is not int
                        or request['minimum_revision']<self.requested_revision
                        or any(type(request[k]) is not int for k in ('issued_at_ms','expires_at_ms'))
                        or not 0<request['expires_at_ms']-request['issued_at_ms']<=5000
                        or request['issued_at_ms']>now+5000 or request['expires_at_ms']<=now):
                    raise ValueError()
                local=self.inventory()
                if local['revision']<max(self.minimum_revision,request['minimum_revision']):
                    raise ValueError()
                # Exact equality prevents an unknown local writer from being approved.
                key=lambda row:canonical(row)
                if sorted(local['allocations'],key=key)!=sorted(request['allocations'],key=key):
                    raise ValueError()
                self.minimum_revision=max(self.minimum_revision,local['revision'])
                self.requested_revision=request['minimum_revision']
                self.issued=request['issued_at_ms']
                self.deadline=request['expires_at_ms']
                self.monotonic_deadline=time.monotonic()+(self.deadline-now)/1000
                return dict(session_id=self.session_id,revision=local['revision'],expires_at_ms=self.deadline)
            except (ValueError,KeyError,TypeError):
                raise ProtocolError('HOST_RECONCILIATION_MISMATCH') from None


class Catalog:
    """Secret-free durable descriptors; rows and stopped identities are never deleted."""
    @classmethod
    def initialize(cls,path):
        path=Path(path)
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        except FileExistsError:
            # Same contract as AgentJournal.initialize: re-running the operator
            # bootstrap on a complete, matching catalog is a no-op, while a
            # half-written one still fails closed when it is opened.
            cls(path)
            return
        os.close(fd)
        with sqlite3.connect(path) as db:
            db.executescript('''PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                CREATE TABLE metadata(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL);
                INSERT INTO metadata VALUES(1,0);
                CREATE TABLE preparations(allocation_id TEXT PRIMARY KEY, request_hash TEXT NOT NULL,
                    slot INTEGER NOT NULL, state TEXT NOT NULL, descriptor TEXT NOT NULL);
                CREATE UNIQUE INDEX live_slot ON preparations(slot) WHERE state<>'STOPPED';''')
        cls.sync(path.parent)
    @staticmethod
    def sync(path):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    def __init__(self,path):
        self.path=Path(path)
        info=self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise RuntimeError('CATALOG_UNSAFE')
        with self.transaction() as db:
            db.execute('SELECT revision FROM metadata WHERE id=1').fetchone()[0]
            db.execute('CREATE TABLE IF NOT EXISTS cancellations(allocation_id TEXT PRIMARY KEY, allocation TEXT NOT NULL, receipt TEXT NOT NULL)')
    @contextmanager
    def transaction(self):
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=5,isolation_level=None)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction: db.execute('ROLLBACK')
            raise
        finally: db.close()
    def get(self,allocation_id):
        with self.transaction() as db:
            row=db.execute('SELECT descriptor,state FROM preparations WHERE allocation_id=?',(allocation_id,)).fetchone()
            if row is None: raise ProtocolError('ALLOCATION_NOT_PREPARED',404)
            return dict(json.loads(row[0]),state=row[1])
    def cancel_missing(self, allocation, authorize):
        allocation_id = allocation['identity']['allocation_id']
        encoded = canonical(allocation)
        with self.transaction() as db:
            authorize()
            prepared = db.execute('SELECT descriptor FROM preparations WHERE allocation_id=?',(allocation_id,)).fetchone()
            if prepared:
                saved = json.loads(prepared[0])['allocation']
                if {k:v for k,v in saved.items() if k!='spec_digest'} != allocation:
                    raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                return None
            previous = db.execute('SELECT allocation,receipt FROM cancellations WHERE allocation_id=?',(allocation_id,)).fetchone()
            if previous:
                if previous[0]!=encoded: raise ProtocolError('CANCELLATION_IDENTITY_CONFLICT')
                return json.loads(previous[1])
            # No RETURNING: it needs SQLite >= 3.35, and the cell image base
            # (Rocky 8) ships Python built against SQLite 3.26. The UPDATE and
            # the SELECT share this IMMEDIATE transaction, so they are as atomic
            # as the single statement was.
            db.execute('UPDATE metadata SET revision=revision+1 WHERE id=1')
            revision = db.execute('SELECT revision FROM metadata WHERE id=1').fetchone()[0]
            digest = hashlib.sha256(canonical(['never-prepared',allocation,revision]).encode()).hexdigest()
            receipt = dict(identity=allocation['identity'],state='STOPPED',revision=revision,evidence_digest=digest)
            db.execute('INSERT INTO cancellations VALUES (?,?,?)',(allocation_id,encoded,canonical(receipt)))
            return receipt

    def reserve(self,allocation_id,request_hash,max_slots,build,held_slots=()):
        with self.transaction() as db:
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?',(allocation_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED')
            row=db.execute('SELECT request_hash,descriptor,state FROM preparations WHERE allocation_id=?',(allocation_id,)).fetchone()
            if row:
                if row[0]!=request_hash: raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                if row[2]=='STOPPED': raise ProtocolError('ALLOCATION_REVOKED')
                return dict(json.loads(row[1]),state=row[2])
            used={row[0] for row in db.execute("SELECT slot FROM preparations WHERE state<>'STOPPED'")}
            slot=next((n for n in range(max_slots) if n not in used and n not in held_slots),None)
            if slot is None: raise ProtocolError('HOST_CAPACITY_EXHAUSTED')
            descriptor=build(slot)
            db.execute('INSERT INTO preparations VALUES(?,?,?,?,?)',(allocation_id,request_hash,slot,'PREPARING',canonical(descriptor)))
            db.execute('UPDATE metadata SET revision=revision+1 WHERE id=1')
            return dict(descriptor,state='PREPARING')
    def used_slots(self):
        with self.transaction() as db:
            return {row[0] for row in db.execute("SELECT slot FROM preparations WHERE state<>'STOPPED'")}
    def reserve_at_slot(self,allocation_id,request_hash,slot,build):
        with self.transaction() as db:
            if db.execute('SELECT 1 FROM cancellations WHERE allocation_id=?',(allocation_id,)).fetchone():
                raise ProtocolError('ALLOCATION_REVOKED')
            row=db.execute('SELECT request_hash,descriptor,state FROM preparations WHERE allocation_id=?',(allocation_id,)).fetchone()
            if row:
                if row[0]!=request_hash: raise ProtocolError('PREPARATION_IDENTITY_CONFLICT')
                if row[2]=='STOPPED': raise ProtocolError('ALLOCATION_REVOKED')
                return dict(json.loads(row[1]),state=row[2])
            if db.execute("SELECT 1 FROM preparations WHERE slot=? AND state<>'STOPPED'",(slot,)).fetchone():
                raise ProtocolError('HOST_CAPACITY_EXHAUSTED')
            descriptor=build(slot)
            db.execute('INSERT INTO preparations VALUES(?,?,?,?,?)',(allocation_id,request_hash,slot,'PREPARED',canonical(descriptor)))
            db.execute('UPDATE metadata SET revision=revision+1 WHERE id=1')
            return dict(descriptor,state='PREPARED')
    def transition(self,allocation_id,state):
        if state not in ('PREPARED','STOPPED'): raise ValueError('Invalid catalog state')
        with self.transaction() as db:
            if db.execute('UPDATE preparations SET state=? WHERE allocation_id=? AND state<>?',(state,allocation_id,state)).rowcount:
                db.execute('UPDATE metadata SET revision=revision+1 WHERE id=1')
    def inventory(self):
        with self.transaction() as db:
            revision=db.execute('SELECT revision FROM metadata WHERE id=1').fetchone()[0]
            rows=db.execute("SELECT descriptor,state FROM preparations INDEXED BY live_slot WHERE state<>'STOPPED' ORDER BY allocation_id").fetchall()
            return dict(revision=revision,allocations=[dict(identity=json.loads(row[0])['allocation']['identity'],state=row[1]) for row in rows])
    def live_descriptors(self):
        with self.transaction() as db:
            revision=db.execute('SELECT revision FROM metadata WHERE id=1').fetchone()[0]
            rows=db.execute("SELECT allocation_id,descriptor,state FROM preparations INDEXED BY live_slot WHERE state<>'STOPPED' ORDER BY allocation_id").fetchall()
            descriptors={}
            allocations=[]
            for alloc_id, raw_desc, state in rows:
                desc=dict(json.loads(raw_desc), state=state)
                descriptors[alloc_id]=desc
                allocations.append(dict(identity=desc['allocation']['identity'], state=state))
            return dict(revision=revision, allocations=allocations, descriptors=descriptors)

    @classmethod
    def from_store(cls, store):
        return _StoreBackedCatalog(store)


class _StoreBackedCatalog(Catalog):
    """`Catalog` view backed by unified `CellStateStore` (`cell_state.sqlite`)."""

    def __init__(self, store):
        self.store = store
        self.path = store.path

    def get(self, allocation_id):
        return self.store.catalog_get(allocation_id)

    def cancel_missing(self, allocation, authorize):
        return self.store.catalog_cancel_missing(allocation, authorize)

    def reserve(self, allocation_id, request_hash, max_slots, build, held_slots=(), target_ns_fn=None):
        return self.store.catalog_reserve(
            allocation_id, request_hash, max_slots, build,
            held_slots=held_slots, target_ns_fn=target_ns_fn,
        )

    def used_slots(self):
        return self.store.catalog_used_slots()

    def reserve_at_slot(self, allocation_id, request_hash, slot, build, target_ns=None):
        return self.store.catalog_reserve_at_slot(
            allocation_id, request_hash, slot, build, target_ns=target_ns,
        )

    def transition(self, allocation_id, state):
        return self.store.catalog_transition(allocation_id, state)

    def inventory(self):
        return self.store.catalog_inventory()

    def live_descriptors(self):
        return self.store.catalog_live_descriptors()


def atomic_private_json(path,value,uid=0,sync_dir=True):
    path=Path(path)
    temporary=path.with_name(path.name+'.pending')
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        data=canonical(value).encode()
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(),uid,uid)
            os.fsync(stream.fileno())
        os.replace(temporary,path)
        if sync_dir:
            Catalog.sync(path.parent)
    except BaseException:
        # A failed write is not a prepared config; no partial file is consumed.
        if temporary.exists(): temporary.unlink()
        raise
