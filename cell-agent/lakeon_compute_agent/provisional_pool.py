"""Cell-autonomous uniform provisional compute_ctl pool (P0.1).

The cell-agent owns provisional pool sizing, lifecycle, and hard-veto eviction
inside its local resident_budget. Provisional slots live in a separate local
SQLite store (provisional.sqlite) and never appear in tenant catalog/journal
inventory until claimed and verified ready.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import threading
import time
import uuid

from .cgroup_driver import CELL_SLICE, SLOT_PREFIX
from .model import ComputeIdentity, canonical
from .neon import NeonError, NeonLaunch, empty_compute_config, validate_jwks_file, wait_empty_ready
from .resources import ResourceLimits, cell_limits
from .runtime import Catalog, atomic_private_json
from .systemd_driver import DriverError

LIVE_PROV_STATES = ('PROVISIONING', 'IDLE', 'CLAIMING', 'RECYCLING')
DEFAULT_PROVISIONAL_CU = '0.25'
DEFAULT_PER_SLOT_BYTES = 32 * 1024 * 1024  # 32 MiB uniform empty compute_ctl estimate


def _read_int(path: Path) -> int:
    try:
        raw = path.read_text().strip()
        return int(raw) if raw.isdigit() else 0
    except OSError:
        return 0


def _read_mem_stat(path: Path) -> dict:
    result = {}
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                result[parts[0]] = int(parts[1])
    except OSError:
        pass
    return result


class ProvisionalPoolManager:
    """Autonomous background manager for uniform Empty-mode compute_ctl slots."""

    def __init__(self, protocol):
        self.protocol = protocol
        self.manifest = protocol.manifest
        cfg = self.manifest.get('provisional_pool') or {}
        self.enabled = bool(cfg.get('enabled', False)) and protocol.driver_name == 'cgroup' and protocol.pg_launch == 'compute_ctl'
        self.min_idle = max(0, int(cfg.get('min_idle', 4)))
        self.max_idle = max(self.min_idle, int(cfg.get('max_idle', 12)))
        self.budget_ratio = float(cfg.get('budget_ratio', 0.10))
        self.per_slot_bytes = max(16 * 1024 * 1024, int(cfg.get('per_slot_bytes', DEFAULT_PER_SLOT_BYTES)))
        self.slot_headroom = max(0, int(cfg.get('slot_headroom', 2)))
        self.max_ttl_ms = max(60_000, int(cfg.get('max_ttl_seconds', 3600)) * 1000)
        self.claiming_ttl_ms = max(5_000, int(cfg.get('claiming_ttl_seconds', 30)) * 1000)
        self.reconcile_interval = max(1.0, float(cfg.get('reconcile_interval_seconds', 5.0)))
        self.max_replenish_per_tick = max(0, int(cfg.get('max_replenish_per_tick', 4)))
        self.claim_window_seconds = max(10.0, float(cfg.get('claim_window_seconds', 60.0)))
        self.burst_multiplier = max(1.0, float(cfg.get('burst_multiplier', 1.5)))
        self.backoff_initial = max(1.0, float(cfg.get('backoff_initial_seconds', 10.0)))
        self.backoff_max = max(self.backoff_initial, float(cfg.get('backoff_max_seconds', 300.0)))
        self.jwk_path = str(cfg.get('compute_jwt_public_jwk_path', '') or '')
        runtimes = sorted((self.manifest.get('runtimes') or {}).keys())
        self.runtime_digest = str(cfg.get('runtime_digest', '') or (runtimes[0] if runtimes else ''))

        self.state_root = Path(self.manifest['state_root'])
        self.db_path = self.state_root / 'provisional.sqlite'
        self.metrics_path = self.state_root / 'provisional_metrics.json'
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None

        self._claim_timestamps = []
        self._consecutive_failures = 0
        self._backoff_until = 0.0
        self._last_error = ''
        self._last_claim_error = ''
        self._stuck_reclaimed_total = 0
        self._evictions_by_reason = {
            'disabled': 0,
            'draining': 0,
            'pressure': 0,
            'budget_cap': 0,
            'ttl_expired': 0,
            'runtime_rotated': 0,
        }
        self._init_db()
        self.startup_reattach()
        self.write_metrics()

    # ------------------------------------------------------------ SQLite store
    def _init_db(self):
        if not self.db_path.exists():
            fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        with sqlite3.connect(self.db_path) as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS provisional_slots (
                    prov_id TEXT PRIMARY KEY,
                    slot INTEGER NOT NULL,
                    incarnation TEXT NOT NULL,
                    runtime_digest TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('PROVISIONING','IDLE','CLAIMING','CLAIMED','RECYCLING','RELEASED')),
                    created_at_ms INTEGER NOT NULL,
                    claiming_since_ms INTEGER,
                    claimed_by TEXT,
                    pid INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS live_prov_slot
                    ON provisional_slots(slot)
                    WHERE state NOT IN ('CLAIMED', 'RELEASED');
            ''')
        Catalog.sync(self.db_path.parent)

    @contextmanager
    def _tx(self):
        db = sqlite3.connect(self.db_path.as_uri() + '?mode=rw', uri=True, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()

    def _prov_identity(self, prov_id: str, incarnation: str) -> ComputeIdentity:
        host = self.protocol.journal.host
        return ComputeIdentity(
            allocation_id=prov_id,
            incarnation=incarnation,
            host_id=host.host_id,
            boot_id=host.boot_id,
            agent_epoch=host.agent_epoch,
        )

    def build_prov_unit(self, prov_id: str, incarnation: str, slot: int, runtime_digest: str):
        identity = self._prov_identity(prov_id, incarnation)
        root = self.manifest['work_root'] + '/' + str(slot)
        limits = cell_limits(DEFAULT_PROVISIONAL_CU, 64)
        artifacts = self.protocol.runtime_path(runtime_digest or None)
        launch = NeonLaunch(
            identity=identity,
            uid=self.manifest['uid_base'] + slot,
            gid=self.manifest['uid_base'] + slot,
            artifacts_directory=artifacts,
            work_directory=root + '/work',
            config_path=root + '/config.json',
            pg_port=55433,
            external_http_port=55434,
            internal_http_port=55435,
            monitor_port=55436,
            limits=limits,
            listen_address=self.protocol.sandbox.names(identity, slot)[-1],
            postgres_binary=self.manifest.get('postgres_binary', '') or '',
            direct_postgres=False,
            lakebase_mode=False,
        )
        unit = self.protocol.sandbox.unit(
            launch, slot, self.manifest['runtime_rootfs'],
            private_work_mount=True,
            private_audit_mounts=False,
            runtime_bundle=(artifacts if artifacts != self.manifest['runtime_artifacts'] else ''),
            extra_env=(('INSTANCE_ID', prov_id),),
        )
        return launch, unit

    # -------------------------------------------------------- read-only views
    def active_slots(self) -> set:
        with self._tx() as db:
            rows = db.execute(
                "SELECT slot FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
            ).fetchall()
            return {int(r['slot']) for r in rows}

    def active_namespaces(self) -> set:
        namespaces = set()
        with self._tx() as db:
            rows = db.execute(
                "SELECT prov_id, incarnation, slot FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
            ).fetchall()
        for r in rows:
            identity = self._prov_identity(r['prov_id'], r['incarnation'])
            try:
                ns = self.protocol.sandbox.names(identity, int(r['slot']))[0]
                namespaces.add(ns)
            except Exception:
                continue
        return namespaces

    def state_counts(self) -> dict:
        counts = {'provisioning': 0, 'idle': 0, 'claiming': 0, 'recycling': 0}
        with self._tx() as db:
            for row in db.execute(
                "SELECT state, count(*) AS cnt FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED') GROUP BY state"
            ).fetchall():
                key = str(row['state']).lower()
                if key in counts:
                    counts[key] = int(row['cnt'])
        return counts

    def _resident_budget_metrics(self) -> dict:
        root = Path(self.manifest.get('cgroup_root', '/sys/fs/cgroup'))
        slice_path = root / CELL_SLICE
        from .policy import CELL_CLASSES
        cell_class = self.manifest.get('cell_class')
        class_mem = CELL_CLASSES.get(cell_class, {}).get('memory_bytes', 0) if cell_class else 0

        # Container cgroup memory.max if bounded, else host MemTotal * 0.80
        mem_max = _read_int(root / 'memory.max')
        if mem_max <= 0:
            mem_total = 0
            try:
                for line in Path('/proc/meminfo').read_text().splitlines():
                    if line.startswith('MemTotal:'):
                        mem_total = int(line.split()[1]) * 1024
                        break
            except OSError:
                pass
            mem_max = int(mem_total * 0.80)
        if class_mem > 0 and mem_max > class_mem:
            mem_max = class_mem
        cell_reserve = 512 * 1024 * 1024
        resident_budget_bytes = max(0, mem_max - cell_reserve)

        active_anon_shmem = 0
        provisional_anon = 0
        if slice_path.is_dir():
            for entry in slice_path.iterdir():
                if not entry.name.startswith(SLOT_PREFIX) or not entry.is_dir():
                    continue
                ep_name = entry.name[len(SLOT_PREFIX):]
                stat_map = _read_mem_stat(entry / 'memory.stat')
                usage = stat_map.get('anon', 0) + stat_map.get('shmem', 0)
                if ep_name.startswith('prov-'):
                    provisional_anon += usage
                else:
                    active_anon_shmem += usage

        allocatable_buffer_bytes = max(0, resident_budget_bytes - active_anon_shmem)
        return dict(
            resident_budget_bytes=resident_budget_bytes,
            active_anon_shmem_bytes=active_anon_shmem,
            provisional_anon_bytes=provisional_anon,
            allocatable_buffer_bytes=allocatable_buffer_bytes,
        )

    def _compute_caps(self, budget: dict) -> tuple:
        max_slots = self.protocol.journal.host.max_slots
        tenant_used = len(self.protocol.catalog.used_slots())
        slot_cap = max(0, max_slots - tenant_used - self.slot_headroom)
        budget_cap = int((budget['allocatable_buffer_bytes'] * self.budget_ratio) // self.per_slot_bytes)
        effective_cap = max(0, min(self.max_idle, budget_cap, slot_cap))

        now = time.monotonic()
        cutoff = now - self.claim_window_seconds
        with self._lock:
            self._claim_timestamps = [t for t in self._claim_timestamps if t >= cutoff]
            recent_claims = len(self._claim_timestamps)

        if not self.enabled or self.protocol.draining or not self.protocol.pressure_safe():
            desired = 0
        else:
            demand_target = math.ceil(recent_claims * self.burst_multiplier)
            desired = min(effective_cap, max(self.min_idle, demand_target))
        return slot_cap, budget_cap, effective_cap, desired

    def summary(self) -> dict:
        budget = self._resident_budget_metrics()
        slot_cap, budget_cap, effective_cap, desired = self._compute_caps(budget)
        counts = self.state_counts()
        return dict(
            enabled=self.enabled,
            runtime_digest=self.runtime_digest,
            min_idle=self.min_idle,
            max_idle=self.max_idle,
            budget_ratio=self.budget_ratio,
            per_slot_bytes=self.per_slot_bytes,
            idle_count=counts['idle'],
            provisioning_count=counts['provisioning'],
            claiming_count=counts['claiming'],
            effective_cap=effective_cap,
            budget_cap=budget_cap,
            slot_cap=slot_cap,
            desired_idle=desired,
            provisional_budget=budget,
            stuck_claiming_reclaimed_total=self._stuck_reclaimed_total,
            evictions_by_reason=dict(self._evictions_by_reason),
            consecutive_failures=self._consecutive_failures,
            last_error=self._last_error,
            last_claim_error=self._last_claim_error,
        )

    def write_metrics(self):
        try:
            snap = self.summary()
            tmp = self.metrics_path.with_name(self.metrics_path.name + '.tmp')
            tmp.write_text(json.dumps(snap, separators=(',', ':')), encoding='utf-8')
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.metrics_path)
        except OSError:
            pass

    # ---------------------------------------------------- lifecycle & reattach
    def startup_reattach(self):
        """Reattach live IDLE provisional slots on agent restart/hot-reload; reap stale ones."""
        with self._tx() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
            ).fetchall()]
        for row in rows:
            prov_id = row['prov_id']
            slot = int(row['slot'])
            incarnation = row['incarnation']
            state = row['state']
            if state == 'IDLE':
                _, unit = self.build_prov_unit(prov_id, incarnation, slot, row['runtime_digest'])
                try:
                    receipt = self.protocol.driver.driver.inspect(unit)
                    ns_ok = self.protocol.sandbox.namespace_in_view(unit.network_namespace)
                except Exception:
                    receipt = None
                    ns_ok = False
                if receipt is not None and ns_ok:
                    continue
            # Stale PROVISIONING, RECYCLING, or dead IDLE -> reap cleanly
            self._reap_slot(row, reason=None)

    def start(self):
        if self._thread is not None:
            return self
        self._thread = threading.Thread(target=self._loop, name='provisional-pool', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def wake(self):
        self._wake.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.reconcile_once()
            except Exception as err:
                self._last_error = str(err)[:120]
            self._wake.wait(self.reconcile_interval)
            self._wake.clear()

    def _reap_slot(self, row: dict, reason: str | None = None):
        prov_id = row['prov_id']
        slot = int(row['slot'])
        incarnation = row['incarnation']
        identity = self._prov_identity(prov_id, incarnation)
        _, unit = self.build_prov_unit(prov_id, incarnation, slot, row['runtime_digest'])
        try:
            self.protocol.driver.driver.stop(unit)
        except Exception:
            pass
        try:
            self.protocol.sandbox.cleanup(identity, slot)
        except Exception:
            pass
        work_parent = Path(self.manifest['work_root']) / str(slot)
        if work_parent.exists() and not work_parent.is_symlink():
            try:
                shutil.rmtree(work_parent)
            except OSError:
                pass
        with self._tx() as db:
            db.execute(
                "UPDATE provisional_slots SET state='RELEASED' WHERE prov_id=? AND state<>'CLAIMED'",
                (prov_id,),
            )
        if reason and reason in self._evictions_by_reason:
            with self._lock:
                self._evictions_by_reason[reason] += 1

    def evict_all(self, reason: str = 'draining'):
        with self._tx() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM provisional_slots WHERE state='IDLE' ORDER BY created_at_ms ASC"
            ).fetchall()]
        for row in rows:
            with self._tx() as db:
                updated = db.execute(
                    "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='IDLE'",
                    (row['prov_id'],),
                ).rowcount
            if updated:
                self._reap_slot(row, reason=reason)
        self.write_metrics()

    def reconcile_once(self):
        now_ms = int(time.time() * 1000)

        # 1. Sweep stuck CLAIMING slots past claiming_ttl_ms.
        with self._tx() as db:
            stuck = [dict(r) for r in db.execute(
                "SELECT * FROM provisional_slots WHERE state='CLAIMING' AND claiming_since_ms IS NOT NULL AND ? - claiming_since_ms > ?",
                (now_ms, self.claiming_ttl_ms),
            ).fetchall()]
        for row in stuck:
            with self._tx() as db:
                updated = db.execute(
                    "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='CLAIMING'",
                    (row['prov_id'],),
                ).rowcount
            if updated:
                self._reap_slot(row, reason=None)
                with self._lock:
                    self._stuck_reclaimed_total += 1

        # 2. Check liveness, TTL, and runtime digest rotation of IDLE slots.
        with self._tx() as db:
            idle_rows = [dict(r) for r in db.execute(
                "SELECT * FROM provisional_slots WHERE state='IDLE' ORDER BY created_at_ms ASC"
            ).fetchall()]
        surviving_idle = []
        for row in idle_rows:
            reason = None
            if not self.enabled:
                reason = 'disabled'
            elif self.protocol.draining:
                reason = 'draining'
            elif not self.protocol.pressure_safe():
                reason = 'pressure'
            elif self.runtime_digest and row['runtime_digest'] != self.runtime_digest:
                reason = 'runtime_rotated'
            elif now_ms - int(row['created_at_ms']) > self.max_ttl_ms:
                reason = 'ttl_expired'
            else:
                _, unit = self.build_prov_unit(row['prov_id'], row['incarnation'], int(row['slot']), row['runtime_digest'])
                try:
                    live = self.protocol.driver.driver.inspect(unit) is not None and self.protocol.sandbox.namespace_in_view(unit.network_namespace)
                except Exception:
                    live = False
                if not live:
                    reason = 'ttl_expired'
            if reason is not None:
                with self._tx() as db:
                    updated = db.execute(
                        "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='IDLE'",
                        (row['prov_id'],),
                    ).rowcount
                if updated:
                    self._reap_slot(row, reason=reason)
            else:
                surviving_idle.append(row)

        # 3. Hard-veto cap eviction if idle > effective_cap or desired == 0.
        budget = self._resident_budget_metrics()
        _, _, effective_cap, desired = self._compute_caps(budget)
        if len(surviving_idle) > effective_cap:
            excess = len(surviving_idle) - effective_cap
            for row in surviving_idle[:excess]:
                with self._tx() as db:
                    updated = db.execute(
                        "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='IDLE'",
                        (row['prov_id'],),
                    ).rowcount
                if updated:
                    self._reap_slot(row, reason='budget_cap')
            surviving_idle = surviving_idle[excess:]

        # 4. Replenish up to desired_idle if enabled, healthy, and not in backoff.
        if self.enabled and not self.protocol.draining and self.protocol.pressure_safe():
            if time.monotonic() >= self._backoff_until:
                deficit = desired - len(surviving_idle)
                for _ in range(max(0, min(deficit, self.max_replenish_per_tick))):
                    if self._stop.is_set() or self.protocol.draining or not self.protocol.pressure_safe():
                        break
                    ok = self._provision_one()
                    if not ok:
                        break
        self.write_metrics()

    def _pick_free_slot(self) -> int | None:
        max_slots = self.protocol.journal.host.max_slots
        with self.protocol.membership_lock:
            used = set(self.protocol.catalog.used_slots())
            held = {
                self.protocol.catalog.get(r['identity']['allocation_id'])['slot']
                for r in self.protocol.journal.live_snapshot()['allocations']
                if r['state'] == 'REVOKED'
            }
            used |= held
            used |= self.active_slots()
            return next((n for n in range(max_slots) if n not in used), None)

    def _provision_one(self) -> bool:
        try:
            jwks = validate_jwks_file(self.jwk_path)
        except NeonError as err:
            self._record_failure(err.code)
            return False

        prov_id = 'prov-' + uuid.uuid4().hex[:12]
        incarnation = 'inc-' + uuid.uuid4().hex[:12]
        now_ms = int(time.time() * 1000)

        with self.protocol.membership_lock:
            slot = self._pick_free_slot()
            if slot is None:
                return False
            try:
                with self._tx() as db:
                    db.execute(
                        "INSERT INTO provisional_slots(prov_id,slot,incarnation,runtime_digest,state,created_at_ms) "
                        "VALUES(?,?,?,?,'PROVISIONING',?)",
                        (prov_id, slot, incarnation, self.runtime_digest, now_ms),
                    )
            except sqlite3.IntegrityError:
                return False

        row = dict(prov_id=prov_id, slot=slot, incarnation=incarnation, runtime_digest=self.runtime_digest)
        try:
            launch, unit = self.build_prov_unit(prov_id, incarnation, slot, self.runtime_digest)
            parent = Path(launch.work_directory).parent
            parent.mkdir(mode=0o700, exist_ok=True)
            os.chmod(parent, 0o711)
            work = Path(launch.work_directory)
            work.mkdir(mode=0o700, exist_ok=True)
            os.chown(work, launch.uid, launch.gid)
            socket_path = work / 'socket'
            socket_path.mkdir(mode=0o700, exist_ok=True)
            os.chown(socket_path, launch.uid, launch.gid)
            atomic_private_json(launch.config_path, empty_compute_config(jwks), launch.uid)
            for name, line in (
                ('passwd', f'compute:x:{launch.uid}:{launch.gid}:Compute:/nonexistent:/usr/sbin/nologin\n'),
                ('group', f'compute:x:{launch.gid}:\n'),
                ('resolv.conf', ''.join('nameserver ' + s + '\n' for s in self.manifest['dns_servers']) + 'options timeout:1 attempts:2\n'),
            ):
                dest = parent / name
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, 'w') as stream:
                    os.fchmod(stream.fileno(), 0o444)
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
            Catalog.sync(parent)

            pg_port = self.manifest['pg_port_base'] + slot
            self.protocol.sandbox.prepare(launch.identity, slot, pg_port)
            from dataclasses import replace as _replace
            warmup_unit = _replace(unit, limits=cell_limits('1', 64))
            receipt = self.protocol.driver.driver.start(warmup_unit, lambda: None)
            wait_empty_ready(unit.network_namespace, external_http_port=55434, timeout_seconds=25.0)
            self.protocol.driver.driver.update_limits_phase1(unit, unit.limits)
            self.protocol.driver.driver.update_limits_phase2(unit, unit.limits)
            pid = int(receipt.get('pid') or 0) if isinstance(receipt, dict) else 0
            with self._tx() as db:
                db.execute(
                    "UPDATE provisional_slots SET state='IDLE', pid=? WHERE prov_id=? AND state='PROVISIONING'",
                    (pid, prov_id),
                )
            with self._lock:
                self._consecutive_failures = 0
                self._backoff_until = 0.0
                self._last_error = ''
            return True
        except Exception as err:
            self._reap_slot(row, reason=None)
            self._record_failure(str(err)[:120])
            return False

    def _record_failure(self, message: str):
        with self._lock:
            self._consecutive_failures += 1
            delay = min(self.backoff_max, self.backoff_initial * (2 ** (self._consecutive_failures - 1)))
            self._backoff_until = time.monotonic() + delay
            self._last_error = message

    # ------------------------------------------------------------ claim / abort
    def claim(self, allocation_id: str, runtime_digest: str | None = None) -> dict | None:
        """Atomically pop one IDLE provisional slot matching runtime_digest."""
        target_digest = runtime_digest or self.runtime_digest
        now_ms = int(time.time() * 1000)
        with self._tx() as db:
            if target_digest:
                row = db.execute(
                    "SELECT * FROM provisional_slots WHERE state='IDLE' AND runtime_digest=? ORDER BY created_at_ms ASC LIMIT 1",
                    (target_digest,),
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT * FROM provisional_slots WHERE state='IDLE' ORDER BY created_at_ms ASC LIMIT 1"
                ).fetchone()
            if row is None:
                return None
            updated = db.execute(
                "UPDATE provisional_slots SET state='CLAIMING', claiming_since_ms=?, claimed_by=? "
                "WHERE prov_id=? AND state='IDLE'",
                (now_ms, allocation_id, row['prov_id']),
            ).rowcount
            if not updated:
                return None
            record = dict(row)
            record['state'] = 'CLAIMING'
            record['claiming_since_ms'] = now_ms
            record['claimed_by'] = allocation_id
        with self._lock:
            self._claim_timestamps.append(time.monotonic())
        self.write_metrics()
        return record

    def mark_claimed(self, prov_id: str, allocation_id: str):
        with self._tx() as db:
            db.execute(
                "UPDATE provisional_slots SET state='CLAIMED', claimed_by=? WHERE prov_id=?",
                (allocation_id, prov_id),
            )
        self.write_metrics()
        self.wake()

    def abort_claim(self, slot_record: dict, target_identity: ComputeIdentity | None = None,
                    target_unit=None):
        """Guaranteed cleanup after a failed bind; leaves Catalog & Journal untouched."""
        prov_id = slot_record['prov_id']
        slot = int(slot_record['slot'])
        incarnation = slot_record['incarnation']
        prov_identity = self._prov_identity(prov_id, incarnation)
        _, prov_unit = self.build_prov_unit(prov_id, incarnation, slot, slot_record['runtime_digest'])

        # 1. Stop both possible cgroups (0-PID proof).
        for u in (target_unit, prov_unit):
            if u is not None:
                try:
                    self.protocol.driver.driver.stop(u)
                except Exception:
                    pass
        # 2. Clean up both possible network identities (rekey may or may not have happened).
        for ident in (target_identity, prov_identity):
            if ident is not None:
                try:
                    self.protocol.sandbox.cleanup(ident, slot)
                except Exception:
                    pass
        # 3. Clean work tree.
        work_parent = Path(self.manifest['work_root']) / str(slot)
        if work_parent.exists() and not work_parent.is_symlink():
            try:
                shutil.rmtree(work_parent)
            except OSError:
                pass
        with self._tx() as db:
            db.execute(
                "UPDATE provisional_slots SET state='RELEASED' WHERE prov_id=?",
                (prov_id,),
            )
        self.write_metrics()
        self.wake()
