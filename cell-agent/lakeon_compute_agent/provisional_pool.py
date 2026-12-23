"""Cell-autonomous uniform provisional compute_ctl pool (P0.1 / P0.2 / P0.3).

The cell-agent owns provisional pool sizing, lifecycle, pre-provisioned slot
network fabric (`net_key`), burst-debounced parallel replenishment, asynchronous
metrics flushing, and hard-veto eviction inside its local `resident_budget`.
When `protocol.state_store` is active, provisional slots are governed directly
by `cell_slots` inside the unified `cell_state.sqlite` WAL database (no separate
`provisional.sqlite` file and no `membership_lock` contention).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
import uuid

from .cgroup_driver import CELL_SLICE, SLOT_PREFIX
from .model import ComputeIdentity
from .neon import NeonError, NeonLaunch, empty_compute_config, validate_jwks_file, wait_empty_ready
from .resources import cell_limits
from .runtime import Catalog, atomic_private_json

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
        self.store = getattr(protocol, 'state_store', None)
        self.manifest = protocol.manifest
        cfg = self.manifest.get('provisional_pool') or {}
        self.enabled = (
            bool(cfg.get('enabled', False))
            and protocol.driver_name == 'cgroup'
            and protocol.pg_launch == 'compute_ctl'
        )
        self.min_idle = max(0, int(cfg.get('min_idle', 4)))
        self.max_idle = max(self.min_idle, int(cfg.get('max_idle', 12)))
        self.budget_ratio = float(cfg.get('budget_ratio', 0.10))
        self.per_slot_bytes = max(16 * 1024 * 1024, int(cfg.get('per_slot_bytes', DEFAULT_PER_SLOT_BYTES)))
        self.slot_headroom = max(0, int(cfg.get('slot_headroom', 2)))
        self.max_ttl_ms = max(60_000, int(cfg.get('max_ttl_seconds', 3600)) * 1000)
        self.claiming_ttl_ms = max(5_000, int(cfg.get('claiming_ttl_seconds', 30)) * 1000)
        self.reconcile_interval = max(1.0, float(cfg.get('reconcile_interval_seconds', 5.0)))
        self.replenish_debounce_seconds = max(0.0, float(cfg.get('replenish_debounce_seconds', 0.40)))
        self.metrics_flush_interval = max(0.1, float(cfg.get('metrics_flush_interval_seconds', 0.50)))
        self.max_replenish_per_tick = max(0, int(cfg.get('max_replenish_per_tick', 4)))
        self.replenish_workers = max(1, min(8, int(cfg.get('replenish_workers', 4))))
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
        self._metrics_dirty = threading.Event()
        self._thread = None
        self._metrics_thread = None
        self._debounce_timer: threading.Timer | None = None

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
        if self.store is None:
            self._init_db()
        self.startup_reattach()
        self._flush_metrics_now()

    # ------------------------------------------------- legacy fallback SQLite
    def _init_db(self):
        if not self.db_path.exists():
            fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        with sqlite3.connect(self.db_path) as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                CREATE TABLE IF NOT EXISTS provisional_slots (
                    prov_id TEXT PRIMARY KEY,
                    slot INTEGER NOT NULL,
                    incarnation TEXT NOT NULL,
                    runtime_digest TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('PROVISIONING','IDLE','CLAIMING','CLAIMED','RECYCLING','RELEASED')),
                    created_at_ms INTEGER NOT NULL,
                    claiming_since_ms INTEGER,
                    claimed_by TEXT,
                    pid INTEGER,
                    net_key TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS live_prov_slot
                    ON provisional_slots(slot)
                    WHERE state NOT IN ('CLAIMED', 'RELEASED');
            ''')
            cols = {row[1] for row in db.execute('PRAGMA table_info(provisional_slots)').fetchall()}
            if 'net_key' not in cols:
                db.execute('ALTER TABLE provisional_slots ADD COLUMN net_key TEXT')
        Catalog.sync(self.db_path.parent)

    @contextmanager
    def _tx(self):
        db = sqlite3.connect(self.db_path.as_uri() + '?mode=rw', uri=True, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA synchronous=NORMAL')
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

    def _sandbox_names(self, identity: ComputeIdentity, slot: int, net_key: str | None = None):
        if net_key:
            try:
                return self.protocol.sandbox.names(identity, slot, net_key=net_key)
            except TypeError:
                pass
        return self.protocol.sandbox.names(identity, slot)

    def _sandbox_prepare(self, identity: ComputeIdentity, slot: int, port: int, net_key: str | None = None):
        if net_key:
            try:
                return self.protocol.sandbox.prepare(identity, slot, port, net_key=net_key)
            except TypeError:
                pass
        return self.protocol.sandbox.prepare(identity, slot, port)

    def _sandbox_cleanup(self, identity: ComputeIdentity, slot: int, net_key: str | None = None):
        if net_key:
            try:
                return self.protocol.sandbox.cleanup(identity, slot, net_key=net_key)
            except TypeError:
                pass
        return self.protocol.sandbox.cleanup(identity, slot)

    def _remove_work_dir(self, work_parent: Path):
        if not work_parent.exists():
            return
        if work_parent.is_symlink():
            return
        trash_fn = getattr(self.protocol, 'trash_work_dir', None)
        if callable(trash_fn):
            try:
                trash_fn(work_parent)
                return
            except OSError:
                pass
        try:
            shutil.rmtree(work_parent)
        except OSError:
            pass

    def build_prov_unit(self, prov_id: str, incarnation: str, slot: int,
                        runtime_digest: str, net_key: str | None = None):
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
            listen_address=self._sandbox_names(identity, slot, net_key=net_key)[-1],
            postgres_binary=self.manifest.get('postgres_binary', '') or '',
            direct_postgres=False,
            lakebase_mode=False,
        )
        unit_kwargs = dict(
            private_work_mount=True,
            private_audit_mounts=False,
            runtime_bundle=(artifacts if artifacts != self.manifest['runtime_artifacts'] else ''),
            extra_env=(('INSTANCE_ID', prov_id),),
        )
        if net_key:
            try:
                unit = self.protocol.sandbox.unit(
                    launch, slot, self.manifest['runtime_rootfs'], net_key=net_key, **unit_kwargs)
                return launch, unit
            except TypeError:
                pass
        unit = self.protocol.sandbox.unit(
            launch, slot, self.manifest['runtime_rootfs'], **unit_kwargs)
        return launch, unit

    # -------------------------------------------------------- read-only views
    def active_slots(self) -> set:
        if self.store is not None:
            return self.store.prov_active_slots()
        with self._tx() as db:
            rows = db.execute(
                "SELECT slot FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
            ).fetchall()
            return {int(r['slot']) for r in rows}

    def active_namespaces(self) -> set:
        if self.store is not None:
            return self.store.active_slot_namespaces()
        namespaces = set()
        with self._tx() as db:
            rows = db.execute(
                "SELECT prov_id, incarnation, slot, net_key FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
            ).fetchall()
        for r in rows:
            identity = self._prov_identity(r['prov_id'], r['incarnation'])
            try:
                ns = self._sandbox_names(identity, int(r['slot']), net_key=r['net_key'])[0]
                namespaces.add(ns)
            except Exception:
                continue
        return namespaces

    def state_counts(self) -> dict:
        if self.store is not None:
            return self.store.prov_state_counts()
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
            replenish_workers=self.replenish_workers,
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

    def _flush_metrics_now(self):
        try:
            snap = self.summary()
            tmp = self.metrics_path.with_name(self.metrics_path.name + '.tmp')
            tmp.write_text(json.dumps(snap, separators=(',', ':')), encoding='utf-8')
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.metrics_path)
        except OSError:
            pass

    def write_metrics(self, force: bool = False):
        """Mark metrics dirty for async flush when background loop is active; sync otherwise."""
        if force or self._metrics_thread is None:
            self._flush_metrics_now()
        else:
            self._metrics_dirty.set()

    def _metrics_loop(self):
        while not self._stop.is_set():
            self._metrics_dirty.wait(self.reconcile_interval)
            if self._stop.is_set():
                break
            if self._metrics_dirty.is_set():
                self._metrics_dirty.clear()
                self._flush_metrics_now()
                # Rate-limit cgroup/proc walks during high-rate claim bursts.
                self._stop.wait(self.metrics_flush_interval)

    # ---------------------------------------------------- lifecycle & reattach
    def startup_reattach(self):
        """Reattach live IDLE provisional slots on agent restart/hot-reload; reap stale ones."""
        if self.store is not None:
            rows = self.store.prov_non_released_rows()
        else:
            with self._tx() as db:
                rows = [dict(r) for r in db.execute(
                    "SELECT * FROM provisional_slots WHERE state NOT IN ('CLAIMED', 'RELEASED')"
                ).fetchall()]
        for row in rows:
            prov_id = row['prov_id']
            slot = int(row['slot'])
            incarnation = row['incarnation']
            state = row['state']
            if state in ('IDLE', 'PROV_IDLE'):
                _, unit = self.build_prov_unit(prov_id, incarnation, slot, row['runtime_digest'],
                                               net_key=row.get('net_key'))
                try:
                    receipt = self.protocol.driver.driver.inspect(unit)
                    ns_ok = self.protocol.sandbox.namespace_in_view(unit.network_namespace)
                except Exception:
                    receipt = None
                    ns_ok = False
                if receipt is not None and ns_ok:
                    continue
            self._reap_slot(row, reason=None)

    def start(self):
        if self._thread is not None:
            return self
        self._metrics_thread = threading.Thread(target=self._metrics_loop, name='provisional-metrics', daemon=True)
        self._metrics_thread.start()
        self._thread = threading.Thread(target=self._loop, name='provisional-pool', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._wake.set()
        self._metrics_dirty.set()
        with self._lock:
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
                self._debounce_timer = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._metrics_thread is not None:
            self._metrics_thread.join(timeout=2)
            self._metrics_thread = None

    def wake(self):
        self._wake.set()

    def request_replenish(self):
        """Debounce background `bwrap` replenishment across concurrent wake bursts."""
        if self._thread is None or self.replenish_debounce_seconds <= 0:
            self.wake()
            return
        try:
            idle_now = self.state_counts()['idle']
        except Exception:
            idle_now = 0
        if idle_now <= 1:
            self.wake()
            return
        with self._lock:
            if self._stop.is_set():
                return
            if self._debounce_timer is not None:
                return
            timer = threading.Timer(self.replenish_debounce_seconds, self._fire_debounced_wake)
            timer.daemon = True
            self._debounce_timer = timer
            timer.start()

    def _fire_debounced_wake(self):
        with self._lock:
            self._debounce_timer = None
        if not self._stop.is_set():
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
        net_key = row.get('net_key')
        if self.store is not None and prov_id:
            self.store.prov_begin_recycle(prov_id)
        identity = self._prov_identity(prov_id, incarnation)
        _, unit = self.build_prov_unit(prov_id, incarnation, slot, row['runtime_digest'], net_key=net_key)
        try:
            self.protocol.driver.driver.stop(unit)
        except Exception:
            pass
        try:
            self._sandbox_cleanup(identity, slot, net_key=net_key)
        except Exception:
            pass
        work_parent = Path(self.manifest['work_root']) / str(slot)
        self._remove_work_dir(work_parent)
        if self.store is not None:
            if prov_id:
                self.store.prov_finish_release(prov_id)
        else:
            with self._tx() as db:
                db.execute(
                    "UPDATE provisional_slots SET state='RELEASED' WHERE prov_id=? AND state<>'CLAIMED'",
                    (prov_id,),
                )
        if reason and reason in self._evictions_by_reason:
            with self._lock:
                self._evictions_by_reason[reason] += 1

    def evict_all(self, reason: str = 'draining'):
        if self.store is not None:
            rows = self.store.prov_idle_rows()
            for row in rows:
                if self.store.prov_begin_recycle(row['prov_id'], expected_state='PROV_IDLE'):
                    self._reap_slot(row, reason=reason)
            self.write_metrics(force=True)
            return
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
        self.write_metrics(force=True)

    def reconcile_once(self):
        now_ms = int(time.time() * 1000)

        # 1. Sweep stuck CLAIMING slots past claiming_ttl_ms.
        if self.store is not None:
            stuck = self.store.prov_stuck_claiming_rows(now_ms, self.claiming_ttl_ms)
            for row in stuck:
                if self.store.prov_begin_recycle(row['prov_id'], expected_state='PROV_CLAIMING'):
                    self._reap_slot(row, reason=None)
                    with self._lock:
                        self._stuck_reclaimed_total += 1
            idle_rows = self.store.prov_idle_rows()
        else:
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
            with self._tx() as db:
                idle_rows = [dict(r) for r in db.execute(
                    "SELECT * FROM provisional_slots WHERE state='IDLE' ORDER BY created_at_ms ASC"
                ).fetchall()]

        # 2. Check liveness, TTL, and runtime digest rotation of IDLE slots.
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
                _, unit = self.build_prov_unit(row['prov_id'], row['incarnation'], int(row['slot']),
                                               row['runtime_digest'], net_key=row.get('net_key'))
                try:
                    live = (
                        self.protocol.driver.driver.inspect(unit) is not None
                        and self.protocol.sandbox.namespace_in_view(unit.network_namespace)
                    )
                except Exception:
                    live = False
                if not live:
                    reason = 'ttl_expired'
            if reason is not None:
                if self.store is not None:
                    updated = self.store.prov_begin_recycle(row['prov_id'], expected_state='PROV_IDLE')
                else:
                    with self._tx() as db:
                        updated = db.execute(
                            "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='IDLE'",
                            (row['prov_id'],),
                        ).rowcount > 0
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
                if self.store is not None:
                    updated = self.store.prov_begin_recycle(row['prov_id'], expected_state='PROV_IDLE')
                else:
                    with self._tx() as db:
                        updated = db.execute(
                            "UPDATE provisional_slots SET state='RECYCLING' WHERE prov_id=? AND state='IDLE'",
                            (row['prov_id'],),
                        ).rowcount > 0
                if updated:
                    self._reap_slot(row, reason='budget_cap')
            surviving_idle = surviving_idle[excess:]

        # 4. Parallel replenish up to desired_idle if enabled, healthy, and not in backoff.
        if self.enabled and not self.protocol.draining and self.protocol.pressure_safe():
            if time.monotonic() >= self._backoff_until:
                in_flight = self.state_counts()['provisioning']
                deficit = desired - (len(surviving_idle) + in_flight)
                batch = max(0, min(deficit, self.max_replenish_per_tick))
                if batch == 1:
                    if not self._stop.is_set():
                        self._provision_one()
                elif batch > 1:
                    workers = min(batch, self.replenish_workers)
                    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='prov-repl') as pool:
                        futures = [
                            pool.submit(self._provision_if_active)
                            for _ in range(batch)
                        ]
                        for fut in futures:
                            fut.result()
        self.write_metrics()

    def _provision_if_active(self) -> bool:
        if self._stop.is_set() or self.protocol.draining or not self.protocol.pressure_safe():
            return False
        if time.monotonic() < self._backoff_until:
            return False
        return self._provision_one()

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

        if self.store is not None:
            prov_identity = self._prov_identity(prov_id, incarnation)
            reserved = self.store.prov_reserve_free_slot(
                prov_id=prov_id,
                incarnation=incarnation,
                runtime_digest=self.runtime_digest,
                net_key_fn=lambda s: f'slot:{self.protocol.journal.host.boot_id}:{s}:{prov_id}',
                prov_ns_fn=lambda s, nk: self._sandbox_names(prov_identity, s, net_key=nk)[0],
                created_at_ms=now_ms,
            )
            if reserved is None:
                return False
            slot = int(reserved['slot'])
            net_key = reserved['net_key']
        else:
            with self.protocol.membership_lock:
                slot = self._pick_free_slot()
                if slot is None:
                    return False
                net_key = f'slot:{self.protocol.journal.host.boot_id}:{slot}:{prov_id}'
                try:
                    with self._tx() as db:
                        db.execute(
                            "INSERT INTO provisional_slots(prov_id,slot,incarnation,runtime_digest,state,created_at_ms,net_key) "
                            "VALUES(?,?,?,?,'PROVISIONING',?,?)",
                            (prov_id, slot, incarnation, self.runtime_digest, now_ms, net_key),
                        )
                except sqlite3.IntegrityError:
                    return False

        row = dict(prov_id=prov_id, slot=slot, incarnation=incarnation,
                   runtime_digest=self.runtime_digest, net_key=net_key)
        try:
            launch, unit = self.build_prov_unit(prov_id, incarnation, slot, self.runtime_digest, net_key=net_key)
            parent = Path(launch.work_directory).parent
            parent.mkdir(mode=0o700, exist_ok=True)
            os.chmod(parent, 0o711)
            work = Path(launch.work_directory)
            work.mkdir(mode=0o700, exist_ok=True)
            os.chown(work, launch.uid, launch.gid)
            socket_path = work / 'socket'
            socket_path.mkdir(mode=0o700, exist_ok=True)
            os.chown(socket_path, launch.uid, launch.gid)
            atomic_private_json(launch.config_path, empty_compute_config(jwks), launch.uid, sync_dir=False)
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

            pg_port = self.manifest['pg_port_base'] + slot
            self._sandbox_prepare(launch.identity, slot, pg_port, net_key=net_key)
            from dataclasses import replace as _replace
            warmup_unit = _replace(unit, limits=cell_limits('1', 64))
            receipt = self.protocol.driver.driver.start(warmup_unit, lambda: None)
            wait_empty_ready(unit.network_namespace, external_http_port=55434,
                             timeout_seconds=25.0, direct_host=launch.listen_address)
            self.protocol.driver.driver.update_limits_phase1(unit, unit.limits)
            self.protocol.driver.driver.update_limits_phase2(unit, unit.limits)
            pid = int(getattr(receipt, 'pid', 0) or (receipt.get('pid') if isinstance(receipt, dict) else 0) or 0)
            if self.store is not None:
                self.store.prov_mark_idle(prov_id, pid)
            else:
                with self._tx() as db:
                    db.execute(
                        "UPDATE provisional_slots SET state='IDLE', pid=? WHERE prov_id=? AND state='PROVISIONING'",
                        (pid, prov_id),
                    )
            with self._lock:
                self._consecutive_failures = 0
                self._backoff_until = 0.0
                self._last_error = ''
            self.write_metrics()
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
    def claim(self, allocation_id: str, runtime_digest: str | None = None,
              owner_key: str | None = None, target_ns_fn=None) -> dict | None:
        """Atomically pop one IDLE provisional slot and fence `target_ns` in `cell_slots`."""
        target_digest = runtime_digest or self.runtime_digest
        now_ms = int(time.time() * 1000)
        if self.store is not None:
            record = self.store.prov_claim(
                allocation_id=allocation_id,
                target_digest=target_digest,
                now_ms=now_ms,
                owner_key=owner_key,
                target_ns_fn=target_ns_fn,
            )
            if record is None:
                return None
        else:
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
        self.request_replenish()
        return record

    def mark_claimed(self, prov_id: str, allocation_id: str):
        if self.store is not None:
            self.store.prov_mark_claimed(prov_id, allocation_id)
        else:
            with self._tx() as db:
                db.execute(
                    "UPDATE provisional_slots SET state='CLAIMED', claimed_by=? WHERE prov_id=?",
                    (allocation_id, prov_id),
                )
        self.write_metrics()
        self.request_replenish()

    def abort_claim(self, slot_record: dict, target_identity: ComputeIdentity | None = None,
                    target_unit=None):
        """Guaranteed cleanup after a failed bind; leaves Catalog & Journal untouched."""
        prov_id = slot_record['prov_id']
        slot = int(slot_record['slot'])
        incarnation = slot_record['incarnation']
        net_key = slot_record.get('net_key')
        if self.store is not None and prov_id:
            self.store.prov_begin_recycle(prov_id)
        prov_identity = self._prov_identity(prov_id, incarnation)
        _, prov_unit = self.build_prov_unit(prov_id, incarnation, slot, slot_record['runtime_digest'],
                                            net_key=net_key)

        # 1. Stop both possible cgroups (0-PID proof).
        for u in (target_unit, prov_unit):
            if u is not None:
                try:
                    self.protocol.driver.driver.stop(u)
                except Exception:
                    pass
        # 2. Clean up pre-provisioned net_key fabric and any legacy rekeyed identity.
        for ident, key in ((prov_identity, net_key), (target_identity, None)):
            if ident is not None:
                try:
                    self._sandbox_cleanup(ident, slot, net_key=key)
                except Exception:
                    pass
        # 3. Clean work tree via atomic .trash rename.
        work_parent = Path(self.manifest['work_root']) / str(slot)
        self._remove_work_dir(work_parent)
        if self.store is not None:
            if prov_id:
                self.store.prov_finish_release(prov_id)
        else:
            with self._tx() as db:
                db.execute(
                    "UPDATE provisional_slots SET state='RELEASED' WHERE prov_id=?",
                    (prov_id,),
                )
        self.write_metrics()
        self.request_replenish()
