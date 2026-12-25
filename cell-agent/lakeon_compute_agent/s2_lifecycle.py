"""Autonomous Option B S1 <-> S2 warm-idle lifecycle and DRAM LRU S2 -> S3 eviction (P0.4).

Canonical 4-Tier Endpoint State Machine:
  - S1 (ACTIVE):        postmaster running active SQL; full plan cpu.weight & memory.low.
  - S2 (RESIDENT_IDLE): postmaster stays alive in DRAM with open slot door (:20000+slot),
                        cpu.weight = 1, memory.low = 0, memory.swap.max = 0. Incoming SQL
                        hits the open door directly (~8 ms, zero control-plane wake RPC)
                        and this manager autonomously restores S1 cgroup protections.
  - S3 (HIBERNATED):    postmaster stopped (0 PIDs, 0 DRAM); PGDATA + LFC + net_key kept
                        on local NVMe/EVS for 1-RPC `resume-fast` wake.
  - S4 (SUSPENDED):     local slot recycled to FREE; wakes onto any Cell's PROV_IDLE slot.
"""
from __future__ import annotations

import json
from pathlib import Path
import threading
import time

from .cgroup_driver import CELL_SLICE, SLOT_PREFIX


def _read_int(path: Path) -> int:
    try:
        raw = path.read_text().strip()
        return int(raw) if raw.isdigit() else 0
    except OSError:
        return 0


def _read_mem_stat(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                result[parts[0]] = int(parts[1])
    except OSError:
        pass
    return result


class S2LifecycleManager:
    """Background reconciler for Option B S1 <-> S2 transitions and resident_budget S2 -> S3 LRU eviction."""

    def __init__(self, protocol):
        self.protocol = protocol
        self.store = getattr(protocol, 'state_store', None)
        self.manifest = protocol.manifest
        cfg = self.manifest.get('s2_idle') or {}
        self.enabled = (
            bool(cfg.get('enabled', True))
            and protocol.driver_name == 'cgroup'
            and self.store is not None
        )
        self.idle_seconds = max(0.5, float(cfg.get('idle_seconds', 60.0)))
        self.reconcile_interval = max(0.1, min(5.0, float(cfg.get('reconcile_interval_seconds', 0.5))))
        self.wake_cpu_usec_per_sec = max(1_000, int(cfg.get('wake_cpu_usec_per_sec', 15_000)))
        self.resident_eviction_enabled = bool(cfg.get('resident_eviction_enabled', True))
        self.resident_watermark_ratio = min(0.98, max(0.10, float(cfg.get('resident_watermark_ratio', 0.85))))
        explicit_wm = cfg.get('resident_watermark_bytes')
        self.explicit_watermark_bytes = int(explicit_wm) if explicit_wm is not None else None

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._prev_cpu_samples: dict[str, tuple[int, float]] = {}
        self._s2_baseline_clients: dict[str, int] = {}

        self.demotions_total = 0
        self.promotions_total = 0
        self.lru_evictions_total = 0
        self.last_reconcile_ms = 0

    def start(self):
        if not self.enabled or self._thread is not None:
            return self
        self._stop.clear()

        def loop():
            while not self._stop.is_set():
                try:
                    self.reconcile_once()
                except Exception:
                    pass
                self._stop.wait(self.reconcile_interval)

        self._thread = threading.Thread(target=loop, name='cell-s2-lifecycle', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _resident_watermark_bytes(self) -> tuple[int, int]:
        """Return (watermark_bytes, active_anon_shmem_bytes) across resident tenant cgroups."""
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
        resident_budget = max(0, mem_max - cell_reserve)
        watermark = (
            self.explicit_watermark_bytes
            if self.explicit_watermark_bytes is not None
            else int(resident_budget * self.resident_watermark_ratio)
        )

        tenant_anon_shmem = 0
        if slice_path.is_dir():
            for entry in slice_path.iterdir():
                if not entry.name.startswith(SLOT_PREFIX) or not entry.is_dir():
                    continue
                ep_name = entry.name[len(SLOT_PREFIX):]
                if ep_name.startswith('prov-'):
                    continue
                stat_map = _read_mem_stat(entry / 'memory.stat')
                tenant_anon_shmem += stat_map.get('anon', 0) + stat_map.get('shmem', 0)
        return watermark, tenant_anon_shmem

    def _read_cpu_usage_usec(self, cgroup_driver, unit) -> int | None:
        path = cgroup_driver.slot_path(unit)
        cpu_stat_path = path / 'cpu.stat'
        try:
            for line in cpu_stat_path.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == 'usage_usec' and parts[1].isdigit():
                    return int(parts[1])
        except OSError:
            return None
        return None

    def record_s2_entry(self, alloc_id: str, unit):
        """Snapshot CPU counter and idle client socket baseline at the exact S1 -> S2 transition.

        Prevents pre-S2 CPU cycles (or already-idle pooled connections) from falsely triggering
        an immediate S2 -> S1 bounce on the next background tick, while still promoting
        immediately if a new connection arrives or any SQL query executes on a pooled socket.
        """
        cgroup_driver = self.protocol.driver.driver
        usage_usec = self._read_cpu_usage_usec(cgroup_driver, unit)
        clients = cgroup_driver.established_pg_clients(unit, 55433)
        now_mono = time.monotonic()
        with self._lock:
            if usage_usec is not None:
                self._prev_cpu_samples[alloc_id] = (usage_usec, now_mono)
            else:
                self._prev_cpu_samples.pop(alloc_id, None)
            self._s2_baseline_clients[alloc_id] = clients

    def _cpu_rate_usec_per_sec(self, alloc_id: str, cgroup_driver, unit, now_mono: float) -> float:
        usage_usec = self._read_cpu_usage_usec(cgroup_driver, unit)
        if usage_usec is None:
            return 0.0
        with self._lock:
            prev = self._prev_cpu_samples.get(alloc_id)
            self._prev_cpu_samples[alloc_id] = (usage_usec, now_mono)
        if prev is None:
            return 0.0
        prev_usec, prev_mono = prev
        dt = now_mono - prev_mono
        if dt <= 0.02 or usage_usec < prev_usec:
            return 0.0
        return (usage_usec - prev_usec) / dt

    def reconcile_once(self, now_ms: int | None = None) -> dict:
        if not self.enabled or self.store is None:
            return dict(promoted=0, demoted=0, evicted=0)
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        now_mono = time.monotonic()
        cgroup_driver = self.protocol.driver.driver
        rows = self.store.resident_slot_rows()
        live_ids = {r['allocation_id'] for r in rows if r.get('allocation_id')}
        with self._lock:
            for stale_key in list(self._prev_cpu_samples):
                if stale_key not in live_ids:
                    self._prev_cpu_samples.pop(stale_key, None)
            for stale_key in list(self._s2_baseline_clients):
                if stale_key not in live_ids:
                    self._s2_baseline_clients.pop(stale_key, None)

        promoted = 0
        demoted = 0
        evicted = 0
        idle_threshold_ms = int(self.idle_seconds * 1000)

        for row in rows:
            alloc_id = row['allocation_id']
            raw_desc = row['descriptor_json']
            if not alloc_id or not raw_desc:
                continue
            try:
                descriptor = json.loads(raw_desc)
                unit = self.protocol.unit(descriptor)
            except Exception:
                continue

            clients = cgroup_driver.established_pg_clients(unit, 55433)
            cpu_rate = self._cpu_rate_usec_per_sec(alloc_id, cgroup_driver, unit, now_mono)

            state = row['state']
            if state == 'RESIDENT_IDLE':
                with self._lock:
                    base_clients = self._s2_baseline_clients.get(alloc_id)
                    if base_clients is None:
                        base_clients = clients
                        self._s2_baseline_clients[alloc_id] = clients
                    elif clients < base_clients:
                        # An idle pooled connection closed while parked in S2; lower the baseline
                        # so a subsequent fresh connection is detected immediately.
                        self._s2_baseline_clients[alloc_id] = clients
                        base_clients = clients
                s2_wake_signal = (clients > base_clients) or (cpu_rate >= self.wake_cpu_usec_per_sec)
                if s2_wake_signal:
                    ep_lock = self.protocol.endpoint_lock(alloc_id)
                    if ep_lock.acquire(blocking=False):
                        try:
                            if cgroup_driver.restore_s1_active_limits(unit):
                                if self.store.slot_promote_s1(alloc_id, now_ms):
                                    promoted += 1
                                    with self._lock:
                                        self.promotions_total += 1
                                        self._s2_baseline_clients.pop(alloc_id, None)
                        except Exception:
                            pass
                        finally:
                            ep_lock.release()
            elif state == 'ACTIVE':
                s1_active_signal = (clients > 0) or (cpu_rate >= self.wake_cpu_usec_per_sec)
                if s1_active_signal:
                    self.store.slot_touch_active(alloc_id, now_ms)
                else:
                    last_active = row['last_active_ms']
                    if last_active is None:
                        self.store.slot_touch_active(alloc_id, now_ms, force=True)
                    elif now_ms - int(last_active) >= idle_threshold_ms:
                        ep_lock = self.protocol.endpoint_lock(alloc_id)
                        if ep_lock.acquire(blocking=False):
                            try:
                                if cgroup_driver.established_pg_clients(unit, 55433) == 0:
                                    if cgroup_driver.apply_s2_idle_limits(unit):
                                        if self.store.slot_transition_s2(alloc_id, now_ms):
                                            self.record_s2_entry(alloc_id, unit)
                                            demoted += 1
                                            with self._lock:
                                                self.demotions_total += 1
                            except Exception:
                                pass
                            finally:
                                ep_lock.release()

        if self.resident_eviction_enabled and not self.protocol.draining:
            watermark_bytes, used_bytes = self._resident_watermark_bytes()
            if watermark_bytes > 0 and used_bytes > watermark_bytes:
                s2_candidates = [
                    r for r in self.store.resident_slot_rows()
                    if r['state'] == 'RESIDENT_IDLE' and r.get('allocation_id') and r.get('descriptor_json')
                ]
                s2_candidates.sort(key=lambda r: (r['s2_since_ms'] if r['s2_since_ms'] is not None else 0, r['slot']))
                for cand in s2_candidates:
                    if used_bytes <= watermark_bytes:
                        break
                    alloc_id = cand['allocation_id']
                    ep_lock = self.protocol.endpoint_lock(alloc_id)
                    if not ep_lock.acquire(blocking=False):
                        continue
                    try:
                        if self.store.slot_state(alloc_id) != 'RESIDENT_IDLE':
                            continue
                        descriptor = json.loads(cand['descriptor_json'])
                        unit = self.protocol.unit(descriptor)
                        if cgroup_driver.established_pg_clients(unit, 55433) > 0:
                            continue
                        ep_path = cgroup_driver.slot_path(unit)
                        stat_map = _read_mem_stat(ep_path / 'memory.stat') if ep_path.is_dir() else {}
                        reclaimed_est = max(32 * 1024 * 1024, stat_map.get('anon', 0) + stat_map.get('shmem', 0))
                        self.protocol.hibernate_internal_locked(alloc_id)
                        used_bytes = max(0, used_bytes - reclaimed_est)
                        evicted += 1
                        with self._lock:
                            self.lru_evictions_total += 1
                    except Exception:
                        continue
                    finally:
                        ep_lock.release()

        self.last_reconcile_ms = now_ms
        return dict(promoted=promoted, demoted=demoted, evicted=evicted)

    def summary(self) -> dict:
        counts = (
            self.store.tier_state_counts()
            if self.store is not None
            else dict(s1_active_count=0, s2_resident_idle_count=0, s3_hibernated_count=0)
        )
        watermark_bytes, used_bytes = self._resident_watermark_bytes() if self.enabled else (0, 0)
        with self._lock:
            return dict(
                enabled=self.enabled,
                mode='option_b_autonomous_open_door',
                idle_seconds=self.idle_seconds,
                wake_cpu_usec_per_sec=self.wake_cpu_usec_per_sec,
                resident_eviction_enabled=self.resident_eviction_enabled,
                resident_watermark_bytes=watermark_bytes,
                resident_anon_shmem_bytes=used_bytes,
                demotions_total=self.demotions_total,
                promotions_total=self.promotions_total,
                lru_evictions_total=self.lru_evictions_total,
                last_reconcile_ms=self.last_reconcile_ms,
                **counts,
            )
