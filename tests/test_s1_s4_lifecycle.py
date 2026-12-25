"""P0.4 unit tests: canonical S1-S4 lifecycle, Option B autonomous S1<->S2 transitions,
resident_budget DRAM LRU S2->S3 eviction, pre-P0.4 SQLite cell_slots migration,
and 1-RPC S3 local-disk `resume-fast`.
"""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from lakeon_compute_agent.cell_sampler import Sampler, exposition
from lakeon_compute_agent.cgroup_driver import (
    CELL_SLICE,
    CgroupDriver,
    _page_aligned,
    _proc_tcp_established_clients,
)
from lakeon_compute_agent.daemon import NativeProtocol
from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity, canonical
from lakeon_compute_agent.resources import UnitSpec, cell_limits
from lakeon_compute_agent.runtime import Catalog
from lakeon_compute_agent.s2_lifecycle import S2LifecycleManager
from lakeon_compute_agent.sandbox import Sandbox
from lakeon_compute_agent.state_store import CellStateStore
from lakeon_compute_agent.supervisor import execution_digest
from lakeon_compute_agent.systemd_driver import DriverError


def _populate_cgroup_files(ep: Path, limits, populated: int = 1, anon: int = 64 * 1024**2, shmem: int = 128 * 1024**2):
    ep.mkdir(parents=True, exist_ok=True)
    for name, val in limits.cgroup_v2_files.items():
        (ep / name).write_text(str(val) + '\n')
    (ep / 'cgroup.events').write_text(f'populated {populated}\nfrozen 0\n')
    (ep / 'cgroup.procs').write_text('4242\n' if populated else '')
    (ep / 'cpu.stat').write_text('usage_usec 1000\nnr_periods 10\nnr_throttled 0\nthrottled_usec 0\n')
    (ep / 'memory.current').write_text(str(anon + shmem) + '\n')
    (ep / 'memory.stat').write_text(f'anon {anon}\nfile 4096\nshmem {shmem}\n')
    (ep / 'memory.events').write_text('low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n')
    (ep / 'pids.current').write_text('5\n' if populated else '0\n')


class S1S4LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)
        (self.state_dir / 'locks').mkdir(mode=0o700)
        self.work_dir = self.root / 'work'
        self.work_dir.mkdir(mode=0o711)
        self.cgroup_root = self.root / 'cgroup'
        (self.cgroup_root / CELL_SLICE).mkdir(parents=True)
        (self.cgroup_root / 'memory.max').write_text(str(4 * 1024**3) + '\n')
        self.host = HostIdentity('cell-m-p0', 'boot-1', 1, 'overcommitted', 'cell-p0-v1', 32)
        self.db_path = self.state_dir / 'cell_state.sqlite'
        CellStateStore.initialize(self.db_path, self.host)
        self.store = CellStateStore(self.db_path, self.host)
        self.journal = AgentJournal.from_store(self.store)
        self.catalog = Catalog.from_store(self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_pre_p04_cell_slots_schema_migrates_in_place_preserving_rows(self):
        self.store.close()
        legacy_states = (
            'FREE', 'PROV_PROVISIONING', 'PROV_IDLE', 'PROV_CLAIMING', 'PROV_RECYCLING',
            'PREPARING', 'PREPARED', 'ACTIVE', 'HIBERNATED', 'SUSPENDED', 'STOPPING',
        )
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript(f'''
                DROP INDEX IF EXISTS idx_cell_slots_alloc;
                DROP INDEX IF EXISTS idx_cell_slots_prov;
                DROP INDEX IF EXISTS idx_cell_slots_state_fifo;
                DROP TABLE cell_slots;
                CREATE TABLE cell_slots (
                    slot INTEGER PRIMARY KEY CHECK(slot>=0),
                    state TEXT NOT NULL CHECK(state IN {legacy_states!r}),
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
                    claiming_since_ms INTEGER
                );
            ''')
            for s in range(self.host.max_slots):
                conn.execute("INSERT INTO cell_slots(slot,state,slot_epoch) VALUES(?,'FREE',0)", (s,))
            conn.execute(
                "UPDATE cell_slots SET state='ACTIVE', slot_epoch=3, allocation_id='ep-legacy', target_ns='lakeon-abc' WHERE slot=5"
            )
            conn.commit()

        self.store = CellStateStore(self.db_path, self.host)
        self.assertEqual('ACTIVE', self.store.slot_state('ep-legacy'))
        self.assertIn('lakeon-abc', self.store.active_slot_namespaces())
        self.assertTrue(self.store.slot_transition_s2('ep-legacy', 123456))
        self.assertEqual('RESIDENT_IDLE', self.store.slot_state('ep-legacy'))
        self.assertEqual(
            {'s1_active_count': 0, 's2_resident_idle_count': 1, 's3_hibernated_count': 0},
            self.store.tier_state_counts(),
        )
        self.assertTrue(self.store.slot_promote_s1('ep-legacy', 123999))
        self.assertEqual('ACTIVE', self.store.slot_state('ep-legacy'))
        self.assertEqual(
            {'s1_active_count': 1, 's2_resident_idle_count': 0, 's3_hibernated_count': 0},
            self.store.tier_state_counts(),
        )

    def test_proc_tcp_established_clients_ignores_listen_and_loopback(self):
        proc_dir = self.root / 'proc'
        net_dir = proc_dir / '9001' / 'net'
        net_dir.mkdir(parents=True)
        # Row 0: LISTEN (0A) on 55433 (D889) -> ignored
        # Row 1: ESTABLISHED (01) from loopback 127.0.0.1 (0100007F) on 55433 -> ignored
        # Row 2: ESTABLISHED (01) from 10.252.0.1 (0100FC0A) on 55433 -> counted (1)
        # Row 3: ESTABLISHED (01) from 10.42.0.9 (09002A0A) on 55434 (D88A) -> wrong port, ignored
        (net_dir / 'tcp').write_text(
            '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
            '   0: 0200FC0A:D889 00000000:0000 0A 00000000:00000000 00:00000000 00000000 200000 0 10\n'
            '   1: 0100007F:D889 0100007F:C001 01 00000000:00000000 00:00000000 00000000 200000 0 11\n'
            '   2: 0200FC0A:D889 0100FC0A:C350 01 00000000:00000000 00:00000000 00000000 200000 0 12\n'
            '   3: 0200FC0A:D88A 09002A0A:C351 01 00000000:00000000 00:00000000 00000000 200000 0 13\n'
        )
        self.assertEqual(1, _proc_tcp_established_clients(9001, 55433, proc_root=proc_dir))

    def test_cgroup_driver_s1_s2_limit_transitions_and_strict_readback(self):
        ident = ComputeIdentity('ep-s2', 'inc-1', self.host.host_id, self.host.boot_id, 1)
        limits = cell_limits('1', 64)
        unit = UnitSpec(ident, 200000, 200000, ('/usr/bin/bwrap',), str(self.work_dir), limits,
                        network_namespace='/run/netns/lakeon-' + 'a' * 16)
        driver = CgroupDriver(self.host, self.state_dir / 'locks', root=self.cgroup_root)
        ep = driver.slot_path(unit)
        _populate_cgroup_files(ep, limits)

        with patch.object(driver, '_locked', side_effect=lambda _s: nullcontext()):
            # S1 active readback passes both strict S1 and S1/S2 inspect modes.
            driver._check_limits(unit, ep, allow_s2_idle=False)
            driver._check_limits(unit, ep, allow_s2_idle=True)

            # Demote S1 -> S2: cpu.weight=1, memory.low=0, while hard ceilings remain intact.
            self.assertTrue(driver.apply_s2_idle_limits(unit))
            self.assertEqual('1', (ep / 'cpu.weight').read_text().strip())
            self.assertEqual('0', (ep / 'memory.low').read_text().strip())
            driver._check_limits(unit, ep, allow_s2_idle=True)
            with self.assertRaises(DriverError):
                driver._check_limits(unit, ep, allow_s2_idle=False)

            # Half-drifted state (cpu.weight=1, memory.low=256MiB) must fail closed!
            (ep / 'memory.low').write_text(str(_page_aligned(limits.memory_min_bytes)) + '\n')
            with self.assertRaises(DriverError):
                driver._check_limits(unit, ep, allow_s2_idle=True)

            # Promote S2 -> S1 restores exact plan cpu.weight=100 and memory.low=256MiB.
            self.assertTrue(driver.restore_s1_active_limits(unit))
            self.assertEqual('100', (ep / 'cpu.weight').read_text().strip())
            self.assertEqual(str(_page_aligned(limits.memory_min_bytes)), (ep / 'memory.low').read_text().strip())

    def test_autonomous_option_b_s1_s2_and_resident_budget_lru_s3_eviction(self):
        manifest = dict(
            driver='cgroup',
            pg_launch='compute_ctl',
            cell_class='m',
            state_root=str(self.state_dir),
            work_root=str(self.work_dir),
            cgroup_root=str(self.cgroup_root),
            runtime_rootfs='/',
            runtime_artifacts='/usr/local',
            runtimes={'a' * 32: '/usr/local'},
            subnet='10.252.0.0/23',
            private_address='10.42.0.113',
            advertise_address='10.43.49.22',
            pg_port_base=20000,
            uid_base=200000,
            pg_sources=['127.0.0.1/32'],
            dns_servers=['10.43.0.10'],
            egress=[dict(address='10.43.0.10', protocol=p, port=53) for p in ('udp', 'tcp')],
            compute_cpus=[0, 1, 2, 3],
            nft_layout='vmap',
            s2_idle=dict(
                enabled=True,
                idle_seconds=5.0,
                reconcile_interval_seconds=0.2,
                wake_cpu_usec_per_sec=15_000,
                resident_eviction_enabled=False,
            ),
        )
        cgroup_driver = CgroupDriver(self.host, self.state_dir / 'locks', root=self.cgroup_root)
        active_clients = {'ep-1': 0, 'ep-2': 0}
        hibernated_calls = []

        proto = object.__new__(NativeProtocol)
        proto.manifest = manifest
        proto.state_store = self.store
        proto.journal = self.journal
        proto.catalog = self.catalog
        proto.sandbox = Sandbox(manifest)
        proto.driver_name = 'cgroup'
        proto.pg_launch = 'compute_ctl'
        proto.draining = False
        proto.endpoint_locks = [threading.RLock() for _ in range(16)]
        proto.driver = SimpleNamespace(driver=cgroup_driver)

        def hibernate_stub(alloc_id):
            ident = ComputeIdentity(alloc_id, 'inc-1', self.host.host_id, self.host.boot_id, 1)
            hibernated_calls.append(alloc_id)
            ep_dir = self.cgroup_root / CELL_SLICE / f'ep-{alloc_id}'
            if ep_dir.exists():
                for child in ep_dir.iterdir():
                    child.unlink()
                ep_dir.rmdir()
            return self.journal.park(ident, 'b' * 64, 'HIBERNATED')

        proto.hibernate_internal_locked = hibernate_stub

        # Seed two 1cu endpoints in S1 ACTIVE (each holding 300 MiB anon+shmem => 600 MiB total).
        limits = cell_limits('1', 64)
        for idx, alloc_id in enumerate(('ep-1', 'ep-2')):
            ident = ComputeIdentity(alloc_id, 'inc-1', self.host.host_id, self.host.boot_id, 1)
            base_alloc = dict(
                identity=asdict(ident),
                neon_tenant_id=f'{idx + 1:032x}',
                neon_timeline_id=f'{idx + 101:032x}',
                mode='PRIMARY',
                owner_id=f'owner-{idx}',
                compute_class='overcommitted',
                policy_version='cell-p0-v1',
                spec_digest='0' * 64,
            )
            desc = dict(
                api_version=1,
                allocation=base_alloc,
                slot=idx,
                work_mount_version=1,
                pg_host='10.43.49.22',
                pg_port=20000 + idx,
                plan_cu='1',
                max_connections=64,
                config_digest='c' * 64,
            )
            unit = proto.unit(desc)
            desc['execution_ref'] = execution_digest(unit)
            desc['allocation']['spec_digest'] = desc['execution_ref']
            self.catalog.reserve_at_slot(alloc_id, f'hash-{idx}', idx, lambda _s, d=desc: d, target_ns=f'ns-{idx}')
            self.catalog.transition(alloc_id, 'PREPARED')
            spec = AllocationSpec(identity=ident, **{k: v for k, v in desc['allocation'].items() if k != 'identity'})
            self.journal.claim(spec)
            _populate_cgroup_files(cgroup_driver.slot_path(unit), limits, anon=100 * 1024**2, shmem=200 * 1024**2)

        mgr = S2LifecycleManager(proto)
        with patch.object(cgroup_driver, '_locked', side_effect=lambda _s: nullcontext()), \
                patch.object(cgroup_driver, 'established_pg_clients', side_effect=lambda u, _p=55433: active_clients[u.identity.allocation_id]):
            # Touch at t=10_000, then ep-1 goes idle at t=16_000 while ep-2 has a client at t=12_000.
            self.store.slot_touch_active('ep-1', 10_000, force=True)
            self.store.slot_touch_active('ep-2', 12_000, force=True)
            r1 = mgr.reconcile_once(now_ms=15_500)
            self.assertEqual(1, r1['demoted'])
            self.assertEqual('RESIDENT_IDLE', self.store.slot_state('ep-1'))
            self.assertEqual('ACTIVE', self.store.slot_state('ep-2'))
            self.assertEqual('1', (self.cgroup_root / CELL_SLICE / 'ep-ep-1' / 'cpu.weight').read_text().strip())
            self.assertEqual('0', (self.cgroup_root / CELL_SLICE / 'ep-ep-1' / 'memory.low').read_text().strip())

            # At t=18_000 ep-2 also goes idle into S2 (s2_since_ms: ep-1=15_500, ep-2=18_000).
            r2 = mgr.reconcile_once(now_ms=18_000)
            self.assertEqual(1, r2['demoted'])
            self.assertEqual('RESIDENT_IDLE', self.store.slot_state('ep-2'))

            # Client hits ep-2's open door -> Option B autonomously promotes ep-2 back to S1!
            active_clients['ep-2'] = 1
            r3 = mgr.reconcile_once(now_ms=18_200)
            self.assertEqual(1, r3['promoted'])
            self.assertEqual('ACTIVE', self.store.slot_state('ep-2'))
            self.assertEqual('100', (self.cgroup_root / CELL_SLICE / 'ep-ep-2' / 'cpu.weight').read_text().strip())

            # Verify pre-S2 CPU usage or pre-existing idle pooled socket does NOT cause a false bounce
            # after record_s2_entry(), while new query CPU delta on that pooled socket DOES promote!
            ep2_cpu_stat = self.cgroup_root / CELL_SLICE / 'ep-ep-2' / 'cpu.stat'
            ep2_cpu_stat.write_text('usage_usec 95000\nnr_periods 10\nnr_throttled 0\nthrottled_usec 0\n')
            active_clients['ep-2'] = 1  # 1 idle pooled connection already open when entering S2
            ep2_unit = proto.unit(self.catalog.get('ep-2'))
            self.assertTrue(cgroup_driver.apply_s2_idle_limits(ep2_unit))
            self.assertTrue(self.store.slot_transition_s2('ep-2', 20_000))
            mgr.record_s2_entry('ep-2', ep2_unit)
            time.sleep(0.05)
            # Tick with 0 new CPU and still 1 idle pooled socket -> stays in S2!
            r_stay = mgr.reconcile_once(now_ms=20_200)
            self.assertEqual(0, r_stay['promoted'])
            self.assertEqual('RESIDENT_IDLE', self.store.slot_state('ep-2'))
            # Now query executes on that same pooled socket (+5,000 usec over 0.05s = 100,000 usec/s) -> promotes to S1!
            time.sleep(0.05)
            ep2_cpu_stat.write_text('usage_usec 100000\nnr_periods 11\nnr_throttled 0\nthrottled_usec 0\n')
            r_pool_wake = mgr.reconcile_once(now_ms=20_400)
            self.assertEqual(1, r_pool_wake['promoted'])
            self.assertEqual('ACTIVE', self.store.slot_state('ep-2'))

            # Demote ep-2 again at t=26_500 (now ep-1 is oldest S2 at 15_500, ep-2 is newer S2 at 26_500).
            active_clients['ep-2'] = 0
            mgr.reconcile_once(now_ms=26_500)
            self.assertEqual(2, self.store.tier_state_counts()['s2_resident_idle_count'])

            # Enable DRAM resident_budget watermark at 400 MiB (current usage is 600 MiB -> must evict oldest S2 = ep-1 to S3!).
            mgr.resident_eviction_enabled = True
            mgr.explicit_watermark_bytes = 400 * 1024**2
            r4 = mgr.reconcile_once(now_ms=24_500)
            self.assertEqual(1, r4['evicted'])
            self.assertEqual(['ep-1'], hibernated_calls)
            self.assertEqual('HIBERNATED', self.store.slot_state('ep-1'))
            self.assertEqual('RESIDENT_IDLE', self.store.slot_state('ep-2'))

        # Verify Prometheus exposition includes canonical tier gauges and counters.
        sampler = Sampler(root=self.cgroup_root, interval=0.5, tier_metrics_provider=mgr.summary)
        prom = exposition(sampler.collect())
        self.assertIn('cell_tier_endpoints{tier="s2_resident_idle"} 1', prom)
        self.assertIn('cell_tier_endpoints{tier="s3_hibernated"} 1', prom)
        self.assertIn('cell_s2_transitions_total{kind="evict_s2_to_s3"} 1', prom)

    def test_s3_resume_fast_enables_skip_catalog_updates_and_wakes_in_one_rpc(self):
        slot_dir = self.work_dir / '0'
        (slot_dir / 'work' / 'pgdata').mkdir(parents=True)
        (slot_dir / 'work' / 'socket').mkdir(parents=True)
        (slot_dir / 'work' / 'pgdata' / 'PG_VERSION').write_text('17\n')
        cfg_path = slot_dir / 'config.json'
        cfg_path.write_text(json.dumps({'spec': {'mode': 'Primary', 'skip_pg_catalog_updates': False}}))

        manifest = dict(
            driver='cgroup',
            pg_launch='compute_ctl',
            cell_class='m',
            state_root=str(self.state_dir),
            work_root=str(self.work_dir),
            cgroup_root=str(self.cgroup_root),
            runtime_rootfs='/',
            runtime_artifacts='/opt/runtime',
            subnet='10.252.0.0/23',
            private_address='10.42.0.113',
            advertise_address='10.43.49.22',
            pg_port_base=20000,
            uid_base=os.geteuid(),
            pg_sources=['127.0.0.1/32'],
            dns_servers=['10.43.0.10'],
            egress=[dict(address='10.43.0.10', protocol=p, port=53) for p in ('udp', 'tcp')],
            compute_cpus=[0, 1, 2, 3],
            nft_layout='vmap',
        )
        proto = object.__new__(NativeProtocol)
        proto.manifest = manifest
        proto.state_store = self.store
        proto.journal = self.journal
        proto.catalog = self.catalog
        proto.sandbox = Sandbox(manifest)
        proto.driver_name = 'cgroup'
        proto.pg_launch = 'compute_ctl'
        proto.draining = False
        proto._inventory_cache = None
        proto.endpoint_locks = [threading.RLock()]
        proto.pressure_safe = lambda: True
        proto.gate = SimpleNamespace(check=lambda cmd: None, now_ms=lambda: int(time.time() * 1000))

        ident = ComputeIdentity('alloc-s3', 'inc-1', self.host.host_id, self.host.boot_id, 1)
        raw_alloc = dict(
            identity=asdict(ident),
            neon_tenant_id='1' * 32,
            neon_timeline_id='2' * 32,
            mode='PRIMARY',
            owner_id='db-s3',
            compute_class='overcommitted',
            policy_version='cell-p0-v1',
        )
        desc = dict(
            api_version=1,
            allocation=dict(raw_alloc, spec_digest='0' * 64),
            slot=0,
            work_mount_version=1,
            pg_host='10.43.49.22',
            pg_port=20000,
            plan_cu='0.25',
            max_connections=64,
            net_key='slot:boot-1:0:prov-0',
            config_digest='d' * 64,
        )
        unit = proto.unit(desc)
        desc['execution_ref'] = execution_digest(unit)
        desc['allocation']['spec_digest'] = desc['execution_ref']
        self.catalog.reserve_at_slot('alloc-s3', 'hash-s3', 0, lambda _s: desc, target_ns='ns-0')
        self.catalog.transition('alloc-s3', 'PREPARED')
        full_spec = AllocationSpec(identity=ident, spec_digest=desc['execution_ref'],
                                   **{k: v for k, v in raw_alloc.items() if k != 'identity'})
        self.journal.claim(full_spec)
        self.journal.park(ident, 'e' * 64, 'HIBERNATED')
        self.assertEqual('HIBERNATED', self.store.slot_state('alloc-s3'))

        events = []
        running = [False]
        fake_driver = SimpleNamespace(
            inspect=lambda u: {'pid': 555} if running[0] else None,
            start=lambda u, auth: (auth(), running.__setitem__(0, True), events.append(('start', u.limits.cpu_max_millis))),
            update_limits_phase1=lambda u, lim: events.append(('p1', lim.cpu_max_millis)),
            update_limits_phase2=lambda u, lim: events.append(('p2', lim.cpu_max_millis)),
        )
        proto.driver = SimpleNamespace(driver=fake_driver)
        launch = proto.launch(desc)
        obs_sql = dict(
            tenant_id='1' * 32,
            timeline_id='2' * 32,
            port='55433',
            unix_socket_directories=launch.socket_directory,
            listen_addresses=launch.listen_address,
            default_transaction_read_only='off',
        )
        now_ms = int(time.time() * 1000)
        body = canonical(dict(
            api_version=1,
            command_id='res-1',
            issued_at_ms=now_ms,
            expires_at_ms=now_ms + 30000,
            allocation=raw_alloc,
            timeout_ms=10000,
        ))
        def write_json_no_chown(path, value, _uid=0, sync_dir=True):
            Path(path).write_text(canonical(value))

        with patch.object(proto.sandbox, 'ensure_namespace', return_value=False), \
                patch('lakeon_compute_agent.daemon.atomic_private_json', side_effect=write_json_no_chown), \
                patch('lakeon_compute_agent.readiness.transport', return_value=(lambda _sql, _t: obs_sql, 'libpq:ctypes_libpq')):
            res = proto.resume_fast('alloc-s3', body, lambda: None)

        self.assertTrue(res['fast_path'])
        self.assertEqual('s3_local_disk', res['source'])
        self.assertTrue(res['skip_pg_catalog_updates'])
        self.assertTrue(res['startup_boosted'])
        self.assertEqual('libpq:ctypes_libpq', res['readiness_transport'])
        self.assertEqual(20000, res['pg']['pg_port'])
        self.assertEqual('STARTING', res['observation']['state'])
        self.assertEqual('ACTIVE', self.store.slot_state('alloc-s3'))
        self.assertTrue(json.loads(cfg_path.read_text())['spec']['skip_pg_catalog_updates'])
        self.assertEqual([('start', 1200), ('p1', 300), ('p2', 300)], events)


if __name__ == '__main__':
    unittest.main()
