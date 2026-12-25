"""Unit and concurrency torture tests for unified `CellStateStore` (`cell_state.sqlite`)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from lakeon_compute_agent.daemon import NativeProtocol
from lakeon_compute_agent.journal import AgentJournal, JournalError
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity
from lakeon_compute_agent.protocol import ProtocolError
from lakeon_compute_agent.provisional_pool import ProvisionalPoolManager
from lakeon_compute_agent.runtime import Catalog
from lakeon_compute_agent.sandbox import Sandbox
from lakeon_compute_agent.state_store import CellStateStore


class CellStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.work_dir = self.root / 'work'
        self.work_dir.mkdir(mode=0o700)
        self.host = HostIdentity('cell-m-p0', 'boot-1', 1, 'overcommitted', 'cell-p0-v1', 32)
        self.db_path = self.state_dir / 'cell_state.sqlite'
        CellStateStore.initialize(self.db_path, self.host)
        self.store = CellStateStore(self.db_path, self.host)
        self.journal = AgentJournal.from_store(self.store)
        self.catalog = Catalog.from_store(self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _spec(self, idx: int, incarnation: str = 'inc-1', owner: str | None = None) -> AllocationSpec:
        ident = ComputeIdentity(f'alloc-{idx}', incarnation, self.host.host_id, self.host.boot_id, self.host.agent_epoch)
        return AllocationSpec(
            identity=ident,
            neon_tenant_id=f'{idx:032x}',
            neon_timeline_id=f'{(idx + 1000):032x}',
            mode='PRIMARY',
            owner_id=owner or f'owner-{idx}',
            compute_class=self.host.compute_class,
            policy_version=self.host.policy_version,
            spec_digest=f'{idx:064x}',
        )

    def test_single_sqlite_layout_and_preseeded_slots(self):
        # G0.3-1: Only cell_state.sqlite (+ WAL/SHM) exists; 32 FREE rows pre-seeded.
        files = {p.name for p in self.state_dir.iterdir()}
        self.assertIn('cell_state.sqlite', files)
        self.assertFalse(files & {'journal.sqlite', 'catalog.sqlite', 'provisional.sqlite'})
        self.assertIsInstance(self.journal, AgentJournal)
        self.assertIsInstance(self.catalog, Catalog)

        with self.store.read_tx() as db:
            total, free_cnt = db.execute(
                "SELECT COUNT(*), SUM(CASE WHEN state='FREE' THEN 1 ELSE 0 END) FROM cell_slots"
            ).fetchone()
        self.assertEqual(32, total)
        self.assertEqual(32, free_cnt)
        # Idempotent re-initialize succeeds for matching host and fails on mismatched host.
        CellStateStore.initialize(self.db_path, self.host)
        wrong_host = HostIdentity('other-host', 'boot-1', 1, 'overcommitted', 'cell-p0-v1', 32)
        with self.assertRaises(JournalError) as ctx:
            CellStateStore(self.db_path, wrong_host)
        self.assertEqual('HOST_IDENTITY_MISMATCH', ctx.exception.code)

    def test_concurrent_32_way_fast_start_and_mvcc_inventory_reads(self):
        # Seed 24 idle provisional slots across slots 0..23.
        now_ms = int(time.time() * 1000)
        for i in range(24):
            prov_id = f'prov-{i:02d}'
            reserved = self.store.prov_reserve_free_slot(
                prov_id=prov_id,
                incarnation=f'pinc-{i:02d}',
                runtime_digest='a' * 32,
                net_key_fn=lambda s: f'slot:boot-1:{s}:{prov_id}',
                prov_ns_fn=lambda s, _nk: f'lc-slot-{s}',
                created_at_ms=now_ms + i,
            )
            self.assertIsNotNone(reserved)
            self.assertTrue(self.store.prov_mark_idle(prov_id, 1000 + i))

        self.assertEqual(24, self.store.prov_state_counts()['idle'])

        stop_readers = threading.Event()
        reader_errors: list[Exception] = []
        read_snapshots = [0]

        def reader_loop():
            while not stop_readers.is_set():
                try:
                    cat_live, j_snap, slot_ns = self.store.snapshot_for_inventory()
                    # Every live active allocation's slot namespace must be present in slot_ns.
                    for alloc_id, desc in cat_live['descriptors'].items():
                        self.assertIn(f"lc-target-{desc['slot']}", slot_ns)
                    read_snapshots[0] += 1
                except Exception as exc:  # pragma: no cover
                    reader_errors.append(exc)
                    break

        readers = [threading.Thread(target=reader_loop, daemon=True) for _ in range(4)]
        for t in readers:
            t.start()

        barrier = threading.Barrier(32)

        def worker(idx: int):
            barrier.wait(timeout=5)
            claimed = self.store.prov_claim(
                allocation_id=f'alloc-{idx}',
                target_digest='a' * 32,
                now_ms=now_ms + 500,
                owner_key=f'PRIMARY:owner-{idx}',
                target_ns_fn=lambda s, _nk: f'lc-target-{s}',
            )
            if claimed is None:
                return ('NO_SLOT', idx)
            # Simulate parallel lock-free configure work while MVCC readers hammer the DB.
            time.sleep(0.01)
            spec = self._spec(idx)
            slot = claimed['slot']
            desc = dict(
                api_version=1,
                allocation=dict(
                    identity=dict(
                        allocation_id=spec.identity.allocation_id,
                        incarnation=spec.identity.incarnation,
                        host_id=self.host.host_id,
                        boot_id=self.host.boot_id,
                        agent_epoch=self.host.agent_epoch,
                    ),
                    neon_tenant_id=spec.neon_tenant_id,
                    neon_timeline_id=spec.neon_timeline_id,
                    mode=spec.mode,
                    owner_id=spec.owner_id,
                    compute_class=spec.compute_class,
                    policy_version=spec.policy_version,
                    spec_digest=spec.spec_digest,
                ),
                slot=slot,
                pg_host='10.43.49.22',
                pg_port=20000 + slot,
                execution_ref=spec.spec_digest,
            )
            self.store.commit_fast_start(
                spec=spec,
                request_hash=f'req-{idx}',
                slot=slot,
                expected_epoch=claimed['slot_epoch'],
                prov_id=claimed['prov_id'],
                descriptor=desc,
                target_ns=f'lc-target-{slot}',
                runtime_digest='a' * 32,
            )
            return ('OK', slot)

        with ThreadPoolExecutor(max_workers=32) as pool:
            outcomes = list(pool.map(worker, range(32)))

        stop_readers.set()
        for t in readers:
            t.join(timeout=2)

        self.assertEqual([], reader_errors)
        self.assertGreater(read_snapshots[0], 10)
        oks = [slot for status, slot in outcomes if status == 'OK']
        misses = [idx for status, idx in outcomes if status == 'NO_SLOT']
        self.assertEqual(24, len(oks))
        self.assertEqual(24, len(set(oks)))
        self.assertEqual(8, len(misses))
        self.assertEqual(0, self.store.prov_state_counts()['idle'])
        self.assertEqual(0, self.store.prov_state_counts()['claiming'])
        self.assertEqual(24, len(self.catalog.used_slots()))

    def test_mid_wake_revoke_fences_commit_and_recycles_slot_cleanly(self):
        now_ms = int(time.time() * 1000)
        reserved = self.store.prov_reserve_free_slot(
            prov_id='prov-race',
            incarnation='pinc-race',
            runtime_digest='b' * 32,
            net_key_fn=lambda s: f'slot:boot-1:{s}:prov-race',
            prov_ns_fn=lambda s, _nk: f'ns-prov-{s}',
            created_at_ms=now_ms,
        )
        self.store.prov_mark_idle('prov-race', 2222)

        claimed = self.store.prov_claim(
            allocation_id='alloc-99',
            target_digest='b' * 32,
            now_ms=now_ms + 10,
            owner_key='PRIMARY:owner-99',
            target_ns_fn=lambda s, _nk: f'ns-target-{s}',
        )
        self.assertIsNotNone(claimed)
        cslot = claimed['slot']
        # Both prov_ns and target_ns are fenced in cell_slots during PROV_CLAIMING.
        self.assertLessEqual({f'ns-prov-{cslot}', f'ns-target-{cslot}'}, self.store.active_slot_namespaces())

        # Control plane sends pre-emptive STOP/revoke while POST /configure is still in flight.
        spec = self._spec(99)
        self.journal.revoke(spec.identity)

        with self.assertRaises(ProtocolError) as ctx:
            self.store.commit_fast_start(
                spec=spec,
                request_hash='req-99',
                slot=cslot,
                expected_epoch=claimed['slot_epoch'],
                prov_id='prov-race',
                descriptor={'slot': cslot, 'allocation': {'identity': {'allocation_id': 'alloc-99'}}},
                target_ns=f'ns-target-{cslot}',
                runtime_digest='b' * 32,
            )
        self.assertEqual('ALLOCATION_REVOKED', ctx.exception.code)

        # Recycle keeps OS namespaces fenced until prov_finish_release runs.
        self.assertTrue(self.store.prov_begin_recycle('prov-race'))
        self.assertLessEqual({f'ns-prov-{cslot}', f'ns-target-{cslot}'}, self.store.active_slot_namespaces())
        self.store.prov_finish_release('prov-race')
        self.assertEqual(set(), self.store.active_slot_namespaces())

    def test_two_phase_stop_fences_slot_until_atomic_release_and_retains_tombstone(self):
        spec = self._spec(7)
        # Bound max_slots=2 so random slot selection across the 2 slots deterministically proves fencing.
        desc = self.catalog.reserve(
            'alloc-7',
            'hash-7',
            2,
            lambda s: {
                'slot': s,
                'pg_host': '10.43.49.22',
                'pg_port': 20000 + s,
                'execution_ref': spec.spec_digest,
                'allocation': {
                    'identity': {
                        'allocation_id': 'alloc-7',
                        'incarnation': 'inc-1',
                        'host_id': self.host.host_id,
                        'boot_id': self.host.boot_id,
                        'agent_epoch': self.host.agent_epoch,
                    }
                },
            },
            target_ns_fn=lambda s, _d: f'ns-cold-{s}',
        )
        first_slot = desc['slot']
        self.assertIn(first_slot, {0, 1})
        self.assertIn(f'ns-cold-{first_slot}', self.store.active_slot_namespaces())
        self.catalog.transition('alloc-7', 'PREPARED')
        self.journal.claim(spec)

        # Begin STOP: first_slot moves to STOPPING so no concurrent reserve can grab it during OS teardown.
        self.journal.revoke(spec.identity)
        self.store.begin_stop_slot('alloc-7', target_ns=f'ns-cold-{first_slot}')
        self.assertIn(f'ns-cold-{first_slot}', self.store.active_slot_namespaces())
        next_desc = self.catalog.reserve(
            'alloc-8',
            'hash-8',
            2,
            lambda s: {'slot': s, 'allocation': {'identity': {'allocation_id': 'alloc-8'}}},
        )
        other_slot = 1 - first_slot
        self.assertEqual(other_slot, next_desc['slot'])  # first_slot is fenced in STOPPING!
        with self.assertRaises(ProtocolError) as exhausted_ctx:
            self.catalog.reserve('alloc-extra', 'hash-extra', 2, lambda s: {})
        self.assertEqual('HOST_CAPACITY_EXHAUSTED', exhausted_ctx.exception.code)

        # Atomic stop completion frees first_slot while keeping alloc-7 STOPPED tombstone forever.
        self.store.commit_stop_atomic(spec.identity, 'e' * 64)
        self.assertNotIn(f'ns-cold-{first_slot}', self.store.active_slot_namespaces())
        self.assertEqual('STOPPED', self.journal.inspect('alloc-7')['state'])
        self.assertEqual('STOPPED', self.catalog.get('alloc-7')['state'])

        # first_slot is now the only FREE slot in [0, 2), reusable by a brand-new endpoint,
        # while alloc-7 stays permanently fenced.
        reused = self.catalog.reserve(
            'alloc-9',
            'hash-9',
            2,
            lambda s: {'slot': s, 'allocation': {'identity': {'allocation_id': 'alloc-9'}}},
        )
        self.assertEqual(first_slot, reused['slot'])
        with self.assertRaises(ProtocolError) as ctx:
            self.catalog.reserve('alloc-7', 'hash-7', 2, lambda s: {})
        self.assertEqual('ALLOCATION_REVOKED', ctx.exception.code)

    def test_random_slot_allocation_spreads_across_pool(self):
        picked = set()
        for idx in range(12):
            prov_id = f'prov-rnd-{idx}'
            res = self.store.prov_reserve_free_slot(
                prov_id=prov_id,
                incarnation=f'inc-{idx}',
                runtime_digest='d' * 32,
                net_key_fn=lambda s: f'nk-{s}',
                prov_ns_fn=lambda s, _nk: f'ns-{s}',
                created_at_ms=1000 + idx,
            )
            self.assertIsNotNone(res)
            picked.add(res['slot'])
            # Immediately release so all 32 slots are FREE again on the next draw.
            self.store.prov_finish_release(prov_id)
        # With uniform random selection over 32 slots across 12 independent draws, P(|picked| == 1) = (1/32)^11.
        self.assertGreater(len(picked), 1)

    def test_nested_write_tx_stop_commit_hook_atomicity(self):
        # Exercises the exact `with store.write_tx(): journal.complete_stop(...) + catalog.transition('STOPPED')`
        # pattern used by NativeProtocol.execute('STOP', ...) commit_stop_unified.
        spec = self._spec(11)
        self.catalog.reserve(
            'alloc-11', 'hash-11', self.host.max_slots,
            lambda s: {'slot': s, 'allocation': {'identity': {'allocation_id': 'alloc-11'}}},
            target_ns_fn=lambda s, _d: f'ns-nested-{s}',
        )
        self.catalog.transition('alloc-11', 'PREPARED')
        self.journal.claim(spec)
        self.journal.revoke(spec.identity)
        self.store.begin_stop_slot('alloc-11', target_ns='ns-nested-0')
        with self.store.write_tx():
            rec = self.journal.complete_stop(spec.identity, 'f' * 64)
            self.catalog.transition('alloc-11', 'STOPPED')
        self.assertEqual('STOPPED', rec['state'])
        self.assertEqual('STOPPED', self.catalog.get('alloc-11')['state'])
        self.assertEqual(set(), self.store.active_slot_namespaces())

    def test_provisional_pool_uses_unified_store_without_provisional_sqlite(self):
        manifest = dict(
            driver='cgroup',
            pg_launch='compute_ctl',
            state_root=str(self.state_dir),
            work_root=str(self.work_dir),
            cgroup_root=str(self.root / 'cgroup'),
            runtime_rootfs='/',
            runtime_artifacts='/usr/local',
            runtimes={'c' * 32: '/usr/local'},
            subnet='10.252.0.0/23',
            private_address='10.42.0.107',
            advertise_address='10.43.49.22',
            pg_port_base=20000,
            uid_base=200000,
            pg_sources=['127.0.0.1/32'],
            dns_servers=['10.43.0.10'],
            egress=[dict(address='10.43.0.10', protocol=p, port=53) for p in ('udp', 'tcp')],
            compute_cpus=[0, 1],
            nft_layout='vmap',
            provisional_pool=dict(
                enabled=True,
                min_idle=2,
                max_idle=4,
                replenish_debounce_seconds=0.35,
                runtime_digest='c' * 32,
            ),
        )
        proto = SimpleNamespace(
            state_store=self.store,
            manifest=manifest,
            driver_name='cgroup',
            pg_launch='compute_ctl',
            draining=False,
            journal=self.journal,
            catalog=self.catalog,
            sandbox=Sandbox(manifest),
            pressure_safe=lambda: True,
            driver=SimpleNamespace(driver=SimpleNamespace(
                inspect=lambda _u: None,
                stop=lambda _u: None,
            )),
        )
        pool = ProvisionalPoolManager(proto)
        self.assertFalse((self.state_dir / 'provisional.sqlite').exists())
        self.assertTrue((self.state_dir / 'provisional_metrics.json').exists())
        snap = json.loads((self.state_dir / 'provisional_metrics.json').read_text())
        self.assertEqual(0, snap['idle_count'])


if __name__ == '__main__':
    unittest.main()
