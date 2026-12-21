"""Unit tests for P0.1 cell-autonomous provisional compute pool."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock

from lakeon_compute_agent.cell_sampler import exposition
from lakeon_compute_agent.model import HostIdentity
from lakeon_compute_agent.neon import NeonError, empty_compute_config, validate_jwks_file
from lakeon_compute_agent.provisional_pool import ProvisionalPoolManager
from lakeon_compute_agent.runtime import Catalog


class _FakeProtocol:
    def __init__(self, tmpdir: Path, cfg: dict):
        self.driver_name = 'cgroup'
        self.pg_launch = 'compute_ctl'
        self.draining = False
        self._pressure_ok = True
        self.manifest = {
            'state_root': str(tmpdir / 'state'),
            'work_root': str(tmpdir / 'work'),
            'runtime_rootfs': str(tmpdir / 'rootfs'),
            'runtime_artifacts': '/opt/lakebase/runtimes/pg17-a',
            'runtimes': {'a' * 64: '/opt/lakebase/runtimes/pg17-a'},
            'uid_base': 200000,
            'pg_port_base': 20000,
            'dns_servers': ['10.96.0.10'],
            'cgroup_root': str(tmpdir / 'cgroup'),
            'provisional_pool': cfg,
        }
        (tmpdir / 'state').mkdir(parents=True, exist_ok=True)
        (tmpdir / 'work').mkdir(parents=True, exist_ok=True)
        (tmpdir / 'cgroup' / 'cell.slice').mkdir(parents=True, exist_ok=True)
        (tmpdir / 'cgroup' / 'memory.max').write_text(str(8 * 1024**3))

        self.journal = MagicMock()
        self.journal.host = HostIdentity(
            host_id='cell-test-0',
            boot_id='00000000-0000-0000-0000-000000000001',
            agent_epoch=1,
            compute_class='overcommitted',
            policy_version='cell-p0-v1',
            max_slots=64,
        )
        self.journal.live_snapshot.return_value = {'revision': 1, 'allocations': []}
        Catalog.initialize(tmpdir / 'state' / 'catalog.sqlite')
        self.catalog = Catalog(tmpdir / 'state' / 'catalog.sqlite')
        self.sandbox = MagicMock()
        self.sandbox.names.side_effect = lambda ident, slot: (
            f'lakeon-{ident.allocation_id[:12]}',
            f'lv{slot}',
            f'ln{slot}',
            f'lakeon_{slot}',
            f'10.252.0.{slot + 2}',
        )
        self.sandbox.namespace_in_view.return_value = True
        self.driver = MagicMock()
        self.driver.driver.inspect.return_value = {'pid': 12345}
        self.membership_lock = __import__('threading').RLock()

    def pressure_safe(self):
        return self._pressure_ok

    def runtime_path(self, digest_value=None):
        return '/opt/lakebase/runtimes/pg17-a'


class ProvisionalPoolTests(unittest.TestCase):
    def test_validate_jwks_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'jwk.json'
            p.write_text(json.dumps({'kty': 'RSA', 'alg': 'PS256', 'kid': 'k1', 'n': 'abc', 'e': 'AQAB'}))
            jwks = validate_jwks_file(str(p))
            self.assertEqual(len(jwks['keys']), 1)
            self.assertEqual(empty_compute_config(jwks)['spec'], None)

            bad = Path(d) / 'bad.json'
            bad.write_text('{not json')
            with self.assertRaises(NeonError):
                validate_jwks_file(str(bad))
            with self.assertRaises(NeonError):
                validate_jwks_file(str(Path(d) / 'missing.json'))

    def test_budget_caps_and_claiming_sweeper(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            jwk = tmp / 'jwk.json'
            jwk.write_text(json.dumps({'kty': 'RSA', 'kid': 'k1'}))
            proto = _FakeProtocol(tmp, {
                'enabled': True,
                'min_idle': 4,
                'max_idle': 12,
                'budget_ratio': 0.10,
                'per_slot_bytes': 32 * 1024 * 1024,
                'claiming_ttl_seconds': 5,
                'compute_jwt_public_jwk_path': str(jwk),
            })
            mgr = ProvisionalPoolManager(proto)
            snap = mgr.summary()
            self.assertTrue(snap['enabled'])
            # 8 GiB - 512 MiB = 7.5 GiB; 10% = 768 MiB; / 32 MiB = 24 -> capped by max_idle=12
            self.assertEqual(snap['effective_cap'], 12)
            self.assertEqual(snap['desired_idle'], 4)

            # Insert one IDLE slot manually and test claim + stuck sweeper
            now_ms = int(time.time() * 1000)
            with mgr._tx() as db:
                db.execute(
                    "INSERT INTO provisional_slots(prov_id,slot,incarnation,runtime_digest,state,created_at_ms,pid) "
                    "VALUES('prov-1',5,'inc-1',?,'IDLE',?,999)",
                    ('a' * 64, now_ms),
                )
            claimed = mgr.claim('alloc-1', 'a' * 64)
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed['prov_id'], 'prov-1')
            self.assertEqual(claimed['slot'], 5)

            # Force claiming_since_ms into the past so sweeper reclaims it
            with mgr._tx() as db:
                db.execute(
                    "UPDATE provisional_slots SET claiming_since_ms=? WHERE prov_id='prov-1'",
                    (now_ms - 60_000,),
                )
            # Disable provisioning so reconcile_once only sweeps
            mgr.enabled = False
            mgr.reconcile_once()
            self.assertEqual(mgr.summary()['stuck_claiming_reclaimed_total'], 1)
            self.assertEqual(mgr.active_slots(), set())

            # Check Prometheus exposition includes provisional metrics
            text = exposition({'observed_at_ms': now_ms, 'cell': {}, 'endpoints': {}, 'provisional': mgr.summary()})
            self.assertIn('cell_provisional_slots{state="idle"} 0', text)
            self.assertIn('cell_provisional_stuck_claiming_reclaimed_total 1', text)
            self.assertIn('cell_provisional_effective_cap ', text)

    def test_catalog_used_slots_and_reserve_at_slot(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'catalog.sqlite'
            Catalog.initialize(p)
            cat = Catalog(p)
            self.assertEqual(cat.used_slots(), set())
            desc = cat.reserve_at_slot('alloc-fast', 'h1', 7, lambda s: {'slot': s, 'allocation': {'identity': {'allocation_id': 'alloc-fast'}}})
            self.assertEqual(desc['slot'], 7)
            self.assertEqual(desc['state'], 'PREPARED')
            self.assertEqual(cat.used_slots(), {7})


if __name__ == '__main__':
    unittest.main()
