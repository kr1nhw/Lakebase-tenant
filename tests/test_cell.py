"""Shared-cell P0 unit tests: D1 driver surface, plan ceilings, parking, layout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace

from lakeon_compute_agent.cgroup_driver import (CgroupDriver, CELL_SLICE, AGENT_LEAF,
                                                LIMIT_FILES, PAGE_SIZE, _page_aligned)
from lakeon_compute_agent.cell_sampler import Sampler, exposition, sample_endpoint, throttled_ratio
from lakeon_compute_agent.journal import AgentJournal, JournalError
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity
from lakeon_compute_agent.policy import CELL_CLASSES, approved_capacity
from lakeon_compute_agent.resources import ResourceLimits, cell_limits
from lakeon_compute_agent.sandbox import Sandbox
from lakeon_compute_agent.systemd_driver import DriverError

MIB = 1024**2


class CellLimitsTest(unittest.TestCase):
    """The plan ceilings in design §5.3, without an approximation anywhere."""

    def test_one_cu_matches_the_frozen_arithmetic(self):
        limits = cell_limits(1, 6)
        files = limits.cgroup_v2_files
        self.assertEqual('120000 100000', files['cpu.max'], 'kappa_cu = 1.2')
        self.assertEqual('100', files['cpu.weight'])
        self.assertEqual(str(256 * MIB), files['memory.low'])
        self.assertEqual(str(1792 * MIB), files['memory.high'])
        self.assertEqual(str(_page_aligned(int(2.4 * 1024**3))), files['memory.max'])
        self.assertEqual('0', files['memory.swap.max'])
        self.assertEqual('1', files['memory.oom.group'])
        self.assertEqual(str(24 + 3 * 6), files['pids.max'])

    def test_fractional_plan_scales_every_knob_together(self):
        quarter = cell_limits(0.25, 6)
        half = cell_limits(0.5, 6)
        whole = cell_limits(1, 6)
        two = cell_limits(2, 6)
        four = cell_limits(4, 6)
        self.assertEqual(300, quarter.cpu_max_millis)
        self.assertEqual(25, quarter.cpu_weight)
        self.assertEqual(24 + 3 * 6, quarter.tasks_max, 'pids follows connections, not the plan')
        # memory.max and memory.low scale linearly with the plan up to kernel page alignment.
        for name in ('memory_max_bytes', 'memory_min_bytes'):
            self.assertLessEqual(abs(getattr(quarter, name) * 4 - getattr(whole, name)), 4 * PAGE_SIZE,
                                 name)
        # memory.high sits above max_expected(anon + shmem) (~73% of memory.max) with a 448 MiB floor.
        self.assertEqual(448 * MIB, quarter.memory_high_bytes)
        self.assertEqual(896 * MIB, half.memory_high_bytes)
        self.assertEqual(1792 * MIB, whole.memory_high_bytes)
        self.assertEqual(3584 * MIB, two.memory_high_bytes)
        self.assertEqual(7168 * MIB, four.memory_high_bytes)

    def test_every_derived_byte_limit_is_page_aligned_for_exact_readback(self):
        for plan in (0.25, 0.5, 1, 2, 4, 16):
            limits = cell_limits(plan, 6)
            for name in ('memory_high_bytes', 'memory_max_bytes', 'memory_min_bytes'):
                value = getattr(limits, name)
                self.assertEqual(0, value % PAGE_SIZE, f'{plan} CU {name} not page aligned')

    def test_plan_and_connection_inputs_are_validated(self):
        for plan in (0, -1, True, 'nan', float('inf'), None):
            with self.assertRaises(ValueError):
                cell_limits(plan, 6)
        for connections in (0, 4097, True, 1.5):
            with self.assertRaises(ValueError):
                cell_limits(1, connections)

    def test_burst_is_derived_from_the_cap_not_declared(self):
        limits = cell_limits(1, 6)
        self.assertEqual(120000 // 5, limits.cpu_burst_us)

    def test_unknown_keys_cannot_enter_a_subtree(self):
        files = cell_limits(1, 6).cgroup_v2_files
        self.assertTrue(set(files) <= set(LIMIT_FILES) | {'cpu.weight', 'cpuset.cpus'})

    def test_env_overrides_adjust_memory_high_within_max_ceiling(self):
        from unittest.mock import patch
        with patch.dict(os.environ, {
            'LAKEBASE_MEMORY_HIGH_PER_CU_MIB': '1536',
            'LAKEBASE_MEMORY_HIGH_MIN_MIB': '384',
        }):
            self.assertEqual(384 * MIB, cell_limits(0.25, 25).memory_high_bytes)
            self.assertEqual(1536 * MIB, cell_limits(1, 60).memory_high_bytes)


class ApprovedCapacityTest(unittest.TestCase):
    """A3/A4: capacity follows the policy revision, and unknown means strictest."""

    def test_the_cell_revision_lifts_the_old_256_ceiling(self):
        self.assertEqual(540, approved_capacity('cell-p0-v1', 'overcommitted'))
        self.assertEqual(24, approved_capacity('native-compute-v1', 'overcommitted'))
        self.assertEqual(7, approved_capacity('cell-p0-v1', 'guaranteed'))

    def test_an_unknown_revision_falls_back_to_the_strict_tier(self):
        self.assertEqual(24, approved_capacity('v1', 'overcommitted'))
        self.assertEqual(24, approved_capacity('p', 'overcommitted'))

    def test_the_identity_ceiling_follows_the_revision(self):
        HostIdentity('h', 'b', 1, 'overcommitted', 'cell-p0-v1', 540)
        for slots, policy in ((541, 'cell-p0-v1'), (25, 'native-compute-v1'), (8, 'cell-p0-v1')):
            with self.subTest(slots=slots, policy=policy), self.assertRaises(ValueError):
                HostIdentity('h', 'b', 1, 'overcommitted', policy, slots) \
                    if policy != 'cell-p0-v1' else \
                    HostIdentity('h', 'b', 1, 'guaranteed', policy, slots)

    def test_every_class_pool_holds_its_doors(self):
        for name, budget in CELL_CLASSES.items():
            addresses = 2 ** (32 - budget['prefixlen'])
            # two pool addresses are reserved: the network and the gateway
            self.assertGreaterEqual(addresses - 2, budget['max_slots'], name)


class CgroupDriverSurfaceTest(unittest.TestCase):
    def setUp(self):
        self.host = HostIdentity('cell-m-0', 'boot-a', 1, 'overcommitted', 'cell-p0-v1', 280)
        self.identity = ComputeIdentity('endpoint-a', 'inc-1', 'cell-m-0', 'boot-a', 1)

    def test_fails_closed_off_linux_and_without_the_unified_hierarchy(self):
        driver = CgroupDriver(self.host, Path('/tmp'), root=Path('/nonexistent-cgroup-root'))
        with self.assertRaises(DriverError) as caught:
            driver.verify_environment()
        # Either the platform check or the fstype check must refuse: never pass.
        self.assertIn(caught.exception.code,
                      ('NATIVE_ROOT_REQUIRED', 'CGROUP_V2_REQUIRED', 'CGROUP_OBSERVATION_INCOMPLETE'))

    def test_slot_names_are_a_safe_single_path_component(self):
        driver = CgroupDriver(self.host, Path('/tmp'))
        self.assertEqual('ep-endpoint-a', driver.slot_name(self.identity))
        for bad in ('..', '.', 'a/b', '', 'x' * 200):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                driver.slot_name(replace(self.identity, allocation_id=bad))

    def test_slot_path_is_fixed_by_the_driver_not_by_a_caller(self):
        driver = CgroupDriver(self.host, Path('/tmp'), root=Path('/sys/fs/cgroup'))
        spec = _unit(self.identity)
        self.assertEqual(f'/sys/fs/cgroup/{CELL_SLICE}/ep-endpoint-a', str(driver.slot_path(spec)))
        self.assertEqual(f'/{CELL_SLICE}/ep-endpoint-a', driver.cgroup_path(spec))

    def test_resource_report_shape(self):
        import threading
        root = Path(tempfile.mkdtemp())
        ep = root / CELL_SLICE / 'ep-endpoint-a'
        ep.mkdir(parents=True)
        (ep / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
        (ep / 'cpu.stat').write_text('usage_usec 1234\nnr_periods 10\nnr_throttled 2\nthrottled_usec 500\n')
        (ep / 'memory.current').write_text('4096\n')
        (ep / 'memory.peak').write_text('8192\n')
        (ep / 'memory.high').write_text('469762048\n')
        (ep / 'memory.max').write_text('644245094\n')
        (ep / 'memory.stat').write_text('anon 1024\nfile 2048\nshmem 512\n')
        (ep / 'memory.events').write_text('high 3\noom 0\noom_kill 0\n')
        (ep / 'pids.current').write_text('7\n')
        (ep / 'cpu.pressure').write_text('some avg10=1.50 avg60=0.00 avg300=0.00 total=1\n')
        driver = CgroupDriver(self.host, Path('/tmp'), root=root)
        report = driver.resources(_unit(self.identity))
        self.assertTrue(report['resident'])
        self.assertEqual(1234, report['cpu_stat']['usage_usec'])
        self.assertEqual(8192, report['memory_peak_bytes'])
        self.assertEqual(469762048, report['memory_high_bytes'])
        self.assertEqual(644245094, report['memory_max_bytes'])
        self.assertEqual(1024, report['memory_anon_bytes'])
        self.assertEqual(2048, report['memory_file_bytes'])
        self.assertEqual(512, report['memory_shmem_bytes'])
        self.assertEqual(3, report['memory_events']['high'])
        self.assertEqual(7, report['pids_current'])
        self.assertAlmostEqual(1.5, report['cpu_pressure']['some']['avg10'])
        missing = driver.resources(_unit(replace(self.identity, allocation_id='endpoint-b')))
        self.assertFalse(missing['resident'])

    def test_stop_records_oom_memory_events_and_peak_before_removing_slot(self):
        from contextlib import nullcontext
        from unittest.mock import patch
        root = Path(tempfile.mkdtemp())
        work = Path(tempfile.mkdtemp())
        ep = root / CELL_SLICE / 'ep-endpoint-a'
        ep.mkdir(parents=True)
        (ep / 'cgroup.events').write_text('populated 0\nfrozen 0\n')
        (ep / 'cgroup.procs').write_text('')
        (ep / 'memory.events').write_text('low 0\nhigh 12\nmax 4995\noom 1\noom_kill 4\noom_group_kill 1\n')
        (ep / 'memory.peak').write_text('314572800\n')
        driver = CgroupDriver(self.host, work, root=root)
        with patch.object(driver, '_locked', side_effect=lambda _s: nullcontext()), \
                patch.object(driver, '_remove_slot', side_effect=lambda _s, p: [c.unlink() for c in p.iterdir()] and p.rmdir()):
            evidence = driver.stop(_unit(self.identity))
        self.assertTrue(evidence['abnormal_oom'])
        self.assertEqual(4, evidence['memory_events']['oom_kill'])
        self.assertEqual(314572800, evidence['memory_peak_bytes'])


class ParkingTest(unittest.TestCase):
    """A5: HIBERNATED keeps local state for an in-place wake; SUSPENDED does not."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self._chmod(self.directory)
        self.host = HostIdentity('cell-m-0', 'boot-a', 1, 'overcommitted', 'cell-p0-v1', 280)
        self.path = self.directory / 'journal.sqlite'
        AgentJournal.initialize(self.path, self.host)
        self.journal = AgentJournal(self.path, self.host)
        self.identity = ComputeIdentity('endpoint-a', 'inc-1', 'cell-m-0', 'boot-a', 1)
        self.spec = AllocationSpec(self.identity, 'a' * 32, 'b' * 32, 'PRIMARY', 'owner-1',
                                   'overcommitted', 'cell-p0-v1', '0' * 64)
        self.journal.claim(self.spec)

    @staticmethod
    def _chmod(path):
        os.chmod(path, 0o700)

    def test_hibernate_keeps_the_slot_and_allows_an_in_place_wake(self):
        digest = 'c' * 64
        parked = self.journal.park(self.identity, digest, 'HIBERNATED')
        self.assertEqual('HIBERNATED', parked['state'])
        self.assertEqual(digest, parked['evidence_digest'])
        # The slot is still accounted for while parked.
        self.assertEqual(1, len(self.journal.live_snapshot()['allocations']))
        # A wake with a changed plan may reuse the same allocation.
        changed = replace(self.spec, spec_digest='d' * 64)
        woken = self.journal.claim(changed)
        self.assertEqual('STARTING', woken['state'])
        self.assertIsNone(woken['evidence_digest'])
        self.assertEqual('STARTING', self.journal.claim(changed)['state'])
        self.assertEqual(changed.request_digest, self._stored_digest())

    def _stored_digest(self):
        import sqlite3
        with sqlite3.connect(self.path) as connection:
            return connection.execute(
                'SELECT request_digest FROM allocations WHERE id=?', ('endpoint-a',)).fetchone()[0]

    def test_suspend_is_a_one_way_downgrade_from_hibernate(self):
        self.journal.park(self.identity, 'c' * 64, 'HIBERNATED')
        suspended = self.journal.park(self.identity, 'e' * 64, 'SUSPENDED')
        self.assertEqual('SUSPENDED', suspended['state'])
        with self.assertRaises(JournalError):
            self.journal.park(self.identity, 'f' * 64, 'HIBERNATED')

    def test_a_parked_endpoint_can_still_be_stopped_for_good(self):
        self.journal.park(self.identity, 'c' * 64, 'HIBERNATED')
        revoked = self.journal.revoke(self.identity)
        self.assertEqual('REVOKED', revoked['state'])
        # REVOKED must carry no evidence so the stop can record its own.
        self.assertIsNone(revoked['evidence_digest'])
        stopped = self.journal.complete_stop(self.identity, '9' * 64)
        self.assertEqual('STOPPED', stopped['state'])
        self.assertEqual(0, len(self.journal.live_snapshot()['allocations']))

    def test_parking_requires_a_matching_proof(self):
        for bad in ('short', 'g' * 64, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.journal.park(self.identity, bad, 'HIBERNATED')

    def test_a_journal_written_before_parking_states_reopens_intact(self):
        # Rebuild the pre-A5 schema in place, then open it with the current code.
        import sqlite3
        legacy = self.directory / 'legacy.sqlite'
        AgentJournal.initialize(legacy, self.host)
        journal = AgentJournal(legacy, self.host)
        journal.claim(self.spec)
        with sqlite3.connect(legacy) as connection:
            connection.executescript('''
                DROP INDEX live_owner;
                CREATE TABLE old_allocations (
                    id TEXT PRIMARY KEY, identity_json TEXT NOT NULL,
                    spec_json TEXT, request_digest TEXT, owner_key TEXT,
                    state TEXT NOT NULL CHECK(state IN ('STARTING','REVOKED','STOPPED')),
                    revision INTEGER NOT NULL, evidence_digest TEXT,
                    CHECK(state<>'STOPPED' OR evidence_digest IS NOT NULL));
                INSERT INTO old_allocations SELECT id,identity_json,spec_json,request_digest,
                    owner_key,state,revision,evidence_digest FROM allocations;
                DROP TABLE allocations;
                ALTER TABLE old_allocations RENAME TO allocations;
                CREATE UNIQUE INDEX live_owner ON allocations(owner_key)
                    WHERE owner_key IS NOT NULL AND state<>'STOPPED';
            ''')
        migrated = AgentJournal(legacy, self.host)
        self.assertEqual('STARTING', migrated.inspect('endpoint-a')['state'])
        # And the widened constraint is now in force.
        self.assertEqual('HIBERNATED', migrated.park(self.identity, 'c' * 64, 'HIBERNATED')['state'])
        sql = migrated.path
        with sqlite3.connect(sql) as connection:
            schema = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='allocations'").fetchone()[0]
        self.assertIn('HIBERNATED', schema)
        self.assertIn('SUSPENDED', schema)


class SamplerTest(unittest.TestCase):
    def test_exposition_is_well_formed_and_label_safe(self):
        snapshot = dict(observed_at_ms=1, cell=dict(resident=1, n_active_queries=2, endpoints=1),
                        endpoints=dict(**{'eq"uote': dict(
                            memory_anon_bytes=1024, memory_file_bytes=2048, memory_shmem_bytes=512,
                            memory_current_bytes=4096, pids_current=3,
                            cpu_nr_periods=10, cpu_nr_throttled=1, memory_events=dict(oom=0, high=4))}))
        body = exposition(snapshot)
        self.assertIn('cell_n_resident 1', body)
        self.assertIn('cell_n_active_queries 2', body)
        self.assertIn(endpoint_label := 'endpoint="eq\\"uote"', body)
        self.assertIn('endpoint_cpu_throttled_ratio{' + endpoint_label + '} 0.100000', body)
        self.assertIn('# TYPE endpoint_memory_anon_bytes gauge', body)
        self.assertIn('# TYPE endpoint_memory_events counter', body)
        for line in body.splitlines():
            if line.startswith('#') or not line.strip():
                continue
            self.assertNotIn('None', line)

    def test_throttled_ratio_is_bounded(self):
        self.assertEqual(0.0, throttled_ratio({}))
        self.assertEqual(0.25, throttled_ratio(dict(cpu_nr_periods=4, cpu_nr_throttled=1)))
        self.assertEqual(1.0, throttled_ratio(dict(cpu_nr_periods=4, cpu_nr_throttled=99)))

    def test_an_absent_endpoint_reports_no_residency(self):
        self.assertEqual(dict(resident=False), sample_endpoint(Path('/nonexistent-cgroup-ep')))

    def test_collect_reads_endpoint_subtrees_only(self):
        root = Path(tempfile.mkdtemp())
        slice_path = root / CELL_SLICE
        for name, populated in (('ep-a', 1), ('ep-b', 0)):
            path = slice_path / name
            path.mkdir(parents=True)
            (path / 'cgroup.events').write_text(f'populated {populated}\nfrozen 0\n')
            (path / 'cpu.stat').write_text('usage_usec 100\nnr_periods 4\nnr_throttled 0\n')
            (path / 'memory.current').write_text('10\n')
            (path / 'memory.stat').write_text('anon 1\nfile 2\nshmem 3\n')
            (path / 'memory.events').write_text('oom 0\n')
            (path / 'pids.current').write_text('2\n')
        (slice_path / 'agent').mkdir()
        sampler = Sampler(root=root, interval=0.1)
        snapshot = sampler.collect()
        self.assertEqual({'a', 'b'}, set(snapshot['endpoints']))
        self.assertEqual(2, snapshot['cell']['endpoints'])
        self.assertEqual(1, snapshot['cell']['resident'])


class SandboxLayoutTest(unittest.TestCase):
    """D-NET-1/2: pool arithmetic and the shared vmap table."""

    def manifest(self, **changes):
        base = dict(subnet='10.252.1.0/24', private_address='192.168.3.1',
                    pg_sources=['192.168.3.2/32'], dns_servers=['192.168.3.53'],
                    pg_port_base=20000, nft_layout='vmap',
                    egress=[dict(address='192.168.3.3', protocol='tcp', port=6400),
                            dict(address='192.168.3.53', protocol='udp', port=53),
                            dict(address='192.168.3.53', protocol='tcp', port=53)],
                    host=dict(max_slots=120))
        base.update(changes)
        return base

    def test_a_pool_must_hold_its_approved_doors(self):
        # cell-m wants 280 doors: a /24 only holds 254 endpoints.
        with self.assertRaises(ValueError):
            Sandbox(self.manifest(host=dict(max_slots=280)))
        Sandbox(self.manifest(subnet='10.252.0.0/23', host=dict(max_slots=280)))
        with self.assertRaises(ValueError):
            Sandbox(self.manifest(subnet='10.252.1.0/30', host=dict(max_slots=4)))
        with self.assertRaises(ValueError):
            Sandbox(self.manifest(subnet='10.252.1.0/32', host=dict(max_slots=1)))

    def test_the_last_usable_slot_cannot_wrap_into_the_next_pool(self):
        import hashlib
        # A /24 holds 256 addresses: .0 network, .1 gateway, .2-.254 endpoints.
        sandbox = Sandbox(self.manifest(subnet='10.252.1.0/24', host=dict(max_slots=253)))
        identity = ComputeIdentity('a', 'i', 'h', 'b', 1)
        self.assertEqual('10.252.1.254', sandbox.names(identity, 252)[4])
        with self.assertRaises(ValueError):
            sandbox.names(identity, 253)
        # 254 approved doors cannot fit: the last one would derive .255 broadcast.
        with self.assertRaises(ValueError):
            Sandbox(self.manifest(subnet='10.252.1.0/24', host=dict(max_slots=254)))

    def test_the_vmap_layout_uses_one_table_and_map_lookups(self):
        sandbox = Sandbox(self.manifest(), _Recorder())
        scripts = []
        sandbox.rules = scripts.append
        sandbox.prepare(ComputeIdentity('a', 'i', 'h', 'b', 1), 0, 20000)
        script = '\n'.join(scripts)
        self.assertIn('table ip lakeon', script)
        self.assertIn('map dnat_map', script)
        self.assertIn('map fwd_map', script)
        self.assertIn('iifname vmap @fwd_map', script)
        self.assertIn('dnat ip to tcp dport map @dnat_map', script)
        self.assertNotIn('table ip lakeon_', script, 'no per-allocation table')
        self.assertIn('20000 : 10.252.1.2 . 55433', script)
        self.assertIn('meta l4proto tcp ct original ip daddr 192.168.3.3 ct original proto-dst 6400', script)
        self.assertEqual('ep_0123456789ab', sandbox.endpoint_chain('lv0123456789ab'))


class _Recorder:
    """Minimal NativeHost stand-in: records commands, answers structurally."""

    def __init__(self):
        self.commands = []

    def run(self, argv, timeout=10, check=True):
        from types import SimpleNamespace
        self.commands.append(argv)
        if argv[:2] == ['nft', 'list']:
            return SimpleNamespace(stdout='', returncode=0)
        if argv[:3] == ['nft', '-j', 'list']:
            entries = []
            for chain, key in (('input', 'iifname'), ('output', 'oifname'),
                               ('forward', 'iifname'), ('forward', 'oifname')):
                entries.append(dict(chain=dict(family='ip6', table='lakeon', name=chain, hook=chain)))
                entries.append(dict(rule=dict(family='ip6', table='lakeon', chain=chain,
                                              expr=[dict(match=dict(op='==', left=dict(meta=dict(key=key)),
                                                                    right='lv*')), dict(drop=None)])))
            return SimpleNamespace(stdout=json.dumps(dict(nftables=entries)), returncode=0)
        return SimpleNamespace(stdout='', returncode=0)

    def read(self, path):
        return Path(path).read_text()


def _unit(identity, **changes):
    from lakeon_compute_agent.resources import UnitSpec
    spec = UnitSpec(identity, 200000, 200000, ('/usr/bin/bwrap', '--version'), '/var/tmp/owned',
                    cell_limits(1, 6), slice_name='lakeon-compute.slice',
                    network_namespace='/run/netns/lakeon-' + 'a' * 16)
    return replace(spec, **changes) if changes else spec


if __name__ == '__main__':
    unittest.main()
