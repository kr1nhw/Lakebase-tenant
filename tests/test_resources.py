from dataclasses import replace
import unittest

from lakeon_compute_agent.model import ComputeIdentity
from lakeon_compute_agent.resources import ResourceLimits, UnitSpec


class ResourceTest(unittest.TestCase):
    def test_cpu_range_is_not_fixed_to_one_core(self):
        for cpu, expected in [(50, '5%'), (1000, '100%'), (128000, '12800%')]:
            limits = ResourceLimits(cpu, 48 * 1024**2, 64 * 1024**2, 64)
            self.assertEqual(expected, limits.cpu_quota)

    def test_explicit_cpu_set_is_typed_canonical_and_quota_bounded(self):
        limits = ResourceLimits(1000, 2 * 1024**3, 2 * 1024**3, 64,
                                allowed_cpus=(3,), cpu_weight=100)
        self.assertEqual('3', limits.systemd_properties['AllowedCPUs'])
        self.assertEqual('100', limits.systemd_properties['CPUWeight'])
        self.assertEqual('1,3', replace(limits, allowed_cpus=(1, 3)).systemd_properties['AllowedCPUs'])
        for cpus in [(True,), (-1,), (2, 2), (3, 1), [1], (1048576,)]:
            with self.subTest(cpus=cpus), self.assertRaises(ValueError):
                replace(limits, allowed_cpus=cpus)
        with self.assertRaises(ValueError):
            replace(limits, cpu_max_millis=1001)
        for weight in [True, 0, 10001]:
            with self.assertRaises(ValueError):
                replace(limits, cpu_weight=weight)

        # Existing shared descriptions keep the kernel's inherited CPU placement.
        self.assertNotIn('AllowedCPUs', self.spec().limits.systemd_properties)

    def test_invalid_limits_are_rejected(self):
        for values in [(True, 1, 2, 64), (0, 1, 2, 64), (50, 3, 2, 64), (50, 1, 2, 0)]:
            with self.assertRaises(ValueError):
                ResourceLimits(*values)
        with self.assertRaises(ValueError):
            ResourceLimits(50, 1, 2, 64, memory_min_bytes=3)

    def test_legacy_execution_digest_is_preserved_and_placement_is_fenced(self):
        from dataclasses import asdict
        import hashlib
        from lakeon_compute_agent.model import canonical
        from lakeon_compute_agent.supervisor import execution_digest
        unit = self.spec()
        legacy = asdict(unit)
        legacy.pop('network_namespace')
        legacy['limits'].pop('allowed_cpus', None)
        legacy['limits'].pop('cpu_weight', None)
        self.assertEqual(hashlib.sha256(canonical(legacy).encode()).hexdigest(), execution_digest(unit))
        self.assertEqual('7d7e4bef9c6b537ef598ec947828301906f58b86c6afa280dc4da3750806248c', execution_digest(unit))
        placed = replace(unit, limits=replace(unit.limits, allowed_cpus=(3,), cpu_weight=100))
        self.assertNotEqual(execution_digest(unit), execution_digest(placed))

    def test_ownership_excludes_mutable_resource_size(self):
        spec = self.spec()
        grown = replace(spec, limits=ResourceLimits(128000, 48 * 1024**2, 64 * 1024**2, 512))
        self.assertEqual(spec.unit_name, grown.unit_name)
        self.assertEqual(spec.description, grown.description)
        changed = replace(spec, identity=replace(spec.identity, incarnation='another'))
        self.assertEqual(spec.unit_name, changed.unit_name)
        self.assertNotEqual(spec.description, changed.description)

    def test_execution_inputs_are_explicit_and_bounded(self):
        for argv in [('/bin/sleep', '1\n2'), ('relative',), (), ('/bin/sleep', '\x00')]:
            with self.assertRaises(ValueError):
                replace(self.spec(), argv=argv)
        with self.assertRaises(ValueError):
            replace(self.spec(), uid=0)
        with self.assertRaises(ValueError):
            replace(self.spec(), working_directory='/tmp/../etc')

    @staticmethod
    def spec():
        return UnitSpec(ComputeIdentity('ca_1', 'inc-1', 'host-a', 'boot-a', 1), 65534, 65534,
                        ('/bin/sleep', '60'), '/var/tmp/owned', ResourceLimits(50, 48 * 1024**2, 64 * 1024**2, 64))
