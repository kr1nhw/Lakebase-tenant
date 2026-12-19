from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile
import unittest

from lakeon_compute_agent.model import HostIdentity
from lakeon_compute_agent.systemd_driver import SystemdDriver, DriverError
import test_resources


class SimulatedHost:
    def __init__(self, spec):
        self.spec = spec
        self.active = False
        self.exists = False
        self.masked = False
        self.populated = False
        self.description = spec.description
        self.invocation = 'a' * 32
        self.commands = []
        self.bad_limit = False
        self.failed = False
        self.fail_on_stop = False

    def verify_environment(self):
        pass

    def validate_execution(self, spec):
        pass

    def run(self, argv, timeout=10, check=True):
        self.commands.append(tuple(argv))
        if argv[:2] == ['systemctl', 'show']:
            x = dict(LoadState='loaded' if self.failed else ('masked' if self.masked and not self.active else ('loaded' if self.exists else 'not-found')),
                     ActiveState='failed' if self.failed else ('active' if self.active else 'inactive'), MainPID='42' if self.active else '0',
                     ControlGroup=self.spec.cgroup_path if self.active else '', InvocationID=self.invocation if self.active else '',
                     Description=self.description if self.exists and (not self.masked or self.failed) else '',
                     User=str(self.spec.uid), Group=str(self.spec.gid), Slice=self.spec.slice_name, Job='0',
                     NetworkNamespacePath=self.spec.network_namespace or '')
            return subprocess.CompletedProcess(argv, 0, '\n'.join(k + '=' + v for k, v in x.items()), '')
        if argv[0] == 'systemd-run':
            if self.masked:
                raise DriverError('HOST_COMMAND_FAILED')
            self.active = self.exists = self.populated = True
        elif argv[:2] == ['systemctl', 'mask']:
            self.masked = True
        elif argv[:2] == ['systemctl', 'stop']:
            self.active = self.populated = False
            self.failed = self.fail_on_stop
        elif argv[:2] == ['systemctl', 'reset-failed']:
            self.failed = False
        return subprocess.CompletedProcess(argv, 0, '', '')

    def read(self, path):
        if path == '/proc/sys/kernel/random/boot_id':
            return 'boot-a'
        if path == '/proc/42/stat':
            if not self.active:
                raise FileNotFoundError(path)
            return '42 (sleep) ' + ' '.join(['S'] + ['0'] * 18 + ['999'])
        if path == '/proc/42/status':
            return f'Uid:\t{self.spec.uid}\t{self.spec.uid}\t{self.spec.uid}\t{self.spec.uid}\nGid:\t{self.spec.gid}\t{self.spec.gid}\t{self.spec.gid}\t{self.spec.gid}'
        if path == '/proc/42/cgroup':
            return '0::' + self.spec.cgroup_path
        name = Path(path).name
        if name == 'cpuset.cpus.effective':
            return getattr(self, 'effective_cpus', '0-7')
        if name == 'cpu.weight':
            return getattr(self, 'actual_cpu_weight', str(self.spec.limits.cpu_weight))
        if name == 'cgroup.events':
            return 'populated ' + str(int(self.populated))
        limits = self.spec.limits
        values = {'cpu.max': '5000 100000', 'memory.max': str(limits.memory_max_bytes),
                  'memory.high': str(limits.memory_high_bytes), 'memory.min': str(limits.memory_min_bytes),
                  'memory.swap.max': '0', 'pids.max': str(limits.tasks_max)}
        if name in values:
            return '0' if self.bad_limit else values[name]
        raise FileNotFoundError(path)

    def remove_empty_cgroup(self, path):
        if self.populated: raise DriverError('CGROUP_CLEANUP_NOT_CONFIRMED')

    def mask_target(self, unit):
        return '/dev/null' if self.masked else None


class SystemdDriverTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.spec = test_resources.ResourceTest.spec()
        self.host = SimulatedHost(self.spec)
        self.driver = SystemdDriver(HostIdentity('host-a', 'boot-a', 1, 'overcommitted', 'v1', 2),
                                    Path(self.temp.name), host=self.host)

    def assertCode(self, code, call):
        with self.assertRaises(DriverError) as e:
            call()
        self.assertEqual(code, e.exception.code)

    def test_explicit_cpu_placement_is_read_back_from_the_kernel(self):
        self.spec = replace(self.spec, limits=replace(self.spec.limits,
                            allowed_cpus=(1, 2), cpu_weight=250))
        self.host.spec = self.spec
        self.host.effective_cpus = '1-2'
        self.driver.start(self.spec, admission_check=lambda: None)
        command = next(cmd for cmd in self.host.commands if cmd[0] == 'systemd-run')
        self.assertIn('--property=AllowedCPUs=1,2', command)
        self.assertIn('--property=CPUWeight=250', command)
        self.host.effective_cpus = '0-7'
        self.assertCode('RESOURCE_READBACK_MISMATCH', lambda: self.driver.inspect(self.spec))
        self.host.effective_cpus = '1-2'
        self.host.actual_cpu_weight = '100'
        self.assertCode('RESOURCE_READBACK_MISMATCH', lambda: self.driver.inspect(self.spec))

    def test_start_checks_identity_actual_cgroup_and_process_receipt(self):
        receipt = self.driver.start(self.spec, admission_check=lambda: None)
        self.assertIn('--property=Type=exec', next(cmd for cmd in self.host.commands if cmd[0] == 'systemd-run'))
        self.assertEqual(42, receipt.pid)
        self.assertEqual('999', receipt.start_ticks)
        self.assertEqual(self.spec.cgroup_path, receipt.cgroup)
        self.assertEqual(receipt, self.driver.start(self.spec, admission_check=lambda: None))
        self.assertEqual(1, sum(cmd[0] == 'systemd-run' for cmd in self.host.commands))

    def test_wrong_owner_is_never_stopped(self):
        self.driver.start(self.spec, admission_check=lambda: None)
        self.host.description = 'another-owner'
        self.assertCode('UNIT_OWNERSHIP_MISMATCH', lambda: self.driver.stop(self.spec))
        self.assertTrue(self.host.active)
        self.assertFalse(self.host.masked)

    def test_stop_masks_before_stopping_and_late_start_is_rejected(self):
        receipt = self.driver.start(self.spec, admission_check=lambda: None)
        proof = self.driver.stop(self.spec, receipt)
        self.assertTrue(proof['process_tree_exited'])
        self.assertTrue(proof['unit_masked'])
        mask = next(i for i, cmd in enumerate(self.host.commands) if cmd[:2] == ('systemctl', 'mask'))
        stop = next(i for i, cmd in enumerate(self.host.commands) if cmd[:2] == ('systemctl', 'stop'))
        self.assertLess(mask, stop)
        self.assertCode('UNIT_REVOKED', lambda: self.driver.start(self.spec, admission_check=lambda: None))

    def test_stop_removes_its_empty_kernel_cgroup_after_mask_and_exit(self):
        from unittest.mock import Mock
        self.driver.start(self.spec, admission_check=lambda: None)
        def remove(path):
            self.assertTrue(self.host.masked)
            self.assertFalse(self.host.populated)
            self.assertEqual('/sys/fs/cgroup'+self.spec.cgroup_path,path)
        self.host.remove_empty_cgroup=Mock(side_effect=remove)
        self.driver.stop(self.spec)
        self.host.remove_empty_cgroup.assert_called_once()

    def test_stop_never_certifies_failed_cgroup_removal(self):
        from unittest.mock import Mock
        self.driver.start(self.spec, admission_check=lambda: None)
        self.host.remove_empty_cgroup=Mock(side_effect=DriverError('CGROUP_CLEANUP_NOT_CONFIRMED'))
        self.assertCode('CGROUP_CLEANUP_NOT_CONFIRMED',lambda:self.driver.stop(self.spec))

    def test_native_cgroup_cleanup_is_idempotent_and_refuses_children(self):
        from lakeon_compute_agent.systemd_driver import NativeHost
        path=Path(self.temp.name)/'empty-group'
        path.mkdir()
        (path/'child').mkdir()
        self.assertCode('CGROUP_CLEANUP_NOT_CONFIRMED',lambda:NativeHost().remove_empty_cgroup(str(path)))
        self.assertTrue((path/'child').exists())
        (path/'child').rmdir()
        NativeHost().remove_empty_cgroup(str(path))
        NativeHost().remove_empty_cgroup(str(path))
        self.assertFalse(path.exists())

    def test_unknown_unit_stop_also_masks_and_is_idempotent(self):
        self.assertTrue(self.driver.stop(self.spec)['process_tree_exited'])
        self.assertTrue(self.driver.stop(self.spec)['process_tree_exited'])
        self.assertTrue(self.host.masked)

    def test_wrong_boot_and_changed_invocation_are_rejected(self):
        wrong = replace(self.spec, identity=replace(self.spec.identity, boot_id='other-boot'))
        self.assertCode('HOST_IDENTITY_MISMATCH', lambda: self.driver.start(wrong, admission_check=lambda: None))
        receipt = self.driver.start(self.spec, admission_check=lambda: None)
        self.host.invocation = 'b' * 32
        self.assertCode('PROCESS_IDENTITY_CHANGED', lambda: self.driver.stop(self.spec, receipt))
        self.assertTrue(self.host.active)

    def test_limit_readback_or_remaining_descendants_block_success(self):
        self.host.bad_limit = True
        self.assertCode('RESOURCE_READBACK_MISMATCH', lambda: self.driver.start(self.spec, admission_check=lambda: None))
        self.host.bad_limit = False
        original_run = self.host.run
        def run(argv, **kwargs):
            result = original_run(argv, **kwargs)
            if argv[:2] == ['systemctl', 'stop']:
                self.host.populated = True
            return result
        self.host.run = run
        self.assertCode('PROCESS_TREE_STILL_PRESENT', lambda: self.driver.stop(self.spec))

    def test_admission_failure_has_no_start_side_effect(self):
        def deny():
            raise ValueError('admission denied')
        with self.assertRaises(ValueError):
            self.driver.start(self.spec, admission_check=deny)
        self.assertFalse(self.host.exists)

    def test_failed_transient_is_verified_dead_before_reset_and_mask_confirmation(self):
        self.host.fail_on_stop = True
        receipt = self.driver.start(self.spec, admission_check=lambda: None)
        proof = self.driver.stop(self.spec, receipt)
        self.assertTrue(proof['unit_masked'])
        self.assertTrue(proof['process_tree_exited'])
        reset = next(i for i, cmd in enumerate(self.host.commands) if cmd[:2] == ('systemctl', 'reset-failed'))
        stop = next(i for i, cmd in enumerate(self.host.commands) if cmd[:2] == ('systemctl', 'stop'))
        self.assertLess(stop, reset)
        self.assertCode('UNIT_REVOKED', lambda: self.driver.start(self.spec, admission_check=lambda: None))
