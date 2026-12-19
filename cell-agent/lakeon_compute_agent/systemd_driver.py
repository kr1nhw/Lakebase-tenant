"""Internal systemd primitive. It does not publish PG routes or accept caller commands over HTTP."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from .model import ComputeIdentity, HostIdentity, canonical
from .resources import UnitSpec, parse_cpu_set

SHOW_FIELDS = ('LoadState', 'ActiveState', 'MainPID', 'ControlGroup', 'InvocationID',
               'Description', 'User', 'Group', 'Slice', 'Job', 'NetworkNamespacePath')


class DriverError(RuntimeError):
    def __init__(self, code, detail=None):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f'{code}: {detail}')


class NativeHost:
    def run(self, argv, timeout=10, check=True):
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise DriverError('HOST_COMMAND_FAILED') from error
        if check and result.returncode:
            raise DriverError('HOST_COMMAND_FAILED')
        return result

    def read(self, path):
        return Path(path).read_text()

    def remove_empty_cgroup(self, path):
        # Kernel rmdir atomically refuses populated groups and groups with children.
        # The caller has already fenced this exact unit and verified process exit.
        try:
            Path(path).rmdir()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise DriverError('CGROUP_CLEANUP_NOT_CONFIRMED') from error

    def namespace_listener(self, namespace, pg_port):
        # Enter the operator-owned namespace with the same capabilities used
        # to provision it. Reading another UID's /proc/PID/ns/net needs ptrace.
        result = self.run(['ip', 'netns', 'exec', Path(namespace).name, 'ss', '-H', '-ltn',
                           'sport', '=', ':' + str(pg_port)], timeout=2)
        if result.stderr.strip():
            raise DriverError('NETWORK_OBSERVATION_INCOMPLETE')
        return bool(result.stdout.strip())

    def verify_environment(self):
        if sys.platform != 'linux' or os.geteuid() != 0:
            raise DriverError('NATIVE_ROOT_REQUIRED')
        if not {'cpu', 'memory', 'pids'} <= set(self.read('/sys/fs/cgroup/cgroup.controllers').split()):
            raise DriverError('CGROUP_V2_REQUIRED')
        version = self.run(['systemctl', '--version']).stdout.splitlines()[0]
        match = re.match(r'systemd (\d+)', version)
        if not match or int(match[1]) < 248:
            raise DriverError('SYSTEMD_VERSION_UNSUPPORTED')

    def validate_execution(self, spec):
        executable = Path(spec.argv[0]).resolve(strict=True)
        for path in (executable, *executable.parents):
            info = path.stat()
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                raise DriverError('EXECUTION_PATH_UNTRUSTED')
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise DriverError('EXECUTION_PATH_UNTRUSTED')
        working = Path(spec.working_directory)
        for path in (working, *working.parents):
            if path.is_symlink():
                raise DriverError('EXECUTION_PATH_UNTRUSTED')
        info = working.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != spec.uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise DriverError('EXECUTION_PATH_UNTRUSTED')

    def mask_target(self, unit):
        path = Path('/run/systemd/system') / unit
        if not path.is_symlink():
            return None
        return os.readlink(path)


@dataclass(frozen=True)
class UnitReceipt:
    identity: ComputeIdentity
    unit_name: str
    pid: int
    start_ticks: str
    invocation_id: str
    cgroup: str


class SystemdDriver:
    def __init__(self, registered_host, lock_root, host=None):
        if not isinstance(registered_host, HostIdentity):
            raise ValueError('Registered host identity required')
        self.registered_host = registered_host
        self.lock_root = Path(lock_root)
        self.host = host or NativeHost()

    @contextmanager
    def _locked(self, spec):
        if not isinstance(spec, UnitSpec):
            raise ValueError('Typed unit specification required')
        identity = spec.identity
        expected = self.registered_host
        if (identity.host_id, identity.boot_id, identity.agent_epoch) != (
                expected.host_id, expected.boot_id, expected.agent_epoch):
            raise DriverError('HOST_IDENTITY_MISMATCH')
        self.host.verify_environment()
        if self.host.read('/proc/sys/kernel/random/boot_id').strip() != identity.boot_id:
            raise DriverError('HOST_IDENTITY_MISMATCH')
        try:
            info = self.lock_root.lstat()
        except OSError as error:
            raise DriverError('LOCK_PATH_UNSAFE') from error
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise DriverError('LOCK_PATH_UNSAFE')
        fd = os.open(self.lock_root / (spec.unit_name + '.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise DriverError('LOCK_PATH_UNSAFE')
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _show(self, spec):
        result = self.host.run(['systemctl', 'show', spec.unit_name, '--property=' + ','.join(SHOW_FIELDS)], check=False)
        values = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition('=')
            if not sep or key in values:
                raise DriverError('UNIT_OBSERVATION_INCOMPLETE')
            values[key] = value
        if not set(SHOW_FIELDS) <= values.keys() or (result.returncode and values['LoadState'] != 'not-found'):
            raise DriverError('UNIT_OBSERVATION_INCOMPLETE')
        return values

    @staticmethod
    def _ticks(text):
        fields = text[text.rfind(')') + 2:].split()
        if len(fields) < 20 or not fields[19].isdigit():
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
        return fields[19]

    def _owned(self, spec, values):
        if (values['LoadState'] != 'loaded' or values['Description'] != spec.description
                or values['User'] != str(spec.uid) or values['Group'] != str(spec.gid)
                or values['Slice'] != spec.slice_name):
            raise DriverError('UNIT_OWNERSHIP_MISMATCH')

    def _receipt(self, spec, values):
        self._owned(spec, values)
        if (values['ActiveState'] not in ('active', 'activating') or not values['MainPID'].isdigit()
                or int(values['MainPID']) <= 0 or not re.fullmatch('[a-f0-9]{32}', values['InvocationID'])
                or values['ControlGroup'] != spec.cgroup_path):
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
        pid = int(values['MainPID'])
        status = self.host.read(f'/proc/{pid}/status')
        for key, expected in [('Uid:', spec.uid), ('Gid:', spec.gid)]:
            lines = [line for line in status.splitlines() if line.startswith(key)]
            if len(lines) != 1 or lines[0].split()[1:] != [str(expected)] * 4:
                raise DriverError('PROCESS_IDENTITY_CHANGED')
        if self.host.read(f'/proc/{pid}/cgroup').strip() != '0::' + spec.cgroup_path:
            raise DriverError('PROCESS_IDENTITY_CHANGED')
        return UnitReceipt(spec.identity, spec.unit_name, pid,
                           self._ticks(self.host.read(f'/proc/{pid}/stat')),
                           values['InvocationID'], spec.cgroup_path)

    def _check_limits(self, spec):
        root = '/sys/fs/cgroup' + spec.cgroup_path + '/'
        try:
            quota, period = self.host.read(root + 'cpu.max').split()
            if int(period) <= 0 or int(quota) * 1000 != spec.limits.cpu_max_millis * int(period):
                raise ValueError('CPU limit mismatch')
            if spec.limits.allowed_cpus and parse_cpu_set(self.host.read(root + 'cpuset.cpus.effective')) != frozenset(spec.limits.allowed_cpus):
                raise ValueError('CPU placement mismatch')
            if spec.limits.cpu_weight is not None and int(self.host.read(root + 'cpu.weight').strip()) != spec.limits.cpu_weight:
                raise ValueError('CPU weight mismatch')
            for name, wanted in [('memory.max', spec.limits.memory_max_bytes),
                                 ('memory.high', spec.limits.memory_high_bytes),
                                 ('memory.min', spec.limits.memory_min_bytes),
                                 ('memory.swap.max', 0), ('pids.max', spec.limits.tasks_max)]:
                if int(self.host.read(root + name).strip()) != wanted:
                    raise ValueError('Resource limit mismatch')
        except (ValueError, FileNotFoundError) as error:
            raise DriverError('RESOURCE_READBACK_MISMATCH') from error

    def _inspect(self, spec):
        values = self._show(spec)
        if values['LoadState'] == 'masked':
            raise DriverError('UNIT_REVOKED')
        receipt = self._receipt(spec, values)
        self._check_limits(spec)
        # Recheck the original unit/process after reading resource files.
        if self._receipt(spec, self._show(spec)) != receipt:
            raise DriverError('PROCESS_IDENTITY_CHANGED')
        return receipt

    def inspect(self, spec):
        with self._locked(spec):
            return self._inspect(spec)

    def network_namespace(self, spec):
        """Effective network namespace path read back from the kernel via systemd."""
        with self._locked(spec):
            return self._network_namespace(spec)

    def _network_namespace(self, spec):
        return self.host.run(['systemctl', 'show', '--property=NetworkNamespacePath',
                              '--value', '--', spec.unit_name]).stdout.strip()

    def routing_state(self, spec, pg_port):
        """Observe the exact unit and its PG listener. Failed reads are not exits."""
        with self._locked(spec):
            values = self._show(spec)
            if values['LoadState'] not in ('not-found', 'masked'):
                self._owned(spec, values)
            if values['ActiveState'] in ('inactive', 'failed') and values['MainPID'] == '0' and values['Job'] in ('', '0'):
                try:
                    events = dict(line.split() for line in self.host.read(
                        '/sys/fs/cgroup' + spec.cgroup_path + '/cgroup.events').splitlines())
                except FileNotFoundError:
                    return 'EXITED'
                if events.get('populated') == '0':
                    return 'EXITED'
                raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
            receipt = self._receipt(spec, values)
            if values['NetworkNamespacePath'] != spec.network_namespace:
                raise DriverError('NETWORK_NAMESPACE_READBACK_MISMATCH')
            # compute_ctl can outlive PostgreSQL. An empty kernel listener
            # census is actionable only while the same unit owns this namespace.
            if self.host.namespace_listener(spec.network_namespace, pg_port):
                return 'STARTING'
            after = self._show(spec)
            if self._receipt(spec, after) != receipt or after['NetworkNamespacePath'] != spec.network_namespace:
                raise DriverError('PROCESS_IDENTITY_CHANGED')
            return 'PG_NO_LISTENER'

    def start(self, spec, admission_check):
        if not callable(admission_check):
            raise ValueError('An admission recheck is required')
        with self._locked(spec):
            admission_check()
            values = self._show(spec)
            if values['LoadState'] == 'masked' or self.host.mask_target(spec.unit_name) is not None:
                raise DriverError('UNIT_REVOKED')
            if values['LoadState'] != 'not-found':
                return self._inspect(spec)  # Never blindly restart an existing or failed unit.
            self.host.validate_execution(spec)
            properties = dict(spec.limits.systemd_properties, Type='exec', Description=spec.description,
                              Slice=spec.slice_name, User=str(spec.uid), Group=str(spec.gid),
                              WorkingDirectory=spec.working_directory, KillMode='control-group', Restart='no',
                              OOMPolicy='kill', TimeoutStopSec='30s', SendSIGKILL='yes',
                              NoNewPrivileges='yes', UMask='0077', CapabilityBoundingSet='',
                              AmbientCapabilities='', SupplementaryGroups='', PrivateTmp='yes',
                              ProtectSystem='strict', ReadWritePaths=spec.working_directory)
            if spec.network_namespace:
                properties['NetworkNamespacePath']=spec.network_namespace
            argv = ['systemd-run', '--quiet', '--unit=' + spec.unit_name]
            argv += ['--property=' + key + '=' + value for key, value in properties.items()]
            # Observation/path checks can block: recheck lease/peer/deadline at dispatch.
            admission_check()
            self.host.run(argv + ['--'] + list(spec.argv), timeout=30)
            return self._inspect(spec)

    def stop(self, spec, receipt=None):
        with self._locked(spec):
            if receipt is not None and (not isinstance(receipt, UnitReceipt) or receipt.identity != spec.identity
                                        or receipt.unit_name != spec.unit_name or receipt.cgroup != spec.cgroup_path):
                raise DriverError('PROCESS_IDENTITY_CHANGED')
            values = self._show(spec)
            if values['LoadState'] not in ('not-found', 'masked'):
                self._owned(spec, values)
                if values['ActiveState'] in ('active', 'activating'):
                    current = self._receipt(spec, values)
                    if receipt is not None and receipt != current:
                        raise DriverError('PROCESS_IDENTITY_CHANGED')
                    receipt = current
            self.host.run(['systemctl', 'mask', '--runtime', '--no-reload', '--', spec.unit_name])
            self.host.run(['systemctl', 'daemon-reload'])
            if self.host.mask_target(spec.unit_name) != '/dev/null':
                raise DriverError('UNIT_MASK_NOT_CONFIRMED')
            self.host.run(['systemctl', 'stop', '--', spec.unit_name], timeout=40)
            # Active transient units retain loaded state until stopped and reloaded.
            self.host.run(['systemctl', 'daemon-reload'])
            values = self._show(spec)
            if self.host.mask_target(spec.unit_name) != '/dev/null':
                raise DriverError('UNIT_MASK_NOT_CONFIRMED')
            if (values['ActiveState'] not in ('inactive', 'failed') or values['MainPID'] != '0'
                    or values['Job'] not in ('', '0')):
                raise DriverError('PROCESS_TREE_STILL_PRESENT')
            try:
                events = dict(line.split() for line in self.host.read('/sys/fs/cgroup' + spec.cgroup_path + '/cgroup.events').splitlines())
            except FileNotFoundError:
                events = {'populated': '0'}
            if events.get('populated') != '0':
                raise DriverError('PROCESS_TREE_STILL_PRESENT')
            if receipt is not None:
                try:
                    if self._ticks(self.host.read(f'/proc/{receipt.pid}/stat')) == receipt.start_ticks:
                        raise DriverError('PROCESS_TREE_STILL_PRESENT')
                except FileNotFoundError:
                    pass
            # Failed transient units are retained by systemd249 and shadow the runtime mask.
            # Clear only our exact failed unit, after kernel/process exit has been established.
            if values['LoadState'] != 'masked':
                self._owned(spec, values)
                if values['ActiveState'] != 'failed':
                    raise DriverError('UNIT_MASK_NOT_CONFIRMED')
                self.host.run(['systemctl', 'reset-failed', '--', spec.unit_name])
                self.host.run(['systemctl', 'daemon-reload'])
            final = self._show(spec)
            if (self.host.mask_target(spec.unit_name) != '/dev/null' or final['LoadState'] != 'masked'
                    or final['ActiveState'] not in ('inactive', 'failed') or final['MainPID'] != '0'
                    or final['Job'] not in ('', '0')):
                raise DriverError('UNIT_MASK_NOT_CONFIRMED')
            self.host.remove_empty_cgroup('/sys/fs/cgroup' + spec.cgroup_path)
            evidence = dict(identity=asdict(spec.identity), unit_name=spec.unit_name,
                            unit_masked=True, process_tree_exited=True,
                            previous_process=asdict(receipt) if receipt is not None else None)
            evidence['evidence_digest'] = hashlib.sha256(canonical(evidence).encode()).hexdigest()
            return evidence

    def postmaster_pids(self, spec):
        """PIDs of the postmaster processes inside this unit's cgroup (SIGHUP targets)."""
        return _postmaster_pids('/sys/fs/cgroup' + spec.cgroup_path + '/cgroup.procs')

    def resources(self, spec):
        """One unit's kernel accounting, shaped like the cell per-endpoint sample."""
        from .cell_sampler import sample_endpoint
        return sample_endpoint(Path('/sys/fs/cgroup' + spec.cgroup_path))


def _comm(pid):
    try:
        return Path(f'/proc/{pid}/comm').read_text().strip()
    except OSError:
        return ''


def _postmaster_pids(procs_path):
    try:
        tokens = Path(procs_path).read_text().split()
    except OSError:
        return []
    # The postmaster's comm is exactly "postgres"; children are "postgres",
    # "checkpointer", "walwriter" and so on. A SIGHUP must reach the postmaster
    # only: signalling a backend would not reload the configuration.
    return [int(token) for token in tokens if _comm(int(token)) == 'postgres']
