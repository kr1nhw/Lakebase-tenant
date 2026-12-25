"""D1 cgroup v2 direct driver: one cell slice, one subtree per endpoint.

This is the cell-resident driver. It never touches systemd and never accepts
caller-supplied paths or limits: the layout is fixed at import time and every
write is followed by an exact kernel readback. On a host without a unified
hierarchy it fails closed with CGROUP_V2_REQUIRED - it must never silently
degrade into a shared, unlimited cgroup.

Layout (design §5.2, D1 variant):

    /sys/fs/cgroup/                       cgroup namespace root (cell container)
    └── cell.slice/                       cell budget, subtree_control = +cpu +memory +pids
        └── ep-<allocation_id>/           one endpoint, hard ceilings from its plan
"""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

from .model import ComputeIdentity, HostIdentity
from .resources import CPU_PERIOD_US, UnitSpec, parse_cpu_set
from .systemd_driver import DriverError, NativeHost, UnitReceipt

CGROUP_ROOT = Path('/sys/fs/cgroup')
CELL_SLICE = 'cell.slice'
SLOT_PREFIX = 'ep-'
# Inert leaf holding the cell container's own processes. cgroup v2 forbids a
# populated cgroup from enabling controllers in its subtree_control, and the
# root of a cgroup namespace is not the real root, so the exemption does not
# apply inside a container. The agent vacates the namespace root into this
# leaf and delegates from the empty root.
AGENT_LEAF = 'agent'
# Containers always have cpu/memory/pids; io is optional on older kernels and
# cpuset is only needed when the control plane pins placement explicitly.
REQUIRED_CONTROLLERS = ('cpu', 'memory', 'pids')
OPTIONAL_CONTROLLERS = ('io', 'cpuset')
# Files this driver owns per endpoint. memory.low is the D1 projection of the
# node-level MemoryMin (design §5.3 `memory.low = 96 MiB x plan_cu`).
LIMIT_FILES = ('cpu.max', 'memory.low', 'memory.high', 'memory.max',
               'memory.swap.max', 'memory.oom.group', 'pids.max')
# Endpoint identifiers are journal identifiers; they additionally must be a safe
# single path component, so '.'/'..' and separators are rejected.
SLOT_NAME = re.compile(r'[A-Za-z0-9_:][A-Za-z0-9_.:-]{0,127}')
# The kernel rounds byte-valued memory limits down to the page size.
PAGE_SIZE = os.sysconf('SC_PAGE_SIZE') if hasattr(os, 'sysconf') else 4096


def _page_aligned(value):
    return value - (value % PAGE_SIZE)


def _proc_tcp_listening(pid, pg_port, proc_root='/proc'):
    """Inspect `/proc/<pid>/net/tcp{,6}` directly for a TCP_LISTEN (`0A`) socket on `pg_port`.

    Returns True/False when procfs socket tables are readable, or None when procfs is absent
    (e.g. non-Linux simulated test environments) so callers fall back cleanly.
    """
    target_hex = f'{int(pg_port):04X}'
    opened = False
    base = Path(proc_root) / str(pid) / 'net'
    for table in ('tcp', 'tcp6'):
        try:
            lines = (base / table).read_text().splitlines()
        except OSError:
            continue
        opened = True
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != '0A':
                continue
            local_addr = parts[1]
            colon = local_addr.rfind(':')
            if colon > 0 and local_addr[colon + 1:].upper() == target_hex:
                return True
    return False if opened else None


_LOOPBACK_HEX = frozenset((
    '0100007F',
    '00000000000000000000000001000000',
    '0000000000000000FFFF00000100007F',
))


def _proc_tcp_established_clients(pid, pg_port=55433, proc_root='/proc'):
    """Count non-loopback `TCP_ESTABLISHED` (`01`) client sockets on `pg_port`.

    Local `compute_ctl:compute_monitor` and `readiness.py` connect over the Unix domain
    socket (`work/socket/.s.PGSQL.55433`), so only real external/proxy client connections
    appear as non-loopback TCP `01` rows on `pg_port`. Returns None if procfs is absent.
    """
    target_hex = f'{int(pg_port):04X}'
    opened = False
    count = 0
    base = Path(proc_root) / str(pid) / 'net'
    for table in ('tcp', 'tcp6'):
        try:
            lines = (base / table).read_text().splitlines()
        except OSError:
            continue
        opened = True
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != '01':
                continue
            local_addr = parts[1]
            rem_addr = parts[2]
            lcolon = local_addr.rfind(':')
            rcolon = rem_addr.rfind(':')
            if lcolon <= 0 or rcolon <= 0:
                continue
            if local_addr[lcolon + 1:].upper() != target_hex:
                continue
            if rem_addr[:rcolon].upper() in _LOOPBACK_HEX:
                continue
            count += 1
    return count if opened else None


def _read(path):
    try:
        return Path(path).read_text().strip()
    except OSError as error:
        raise DriverError('CGROUP_OBSERVATION_INCOMPLETE') from error


def _write(path, value):
    try:
        with open(path, 'w') as stream:
            stream.write(value)
    except OSError as error:
        raise DriverError('CGROUP_WRITE_FAILED') from error


def mountinfo(root=CGROUP_ROOT):
    """Return the filesystem type backing `root` from the kernel mount table."""
    try:
        lines = Path('/proc/self/mountinfo').read_text().splitlines()
    except OSError as error:
        raise DriverError('CGROUP_OBSERVATION_INCOMPLETE') from error
    best = None
    for line in lines:
        fields = line.split()
        if len(fields) < 9:
            continue
        mount_point = fields[4]
        if mount_point != str(root):
            continue
        # ... - fstype source super-options
        separator = fields.index('-')
        if separator + 1 >= len(fields):
            continue
        best = fields[separator + 1]
    return best


class CgroupDriver:
    """Kernel cgroup v2 execution driver for one cell container."""

    def __init__(self, registered_host, lock_root, host=None, root=CGROUP_ROOT):
        if not isinstance(registered_host, HostIdentity):
            raise ValueError('Registered host identity required')
        self.registered_host = registered_host
        self.lock_root = Path(lock_root)
        self.host = host or NativeHost()
        self.root = Path(root)
        self.slice_path = self.root / CELL_SLICE
        self._env_verified = False
        self._cell_prepared = False
        self._boot_id_cache = None

    # ---------------------------------------------------------------- identity
    def slot_name(self, identity):
        if not isinstance(identity, ComputeIdentity):
            raise ValueError('Typed compute identity required')
        name = identity.allocation_id
        if not SLOT_NAME.fullmatch(name) or name in ('.', '..'):
            raise ValueError('Invalid endpoint identifier')
        return SLOT_PREFIX + name

    def slot_path(self, spec):
        if not isinstance(spec, UnitSpec):
            raise ValueError('Typed unit specification required')
        return self.slice_path / self.slot_name(spec.identity)

    def cgroup_path(self, spec):
        return '/' + CELL_SLICE + '/' + self.slot_name(spec.identity)

    # -------------------------------------------------------------- environment
    def verify_environment(self):
        """Startup gate. Fail closed on cgroup v1, on foreign trees, or on drift."""
        if sys.platform != 'linux' or os.geteuid() != 0:
            raise DriverError('NATIVE_ROOT_REQUIRED')
        if mountinfo(self.root) != 'cgroup2':
            raise DriverError('CGROUP_V2_REQUIRED')
        controllers = set(_read(self.root / 'cgroup.controllers').split())
        if not set(REQUIRED_CONTROLLERS) <= controllers:
            raise DriverError('CGROUP_V2_REQUIRED')
        # In a private cgroup namespace the container's own subtree is the root
        # of this mount, so /proc/self/cgroup must report "/" rather than a
        # host path. A shared namespace would let us write another tenant's
        # group or be silently capped by the host hierarchy.
        try:
            own = Path('/proc/self/cgroup').read_text().strip()
        except OSError as error:
            raise DriverError('CGROUP_OBSERVATION_INCOMPLETE') from error
        # In a private cgroup namespace the container's own subtree is the root
        # of this mount, so /proc/self/cgroup reports "/" - or "/agent" once the
        # agent has vacated the root. Any longer path means a shared namespace.
        if own not in ('0::/', '0::/' + AGENT_LEAF):
            raise DriverError('CGROUP_NAMESPACE_NOT_PRIVATE')
        self._env_verified = True
        return True

    def vacate_root(self):
        """Move our own processes into an inert leaf so the root can delegate.

        Returns None when the namespace root already delegates (a runtime did
        it), otherwise the leaf that now owns the agent's processes.
        """
        if set(REQUIRED_CONTROLLERS) <= set(_read(self.root / 'cgroup.subtree_control').split()):
            return None
        leaf = self.root / AGENT_LEAF
        if leaf.is_symlink():
            raise DriverError('CGROUP_SLICE_UNAVAILABLE')
        if not leaf.is_dir():
            try:
                leaf.mkdir(mode=0o755)
            except FileExistsError:
                pass
            except OSError as error:
                raise DriverError('CGROUP_SLICE_UNAVAILABLE') from error
        moved = 0
        for token in _read(self.root / 'cgroup.procs').split():
            pid = int(token)
            # pid 0 is reported for processes outside our PID namespace: they
            # are not ours to move and must not be.
            if pid <= 0:
                continue
            _write(leaf / 'cgroup.procs', str(pid))
            moved += 1
        if any(int(token) > 0 for token in _read(self.root / 'cgroup.procs').split()):
            raise DriverError('CGROUP_ROOT_STILL_POPULATED')
        return dict(leaf=str(leaf), moved=moved)

    def probe_capabilities(self, path=None):
        """Report the optional kernel features the P0 gates depend on."""
        path = Path(path) if path is not None else self.slice_path
        if not path.is_dir():
            raise DriverError('CGROUP_SLICE_UNAVAILABLE')
        # cpu.max.burst landed in 5.1, memory.oom.group in 4.19 and cgroup.kill
        # in 5.14. Absence is reported, never worked around by widening limits.
        return dict(
            controllers=sorted(_read(path / 'cgroup.controllers').split()),
            subtree_control=sorted(_read(path / 'cgroup.subtree_control').split()),
            cpu_max_burst=(path / 'cpu.max.burst').exists(),
            memory_oom_group=(path / 'memory.oom.group').exists(),
            cgroup_kill=(path / 'cgroup.kill').exists(),
            memory_low=(path / 'memory.low').exists(),
            pressure=all((path / name).exists()
                         for name in ('cpu.pressure', 'memory.pressure', 'io.pressure')))

    def prepare_cell(self):
        """Create the cell slice and delegate cpu/memory/pids to its children."""
        available = set(_read(self.root / 'cgroup.controllers').split())
        if not set(REQUIRED_CONTROLLERS) <= available:
            raise DriverError('CGROUP_V2_REQUIRED')
        # An empty namespace root is a precondition for delegating anything,
        # so the agent's own processes are parked in their leaf first.
        self.vacate_root()
        self._enable(self.root / 'cgroup.subtree_control', REQUIRED_CONTROLLERS)
        # io is optional: its absence only removes io.max/io.weight from the
        # endpoint subtrees (design §5.1.2.3 kernel floor).
        for controller in OPTIONAL_CONTROLLERS:
            if controller != 'io' or controller not in available:
                continue
            try:
                self._enable(self.root / 'cgroup.subtree_control', (controller,))
            except DriverError:
                pass
        if not self.slice_path.is_dir():
            try:
                self.slice_path.mkdir(mode=0o755)
            except FileExistsError:
                pass
            except OSError as error:
                raise DriverError('CGROUP_SLICE_UNAVAILABLE') from error
        if not self.slice_path.is_dir() or self.slice_path.is_symlink():
            raise DriverError('CGROUP_SLICE_UNAVAILABLE')
        delegated = set(_read(self.slice_path / 'cgroup.controllers').split())
        # A controller missing from the slice means the parent never delegated
        # it; without it every limit below would be cosmetic.
        if not set(REQUIRED_CONTROLLERS) <= delegated:
            raise DriverError('CGROUP_CONTROLLER_UNAVAILABLE')
        wanted = [c for c in REQUIRED_CONTROLLERS if c in delegated]
        wanted += [c for c in OPTIONAL_CONTROLLERS if c in delegated and c == 'io']
        self._enable(self.slice_path / 'cgroup.subtree_control', wanted)
        enabled = set(_read(self.slice_path / 'cgroup.subtree_control').split())
        if not set(REQUIRED_CONTROLLERS) <= enabled:
            raise DriverError('CGROUP_CONTROLLER_UNAVAILABLE')
        self._cell_prepared = True
        return dict(slice=str(self.slice_path), controllers=sorted(enabled))

    @staticmethod
    def _enable(path, controllers):
        current = set(_read(path).split())
        for controller in controllers:
            if controller in current:
                continue
            _write(path, '+' + controller)
            current.add(controller)
        return current

    # ------------------------------------------------------------------ locking
    @contextmanager
    def _locked(self, spec):
        if not isinstance(spec, UnitSpec):
            raise ValueError('Typed unit specification required')
        identity = spec.identity
        expected = self.registered_host
        if (identity.host_id, identity.boot_id, identity.agent_epoch) != (
                expected.host_id, expected.boot_id, expected.agent_epoch):
            raise DriverError('HOST_IDENTITY_MISMATCH')
        if not self._env_verified:
            self.verify_environment()
        if type(self.host) is NativeHost:
            if self._boot_id_cache is None:
                self._boot_id_cache = self.host.read('/proc/sys/kernel/random/boot_id').strip()
            actual_boot_id = self._boot_id_cache
        else:
            actual_boot_id = self.host.read('/proc/sys/kernel/random/boot_id').strip()
        if actual_boot_id != identity.boot_id:
            raise DriverError('HOST_IDENTITY_MISMATCH')
        try:
            info = self.lock_root.lstat()
        except OSError as error:
            raise DriverError('LOCK_PATH_UNSAFE') from error
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise DriverError('LOCK_PATH_UNSAFE')
        try:
            fd = os.open(self.lock_root / (spec.unit_name + '.lock'),
                         os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as error:
            raise DriverError('LOCK_PATH_UNSAFE') from error
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise DriverError('LOCK_PATH_UNSAFE')
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    # -------------------------------------------------------------------- slots
    def _ensure_slot(self, spec):
        path = self.slot_path(spec)
        if path.is_symlink():
            raise DriverError('CGROUP_SLOT_UNSAFE')
        if not path.is_dir():
            try:
                path.mkdir(mode=0o755)
            except FileExistsError:
                pass
            except OSError as error:
                raise DriverError('CGROUP_SLOT_UNAVAILABLE') from error
        if not path.is_dir():
            raise DriverError('CGROUP_SLOT_UNAVAILABLE')
        return path

    def _write_limits(self, spec, path):
        for name, value in spec.limits.cgroup_v2_files.items():
            if name not in LIMIT_FILES and name not in ('cpu.weight', 'cpuset.cpus'):
                raise DriverError('CGROUP_LIMIT_UNDECLARED')
            _write(path / name, value)
        # cpu.max.burst needs kernel >= 5.1. Its absence is a documented
        # property of the node, not something to paper over with a wider cap.
        burst = spec.limits.cpu_burst_us
        if burst and (path / 'cpu.max.burst').exists():
            _write(path / 'cpu.max.burst', str(burst))

    def update_limits_phase1(self, spec, target_limits):
        """Phase 1 (sync, <0.5 ms): raise hard ceilings before POST /configure."""
        path = self.slot_path(spec)
        if not path.is_dir():
            raise DriverError('CGROUP_SLOT_UNAVAILABLE')
        files = target_limits.cgroup_v2_files
        for name in ('memory.max', 'cpu.max', 'pids.max'):
            _write(path / name, files[name])
        # Exact readback of the hard ceilings.
        try:
            quota, period = _read(path / 'cpu.max').split()
            if int(period) != CPU_PERIOD_US or int(quota) * 1000 != target_limits.cpu_max_millis * int(period):
                raise ValueError('cpu.max')
            if int(_read(path / 'memory.max')) != _page_aligned(target_limits.memory_max_bytes):
                raise ValueError('memory.max')
            if int(_read(path / 'pids.max')) != target_limits.tasks_max:
                raise ValueError('pids.max')
        except (ValueError, FileNotFoundError) as error:
            raise DriverError('RESOURCE_READBACK_MISMATCH') from error

    def update_limits_phase2(self, spec, target_limits):
        """Phase 2 (async-safe): settle soft/VPA knobs after readiness."""
        path = self.slot_path(spec)
        if not path.is_dir():
            return
        files = target_limits.cgroup_v2_files
        for name in ('memory.low', 'memory.high', 'cpu.weight'):
            if name in files and (path / name).exists():
                try:
                    _write(path / name, files[name])
                except DriverError:
                    pass
        burst = target_limits.cpu_burst_us
        if burst and (path / 'cpu.max.burst').exists():
            try:
                _write(path / 'cpu.max.burst', str(burst))
            except DriverError:
                pass

    def migrate_slot(self, old_spec, new_spec):
        """Move a live provisional slot into the claimed endpoint's cgroup with target CU ceilings.

        Phase-1 hard ceilings are applied on the target subtree BEFORE moving PIDs,
        so compute_ctl and postgres never run under the 250m/512MiB idle floor.
        """
        with self._locked(new_spec):
            old_path = self.slot_path(old_spec)
            if not old_path.is_dir() or not self._populated(old_path):
                raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
            if not self._cell_prepared or not self.slice_path.is_dir():
                self.prepare_cell()
            new_path = self._ensure_slot(new_spec)
            self._write_limits(new_spec, new_path)
            self._check_limits(new_spec, new_path, allow_s2_idle=False)
            pids = self._procs(old_path)
            if not pids:
                raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
            for pid in pids:
                try:
                    _write(new_path / 'cgroup.procs', str(pid))
                except DriverError:
                    # A child may have exited concurrently; verify below.
                    pass
            # Any remaining PIDs in old_path must be migrated before rmdir.
            remaining = self._procs(old_path)
            for pid in remaining:
                _write(new_path / 'cgroup.procs', str(pid))
            self._remove_slot(old_spec, old_path)
            receipt = self._inspect(new_spec)
            if receipt is None:
                raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
            return receipt

    def apply_s2_idle_limits(self, spec):
        """Transition a live endpoint cgroup into S2 (`RESIDENT_IDLE`: cpu.weight=1, memory.low=0)."""
        with self._locked(spec):
            path = self.slot_path(spec)
            if not path.is_dir() or not self._populated(path):
                return False
            if (path / 'cpu.weight').exists():
                _write(path / 'cpu.weight', '1')
            _write(path / 'memory.low', '0')
            self._check_limits(spec, path, allow_s2_idle=True)
            if (path / 'cpu.weight').exists() and int(_read(path / 'cpu.weight')) != 1:
                raise DriverError('RESOURCE_READBACK_MISMATCH')
            if int(_read(path / 'memory.low')) != 0:
                raise DriverError('RESOURCE_READBACK_MISMATCH')
            return True

    def restore_s1_active_limits(self, spec):
        """Promote a live S2 endpoint cgroup back to S1 (`ACTIVE`: plan cpu.weight & memory.low)."""
        with self._locked(spec):
            path = self.slot_path(spec)
            if not path.is_dir() or not self._populated(path):
                return False
            if spec.limits.cpu_weight is not None and (path / 'cpu.weight').exists():
                _write(path / 'cpu.weight', str(spec.limits.cpu_weight))
            _write(path / 'memory.low', str(_page_aligned(spec.limits.memory_min_bytes)))
            self._check_limits(spec, path, allow_s2_idle=False)
            return True

    def established_pg_clients(self, spec, pg_port=55433):
        """Non-blocking count of established external TCP client connections on `pg_port`."""
        path = self.slot_path(spec)
        if not path.is_dir():
            return 0
        try:
            if not self._populated(path):
                return 0
            pid = self._main_pid(spec, path)
        except DriverError:
            return 0
        cnt = _proc_tcp_established_clients(pid, pg_port)
        return int(cnt) if cnt is not None else 0

    def _check_limits(self, spec, path, allow_s2_idle=True):
        """Exact readback: a limit that is not yet in the kernel is not a limit.

        When `allow_s2_idle=True` (used by `_inspect`), accepts either the S1 active
        `(spec.limits.cpu_weight, memory_min_bytes)` pair or the S2 warm-idle `(1, 0)` pair,
        while strictly enforcing hard ceilings (`cpu.max`, `memory.max`, `memory.high`,
        `memory.swap.max == 0`, `memory.oom.group == 1`, `pids.max`).
        """
        try:
            quota, period = _read(path / 'cpu.max').split()
            if int(period) <= 0 or int(quota) * 1000 != spec.limits.cpu_max_millis * int(period):
                raise ValueError('cpu.max')
            if int(period) != CPU_PERIOD_US:
                raise ValueError('cpu.max period')
            if spec.limits.allowed_cpus:
                if parse_cpu_set(_read(path / 'cpuset.cpus.effective')) != frozenset(spec.limits.allowed_cpus):
                    raise ValueError('cpuset.cpus')
            expected_low = _page_aligned(spec.limits.memory_min_bytes)
            actual_low = int(_read(path / 'memory.low'))
            actual_weight = int(_read(path / 'cpu.weight')) if spec.limits.cpu_weight is not None else None
            s1_match = (
                (spec.limits.cpu_weight is None or actual_weight == spec.limits.cpu_weight)
                and actual_low == expected_low
            )
            s2_match = (
                allow_s2_idle
                and (spec.limits.cpu_weight is None or actual_weight == 1)
                and actual_low == 0
            )
            if not (s1_match or s2_match):
                raise ValueError('cpu.weight/memory.low')
            wanted = {
                'memory.max': _page_aligned(spec.limits.memory_max_bytes),
                'memory.high': _page_aligned(spec.limits.memory_high_bytes),
                'memory.swap.max': 0,
                'memory.oom.group': 1,
                'pids.max': spec.limits.tasks_max,
            }
            for name, expected in wanted.items():
                if int(_read(path / name)) != expected:
                    raise ValueError(name)
        except (ValueError, FileNotFoundError) as error:
            raise DriverError('RESOURCE_READBACK_MISMATCH') from error

    # ------------------------------------------------------------------ process
    def _procs(self, path):
        text = _read(path / 'cgroup.procs')
        return [int(token) for token in text.split()] if text else []

    def _populated(self, path):
        try:
            events = dict(line.split() for line in
                          (path / 'cgroup.events').read_text().splitlines())
        except OSError as error:
            raise DriverError('CGROUP_OBSERVATION_INCOMPLETE') from error
        return events.get('populated') == '1'

    def _ticks(self, pid):
        try:
            text = Path(f'/proc/{pid}/stat').read_text()
        except OSError as error:
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE') from error
        return self._stat_ticks(text)

    @staticmethod
    def _stat_ticks(text):
        fields = text[text.rfind(')') + 2:].split()
        if len(fields) < 20 or not fields[19].isdigit():
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
        return fields[19]

    def _argv0(self, pid):
        try:
            raw = Path(f'/proc/{pid}/cmdline').read_bytes()
        except OSError:
            return ''
        return raw.split(b'\0', 1)[0].decode('utf-8', 'replace')

    def _ppid(self, pid):
        try:
            text = Path(f'/proc/{pid}/stat').read_text()
        except OSError:
            return -1
        fields = text[text.rfind(')') + 2:].split()
        return int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else -1

    def _main_pid(self, spec, path):
        """The endpoint process at the root of the sandbox tree.

        bubblewrap creates a PID namespace, so the same argv0 appears twice:
        the launcher process the agent started and the child it forked into the
        new namespace. The one whose parent is outside the subtree is the root -
        and it is the pid the agent recorded at dispatch.
        """
        pids = self._procs(path)
        expected_argv0 = ('/usr/bin/bwrap'
                          if (len(spec.argv) > 4 and spec.argv[0] == '/usr/bin/python3'
                              and spec.argv[2].endswith('/private_launch.py')
                              and spec.argv[4] == '/usr/bin/bwrap')
                          else spec.argv[0])
        matches = [pid for pid in pids if self._argv0(pid) == expected_argv0]
        if len(matches) > 1:
            inside = set(pids)
            roots = [pid for pid in matches if self._ppid(pid) not in inside]
            matches = roots
        if len(matches) != 1:
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
        return matches[0]

    def _receipt(self, spec, path):
        pid = self._main_pid(spec, path)
        status = self.host.read(f'/proc/{pid}/status')
        for key, expected in [('Uid:', spec.uid), ('Gid:', spec.gid)]:
            lines = [line for line in status.splitlines() if line.startswith(key)]
            if len(lines) != 1 or lines[0].split()[1:] != [str(expected)] * 4:
                raise DriverError('PROCESS_IDENTITY_CHANGED')
        if self.host.read(f'/proc/{pid}/cgroup').strip() != '0::' + self.cgroup_path(spec):
            raise DriverError('PROCESS_IDENTITY_CHANGED')
        ticks = self._ticks(pid)
        invocation = hashlib.sha256(
            f'{spec.unit_name}:{pid}:{ticks}'.encode()).hexdigest()[:32]
        return UnitReceipt(spec.identity, spec.unit_name, pid, ticks,
                           invocation, self.cgroup_path(spec))

    def _inspect(self, spec):
        path = self.slot_path(spec)
        if not path.is_dir():
            return None
        if not self._populated(path):
            raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
        receipt = self._receipt(spec, path)
        self._check_limits(spec, path)
        # Recheck identity after the resource readback: a pid reuse or a
        # moved process must never be reported as our endpoint.
        if self._receipt(spec, path) != receipt:
            raise DriverError('PROCESS_IDENTITY_CHANGED')
        return receipt

    def inspect(self, spec):
        with self._locked(spec):
            return self._inspect(spec)

    def network_namespace(self, spec):
        """Effective network namespace of the endpoint's live process tree."""
        with self._locked(spec):
            return self._network_namespace(spec)

    def _network_namespace(self, spec):
        if not spec.network_namespace:
            return ''
        path = self.slot_path(spec)
        if not path.is_dir() or not self._populated(path):
            return ''
        pid = self._main_pid(spec, path)
        try:
            # A netns is a kernel object; its inode is the identity. The named
            # /run/netns file is a bind mount of the very same object.
            actual = os.stat(f'/proc/{pid}/ns/net').st_ino
            expected = os.stat(spec.network_namespace).st_ino
        except OSError as error:
            raise DriverError('NETWORK_NAMESPACE_READBACK_MISMATCH') from error
        if actual != expected:
            raise DriverError('NETWORK_NAMESPACE_READBACK_MISMATCH')
        return spec.network_namespace

    def routing_state(self, spec, pg_port):
        """Observe the exact subtree and its PG listener. Failed reads are not exits."""
        with self._locked(spec):
            path = self.slot_path(spec)
            if not path.is_dir() or not self._populated(path):
                return 'EXITED'
            receipt = self._receipt(spec, path)
            listening = _proc_tcp_listening(receipt.pid, pg_port)
            if listening is None:
                listening = self.host.namespace_listener(spec.network_namespace, pg_port)
            if listening:
                return 'STARTING'
            after = self._receipt(spec, path)
            if after != receipt:
                raise DriverError('PROCESS_IDENTITY_CHANGED')
            return 'PG_NO_LISTENER'

    def start(self, spec, admission_check):
        if not callable(admission_check):
            raise ValueError('An admission recheck is required')
        with self._locked(spec):
            admission_check()
            path = self.slot_path(spec)
            if path.is_dir() and self._populated(path):
                # Never blindly restart a live endpoint: report the running one.
                return self._inspect(spec)
            self.host.validate_execution(spec)
            if not self._cell_prepared or not self.slice_path.is_dir():
                self.prepare_cell()
            path = self._ensure_slot(spec)
            self._write_limits(spec, path)
            self._check_limits(spec, path, allow_s2_idle=False)
            # Observation/path checks can block: recheck lease/peer/deadline at dispatch.
            admission_check()
            self._dispatch(spec, path)
            receipt = self._inspect(spec)
            if receipt is None:
                raise DriverError('PROCESS_OBSERVATION_INCOMPLETE')
            return receipt

    def _dispatch(self, spec, path):
        """Spawn the sandbox argv already inside the endpoint subtree."""
        launcher = str(Path(__file__).with_name('cgroup_launch.py'))
        # Open the endpoint's network namespace here, in the agent's own mount
        # namespace, and hand the descriptor down. The child resolving
        # /run/netns/<name> again can land on the plain file under the bind
        # mount and setns answers EINVAL; an inherited fd cannot be mistaken.
        netns_fd = -1
        if spec.network_namespace:
            try:
                netns_fd = os.open(spec.network_namespace, os.O_RDONLY)
            except OSError as error:
                raise DriverError('NETWORK_NAMESPACE_UNAVAILABLE') from error
        argv = [sys.executable, '-I', launcher, str(path / 'cgroup.procs'),
                str(spec.uid), str(spec.gid),
                str(netns_fd) if netns_fd >= 0 else '-', '--'] + list(spec.argv)
        # The sandbox's own stderr is kept beside its work directory: an endpoint
        # that fails to start must leave a reason, and the agent never forwards
        # process output to its caller.
        error_log = Path(spec.working_directory).parent / 'start.err'
        try:
            start_offset = error_log.stat().st_size if error_log.exists() else 0
        except OSError:
            start_offset = 0
        try:
            stream = open(error_log, 'ab', buffering=0)
        except OSError:
            stream = None
        try:
            # The launcher joins the subtree, drops to the endpoint UID and then
            # execs in place, so the sandboxed tree keeps this exact pid, and it
            # is deliberately not tied to the agent's lifetime (no PDEATHSIG):
            # a hot execv reload leaves the endpoint's tree untouched.
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,
                                     stderr=stream or subprocess.DEVNULL,
                                     close_fds=True, env={'PATH': '/usr/bin:/bin'},
                                     cwd=spec.working_directory,
                                     pass_fds=(netns_fd,) if netns_fd >= 0 else ())
        except OSError as error:
            raise DriverError('PROCESS_DISPATCH_FAILED') from error
        finally:
            if stream is not None:
                stream.close()
            if netns_fd >= 0:
                os.close(netns_fd)
        deadline = time.monotonic() + 30
        poll_interval = 0.002
        while time.monotonic() < deadline:
            code = child.poll()
            if code is not None:
                raise DriverError('PROCESS_EXITED_DURING_START',
                                  detail=self._start_err_reason(error_log, start_offset))
            if self._populated(path):
                try:
                    self._main_pid(spec, path)
                    return child.pid
                except DriverError:
                    pass
            time.sleep(poll_interval)
            poll_interval = min(0.020, poll_interval * 1.5)
        # Record what was actually observed: a launch that never becomes
        # visible is otherwise indistinguishable from one that crashed.
        try:
            observed = dict(child_pid=child.pid, populated=self._populated(path),
                            procs=self._procs(path),
                            argv0=[self._argv0(pid) for pid in self._procs(path)],
                            expected=spec.argv[0])
            with open(error_log, 'a') as stream:
                stream.write('DISPATCH_TIMEOUT ' + json.dumps(observed) + '\n')
        except OSError:
            pass
        self._kill_tree(spec, path)
        raise DriverError('PROCESS_OBSERVATION_INCOMPLETE',
                          detail=self._start_err_reason(error_log, start_offset))

    @staticmethod
    def _start_err_reason(error_log, offset=0):
        try:
            with open(error_log, 'rb') as stream:
                if offset > 0:
                    stream.seek(offset)
                raw = stream.read(8192)
            lines = [ln.strip() for ln in raw.decode('utf-8', 'replace').splitlines() if ln.strip()]
            for marker in ('FATAL:', 'ERROR:'):
                matches = [ln for ln in lines if marker in ln]
                if matches:
                    return matches[-1][:240]
            return lines[-1][:240] if lines else None
        except OSError:
            return None

    def stop(self, spec, receipt=None):
        with self._locked(spec):
            if receipt is not None and (
                    not isinstance(receipt, UnitReceipt) or receipt.identity != spec.identity
                    or receipt.unit_name != spec.unit_name
                    or receipt.cgroup != self.cgroup_path(spec)):
                raise DriverError('PROCESS_IDENTITY_CHANGED')
            path = self.slot_path(spec)
            previous = None
            mem_events = {}
            mem_peak = None
            if path.is_dir():
                try:
                    mem_events = {
                        k: int(v) for k, v in
                        (ln.split() for ln in (path / 'memory.events').read_text().splitlines() if len(ln.split()) == 2)
                    }
                except (OSError, ValueError):
                    mem_events = {}
                try:
                    mem_peak = int((path / 'memory.peak').read_text().strip())
                except (OSError, ValueError):
                    mem_peak = None
                if self._populated(path):
                    previous = self._receipt(spec, path)
                    if receipt is not None and receipt != previous:
                        raise DriverError('PROCESS_IDENTITY_CHANGED')
            self._kill_tree(spec, path)
            self._remove_slot(spec, path)
            evidence = dict(identity=asdict(spec.identity), unit_name=spec.unit_name,
                            cell_slice=CELL_SLICE, slot=spec.identity.allocation_id,
                            process_tree_exited=True,
                            cgroup_removed=not path.exists(),
                            previous_process=asdict(previous) if previous is not None else None)
            evidence['evidence_digest'] = hashlib.sha256(
                json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if mem_events:
                evidence['memory_events'] = mem_events
                evidence['abnormal_oom'] = bool(mem_events.get('oom_kill', 0) or mem_events.get('oom', 0))
            if mem_peak is not None:
                evidence['memory_peak_bytes'] = mem_peak
            return evidence

    def _kill_tree(self, spec, path):
        if not path.is_dir():
            return
        # Prefer the kernel's atomic group kill (5.14+); otherwise signal every
        # recorded pid and re-read until the subtree is empty.
        if (path / 'cgroup.kill').exists():
            try:
                _write(path / 'cgroup.kill', '1')
            except DriverError:
                pass
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            pids = self._procs(path)
            if not pids:
                if not self._populated(path):
                    return
            else:
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError as error:
                        raise DriverError('PROCESS_TREE_STILL_PRESENT') from error
            time.sleep(0.02)
        if self._populated(path):
            raise DriverError('PROCESS_TREE_STILL_PRESENT')

    def _remove_slot(self, spec, path):
        if not path.is_dir():
            return
        if self._populated(path):
            raise DriverError('PROCESS_TREE_STILL_PRESENT')
        try:
            path.rmdir()
        except FileNotFoundError:
            return
        except OSError as error:
            raise DriverError('CGROUP_CLEANUP_NOT_CONFIRMED') from error
        if path.exists():
            raise DriverError('CGROUP_CLEANUP_NOT_CONFIRMED')

    # ---------------------------------------------------------------- reporting
    def postmaster_pids(self, spec):
        """PIDs of the postmaster inside this endpoint's subtree (SIGHUP targets)."""
        path = self.slot_path(spec)
        if not path.is_dir():
            return []
        result = []
        for pid in self._procs(path):
            try:
                comm = Path(f'/proc/{pid}/comm').read_text().strip()
            except OSError:
                continue
            # Only the postmaster reloads configuration on SIGHUP; signalling a
            # backend would silently do nothing.
            if comm == 'postgres':
                result.append(pid)
        return result

    def resources(self, spec):
        """One endpoint's kernel accounting, for /v1/cell/resources and metrics."""
        path = self.slot_path(spec)
        if not path.is_dir():
            return dict(slot=spec.identity.allocation_id, resident=False)
        def numbers(name):
            try:
                return {key: int(value) for key, value in
                        (line.split() for line in (path / name).read_text().splitlines())}
            except (OSError, ValueError):
                return {}
        def single(name):
            try:
                return int((path / name).read_text().strip())
            except (OSError, ValueError):
                return None
        def pressure(name):
            try:
                return {parts[0]: {k: float(v) for k, v in (p.split('=') for p in parts[1:])}
                        for parts in ((line.split()) for line in (path / name).read_text().splitlines())}
            except (OSError, ValueError, IndexError):
                return {}
        memory_stat = numbers('memory.stat')
        return dict(
            slot=spec.identity.allocation_id,
            resident=self._populated(path),
            cpu_weight=single('cpu.weight'),
            cpu_stat=numbers('cpu.stat'),
            memory_current_bytes=single('memory.current'),
            memory_low_bytes=single('memory.low'),
            memory_peak_bytes=single('memory.peak'),
            memory_high_bytes=single('memory.high'),
            memory_max_bytes=single('memory.max'),
            memory_anon_bytes=memory_stat.get('anon'),
            memory_file_bytes=memory_stat.get('file'),
            memory_shmem_bytes=memory_stat.get('shmem'),
            memory_events=numbers('memory.events'),
            memory_stat=memory_stat,
            cpu_pressure=pressure('cpu.pressure'),
            memory_pressure=pressure('memory.pressure'),
            io_pressure=pressure('io.pressure'),
            pids_current=single('pids.current'),
        )
