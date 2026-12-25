"""Internal execution descriptions; resource size is separate from immutable ownership."""
from __future__ import annotations  # PEP 604 annotations must not be evaluated at import

from dataclasses import asdict, dataclass
from fractions import Fraction
import hashlib
import os
from pathlib import PurePosixPath
import re

from .model import ComputeIdentity, canonical

# Shared-cell capacity constants. One CU is the billing/placement unit; an endpoint's
# hard ceilings are derived from its purchased plan, never from instantaneous usage.
MIB = 1024**2
GIB = 1024**3
CPU_PERIOD_US = 100000
# kappa_cu = 1 + x and kappa_mem = 1 + x_m (design §5.3.2.1 / §5.3.2.2). Both are
# control-plane parameters; they live here only as the process-wide default.
DEFAULT_CPU_HEADROOM = Fraction(1, 5)
DEFAULT_MEMORY_HEADROOM = Fraction(1, 5)
# §5.3: memory.low / memory.high / memory.max per CU, plus the pids budget.
# Because memory.swap.max = 0, neither anon (backend/postmaster/compute_ctl private RSS,
# work_mem, maintenance_work_mem, extension caches) nor shmem (shared_buffers, wal_buffers,
# lock/proc tables) can be reclaimed by the kernel. Setting memory.high below peak
# anon + shmem traps endpoints in mem_cgroup_handle_over_high throttling without hitting
# memory.max to trigger S4 failover. Set memory.high to max(448 MiB, 1792 MiB * CU)
# (~73% of memory.max) so clean file cache is reclaimed smoothly while real overruns hit
# memory.max -> S4 prewarmed-slot recovery. Base PIDs account for bwrap + compute_ctl +
# Tokio worker threads + PG background processes (~16-22 base PIDs).
MEMORY_LOW_PER_CU = 256 * MIB
MEMORY_HIGH_PER_CU = 1792 * MIB
MEMORY_HIGH_MIN_BYTES = 448 * MIB
MEMORY_MAX_PER_CU = 2 * GIB
PIDS_BASE = 24
PIDS_PER_CONNECTION = 3
# cpu.weight is the share knob: 100 x plan_cu, bounded by the kernel's [1, 10000].
CPU_WEIGHT_PER_CU = 100
CPU_WEIGHT_MIN = 1
CPU_WEIGHT_MAX = 10000


def _rational(value, name):
    """Exact positive rational from a JSON number; floats are read as their decimal text."""
    if isinstance(value, bool) or not isinstance(value, (int, float, Fraction, str)):
        raise ValueError('Invalid ' + name)
    try:
        result = Fraction(value if not isinstance(value, float) else str(value))
    except (ValueError, ZeroDivisionError, OverflowError):
        raise ValueError('Invalid ' + name) from None
    if result <= 0:
        raise ValueError('Invalid ' + name)
    return result


def _rounded(value):
    """Nearest integer, but never truncate a positive budget to zero."""
    return max(int(value + Fraction(1, 2)), 1)


# cgroup v2 stores byte limits rounded down to the host page size.
PAGE_SIZE = os.sysconf('SC_PAGE_SIZE') if hasattr(os, 'sysconf') else 4096


def _page_aligned(value):
    return max(value - (value % PAGE_SIZE), PAGE_SIZE)


def absolute_path(value):
    if (not isinstance(value, str) or not value.startswith('/')
            or not re.fullmatch(r'[A-Za-z0-9_./-]+', value)
            or str(PurePosixPath(value)) != value or '..' in PurePosixPath(value).parts):
        raise ValueError('Invalid owned execution path')
    return value


@dataclass(frozen=True)
class ResourceLimits:
    cpu_max_millis: int
    memory_high_bytes: int
    memory_max_bytes: int
    tasks_max: int
    memory_min_bytes: int = 0
    allowed_cpus: tuple[int, ...] = ()
    cpu_weight: int | None = None

    def __post_init__(self):
        values = {name: getattr(self, name) for name in (
            'cpu_max_millis', 'memory_high_bytes', 'memory_max_bytes', 'tasks_max', 'memory_min_bytes')}
        if any(type(value) is not int for value in values.values()):
            raise ValueError('Integer resource units required')
        if (not 1 <= self.cpu_max_millis <= 1_000_000 or not 1 <= self.tasks_max <= 1_048_576
                or not 0 <= self.memory_min_bytes <= self.memory_high_bytes <= self.memory_max_bytes
                or not 1 <= self.memory_max_bytes <= 64 * 1024**4):
            raise ValueError('Invalid resource limits')
        if (type(self.allowed_cpus) is not tuple or len(self.allowed_cpus) > 4096
                or any(type(cpu) is not int or not 0 <= cpu <= 65535 for cpu in self.allowed_cpus)
                or tuple(sorted(set(self.allowed_cpus))) != self.allowed_cpus
                or self.allowed_cpus and self.cpu_max_millis > len(self.allowed_cpus) * 1000):
            raise ValueError('Invalid explicit CPU placement')
        if self.cpu_weight is not None and (type(self.cpu_weight) is not int or not 1 <= self.cpu_weight <= 10000):
            raise ValueError('Invalid CPU weight')

    @property
    def cpu_quota(self):
        whole, tenth = divmod(self.cpu_max_millis, 10)
        return (str(whole) if tenth == 0 else f'{whole}.{tenth}') + '%'

    @property
    def systemd_properties(self):
        properties = dict(CPUAccounting='yes', MemoryAccounting='yes', TasksAccounting='yes',
                    CPUQuota=self.cpu_quota, MemoryHigh=str(self.memory_high_bytes),
                    MemoryMax=str(self.memory_max_bytes), MemoryMin=str(self.memory_min_bytes),
                    MemorySwapMax='0', TasksMax=str(self.tasks_max))
        if self.allowed_cpus:
            properties['AllowedCPUs'] = ','.join(map(str, self.allowed_cpus))
        if self.cpu_weight is not None:
            properties['CPUWeight'] = str(self.cpu_weight)
        return properties

    @property
    def cpu_quota_us(self):
        """cpu.max quota in microseconds of CPU time per 100 ms period."""
        return self.cpu_max_millis * CPU_PERIOD_US // 1000

    @property
    def cpu_burst_us(self):
        """cpu.max.burst (§5.3: 0.2 x cpu.max); ignored by kernels older than 5.1."""
        return self.cpu_quota_us // 5

    @property
    def cgroup_v2_files(self):
        """Exact controller files for one endpoint subtree, without reading them back."""
        files = {
            'cpu.max': f'{self.cpu_quota_us} {CPU_PERIOD_US}',
            'memory.low': str(self.memory_min_bytes),
            'memory.high': str(self.memory_high_bytes),
            'memory.max': str(self.memory_max_bytes),
            'memory.swap.max': '0',
            'memory.oom.group': '1',
            'pids.max': str(self.tasks_max),
        }
        if self.cpu_weight is not None:
            files['cpu.weight'] = str(self.cpu_weight)
        if self.allowed_cpus:
            files['cpuset.cpus'] = ','.join(map(str, self.allowed_cpus))
        return files


def cell_limits(plan_cu, max_connections, *, cpu_headroom=DEFAULT_CPU_HEADROOM,
                memory_headroom=DEFAULT_MEMORY_HEADROOM):
    """Derive one endpoint's hard ceilings from its purchased plan (§5.3).

    cpu.max          = (1 + x) x plan_cu                     -> cpu_max_millis
    cpu.weight       = 100 x plan_cu
    memory.low       = 256 MiB x plan_cu                     -> memory_min_bytes
    memory.high      = max(448 MiB, 1792 MiB x plan_cu)      (capped at memory.max)
    memory.max       = (1 + x_m) x 2 GiB x plan_cu
    pids.max         = 24 + 3 x max_connections              -> tasks_max
    """
    plan = _rational(plan_cu, 'plan_cu')
    x_cpu = _rational(cpu_headroom, 'cpu_headroom')
    x_mem = _rational(memory_headroom, 'memory_headroom')
    if isinstance(max_connections, bool) or not isinstance(max_connections, int) \
            or not 1 <= max_connections <= 4096:
        raise ValueError('Invalid max_connections')
    weight = int(CPU_WEIGHT_PER_CU * plan + Fraction(1, 2))
    high_per_cu = MEMORY_HIGH_PER_CU
    high_min = MEMORY_HIGH_MIN_BYTES
    env_high_per_cu = os.environ.get('LAKEBASE_MEMORY_HIGH_PER_CU_MIB', '').strip()
    if env_high_per_cu.isdigit() and int(env_high_per_cu) >= 32:
        high_per_cu = int(env_high_per_cu) * MIB
    env_high_min = os.environ.get('LAKEBASE_MEMORY_HIGH_MIN_MIB', '').strip()
    if env_high_min.isdigit() and int(env_high_min) >= 32:
        high_min = int(env_high_min) * MIB
    # cgroup v2 rounds byte limits down to the page size; derive the same
    # value here so the kernel readback is an exact equality, not a guess.
    memory_max_bytes = _page_aligned(_rounded((1 + x_mem) * MEMORY_MAX_PER_CU * plan))
    memory_high_bytes = min(
        memory_max_bytes,
        max(_page_aligned(high_min), _page_aligned(_rounded(high_per_cu * plan))),
    )
    memory_min_bytes = min(
        memory_high_bytes,
        _page_aligned(_rounded(MEMORY_LOW_PER_CU * plan)),
    )
    return ResourceLimits(
        cpu_max_millis=_rounded((1 + x_cpu) * plan * 1000),
        memory_high_bytes=memory_high_bytes,
        memory_max_bytes=memory_max_bytes,
        tasks_max=PIDS_BASE + PIDS_PER_CONNECTION * max_connections,
        memory_min_bytes=memory_min_bytes,
        cpu_weight=max(CPU_WEIGHT_MIN, min(CPU_WEIGHT_MAX, weight)))


def parse_cpu_set(value):
    """Read the kernel's CPU-list format without accepting unbounded ranges."""
    if not isinstance(value, str) or len(value) > 32768 or not value.strip():
        raise ValueError('Invalid effective CPU set')
    result = set()
    for item in value.strip().split(','):
        if not re.fullmatch(r'[0-9]+(?:-[0-9]+)?', item):
            raise ValueError('Invalid effective CPU set')
        ends = list(map(int, item.split('-')))
        first, last = ends[0], ends[-1]
        if not 0 <= first <= last <= 65535 or last - first >= 4096:
            raise ValueError('Invalid effective CPU set')
        result.update(range(first, last + 1))
        if len(result) > 4096:
            raise ValueError('Invalid effective CPU set')
    return frozenset(result)


@dataclass(frozen=True)
class UnitSpec:
    identity: ComputeIdentity
    uid: int
    gid: int
    argv: tuple[str, ...]
    working_directory: str
    limits: ResourceLimits
    slice_name: str = 'system.slice'
    network_namespace: str = ''

    def __post_init__(self):
        if not isinstance(self.identity, ComputeIdentity) or not isinstance(self.limits, ResourceLimits):
            raise ValueError('Typed identity and limits required')
        if any(type(value) is not int or not 1 <= value <= 2**31 - 1 for value in (self.uid, self.gid)):
            raise ValueError('Unprivileged runtime UID/GID required')
        absolute_path(self.working_directory)
        if self.network_namespace:
            absolute_path(self.network_namespace)
            if not re.fullmatch(r'/run/netns/lakeon-[a-f0-9]{16}',self.network_namespace):
                raise ValueError('Invalid owned network namespace')
        if (type(self.argv) is not tuple or not 1 <= len(self.argv) <= 128
                or any(not isinstance(arg, str) or not arg or len(arg) > 4096
                       or any(ord(c) < 32 or ord(c) == 127 for c in arg)
                       or '$' in arg or '%' in arg for arg in self.argv)):
            raise ValueError('Invalid fixed execution arguments')
        absolute_path(self.argv[0])
        if not isinstance(self.slice_name, str) or not re.fullmatch(r'[a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*\.slice', self.slice_name):
            raise ValueError('Invalid owned slice name')

    @property
    def unit_name(self):
        suffix = hashlib.sha256(self.identity.allocation_id.encode()).hexdigest()[:32]
        return 'lakeon-compute-' + suffix + '.service'

    @property
    def cgroup_path(self):
        pieces = self.slice_name[:-6].split('-')
        parents = ['-'.join(pieces[:n]) + '.slice' for n in range(1, len(pieces) + 1)]
        return '/' + '/'.join(parents + [self.unit_name])

    @property
    def description(self):
        owner = dict(identity=asdict(self.identity), uid=self.uid, gid=self.gid,
                     argv=self.argv, working_directory=self.working_directory, slice_name=self.slice_name)
        return 'lakeon-compute-v1:' + hashlib.sha256(canonical(owner).encode()).hexdigest()
