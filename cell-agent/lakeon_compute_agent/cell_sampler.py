"""A8: endpoint telemetry sampled outside the lifecycle path.

The sampler owns the scrape loop so that a slow cgroup read or a wedged
endpoint can never delay a START/STOP/READY decision. It reads only kernel
accounting files plus the agent's own readiness transport, and publishes them
two ways: a Prometheus exposition on :3090 for the ops collector, and an
in-process snapshot the agent serves at `/v1/cell/resources`.

Nothing here accepts RPC input, and no metric carries a credential, a query
text or a caller-supplied path.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time

from .cgroup_driver import CGROUP_ROOT, CELL_SLICE, SLOT_PREFIX

# Sampling faster than this wastes CPU on 280 endpoints; slower delays the
# OOM-TTL predictor past the point where it can act.
MINIMUM_INTERVAL = 0.1
MAXIMUM_INTERVAL = 5.0
DEFAULT_INTERVAL = 1.0
# Prometheus text output is bounded so one huge cell cannot exhaust a scraper.
MAXIMUM_BODY = 8 * 1024 * 1024


def _numbers(path):
    try:
        return {key: int(value) for key, value in
                (line.split() for line in path.read_text().splitlines() if len(line.split()) == 2)}
    except (OSError, ValueError):
        return {}


def _single(path):
    try:
        value = path.read_text().strip()
    except OSError:
        return None
    return int(value) if value.isdigit() else None


def _pressure(path):
    """Parse *.pressure into {some|full: {avg10,avg60,avg300,total}}."""
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return {}
    result = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            result[parts[0]] = {k: float(v) for k, v in (item.split('=') for item in parts[1:])}
        except (ValueError, IndexError):
            return {}
    return result


def sample_endpoint(path):
    """One endpoint's kernel accounting. An absent subtree reports resident=False."""
    if not path.is_dir():
        return dict(resident=False)
    events = _numbers(path / 'cgroup.events')
    cpu = _numbers(path / 'cpu.stat')
    memory = _numbers(path / 'memory.stat')
    current = _single(path / 'memory.current')
    return dict(
        resident=events.get('populated') == 1,
        cpu_weight=_single(path / 'cpu.weight'),
        cpu_usage_usec=cpu.get('usage_usec', 0),
        cpu_user_usec=cpu.get('user_usec', 0),
        cpu_system_usec=cpu.get('system_usec', 0),
        cpu_nr_periods=cpu.get('nr_periods', 0),
        cpu_nr_throttled=cpu.get('nr_throttled', 0),
        cpu_throttled_usec=cpu.get('throttled_usec', 0),
        memory_current_bytes=current or 0,
        memory_low_bytes=_single(path / 'memory.low'),
        memory_anon_bytes=memory.get('anon', 0),
        memory_file_bytes=memory.get('file', 0),
        memory_shmem_bytes=memory.get('shmem', 0),
        memory_events=_numbers(path / 'memory.events'),
        pids_current=_single(path / 'pids.current') or 0,
        cpu_pressure=_pressure(path / 'cpu.pressure'),
        memory_pressure=_pressure(path / 'memory.pressure'),
        io_pressure=_pressure(path / 'io.pressure'),
    )


def throttled_ratio(sample):
    """Fraction of the observed periods in which the endpoint was throttled."""
    periods = sample.get('cpu_nr_periods') or 0
    throttled = sample.get('cpu_nr_throttled') or 0
    if not periods:
        return 0.0
    return min(1.0, throttled / periods)


class Sampler:
    """Background scrape loop over the cell slice."""

    def __init__(self, root=CGROUP_ROOT, interval=DEFAULT_INTERVAL, endpoint_queries=None,
                 provisional_metrics_path=None, tier_metrics_provider=None):
        if type(interval) not in (int, float) or not MINIMUM_INTERVAL <= interval <= MAXIMUM_INTERVAL:
            raise ValueError('Bounded sampling interval required')
        self.slice_path = Path(root) / CELL_SLICE
        self.interval = float(interval)
        self.endpoint_queries = endpoint_queries
        self.tier_metrics_provider = tier_metrics_provider
        self.provisional_metrics_path = Path(provisional_metrics_path) if provisional_metrics_path else Path('/var/lib/lakebase-cell/data/state/provisional_metrics.json')
        self._snapshot = dict(observed_at_ms=0, endpoints={}, cell={})
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._last_cpu = {}

    # -------------------------------------------------------------- read side
    def snapshot(self):
        with self._lock:
            return json.loads(json.dumps(self._snapshot))

    def collect(self):
        """One scrape. Never raises: a missing file is a missing sample."""
        endpoints = {}
        cell = dict(resident=0, n_active_queries=0, endpoints=0)
        if self.slice_path.is_dir():
            for path in sorted(self.slice_path.iterdir()):
                if not path.name.startswith(SLOT_PREFIX) or not path.is_dir():
                    continue
                slot = path.name[len(SLOT_PREFIX):]
                sample = sample_endpoint(path)
                previous = self._last_cpu.get(slot)
                total = sample.get('cpu_usage_usec')
                if previous is not None and total is not None and total >= previous:
                    sample['cpu_usage_delta_usec'] = total - previous
                if total is not None:
                    self._last_cpu[slot] = total
                endpoints[slot] = sample
                cell['endpoints'] += 1
                if sample.get('resident'):
                    cell['resident'] += 1
                if self.endpoint_queries is not None:
                    try:
                        active = self.endpoint_queries(slot)
                    except Exception:
                        active = None
                    if isinstance(active, int) and active >= 0:
                        sample['active_queries'] = active
                        cell['n_active_queries'] += active
        observed = dict(observed_at_ms=int(time.time() * 1000), endpoints=endpoints, cell=cell)
        if self.provisional_metrics_path and self.provisional_metrics_path.is_file():
            try:
                observed['provisional'] = json.loads(self.provisional_metrics_path.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                pass
        if callable(self.tier_metrics_provider):
            try:
                observed['tiers'] = self.tier_metrics_provider()
            except Exception:
                pass
        with self._lock:
            self._snapshot = observed
        return observed

    # ------------------------------------------------------------- write side
    def start(self):
        if self._thread is not None:
            return self
        def loop():
            while not self._stop.is_set():
                try:
                    self.collect()
                except Exception:
                    pass  # A failed scrape is a missing sample, never a crash.
                self._stop.wait(self.interval)
        self._thread = threading.Thread(target=loop, name='cell-sampler', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


def _escape(value):
    return str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')


def exposition(snapshot):
    """Prometheus text format for one snapshot. Bounded and label-safe."""
    lines = []
    def emit(name, help_text, kind, samples):
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} {kind}')
        for labels, value in samples:
            suffix = '{' + ','.join(f'{k}="{_escape(v)}"' for k, v in labels.items()) + '}' if labels else ''
            lines.append(f'{name}{suffix} {value}')
    cell = snapshot.get('cell', {})
    endpoints = snapshot.get('endpoints', {})
    emit('cell_n_resident', 'Resident endpoints (populated cgroups) in this cell.', 'gauge',
         [({}, cell.get('resident', 0))])
    emit('cell_n_active_queries', 'Active backend queries across resident endpoints.', 'gauge',
         [({}, cell.get('n_active_queries', 0))])
    emit('cell_n_endpoints', 'Endpoint subtrees currently present in cell.slice.', 'gauge',
         [({}, cell.get('endpoints', 0))])
    emit('cell_snapshot_timestamp_ms', 'Wall clock of the last completed scrape.', 'gauge',
         [({}, snapshot.get('observed_at_ms', 0))])
    memory_events, throttled, anon, file_bytes, shmem, current, pids = ([] for _ in range(7))
    for slot, sample in sorted(endpoints.items()):
        labels = dict(endpoint=slot)
        for name, value in sorted((sample.get('memory_events') or {}).items()):
            memory_events.append((dict(labels, event=name), value))
        throttled.append((labels, f'{throttled_ratio(sample):.6f}'))
        anon.append((labels, sample.get('memory_anon_bytes', 0)))
        file_bytes.append((labels, sample.get('memory_file_bytes', 0)))
        shmem.append((labels, sample.get('memory_shmem_bytes', 0)))
        current.append((labels, sample.get('memory_current_bytes', 0)))
        pids.append((labels, sample.get('pids_current', 0)))
    emit('endpoint_cpu_throttled_ratio', 'Fraction of CPU periods throttled by this endpoint cap.', 'gauge', throttled)
    emit('endpoint_memory_anon_bytes', 'Anonymous memory charged to the endpoint.', 'gauge', anon)
    emit('endpoint_memory_file_bytes', 'Page cache charged to the endpoint (reclaimable).', 'gauge', file_bytes)
    emit('endpoint_memory_shmem_bytes', 'Shared memory charged to the endpoint.', 'gauge', shmem)
    emit('endpoint_memory_current_bytes', 'Total memory charged to the endpoint.', 'gauge', current)
    emit('endpoint_pids_current', 'Tasks currently in the endpoint subtree.', 'gauge', pids)
    emit('endpoint_memory_events', 'memory.events counters per endpoint (high, max, oom, oom_kill).', 'counter', memory_events)
    prov = snapshot.get('provisional')
    if isinstance(prov, dict):
        emit('cell_provisional_slots', 'Current provisional pool slots by state.', 'gauge', [
            ({'state': 'idle'}, int(prov.get('idle_count', 0))),
            ({'state': 'provisioning'}, int(prov.get('provisioning_count', 0))),
            ({'state': 'claiming'}, int(prov.get('claiming_count', 0))),
        ])
        emit('cell_provisional_effective_cap', 'Cell-autonomous effective cap on idle provisional slots.', 'gauge',
             [({}, int(prov.get('effective_cap', 0)))])
        pbudget = prov.get('provisional_budget') or {}
        emit('cell_provisional_allocatable_buffer_bytes', 'Allocatable memory buffer inside resident_budget.', 'gauge',
             [({}, int(pbudget.get('allocatable_buffer_bytes', 0)))])
        emit('cell_provisional_stuck_claiming_reclaimed_total', 'Stuck CLAIMING provisional slots forcibly reaped.', 'counter',
             [({}, int(prov.get('stuck_claiming_reclaimed_total', 0)))])
        evictions = prov.get('evictions_by_reason') or {}
        emit('cell_provisional_evictions_total', 'Provisional pool evictions by reason.', 'counter',
             [({'reason': k}, int(v)) for k, v in sorted(evictions.items())])
    tiers = snapshot.get('tiers')
    if isinstance(tiers, dict):
        emit('cell_tier_endpoints', 'Endpoints by canonical S1-S3 cell lifecycle tier.', 'gauge', [
            ({'tier': 's1_active'}, int(tiers.get('s1_active_count', 0))),
            ({'tier': 's2_resident_idle'}, int(tiers.get('s2_resident_idle_count', 0))),
            ({'tier': 's3_hibernated'}, int(tiers.get('s3_hibernated_count', 0))),
        ])
        emit('cell_s2_transitions_total', 'Autonomous Option B S1<->S2 and S2->S3 LRU transitions.', 'counter', [
            ({'kind': 'demote_s1_to_s2'}, int(tiers.get('demotions_total', 0))),
            ({'kind': 'promote_s2_to_s1'}, int(tiers.get('promotions_total', 0))),
            ({'kind': 'evict_s2_to_s3'}, int(tiers.get('lru_evictions_total', 0))),
        ])
    body = '\n'.join(lines) + '\n'
    return body[:MAXIMUM_BODY]


class MetricsHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'LakeonCellSampler'
    sys_version = ''

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/metrics':
            self.send_error(404)
            return
        try:
            body = exposition(self.server.sampler.snapshot()).encode()
        except Exception:
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


class MetricsServer(ThreadingHTTPServer):
    """Plain HTTP on the metrics port: scraped by ops, never by a tenant."""
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, sampler):
        if not isinstance(sampler, Sampler):
            raise ValueError('Sampler required')
        self.sampler = sampler
        super().__init__(address, MetricsHandler)


def run(root=CGROUP_ROOT, address=('0.0.0.0', 3090), interval=DEFAULT_INTERVAL):
    """Standalone sampler entrypoint so it can run as its own process."""
    sampler = Sampler(root=root, interval=interval).start()
    with MetricsServer(address, sampler) as server:
        server.serve_forever(poll_interval=0.5)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Shared compute cell sampler')
    parser.add_argument('--root', default=str(CGROUP_ROOT))
    parser.add_argument('--bind', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=3090)
    parser.add_argument('--interval', type=float, default=DEFAULT_INTERVAL)
    arguments = parser.parse_args()
    run(arguments.root, (arguments.bind, arguments.port), arguments.interval)
