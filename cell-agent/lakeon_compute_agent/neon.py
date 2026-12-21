"""Fixed Neon launch/config description, for trusted Supervisor integration only."""
from __future__ import annotations  # PEP 604 annotations must not be evaluated at import

import copy
from dataclasses import dataclass

from .model import AllocationSpec, ComputeIdentity
from .resources import ResourceLimits, UnitSpec, absolute_path
from .supervisor import execution_digest


class NeonError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class NeonLaunch:
    identity: ComputeIdentity
    uid: int
    gid: int
    artifacts_directory: str
    work_directory: str
    config_path: str
    pg_port: int
    external_http_port: int
    internal_http_port: int
    monitor_port: int
    limits: ResourceLimits
    listen_address: str = ''
    execution_unit: UnitSpec | None = None
    routing_host: str = ''
    routing_port: int = 0
    postgres_binary: str = ''
    # P0 self-contained mode: start `postgres` directly instead of `compute_ctl`.
    # compute_ctl needs a complete Neon ComputeConfig from a control plane; a
    # cell that is deployed without one (P0 has no business traffic) still has to
    # serve real PostgreSQL endpoints, so the agent can launch the postmaster
    # itself. The production default stays compute_ctl.
    direct_postgres: bool = False
    server_settings: tuple = ()
    lakebase_mode: bool = False

    def __post_init__(self):
        for path in (self.artifacts_directory, self.work_directory, self.config_path):
            absolute_path(path)
        if not isinstance(self.listen_address,str):
            raise ValueError('Explicit private listener required')
        if self.listen_address:
            import ipaddress
            address=ipaddress.ip_address(self.listen_address)
            if address.version!=4 or not any(address in ipaddress.ip_network(net) for net in
                    ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
                raise ValueError('Explicit private listener required')
        ports = (self.pg_port, self.external_http_port, self.internal_http_port, self.monitor_port)
        if any(type(p) is not int or not 1024 <= p <= 65535 for p in ports) or len(set(ports)) != 4:
            raise ValueError('Distinct unprivileged ports required')
        if self.postgres_binary:
            absolute_path(self.postgres_binary)
        # Validate UID/GID, identity, limits and all final argv constraints too.
        self.unit_spec()

    @property
    def socket_directory(self):
        return self.work_directory + '/socket'

    def direct_argv(self):
        """argv for `postgres` started straight from the runtime bundle."""
        artifacts = self.artifacts_directory
        binary = self.postgres_binary or artifacts + '/v17/bin/postgres'
        settings = [('port', str(self.pg_port)),
                    ('unix_socket_directories', self.socket_directory),
                    ('unix_socket_permissions', '0700'),
                    ('listen_addresses', self.listen_address)]
        taken = {name for name, _ in settings}
        for name, value in self.server_settings:
            if name not in taken:
                settings.append((name, value))
                taken.add(name)
        argv = (binary, '-D', self.work_directory + '/pgdata')
        for name, value in settings:
            argv += ('-c', f'{name}={value}')
        return argv

    def unit_spec(self):
        if self.execution_unit is not None:
            if self.execution_unit.identity != self.identity:
                raise ValueError('Sandbox identity mismatch')
            return self.execution_unit
        artifacts = self.artifacts_directory
        if self.direct_postgres:
            return UnitSpec(self.identity, self.uid, self.gid, self.direct_argv(),
                            self.work_directory, self.limits)
        connstr = f'postgresql://cloud_admin@localhost:{self.pg_port}/postgres?host={self.socket_directory}'
        return UnitSpec(self.identity, self.uid, self.gid, (
            artifacts+'/bin/compute_ctl', '--dev', '--lakebase-mode', 'true' if self.lakebase_mode else 'false',
            '--pgbin', self.postgres_binary or artifacts+'/v17/bin/postgres', '--pgdata', self.work_directory+'/pgdata',
            '--connstr', connstr, '--compute-id', self.identity.allocation_id,
            '--config', self.config_path, '--external-http-port', str(self.external_http_port),
            '--internal-http-port', str(self.internal_http_port),
            '--vm-monitor-addr', '127.0.0.1:'+str(self.monitor_port)), self.work_directory, self.limits)


def _bound(allocation, launch):
    if (not isinstance(allocation, AllocationSpec) or not isinstance(launch, NeonLaunch)
            or allocation.identity != launch.identity or allocation.spec_digest != execution_digest(launch.unit_spec())):
        raise NeonError('EXECUTION_SPEC_MISMATCH')


def configure(source, allocation, launch):
    """Copy a complete private ComputeConfig; never fabricate storage credentials."""
    _bound(allocation, launch)
    try:
        result = copy.deepcopy(source)
        spec = result['spec']
        if spec.get('mode') != ('Primary' if allocation.mode == 'PRIMARY' else 'Replica'):
            raise ValueError('Compute mode mismatch')
        if not isinstance(result['compute_ctl_config'], dict):
            raise ValueError('Invalid ComputeConfig')
        settings = spec['cluster'].get('settings') or []
        if not isinstance(settings, list) or any(not isinstance(s, dict) or not isinstance(s.get('name'), str) for s in settings):
            raise ValueError('Invalid PG settings')
        if len({s['name'] for s in settings}) != len(settings):
            raise ValueError('Duplicate settings')
        gucs = {s['name']: s.get('value') for s in settings}
        for name, expected in [('tenant_id', allocation.neon_tenant_id), ('timeline_id', allocation.neon_timeline_id)]:
            values = [v for v in (spec.get(name), gucs.get('neon.'+name)) if v is not None]
            if not values or any(v != expected for v in values):
                raise ValueError('Storage identity mismatch')
        desired = dict(listen_addresses=launch.listen_address, unix_socket_directories=launch.socket_directory,
                       unix_socket_permissions='0700', port=str(launch.pg_port))
        spec['cluster']['settings'] = [s for s in settings if s['name'] not in desired] + [
            dict(name=k, value=v, vartype='string') for k, v in desired.items()]
        return result
    except (TypeError, KeyError, ValueError, AttributeError) as error:
        raise NeonError('NEON_CONFIG_INVALID') from error


# Fixed SQL for cell drain: how many backends are mid-transaction right now.
# Only the two counters leave the endpoint, never query text or identifiers.
ACTIVITY_SQL = ('SELECT json_build_object('
                "'active',count(*) FILTER (WHERE state='active'),"
                "'idle_in_transaction',count(*) FILTER (WHERE state LIKE 'idle in transaction%')"
                ") FROM pg_stat_activity WHERE backend_type='client backend'"
                # The probe is itself a client backend in state 'active'; without
                # this the count never reaches zero and a drain never finishes.
                " AND pid <> pg_backend_pid()")

OBSERVED_SETTINGS = dict(tenant_id='neon.tenant_id', timeline_id='neon.timeline_id', port='port',
                         unix_socket_directories='unix_socket_directories', listen_addresses='listen_addresses',
                         default_transaction_read_only='default_transaction_read_only')
# Parameters that are safe to apply with SIGHUP (design §8.4 effect matrix).
# shared_buffers and max_connections are PGC_POSTMASTER: they need a restart,
# so `/reconfigure` rejects them instead of pretending the change took effect.
SIGHUP_SETTINGS = frozenset({
    'work_mem', 'maintenance_work_mem', 'autovacuum_work_mem', 'temp_buffers',
    'effective_cache_size', 'random_page_cost', 'seq_page_cost',
    'default_statistics_target', 'log_min_duration_statement',
    'log_statement', 'log_lock_waits', 'deadlock_timeout', 'statement_timeout',
    'idle_in_transaction_session_timeout', 'lock_timeout',
    'checkpoint_completion_target', 'checkpoint_timeout', 'wal_compression',
    'autovacuum_vacuum_scale_factor', 'autovacuum_analyze_scale_factor',
    'neon.file_cache_size_limit',
})
READINESS_SQL = 'SELECT json_build_object(' + ','.join(
    "'"+key+"',current_setting('"+guc+"')" for key, guc in OBSERVED_SETTINGS.items()) + ')'


def verify_observation(observation, allocation, launch):
    _bound(allocation, launch)
    expected = dict(tenant_id=allocation.neon_tenant_id, timeline_id=allocation.neon_timeline_id,
                    port=str(launch.pg_port), unix_socket_directories=launch.socket_directory,
                    listen_addresses=launch.listen_address, default_transaction_read_only='off' if allocation.mode == 'PRIMARY' else 'on')
    if not isinstance(observation, dict) or any(observation.get(k) != value for k, value in expected.items()):
        raise NeonError('PG_IDENTITY_OR_SETTINGS_MISMATCH')


def start_ready(supervisor, allocation, launch, query, timeout_seconds=120):
    """Return the verified process receipt, never publish a route or release a slot.

    query(sql, timeout_seconds) is a trusted, bounded local PG transport returning
    one parsed JSON object. It raises PG_NOT_READY only for connection/startup
    transients. All other failures are definitive and retain the allocation.
    """
    import math
    import time
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= 300 or not callable(query)):
        raise ValueError('Bounded readiness timeout and trusted SQL transport required')
    _bound(allocation, launch)
    unit = launch.unit_spec()
    receipt = supervisor.start(allocation, unit)
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NeonError('PG_READY_TIMEOUT')
        if supervisor.driver.inspect(unit) != receipt:
            raise NeonError('PG_PROCESS_CHANGED')
        try:
            observation = query(READINESS_SQL, min(remaining, 2))
        except NeonError as error:
            if error.code != 'PG_NOT_READY':
                raise
            time.sleep(min(0.1, max(0, deadline-time.monotonic())))
            continue
        verify_observation(observation, allocation, launch)
        if supervisor.driver.inspect(unit) != receipt:
            raise NeonError('PG_PROCESS_CHANGED')
        if time.monotonic() >= deadline:
            raise NeonError('PG_READY_TIMEOUT')
        record = supervisor.journal.inspect(allocation.identity.allocation_id)
        if record is None or record['state'] != 'STARTING':
            raise NeonError('PG_START_REVOKED')
        return receipt


def inspect_ready(supervisor, allocation, launch, query, timeout_seconds=2):
    """One local SQL observation; caller holds the Supervisor allocation lock.

    Never starts a process and never persists READY. A successful observation is
    useful only to the authenticated, still-authorized caller of this request.
    """
    import math
    import time
    if (type(timeout_seconds) not in (int,float) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= 2 or not callable(query)):
        raise ValueError('Bounded local readiness transport required')
    _bound(allocation,launch)
    if not launch.listen_address:raise NeonError('PG_PRIVATE_LISTENER_REQUIRED')
    deadline=time.monotonic()+timeout_seconds
    unit=launch.unit_spec()
    record=supervisor.journal.inspect(allocation.identity.allocation_id)
    if record is None or record['state']!='STARTING':
        raise NeonError('PG_START_REVOKED')
    receipt=supervisor.driver.inspect(unit)
    if receipt is None:
        raise NeonError('PG_NOT_READY')
    remaining=deadline-time.monotonic()
    if remaining<=0:raise NeonError('PG_READY_TIMEOUT')
    verify_observation(query(READINESS_SQL,remaining),allocation,launch)
    if supervisor.driver.inspect(unit)!=receipt:
        raise NeonError('PG_PROCESS_CHANGED')
    if supervisor.journal.inspect(allocation.identity.allocation_id)!=record:
        raise NeonError('PG_START_REVOKED')
    if time.monotonic()>=deadline:raise NeonError('PG_READY_TIMEOUT')
    return dict(observation=record,pg=dict(tenant_id=allocation.neon_tenant_id,
                timeline_id=allocation.neon_timeline_id,mode=allocation.mode,
                pg_host=launch.routing_host or launch.listen_address,pg_port=launch.routing_port or launch.pg_port))


def validate_jwks_file(path):
    """Validate and load the Compute JWT public JWK/JWKS file before launching provisional slots."""
    import json
    from pathlib import Path
    if not path:
        raise NeonError('PROVISIONAL_JWKS_INVALID')
    try:
        raw = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise NeonError('PROVISIONAL_JWKS_INVALID') from error
    if isinstance(raw, dict) and isinstance(raw.get('keys'), list) and raw['keys']:
        keys = raw['keys']
    elif isinstance(raw, dict) and isinstance(raw.get('kty'), str):
        keys = [raw]
    else:
        raise NeonError('PROVISIONAL_JWKS_INVALID')
    if any(not isinstance(k, dict) or not isinstance(k.get('kty'), str) for k in keys):
        raise NeonError('PROVISIONAL_JWKS_INVALID')
    return {'keys': keys}


def empty_compute_config(jwks):
    """Minimal ComputeConfig for booting compute_ctl into ComputeStatus::Empty."""
    return {'spec': None, 'compute_ctl_config': {'jwks': jwks}}


def wait_empty_ready(netns_path, external_http_port=55434, timeout_seconds=10.0):
    """Poll GET /status inside a provisional netns until compute_ctl reports Empty."""
    import json
    import time
    from .netns_http import NetnsHttpError, netns_request
    deadline = time.monotonic() + timeout_seconds
    last_error = None
    while time.monotonic() < deadline:
        remaining = max(0.2, min(1.5, deadline - time.monotonic()))
        try:
            status, body = netns_request(netns_path, 'GET', '/status',
                                         port=external_http_port, timeout=remaining)
            if status == 200:
                payload = json.loads(body.decode('utf-8'))
                if str(payload.get('status', '')).lower() == 'empty':
                    return payload
        except (NetnsHttpError, ValueError, KeyError) as error:
            last_error = error
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    raise NeonError('PROVISIONAL_EMPTY_TIMEOUT') from last_error


def configure_provisional(netns_path, config_payload, external_http_port=55434, timeout_seconds=10.0):
    """Send POST /configure with full ComputeConfig to an Empty compute_ctl inside netns."""
    import json
    from .netns_http import NetnsHttpError, netns_request
    try:
        status, body = netns_request(netns_path, 'POST', '/configure',
                                     port=external_http_port, body=config_payload,
                                     timeout=timeout_seconds)
    except NetnsHttpError as error:
        raise NeonError('PROVISIONAL_CONFIGURE_FAILED') from error
    if status != 200:
        detail = body.decode('utf-8', 'replace').strip()[:160] if body else ''
        raise NeonError(f'PROVISIONAL_CONFIGURE_FAILED:HTTP_{status}:{detail}')
    try:
        return json.loads(body.decode('utf-8')) if body else {}
    except ValueError:
        return {}

