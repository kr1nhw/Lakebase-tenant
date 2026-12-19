"""Explicit, private-SSH-only canary; consumes an already fenced fresh test DB.

Requires root, an operator-staged private manifest/config, fixed root paths and
an exact tenant/timeline scoped approval. It never creates cloud resources or
publishes PG routes. Original benchmark services are only observed.
"""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import subprocess
import time

from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import HostIdentity, ComputeIdentity, AllocationSpec
from lakeon_compute_agent.neon import NeonLaunch, NeonError, configure, start_ready
from lakeon_compute_agent.resources import ResourceLimits
from lakeon_compute_agent.supervisor import ComputeSupervisor, execution_digest
from lakeon_compute_agent.systemd_driver import SystemdDriver, NativeHost

ROOT = Path('/var/lib/lakeon-supervisor-canary-20261111')
UID = 62200
ACCOUNT = 'lsup62200'


def command(argv, timeout=20):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('CANARY_COMMAND_FAILED')
    return result.stdout


def save(path, value):
    temporary = path.with_suffix(path.suffix+'.next')
    with open(temporary, 'w', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def baseline():
    names = [line.split()[0] for line in command([
        'systemctl', 'list-units', '--type=service', '--state=running', '--plain', '--no-legend']).splitlines()
        if line.split() and line.split()[0].startswith('lcg-cgx5-load36-')]
    if len(names) != 36:
        raise RuntimeError('BASELINE_NOT_36_RUNNING')
    return {name: command(['systemctl', 'show', name, '--property=MainPID,InvocationID,Description'])
            for name in sorted(names)}


def launch_description(identity):
    return NeonLaunch(identity, UID, UID, '/opt/lakeon-compute', str(ROOT/('work-'+identity.incarnation)),
                      str(ROOT/'config'/'compute.json'), 56500, 36500, 36501, 36502,
                      ResourceLimits(1000, 1024**3, 2*1024**3, 256))


def validate_retry(records, approved_revision):
    if records and (type(approved_revision) is not int
                    or any(r['state'] != 'STOPPED' for r in records)
                    or max(r['revision'] for r in records) != approved_revision):
        raise RuntimeError('CANARY_RETRY_REQUIRES_INSPECTED_STOPPED_REVISION')


def main():
    NativeHost().verify_environment()
    info = ROOT.lstat()
    if not ROOT.is_dir() or ROOT.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError('UNSAFE_CANARY_ROOT')
    manifest = json.loads((ROOT/'manifest.json').read_text())
    if manifest.get('scope') != 'fresh-supervisor-canary' or not manifest.get('old_pod_absent'):
        raise RuntimeError('HANDOFF_NOT_AUTHORIZED')
    if min(manifest['expires_at'], manifest['storage_guard_expires_at']) <= time.time():
        raise RuntimeError('CANARY_APPROVAL_EXPIRED')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    host = HostIdentity('native-canary-192.168.3.122', boot, 1, 'overcommitted', 'canary-v1', 1)
    before = baseline()
    save(ROOT/'baseline-before.json', before)
    try:
        group = grp.getgrgid(UID)
        if group.gr_name != ACCOUNT:
            raise RuntimeError('GID_CONFLICT')
    except KeyError:
        command(['groupadd', '--gid', str(UID), ACCOUNT])
    try:
        user = pwd.getpwuid(UID)
        if user.pw_name != ACCOUNT or user.pw_gid != UID or user.pw_shell != '/usr/sbin/nologin':
            raise RuntimeError('UID_CONFLICT')
    except KeyError:
        command(['useradd', '--uid', str(UID), '--gid', str(UID), '--no-create-home', '--shell', '/usr/sbin/nologin', ACCOUNT])
    for name in ('journal', 'coordination', 'driver', 'work', 'config'):
        path = ROOT/name
        if not path.exists():
            path.mkdir(mode=0o700)
        if path.is_symlink():
            raise RuntimeError('UNSAFE_CANARY_PATH')
    os.chown(ROOT/'work', UID, UID)
    # Config parent is root-owned and traversable; runtime cannot replace the file.
    (ROOT/'config').chmod(0o711)
    source = json.loads((ROOT/'source-config.json').read_text())
    binding = dict(tenant_id=manifest['tenant_id'], timeline_id=manifest['timeline_id'], uid=UID)
    bind_path = ROOT/'uid-binding.json'
    if bind_path.exists():
        if json.loads(bind_path.read_text()) != binding:
            raise RuntimeError('UID_STORAGE_IDENTITY_CHANGED')
    else:
        save(bind_path, binding)
    path = ROOT/'journal'/'agent.sqlite'
    AgentJournal.initialize(path, host)
    journal = AgentJournal(path, host)
    records = journal.records()
    validate_retry(records, manifest.get('approved_prior_revision'))
    report = dict(scope='controlled-real-neon-not-public-runtime', old_pod_absent=True,
                  original_baseline_count=len(before), rounds=[])
    current = None
    def supervisor():
        def authorize(allocation):
            if time.time() >= min(manifest['expires_at'], manifest['storage_guard_expires_at']) or allocation.neon_tenant_id != manifest['tenant_id'] or allocation.neon_timeline_id != manifest['timeline_id']:
                raise RuntimeError('CANARY_APPROVAL_EXPIRED_OR_IDENTITY_CHANGED')
        return ComputeSupervisor(AgentJournal(path, host), SystemdDriver(host, ROOT/'driver'),
                                 ROOT/'coordination', authorize)
    s = supervisor()
    def psql(launch, sql, timeout=15):
        if time.time() >= manifest['storage_guard_expires_at']:
            raise RuntimeError('STORAGE_GUARD_STALE_STOP_CANARY')
        result = subprocess.run(['runuser', '-u', ACCOUNT, '--', '/opt/lakeon-compute/v17/bin/psql',
                                 '-X', '-q', '-w', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                                 '-h', launch.socket_directory, '-p', str(launch.pg_port),
                                 '-U', 'cloud_admin', '-d', 'postgres', '-c', sql],
                                text=True, capture_output=True, timeout=timeout)
        if result.returncode:
            raise NeonError('PG_NOT_READY')
        return result.stdout.strip()
    marker = manifest['marker']
    if len(marker) != 32 or any(c not in '0123456789abcdef' for c in marker):
        raise RuntimeError('INVALID_MARKER')
    try:
        for generation in (1, 2):
            identity = ComputeIdentity(manifest['allocation_prefix']+'-'+str(generation),
                                       'inc-'+manifest['allocation_prefix']+'-'+str(generation), host.host_id, boot, 1)
            launch = launch_description(identity)
            work = Path(launch.work_directory)
            work.mkdir(mode=0o700)  # Exclusive fresh PGDATA/cache per incarnation.
            os.chown(work, UID, UID)
            unit = launch.unit_spec()
            allocation = AllocationSpec(identity, manifest['tenant_id'], manifest['timeline_id'],
                                         'PRIMARY', 'canary-owner', host.compute_class, host.policy_version,
                                         execution_digest(unit))
            current = unit
            config = configure(source, allocation, launch)
            settings = config['spec']['cluster']['settings']
            # Small canary cache, independent from the original benchmark cache paths.
            cache = {'shared_buffers': '128MB', 'max_connections': '30',
                     'neon.max_file_cache_size': '128MB', 'neon.file_cache_size_limit': '128MB',
                     'neon.file_cache_path': str(work/'lfc')}
            config['spec']['cluster']['settings'] = [x for x in settings if x['name'] not in cache] + [
                dict(name=k, value=v, vartype='string') for k, v in cache.items()]
            config_path = ROOT/'config'/'compute.json'
            save(config_path, config)
            os.chown(config_path, UID, UID)
            config_path.chmod(0o400)
            (work/'socket').mkdir(mode=0o700)
            os.chown(work/'socket', UID, UID)
            start = time.monotonic()
            receipt = start_ready(s, allocation, launch,
                                  lambda sql, timeout: json.loads(psql(launch, sql, timeout)), timeout_seconds=120)
            ready_seconds = time.monotonic()-start
            if generation == 1:
                psql(launch, "CREATE TABLE IF NOT EXISTS supervisor_canary(id integer PRIMARY KEY, marker text NOT NULL);"
                     +"INSERT INTO supervisor_canary VALUES(1,'"+marker+"') ON CONFLICT(id) DO UPDATE SET marker=EXCLUDED.marker", timeout=20)
            observed = psql(launch, 'SELECT marker FROM supervisor_canary WHERE id=1')
            if observed != marker:
                raise RuntimeError('DURABLE_MARKER_MISMATCH')
            if generation == 1:
                stopped = s.stop(unit)
            else:
                pid = os.fork()
                if pid == 0:
                    crashed = supervisor()
                    crashed.journal.complete_stop = lambda *args: os._exit(73)
                    try:
                        crashed.stop(unit)
                    except BaseException:
                        os._exit(74)
                    os._exit(75)
                _, status = os.waitpid(pid, 0)
                if os.waitstatus_to_exitcode(status) != 73:
                    raise RuntimeError('CRASH_INJECTION_FAILED')
                if journal.inspect(identity.allocation_id)['state'] != 'REVOKED':
                    raise RuntimeError('RESERVATION_PREMATURELY_RELEASED')
                recovered = supervisor().recover_stops(lambda record: unit)
                if recovered != [dict(allocation_id=identity.allocation_id, state='STOPPED')]:
                    raise RuntimeError('RECOVERY_FAILED')
                stopped = supervisor().stop(unit)
            if stopped != supervisor().stop(unit):
                raise RuntimeError('REPEAT_STOP_EVIDENCE_CHANGED')
            report['rounds'].append(dict(generation=generation, ready_seconds=ready_seconds,
                                         receipt=asdict(receipt), durable_marker_verified=True, stop=stopped))
            save(ROOT/'result.json', report)
            current = None
        if baseline() != before:
            raise RuntimeError('ORIGINAL_BASELINE_IDENTITY_CHANGED')
        report['original_baseline_unchanged'] = True
        report['status'] = 'PASS'
        save(ROOT/'result.json', report)
        print(json.dumps(report), flush=True)
    finally:
        if current is not None:
            s.stop(current)  # On uncertainty, fail and keep all state for inspection.
        if baseline() != before:
            raise RuntimeError('ORIGINAL_BASELINE_IDENTITY_CHANGED')


if __name__ == '__main__':
    main()
