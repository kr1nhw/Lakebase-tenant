"""Exercise the installed private launcher and the production bwrap bind layout.

On the drained Linux host, run with PYTHONPATH=compute-agent and pass host.json.
Uses two unique temporary fixture directories beneath the approved work root.
Uses the staged compute_ctl and rsyslogd with synthetic metadata audit config and unreachable loopback storage.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

from lakeon_compute_agent.daemon import trusted_json
from lakeon_compute_agent.model import ComputeIdentity
from lakeon_compute_agent.neon import NeonLaunch
from lakeon_compute_agent.private_launch import sealed_options, service_environment
from lakeon_compute_agent.resources import ResourceLimits
from lakeon_compute_agent.runtime import atomic_private_json
from lakeon_compute_agent.sandbox import Sandbox, no_new_privileges


CHILD = r'''set -eu
uid=$1
slot=$2
unrelated=$3
test "$(id -u)" = "$uid"
test "$(id -g)" = "$uid"
awk -v uid="$uid" '
    /^Groups:/ { groups=1; for (i=2;i<=NF;i++) if ($i!=uid) exit 1 }
    /^NoNewPrivs:/ { nnp=($2==1) }
    /^Cap(Inh|Prm|Eff|Amb):/ { if ($2 !~ /^0+$/) exit 1; caps++ }
    END { if (!groups || !nnp || caps!=4) exit 1 }
' /proc/$$/status
test ! -e "$unrelated"
test ! -e "$slot/services.json"
awk -v root="${slot%/*}" '$2==root && $3=="tmpfs" {ok=1} END {exit !ok}' /proc/mounts
for mount in / "$slot/config.json" /etc/passwd /etc/group /etc/resolv.conf; do
    awk -v mount="$mount" '$2==mount && $4 ~ /(^|,)ro(,|$)/ {ok=1} END {exit !ok}' /proc/mounts
done
test "$(pwd)" = "$slot/work"
sha256sum -c bind-files.sha256 >/dev/null
# The digest file contains hashes of synthetic inputs. The inputs themselves
# travel through the production sealed fd and are visible only in this env.
for name in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION AUDIT_LOGGING_ENDPOINT LBFS_INDEX_OBS_BUCKET LBFS_INDEX_OBS_ENDPOINT LBFS_INDEX_EXPORT_ENABLED; do
    printenv "$name" | sha256sum | cut -d' ' -f1
done > observed.hashes
cmp expected.hashes observed.hashes
# Exercise the audit-enabled compute_ctl bootstrap under the production UID,
# read-only root, PID namespace and mount layout. Storage is deliberately absent.
for destination in /etc/rsyslog.d /run/rsyslogd; do
    awk -v path="$destination" '$2==path && $3=="tmpfs" && $4 ~ /(^|,)rw(,|$)/ {ok=1} END {exit !ok}' /proc/mounts
    test "$(stat -c %a "$destination")" = 700
    # Check that the slot UID can create and remove private files on each mount.
    touch "$destination/.fixture-write"
    rm "$destination/.fixture-write"
done
test "$(command -v rsyslogd)" = /usr/sbin/rsyslogd
compute_ctl --dev --lakebase-mode false --config "$slot/config.json" --compute-id functional-audit \
    --pgbin "$4" --pgdata "$slot/work/pgdata" --connstr postgresql://cloud_admin@127.0.0.1:55433/postgres >audit-start.log 2>&1 &
for attempt in $(seq 200); do
    if grep -q 'could not start the compute node:' audit-start.log; then break; fi
    sleep 0.1
done
# With no reachable storage, the fixed compute_ctl must fail in PGDATA
# preparation before touching either audit mount or starting the postmaster.
grep -Fq 'could not start the compute node: failed to sync safekeepers' audit-start.log || {
    echo 'Expected PGDATA preparation failure' >&2
    exit 1
}
grep -Fq '0 is outside the valid range for parameter "max_connections"' audit-start.log
test -s pgdata/postgresql.conf
test ! -e pgdata/postmaster.pid
test ! -e pgdata/log/rsyslog-state
test ! -e /etc/rsyslog.d/compute_audit_rsyslog.conf
test ! -e /run/rsyslogd/audit.pid
if grep -Fq 'rsyslog config_content:' audit-start.log; then
    echo 'Audit initialization ran before PGDATA preparation finished' >&2
    exit 1
fi
touch child-ready
while test ! -f verified; do sleep 0.1; done
'''


def descendant_arguments(pid):
    try:
        args = Path(f'/proc/{pid}/cmdline').read_bytes()
        children = Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
    except FileNotFoundError:
        return []
    rows = [args]
    for child in children:
        rows.extend(descendant_arguments(int(child)))
    return rows


def verify_seals(env):
    fd = sealed_options(env)
    try:
        required = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required != required:
            raise RuntimeError('Incomplete private launch fd seals')
    finally:
        os.close(fd)


def run_gate(manifest, slot, unrelated):
    uid = manifest['uid_base']
    work = slot/'work'
    slot.chmod(0o711)
    work.mkdir(mode=0o700)
    os.chown(work, uid, uid)
    identity = ComputeIdentity('functional-services', secrets.token_hex(8), manifest['host']['host_id'],
                               manifest['host']['boot_id'], manifest['host']['agent_epoch'])
    limits = ResourceLimits(1000, 640*1024**2, 2*1024**3, 512)
    launch = NeonLaunch(identity, uid, uid, manifest['runtime_artifacts'], str(work), str(slot/'config.json'),
                        55433, 55434, 55435, 55436, limits)
    unit = Sandbox(manifest).unit(launch, 0, manifest['runtime_rootfs'], private_work_mount=True, private_audit_mounts=True)
    services = dict(api_version=1, audit_endpoint='127.0.0.1:9881', exporter=dict(
        endpoint='https://obs.example.test', bucket='gate-bucket', region='example-region',
        access_key=secrets.token_hex(16), secret_key=secrets.token_hex(32)))
    env = service_environment(services)
    verify_seals(env)
    atomic_private_json(slot/'services.json', services, uid)
    # An unreachable peer can leave the real PG sync helper retrying forever.
    # Make every sync attempt fail in a bounded time while parsing postgresql.conf.
    settings = [dict(name='max_connections',value='0',vartype='integer')]
    config = dict(compute_ctl_config=dict(jwks=dict(keys=[])), spec=dict(
        format_version=2,cluster=dict(roles=[],databases=[],settings=settings),mode='Primary',
        tenant_id='a'*32,timeline_id='b'*32,endpoint_id='functional-audit',project_id='functional-project',
        audit_log_level='Metadata',suspend_timeout_seconds=0,pageserver_connstring='postgresql://127.0.0.1:65431/postgres',
        safekeeper_connstrings=['127.0.0.1:65432']))
    atomic_private_json(slot/'config.json', config, uid)
    files = {'passwd':f'compute:x:{uid}:{uid}:Compute:/nonexistent:/usr/sbin/nologin\n',
             'group':f'compute:x:{uid}:\n',
             'resolv.conf':''.join(f'nameserver {ip}\n' for ip in manifest['dns_servers'])+'options timeout:1 attempts:2\n'}
    for name, content in files.items():
        path = slot/name
        path.write_text(content)
        path.chmod(0o444)
    binds = [(slot/'config.json', slot/'config.json')] + [(slot/name, Path('/etc')/name) for name in files]
    (work/'bind-files.sha256').write_text(''.join(
        f'{hashlib.sha256(source.read_bytes()).hexdigest()}  {dest}\n' for source, dest in binds))
    names = ('AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_REGION','AUDIT_LOGGING_ENDPOINT',
             'LBFS_INDEX_OBS_BUCKET','LBFS_INDEX_OBS_ENDPOINT','LBFS_INDEX_EXPORT_ENABLED')
    (work/'expected.hashes').write_text(''.join(hashlib.sha256((env[name]+'\n').encode()).hexdigest()+'\n' for name in names))
    (work/'probe.sh').write_text(CHILD)
    for name in ('bind-files.sha256', 'expected.hashes', 'probe.sh'):
        (work/name).chmod(0o444)
    wrapper = '/opt/lakeon/compute-agent/lakeon_compute_agent/private_launch.py'
    # In production the transient unit joins a dedicated network namespace. This
    # local-only check gives bwrap an empty network namespace instead.
    separator = unit.argv.index('--')
    argv = ['/usr/bin/python3', '-I', wrapper, str(slot/'services.json'), unit.argv[0], '--unshare-net',
            *unit.argv[1:separator+1], '/bin/sh', './probe.sh', str(uid), str(slot), str(unrelated),
            manifest.get('postgres_binary') or manifest['runtime_artifacts']+'/v17/bin/postgres']
    private = [env['AWS_ACCESS_KEY_ID'].encode(), env['AWS_SECRET_ACCESS_KEY'].encode()]
    if any(value in os.fsencode(str(argv)) for value in private):
        raise AssertionError('Private value appeared in launch arguments')
    proc = subprocess.Popen(argv, user=uid, group=uid, extra_groups=[], preexec_fn=no_new_privileges,
                            start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic()+25
        while not (work/'child-ready').is_file():
            if proc.poll() is not None:
                error = proc.stderr.read(2048)
                for value in private:
                    error = error.replace(value, b'[redacted]')
                raise RuntimeError(f'Child gate exited {proc.returncode}: {error.decode(errors="replace")}')
            if time.monotonic() >= deadline:
                raise RuntimeError('Private launcher did not reach the child gate in time')
            time.sleep(0.05)
        observed = descendant_arguments(proc.pid)
        if not any(b'probe.sh' in args for args in observed) or any(value in args for value in private for args in observed):
            raise RuntimeError('Running child argv redaction could not be verified')
        (work/'verified').touch()
        if proc.wait(timeout=5) != 0:
            raise RuntimeError('Private launcher did not exit cleanly')
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
        proc.stderr.close()


def main():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('Run as root on the drained approved Linux host')
    manifest = trusted_json(sys.argv[1])
    root = Path(manifest['work_root'])
    with tempfile.TemporaryDirectory(prefix='private-launch-check-', dir=root) as directory, \
         tempfile.TemporaryDirectory(prefix='unrelated-launch-check-', dir=root) as unrelated:
        run_gate(manifest, Path(directory), Path(unrelated))
    print('PASS private launch: real bwrap binds, UID/GID/groups, NNP, zero child capabilities, sibling exclusion, '
          'sealed fd, exporter/audit environment, private writable audit mounts, storage failure before audit/PG and argv redaction')


if __name__ == '__main__':
    main()
