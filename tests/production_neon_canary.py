"""Explicit production functional canary via standard short-SRE-JWT launcher.

Not part of portable discovery. Requires LAKEON_NATIVE_CANARY_PRIVATE_DIR and
LAKEON_NATIVE_CANARY_ACCESS_DIR. Never runs stale-tenant cleanup or deletes the
retained benchmark databases. Private lease/config never enter Git/output.
"""
import importlib.util
import io
import tarfile
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO/'tests'/'e2e'))
from conftest import (ADMIN_TOKEN, ENDPOINT, make_e2e_client, poll_until,
                      _register_user_with_invite, validate_production_e2e_credentials)
from dbay_cli.client import DbayApiError

K = ['kubectl', '--kubeconfig', os.environ['LAKEON_KUBECONFIG'], '--request-timeout=15s']
REMOTE = '/var/lib/lakeon-supervisor-canary-20261111'
SOURCE = REMOTE+'/source'


def save(path, obj):
    with open(path, 'w', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        json.dump(obj, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())


def kube(*argv):
    result = subprocess.run(K+list(argv), capture_output=True, text=True, timeout=40)
    if result.returncode:
        raise RuntimeError('CANARY_KUBE_OPERATION_FAILED')
    return result.stdout


def storage_guard():
    targets = [(family+'-'+str(n), family, minimum)
               for family, count, minimum in [('pageserver', 6, 15*1024**3), ('safekeeper', 3, 20*1024**3)]
               for n in range(count)]
    def inspect(target):
        pod, family, minimum = target
        checked_at = time.time()
        output = kube('-n', 'lakeon', 'exec', pod, '-c', family, '--', 'df', '-Pk', '/data')
        fields = output.splitlines()[-1].split()
        available, used_percent = int(fields[3])*1024, int(fields[4].rstrip('%'))
        assert available >= minimum and used_percent < 85, 'STORAGE_SPACE_GUARD_REFUSED'
        return dict(pod=pod, available_bytes=available, used_percent=used_percent, checked_at=checked_at)
    with ThreadPoolExecutor(max_workers=3) as pool:
        return list(pool.map(inspect, targets))


def test_real_neon_supervisor_canary():
    validate_production_e2e_credentials(ENDPOINT, os.environ.get('DBAY_SRE_TOKEN_FILE'), None, None)
    private = Path(os.environ['LAKEON_NATIVE_CANARY_PRIVATE_DIR'])
    access = Path(os.environ['LAKEON_NATIVE_CANARY_ACCESS_DIR'])
    assert private.is_absolute() and private.is_dir() and private.stat().st_mode & 0o077 == 0
    module = importlib.util.spec_from_file_location('canary_private_access', access/'ops.py')
    ops = importlib.util.module_from_spec(module)
    module.loader.exec_module(ops)
    def remote(cmd, **kw):
        result = ops.run(cmd, **kw)
        if result.returncode:
            # Private diagnostic output may contain config credentials: never print it.
            (private/'remote-last.stderr').write_text(result.stderr)
            (private/'remote-last.stderr').chmod(0o600)
            raise RuntimeError('CANARY_REMOTE_FAILED_PRIVATE_DIAGNOSTIC_SAVED')
        return result.stdout
    # The original retained environment has no commercial workload; only audit it.
    preflight = remote("python3 -c 'import json,os,socket; from pathlib import Path; p=Path(\"/opt/lakeon-compute/bin/compute_ctl\"); assert p.is_file(); assert os.statvfs(\"/var/lib\").f_bavail*os.statvfs(\"/var/lib\").f_frsize>10*1024**3; print(json.dumps({\"hostname\":socket.gethostname(),\"boot_id\":Path(\"/proc/sys/kernel/random/boot_id\").read_text().strip()}))'")
    save(private/'preflight.json', json.loads(preflight))
    save(private/'storage-before.json', storage_guard())
    admin = make_e2e_client(api_key=ADMIN_TOKEN)
    lease_path = private/'lease.json'
    if lease_path.exists():
        lease = json.loads(lease_path.read_text())
        client = make_e2e_client(api_key=lease['api_key'])
    else:
        username = 'supcanary'+uuid.uuid4().hex[:12]
        client, tenant = _register_user_with_invite(ENDPOINT, ADMIN_TOKEN, username,
                                                   'SupCanary!'+uuid.uuid4().hex, 'Native Supervisor canary')
        lease = dict(tenant_id=tenant['id'], api_key=tenant['api_key'], username=username)
        save(lease_path, lease)
    if 'database_id' not in lease:
        db = client.create_database('supervisor-canary', '1cu')
        lease['database_id'] = db['id']
        save(lease_path, lease)
    dbid = lease['database_id']
    def state():
        value = client.get_database(dbid)
        return {'status': value['status']}  # Avoid secret-bearing API objects in timeout messages.
    config_path = private/'source-config.json'
    if not lease.get('old_pod_absent'):
        assert poll_until(state, lambda x: x['status'] in ('RUNNING','ERROR'), timeout=360, interval=2)['status'] == 'RUNNING'
        pods = json.loads(kube('-n', 'lakeon-compute', 'get', 'pods', '-l', 'lakeon.io/instance-id='+dbid, '-o', 'json'))['items']
        assert len(pods) == 1, 'EXPECTED_ONE_OLD_WRITER'
        pod = pods[0]
        node = json.loads(kube('get', 'node', pod['spec']['nodeName'], '-o', 'json'))
        assert any(c['type']=='Ready' and c['status']=='True' for c in node['status']['conditions']), 'OLD_WRITER_NODE_NOT_READY'
        cmname = next(v['configMap']['name'] for v in pod['spec']['volumes'] if 'configMap' in v)
        cm = json.loads(kube('-n', 'lakeon-compute', 'get', 'configmap', cmname, '-o', 'json'))
        cfg = json.loads(cm['data']['config.json'])
        assert cfg['spec']['mode'] == 'Primary'
        save(config_path, cfg)
        lease.update(neon_tenant_id=cfg['spec']['tenant_id'], timeline_id=cfg['spec']['timeline_id'],
                     old_pod=pod['metadata']['name'], old_pod_uid=pod['metadata']['uid'],
                     old_image=pod['spec']['containers'][0]['image'])
        save(lease_path, lease)
        deadline = time.monotonic()+90
        while True:
            try:
                op = admin._request('POST', '/admin/compute/operations',
                                    headers={'Idempotency-Key': 'supervisor-canary-suspend-'+dbid},
                                    json={'kind':'SUSPEND', 'endpoint_id':dbid, 'confirm_database_id':dbid,
                                          'reason':'Dedicated fresh native Supervisor canary; exact old writer handoff'})
                lease['suspend_operation_id'] = op['operation_id']
                save(lease_path, lease)
                break
            except DbayApiError as error:
                message = error.body.get('error',{}).get('message','') if isinstance(error.body,dict) else ''
                if error.status_code != 409 or 'active connection' not in message or time.monotonic() >= deadline:
                    raise
                time.sleep(2)
        poll_until(state, lambda x:x['status']=='SUSPENDED', timeout=180, interval=2)
        deadline = time.monotonic()+180
        while json.loads(kube('-n','lakeon-compute','get','pods','-l','lakeon.io/instance-id='+dbid,'-o','json'))['items']:
            assert time.monotonic()<deadline, 'OLD_WRITER_STILL_PRESENT'
            time.sleep(2)
        lease['old_pod_absent'] = True
        save(lease_path, lease)
    assert state()['status'] == 'SUSPENDED'
    assert not json.loads(kube('-n','lakeon-compute','get','pods','-l','lakeon.io/instance-id='+dbid,'-o','json'))['items']
    guard = storage_guard()
    save(private/'storage-handoff.json', guard)
    manifest = dict(scope='fresh-supervisor-canary', old_pod_absent=True,
                    storage_guard_expires_at=min(x['checked_at'] for x in guard)+120,
                    tenant_id=lease['neon_tenant_id'], timeline_id=lease['timeline_id'],
                    expires_at=int(time.time())+1200, allocation_prefix='canary-'+uuid.uuid4().hex[:12],
                    marker=uuid.uuid4().hex)
    prior = os.environ.get('LAKEON_NATIVE_CANARY_APPROVED_PRIOR_REVISION')
    if prior is not None:
        manifest['approved_prior_revision'] = int(prior)
    save(private/'manifest.json', manifest)
    # One bounded SSH transfer; per-file sessions previously exhausted snapshot freshness.
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode='w') as tar:
        for path in (REPO/'compute-agent'/'lakeon_compute_agent').glob('*.py'):
            tar.add(path, arcname='source/lakeon_compute_agent/'+path.name)
        tar.add(REPO/'compute-agent'/'tests'/'functional_neon_canary_linux.py', arcname='source/functional_neon_canary_linux.py')
        tar.add(config_path, arcname='source-config.json')
        tar.add(private/'manifest.json', arcname='manifest.json')
    if prior is None:
        stage = 'umask 077; mkdir -m 711 '+REMOTE+' && mkdir -m 700 '+SOURCE+' && tar -xf - -C '+REMOTE
    else:
        revision = str(int(prior))
        # Operator has inspected exact STOPPED revision; keep journal/PGDATA/history.
        stage = ('umask 077; test ! -e '+SOURCE+'-prior-revision-'+revision
                 +' && mv '+SOURCE+' '+SOURCE+'-prior-revision-'+revision
                 +' && cp '+REMOTE+'/manifest.json '+REMOTE+'/manifest-prior-revision-'+revision+'.json'
                 +' && mkdir -m 700 '+SOURCE+' && tar -xf - -C '+REMOTE)
    transfer = subprocess.run(ops.SSH+[stage],
                              input=bundle.getvalue(), capture_output=True, timeout=80)
    assert transfer.returncode == 0, 'CANARY_BUNDLE_STAGING_FAILED'
    output = remote('env PYTHONPATH='+SOURCE+' python3 '+SOURCE+'/functional_neon_canary_linux.py', timeout=330)
    result = json.loads(output.strip().splitlines()[-1])
    assert result['status']=='PASS' and result['original_baseline_unchanged']
    assert len(result['rounds']) == 2
    save(private/'result.json', result)
    save(private/'storage-after.json', storage_guard())
    # Retain this dedicated canary's stopped data and private lease for frequent reruns.
    # Original benchmark data/tenants are never touched, and no public route is changed.
