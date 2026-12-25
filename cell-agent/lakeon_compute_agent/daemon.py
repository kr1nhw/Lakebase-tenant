"""Formal native service entrypoint; manifest paths are operator owned, never RPC."""
import argparse
import copy
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import time
import threading
import uuid

from .cgroup_driver import (CELL_SLICE, REQUIRED_CONTROLLERS, CgroupDriver)
from .journal import AgentJournal
from .model import AllocationSpec, ComputeIdentity, HostIdentity, canonical, identifier
from .neon import NeonLaunch, configure, READINESS_SQL, NeonError
from .policy import approved_capacity
from .protocol import AgentProtocol, CommandGate, ProtocolError, _object
from .resources import ResourceLimits, cell_limits, parse_cpu_set
from .runtime import Catalog, ProcessLock, Reconciliation, atomic_private_json
from .sandbox import Sandbox, no_new_privileges
from .supervisor import execution_digest
from .systemd_driver import SystemdDriver, NativeHost
from .tls_server import AgentHTTPServer, PeerPolicy, server_context

# D1 runs cell-agent as the container's only privileged process; D3 keeps the
# host-level systemd driver for nodes that cannot delegate cgroup v2.
DRIVERS = ('cgroup', 'systemd')
# Endpoint-scoped coordination is striped so a slow start never blocks another
# slot, and the stripe table stays bounded for a long-lived cell.
LOCK_STRIPES = 256
DEFAULT_CLASS_CONNECTIONS = {'s': 64, 'm': 128, 'l': 192}


def trusted_json(path):
    path=Path(path)
    for ancestor in (path,*path.parents):
        info=ancestor.lstat()
        if ancestor.is_symlink() or info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:
            raise RuntimeError('MANIFEST_PATH_UNTRUSTED')
    return json.loads(path.read_text(),object_pairs_hook=_object)


def clock_healthy():
    try:
        result=subprocess.run(['timedatectl','show','--property=NTPSynchronized','--value'],
                              capture_output=True,text=True,timeout=2)
        return result.returncode==0 and result.stdout.strip()=='yes'
    except (OSError,subprocess.TimeoutExpired): return False


def cpu_placement(root=Path('/sys/fs/cgroup')):
    """Observe both partition ancestors and the active host/Kubernetes workload groups."""
    partitions={}
    for name in ('lakeon.slice','lakeon.slice/lakeon-compute.slice'):
        group=root/name
        partition=group/'cpuset.cpus.partition'
        exclusive=group/'cpuset.cpus.exclusive.effective'
        partitions[name]=dict(state=partition.read_text().strip() if partition.exists() else '',
                              exclusive=exclusive.read_text().strip() if exclusive.exists() else '')
    peers={}
    for name in ('system.slice','user.slice','init.scope','reserved.slice','kubepods.slice','kubepods'):
        group=root/name
        if group.exists(): peers[name]=(group/'cpuset.cpus.effective').read_text().strip()
    return dict(partitions=partitions,peers=peers)


def approved_placement(approved,compute_class,numeric):
    from .resources import parse_cpu_set
    cpus=set(approved)
    if len(cpus)!=7 or len(approved)!=7 or any(type(cpu) is not int for cpu in cpus): return False
    if set(numeric['allowed_cpus'])!=cpus: return False
    placement=numeric['cpu_placement']
    if 'system.slice' not in placement['peers']: return False
    if any(parse_cpu_set(value)&cpus for value in placement['peers'].values()): return False
    if compute_class=='guaranteed':
        for name in ('lakeon.slice','lakeon.slice/lakeon-compute.slice'):
            partition=placement['partitions'][name]
            if partition['state'] not in ('root','isolated') or not partition['exclusive']: return False
            if parse_cpu_set(partition['exclusive'])!=cpus: return False
    return True


def resources(work_root,parent=None,cgroup_root=None):
    memory={}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key,value=line.split(':',1)
        if key in ('MemTotal','MemAvailable'): memory[key]=int(value.split()[0])*1024
    psi={}
    for name in ('cpu','memory','io'):
        psi[name]={}
        for line in Path('/proc/pressure/'+name).read_text().splitlines():
            parts=line.split()
            psi[name][parts[0]]={k:float(v) for k,v in (p.split('=') for p in parts[1:])}
    disk=os.statvfs(work_root)
    parent=Path(parent) if parent is not None else Path('/sys/fs/cgroup/lakeon.slice/lakeon-compute.slice')
    def read(name):
        path=parent/name
        return path.read_text().strip() if path.exists() else ''
    limits={name:read(name) for name in
            ('cpu.max','cpuset.cpus.effective','memory.high','memory.max','memory.current','memory.events')}
    quota,period=(limits['cpu.max'] or 'max 100000').split()
    def number(value):
        return int(value) if value.isdigit() else 0
    numeric=dict(cpu_quota_us=None if quota=='max' else int(quota),cpu_period_us=int(period),
                 allowed_cpus=sorted(parse_cpu_set(limits['cpuset.cpus.effective'])) if limits['cpuset.cpus.effective'] else [],
                 cpu_placement=cpu_placement(Path(cgroup_root) if cgroup_root else Path('/sys/fs/cgroup')),
                 memory_high_bytes=None if limits['memory.high'] in ('max','') else int(limits['memory.high']),
                 memory_max_bytes=None if limits['memory.max'] in ('max','') else int(limits['memory.max']),
                 memory_current_bytes=number(limits['memory.current']),
                 memory_events={key:int(value) for key,value in
                                (line.split() for line in limits['memory.events'].splitlines() if len(line.split())==2)})
    return dict(observed_at_ms=int(time.time()*1000),cpu_count=os.cpu_count(),memory=memory,psi=psi,
                disk_available_bytes=disk.f_bavail*disk.f_frsize,parent=limits,parent_numeric=numeric)


class WorkDirReaper:
    """Atomically renames retired slot workdirs into `work_root/.trash/` and reaps asynchronously."""
    def __init__(self, work_root):
        self.work_root = Path(work_root)
        self.trash_root = self.work_root / '.trash'
        self._wake = threading.Event()
        self._thread = None
        self._lock = threading.Lock()

    def _ensure_started(self):
        if self._thread is not None and self._thread.is_alive():
            return
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._loop, name='workdir-reaper', daemon=True)
                self._thread.start()

    def trash(self, target):
        target = Path(target)
        if target.is_symlink():
            raise RuntimeError('WORK_PATH_UNSAFE')
        if not target.exists():
            return False
        self.trash_root.mkdir(mode=0o700, exist_ok=True)
        staged = self.trash_root / f'{target.name}-{uuid.uuid4().hex}'
        os.replace(target, staged)
        self._ensure_started()
        self._wake.set()
        return True

    def drain_once(self):
        if not self.trash_root.is_dir() or self.trash_root.is_symlink():
            return 0
        removed = 0
        try:
            entries = list(self.trash_root.iterdir())
        except OSError:
            return 0
        for item in entries:
            try:
                if item.is_symlink() or item.is_file():
                    item.unlink()
                else:
                    shutil.rmtree(item)
                removed += 1
            except OSError:
                pass
        return removed

    def pending_count(self):
        if not self.trash_root.is_dir():
            return 0
        try:
            return len(list(self.trash_root.iterdir()))
        except OSError:
            return 0

    def _loop(self):
        while True:
            self._wake.wait(2.0)
            self._wake.clear()
            self.drain_once()


class RuntimeDriver:
    def __init__(self,driver,catalog,sandbox,reaper=None):
        self.driver,self.catalog,self.sandbox=driver,catalog,sandbox
        self.reaper=reaper
        self.registered_host=driver.registered_host
        self.pressure_safe=lambda:False
    def start(self,unit,admission_check):
        descriptor=self.catalog.get(unit.identity.allocation_id)
        if descriptor['state']!='PREPARED':
            raise ProtocolError('ALLOCATION_PREPARATION_INCOMPLETE')
        # A prepared descriptor outlives the agent that prepared it: after a
        # restart or a hot reload the endpoint's network namespace is no longer
        # in this mount namespace. Rebuild the fabric before launching.
        self.sandbox.ensure_namespace(unit.identity,descriptor['slot'],descriptor['pg_port'],
                                      net_key=descriptor.get('net_key'))
        # Clean stale unix socket/lock files if the cgroup has no live process.
        if self.driver.inspect(unit) is None:
            work_dir=Path(unit.working_directory)
            for stale in (*(work_dir/'socket').glob('.s.PGSQL.*'), work_dir/'pgdata'/'postmaster.pid'):
                try:
                    if stale.exists() and not stale.is_symlink(): stale.unlink()
                except OSError: pass
        def authorize():
            admission_check()
            if not self.pressure_safe(): raise ProtocolError('HOST_PRESSURE_UNSAFE')
        return self.driver.start(unit,authorize)
    def inspect(self,unit):
        receipt=self.driver.inspect(unit)
        if receipt is not None:
            observed=self.driver.network_namespace(unit)
            if observed!=unit.network_namespace: raise RuntimeError('NETWORK_NAMESPACE_READBACK_MISMATCH')
        return receipt
    def stop(self,unit):
        proof=self.driver.stop(unit)
        descriptor=self.catalog.get(unit.identity.allocation_id)
        if descriptor['allocation']['identity'] != asdict(unit.identity):
            raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
        net_key=descriptor.get('net_key')
        # An older daemon could already have released the slot before journaling
        # its proof. Its committed STOPPED certifies cleanup. Never touch that
        # slot's directory again: another allocation may now own it.
        if descriptor['state'] != 'STOPPED':
            self.sandbox.cleanup(unit.identity,descriptor['slot'],net_key=net_key)
            work=Path(unit.working_directory).parent
            if work.is_symlink(): raise RuntimeError('WORK_PATH_UNSAFE')
            if work.exists():
                if self.reaper is not None:
                    self.reaper.trash(work)
                else:
                    shutil.rmtree(work)
            Catalog.sync(work.parent)
        proof=dict(proof)
        proof['evidence_digest']=hashlib.sha256(canonical(dict(process=proof['evidence_digest'],
             identity=asdict(unit.identity),network=self.sandbox.names(unit.identity,descriptor['slot'],net_key=net_key),network_removed=True)).encode()).hexdigest()
        return proof


class MontonicClockProbe:
    """D1 clock gate.

    A cell container shares the node kernel, so NTP is a node property the
    operator asserts in the manifest; `timedatectl` does not exist without
    systemd. What we can still prove locally is that the wall clock has not
    jumped away from CLOCK_MONOTONIC while we have been running.
    """
    MAX_DRIFT_SECONDS=5
    def __init__(self,asserted):
        self.asserted=asserted is True
        self.reference=None
    def __call__(self):
        if not self.asserted: return False
        wall,monotonic=time.time(),time.monotonic()
        if self.reference is None:
            self.reference=(wall,monotonic)
            return True
        wall0,monotonic0=self.reference
        return abs((wall-wall0)-(monotonic-monotonic0))<=self.MAX_DRIFT_SECONDS


class _NullLock:
    """Placeholder for an operation that needs no membership fence."""
    def __enter__(self): return self
    def __exit__(self,*args): return False


def driver_name(manifest):
    """D1 (`cgroup`) inside a cell container, D3 (`systemd`) on a native host."""
    name=manifest.get('driver') or os.environ.get('CELL_DRIVER') or 'systemd'
    if name not in DRIVERS: raise RuntimeError('CELL_DRIVER_UNSUPPORTED')
    return name


class NativeProtocol(AgentProtocol):
    def __init__(self,manifest,journal,catalog,sandbox,locks,state_store=None):
        self.manifest,self.catalog,self.sandbox=manifest,catalog,sandbox
        self.state_store = state_store or (getattr(journal, 'store', None) if getattr(journal, 'store', None) is getattr(catalog, 'store', object()) else None)
        self.reconciliation=None
        self.driver_name=driver_name(manifest)
        self.work_reaper=WorkDirReaper(manifest['work_root'])
        if Path(manifest['work_root']).is_dir():
            self.work_reaper.drain_once()
        driver=RuntimeDriver(self._build_driver(manifest,journal.host,locks),catalog,sandbox,reaper=self.work_reaper)
        driver.pressure_safe=self.pressure_safe
        self.draining=False
        self.manifest_path=''
        self.pg_launch=manifest.get('pg_launch','compute_ctl')
        if self.pg_launch not in ('compute_ctl','postgres'):
            raise RuntimeError('PG_LAUNCH_UNSUPPORTED')
        self.membership_lock=threading.RLock()
        self._in_flight_namespaces=set()
        self._inventory_cache=None
        self.endpoint_locks=[threading.RLock() for _ in range(LOCK_STRIPES)]
        # A8: telemetry is sampled by its own loop so a slow read can never sit
        # in front of a lifecycle decision.
        self.s2_lifecycle=None
        self.sampler=None
        if self.driver_name=='cgroup':
            from .cell_sampler import Sampler
            self.sampler=Sampler(
                root=manifest.get('cgroup_root','/sys/fs/cgroup'),
                interval=float(manifest.get('sample_interval_seconds',1.0)),
                tier_metrics_provider=self._tier_metrics_snapshot,
            ).start()
        self.clock_probe=(MontonicClockProbe(manifest.get('clock_trusted'))
                          if self.driver_name=='cgroup' else clock_healthy)
        gate=CommandGate(journal.host,lambda:int(time.time()*1000),self.clock_probe,
                         lambda:self.reconciliation is not None and self.reconciliation.healthy())
        super().__init__(journal,driver,locks,self.resolve,gate,self.readiness,self.pressure_safe)
        self.reconciliation=Reconciliation(journal.host,self.session_id,lambda:self.inventory(use_cache=True),gate.now_ms)
        if self.state_store is None:
            # Legacy 2-DB mode: replay second commit if daemon died after journaling STOPPED.
            for row in catalog.inventory()['allocations']:
                key = row['identity']['allocation_id']
                receipt = journal.inspect(key)
                if receipt and receipt['state'] == 'STOPPED':
                    if row['identity'] != receipt['identity']:
                        raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
                    catalog.transition(key, 'STOPPED')
        self.provisional_pool=None
        if self.driver_name=='cgroup' and isinstance(manifest.get('provisional_pool'),dict):
            from .provisional_pool import ProvisionalPoolManager
            self.provisional_pool=ProvisionalPoolManager(self)
        if self.driver_name=='cgroup' and self.state_store is not None:
            from .s2_lifecycle import S2LifecycleManager
            self.s2_lifecycle=S2LifecycleManager(self)

    def _tier_metrics_snapshot(self):
        s2_mgr = getattr(self, 's2_lifecycle', None)
        if s2_mgr is not None:
            return s2_mgr.summary()
        store = getattr(self, 'state_store', None)
        if store is not None:
            return store.tier_state_counts()
        return {}

    def trash_work_dir(self, path):
        return self.work_reaper.trash(path)

    def _invalidate_inventory_cache(self):
        self._inventory_cache = None

    @staticmethod
    def _build_driver(manifest,host,locks):
        if driver_name(manifest)!='cgroup':
            return SystemdDriver(host,locks)
        from .resources import absolute_path
        return CgroupDriver(host,locks,root=absolute_path(manifest.get('cgroup_root','/sys/fs/cgroup')))
    def _server_settings(self,descriptor):
        """Startup settings for direct-postgres mode."""
        settings=[tuple(pair) for pair in descriptor.get('server_settings',())]
        if self.pg_launch=='postgres':
            allocation=descriptor['allocation']
            taken={name for name,_ in settings}
            for name,value in (('neon.tenant_id',allocation['neon_tenant_id']),
                               ('neon.timeline_id',allocation['neon_timeline_id'])):
                if name not in taken:
                    settings.append((name,value))
        return tuple(settings)

    def runtime_path(self,digest_value=None):
        """Directory of the read-only PostgreSQL runtime an endpoint runs on."""
        from .resources import absolute_path
        runtimes=self.manifest.get('runtimes') or {}
        if digest_value:
            bundle=runtimes.get(digest_value)
            if not isinstance(bundle,str):
                raise ProtocolError('RUNTIME_BUNDLE_UNKNOWN',409)
            return absolute_path(bundle)
        return self.manifest['runtime_artifacts']

    def endpoint_lock(self,allocation_id):
        digest=hashlib.sha256(allocation_id.encode()).digest()
        return self.endpoint_locks[int.from_bytes(digest[:2],'big')%len(self.endpoint_locks)]

    def execute(self,action,allocation_id,body,peer_check=None):
        # Preparation and the exact stop of one endpoint exclude each other, but
        # never any other slot: OS cgroup/netns/workdir teardown runs outside
        # membership_lock so concurrent reconcile(), prepare(), and start_fast() never stall.
        if action=='START' and self.draining:
            raise ProtocolError('CELL_DRAINING',409)
        with self.endpoint_lock(allocation_id):
            def authorize():
                if peer_check is not None: peer_check()
                if action in ('START','READY') and not self.pressure_safe(): raise ProtocolError('HOST_PRESSURE_UNSAFE')
            store = getattr(self, 'state_store', None)
            if action != 'STOP':
                result = super().execute(action,allocation_id,body,authorize)
                if action == 'START':
                    digest_value=self.catalog.get(allocation_id).get('runtime_digest')
                    if isinstance(digest_value,str) and digest_value:
                        self.journal.record_runtime(
                            ComputeIdentity(**result['identity']), digest_value)
                    if store is not None:
                        self._invalidate_inventory_cache()
                    else:
                        with self.membership_lock:
                            self._invalidate_inventory_cache()
                return result
            if store is not None:
                self._invalidate_inventory_cache()
                try:
                    desc = self.catalog.get(allocation_id)
                    if isinstance(desc, dict) and desc.get('state') != 'STOPPED':
                        ident = ComputeIdentity(**desc['allocation']['identity'])
                        stop_ns = self.sandbox.names(ident, desc['slot'], net_key=desc.get('net_key'))[0]
                        store.begin_stop_slot(allocation_id, target_ns=stop_ns)
                except (ProtocolError, KeyError, TypeError):
                    pass
                def commit_stop_unified(complete_journal_fn):
                    with store.write_tx():
                        committed_record = complete_journal_fn()
                        self.catalog.transition(allocation_id, 'STOPPED')
                    self._invalidate_inventory_cache()
                    return committed_record
                return super().execute('STOP', allocation_id, body, authorize, stop_commit_hook=commit_stop_unified)
            stop_ns = None
            with self.membership_lock:
                self._invalidate_inventory_cache()
                try:
                    desc = self.catalog.get(allocation_id)
                    if isinstance(desc, dict) and desc.get('state') != 'STOPPED':
                        ident = ComputeIdentity(**desc['allocation']['identity'])
                        stop_ns = self.sandbox.names(ident, desc['slot'], net_key=desc.get('net_key'))[0]
                        self._in_flight_namespaces.add(stop_ns)
                except (ProtocolError, KeyError, TypeError):
                    pass
            try:
                def commit_stop(complete_journal_fn):
                    with self.membership_lock:
                        committed_record = complete_journal_fn()
                        self.catalog.transition(allocation_id, 'STOPPED')
                        self._invalidate_inventory_cache()
                        return committed_record
                return super().execute('STOP', allocation_id, body, authorize, stop_commit_hook=commit_stop)
            finally:
                if stop_ns is not None:
                    with self.membership_lock:
                        self._in_flight_namespaces.discard(stop_ns)
                        self._invalidate_inventory_cache()

    def resource_snapshot(self, include_provisional=True):
        if self.driver_name=='cgroup':
            root=Path(self.manifest.get('cgroup_root','/sys/fs/cgroup'))
            observed=resources(self.manifest['work_root'],parent=root,cgroup_root=root)
            slice_path=root/CELL_SLICE
            delegated=set()
            if slice_path.is_dir():
                try:
                    delegated=set((slice_path/'cgroup.subtree_control').read_text().split())
                except OSError:
                    delegated=set()
            observed['parent_numeric']['placement_safe']=(
                set(REQUIRED_CONTROLLERS)<=delegated
                and int(observed['parent_numeric']['memory_max_bytes'] or 0)>=0)
            observed['cell_slice']=dict(path=str(slice_path),delegated=sorted(delegated))
            if include_provisional and self.provisional_pool is not None:
                psnap=self.provisional_pool.summary()
                observed['provisional_budget']=psnap['provisional_budget']
                observed['provisional']={k:psnap[k] for k in ('enabled','idle_count','provisioning_count','claiming_count','effective_cap','desired_idle','runtime_digest')}
            return observed
        observed=resources(self.manifest['work_root'])
        numeric=observed['parent_numeric']
        numeric['placement_safe']=approved_placement(self.manifest['compute_cpus'],self.journal.host.compute_class,numeric)
        return observed
    def pressure_safe(self):
        try:
            observed=self.resource_snapshot(include_provisional=False)
            return (observed['parent_numeric']['placement_safe'] and observed['memory']['MemAvailable']>=512*1024**2
                    and observed['disk_available_bytes']>=self.manifest['minimum_free_disk_bytes']
                    and observed['psi']['memory'].get('full',{}).get('avg10',100)<10)
        except Exception: return False
    def reconcile(self,request,peer_check):
        with self.membership_lock:
            peer_check()
            if not self.gate.clock_healthy(): raise ProtocolError('HOST_CLOCK_UNHEALTHY')
            return self.reconciliation.accept(request)
    def inventory(self, use_cache=False):
        if getattr(self, 'state_store', None) is not None:
            return self._inventory(use_cache=use_cache)
        with self.membership_lock:
            return self._inventory(use_cache=use_cache)
    def _inventory(self, use_cache=False):
        store = getattr(self, 'state_store', None)
        if store is not None:
            cat_live, journal_snapshot, slot_namespaces = store.snapshot_for_inventory()
            in_flight_key = frozenset(slot_namespaces)
        else:
            cat_live = self.catalog.live_descriptors()
            journal_snapshot = self.journal.live_snapshot()
            slot_namespaces = set()
            in_flight_key = frozenset(self._in_flight_namespaces)
        rev_key = (cat_live['revision'], journal_snapshot.get('revision', 0))
        if use_cache and self._inventory_cache is not None:
            cached_rev, cached_inflight, cached_exp, cached_inv = self._inventory_cache
            if time.monotonic() <= cached_exp and cached_rev == rev_key and cached_inflight == in_flight_key:
                self._inventory_cache = None
                return copy.deepcopy(cached_inv)
        inventory = dict(revision=cat_live['revision'], allocations=cat_live['allocations'])
        descriptors = cat_live['descriptors']
        records = {r['identity']['allocation_id']: r for r in journal_snapshot['allocations']}
        known = set(descriptors.keys())
        for key, record in records.items():
            if key in known:
                continue
            descriptor = self.catalog.get(key)
            if (record['state'] != 'REVOKED' or descriptor['state'] != 'STOPPED'
                    or descriptor['allocation']['identity'] != record['identity']):
                raise ProtocolError('UNKNOWN_LOCAL_ALLOCATION')
            descriptors[key] = descriptor
            inventory['allocations'].append(dict(identity=record['identity'], state='REVOKED'))
        if os.uname().sysname=='Linux':
            expected_units=set()
            expected_namespaces=set(slot_namespaces)
            for row in inventory['allocations']:
                descriptor=descriptors[row['identity']['allocation_id']]
                expected_units.add(self.unit(descriptor).unit_name)
                expected_namespaces.add(self.sandbox.names(
                    ComputeIdentity(**row['identity']), descriptor['slot'], net_key=descriptor.get('net_key'))[0])
            cgroups=Path('/sys/fs/cgroup/lakeon.slice/lakeon-compute.slice')
            if cgroups.exists() and any(path.name not in expected_units for path in cgroups.glob('lakeon-compute-*.service')):
                raise ProtocolError('UNKNOWN_LOCAL_CGROUP')
            if store is None:
                if self.provisional_pool is not None:
                    expected_namespaces |= self.provisional_pool.active_namespaces()
                expected_namespaces |= self._in_flight_namespaces
            names=self.sandbox.live_namespaces()
            unexpected=names-expected_namespaces
            if unexpected and store is not None:
                # Double-collect against concurrent slot birth after snapshot.
                expected_namespaces |= store.active_slot_namespaces()
                unexpected = (names & self.sandbox.live_namespaces()) - expected_namespaces
            if unexpected: raise ProtocolError('UNKNOWN_LOCAL_NETWORK_NAMESPACE')
        for row in inventory['allocations']:
            alloc_id = row['identity']['allocation_id']
            record = records.get(alloc_id)
            if record:
                if record['identity'] != row['identity']:
                    raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
                row['state'] = record['state']
                if record['state'] == 'STARTING':
                    descriptor = descriptors[alloc_id]
                    allocation = record['allocation']
                    if descriptor['execution_ref'] != allocation.spec_digest or descriptor['allocation'] != asdict(allocation):
                        raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
                    unit = self.unit(descriptor)
                    if unit.identity != allocation.identity or execution_digest(unit) != allocation.spec_digest:
                        raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
                    row['state'] = self.driver.driver.routing_state(unit, 55433)
        inventory['revision'] += journal_snapshot.get('revision', 0)
        self._inventory_cache = (rev_key, in_flight_key, time.monotonic() + 0.15, copy.deepcopy(inventory))
        return inventory
    def health(self):
        self.journal.live_snapshot()
        return self._host_status()
    def reconciliation_view(self):
        return dict(host=asdict(self.journal.host),session_id=self.session_id,**self.inventory(use_cache=False))

    # ------------------------------------------------------- cell-only RPCs
    def hibernate_internal_locked(self, allocation_id):
        """Stop postmaster and park in S3 (`HIBERNATED`), preserving local PGDATA/LFC and net_key.

        Caller MUST already hold `self.endpoint_lock(allocation_id)` (and `self.membership_lock`
        when running without unified `state_store`).
        """
        record=self.journal.inspect(allocation_id)
        if record is None: raise ProtocolError('ALLOCATION_NOT_OBSERVED',404)
        if record['state']=='HIBERNATED': return record
        if record['state']!='STARTING': raise ProtocolError('ALLOCATION_NOT_STARTING')
        identity=ComputeIdentity(**record['identity'])
        descriptor=self.catalog.get(allocation_id)
        unit=self.unit(descriptor)
        if unit.identity!=identity: raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
        from .systemd_driver import DriverError as _DriverError
        try:
            proof=self.driver.driver.stop(unit)
        except _DriverError:
            raise ProtocolError('HIBERNATE_FAILED',409) from None
        work_dir=Path(unit.working_directory)
        for stale in (*(work_dir/'socket').glob('.s.PGSQL.*'), work_dir/'pgdata'/'postmaster.pid'):
            try:
                if stale.exists() and not stale.is_symlink(): stale.unlink()
            except OSError: pass
        self._invalidate_inventory_cache()
        return self.journal.park(identity,proof['evidence_digest'],'HIBERNATED')

    def hibernate(self,allocation_id,body,peer_check):
        """POST /v1/endpoints/{id}/hibernate: stop the postmaster (S3), keep the local disk."""
        lock_ctx = _NullLock() if getattr(self, 'state_store', None) is not None else self.membership_lock
        with self.endpoint_lock(allocation_id), lock_ctx:
            peer_check()
            try:
                request=json.loads(body,object_pairs_hook=_object)
            except ValueError: raise ProtocolError('INVALID_HIBERNATE',400) from None
            if not isinstance(request,dict) or set(request)!={'api_version','command_id','issued_at_ms','expires_at_ms'}:
                raise ProtocolError('INVALID_HIBERNATE',400)
            if type(request['api_version']) is not int or request['api_version']!=1:
                raise ProtocolError('INVALID_HIBERNATE',400)
            identifier(request['command_id'])
            issued,expires=request['issued_at_ms'],request['expires_at_ms']
            if type(issued) is not int or type(expires) is not int or not 0<expires-issued<=60000:
                raise ProtocolError('INVALID_HIBERNATE',400)
            now=self.gate.now_ms()
            if type(now) is not int or issued>now+5000 or expires<=now:
                raise ProtocolError('COMMAND_EXPIRED_OR_FUTURE')
            return self.hibernate_internal_locked(allocation_id)

    def park_s2(self, allocation_id, body, peer_check):
        """POST /v1/endpoints/{id}/park-s2: enter S2 (`RESIDENT_IDLE`: RAM warm, door open, cpu.weight=1, memory.low=0)."""
        if self.driver_name != 'cgroup':
            raise ProtocolError('CELL_DRIVER_UNSUPPORTED', 409)
        store = getattr(self, 'state_store', None)
        with self.endpoint_lock(allocation_id):
            peer_check()
            self._check_envelope(body)
            record = self.journal.inspect(allocation_id)
            if record is None:
                raise ProtocolError('ALLOCATION_NOT_OBSERVED', 404)
            if record['state'] != 'STARTING':
                raise ProtocolError('ALLOCATION_NOT_STARTING', 409)
            descriptor = self.catalog.get(allocation_id)
            unit = self.unit(descriptor)
            if unit.identity != ComputeIdentity(**record['identity']):
                raise ProtocolError('EXECUTION_CATALOG_MISMATCH', 409)
            if not self.driver.driver.apply_s2_idle_limits(unit):
                raise ProtocolError('ENDPOINT_NOT_RESIDENT', 409)
            now_ms = self.gate.now_ms()
            s2_mgr = getattr(self, 's2_lifecycle', None)
            if store is not None:
                prev_state = store.slot_state(allocation_id)
                if prev_state == 'ACTIVE':
                    store.slot_transition_s2(allocation_id, now_ms)
                    if s2_mgr is not None:
                        with s2_mgr._lock:
                            s2_mgr.demotions_total += 1
            if s2_mgr is not None:
                s2_mgr.record_s2_entry(allocation_id, unit)
            return dict(
                api_version=1,
                allocation_id=allocation_id,
                tier='S2',
                slot_state='RESIDENT_IDLE',
                cpu_weight=1,
                memory_low_bytes=0,
            )

    def unpark_s2(self, allocation_id, body, peer_check):
        """POST /v1/endpoints/{id}/unpark-s2: restore S1 (`ACTIVE`: plan cpu.weight & memory.low)."""
        if self.driver_name != 'cgroup':
            raise ProtocolError('CELL_DRIVER_UNSUPPORTED', 409)
        store = getattr(self, 'state_store', None)
        with self.endpoint_lock(allocation_id):
            peer_check()
            self._check_envelope(body)
            record = self.journal.inspect(allocation_id)
            if record is None:
                raise ProtocolError('ALLOCATION_NOT_OBSERVED', 404)
            if record['state'] != 'STARTING':
                raise ProtocolError('ALLOCATION_NOT_STARTING', 409)
            descriptor = self.catalog.get(allocation_id)
            unit = self.unit(descriptor)
            if unit.identity != ComputeIdentity(**record['identity']):
                raise ProtocolError('EXECUTION_CATALOG_MISMATCH', 409)
            if not self.driver.driver.restore_s1_active_limits(unit):
                raise ProtocolError('ENDPOINT_NOT_RESIDENT', 409)
            now_ms = self.gate.now_ms()
            if store is not None:
                prev_state = store.slot_state(allocation_id)
                if prev_state == 'RESIDENT_IDLE':
                    store.slot_promote_s1(allocation_id, now_ms)
                    s2_mgr = getattr(self, 's2_lifecycle', None)
                    if s2_mgr is not None:
                        with s2_mgr._lock:
                            s2_mgr.promotions_total += 1
                else:
                    store.slot_touch_active(allocation_id, now_ms, force=True)
            return dict(
                api_version=1,
                allocation_id=allocation_id,
                tier='S1',
                slot_state='ACTIVE',
                cpu_weight=unit.limits.cpu_weight,
                memory_low_bytes=unit.limits.memory_min_bytes,
            )

    def reconfigure(self,allocation_id,body,peer_check):
        """POST /v1/endpoints/{id}/reconfigure: apply an allowed SIGHUP parameter."""
        from .resources import absolute_path
        with self.endpoint_lock(allocation_id):
            peer_check()
            try:
                request=json.loads(body,object_pairs_hook=_object)
                if not isinstance(request,dict) or set(request)!={'api_version','command_id','issued_at_ms','expires_at_ms','settings'}:
                    raise ValueError()
                if type(request['api_version']) is not int or request['api_version']!=1: raise ValueError()
                identifier(request['command_id'])
                issued,expires=request['issued_at_ms'],request['expires_at_ms']
                if type(issued) is not int or type(expires) is not int or not 0<expires-issued<=60000: raise ValueError()
                settings=request['settings']
                if not isinstance(settings,dict) or not 1<=len(settings)<=32: raise ValueError()
                for name,value in settings.items():
                    from .neon import SIGHUP_SETTINGS
                    if name not in SIGHUP_SETTINGS: raise ValueError()
                    if not isinstance(value,str) or not 1<=len(value)<=256 or '\n' in value or '\x00' in value:
                        raise ValueError()
            except (ValueError,KeyError,TypeError):
                raise ProtocolError('INVALID_RECONFIGURE',400) from None
            now=self.gate.now_ms()
            if type(now) is not int or request['issued_at_ms']>now+5000 or request['expires_at_ms']<=now:
                raise ProtocolError('COMMAND_EXPIRED_OR_FUTURE')
            record=self.journal.inspect(allocation_id)
            if record is None: raise ProtocolError('ALLOCATION_NOT_OBSERVED',404)
            if record['state']!='STARTING': raise ProtocolError('ALLOCATION_NOT_STARTING')
            descriptor=self.catalog.get(allocation_id)
            launch=self.launch(descriptor)
            config_path=absolute_path(launch.config_path)
            config=json.loads(Path(config_path).read_text())
            spec=config['spec']
            applied={}
            for name,value in settings.items():
                known=[s for s in spec['cluster']['settings'] if s['name']==name]
                if known:
                    known[0]['value']=value
                else:
                    spec['cluster']['settings'].append(dict(name=name,value=value,vartype='string'))
                applied[name]=value
            atomic_private_json(config_path,config,launch.uid)
            pgdata=Path(launch.work_directory)/'pgdata'
            if pgdata.is_dir():
                auto_conf=pgdata/'postgresql.auto.conf'
                existing_lines=[]
                if auto_conf.is_file():
                    existing_lines=[ln for ln in auto_conf.read_text().splitlines()
                                    if not any(ln.lstrip().startswith(k+' =') or ln.lstrip().startswith(k+'=') for k in applied)]
                for name,value in applied.items():
                    escaped=value.replace("'","''")
                    existing_lines.append(f"{name} = '{escaped}'")
                tmp_conf=pgdata/'.postgresql.auto.conf.tmp'
                tmp_conf.write_text('\n'.join(existing_lines)+'\n')
                os.chown(tmp_conf,launch.uid,launch.gid)
                os.chmod(tmp_conf,0o600)
                os.replace(tmp_conf,auto_conf)
            self.signal_slot(descriptor['slot'],'HUP')
            return dict(api_version=1,allocation_id=allocation_id,applied=applied,signalled=True)

    def signal_slot(self,slot,signal_name):
        """Deliver one signal to the endpoint's postmaster inside its namespace."""
        for pid in self.slot_postmaster_pids(slot):
            try: os.kill(pid,{'HUP':1,'TERM':15}[signal_name])
            except (ProcessLookupError,KeyError): pass
        return True

    def slot_postmaster_pids(self,slot):
        try:
            descriptors = self.catalog.live_descriptors()['descriptors']
        except Exception:
            return []
        pids=[]
        for descriptor in descriptors.values():
            if descriptor['slot'] != slot:
                continue
            unit=self.unit(descriptor)
            try:
                pids.extend(self.driver.driver.postmaster_pids(unit))
            except Exception:
                continue
        return pids

    def cell_resources(self):
        """GET /v1/cell/resources: the answer to `kubectl exec isComputeInUse`."""
        store = getattr(self, 'state_store', None)
        if store is not None:
            cat_live=self.catalog.live_descriptors()
        else:
            with self.membership_lock:
                cat_live=self.catalog.live_descriptors()
        tier_map = {'ACTIVE': 'S1', 'RESIDENT_IDLE': 'S2', 'HIBERNATED': 'S3', 'SUSPENDED': 'S4'}
        endpoints=[]
        for row in cat_live['allocations']:
            alloc_id=row['identity']['allocation_id']
            descriptor=cat_live['descriptors'][alloc_id]
            unit=self.unit(descriptor)
            slot_state=store.slot_state(alloc_id) if store is not None else None
            entry=dict(endpoint=alloc_id,slot=descriptor['slot'],
                       state=row['state'],slot_state=slot_state,
                       tier=tier_map.get(slot_state or ''),
                       pg_port=descriptor['pg_port'])
            try:
                entry['observed']=self.driver.driver.resources(unit)
            except Exception:
                entry['observed']=dict(resident=False)
            endpoints.append(entry)
        tiers = self._tier_metrics_snapshot()
        if self.sampler is not None:
            snapshot=self.sampler.snapshot()
            for entry in endpoints:
                sample=snapshot['endpoints'].get(entry['endpoint'])
                if sample: entry['sample']=sample
            return dict(api_version=1,observed_at_ms=snapshot['observed_at_ms'],
                        cell=snapshot['cell'],tiers=tiers,endpoints=endpoints)
        return dict(api_version=1,observed_at_ms=int(time.time()*1000),
                    cell=dict(endpoints=len(endpoints)),tiers=tiers,endpoints=endpoints)
    def launch(self,descriptor):
        allocation=descriptor['allocation']
        identity=ComputeIdentity(**allocation['identity'])
        slot=descriptor['slot']
        net_key=descriptor.get('net_key')
        root=self.manifest['work_root']+'/'+str(slot)
        guaranteed=self.journal.host.compute_class=='guaranteed'
        limits=ResourceLimits(1000,2*1024**3 if guaranteed else 640*1024**2,2*1024**3,512,
                              2*1024**3 if guaranteed else 0,
                              (self.manifest['compute_cpus'][slot],) if guaranteed else tuple(self.manifest['compute_cpus']))
        plan_cu=descriptor.get('plan_cu')
        if self.driver_name=='cgroup' and plan_cu:
            limits=cell_limits(plan_cu,descriptor.get('max_connections',6))
        artifacts=self.runtime_path(descriptor.get('runtime_digest'))
        launch=NeonLaunch(identity,self.manifest['uid_base']+slot,self.manifest['uid_base']+slot,
                          artifacts,root+'/work',root+'/config.json',
                          55433,55434,55435,55436,limits,self.sandbox.names(identity,slot,net_key=net_key)[-1],
                          postgres_binary=self.manifest.get('postgres_binary','') or '',
                          direct_postgres=self.pg_launch=='postgres',
                          server_settings=self._server_settings(descriptor))
        unit=self.sandbox.unit(launch,slot,self.manifest['runtime_rootfs'],
                               private_work_mount=descriptor.get('work_mount_version')==1,
                               private_audit_mounts=descriptor.get('audit_mount_version')==1,
                               runtime_bundle=(artifacts if artifacts!=self.manifest['runtime_artifacts'] else ''),
                               net_key=net_key)
        if descriptor.get('services_version')==1:
            unit=replace(unit,argv=('/usr/bin/python3','-I','/opt/lakeon/compute-agent/lakeon_compute_agent/private_launch.py',
                                    root+'/services.json')+unit.argv)
        return replace(launch,execution_unit=unit,
                       routing_host=descriptor['pg_host'],routing_port=descriptor['pg_port'])
    def unit(self,descriptor):
        return self.launch(descriptor).unit_spec()
    def resolve(self,execution_ref,allocation):
        descriptor=self.catalog.get(allocation.identity.allocation_id)
        if descriptor['execution_ref']!=execution_ref or descriptor['allocation']!=asdict(allocation):
            raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
        return self.unit(descriptor)
    def cancel_unprepared(self, allocation_id, body, peer_check):
        from .protocol import AgentCommand
        with self.endpoint_lock(allocation_id), self.membership_lock:
            try:
                request=json.loads(body,object_pairs_hook=_object)
                if set(request)!={'api_version','command_id','issued_at_ms','expires_at_ms','allocation'} or type(request['api_version']) is not int or request['api_version']!=1:
                    raise ValueError()
                identifier(request['command_id'])
                raw=request['allocation']
                allocation=AllocationSpec(identity=ComputeIdentity(**raw['identity']),spec_digest='0'*64,
                        **{k:v for k,v in raw.items() if k!='identity'})
                if allocation.identity.allocation_id!=allocation_id: raise ValueError()
                issued,expires=request['issued_at_ms'],request['expires_at_ms']
                if type(issued) is not int or type(expires) is not int or not 0<expires-issued<=60000: raise ValueError()
                command=AgentCommand(request['command_id'],'STOP','0'*64,issued,expires,allocation)
            except (KeyError,TypeError,ValueError):
                raise ProtocolError('INVALID_CANCELLATION',400) from None
            def authorize():
                peer_check()
                self.gate.check(command)
            authorize()
            try:
                self.catalog.get(allocation_id)
            except ProtocolError as error:
                if error.code!='ALLOCATION_NOT_PREPARED': raise
                self._inventory(use_cache=False)
                if self.journal.inspect(allocation_id) is not None: raise ProtocolError('JOURNAL_IDENTITY_CONFLICT')
            receipt=self.catalog.cancel_missing(raw,authorize)
            self._invalidate_inventory_cache()
            authorize()
            return dict(api_version=1,status='PREPARED' if receipt is None else 'CANCELLED',receipt=receipt)

    def prepare(self,allocation_id,body,peer_check):
        with self.endpoint_lock(allocation_id):
            if self.draining: raise ProtocolError('CELL_DRAINING',409)
            return self._prepare(allocation_id,body,peer_check)
    def _prepare(self,allocation_id,body,peer_check):
        try:
            request=json.loads(body,object_pairs_hook=_object)
            if set(request)!={'api_version','command_id','issued_at_ms','expires_at_ms','allocation','compute_config'} or type(request['api_version']) is not int or request['api_version']!=1:
                raise ValueError()
            identifier(request['command_id'])
            runtime_digest=request['compute_config'].get('runtime_digest')
            if runtime_digest is not None:
                from .model import digest as _digest
                _digest(runtime_digest)
                if runtime_digest not in (self.manifest.get('runtimes') or {}):
                    raise ValueError('unknown runtime bundle')
            services=request['compute_config'].get('runtime_services')
            if 'runtime_services' in request['compute_config']:
                from .private_launch import service_environment
                service_environment(services)
                spec=request['compute_config'].get('spec',{})
                if bool(services['exporter'])!=bool(spec.get('lakeon_index_export')):
                    raise ValueError()
            raw=request['allocation']
            if 'spec_digest' in raw: raise ValueError()
            allocation=AllocationSpec(identity=ComputeIdentity(**raw['identity']),spec_digest='0'*64,
                **{k:v for k,v in raw.items() if k!='identity'})
            if allocation.identity.allocation_id!=allocation_id: raise ValueError()
            from .protocol import AgentCommand
            command=AgentCommand(request['command_id'],'START','0'*64,request['issued_at_ms'],request['expires_at_ms'],allocation)
            if any(type(request[k]) is not int for k in ('issued_at_ms','expires_at_ms')) or not 0<request['expires_at_ms']-request['issued_at_ms']<=60000:
                raise ValueError()
        except (ValueError,KeyError,TypeError): raise ProtocolError('INVALID_PREPARE',400) from None
        def authorize():
            peer_check()
            self.gate.check(command)
            if not self.pressure_safe(): raise ProtocolError('HOST_PRESSURE_UNSAFE')
        authorize()
        request_hash=hashlib.sha256(canonical(dict(allocation=raw,compute_config=request['compute_config'])).encode()).hexdigest()
        def build(slot):
            descriptor=dict(api_version=1,allocation=asdict(allocation),slot=slot,work_mount_version=1,
                            pg_host=self.manifest.get('advertise_address') or self.manifest['private_address'],
                            pg_port=self.manifest['pg_port_base']+slot,
                            config_digest=hashlib.sha256(canonical(request['compute_config']).encode()).hexdigest())
            if runtime_digest: descriptor['runtime_digest']=runtime_digest
            plan=request['compute_config'].get('plan_cu')
            if plan is not None:
                connections=request['compute_config'].get('max_connections',64)
                cell_limits(plan,connections)
                descriptor['plan_cu']=plan
                descriptor['max_connections']=connections
            settings=request['compute_config'].get('server_settings')
            if settings:
                descriptor['server_settings']=settings
            if services is not None:
                descriptor['services_version']=1
                if spec.get('audit_log_level') in ('Metadata','Hipaa','Extended','Full'):
                    descriptor['audit_mount_version']=1
            unit=self.unit(descriptor)
            descriptor['execution_ref']=execution_digest(unit)
            descriptor['allocation']['spec_digest']=descriptor['execution_ref']
            return descriptor
        store = getattr(self, 'state_store', None)
        prep_ns = None
        if store is not None:
            descriptor = self.catalog.reserve(
                allocation_id,
                request_hash,
                self.journal.host.max_slots,
                build,
                target_ns_fn=lambda s, d: self.sandbox.names(allocation.identity, s, net_key=d.get('net_key'))[0],
            )
            self._invalidate_inventory_cache()
        else:
            with self.membership_lock:
                record = self.journal.inspect(allocation_id)
                if record and record['state'] in ('REVOKED', 'STOPPED'):
                    raise ProtocolError('ALLOCATION_REVOKED')
                held = {self.catalog.get(r['identity']['allocation_id'])['slot']
                        for r in self.journal.live_snapshot()['allocations'] if r['state'] == 'REVOKED'}
                if self.provisional_pool is not None:
                    held |= self.provisional_pool.active_slots()
                descriptor=self.catalog.reserve(allocation_id,request_hash,self.journal.host.max_slots,build,held)
                self._invalidate_inventory_cache()
                if descriptor['state'] != 'PREPARED':
                    prep_ns = self.sandbox.names(allocation.identity, descriptor['slot'], net_key=descriptor.get('net_key'))[0]
                    self._in_flight_namespaces.add(prep_ns)
        try:
            authorize()
            if descriptor['state']=='PREPARED':
                if self.pg_launch=='postgres':
                    self._init_pgdata(self.launch(descriptor))
                return descriptor
            launch=self.launch(descriptor)
            original=AllocationSpec(identity=allocation.identity,**{k:v for k,v in raw.items() if k!='identity'},
                                    spec_digest=execution_digest(launch.unit_spec()))
            config=configure({k:v for k,v in request['compute_config'].items() if k!='runtime_services'},original,launch)
            parent=Path(launch.work_directory).parent
            parent.mkdir(mode=0o700,exist_ok=True)
            os.chmod(parent,0o711)
            work=Path(launch.work_directory)
            work.mkdir(mode=0o700,exist_ok=True)
            os.chown(work,launch.uid,launch.gid)
            socket_path=work/'socket'
            socket_path.mkdir(mode=0o700,exist_ok=True)
            os.chown(socket_path,launch.uid,launch.gid)
            if services is not None: atomic_private_json(parent/'services.json',services,launch.uid)
            atomic_private_json(launch.config_path,config,launch.uid)
            for name,line in (('passwd',f'compute:x:{launch.uid}:{launch.gid}:Compute:/nonexistent:/usr/sbin/nologin\n'),
                              ('group',f'compute:x:{launch.gid}:\n'),
                              ('resolv.conf',''.join('nameserver '+server+'\n' for server in self.manifest['dns_servers'])+'options timeout:1 attempts:2\n')):
                destination=parent/name
                fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o644)
                with os.fdopen(fd,'w') as stream:
                    os.fchmod(stream.fileno(),0o444)
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
            Catalog.sync(parent)
            authorize()
            if self.pg_launch=='postgres':
                self._init_pgdata(launch)
            authorize()
            self.sandbox.prepare(launch.identity,descriptor['slot'],descriptor['pg_port'],net_key=descriptor.get('net_key'))
            if store is not None:
                authorize()
                self.catalog.transition(allocation_id,'PREPARED')
                self._invalidate_inventory_cache()
                return self.catalog.get(allocation_id)
            with self.membership_lock:
                authorize()
                self.catalog.transition(allocation_id,'PREPARED')
                self._invalidate_inventory_cache()
                return self.catalog.get(allocation_id)
        finally:
            if prep_ns is not None:
                with self.membership_lock:
                    self._in_flight_namespaces.discard(prep_ns)

    def _init_pgdata(self,launch):
        """Create the endpoint's PGDATA once, as the endpoint's own UID."""
        pgdata=Path(launch.work_directory)/'pgdata'
        if pgdata.exists():
            return self._write_hba(pgdata,launch.uid)
        initdb=Path(launch.artifacts_directory)/'v17/bin/initdb'
        if not initdb.is_file():
            raise ProtocolError('PG_RUNTIME_INCOMPLETE',500)
        libraries=launch.artifacts_directory+'/lib:'+launch.artifacts_directory+'/v17/lib'
        try:
            result=subprocess.run([str(initdb),'-D',str(pgdata),'--no-sync','-U','cloud_admin',
                                   '--auth=trust','--encoding=UTF8'],
                                  capture_output=True,text=True,timeout=180,
                                  user=launch.uid,group=launch.gid,extra_groups=[],
                                  env={'PATH':'/usr/bin:/bin','LD_LIBRARY_PATH':libraries,
                                       'LANG':'C','HOME':'/nonexistent'},
                                  preexec_fn=no_new_privileges)
        except (OSError,subprocess.TimeoutExpired):
            raise ProtocolError('PG_INITDB_FAILED',500) from None
        if result.returncode:
            raise ProtocolError('PG_INITDB_FAILED',500)
        self._write_hba(pgdata,launch.uid)
        Catalog.sync(pgdata.parent)
        return True

    def _write_hba(self,pgdata,uid):
        """Admit exactly the sources the cell's nftables allowlist admits."""
        path=Path(pgdata)/'pg_hba.conf'
        if not path.is_file():
            return False
        try:
            existing=path.read_text()
        except OSError:
            return False
        wanted=['host all all '+source+' trust' for source in self.manifest['pg_sources']]
        missing=[line for line in wanted if line not in existing.splitlines()]
        if not missing:
            return False
        if type(uid) is not int or uid < 1:
            raise ProtocolError('PG_IDENTITY_INVALID',500)
        with open(path,'a') as stream:
            stream.write('\n# shared cell: sources admitted through the door\n')
            for line in missing:
                stream.write(line+'\n')
        try:
            os.chown(path,uid,uid)
            import pwd
            account=pwd.getpwuid(uid)
            if (account.pw_uid,account.pw_gid)!=(uid,uid):
                os.chown(path,account.pw_uid,account.pw_gid)
        except (KeyError,OSError):
            pass
        return True

    def readiness(self,allocation):
        descriptor=self.catalog.get(allocation.identity.allocation_id)
        launch=self.launch(descriptor)
        from .readiness import transport
        query,kind=transport(launch,READINESS_SQL,prefer=self.manifest.get('readiness_transport'))
        self.readiness_transport=kind
        return launch,query

    # ------------------------------------------------ G0.14 zero-downtime APIs
    def drain(self,body,peer_check):
        """POST /v1/cell/drain: refuse new wakes and let in-flight work finish."""
        with self.membership_lock:
            peer_check()
            self._check_envelope(body)
            self.draining=True
        if self.provisional_pool is not None:
            self.provisional_pool.evict_all('draining')
        return self._drain_report()

    def drain_status(self):
        """GET /v1/cell/drain/status: the numbers a preStop hook polls."""
        return self._drain_report()

    def _drain_report(self):
        active,unknown=self.active_txn_count()
        resident=self.resident_endpoints()
        return dict(api_version=1,session_id=self.session_id,draining=self.draining,
                    active_txn_count=active,resident_count=len(resident),
                    unknown_endpoints=unknown)

    def _check_envelope(self,body):
        """Validate a command envelope shared by drain/reload."""
        try:
            request=json.loads(body,object_pairs_hook=_object)
            if not isinstance(request,dict) or set(request)!={'api_version','command_id','issued_at_ms','expires_at_ms'}:
                raise ValueError()
            if type(request['api_version']) is not int or request['api_version']!=1: raise ValueError()
            identifier(request['command_id'])
            issued,expires=request['issued_at_ms'],request['expires_at_ms']
            if type(issued) is not int or type(expires) is not int or not 0<expires-issued<=60000: raise ValueError()
        except (ValueError,KeyError,TypeError):
            raise ProtocolError('INVALID_CELL_COMMAND',400) from None
        now=self.gate.now_ms()
        if type(now) is not int or request['issued_at_ms']>now+5000 or request['expires_at_ms']<=now:
            raise ProtocolError('COMMAND_EXPIRED_OR_FUTURE')
        return request

    def resident_endpoints(self):
        """Endpoints whose cgroup subtree currently holds a process tree."""
        if getattr(self, 'state_store', None) is not None:
            descriptors=self.catalog.live_descriptors()['descriptors']
        else:
            with self.membership_lock:
                descriptors=self.catalog.live_descriptors()['descriptors']
        result=[]
        for key, descriptor in descriptors.items():
            try:
                observed=self.driver.driver.resources(self.unit(descriptor))
            except Exception:
                continue
            if observed.get('resident'): result.append(key)
        return result

    def active_txn_count(self):
        """Backends mid-transaction across the cell, from the live postmasters."""
        from .neon import ACTIVITY_SQL
        from .readiness import transport
        if getattr(self, 'state_store', None) is not None:
            descriptors=self.catalog.live_descriptors()['descriptors']
        else:
            with self.membership_lock:
                descriptors=self.catalog.live_descriptors()['descriptors']
        total=0; unknown=0
        for key, descriptor in descriptors.items():
            record=self.journal.inspect(key)
            if not record or record['state']!='STARTING':
                continue
            try:
                launch=self.launch(descriptor)
                query,kind=transport(launch,{ACTIVITY_SQL},
                                     prefer=self.manifest.get('readiness_transport'))
                observation=query(ACTIVITY_SQL,2)
            except Exception:
                unknown+=1
                continue
            if isinstance(observation,dict):
                total+=int(observation.get('active') or 0)
                total+=int(observation.get('idle_in_transaction') or 0)
        return total,unknown

    def reload(self,body,peer_check):
        """POST /v1/cell/reload: hot re-exec the agent, keep every postmaster."""
        peer_check()
        self._check_envelope(body)
        if not self.manifest_path:
            raise ProtocolError('RELOAD_UNAVAILABLE',409)
        threading.Timer(0.25,self._exec_self).start()
        return dict(api_version=1,reloading=True,session_id=self.session_id,
                    endpoints_preserved=len(self.resident_endpoints()))

    def _exec_self(self):
        if getattr(self, 's2_lifecycle', None) is not None:
            try:
                self.s2_lifecycle.stop()
            except Exception:
                pass
        if getattr(self, 'sampler', None) is not None:
            try:
                self.sampler.stop()
            except Exception:
                pass
        if self.provisional_pool is not None:
            try:
                self.provisional_pool.stop()
            except Exception:
                pass
        if getattr(self, 'state_store', None) is not None:
            try:
                self.state_store.close()
            except Exception:
                pass
        argv=[sys.executable,'-m','lakeon_compute_agent','serve','--manifest',self.manifest_path]
        try:
            os.execv(sys.executable,argv)
        except OSError:
            pass

    def cell_summary(self):
        """Fixed-size cell health view: safe to poll without leaking endpoint data."""
        if self.sampler is None:
            return dict(driver=self.driver_name,endpoints=None)
        snapshot=self.sampler.snapshot()
        return dict(driver=self.driver_name,observed_at_ms=snapshot['observed_at_ms'],
                    endpoints=snapshot['cell'].get('endpoints'),
                    resident=snapshot['cell'].get('resident'),
                    n_active_queries=snapshot['cell'].get('n_active_queries'))

    def cell_status(self):
        """GET /v1/cell/status: operator view of cell session, runtimes, tiers, and drain state."""
        from .readiness import driver_module
        class_conns = DEFAULT_CLASS_CONNECTIONS.get(self.manifest.get('cell_class'), 64)
        max_conns = int(self.manifest.get('max_agent_connections', class_conns))
        rmod = driver_module()
        default_transport = (
            'psql' if self.manifest.get('readiness_transport') == 'psql' or rmod is None
            else 'libpq:' + (getattr(rmod, '__name__', '') or 'unknown')
        )
        result=dict(api_version=1,host=asdict(self.journal.host),session_id=self.session_id,
                    driver=self.driver_name,pg_launch=self.pg_launch,draining=self.draining,
                    readiness_transport=getattr(self,'readiness_transport',None) or default_transport,
                    max_agent_connections=max_conns,
                    trash_pending=self.work_reaper.pending_count(),
                    runtimes=sorted((self.manifest.get('runtimes') or {}).keys()),
                    resident_count=len(self.resident_endpoints()))
        tiers=self._tier_metrics_snapshot()
        if tiers:
            result['tiers']=tiers
        if self.provisional_pool is not None:
            result['provisional']=self.provisional_pool.summary()
        return result

    def resume_fast(self, allocation_id, body, peer_check):
        """POST /v1/allocations/{id}/resume-fast: wake an S3 (`HIBERNATED`) local-disk endpoint in 1 RPC.

        Reuses preserved local `PGDATA` + `LFC` (`file.cache`) and pre-provisioned `net_key`
        without a Pageserver `basebackup`, enables `skip_pg_catalog_updates = true` on existing
        `PGDATA` to avoid redundant catalog DDL contention, applies temporary 1cu startup boost
        for fractional plans, and polls `READINESS_SQL` locally over the Unix-socket `libpq`
        transport before returning verified PG readiness.
        """
        from .neon import verify_observation
        from .protocol import AgentCommand
        from .readiness import transport
        if self.draining:
            raise ProtocolError('CELL_DRAINING', 409)
        try:
            request = json.loads(body, object_pairs_hook=_object)
            allowed_keys = {'api_version', 'command_id', 'issued_at_ms', 'expires_at_ms', 'allocation', 'timeout_ms'}
            required_keys = {'api_version', 'command_id', 'issued_at_ms', 'expires_at_ms', 'allocation'}
            if (not isinstance(request, dict) or not required_keys <= set(request) <= allowed_keys
                    or type(request['api_version']) is not int or request['api_version'] != 1):
                raise ValueError()
            identifier(request['command_id'])
            timeout_ms = int(request.get('timeout_ms', 15000))
            if not 1000 <= timeout_ms <= 60000:
                raise ValueError()
            issued, expires = request['issued_at_ms'], request['expires_at_ms']
            if any(type(v) is not int for v in (issued, expires)) or not 0 < expires - issued <= 60000:
                raise ValueError()
            raw = request['allocation']
            if not isinstance(raw, dict) or 'spec_digest' in raw:
                raise ValueError()
            req_ident = ComputeIdentity(**raw['identity'])
            if req_ident.allocation_id != allocation_id:
                raise ValueError()
            # Validate allocation field shapes via AllocationSpec constructor.
            _ = AllocationSpec(identity=req_ident, spec_digest='0' * 64,
                               **{k: v for k, v in raw.items() if k != 'identity'})
        except (ValueError, KeyError, TypeError):
            raise ProtocolError('INVALID_RESUME_FAST', 400) from None

        with self.endpoint_lock(allocation_id):
            peer_check()
            descriptor = self.catalog.get(allocation_id)
            if descriptor['state'] != 'PREPARED':
                raise ProtocolError('ALLOCATION_PREPARATION_INCOMPLETE', 409)
            saved_alloc = {k: v for k, v in descriptor['allocation'].items() if k != 'spec_digest'}
            if saved_alloc != raw:
                raise ProtocolError('EXECUTION_CATALOG_MISMATCH', 409)
            full_allocation = AllocationSpec(
                identity=req_ident,
                spec_digest=descriptor['execution_ref'],
                **{k: v for k, v in raw.items() if k != 'identity'},
            )
            command = AgentCommand(
                request['command_id'], 'START', descriptor['execution_ref'],
                issued, expires, full_allocation,
            )

            def authorize():
                peer_check()
                self.gate.check(command)
                if not self.pressure_safe():
                    raise ProtocolError('HOST_PRESSURE_UNSAFE', 409)

            authorize()
            existing = self.journal.inspect(allocation_id)
            if existing is None:
                raise ProtocolError('ALLOCATION_NOT_OBSERVED', 404)
            if existing['state'] in ('REVOKED', 'STOPPED'):
                raise ProtocolError('ALLOCATION_REVOKED', 409)
            if existing['state'] not in ('HIBERNATED', 'STARTING'):
                raise ProtocolError('ALLOCATION_NOT_HIBERNATED', 409)

            launch = self.launch(descriptor)
            target_unit = launch.unit_spec()
            if target_unit.identity != req_ident or execution_digest(target_unit) != full_allocation.spec_digest:
                raise ProtocolError('EXECUTION_CATALOG_MISMATCH', 409)

            t_start = time.monotonic()
            deadline = t_start + (timeout_ms / 1000.0)

            # Ensure preserved local PGDATA skips redundant compute_ctl catalog DDL (~206 ms saving).
            skip_catalog_applied = False
            if self.pg_launch == 'compute_ctl':
                pgdata_dir = Path(launch.work_directory) / 'pgdata'
                cfg_path = Path(launch.config_path)
                if (pgdata_dir / 'PG_VERSION').is_file() and cfg_path.is_file():
                    try:
                        cfg_obj = json.loads(cfg_path.read_text())
                        if isinstance(cfg_obj.get('spec'), dict):
                            if not cfg_obj['spec'].get('skip_pg_catalog_updates'):
                                cfg_obj['spec']['skip_pg_catalog_updates'] = True
                                atomic_private_json(cfg_path, cfg_obj, launch.uid, sync_dir=False)
                            skip_catalog_applied = True
                    except (OSError, ValueError):
                        pass

            self.sandbox.ensure_namespace(
                target_unit.identity, descriptor['slot'], descriptor['pg_port'],
                net_key=descriptor.get('net_key'),
            )
            if self.driver.driver.inspect(target_unit) is None:
                work_dir = Path(target_unit.working_directory)
                for stale in (*(work_dir / 'socket').glob('.s.PGSQL.*'), work_dir / 'pgdata' / 'postmaster.pid'):
                    try:
                        if stale.exists() and not stale.is_symlink():
                            stale.unlink()
                    except OSError:
                        pass

            record = self.journal.claim(full_allocation, runtime_digest=descriptor.get('runtime_digest'))
            self._invalidate_inventory_cache()

            boost_limits = cell_limits('1', descriptor.get('max_connections', 64)) if self.driver_name == 'cgroup' else None
            startup_boosted = (
                self.driver_name == 'cgroup'
                and boost_limits is not None
                and not target_unit.limits.allowed_cpus
                and (
                    target_unit.limits.cpu_max_millis < boost_limits.cpu_max_millis
                    or target_unit.limits.memory_high_bytes < boost_limits.memory_high_bytes
                )
            )
            if startup_boosted:
                startup_limits = ResourceLimits(
                    cpu_max_millis=max(target_unit.limits.cpu_max_millis, boost_limits.cpu_max_millis),
                    memory_high_bytes=max(target_unit.limits.memory_high_bytes, boost_limits.memory_high_bytes),
                    memory_max_bytes=max(target_unit.limits.memory_max_bytes, boost_limits.memory_max_bytes),
                    tasks_max=max(target_unit.limits.tasks_max, boost_limits.tasks_max),
                    memory_min_bytes=max(target_unit.limits.memory_min_bytes, boost_limits.memory_min_bytes),
                    allowed_cpus=target_unit.limits.allowed_cpus,
                    cpu_weight=max(target_unit.limits.cpu_weight or 0, boost_limits.cpu_weight or 0) or None,
                )
                active_unit = replace(target_unit, limits=startup_limits)
            else:
                active_unit = target_unit

            t_spawn0 = time.monotonic()
            self.driver.driver.start(active_unit, authorize)
            spawn_ms = round((time.monotonic() - t_spawn0) * 1000.0, 2)

            t_ready0 = time.monotonic()
            query, kind = transport(launch, READINESS_SQL, prefer=self.manifest.get('readiness_transport'))
            self.readiness_transport = kind
            # Tight 4-6ms cadence during the 0..250ms local-disk boot window avoids 30-40ms overshoot sleep.
            poll_sleep = 0.004
            probes = 0
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise NeonError('PG_READY_TIMEOUT')
                    if self.driver.driver.inspect(active_unit) is None:
                        raise NeonError('PG_PROCESS_CHANGED')
                    probes += 1
                    try:
                        observation = query(READINESS_SQL, min(remaining, 2.0))
                    except NeonError as error:
                        if error.code != 'PG_NOT_READY':
                            raise
                        elapsed_ready = time.monotonic() - t_ready0
                        cap = 0.006 if elapsed_ready < 0.25 else 0.030
                        time.sleep(min(poll_sleep, max(0.0, deadline - time.monotonic())))
                        poll_sleep = min(cap, poll_sleep * 1.35)
                        continue
                    verify_observation(observation, full_allocation, launch)
                    break
            finally:
                if startup_boosted:
                    try:
                        self.driver.driver.update_limits_phase1(target_unit, target_unit.limits)
                        self.driver.driver.update_limits_phase2(target_unit, target_unit.limits)
                    except Exception:
                        pass

            ready_ms = round((time.monotonic() - t_ready0) * 1000.0, 2)
            authorize()
            resume_ms = int((time.monotonic() - t_start) * 1000)
            return dict(
                api_version=1,
                fast_path=True,
                source='s3_local_disk',
                startup_boosted=startup_boosted,
                skip_pg_catalog_updates=skip_catalog_applied,
                resume_ms=resume_ms,
                spawn_ms=spawn_ms,
                ready_ms=ready_ms,
                probes=probes,
                readiness_transport=kind,
                descriptor={k: v for k, v in descriptor.items() if k != 'audit_mount_version'},
                observation=record,
                pg=dict(
                    tenant_id=full_allocation.neon_tenant_id,
                    timeline_id=full_allocation.neon_timeline_id,
                    mode=full_allocation.mode,
                    pg_host=launch.routing_host or launch.listen_address,
                    pg_port=launch.routing_port or launch.pg_port,
                ),
            )

    def start_fast(self,allocation_id,body,peer_check):
        """POST /v1/allocations/{id}/start-fast: bind a uniform provisional slot in one round trip.

        When the provisional slot has a pre-provisioned `net_key`, `start-fast` reuses its
        existing netns, veth pair, and nftables maps in-place (`rekey_ms = 0`, 0 subprocesses)
        and talks directly to `compute_ctl` `:55434` over root-allowed veth HTTP.
        """
        from .neon import configure_provisional, verify_observation
        from .protocol import AgentCommand
        from .readiness import transport
        if self.draining:
            raise ProtocolError('CELL_DRAINING',409)
        if self.provisional_pool is None or not self.provisional_pool.enabled:
            raise ProtocolError('NO_PROVISIONAL_SLOT',409)
        try:
            request=json.loads(body,object_pairs_hook=_object)
            allowed_keys={'api_version','command_id','issued_at_ms','expires_at_ms','allocation','compute_config','timeout_ms'}
            required_keys={'api_version','command_id','issued_at_ms','expires_at_ms','allocation','compute_config'}
            if not isinstance(request,dict) or not required_keys<=set(request)<=allowed_keys or type(request['api_version']) is not int or request['api_version']!=1:
                raise ValueError()
            identifier(request['command_id'])
            timeout_ms=int(request.get('timeout_ms',10000))
            if not 1000<=timeout_ms<=60000:
                raise ValueError()
            runtime_digest=request['compute_config'].get('runtime_digest')
            if runtime_digest is not None:
                from .model import digest as _digest
                _digest(runtime_digest)
                if runtime_digest not in (self.manifest.get('runtimes') or {}):
                    raise ValueError('unknown runtime bundle')
            services=request['compute_config'].get('runtime_services')
            if 'runtime_services' in request['compute_config']:
                from .private_launch import service_environment
                service_environment(services)
                spec_obj=request['compute_config'].get('spec',{})
                if bool(services['exporter'])!=bool(spec_obj.get('lakeon_index_export')):
                    raise ValueError()
            raw=request['allocation']
            if 'spec_digest' in raw: raise ValueError()
            allocation=AllocationSpec(identity=ComputeIdentity(**raw['identity']),spec_digest='0'*64,
                **{k:v for k,v in raw.items() if k!='identity'})
            if allocation.identity.allocation_id!=allocation_id: raise ValueError()
            command=AgentCommand(request['command_id'],'START','0'*64,request['issued_at_ms'],request['expires_at_ms'],allocation)
            if any(type(request[k]) is not int for k in ('issued_at_ms','expires_at_ms')) or not 0<request['expires_at_ms']-request['issued_at_ms']<=60000:
                raise ValueError()
        except (ValueError,KeyError,TypeError):
            raise ProtocolError('INVALID_START_FAST',400) from None
        store = getattr(self, 'state_store', None)
        with self.endpoint_lock(allocation_id):
            peer_check()
            self.gate.check(command)
            if not self.pressure_safe(): raise ProtocolError('HOST_PRESSURE_UNSAFE')
            if store is not None:
                slot_record=self.provisional_pool.claim(
                    allocation_id,
                    runtime_digest,
                    owner_key=allocation.owner_key,
                    target_ns_fn=lambda s, nk: self.sandbox.names(allocation.identity, s, net_key=nk)[0],
                )
            else:
                existing=self.journal.inspect(allocation_id)
                if existing is not None:
                    if existing['state'] in ('REVOKED','STOPPED'):
                        raise ProtocolError('ALLOCATION_REVOKED',409)
                    raise ProtocolError('NO_PROVISIONAL_SLOT',409)
                slot_record=self.provisional_pool.claim(allocation_id,runtime_digest)
            if slot_record is None:
                raise ProtocolError('NO_PROVISIONAL_SLOT',409)
            prov_id=slot_record['prov_id']
            slot=int(slot_record['slot'])
            slot_epoch=slot_record.get('slot_epoch')
            incarnation=slot_record['incarnation']
            net_key=slot_record.get('net_key')
            prov_launch,prov_unit=self.provisional_pool.build_prov_unit(
                prov_id,incarnation,slot,slot_record['runtime_digest'],net_key=net_key)
            target_identity=None
            target_unit=None
            deadline=time.monotonic()+(timeout_ms/1000.0)
            try:
                request_hash=hashlib.sha256(canonical(dict(allocation=raw,compute_config=request['compute_config'])).encode()).hexdigest()
                descriptor=dict(api_version=1,allocation=asdict(allocation),slot=slot,work_mount_version=1,
                                pg_host=self.manifest.get('advertise_address') or self.manifest['private_address'],
                                pg_port=self.manifest['pg_port_base']+slot,
                                config_digest=hashlib.sha256(canonical(request['compute_config']).encode()).hexdigest())
                if net_key:
                    descriptor['net_key']=net_key
                if runtime_digest: descriptor['runtime_digest']=runtime_digest
                plan=request['compute_config'].get('plan_cu')
                if plan is not None:
                    connections=request['compute_config'].get('max_connections',64)
                    cell_limits(plan,connections)
                    descriptor['plan_cu']=plan
                    descriptor['max_connections']=connections
                settings=request['compute_config'].get('server_settings')
                if settings:
                    descriptor['server_settings']=settings
                if services is not None:
                    descriptor['services_version']=1
                    spec_obj=request['compute_config'].get('spec',{})
                    if spec_obj.get('audit_log_level') in ('Metadata','Hipaa','Extended','Full'):
                        descriptor['audit_mount_version']=1
                launch=self.launch(descriptor)
                target_unit=launch.unit_spec()
                target_identity=launch.identity
                descriptor['execution_ref']=execution_digest(target_unit)
                descriptor['allocation']['spec_digest']=descriptor['execution_ref']
                original_alloc=AllocationSpec(identity=allocation.identity,**{k:v for k,v in raw.items() if k!='identity'},
                                              spec_digest=descriptor['execution_ref'])
                config=configure({k:v for k,v in request['compute_config'].items() if k!='runtime_services'},original_alloc,launch)
                parent=Path(launch.work_directory).parent
                if services is not None: atomic_private_json(parent/'services.json',services,launch.uid,sync_dir=False)
                atomic_private_json(launch.config_path,config,launch.uid,sync_dir=False)
                prov_ns = self.sandbox.names(prov_launch.identity, slot, net_key=net_key)[0]
                target_ns = self.sandbox.names(launch.identity, slot, net_key=net_key)[0]
                if store is None:
                    with self.membership_lock:
                        self._in_flight_namespaces.add(prov_ns)
                        self._in_flight_namespaces.add(target_ns)
                try:
                    # 1. Migrate cgroup. For fractional plans (< 1cu), apply a temporary 1cu
                    # startup boost during POST /configure + READINESS_SQL and tighten back
                    # to target_unit.limits immediately before committing to Catalog/Journal.
                    t_start = time.monotonic()
                    t_p1 = time.monotonic()
                    boost_limits = cell_limits('1', descriptor.get('max_connections', 64))
                    startup_boosted = (
                        not target_unit.limits.allowed_cpus
                        and (
                            target_unit.limits.cpu_max_millis < boost_limits.cpu_max_millis
                            or target_unit.limits.memory_high_bytes < boost_limits.memory_high_bytes
                        )
                    )
                    if startup_boosted:
                        startup_limits = ResourceLimits(
                            cpu_max_millis=max(target_unit.limits.cpu_max_millis, boost_limits.cpu_max_millis),
                            memory_high_bytes=max(target_unit.limits.memory_high_bytes, boost_limits.memory_high_bytes),
                            memory_max_bytes=max(target_unit.limits.memory_max_bytes, boost_limits.memory_max_bytes),
                            tasks_max=max(target_unit.limits.tasks_max, boost_limits.tasks_max),
                            memory_min_bytes=max(target_unit.limits.memory_min_bytes, boost_limits.memory_min_bytes),
                            allowed_cpus=target_unit.limits.allowed_cpus,
                            cpu_weight=max(target_unit.limits.cpu_weight or 0, boost_limits.cpu_weight or 0) or None,
                        )
                        active_unit = replace(target_unit, limits=startup_limits)
                    else:
                        active_unit = target_unit
                    self.driver.driver.migrate_slot(prov_unit, active_unit)
                    phase1_ms = round((time.monotonic() - t_p1) * 1000.0, 2)
                    # 2. Skip netns/veth/nft rekey when pre-provisioned via net_key (0 ms, 0 forks).
                    t_rekey = time.monotonic()
                    if not net_key:
                        self.sandbox.rekey_namespace(prov_launch.identity,launch.identity,slot,descriptor['pg_port'])
                    rekey_ms = 0.0 if net_key else round((time.monotonic() - t_rekey) * 1000.0, 2)
                    # 3. Direct in-process POST /configure to compute_ctl :55434.
                    remaining=deadline-time.monotonic()
                    if remaining<=0.2: raise NeonError('PG_READY_TIMEOUT')
                    t_cfg = time.monotonic()
                    configure_provisional(
                        target_unit.network_namespace,
                        {'spec': config['spec'], 'compute_ctl_config': config['compute_ctl_config']},
                        external_http_port=55434,
                        timeout_seconds=min(remaining,15.0),
                        direct_host=launch.listen_address,
                    )
                    configure_ms = round((time.monotonic() - t_cfg) * 1000.0, 2)
                    # 4. Wait for PostgreSQL READINESS_SQL and verify tenant/timeline identity.
                    query,kind=transport(launch,READINESS_SQL,prefer=self.manifest.get('readiness_transport'))
                    self.readiness_transport=kind
                    poll_sleep = 0.008
                    while True:
                        remaining=deadline-time.monotonic()
                        if remaining<=0:
                            raise NeonError('PG_READY_TIMEOUT')
                        if self.driver.driver.inspect(active_unit) is None:
                            raise NeonError('PG_PROCESS_CHANGED')
                        try:
                            observation=query(READINESS_SQL,min(remaining,2.0))
                        except NeonError as error:
                            if error.code!='PG_NOT_READY':
                                raise
                            time.sleep(min(poll_sleep,max(0.0,deadline-time.monotonic())))
                            poll_sleep = min(0.040, poll_sleep * 1.8)
                            continue
                        verify_observation(observation,original_alloc,launch)
                        break
                    # 4b. Tighten temporary 1cu startup boost back to the purchased plan ceilings.
                    if startup_boosted:
                        self.driver.driver.update_limits_phase1(target_unit, target_unit.limits)
                        self.driver.driver.update_limits_phase2(target_unit, target_unit.limits)
                    # 5. Single atomic WAL commit into cell_state.sqlite (no membership_lock stall).
                    if store is not None:
                        committed, record = store.commit_fast_start(
                            original_alloc,
                            request_hash,
                            slot,
                            slot_epoch,
                            prov_id,
                            descriptor,
                            target_ns,
                            runtime_digest=runtime_digest,
                            peer_check=peer_check,
                        )
                        self._invalidate_inventory_cache()
                        self.provisional_pool.write_metrics()
                        self.provisional_pool.request_replenish()
                    else:
                        with self.membership_lock:
                            peer_check()
                            committed=self.catalog.reserve_at_slot(allocation_id,request_hash,slot,lambda _s: descriptor)
                            record=self.journal.claim(original_alloc,runtime_digest=runtime_digest)
                            self.provisional_pool.mark_claimed(prov_id,allocation_id)
                            self._invalidate_inventory_cache()
                    bind_ms = int((time.monotonic() - t_start) * 1000)
                    return dict(
                        api_version=1,
                        fast_path=True,
                        source='provisional',
                        prov_id=prov_id,
                        net_preprovisioned=bool(net_key),
                        startup_boosted=startup_boosted,
                        bind_ms=bind_ms,
                        phase1_ms=phase1_ms,
                        rekey_ms=rekey_ms,
                        configure_ms=configure_ms,
                        descriptor={k:v for k,v in committed.items() if k!='audit_mount_version'},
                        observation=record,
                        pg=dict(tenant_id=original_alloc.neon_tenant_id,
                                timeline_id=original_alloc.neon_timeline_id,
                                mode=original_alloc.mode,
                                pg_host=launch.routing_host or launch.listen_address,
                                pg_port=launch.routing_port or launch.pg_port),
                    )
                finally:
                    if store is None:
                        with self.membership_lock:
                            self._in_flight_namespaces.discard(prov_ns)
                            self._in_flight_namespaces.discard(target_ns)
            except Exception as exc:
                err_msg = f'{type(exc).__name__}: {exc}'[:240]
                self.provisional_pool._last_claim_error = err_msg
                print(f'PROVISIONAL_CLAIM_FAILED alloc={allocation_id} prov={prov_id}: {err_msg}', file=sys.stderr, flush=True)
                self.provisional_pool.abort_claim(slot_record,target_identity=target_identity,target_unit=target_unit)
                raise ProtocolError('PROVISIONAL_CLAIM_FAILED',502) from None

def main(argv=None):
    parser=argparse.ArgumentParser(description='Native Lakeon compute host Agent')
    parser.add_argument('action',choices=('initialize','serve','check','provision-identities'))
    parser.add_argument('--manifest',default='/etc/lakeon-compute-agent/host.json')
    args=parser.parse_args(argv)
    os.umask(0o077)
    if os.geteuid()!=0: raise RuntimeError('NATIVE_ROOT_REQUIRED')
    manifest=trusted_json(args.manifest)
    host=HostIdentity(**manifest['host'])
    if Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=host.boot_id:
        raise RuntimeError('HOST_BOOT_ID_MISMATCH')
    name=driver_name(manifest)
    if name=='cgroup':
        driver=CgroupDriver(host,Path(manifest.get('state_root','/var/lib/cell-agent'))/'locks',
                            root=manifest.get('cgroup_root','/sys/fs/cgroup'))
        driver.verify_environment()
        driver.prepare_cell()
    else:
        NativeHost().verify_environment()
    state=Path(manifest['state_root'])
    if args.action=='initialize':
        state.mkdir(mode=0o700,parents=True,exist_ok=True)
    with ProcessLock(state/'process.lock'):
        if args.action=='provision-identities':
            from .identities import ensure_identities
            ensure_identities(manifest['uid_base'],host.max_slots,provision=True)
            return
        from .state_store import CellStateStore
        if args.action=='initialize':
            CellStateStore.initialize(state/'cell_state.sqlite',host)
            (state/'locks').mkdir(mode=0o700,exist_ok=True)
            return
        store=CellStateStore(state/'cell_state.sqlite',host)
        journal=AgentJournal.from_store(store)
        catalog=Catalog.from_store(store)
        sandbox=Sandbox(manifest)
        protocol=NativeProtocol(manifest,journal,catalog,sandbox,state/'locks',state_store=store)
        protocol.manifest_path=str(Path(args.manifest).resolve())
        preflight(manifest,host)
        if args.action=='check': return
        if protocol.provisional_pool is not None:
            protocol.provisional_pool.start()
        if protocol.s2_lifecycle is not None:
            protocol.s2_lifecycle.start()
        context=server_context(manifest['tls_cert'],manifest['tls_key'],manifest['tls_ca'])
        policy=PeerPolicy(lambda:set(trusted_json(manifest['peer_inventory'])['fingerprints']))
        class_conns=DEFAULT_CLASS_CONNECTIONS.get(manifest.get('cell_class'), 64)
        max_conns=max(1, min(256, int(manifest.get('max_agent_connections', class_conns))))
        with AgentHTTPServer((manifest['private_address'],manifest['agent_port']),context,protocol,policy,
                             max_connections=max_conns) as server:
            server.serve_forever(poll_interval=0.5)


def preflight(manifest,host):
    """Deployment gate. A failed gate never changes the machine's security policy."""
    from .resources import parse_cpu_set, absolute_path
    cell=driver_name(manifest)=='cgroup'
    required=('bwrap','ip','nft','conntrack','ss') if cell else (
        'bwrap','ip','ss','nft','psql','timedatectl','systemd-run')
    for name in required:
        if shutil.which(name) is None: raise RuntimeError('HOST_DEPENDENCY_MISSING')
    if not cell and not NativeHost().run(['/usr/bin/psql','--version']).stdout.startswith('psql (PostgreSQL) 16.'):
        raise RuntimeError('HOST_PSQL16_REQUIRED')
    for root_name in ('runtime_rootfs','state_root','work_root'):
        root=Path(manifest[root_name])
        for path in (root,*root.parents):
            info=path.lstat()
            if path.is_symlink() or info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:
                raise RuntimeError('HOST_ROOT_UNTRUSTED')
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1':
        raise RuntimeError('HOST_FORWARDING_REQUIRED')
    if type(manifest['pg_port_base']) is not int or not 1024<=manifest['pg_port_base']<=65536-host.max_slots:
        raise RuntimeError('HOST_PORT_RANGE_INVALID')
    if manifest['agent_port'] in range(manifest['pg_port_base'],manifest['pg_port_base']+host.max_slots):
        raise RuntimeError('AGENT_PORT_OVERLAPS_PG_RANGE')
    for port in range(manifest['pg_port_base'],manifest['pg_port_base']+host.max_slots):
        with socket.socket() as probe:
            try: probe.bind((manifest['private_address'],port))
            except OSError: raise RuntimeError('HOST_PG_PORT_ALREADY_BOUND') from None
    from .identities import ensure_identities, verify_traversal
    ensure_identities(manifest['uid_base'],host.max_slots)
    if stat.S_IMODE(Path(manifest['work_root']).stat().st_mode)!=0o711:
        raise RuntimeError('DEDICATED_WORK_ROOT_0711_REQUIRED')
    for uid in range(manifest['uid_base'],manifest['uid_base']+host.max_slots):
        verify_traversal(manifest['work_root'],manifest['runtime_rootfs'],uid)
    import ipaddress
    network=ipaddress.IPv4Network(manifest['subnet'])
    routes=json.loads(NativeHost().run(['ip','-j','route','show','table','all']).stdout)
    for route in routes:
        destination=route.get('dst','default')
        if destination=='default' or route.get('dev','').startswith('lv'): continue
        if network.overlaps(ipaddress.ip_network(destination,strict=False)):
            raise RuntimeError('ALLOCATION_SUBNET_OVERLAPS_HOST_ROUTE')
    if cell:
        cell_preflight(manifest,host)
    else:
        observed=resources(manifest['work_root'])
        cpus=set(manifest['compute_cpus'])
        if len(cpus)!=7 or len(cpus)!=len(manifest['compute_cpus']) or any(type(c) is not int for c in cpus):
            raise RuntimeError('APPROVED_CPU_PLACEMENT_REQUIRED')
        if not approved_placement(manifest['compute_cpus'],host.compute_class,observed['parent_numeric']):
            raise RuntimeError('APPROVED_CPU_PLACEMENT_DRIFT')
        if host.compute_class=='guaranteed':
            ceiling=(observed['memory']['MemTotal']-2*1024**3)//(2*1024**3)
            if host.max_slots>min(6,ceiling): raise RuntimeError('GUARANTEED_CAPACITY_UNSAFE')
        else:
            if host.max_slots>approved_capacity(host.policy_version,host.compute_class):
                raise RuntimeError('SHARED_ROLLOUT_CAPACITY_UNAPPROVED')
            parent=observed['parent']
            quota,period=parent['cpu.max'].split()
            if quota=='max' or int(quota)!=7*int(period) or parent['memory.high']!=str(10*1024**3) or parent['memory.max']!=str(12*1024**3):
                raise RuntimeError('SHARED_PARENT_LIMIT_MISMATCH')
        budget=observed['disk_available_bytes']
    if not cell and budget<manifest['minimum_free_disk_bytes']:
        raise RuntimeError('HOST_DISK_BUDGET_UNAVAILABLE')
    if manifest.get('postgres_binary'):
        absolute_path(manifest['postgres_binary'])
    rootfs=Path(manifest['runtime_rootfs'])
    for binary in (manifest['runtime_artifacts']+'/bin/compute_ctl',manifest.get('postgres_binary') or manifest['runtime_artifacts']+'/v17/bin/postgres','/bin/true'):
        path=rootfs/binary.lstrip('/')
        if not path.is_file() or not os.access(path,os.X_OK): raise RuntimeError('PINNED_RUNTIME_INCOMPLETE')
        for ancestor in (path,*path.parents):
            info=ancestor.stat()
            if info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:
                raise RuntimeError('RUNTIME_BINARY_UNTRUSTED')
    uid=manifest['uid_base']
    result=subprocess.run(['/usr/bin/bwrap','--unshare-pid','--unshare-ipc','--unshare-uts','--unshare-net',
                           '--ro-bind',str(rootfs),'/','--proc','/proc','--dev','/dev','--cap-drop','ALL','--','/bin/true'],
                          user=uid,group=uid,extra_groups=[],capture_output=True,timeout=10,preexec_fn=no_new_privileges)
    if result.returncode: raise RuntimeError('HOST_SANDBOX_UNSUPPORTED')


def cell_preflight(manifest,host):
    """D1 gates: cell class budget, kernel ceilings and the cgroup environment."""
    from .policy import CELL_CLASSES
    from .resources import absolute_path
    root=Path(absolute_path(manifest.get('cgroup_root','/sys/fs/cgroup')))
    cell_class=manifest.get('cell_class')
    if cell_class not in CELL_CLASSES:
        raise RuntimeError('CELL_CLASS_REQUIRED')
    budget=CELL_CLASSES[cell_class]
    if manifest.get('clock_trusted') is not True:
        raise RuntimeError('CELL_CLOCK_NOT_ASSERTED')
    if host.compute_class!='overcommitted':
        raise RuntimeError('CELL_COMPUTE_CLASS_INVALID')
    if host.max_slots>min(budget['max_slots'],approved_capacity(host.policy_version,'overcommitted')):
        raise RuntimeError('SHARED_ROLLOUT_CAPACITY_UNAPPROVED')
    observed=resources(manifest['work_root'],parent=root,cgroup_root=root)
    numeric=observed['parent_numeric']
    if numeric['memory_max_bytes'] is not None and numeric['memory_max_bytes']<budget['memory_bytes']:
        raise RuntimeError('CELL_POD_BUDGET_BELOW_CLASS')
    if (numeric['cpu_quota_us'] is not None
            and numeric['cpu_quota_us']*1000<numeric['cpu_period_us']*budget['cpu_millis']):
        raise RuntimeError('CELL_POD_BUDGET_BELOW_CLASS')
    if observed['disk_available_bytes']<manifest['minimum_free_disk_bytes']:
        raise RuntimeError('HOST_DISK_BUDGET_UNAVAILABLE')
    prefix=ipaddress_module().IPv4Network(manifest['subnet']).prefixlen
    if prefix!=budget['prefixlen']:
        raise RuntimeError('CELL_SUBNET_CLASS_MISMATCH')
    low,high=(int(v) for v in Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    if low<=manifest['pg_port_base']+host.max_slots:
        raise RuntimeError('CELL_EPHEMERAL_PORT_OVERLAPS_PG_RANGE')
    if int(Path('/proc/sys/kernel/pid_max').read_text().strip())<4*host.max_slots+1024:
        raise RuntimeError('CELL_PID_MAX_TOO_SMALL')
    descendants=(root/'cgroup.max.descendants')
    limit=descendants.read_text().strip() if descendants.exists() else 'max'
    if limit!='max' and int(limit)<host.max_slots+8:
        raise RuntimeError('CELL_CGROUP_DESCENDANTS_TOO_SMALL')
    import resource
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0]<host.max_slots*8+512:
        raise RuntimeError('CELL_NOFILE_LIMIT_TOO_SMALL')
    return dict(cell_class=cell_class,budget=budget,ephemeral_ports=[low,high],pid_max=True)


def ipaddress_module():
    import ipaddress
    return ipaddress
