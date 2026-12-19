"""Explicit root/Linux functional gate; never discovered as a portable unit test.

Run only on a controlled development VM. Creates exact-owned sleep units, not
Neon Compute processes. No deployment registration or network authorization.
"""
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from lakeon_compute_agent.journal import AgentJournal, JournalError
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity
from lakeon_compute_agent.resources import ResourceLimits, UnitSpec
from lakeon_compute_agent.supervisor import ComputeSupervisor, execution_digest
from lakeon_compute_agent.systemd_driver import NativeHost, SystemdDriver


def main():
    NativeHost().verify_environment()
    # /tmp is hidden by the service's PrivateTmp; the private workdir lives here.
    root = Path(tempfile.mkdtemp(prefix='lakeon-supervisor-functional-', dir='/var/lib'))
    root.chmod(0o711)
    for name in ('journal', 'coordination', 'driver', 'work'):
        (root/name).mkdir(mode=0o700)
    os.chown(root/'work', 65534, 65534)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    host = HostIdentity('functional-local', boot, 1, 'overcommitted', 'functional-v1', 1)
    identity = ComputeIdentity('functional-'+uuid.uuid4().hex, 'inc-1', host.host_id, boot, 1)
    unit = UnitSpec(identity, 65534, 65534, ('/usr/bin/sleep', '120'), str(root/'work'),
                    ResourceLimits(50, 48*1024**2, 64*1024**2, 64,
                                   allowed_cpus=(max(os.sched_getaffinity(0)),), cpu_weight=250))
    allocation = AllocationSpec(identity, '1'*32, '2'*32, 'PRIMARY', 'functional-owner',
                                host.compute_class, host.policy_version, execution_digest(unit))
    path = root/'journal'/'agent.sqlite'
    AgentJournal.initialize(path, host)
    journal = AgentJournal(path, host)

    def supervisor():
        return ComputeSupervisor(AgentJournal(path, host), SystemdDriver(host, root/'driver'),
                                 root/'coordination', lambda allocation: None)

    s = supervisor()
    try:
        receipt = s.start(allocation, unit)
        assert receipt == supervisor().start(allocation, unit)
        assert journal.inspect(identity.allocation_id)['state'] == 'STARTING'
        print(json.dumps(dict(event='START_INSPECT_IDEMPOTENT', pid=receipt.pid,
                              unit=unit.unit_name, invocation=receipt.invocation_id,
                              allowed_cpus=unit.limits.allowed_cpus, cpu_weight=unit.limits.cpu_weight)), flush=True)
        child = os.fork()
        if child == 0:
            crashed = supervisor()
            def exit_before_commit(*args):
                os._exit(73)
            crashed.journal.complete_stop = exit_before_commit
            try:
                crashed.stop(unit)
            except BaseException:
                os._exit(74)
            os._exit(75)
        _, status = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(status) == 73
        assert journal.inspect(identity.allocation_id)['state'] == 'REVOKED'
        # A dead process alone is insufficient; until proof is committed, keep slot.
        other = replace(allocation, identity=replace(identity, allocation_id=identity.allocation_id+'-next'),
                        neon_timeline_id='3'*32)
        try:
            journal.claim(other)
        except JournalError as error:
            assert error.code == 'HOST_CAPACITY_UNAVAILABLE'
        else:
            raise AssertionError('Uncommitted exit released capacity')
        assert supervisor().recover_stops(lambda record: unit) == [
            dict(allocation_id=identity.allocation_id, state='STOPPED')]
        assert not Path('/sys/fs/cgroup'+unit.cgroup_path).exists(), 'STOP left a kernel cgroup'
        result = journal.inspect(identity.allocation_id)
        assert result == supervisor().stop(unit)
        late = subprocess.run(['systemctl', 'start', unit.unit_name], capture_output=True, text=True)
        assert late.returncode != 0
        try:
            supervisor().start(allocation, unit)
        except JournalError as error:
            assert error.code == 'ALLOCATION_REVOKED'
        else:
            raise AssertionError('Revoked allocation restarted')
        print(json.dumps(dict(event='CRASH_RECOVERY_STOPPED', journal=result,
                              late_start_exit=late.returncode)), flush=True)
    finally:
        # Never unmask or delete the journal unless exact exit was established.
        stopped = supervisor().stop(unit)
        if stopped['state'] != 'STOPPED':
            raise RuntimeError('Functional state retained for diagnosis: '+str(root))
        mask = Path('/run/systemd/system')/unit.unit_name
        if not mask.is_symlink() or os.readlink(mask) != '/dev/null':
            raise RuntimeError('Unexpected mask; retain functional state: '+str(root))
        mask.unlink()
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
        shutil.rmtree(root)
        print(json.dumps(dict(event='EXACT_OWNED_STATE_CLEANED', root=str(root))), flush=True)


if __name__ == '__main__':
    main()
