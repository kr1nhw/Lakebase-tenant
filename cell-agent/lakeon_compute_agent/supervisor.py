"""Trusted local lifecycle coordinator; no RPC, launch authority, or PG readiness.

authorize_start must raise when the authenticated control-plane reconciliation is
missing/stale or refuses this exact allocation. It is called again at execution.
The installer owns all path ancestors; clients cannot select lock/config paths.
"""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import hashlib
import os
from pathlib import Path
import stat

from .journal import AgentJournal
from .model import AllocationSpec, ComputeIdentity, canonical
from .resources import UnitSpec


class SupervisorError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def execution_digest(unit):
    """Initial execution intent; future online resize needs its own generation."""
    if not isinstance(unit, UnitSpec):
        raise ValueError('Typed unit specification required')
    intent = asdict(unit)
    if not unit.network_namespace:
        intent.pop('network_namespace')
    # Preserve the immutable digest of existing unplaced executions on upgrade.
    if not unit.limits.allowed_cpus:
        intent['limits'].pop('allowed_cpus')
    if unit.limits.cpu_weight is None:
        intent['limits'].pop('cpu_weight')
    return hashlib.sha256(canonical(intent).encode()).hexdigest()


class ComputeSupervisor:
    def __init__(self, journal, driver, lock_root, authorize_start):
        if not isinstance(journal, AgentJournal) or not callable(authorize_start):
            raise ValueError('Journal and trusted launch authorization required')
        if getattr(driver, 'registered_host', journal.host) != journal.host:
            raise SupervisorError('HOST_IDENTITY_MISMATCH')
        self.journal = journal
        self.driver = driver
        self.lock_root = Path(lock_root)
        self.authorize_start = authorize_start

    @contextmanager
    def _locked(self, unit):
        if not isinstance(unit, UnitSpec):
            raise ValueError('Typed unit specification required')
        self.journal._check_identity(unit.identity)
        try:
            info = self.lock_root.lstat()
            if (not self.lock_root.is_absolute() or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
                raise SupervisorError('COORDINATION_PATH_UNSAFE')
            # Different file from driver lock: order is coordinator -> journal -> driver.
            fd = os.open(self.lock_root / (unit.unit_name + '.supervisor.lock'),
                         os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as error:
            raise SupervisorError('COORDINATION_PATH_UNSAFE') from error
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise SupervisorError('COORDINATION_PATH_UNSAFE')
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _bind(allocation, unit):
        if (not isinstance(allocation, AllocationSpec) or allocation.identity != unit.identity
                or allocation.spec_digest != execution_digest(unit)):
            raise SupervisorError('EXECUTION_SPEC_MISMATCH')

    def _record(self, unit):
        record = self.journal.inspect_record(unit.identity.allocation_id) if hasattr(self.journal, 'inspect_record') else next(
            (r for r in self.journal.records() if r['identity']['allocation_id'] == unit.identity.allocation_id), None)
        if record is None:
            return None
        if ComputeIdentity(**record['identity']) != unit.identity:
            raise SupervisorError('ALLOCATION_IDENTITY_MISMATCH')
        if record['allocation'] is not None:
            self._bind(record['allocation'], unit)
        return record

    def start(self, allocation, unit):
        with self._locked(unit):
            self._bind(allocation, unit)
            self.authorize_start(allocation)
            self.journal.claim(allocation)  # Commit intent before any OS side effect.

            def recheck():
                self.journal.claim(allocation)  # Quarantine/revoke/capacity checked again.
                # Journal I/O can wait: authority must be fresh after it, at dispatch.
                self.authorize_start(allocation)

            return self.driver.start(unit, admission_check=recheck)

    def stop(self, unit, before_revoke=None, commit_hook=None):
        if before_revoke is not None and not callable(before_revoke):
            raise ValueError("Trusted stop authorization callback required")
        with self._locked(unit):
            if before_revoke is not None:
                before_revoke()
            record = self._record(unit)
            if record is not None and record['state'] == 'STOPPED':
                # The driver may generate a different digest without an old PID receipt.
                # Return the durable original instead of producing conflicting evidence.
                res = self.journal.inspect(unit.identity.allocation_id)
                if commit_hook is not None:
                    commit_hook(lambda: res)
                return res
            self.journal.revoke(unit.identity)  # Durable tombstone before mask/stop.
            proof = self.driver.stop(unit)
            if commit_hook is not None:
                return commit_hook(lambda: self.journal.complete_stop(unit.identity, proof['evidence_digest']))
            return self.journal.complete_stop(unit.identity, proof['evidence_digest'])

    def recover_stops(self, resolve_unit):
        """Replay durable revocations only; a resolver error never releases capacity."""
        if not callable(resolve_unit):
            raise ValueError('Trusted execution configuration resolver required')
        result = []
        for record in self.journal.records():
            if record['state'] != 'REVOKED':
                continue
            allocation_id = record['identity']['allocation_id']
            try:
                unit = resolve_unit(record)
                if not isinstance(unit, UnitSpec) or unit.identity != ComputeIdentity(**record['identity']):
                    raise SupervisorError('EXECUTION_SPEC_MISMATCH')
                stopped = self.stop(unit)
                result.append(dict(allocation_id=allocation_id, state=stopped['state']))
            except Exception:
                # No exception text/config/credentials in the diagnostics interface.
                # The durable state is not changed on failure to establish exit.
                result.append(dict(allocation_id=allocation_id, state='REVOKED', error='RECOVERY_STOP_FAILED'))
        return result
