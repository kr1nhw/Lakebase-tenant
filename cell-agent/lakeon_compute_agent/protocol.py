"""Authenticated internal commands. Caller identity must already be verified by mTLS."""
from dataclasses import asdict, dataclass
import json
import threading
import uuid

from .model import AllocationSpec, ComputeIdentity, identifier
from .resources import UnitSpec
from .supervisor import ComputeSupervisor, execution_digest

MAX_BODY = 65536


class ProtocolError(RuntimeError):
    def __init__(self, code, status=409):
        self.code, self.status = code, status
        super().__init__(code)


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate key')
        result[key] = value
    return result


@dataclass(frozen=True)
class AgentCommand:
    command_id: str
    action: str
    execution_ref: str
    issued_at_ms: int
    expires_at_ms: int
    allocation: AllocationSpec


def parse_command(body):
    try:
        if not isinstance(body, bytes) or not 0 < len(body) <= MAX_BODY:
            raise ValueError('Invalid body')
        data = json.loads(body.decode('utf-8'), object_pairs_hook=_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
        expected = {'api_version','command_id','action','execution_ref','issued_at_ms','expires_at_ms','allocation'}
        if not isinstance(data, dict) or set(data) != expected or type(data['api_version']) is not int or data.pop('api_version') != 1:
            raise ValueError('Invalid command shape/version')
        identifier(data['command_id'])
        if data['action'] not in ('START','STOP','READY') or any(type(data[k]) is not int for k in ('issued_at_ms','expires_at_ms')):
            raise ValueError('Invalid action/time')
        if not 0 < data['expires_at_ms']-data['issued_at_ms'] <= 60000:
            raise ValueError('Invalid command lifetime')
        allocation = data.pop('allocation')
        identity = ComputeIdentity(**allocation.pop('identity'))
        allocation = AllocationSpec(identity=identity, **allocation)
        if data['execution_ref'] != allocation.spec_digest:
            raise ValueError('Execution reference must be content addressed')
        return AgentCommand(allocation=allocation, **data)
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError) as error:
        raise ProtocolError('INVALID_COMMAND',400) from error


class CommandGate:
    def __init__(self, host, now_ms, clock_healthy, reconciled):
        if not all(callable(x) for x in (now_ms,clock_healthy,reconciled)):
            raise ValueError('Trusted clock and reconciliation probes required')
        self.host, self.now_ms, self.clock_healthy, self.reconciled = host, now_ms, clock_healthy, reconciled

    def check(self, command):
        allocation = command.allocation
        identity = allocation.identity
        if ((identity.host_id,identity.boot_id,identity.agent_epoch) != (self.host.host_id,self.host.boot_id,self.host.agent_epoch)
                or (allocation.compute_class,allocation.policy_version) != (self.host.compute_class,self.host.policy_version)):
            raise ProtocolError('HOST_IDENTITY_OR_POLICY_MISMATCH')
        if command.action in ('START','READY') and (self.clock_healthy() is not True or self.reconciled() is not True):
            raise ProtocolError('HOST_NOT_RECONCILED_OR_CLOCK_UNHEALTHY')
        now = self.now_ms()  # Trusted probes may perform I/O; check time after them.
        if type(now) is not int or command.issued_at_ms > now+5000 or command.expires_at_ms <= now:
            raise ProtocolError('COMMAND_EXPIRED_OR_FUTURE')


class AgentProtocol:
    def __init__(self,journal,driver,lock_root,resolver,gate,readiness_resolver=None,pressure_safe=None):
        if not callable(resolver) or gate.host != journal.host:
            raise ValueError('Matching registered gate and trusted resolver required')
        if readiness_resolver is not None and not callable(readiness_resolver):
            raise ValueError('Trusted readiness resolver required')
        if pressure_safe is not None and not callable(pressure_safe):
            raise ValueError('Trusted pressure probe required')
        self.pressure_safe=pressure_safe
        self.session_id=str(uuid.uuid4())
        self._sequence=0
        self._sequence_lock=threading.Lock()
        self.readiness_resolver=readiness_resolver
        self.journal,self.driver,self.lock_root,self.resolver,self.gate = journal,driver,lock_root,resolver,gate

    def _resolve(self,allocation):
        unit = self.resolver(allocation.spec_digest,allocation)
        if not isinstance(unit,UnitSpec) or unit.identity != allocation.identity or execution_digest(unit) != allocation.spec_digest:
            raise ProtocolError('EXECUTION_CATALOG_MISMATCH')
        return unit

    def execute(self,action,allocation_id,body,peer_check=None,stop_commit_hook=None):
        command = parse_command(body)
        if action != command.action or allocation_id != command.allocation.identity.allocation_id:
            raise ProtocolError('COMMAND_TARGET_MISMATCH')
        self.gate.check(command)
        unit = self._resolve(command.allocation)
        # One immutable closure per request: concurrent API Pods cannot share a mutable current command.
        def authorize(allocation=None):
            if peer_check is not None:
                peer_check()
            if allocation is not None and allocation != command.allocation:
                raise ProtocolError('COMMAND_TARGET_MISMATCH')
            self.gate.check(command)
        supervisor = ComputeSupervisor(self.journal,self.driver,self.lock_root,authorize)
        if action == 'READY':
            if self.readiness_resolver is None:
                raise ProtocolError('PG_READINESS_NOT_CONFIGURED')
            from .neon import inspect_ready
            with supervisor._locked(unit):
                authorize(command.allocation)
                record=supervisor._record(unit)
                if record is None or record['state']!='STARTING':
                    raise ProtocolError('ALLOCATION_NOT_STARTING')
                launch,query=self.readiness_resolver(command.allocation)
                result=inspect_ready(supervisor,command.allocation,launch,query)
                authorize(command.allocation)  # SQL and lock waiting cannot outlive authority.
                return result
        if action == 'START':
            supervisor.start(command.allocation,unit)
            record = self.journal.inspect(allocation_id)
        else:
            record = supervisor.stop(unit,before_revoke=authorize,commit_hook=stop_commit_hook)
        return record  # No argv, private ComputeConfig, SQL credentials or unverified PG READY.

    def _host_status(self):
        health=dict(clock_healthy=self.gate.clock_healthy() is True,reconciled=self.gate.reconciled() is True,
                    pressure_safe=self.pressure_safe is not None and self.pressure_safe() is True)
        with self._sequence_lock:
            self._sequence+=1
            sequence=self._sequence
        return dict(host=asdict(self.journal.host),session_id=self.session_id,sequence=sequence,health=health)

    def health(self):
        # Preserve journal integrity checks, but keep periodic wire size independent
        # of permanent STOPPED history. This is not the reconciliation inventory.
        self.journal.records()
        return self._host_status()

    def host(self):
        records=self.journal.records()
        return dict(**self._host_status(),allocations=[{k:v for k,v in r.items() if k!='allocation'} for r in records])

    def inspect(self,allocation_id):
        identifier(allocation_id)
        if hasattr(self.journal, 'inspect_record'):
            record = self.journal.inspect_record(allocation_id)
        else:
            records = [r for r in self.journal.records() if r['identity']['allocation_id']==allocation_id]
            record = records[0] if records else None
        if record is None:
            raise ProtocolError('ALLOCATION_NOT_OBSERVED',404)
        if record['state']=='STARTING':
            self.driver.inspect(self._resolve(record['allocation']))
        return {k:v for k,v in record.items() if k!='allocation'}
