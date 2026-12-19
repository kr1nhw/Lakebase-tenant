"""Immutable identities. Private ComputeConfig bodies never enter the journal model."""
from dataclasses import asdict, dataclass
import hashlib
import json
import re

from .policy import ABSOLUTE_CEILING, approved_capacity


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', value):
        raise ValueError('Invalid compute identity')
    return value


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{32}|[a-f0-9]{64}', value):
        raise ValueError('Invalid digest')
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


@dataclass(frozen=True)
class HostIdentity:
    host_id: str
    boot_id: str
    agent_epoch: int
    compute_class: str
    policy_version: str
    max_slots: int

    def __post_init__(self):
        for value in (self.host_id, self.boot_id, self.policy_version):
            identifier(value)
        if type(self.agent_epoch) is not int or self.agent_epoch < 1:
            raise ValueError('Invalid registered epoch')
        if self.compute_class not in ('guaranteed', 'overcommitted'):
            raise ValueError('Invalid compute class')
        # The journal ledger ceiling follows the host's policy revision; A3
        # lifts the old hard-coded 256 so a cell can be enrolled for 280/540.
        ceiling = min(ABSOLUTE_CEILING, approved_capacity(self.policy_version, self.compute_class))
        if type(self.max_slots) is not int or not 0 <= self.max_slots <= ceiling:
            raise ValueError('Invalid approved host capacity')


@dataclass(frozen=True)
class ComputeIdentity:
    allocation_id: str
    incarnation: str
    host_id: str
    boot_id: str
    agent_epoch: int

    def __post_init__(self):
        for value in (self.allocation_id, self.incarnation, self.host_id, self.boot_id):
            identifier(value)
        if type(self.agent_epoch) is not int or self.agent_epoch < 1:
            raise ValueError('Invalid registered epoch')


@dataclass(frozen=True)
class AllocationSpec:
    identity: ComputeIdentity
    neon_tenant_id: str
    neon_timeline_id: str
    mode: str
    owner_id: str
    compute_class: str
    policy_version: str
    spec_digest: str

    def __post_init__(self):
        if not isinstance(self.identity, ComputeIdentity):
            raise ValueError('Compute identity required')
        identifier(self.owner_id)
        identifier(self.policy_version)
        digest(self.spec_digest)
        for value in (self.neon_tenant_id, self.neon_timeline_id):
            if not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{32}', value):
                raise ValueError('Invalid Neon identity')
        if self.mode not in ('PRIMARY', 'REPLICA') or self.compute_class not in ('guaranteed', 'overcommitted'):
            raise ValueError('Invalid allocation type')

    @property
    def owner_key(self):
        if self.mode == 'PRIMARY':
            return f'primary:{self.neon_tenant_id}:{self.neon_timeline_id}'
        return 'replica:' + self.owner_id

    @property
    def request_digest(self):
        return hashlib.sha256(canonical(asdict(self)).encode()).hexdigest()
