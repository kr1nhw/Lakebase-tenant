"""Versioned rollout policy. Capacity is approved by revision, never by a constant.

`max_slots` in the journal is an admission ledger, not a cgroup limit; the real
ceilings are ports, endpoint UIDs, network namespaces and disk (design §11.0.1).
Those ceilings were only ever measured up to a given tier, so a host may only be
enrolled for a slot count its own policy revision has been cleared for. An
unknown revision falls back to the strictest tier instead of the loosest.
"""

# Slots per compute class that a policy revision has been cleared to carry.
APPROVED_CAPACITY = {
    # Native per-Pod / pilot shared pool: 24 slots was the validated ceiling.
    'native-compute-v1': {'guaranteed': 7, 'overcommitted': 24},
    # Shared cell P0: cell-s/m/l door counts (design §11.0.1) sit under this.
    'cell-p0-v1': {'guaranteed': 7, 'overcommitted': 540},
}

# Fail closed for revisions we do not recognise.
STRICT_CAPACITY = {'guaranteed': 7, 'overcommitted': 24}

# Highest number any class may be approved for; enforced where the identity is
# constructed so a typo can never widen the ledger silently.
ABSOLUTE_CEILING = max(
    max(tier.values()) for tier in APPROVED_CAPACITY.values())

# Cell classes fix the door count, the address pool prefix and the container
# budget together (design §11.0.1 / §11.0.3): the pool prefix and the slot
# ceiling must be chosen as a pair or slot 254 derives an address in the
# neighbouring pool. `memory_bytes` is the cell container's hard ceiling, not
# the resident budget.
GIB = 1024**3
CELL_CLASSES = {
    's': dict(max_slots=120, prefixlen=24, cpu_millis=4000, memory_bytes=8 * GIB),
    'm': dict(max_slots=280, prefixlen=23, cpu_millis=14000, memory_bytes=30 * GIB),
    'l': dict(max_slots=540, prefixlen=22, cpu_millis=30000, memory_bytes=64 * GIB),
}


def approved_capacity(policy_version, compute_class):
    """Largest `max_slots` this policy revision approves for this compute class."""
    if compute_class not in STRICT_CAPACITY:
        raise ValueError('Invalid compute class')
    tier = APPROVED_CAPACITY.get(policy_version, STRICT_CAPACITY)
    return tier.get(compute_class, STRICT_CAPACITY[compute_class])
