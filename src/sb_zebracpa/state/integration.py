"""Boundary adapter for canonical ZebraCPA public bytes; no native/signature access."""
from dataclasses import dataclass
from sb_zebracpa.zebracpa.serialization import unpack_values, pack_values, Q
from .hashing import derive_registry_key, Namespace
from .models import StateEvidence
from .proofs import canonical_keys, verify_evidence

def vehicle_registry_key(public_key):
    material = public_key if type(public_key) is bytes else public_key.public_key
    if type(material) is not bytes:
        raise ValueError("Expected canonical packed public-key bytes")
    values = unpack_values(material, 1024, 0, Q-1)
    if pack_values(values, 0, Q-1) != material:
        raise ValueError("Noncanonical public key")
    return derive_registry_key(material, Namespace.VEHICLE)

@dataclass(frozen=True, slots=True)
class RingStateEvidence:
    evidence: StateEvidence
    caller_to_canonical: tuple[int, ...]

    def __post_init__(self):
        if not isinstance(self.evidence, StateEvidence):
            raise ValueError("Invalid state evidence")
        n = len(self.evidence.entries)
        if (type(self.caller_to_canonical) is not tuple
                or any(type(i) is not int for i in self.caller_to_canonical)
                or sorted(self.caller_to_canonical) != list(range(n))):
            raise ValueError("Invalid ring/proof permutation")

    @property
    def records_in_ring_order(self):
        return tuple(self.evidence.entries[i].record for i in self.caller_to_canonical)

def prove_ring(registry, public_keys):
    keys = tuple(vehicle_registry_key(pk) for pk in public_keys)
    ordered = canonical_keys(keys, sort=True)
    positions = {key: i for i, key in enumerate(ordered)}
    return RingStateEvidence(registry.prove_many(keys), tuple(positions[k] for k in keys))

def verify_ring_state(expected_root, public_keys, evidence):
    try:
        keys = tuple(vehicle_registry_key(pk) for pk in public_keys)
        ordered = canonical_keys(keys, sort=True)
        positions = {key: i for i, key in enumerate(ordered)}
        if not isinstance(evidence, RingStateEvidence):
            return False
        if evidence.caller_to_canonical != tuple(positions[k] for k in keys):
            return False
        return verify_evidence(expected_root, keys, evidence.evidence)
    except (ValueError, TypeError, AttributeError, IndexError):
        return False
