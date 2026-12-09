"""Immutable application-state models; no ledger height, freshness or finality."""
from dataclasses import dataclass
from sb_zebracpa.common.models import RecordStatus

MAX_QUERIES = 4096

def uint(value, bits, name):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"{name} must be an unsigned {bits}-bit integer")

def bytes32(value, name="hash"):
    if type(value) is not bytes or len(value) != 32:
        raise ValueError(f"{name} must be exactly 32 immutable bytes")

@dataclass(frozen=True, slots=True)
class VehicleStateRecord:
    status: RecordStatus
    record_version: int
    domain_id: int
    metadata_hash: bytes

    def __post_init__(self):
        if not isinstance(self.status, RecordStatus):
            raise ValueError("Invalid status")
        if self.status not in (RecordStatus.ACTIVE, RecordStatus.REVOKED):
            raise ValueError("Unsupported vehicle state status")
        uint(self.record_version, 64, "record_version")
        uint(self.domain_id, 32, "domain_id")
        bytes32(self.metadata_hash, "metadata_hash")

@dataclass(frozen=True, slots=True)
class StateSnapshot:
    version: int
    root: bytes
    record_count: int

    def __post_init__(self):
        uint(self.version, 64, "registry version")
        uint(self.record_count, 64, "record_count")
        bytes32(self.root, "root")

def validate_bits(bitmap, count, hashes):
    if type(bitmap) is not bytes or len(bitmap) != (count + 7)//8:
        raise ValueError("Wrong bitmap length")
    if count % 8 and bitmap[-1] & ((1 << (8-count%8))-1):
        raise ValueError("Nonzero bitmap padding")
    if type(hashes) is not tuple or sum(b.bit_count() for b in bitmap) != len(hashes):
        raise ValueError("Hash count does not match bitmap")
    for h in hashes:
        bytes32(h)

@dataclass(frozen=True, slots=True)
class SingleStateProof:
    bitmap: bytes
    hashes: tuple[bytes, ...]

    def __post_init__(self):
        validate_bits(self.bitmap, 256, self.hashes)

@dataclass(frozen=True, slots=True)
class SparseMerkleMultiProof:
    query_count: int
    frontier_count: int
    bitmap: bytes
    hashes: tuple[bytes, ...]

    def __post_init__(self):
        if type(self.query_count) is not int or not 1 <= self.query_count <= MAX_QUERIES:
            raise ValueError("Invalid query count")
        if type(self.frontier_count) is not int or not 0 <= self.frontier_count <= 256*self.query_count:
            raise ValueError("Invalid frontier count")
        validate_bits(self.bitmap, self.frontier_count, self.hashes)

@dataclass(frozen=True, slots=True)
class StateEntry:
    key: bytes
    record: VehicleStateRecord | None

    def __post_init__(self):
        bytes32(self.key, "key")
        if self.record is not None and not isinstance(self.record, VehicleStateRecord):
            raise ValueError("Invalid record")

@dataclass(frozen=True, slots=True)
class StateEvidence:
    registry_version: int
    root: bytes
    entries: tuple[StateEntry, ...]
    proof: SingleStateProof | SparseMerkleMultiProof

    def __post_init__(self):
        uint(self.registry_version, 64, "registry version")
        bytes32(self.root, "root")
        if type(self.entries) is not tuple or not 1 <= len(self.entries) <= MAX_QUERIES:
            raise ValueError("Invalid entries")
        if any(not isinstance(e, StateEntry) for e in self.entries):
            raise ValueError("Invalid entry")
        keys = tuple(e.key for e in self.entries)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("Entries must be unique and canonically ordered")
        if isinstance(self.proof, SingleStateProof):
            if len(keys) != 1:
                raise ValueError("Single proof requires one entry")
        elif isinstance(self.proof, SparseMerkleMultiProof):
            if len(keys) != self.proof.query_count:
                raise ValueError("Wrong query count")
        else:
            raise ValueError("Invalid proof")
