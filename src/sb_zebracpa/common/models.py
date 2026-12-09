"""Opaque crypto/state encodings; no algorithm or chain assumptions."""
from dataclasses import dataclass
from enum import Enum

class VerificationDecision(str, Enum):
    ACCEPT = "1"
    REJECT = "0"
    DEFER = "BOT"

class RecordStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"

@dataclass(frozen=True)
class VehicleKey:
    public_key: bytes
    secret_key: bytes | None = None

@dataclass(frozen=True)
class Ring:
    public_keys: tuple[bytes, ...]

@dataclass(frozen=True)
class Message:
    payload: bytes

@dataclass(frozen=True)
class Signature:
    encoded: bytes

@dataclass(frozen=True)
class StateRecord:
    key_index: bytes
    status: RecordStatus
    version: int
    domain: str
    metadata_hash: bytes

@dataclass(frozen=True)
class StateRoot:
    digest: bytes

@dataclass(frozen=True)
class StateEvidence:
    # All records/predicates share this root. Proof remains opaque until SMT phase.
    height: int
    root: StateRoot
    records: tuple[StateRecord, ...]
    encoded_proof: bytes

@dataclass(frozen=True)
class FinalityEvidence:
    height: int
    root: StateRoot
    encoded: bytes

@dataclass(frozen=True)
class LatestFinalizedReference:
    height: int
    root: StateRoot
    # Evidence authenticates a commitment; latestness/recency requires a trusted
    # acquisition policy, not merely a finality certificate.
    finality: FinalityEvidence

@dataclass(frozen=True)
class VerificationContext:
    freshness_bound_blocks: int
    domain: str
    state_evidence: StateEvidence | None
    finality_evidence: FinalityEvidence | None
    latest_reference: LatestFinalizedReference | None

@dataclass(frozen=True)
class VerificationOutcome:
    decision: VerificationDecision
    reason: str
