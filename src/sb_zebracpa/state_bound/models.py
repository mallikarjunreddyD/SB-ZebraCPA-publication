"""Phase-5 values. Evidence models are trusted-provider outputs, not certificates."""
from dataclasses import dataclass, field
from enum import Enum
from sb_zebracpa.common.models import VerificationDecision as Decision, Ring, Message, Signature
from sb_zebracpa.ledger.models import AnchorReceipt, QuorumFinalityEvidence, uint, fixed
from sb_zebracpa.state.models import StateEvidence
from sb_zebracpa.state.integration import RingStateEvidence

class Reason(str, Enum):
    ACCEPT = 'ACCEPT'
    BASE_AUTH_INVALID = 'BASE_AUTH_INVALID'
    STATE_EVIDENCE_UNAVAILABLE = 'STATE_EVIDENCE_UNAVAILABLE'
    ANCHOR_RECEIPT_UNAVAILABLE = 'ANCHOR_RECEIPT_UNAVAILABLE'
    FINALITY_EVIDENCE_UNAVAILABLE = 'FINALITY_EVIDENCE_UNAVAILABLE'
    LATEST_REFERENCE_UNAVAILABLE = 'LATEST_REFERENCE_UNAVAILABLE'
    FINALITY_EVIDENCE_MISMATCH = 'FINALITY_EVIDENCE_MISMATCH'
    LATEST_REFERENCE_MISMATCH = 'LATEST_REFERENCE_MISMATCH'
    STATE_ANCHOR_MISMATCH = 'STATE_ANCHOR_MISMATCH'
    STATE_PROOF_INVALID = 'STATE_PROOF_INVALID'
    REFERENCE_BEHIND_EVIDENCE = 'REFERENCE_BEHIND_EVIDENCE'
    STALE_STATE = 'STALE_STATE'
    STATE_ENTRY_MISSING = 'STATE_ENTRY_MISSING'
    REVOKED_KEY = 'REVOKED_KEY'
    DOMAIN_POLICY_MISMATCH = 'DOMAIN_POLICY_MISMATCH'
    MALFORMED_REQUEST = 'MALFORMED_REQUEST'

@dataclass(frozen=True, slots=True)
class AuthenticationInput:
    public_parameters: bytes
    ring: Ring
    message: Message
    signature: Signature

@dataclass(frozen=True, slots=True)
class LatestFinalizedReference:
    chain_id: int
    block_number: int
    block_hash: bytes
    agreeing_validator_ids: tuple[str, ...]
    required_quorum: int
    observed_validator_count: int
    observed_at_ns: int
    def __post_init__(self):
        uint(self.chain_id, 256, 'chain_id')
        uint(self.observed_at_ns, 64, 'observed_at_ns')
        QuorumFinalityEvidence(self.block_number, self.block_hash,
            self.agreeing_validator_ids, self.required_quorum, self.observed_validator_count)

@dataclass(frozen=True, slots=True)
class StateBoundContext:
    anchor_receipt: AnchorReceipt | None = None
    anchor_finality: QuorumFinalityEvidence | None = None
    latest_finalized_reference: LatestFinalizedReference | None = None
    state_evidence: StateEvidence | RingStateEvidence | None = None

@dataclass(frozen=True, slots=True)
class VerificationTimings:
    T_base_verify_ns: int = 0
    T_fresh_ns: int = 0
    T_state_proof_verify_ns: int = 0
    T_predicate_ns: int = 0
    T_total_cached_ns: int = 0
    T_anchor_finality_observation_ns: int = 0
    T_latest_reference_observation_ns: int = 0
    T_total_online_ns: int = 0

@dataclass(frozen=True, slots=True)
class VerificationResult:
    decision: Decision
    reason: Reason
    registry_version: int | None = None
    anchor_height: int | None = None
    latest_finalized_height: int | None = None
    state_lag_blocks: int | None = None
    timings: VerificationTimings = field(default_factory=VerificationTimings)
