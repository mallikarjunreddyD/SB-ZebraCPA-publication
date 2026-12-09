from dataclasses import dataclass, asdict
import json
import math
from pathlib import Path
from sb_zebracpa.common.models import VerificationDecision

@dataclass(frozen=True)
class TrialResult:
    experiment_id: str
    trial_id: str
    timestamp: str
    random_seed: int
    ring_size: int | None = None
    registry_size: int | None = None
    message_size_bytes: int | None = None
    freshness_bound: int | None = None
    state_height: int | None = None
    latest_finalized_height: int | None = None
    state_age: int | None = None
    injected_delay_ms: int | None = None
    decision: VerificationDecision | None = None
    terminal_decision: VerificationDecision | None = None
    scheme: str | None = None
    trial_status: str | None = None
    failure_reason: str | None = None
    tset_time_ms: float | None = None
    tgen_single_time_ms: float | None = None
    tgen_ring_time_ms: float | None = None
    signing_attempts: int | None = None
    signing_retries: int | None = None
    public_key_bytes: int | None = None
    secret_key_bytes: int | None = None
    signature_bytes: int | None = None
    signer_index: int | None = None
    parameter_set: str | None = None
    test_only_seed: str | None = None
    sign_time_ms: float | None = None
    base_verify_time_ms: float | None = None
    smt_update_time_ms: float | None = None
    proof_generation_time_ms: float | None = None
    multiproof_generation_time_ms: float | None = None
    proof_verification_time_ms: float | None = None
    freshness_check_time_ms: float | None = None
    finality_check_time_ms: float | None = None
    total_decision_time_ms: float | None = None
    ledger_finality_time_ms: float | None = None
    proof_retrieval_time_ms: float | None = None
    propagation_time_ms: float | None = None
    revocation_window_ms: float | None = None
    recovery_latency_ms: float | None = None
    proof_size_bytes: int | None = None
    transcript_size_bytes: int | None = None
    finality_evidence_size_bytes: int | None = None
    registry_storage_bytes: int | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        for key, value in data.items():
            if isinstance(value, VerificationDecision):
                data[key] = value.value
            if isinstance(value, float) and (not math.isfinite(value) or value < 0):
                raise ValueError(f"Invalid metric {key}")
        return data

class ResultWriter:
    def __init__(self, path: Path):
        self.path = path
        self.file = None

    def __enter__(self):
        # Exclusive creation prevents silent overwrite of research results.
        self.file = self.path.open("x", encoding="utf-8", newline="\n")
        return self

    def write(self, result: TrialResult):
        if self.file is None:
            raise RuntimeError("ResultWriter is not open")
        self.file.write(json.dumps(result.to_dict(), allow_nan=False) + "\n")
        self.file.flush()

    def __exit__(self, *args):
        if self.file is not None:
            self.file.close()
            self.file = None
