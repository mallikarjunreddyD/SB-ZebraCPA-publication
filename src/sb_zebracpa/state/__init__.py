"""Blockchain-independent authentication-state commitments and proofs."""
from .models import VehicleStateRecord, StateSnapshot, StateEvidence, RecordStatus
from .registry import VehicleStateRegistry, RegistryError
from .hashing import derive_registry_key, Namespace
from .proofs import verify_proof, verify_multiproof, verify_evidence
