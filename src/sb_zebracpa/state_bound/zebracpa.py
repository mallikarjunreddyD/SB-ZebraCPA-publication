"""State-bound instantiation using frozen ZebraCPA TVer and public key mapping."""
from sb_zebracpa.state.integration import vehicle_registry_key, verify_ring_state, RingStateEvidence
from sb_zebracpa.state.proofs import verify_evidence
from .core import StateBoundVerifier
from .policy import active_records

class ZebraCPAStateBoundVerifier(StateBoundVerifier):
    def __init__(self, authentication, *, chain_id, contract_address, validator_ids):
        super().__init__(authentication,
            lambda request: tuple(vehicle_registry_key(k) for k in request.ring.public_keys),
            active_records, chain_id=chain_id, contract_address=contract_address,
            validator_ids=validator_ids, proof_verifier=self._ring_proof)
    @staticmethod
    def _ring_proof(request, root, keys, evidence):
        if isinstance(evidence, RingStateEvidence):
            return verify_ring_state(root, request.ring.public_keys, evidence)
        return verify_evidence(root, keys, evidence)
