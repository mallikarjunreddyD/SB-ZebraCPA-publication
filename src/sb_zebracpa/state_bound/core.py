"""Deterministic security decisions for supplied context; performs no RPC."""
from time import perf_counter_ns
from sb_zebracpa.common.models import Ring, Message, Signature
from sb_zebracpa.ledger.models import AnchorReceipt, QuorumFinalityEvidence, uint, fixed
from sb_zebracpa.state.models import StateEvidence
from sb_zebracpa.state.integration import RingStateEvidence
from sb_zebracpa.state.proofs import canonical_keys, verify_evidence
from .models import (AuthenticationInput, StateBoundContext, LatestFinalizedReference,
                     VerificationResult, VerificationTimings, Decision, Reason)
from .freshness import fresh, validate_delta
from .policy import RequiredDomainPolicy

class StateBoundVerifier:
    def __init__(self, base_authentication, key_deriver, record_predicate, *,
                 chain_id, contract_address, validator_ids, proof_verifier=None):
        uint(chain_id, 256, 'chain_id'); fixed(contract_address, 20, 'contract_address')
        ids = tuple(validator_ids)
        if len(ids) != 4 or len(set(ids)) != 4 or any(type(i) is not str or not i for i in ids):
            raise ValueError('four distinct trusted validator IDs required')
        self.base = base_authentication
        self.key_deriver = key_deriver
        self.record_predicate = record_predicate
        self.chain_id, self.contract_address = chain_id, contract_address
        self.validator_ids = frozenset(ids)
        self.proof_verifier = proof_verifier or self._proof

    @staticmethod
    def _proof(request, root, keys, evidence):
        return verify_evidence(root, keys, evidence)

    def _quorum(self, evidence):
        evidence.__post_init__()
        return evidence.required_quorum == 3 and set(evidence.agreeing_validator_ids) <= self.validator_ids

    def verify(self, auth_input, context, delta, policy=None):
        # Invalid configuration is a caller error, not an authentication decision.
        validate_delta(delta)
        if policy is not None and not isinstance(policy, RequiredDomainPolicy):
            raise ValueError('unsupported policy')
        start = perf_counter_ns(); timing = {}
        receipt = reference = None
        def result(decision, reason):
            lag = None if receipt is None or reference is None else reference.block_number-receipt.block_number
            return VerificationResult(decision, reason,
                None if receipt is None else receipt.registry_version,
                None if receipt is None else receipt.block_number,
                None if reference is None else reference.block_number, lag,
                VerificationTimings(**timing, T_total_cached_ns=perf_counter_ns()-start))
        def timed(name, function):
            begin = perf_counter_ns()
            try:
                return function()
            finally:
                timing[name] = perf_counter_ns()-begin
        try:
            if not isinstance(auth_input, AuthenticationInput) or not isinstance(context, StateBoundContext):
                raise ValueError('invalid request/context')
            if (type(auth_input.public_parameters) is not bytes or not isinstance(auth_input.ring, Ring)
                    or type(auth_input.ring.public_keys) is not tuple
                    or any(type(k) is not bytes for k in auth_input.ring.public_keys)
                    or not isinstance(auth_input.message, Message) or type(auth_input.message.payload) is not bytes
                    or not isinstance(auth_input.signature, Signature) or type(auth_input.signature.encoded) is not bytes):
                raise ValueError('invalid base input')
            keys = tuple(self.key_deriver(auth_input))
            canonical_keys(keys, sort=True)
            if len(keys) != len(auth_input.ring.public_keys):
                raise ValueError('key/ring size mismatch')
            for value, expected in ((context.anchor_receipt, AnchorReceipt),
                    (context.anchor_finality, QuorumFinalityEvidence),
                    (context.latest_finalized_reference, LatestFinalizedReference),
                    (context.state_evidence, (StateEvidence, RingStateEvidence))):
                if value is not None and not isinstance(value, expected):
                    raise ValueError('invalid context member')
        except (ValueError, TypeError, AttributeError):
            return result(Decision.REJECT, Reason.MALFORMED_REQUEST)
        try:
            valid = timed('T_base_verify_ns', lambda: self.base.verify(auth_input.public_parameters,
                auth_input.ring, auth_input.message, auth_input.signature))
        except (ValueError, TypeError, AttributeError, IndexError):
            valid = False
        if valid is not True:
            return result(Decision.REJECT, Reason.BASE_AUTH_INVALID)
        receipt = context.anchor_receipt
        if receipt is None:
            return result(Decision.DEFER, Reason.ANCHOR_RECEIPT_UNAVAILABLE)
        finality = context.anchor_finality
        if finality is None:
            return result(Decision.DEFER, Reason.FINALITY_EVIDENCE_UNAVAILABLE)
        try:
            receipt.__post_init__()
            consistent = (self._quorum(finality) and receipt.chain_id == self.chain_id
                and receipt.contract_address == self.contract_address
                and finality.block_number == receipt.block_number and finality.block_hash == receipt.block_hash)
        except (ValueError, TypeError, AttributeError):
            consistent = False
        if not consistent:
            return result(Decision.REJECT, Reason.FINALITY_EVIDENCE_MISMATCH)
        reference = context.latest_finalized_reference
        if reference is None:
            return result(Decision.DEFER, Reason.LATEST_REFERENCE_UNAVAILABLE)
        try:
            valid_reference = self._quorum(reference) and reference.chain_id == self.chain_id
        except (ValueError, TypeError, AttributeError):
            valid_reference = False
        if not valid_reference or (reference.block_number == receipt.block_number and reference.block_hash != receipt.block_hash):
            return result(Decision.REJECT, Reason.LATEST_REFERENCE_MISMATCH)
        is_fresh = timed('T_fresh_ns', lambda: fresh(receipt.block_number, reference.block_number, delta))
        if reference.block_number < receipt.block_number:
            return result(Decision.DEFER, Reason.REFERENCE_BEHIND_EVIDENCE)
        if not is_fresh:
            return result(Decision.REJECT, Reason.STALE_STATE)
        supplied = context.state_evidence
        if supplied is None:
            return result(Decision.DEFER, Reason.STATE_EVIDENCE_UNAVAILABLE)
        evidence = supplied.evidence if isinstance(supplied, RingStateEvidence) else supplied
        if evidence.registry_version != receipt.registry_version or evidence.root != receipt.application_state_root:
            return result(Decision.REJECT, Reason.STATE_ANCHOR_MISMATCH)
        if not timed('T_state_proof_verify_ns', lambda: self.proof_verifier(auth_input,
                receipt.application_state_root, keys, supplied)):
            return result(Decision.REJECT, Reason.STATE_PROOF_INVALID)
        def predicate():
            records = tuple(e.record for e in evidence.entries)
            failure = self.record_predicate(records)
            if failure is not None:
                return failure
            if policy is not None and not policy.satisfied(records):
                return Reason.DOMAIN_POLICY_MISMATCH
            return None
        failure = timed('T_predicate_ns', predicate)
        if failure is not None:
            return result(Decision.REJECT, failure)
        return result(Decision.ACCEPT, Reason.ACCEPT)
