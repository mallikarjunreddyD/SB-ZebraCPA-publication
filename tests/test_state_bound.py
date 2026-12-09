"""Adversarial core semantics with real SMT proofs and a unit-only base stub."""
import unittest
from dataclasses import replace, FrozenInstanceError
from sb_zebracpa.common.models import Ring, Message, Signature
from sb_zebracpa.state.registry import VehicleStateRegistry
from sb_zebracpa.state.hashing import derive_registry_key
from sb_zebracpa.state.proofs import verify_evidence
from sb_zebracpa.ledger.models import AnchorReceipt, QuorumFinalityEvidence
from sb_zebracpa.ledger.rpc import RpcError
from sb_zebracpa.state_bound import *
IDS=('v1','v2','v3','v4'); ADDRESS=b'a'*20; HASH=b'h'*32
class UnitBase:
    def verify(self, pp, ring, message, signature):
        return signature.encoded == b'valid'

class StateBoundCoreTests(unittest.TestCase):
    def setUp(self):
        self.keys=tuple(derive_registry_key(bytes([i])) for i in range(3))
        self.registry=VehicleStateRegistry()
        for key in self.keys:self.registry.register(key,7,bytes(32))
        self.verifier=StateBoundVerifier(UnitBase(),lambda r:r.ring.public_keys,
            __import__('sb_zebracpa.state_bound.policy',fromlist=['active_records']).active_records,
            chain_id=1337,contract_address=ADDRESS,validator_ids=IDS)
        self.request=AuthenticationInput(b'pp',Ring(self.keys),Message(b'message'),Signature(b'valid'))
        self.context=self.make_context()
    def make_context(self):
        snapshot=self.registry.snapshot()
        return StateBoundContext(AnchorReceipt(snapshot.version,snapshot.root,b't'*32,100,HASH,ADDRESS,1337,1000),
            QuorumFinalityEvidence(100,HASH,IDS,3,4),
            LatestFinalizedReference(1337,102,b'z'*32,IDS,3,4,1),self.registry.prove_many(self.keys))
    def check(self, context=None, decision=Decision.ACCEPT, reason=Reason.ACCEPT, delta=2, request=None, policy=None):
        result=self.verifier.verify(request or self.request,context or self.context,delta,policy)
        self.assertEqual((result.decision,result.reason),(decision,reason))
        return result
    def test_fresh_boundaries(self):
        for lag,expected in ((-1,False),(0,True),(1,True),(2,True),(3,False)):
            self.assertEqual(fresh(100,100+lag,2),expected)
        self.assertTrue(fresh(100,100,0));self.assertTrue(fresh(0,2**255,2**256))
    def test_invalid_delta(self):
        for delta in (-1,True,1.0,'2',None):
            with self.subTest(delta=delta),self.assertRaises(ValueError):self.verifier.verify(self.request,self.context,delta)
    def test_fresh_accept_and_timing(self):
        r=self.check(policy=RequiredDomainPolicy(7))
        self.assertEqual(r.state_lag_blocks,2)
        self.assertGreater(r.timings.T_base_verify_ns,0)
        self.assertGreater(r.timings.T_state_proof_verify_ns,0)
        self.assertGreater(r.timings.T_predicate_ns,0)
        self.assertGreaterEqual(r.timings.T_total_cached_ns,r.timings.T_base_verify_ns)
        self.assertEqual(r.timings.T_total_online_ns,0)
        equal=replace(self.context,latest_finalized_reference=replace(self.context.latest_finalized_reference,block_number=100,block_hash=HASH))
        self.check(equal,delta=0)
    def test_finalized_stale_proof_still_valid(self):
        self.assertTrue(verify_evidence(self.context.anchor_receipt.application_state_root,self.keys,self.context.state_evidence))
        self.check(decision=Decision.REJECT,reason=Reason.STALE_STATE,delta=1)
    def test_reference_behind(self):
        ref=replace(self.context.latest_finalized_reference,block_number=99)
        self.check(replace(self.context,latest_finalized_reference=ref),Decision.DEFER,Reason.REFERENCE_BEHIND_EVIDENCE)
    def test_individually_unavailable(self):
        for field,reason in (('anchor_receipt',Reason.ANCHOR_RECEIPT_UNAVAILABLE),
                ('anchor_finality',Reason.FINALITY_EVIDENCE_UNAVAILABLE),
                ('latest_finalized_reference',Reason.LATEST_REFERENCE_UNAVAILABLE),
                ('state_evidence',Reason.STATE_EVIDENCE_UNAVAILABLE)):
            with self.subTest(field=field):self.check(replace(self.context,**{field:None}),Decision.DEFER,reason)
    def test_non_bypassable(self):
        self.check(StateBoundContext(),Decision.DEFER,Reason.ANCHOR_RECEIPT_UNAVAILABLE)
    def test_invalid_base_has_priority(self):
        bad=replace(self.request,signature=Signature(b'invalid'))
        self.check(StateBoundContext(),Decision.REJECT,Reason.BASE_AUTH_INVALID,request=bad)
    def test_same_root_wrong_version(self):
        evidence=replace(self.context.state_evidence,registry_version=999)
        self.check(replace(self.context,state_evidence=evidence),Decision.REJECT,Reason.STATE_ANCHOR_MISMATCH)
    def test_same_version_wrong_root(self):
        evidence=replace(self.context.state_evidence,root=b'x'*32)
        self.check(replace(self.context,state_evidence=evidence),Decision.REJECT,Reason.STATE_ANCHOR_MISMATCH)
    def test_individually_valid_different_snapshot(self):
        self.registry.update(self.keys[0],domain_id=8)
        self.check(replace(self.make_context(),state_evidence=self.context.state_evidence),Decision.REJECT,Reason.STATE_ANCHOR_MISMATCH)
    def test_finality_hash_height_mismatch(self):
        for f in (replace(self.context.anchor_finality,block_number=101),replace(self.context.anchor_finality,block_hash=b'x'*32)):
            self.check(replace(self.context,anchor_finality=f),Decision.REJECT,Reason.FINALITY_EVIDENCE_MISMATCH)
    def test_untrusted_validator_ids(self):
        f=replace(self.context.anchor_finality,agreeing_validator_ids=('a','b','c','d'))
        self.check(replace(self.context,anchor_finality=f),Decision.REJECT,Reason.FINALITY_EVIDENCE_MISMATCH)
    def test_wrong_chain_and_contract(self):
        for receipt in (replace(self.context.anchor_receipt,chain_id=1),replace(self.context.anchor_receipt,contract_address=b'x'*20)):
            self.check(replace(self.context,anchor_receipt=receipt),Decision.REJECT,Reason.FINALITY_EVIDENCE_MISMATCH)
    def test_reference_chain_hash_and_ids(self):
        ref=self.context.latest_finalized_reference
        for bad in (replace(ref,chain_id=1),replace(ref,agreeing_validator_ids=('a','b','c','d')),
                    replace(ref,block_number=100,block_hash=b'x'*32)):
            self.check(replace(self.context,latest_finalized_reference=bad),Decision.REJECT,Reason.LATEST_REFERENCE_MISMATCH)
    def test_revoked_with_valid_proof(self):
        self.registry.revoke(self.keys[1]);context=self.make_context()
        self.assertTrue(verify_evidence(context.anchor_receipt.application_state_root,self.keys,context.state_evidence))
        self.check(context,Decision.REJECT,Reason.REVOKED_KEY)
    def test_authenticated_absence(self):
        self.registry=VehicleStateRegistry()
        for key in self.keys[1:]:self.registry.register(key,7,bytes(32))
        context=self.make_context()
        self.assertTrue(verify_evidence(context.anchor_receipt.application_state_root,self.keys,context.state_evidence))
        self.check(context,Decision.REJECT,Reason.STATE_ENTRY_MISSING)
    def test_policy_success_and_mismatch(self):
        self.check(policy=RequiredDomainPolicy(7))
        self.registry.update(self.keys[1],domain_id=8)
        self.check(self.make_context(),Decision.REJECT,Reason.DOMAIN_POLICY_MISMATCH,policy=RequiredDomainPolicy(7))
    def test_tampered_record_fails_proof_before_policy(self):
        e=self.context.state_evidence;entries=list(e.entries)
        entries[0]=replace(entries[0],record=replace(entries[0].record,domain_id=8))
        self.check(replace(self.context,state_evidence=replace(e,entries=tuple(entries))),Decision.REJECT,Reason.STATE_PROOF_INVALID,policy=RequiredDomainPolicy(7))
    def test_missing_extra_duplicate_keys(self):
        e=self.context.state_evidence
        for keys in (self.keys[:-1],self.keys+(derive_registry_key(b'extra'),)):
            self.check(request=replace(self.request,ring=Ring(keys)),decision=Decision.REJECT,reason=Reason.STATE_PROOF_INVALID)
        self.check(request=replace(self.request,ring=Ring(self.keys+(self.keys[0],))),decision=Decision.REJECT,reason=Reason.MALFORMED_REQUEST)
    def test_models_and_policy_validation(self):
        with self.assertRaises(FrozenInstanceError):self.context.anchor_receipt=None
        with self.assertRaises(ValueError):RequiredDomainPolicy(True)
        with self.assertRaises(ValueError):replace(self.context.latest_finalized_reference,agreeing_validator_ids=('v1','v2'))
        with self.assertRaises(ValueError):replace(self.context.latest_finalized_reference,block_hash=bytes(31))
    def test_malformed_request(self):
        self.check(request=replace(self.request,message=b'wrong'),decision=Decision.REJECT,reason=Reason.MALFORMED_REQUEST)
        self.assertEqual(self.verifier.verify(None,None,2).reason,Reason.MALFORMED_REQUEST)
    def test_online_refresh_and_failure(self):
        class Finality:
            def observe_finality(inner,receipt):return self.context.anchor_finality
        class Latest:
            calls=0
            def observe(inner):
                inner.calls+=1
                return self.context.latest_finalized_reference if inner.calls==1 else None
        latest=Latest();service=OnlineVerificationService(self.verifier,Finality(),latest)
        first=service.verify_online(self.request,self.context.anchor_receipt,self.context.state_evidence,2)
        second=service.verify_online(self.request,self.context.anchor_receipt,self.context.state_evidence,2)
        self.assertEqual(first.decision,Decision.ACCEPT)
        self.assertEqual(second.reason,Reason.LATEST_REFERENCE_UNAVAILABLE)
        self.assertGreater(first.timings.T_total_online_ns,first.timings.T_total_cached_ns)
    def test_online_transport_failure_defers(self):
        class Failed:
            def observe_finality(self,receipt):raise RpcError('offline')
            def observe(self):raise TimeoutError('offline')
        result=OnlineVerificationService(self.verifier,Failed(),Failed()).verify_online(self.request,self.context.anchor_receipt,self.context.state_evidence,2)
        self.assertEqual((result.decision,result.reason),(Decision.DEFER,Reason.FINALITY_EVIDENCE_UNAVAILABLE))
