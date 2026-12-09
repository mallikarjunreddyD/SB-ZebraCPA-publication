"""Actual frozen Phase-2 signatures at N=6/10/20 with real Phase-3 multiproofs."""
import json,unittest
from dataclasses import replace
from sb_zebracpa.common.models import Ring, Message, Signature
from sb_zebracpa.zebracpa.adapter import ZebraCPAAuthentication
from sb_zebracpa.state.registry import VehicleStateRegistry
from sb_zebracpa.state.integration import prove_ring,vehicle_registry_key,verify_ring_state
from sb_zebracpa.ledger.models import AnchorReceipt,QuorumFinalityEvidence
from sb_zebracpa.state_bound import *
IDS=('v1','v2','v3','v4');ADDRESS=b'a'*20;HASH=b'h'*32
class ZebraCPAStateBoundTests(unittest.TestCase):
    def test_actual_rings_accept_and_adversarial_changes(self):
        for n in (6,10,20):
            with self.subTest(N=n):
                auth=ZebraCPAAuthentication()
                try:
                    pp=auth.setup(json.dumps(dict(N=n,tau_a=2,tau_rs=2)).encode())
                    pairs=[auth.keygen(pp) for _ in range(n)];ring=Ring(tuple(p.public_key for p in pairs))
                    message=Message(b'Phase5 integration');sig=auth.sign(pp,pairs[n//2],ring,message)
                    self.assertTrue(auth.verify(pp,ring,message,sig))
                    request=AuthenticationInput(pp,ring,message,sig)
                    registry=VehicleStateRegistry();keys=tuple(vehicle_registry_key(pk) for pk in ring.public_keys)
                    for key in keys:registry.register(key,7,bytes(32))
                    verifier=ZebraCPAStateBoundVerifier(auth,chain_id=1337,contract_address=ADDRESS,validator_ids=IDS)
                    def context(registry):
                        snapshot=registry.snapshot()
                        return StateBoundContext(AnchorReceipt(snapshot.version,snapshot.root,b't'*32,100,HASH,ADDRESS,1337,1000),
                            QuorumFinalityEvidence(100,HASH,IDS,3,4),LatestFinalizedReference(1337,102,b'z'*32,IDS,3,4,1),
                            prove_ring(registry,ring.public_keys))
                    old=context(registry)
                    def check(ctx,reason,req=request,delta=2,policy=None):
                        result=verifier.verify(req,ctx,delta,policy)
                        self.assertEqual(result.reason,reason)
                        self.assertEqual(result.decision,Decision.ACCEPT if reason is Reason.ACCEPT else Decision.REJECT)
                    check(old,Reason.ACCEPT,policy=RequiredDomainPolicy(7))
                    check(old,Reason.BASE_AUTH_INVALID,replace(request,message=Message(b'tampered')))
                    check(old,Reason.BASE_AUTH_INVALID,replace(request,signature=Signature(sig.encoded[:-1])))
                    check(old,Reason.BASE_AUTH_INVALID,replace(request,ring=Ring(ring.public_keys[::-1])))
                    check(old,Reason.STALE_STATE,delta=1)
                    self.assertTrue(verify_ring_state(old.anchor_receipt.application_state_root,ring.public_keys,old.state_evidence))
                    check(old,Reason.DOMAIN_POLICY_MISMATCH,policy=RequiredDomainPolicy(8))
                    check(replace(old,state_evidence=replace(old.state_evidence,evidence=replace(old.state_evidence.evidence,root=b'x'*32))),Reason.STATE_ANCHOR_MISMATCH)
                    bad_mapping=replace(old.state_evidence,caller_to_canonical=tuple(reversed(old.state_evidence.caller_to_canonical)))
                    check(replace(old,state_evidence=bad_mapping),Reason.STATE_PROOF_INVALID)
                    registry.revoke(keys[0]);revoked=context(registry)
                    self.assertTrue(verify_ring_state(revoked.anchor_receipt.application_state_root,ring.public_keys,revoked.state_evidence))
                    check(revoked,Reason.REVOKED_KEY)
                    missing=VehicleStateRegistry()
                    for key in keys[1:]:missing.register(key,7,bytes(32))
                    check(context(missing),Reason.STATE_ENTRY_MISSING)
                    result=verifier.verify(request,StateBoundContext(),2)
                    self.assertEqual(result.decision,Decision.DEFER)
                finally:auth.close()
