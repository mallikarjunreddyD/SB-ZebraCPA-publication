import hashlib
import unittest
from dataclasses import replace
from sb_zebracpa.zebracpa.backend import ZebraCPA
from sb_zebracpa.state.integration import vehicle_registry_key, prove_ring, verify_ring_state
from sb_zebracpa.state.registry import VehicleStateRegistry
from sb_zebracpa.state.hashing import derive_registry_key
from sb_zebracpa.state.models import RecordStatus
from sb_zebracpa.state.serialization import encode_single, encode_multiproof

class ZebraCPAStateTests(unittest.TestCase):
    def test_actual_rings_order_and_revocation(self):
        for n in (6,10,20):
            with ZebraCPA(n,2,2,test_seed=hashlib.sha256(f"Phase3/{n}".encode()).digest()) as crypto:
                pairs=[crypto.keygen() for _ in range(n)]
                public=[pair.public_key for pair in pairs]
                original=list(public)
                keys=[vehicle_registry_key(pk) for pk in public]
                self.assertEqual(keys,[vehicle_registry_key(pair) for pair in pairs])
                self.assertEqual(keys,[derive_registry_key(pk) for pk in public])
                registry=VehicleStateRegistry()
                for i,key in enumerate(keys):registry.register(key,i,bytes([i])*32)
                old=registry.snapshot();evidence=prove_ring(registry,public)
                self.assertEqual(public,original)
                self.assertTrue(verify_ring_state(old.root,public,evidence))
                self.assertTrue(all(r.status==RecordStatus.ACTIVE for r in evidence.records_in_ring_order))
                self.assertEqual([r.domain_id for r in evidence.records_in_ring_order],list(range(n)))
                self.assertFalse(verify_ring_state(old.root,public[::-1],evidence))
                # A caller can explicitly request its own order; the ZebraCPA ring is never sorted.
                reverse=prove_ring(registry,public[::-1])
                self.assertTrue(verify_ring_state(old.root,public[::-1],reverse))
                canonical=tuple(e.key for e in evidence.evidence.entries)
                single=sum(len(encode_single(registry.prove(k).proof)) for k in keys)
                multi=len(encode_multiproof(evidence.evidence.proof,canonical))
                self.assertLessEqual(multi,single)
                chosen=n//2;registry.revoke(keys[chosen]);new=registry.snapshot()
                self.assertTrue(verify_ring_state(old.root,public,evidence))
                self.assertFalse(verify_ring_state(new.root,public,evidence))
                updated=prove_ring(registry,public)
                self.assertTrue(verify_ring_state(new.root,public,updated))
                self.assertEqual([i for i,r in enumerate(updated.records_in_ring_order)
                                  if r.status==RecordStatus.REVOKED],[chosen])
                self.assertEqual(public,original)

    def test_public_byte_strictness_and_no_secret_dependency(self):
        class PublicOnly:
            @property
            def public_key(self):return bytes(2944)
            @property
            def secret_key(self):raise AssertionError("Secret key accessed")
        self.assertEqual(vehicle_registry_key(PublicOnly()),derive_registry_key(bytes(2944)))
        for bad in (bytes(2943),bytes(2945),b"\xff"*2944):
            with self.assertRaises(ValueError):vehicle_registry_key(bad)
        reg=VehicleStateRegistry()
        with self.assertRaises(ValueError):prove_ring(reg,[bytes(2944),bytes(2944)])
