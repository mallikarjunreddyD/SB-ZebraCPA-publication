import hashlib
import json
from pathlib import Path
import sys
import unittest
from sb_zebracpa.zebracpa.backend import ZebraCPA
from sb_zebracpa.zebracpa.adapter import ZebraCPAAuthentication
from sb_zebracpa.common.models import Ring,Message
ROOT=Path(__file__).resolve().parents[1]

class IntegrationTests(unittest.TestCase):
    def test_frozen_vectors(self):
        sys.path.insert(0,str(ROOT/"scripts"))
        from generate_zebracpa_vectors import generate
        self.assertEqual(generate(),json.loads((ROOT/"tests/zebracpa_vectors.json").read_text()))

    def test_batch_keygen_matches_single_stream(self):
        for n in (6,10,20):
            with ZebraCPA(n,2,2,test_seed=bytes(32)) as a,ZebraCPA(n,2,2,test_seed=bytes(32)) as b:
                batch,ms=a.keygen_ring()
                single=[b.keygen() for _ in range(n)]
                self.assertGreater(ms,0)
                self.assertEqual([k.public_key for k in batch],[k.public_key for k in single])
                self.assertEqual([k.secret_key for k in batch],[k.secret_key for k in single])

    def test_phase1_adapter(self):
        adapter=ZebraCPAAuthentication()
        try:
            pp=adapter.setup(b'{"N":6,"tau_a":2,"tau_rs":2}')
            keys=[adapter.keygen(pp) for _ in range(6)]
            ring=Ring(tuple(k.public_key for k in keys));msg=Message(b"adapter")
            signature=adapter.sign(pp,keys[3],ring,msg)
            self.assertTrue(adapter.verify(pp,ring,msg,signature))
            self.assertFalse(adapter.verify(pp,ring,Message(b"changed"),signature))
            self.assertFalse(adapter.verify(b"wrong",ring,msg,signature))
        finally:adapter.close()
