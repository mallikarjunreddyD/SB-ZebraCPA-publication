import json,random,sys,unittest
from pathlib import Path
from sb_zebracpa.state.serialization import decode_single,decode_multiproof,encode_single,encode_multiproof
from sb_zebracpa.state.records import decode_record
from sb_zebracpa.state.proofs import verify_proof,verify_multiproof
ROOT=Path(__file__).resolve().parents[1]
class StateWireVectorTests(unittest.TestCase):
    def test_frozen_vectors(self):
        sys.path.insert(0,str(ROOT/"scripts"))
        from generate_state_vectors import generate
        data=json.loads((ROOT/"tests/state_vectors.json").read_text())
        self.assertEqual(generate(),data)
        root=bytes.fromhex(data["root_hex"])
        for entry in data["singles"]:
            key=bytes.fromhex(entry["key_hex"])
            record=None if entry["record_hex"] is None else decode_record(bytes.fromhex(entry["record_hex"]))
            encoded=bytes.fromhex(entry["proof_hex"]);proof=decode_single(encoded)
            self.assertEqual(encode_single(proof),encoded)
            self.assertTrue(verify_proof(root,key,record,proof))
        multi=data["multi"];keys=tuple(bytes.fromhex(k) for k in multi["keys_hex"])
        records=tuple(None if r is None else decode_record(bytes.fromhex(r)) for r in multi["records_hex"])
        encoded=bytes.fromhex(multi["proof_hex"]);proof=decode_multiproof(encoded,keys)
        self.assertEqual(encode_multiproof(proof,keys),encoded)
        self.assertTrue(verify_multiproof(root,keys,records,proof))

    def test_deterministic_wire_mutation_fuzz(self):
        data=json.loads((ROOT/"tests/state_vectors.json").read_text());rng=random.Random(921)
        root=bytes.fromhex(data["root_hex"]);m=data["multi"]
        keys=tuple(bytes.fromhex(k) for k in m["keys_hex"])
        records=tuple(None if r is None else decode_record(bytes.fromhex(r)) for r in m["records_hex"])
        for kind in ("single","multi"):
            entry=data["singles"][0] if kind=="single" else m
            original=bytes.fromhex(entry["proof_hex"])
            for _ in range(150):
                damaged=bytearray(original);index=rng.randrange(len(damaged));damaged[index]^=1<<rng.randrange(8)
                try:
                    if kind=="single":
                        proof=decode_single(bytes(damaged));key=bytes.fromhex(entry["key_hex"])
                        rec=None if entry["record_hex"] is None else decode_record(bytes.fromhex(entry["record_hex"]))
                        valid=verify_proof(root,key,rec,proof)
                    else:
                        proof=decode_multiproof(bytes(damaged),keys)
                        valid=verify_multiproof(root,keys,records,proof)
                except ValueError:continue
                self.assertFalse(valid)
