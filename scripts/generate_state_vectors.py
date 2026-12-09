"""Generate deterministic Phase-3 wire vectors; no native backend or random inputs."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from sb_zebracpa.state.hashing import derive_registry_key,DEFAULTS,leaf_hash,record_hash
from sb_zebracpa.state.models import VehicleStateRecord,RecordStatus
from sb_zebracpa.state.records import encode_record
from sb_zebracpa.state.smt import SparseMerkleTree
from sb_zebracpa.state.reference_smt import ReferenceSMT
from sb_zebracpa.state.serialization import encode_single,encode_multiproof

def generate():
    tree=SparseMerkleTree();reference=ReferenceSMT();records=[]
    for i,material in enumerate((b"vehicle-A",b"vehicle-B",b"vehicle-C")):
        key=derive_registry_key(material)
        rec=VehicleStateRecord(RecordStatus.REVOKED if i==1 else RecordStatus.ACTIVE,i+1,100+i,bytes([i])*32)
        tree.set(key,rec);reference.set(key,rec)
        records.append(dict(material_hex=material.hex(),namespace=1,key_hex=key.hex(),
            record_hex=encode_record(rec).hex(),record_hash_hex=record_hash(rec).hex(),
            leaf_hash_hex=leaf_hash(key,rec).hex()))
    assert tree.root==reference.root
    keys=sorted([bytes.fromhex(r["key_hex"]) for r in records]+[derive_registry_key(b"absent-D")])
    singles=[dict(key_hex=k.hex(),record_hex=None if tree.get(k) is None else encode_record(tree.get(k)).hex(),
                  proof_hex=encode_single(tree.prove(k)).hex()) for k in keys]
    return dict(format="SB-BAuth state wire vectors v1",defaults_hex=[h.hex() for h in DEFAULTS],
        records=records,absent_material_hex=b"absent-D".hex(),root_hex=tree.root.hex(),
        singles=singles,multi=dict(keys_hex=[k.hex() for k in keys],
            records_hex=[None if tree.get(k) is None else encode_record(tree.get(k)).hex() for k in keys],
            proof_hex=encode_multiproof(tree.prove_many(keys),keys).hex()))
if __name__=="__main__":
    (ROOT/"tests/state_vectors.json").write_text(json.dumps(generate(),indent=2)+"\n")
