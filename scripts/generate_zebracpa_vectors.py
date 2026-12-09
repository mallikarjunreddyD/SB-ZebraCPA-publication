"""Explicit test-only deterministic vectors; never writes secret keys."""
import sys,json,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from sb_zebracpa.zebracpa.backend import ZebraCPA
def generate():
    settings=json.loads((ROOT/"configs/zebracpa.json").read_text());rows=[]
    for n in (6,10,20):
        for signer in (0,n//2,n-1):
            seed=hashlib.sha256(f"ZebraCPA/vector/v1/{n}/{signer}".encode()).digest()
            message=hashlib.shake_256(b"vector-message"+seed).digest(5120)
            with ZebraCPA(n,settings["tau_a"],settings["tau_rs"],test_seed=seed) as c:
                keys=[c.keygen() for _ in range(n)]
                signed=c.sign(message,keys,signer,max_attempts=10000)
                rows.append(dict(parameter_set=c.parameter_id,N=n,seed=seed.hex(),signer=signer,
                    message_sha256=hashlib.sha256(message).hexdigest(),
                    ring_sha256=hashlib.sha256(b"".join(k.public_key for k in keys)).hexdigest(),
                    signature_sha256=hashlib.sha256(signed.signature).hexdigest(),
                    verified=c.verify(message,keys,signed.signature)[0],attempts=signed.attempts))
    return rows
if __name__=="__main__":
    (ROOT/"tests/zebracpa_vectors.json").write_text(json.dumps(generate(),indent=2)+"\n")
