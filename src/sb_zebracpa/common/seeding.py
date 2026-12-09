import hashlib
import json

def trial_seed(master_seed: int, experiment_id: str, parameters: dict,
               repetition: int) -> int:
    """Stable across processes/order. Workload seed, never a crypto RNG."""
    payload = json.dumps([master_seed, experiment_id, parameters, repetition],
                         sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")
