"""SHA-256 application-state domains; depth 0=root, depth 256=leaf."""
from hashlib import sha256
from enum import IntEnum
from .models import bytes32, uint
from .records import encode_record

DOMAIN_KEY = b"SB-BAuth/key/v1"
DOMAIN_EMPTY = b"SB-BAuth/empty-leaf/v1"
DOMAIN_LEAF = b"SB-BAuth/leaf/v1"
DOMAIN_NODE = b"SB-BAuth/node/v1"
DOMAIN_RECORD = b"SB-BAuth/record/v1"

class Namespace(IntEnum):
    VEHICLE = 1
    POLICY = 2  # Reserved namespace only; no policy record implementation.

def derive_registry_key(key_material, namespace=Namespace.VEHICLE):
    if type(key_material) is not bytes:
        raise ValueError("Key material must be immutable bytes")
    if not isinstance(namespace, Namespace):
        raise ValueError("Unknown namespace")
    uint(len(key_material), 32, "key material length")
    return sha256(DOMAIN_KEY + bytes([namespace]) +
                  len(key_material).to_bytes(4, "big") + key_material).digest()

def record_hash(record):
    return sha256(DOMAIN_RECORD + encode_record(record)).digest()

def leaf_hash(key, record):
    bytes32(key, "key")
    return sha256(DOMAIN_LEAF + key + encode_record(record)).digest()

def node_hash(depth, left, right):
    if type(depth) is not int or not 0 <= depth < 256:
        raise ValueError("Internal depth must be 0..255")
    bytes32(left); bytes32(right)
    return sha256(DOMAIN_NODE + depth.to_bytes(2, "big") + left + right).digest()

def _defaults():
    values = [b""]*257
    values[256] = sha256(DOMAIN_EMPTY).digest()
    for d in range(255, -1, -1):
        values[d] = node_hash(d, values[d+1], values[d+1])
    return tuple(values)

DEFAULTS = _defaults()
