"""Small-test oracle: explicit nodes at every depth, intentionally uncompressed."""
from .hashing import DEFAULTS, leaf_hash, node_hash
from .models import bytes32, SingleStateProof
from .proofs import bitmap_from

class ReferenceSMT:
    def __init__(self):
        self.nodes = {}
        self.records = {}

    @property
    def root(self):
        return self.nodes.get((0, 0), DEFAULTS[0])

    def get(self, key):
        return self.records.get(key)

    def set(self, key, record):
        bytes32(key, "key")
        index = int.from_bytes(key, "big")
        value = leaf_hash(key, record)
        self.records[key] = record
        self.nodes[256, index] = value
        for d in range(255, -1, -1):
            index >>= 1
            self.nodes[d, index] = node_hash(d,
                self.nodes.get((d+1, 2*index), DEFAULTS[d+1]),
                self.nodes.get((d+1, 2*index+1), DEFAULTS[d+1]))

    def prove(self, key):
        bytes32(key, "key")
        k = int.from_bytes(key, "big"); flags = []; hashes = []
        for d in range(256):
            sibling = self.nodes.get((d+1, (k >> (255-d)) ^ 1), DEFAULTS[d+1])
            present = sibling != DEFAULTS[d+1]
            flags.append(present)
            if present:
                hashes.append(sibling)
        return SingleStateProof(bitmap_from(flags), tuple(hashes))
