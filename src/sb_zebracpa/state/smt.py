"""Path-compressed SMT: M leaves and M-1 branching nodes, no stored unary nodes."""
from dataclasses import dataclass
from .models import bytes32, VehicleStateRecord, SingleStateProof, SparseMerkleMultiProof
from .hashing import DEFAULTS, leaf_hash, node_hash
from .proofs import canonical_keys, bitmap_from, partition

@dataclass(frozen=True, slots=True)
class _Leaf:
    key: int
    record: VehicleStateRecord
    digest: bytes
    depth: int = 256

@dataclass(frozen=True, slots=True)
class _Branch:
    key: int
    depth: int
    left: object
    right: object
    digest: bytes
    left_hash: bytes
    right_hash: bytes

def _lift(node, target):
    if node is None:
        return DEFAULTS[target]
    value = node.digest
    for d in range(node.depth-1, target-1, -1):
        sibling = DEFAULTS[d+1]
        value = node_hash(d, sibling, value) if node.key & (1 << (255-d)) else node_hash(d, value, sibling)
    return value

def _branch(depth, left, right, *, left_hash=None, right_hash=None):
    lh = _lift(left, depth+1) if left_hash is None else left_hash
    rh = _lift(right, depth+1) if right_hash is None else right_hash
    return _Branch(left.key, depth, left, right, node_hash(depth, lh, rh), lh, rh)

def _children(node, depth):
    if node is None:
        return None, None
    if node.depth == depth:
        return node.left, node.right
    return (None, node) if node.key & (1 << (255-depth)) else (node, None)

class SparseMerkleTree:
    def __init__(self):
        self._node = None
        self._root = DEFAULTS[0]
        self.record_count = 0

    @property
    def root(self):
        return self._root

    @property
    def materialized_tree_nodes(self):
        return max(0, 2*self.record_count-1)

    def get(self, key):
        bytes32(key, "key"); k = int.from_bytes(key, "big"); node = self._node
        while node is not None:
            if (k ^ node.key) >> (256-node.depth):
                return None
            if node.depth == 256:
                return node.record
            node = node.right if k & (1 << (255-node.depth)) else node.left
        return None

    def set(self, key, record):
        bytes32(key, "key")
        if not isinstance(record, VehicleStateRecord):
            raise ValueError("Expected record")
        k = int.from_bytes(key, "big")
        leaf = _Leaf(k, record, leaf_hash(key, record))
        added = self.get(key) is None
        def insert(node):
            if node is None:
                return leaf
            common = 256 - (k ^ node.key).bit_length()
            if common < node.depth:
                return _branch(common, node, leaf) if k & (1 << (255-common)) else _branch(common, leaf, node)
            if node.depth == 256:
                return leaf
            if k & (1 << (255-node.depth)):
                return _branch(node.depth, node.left, insert(node.right), left_hash=node.left_hash)
            return _branch(node.depth, insert(node.left), node.right, right_hash=node.right_hash)
        node = insert(self._node)
        root = _lift(node, 0)
        # Publish only after all validation and hashing succeeds.
        self._node, self._root = node, root
        self.record_count += added

    def prove(self, key):
        bytes32(key, "key"); k = int.from_bytes(key, "big")
        node = self._node; flags = []; hashes = []
        for d in range(256):
            left, right = _children(node, d)
            node, sibling = (right, left) if k & (1 << (255-d)) else (left, right)
            value = _lift(sibling, d+1)
            present = value != DEFAULTS[d+1]
            flags.append(present)
            if present:
                hashes.append(value)
        return SingleStateProof(bitmap_from(flags), tuple(hashes))

    def prove_many(self, keys):
        keys = canonical_keys(keys, sort=True)
        values = [int.from_bytes(k, "big") for k in keys]
        flags = []; hashes = []
        def walk(node, d, lo, hi):
            if lo == hi:
                value = _lift(node, d); present = value != DEFAULTS[d]
                flags.append(present)
                if present:
                    hashes.append(value)
            elif d != 256:
                mid = partition(values, lo, hi, d)
                left, right = _children(node, d)
                walk(left, d+1, lo, mid)
                walk(right, d+1, mid, hi)
        walk(self._node, 0, 0, len(keys))
        return SparseMerkleMultiProof(len(keys), len(flags), bitmap_from(flags), tuple(hashes))

    def storage_stats(self):
        return {"record_count": self.record_count,
                "materialized_tree_nodes": self.materialized_tree_nodes,
                "root_bytes": 32, "serialized_record_bytes": 46*self.record_count}

    def inspect_structure(self):
        """Diagnostic actual node count, checking compressed-tree invariants."""
        def visit(node):
            if node is None:
                return 0
            if isinstance(node, _Leaf):
                assert node.depth == 256
                return 1
            assert node.left.depth > node.depth and node.right.depth > node.depth
            assert (node.left.key ^ node.right.key).bit_length() == 256-node.depth
            assert node.digest == node_hash(node.depth, _lift(node.left, node.depth+1),
                                           _lift(node.right, node.depth+1))
            return 1 + visit(node.left) + visit(node.right)
        count = visit(self._node)
        assert count == self.materialized_tree_nodes
        return count
