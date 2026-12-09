"""Canonical query topology and proof verification against an external root."""
from .hashing import DEFAULTS, leaf_hash, node_hash
from .models import (bytes32, MAX_QUERIES, SingleStateProof, SparseMerkleMultiProof,
                     VehicleStateRecord, StateEvidence)

def canonical_keys(keys, *, sort=False):
    keys = tuple(keys)
    if not 1 <= len(keys) <= MAX_QUERIES:
        raise ValueError("Query count outside supported bounds")
    for key in keys:
        bytes32(key, "key")
    if len(set(keys)) != len(keys):
        raise ValueError("Duplicate query keys")
    ordered = tuple(sorted(keys))
    if not sort and keys != ordered:
        raise ValueError("Queries must be in canonical ascending order")
    return ordered

def bit(bitmap, i):
    return (bitmap[i//8] >> (7-i%8)) & 1

def bitmap_from(flags):
    out = bytearray((len(flags)+7)//8)
    for i, present in enumerate(flags):
        if present:
            out[i//8] |= 1 << (7-i%8)
    return bytes(out)

def partition(values, lo, hi, depth):
    """Sorted 256-bit keys: split the current common prefix at its next bit."""
    mask = 1 << (255-depth)
    left, right = lo, hi
    while left < right:
        mid = (left+right)//2
        if values[mid] & mask:
            right = mid
        else:
            left = mid+1
    return left

def frontier_depths(keys):
    keys = canonical_keys(keys)
    values = [int.from_bytes(k, "big") for k in keys]
    out = []
    def walk(d, lo, hi):
        if lo == hi:
            out.append(d)
        elif d != 256:
            mid = partition(values, lo, hi, d)
            walk(d+1, lo, mid)
            walk(d+1, mid, hi)
    walk(0, 0, len(keys))
    return tuple(out)

def validate_single(proof):
    if not isinstance(proof, SingleStateProof):
        raise ValueError("Wrong proof type")
    proof.__post_init__()
    j = 0
    for d in range(256):
        if bit(proof.bitmap, d):
            if proof.hashes[j] == DEFAULTS[d+1]:
                raise ValueError("Explicit default sibling is noncanonical")
            j += 1

def validate_multi(proof, keys):
    keys = canonical_keys(keys)
    if not isinstance(proof, SparseMerkleMultiProof):
        raise ValueError("Wrong proof type")
    proof.__post_init__()
    depths = frontier_depths(keys)
    if proof.query_count != len(keys) or proof.frontier_count != len(depths):
        raise ValueError("Proof topology does not match queries")
    j = 0
    for i, d in enumerate(depths):
        if bit(proof.bitmap, i):
            if proof.hashes[j] == DEFAULTS[d]:
                raise ValueError("Explicit default frontier is noncanonical")
            j += 1
    return keys

def verify_proof(expected_root, key, record, proof):
    try:
        bytes32(expected_root, "expected root"); bytes32(key, "key")
        validate_single(proof)
        value = DEFAULTS[256] if record is None else leaf_hash(key, record)
        path = int.from_bytes(key, "big")
        siblings = iter(proof.hashes)
        expanded = [next(siblings) if bit(proof.bitmap, d) else DEFAULTS[d+1]
                    for d in range(256)]
        for d in range(255, -1, -1):
            sibling = expanded[d]
            value = node_hash(d, sibling, value) if path & (1 << (255-d)) else node_hash(d, value, sibling)
        return value == expected_root
    except (ValueError, TypeError, AttributeError, IndexError, StopIteration):
        return False

def verify_multiproof(expected_root, keys, records, proof):
    try:
        bytes32(expected_root, "expected root")
        keys = validate_multi(proof, keys)
        records = tuple(records)
        if len(records) != len(keys):
            return False
        values = [int.from_bytes(k, "big") for k in keys]
        cursor = hash_cursor = 0
        def walk(d, lo, hi):
            nonlocal cursor, hash_cursor
            if lo == hi:
                present = bit(proof.bitmap, cursor); cursor += 1
                if not present:
                    return DEFAULTS[d]
                value = proof.hashes[hash_cursor]; hash_cursor += 1
                return value
            if d == 256:
                return DEFAULTS[256] if records[lo] is None else leaf_hash(keys[lo], records[lo])
            mid = partition(values, lo, hi, d)
            return node_hash(d, walk(d+1, lo, mid), walk(d+1, mid, hi))
        root = walk(0, 0, len(keys))
        return (root == expected_root and cursor == proof.frontier_count
                and hash_cursor == len(proof.hashes))
    except (ValueError, TypeError, AttributeError, IndexError, StopIteration):
        return False

def verify_evidence(expected_root, keys, evidence):
    """Version is descriptive; no comparison with a current/local version."""
    try:
        bytes32(expected_root, "expected root")
        keys = canonical_keys(keys, sort=True)
        if not isinstance(evidence, StateEvidence):
            return False
        evidence.__post_init__()
        if evidence.root != expected_root or tuple(e.key for e in evidence.entries) != keys:
            return False
        records = tuple(e.record for e in evidence.entries)
        if isinstance(evidence.proof, SingleStateProof):
            return verify_proof(expected_root, keys[0], records[0], evidence.proof)
        return verify_multiproof(expected_root, keys, records, evidence.proof)
    except (ValueError, TypeError, AttributeError):
        return False
