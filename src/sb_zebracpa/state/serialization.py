"""Strict proof wire formats; query keys/records are supplied separately."""
import struct
from .models import SingleStateProof, SparseMerkleMultiProof, MAX_QUERIES
from .proofs import validate_single, validate_multi, canonical_keys, frontier_depths
from .records import encode_record, decode_record

def encode_single(proof):
    validate_single(proof)
    return b"SBSP\x01" + proof.bitmap + struct.pack(">H", len(proof.hashes)) + b"".join(proof.hashes)

def decode_single(data):
    if type(data) is not bytes or len(data) < 39 or data[:5] != b"SBSP\x01":
        raise ValueError("Invalid single-proof header/length")
    count = int.from_bytes(data[37:39], "big")
    if count > 256 or len(data) != 39+32*count:
        raise ValueError("Invalid single-proof hash count/length")
    proof = SingleStateProof(data[5:37], tuple(data[i:i+32] for i in range(39, len(data), 32)))
    validate_single(proof)
    return proof

def encode_multiproof(proof, keys):
    validate_multi(proof, keys)
    return (b"SBMP\x01" + struct.pack(">HII", proof.query_count, proof.frontier_count, len(proof.hashes))
            + proof.bitmap + b"".join(proof.hashes))

def decode_multiproof(data, keys):
    keys = canonical_keys(keys)
    if type(data) is not bytes or len(data) < 15 or data[:5] != b"SBMP\x01":
        raise ValueError("Invalid multiproof header/length")
    count, frontier, hashes = struct.unpack(">HII", data[5:15])
    if count != len(keys) or frontier > 256*count or hashes > frontier:
        raise ValueError("Invalid multiproof counts")
    bitmap_length = (frontier+7)//8
    if len(data) != 15+bitmap_length+32*hashes:
        raise ValueError("Invalid multiproof total length")
    proof = SparseMerkleMultiProof(count, frontier, data[15:15+bitmap_length],
        tuple(data[i:i+32] for i in range(15+bitmap_length, len(data), 32)))
    validate_multi(proof, keys)
    return proof
