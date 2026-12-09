"""Canonical transport packing, separate from native transcript hashing."""
import math
import struct

Q, QH, D, OMEGA, M, MH, NH = 8380417, 2013265921, 256, 60, 8, 10, 5

def pack_values(values, low, high):
    bits = (high - low).bit_length()
    accumulator = used = 0
    out = bytearray()
    for value in values:
        if not low <= value <= high:
            raise ValueError("Coefficient outside transport domain")
        accumulator |= (value - low) << used
        used += bits
        while used >= 8:
            out.append(accumulator & 255)
            accumulator >>= 8
            used -= 8
    if used:
        out.append(accumulator)
    return bytes(out)

def unpack_values(data, count, low, high):
    bits = (high - low).bit_length()
    if len(data) != (count * bits + 7) // 8:
        raise ValueError("Noncanonical packed length")
    out, accumulator, used, cursor = [], 0, 0, 0
    for _ in range(count):
        while used < bits:
            accumulator |= data[cursor] << used
            used += 8
            cursor += 1
        value = accumulator & ((1 << bits) - 1)
        accumulator >>= bits
        used -= bits
        if value > high - low:
            raise ValueError("Unused packed coefficient code")
        out.append(value + low)
    if accumulator:
        raise ValueError("Nonzero padding bits")
    return out

def signature_layout(n, tau_a, tau_rs):
    af = math.floor(tau_a * math.sqrt(60))
    yz = math.floor(tau_rs * 60 * math.sqrt(2048)) + 1
    return [("za", MH * D, -72, 72), ("z", M * D, -yz, yz),
            ("f", (n-1)*D, -af, af), ("x", D, -1, 1),
            ("E", NH*D, 0, QH-1), ("F", NH*D, 0, QH-1), ("H", 4*D, 0, Q-1)]

def signature_header(n, tau_a, tau_rs):
    # v1 header; tau values are integer members of the experimental grid.
    if tau_a not in (2,3,4,6,8) or tau_rs not in (2,3,4,6,8):
        raise ValueError("Unsupported experimental tau")
    return struct.pack("<4sHBB", b"ZCS1", n, int(tau_a), int(tau_rs))

def flatten(field):
    if hasattr(field[0], "c"):
        return [v for p in field for v in p.c]
    return list(field)

def pack_signature(sig, n, tau_a, tau_rs):
    out = bytearray(signature_header(n, tau_a, tau_rs))
    for name, count, low, high in signature_layout(n, tau_a, tau_rs):
        field = getattr(sig, name)
        values = list(field.c) if name == "x" else flatten(field)[:count]
        out.extend(pack_values(values, low, high))
    return bytes(out)

def unpack_signature(data, n, tau_a, tau_rs, signature_type):
    header = signature_header(n, tau_a, tau_rs)
    if data[:len(header)] != header:
        raise ValueError("Signature version/parameter mismatch")
    sig, cursor = signature_type(), len(header)
    for name, count, low, high in signature_layout(n, tau_a, tau_rs):
        length = (count * (high-low).bit_length() + 7)//8
        values = unpack_values(data[cursor:cursor+length], count, low, high)
        cursor += length
        field = getattr(sig, name)
        for i, value in enumerate(values):
            if name == "x":
                field.c[i] = value
            else:
                field[i//D].c[i % D] = value
    if cursor != len(data):
        raise ValueError("Trailing signature bytes")
    if sum(v != 0 for v in sig.x.c) != OMEGA:
        raise ValueError("Challenge must have weight 60")
    return sig

def size_inventory(n, tau_a, tau_rs):
    rows = []
    for name, count, low, high in signature_layout(n, tau_a, tau_rs):
        bits = (high-low).bit_length()
        rows.append({"field": name, "coefficients": count, "bits": bits,
                     "packed_bytes": (count*bits+7)//8, "uncompressed_bytes": count*4})
    return {"signature_fields": rows, "signature_header_bytes": 8,
            "signature_packed_bytes": 8+sum(r["packed_bytes"] for r in rows),
            "signature_uncompressed_bytes": 8+sum(r["uncompressed_bytes"] for r in rows),
            "public_key": {"coefficients": 1024, "bits": 23, "packed_bytes": 2944,
                           "uncompressed_bytes": 4096},
            "secret_key": {"coefficients": 2048, "bits": 2, "packed_bytes": 512,
                           "uncompressed_bytes": 8192}}
