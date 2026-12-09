"""Thin ctypes binding to ZebraCPA's native algorithms; no Python signing."""
import ctypes as C
from dataclasses import dataclass, field
from pathlib import Path
import os
import struct
from enum import IntEnum

class SignMode(IntEnum):
    VALIDATE = 0
    BENCHMARK = 1

from .serialization import (Q, QH, pack_values, unpack_values, pack_signature,
                            unpack_signature, size_inventory)

ROOT = Path(__file__).resolve().parents[3]
I32 = C.c_int32
P32 = C.POINTER(I32)

class Poly(C.Structure):
    _fields_ = [("c", I32 * 256)]

class NativeSignature(C.Structure):
    _fields_ = [("za", Poly*10), ("z", Poly*8), ("f", Poly*19), ("x", Poly),
                ("E", Poly*5), ("F", Poly*5), ("H", Poly*4)]

@dataclass
class KeyPair:
    pk: object
    sk: object = field(repr=False)
    milliseconds: float = 0.0

    @property
    def public_key(self):
        return pack_values(self.pk, 0, Q-1)

    @property
    def secret_key(self):
        return pack_values(self.sk, -1, 1)

@dataclass
class SignResult:
    signature: bytes
    attempts: int
    milliseconds: float

class SigningLimitError(RuntimeError):
    def __init__(self, attempts):
        super().__init__(f"ZebraCPA signing limit reached after {attempts} attempts")
        self.attempts = attempts

def load_library(path=None):
    path = Path(path or os.environ.get("ZEBRACPA_LIBRARY", ROOT / "build/libzebracpa.so"))
    if not path.is_file():
        raise RuntimeError("Native ZebraCPA unavailable; run python3 scripts/build_native.py")
    lib = C.CDLL(str(path))
    lib.z_setup.argtypes = [C.c_int, C.c_double, C.c_double, C.c_int, C.c_void_p, C.POINTER(C.c_double)]
    lib.z_setup.restype = C.c_void_p
    lib.z_free.argtypes = [C.c_void_p]
    lib.z_keygen.argtypes = [C.c_void_p, P32, P32, C.POINTER(C.c_double)]
    lib.z_keygen_ring.argtypes = lib.z_keygen.argtypes
    lib.z_sign.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, P32, C.c_int, P32, C.c_uint64,
                           C.POINTER(NativeSignature), C.POINTER(C.c_uint64), C.POINTER(C.c_double)]
    lib.z_sign_with_mode.argtypes = lib.z_sign.argtypes[:7] + [C.c_int] + lib.z_sign.argtypes[7:]
    lib.z_test_verify_calls.argtypes = [C.c_void_p]
    lib.z_test_verify_calls.restype = C.c_uint64
    lib.z_verify.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, P32,
                             C.POINTER(NativeSignature), C.POINTER(C.c_double)]
    lib.z_export.argtypes = [C.c_void_p, C.c_int, P32, C.c_size_t]
    lib.z_check_key.argtypes = [C.c_void_p, P32, P32]
    lib.z_check_trapdoor.argtypes = [C.c_void_p]
    lib.z_test_force_rejections.argtypes = [C.c_void_p, C.c_uint]
    lib.z_test_gaussian.argtypes = [C.c_void_p, C.c_double, C.c_int, P32, C.c_size_t]
    lib.z_test_accept.argtypes = [C.c_void_p, P32, P32, C.c_size_t, C.c_double]
    lib.z_poly_api.argtypes = [P32, P32, P32, C.c_uint32, C.c_int]
    lib.z_shake_api.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.c_int]
    lib.z_sig_struct_size.restype = C.c_size_t
    if lib.z_sig_struct_size() != C.sizeof(NativeSignature):
        raise RuntimeError("Native ABI mismatch")
    return lib

class ZebraCPA:
    """One TSet context. test_seed=None uses OS-backed production randomness."""
    def __init__(self, n, tau_a, tau_rs, *, optimized=True, test_seed=None, library=None):
        if n not in (6, 10, 20):
            raise ValueError("Supported experimental rings are 6, 10, 20")
        if tau_a not in (2,3,4,6,8) or tau_rs not in (2,3,4,6,8):
            raise ValueError("Tau must belong to the declared grid")
        if test_seed is not None and (not isinstance(test_seed, bytes) or len(test_seed) != 32):
            raise ValueError("Explicit test seed must contain 32 bytes")
        self.lib = load_library(library)
        self.n, self.tau_a, self.tau_rs = n, tau_a, tau_rs
        self.test_mode = test_seed is not None
        self.optimized = optimized
        elapsed = C.c_double()
        self.handle = self.lib.z_setup(n, tau_a, tau_rs, int(optimized), test_seed, C.byref(elapsed))
        if not self.handle:
            raise RuntimeError("Native TSet failed")
        self.setup_time_ms = elapsed.value

    def _live(self):
        if not self.handle:
            raise RuntimeError("ZebraCPA context is closed")

    def close(self):
        if getattr(self, "handle", None):
            self.lib.z_free(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def export(self, what):
        self._live()
        count = [4*8, 5*(10+2*self.n), 5, 10+self.n][what]*256
        data = (I32*count)()
        if self.lib.z_export(self.handle, what, data, count) != count:
            raise RuntimeError("Native export failed")
        return data

    @property
    def public_parameters(self):
        # Actual coefficients, never a raw struct or pointer address.
        parts = [struct.pack("<4sHBB", b"ZPP1", self.n, self.tau_a, self.tau_rs)]
        for kind in (0, 1):
            values = self.export(kind)
            parts.append(struct.pack("<I", len(values)))
            parts.append(struct.pack("<" + "i"*len(values), *values))
        return b"".join(parts)

    @property
    def tracking_key(self):
        parts = []
        for kind in (2, 3):
            values = self.export(kind)
            parts.append(struct.pack("<" + "i"*len(values), *values))
        return b"".join(parts)

    def keygen(self):
        self._live()
        pk, sk, elapsed = (I32*1024)(), (I32*2048)(), C.c_double()
        if not self.lib.z_keygen(self.handle, pk, sk, C.byref(elapsed)):
            raise RuntimeError("Native TGen failed")
        return KeyPair(pk, sk, elapsed.value)

    def keygen_ring(self):
        self._live()
        pk, sk, elapsed = (I32*(1024*self.n))(), (I32*(2048*self.n))(), C.c_double()
        if not self.lib.z_keygen_ring(self.handle, pk, sk, C.byref(elapsed)):
            raise RuntimeError("Native ring TGen failed")
        keys = [KeyPair((I32*1024)(*pk[i*1024:(i+1)*1024]),
                        (I32*2048)(*sk[i*2048:(i+1)*2048])) for i in range(self.n)]
        return keys, elapsed.value

    def ring_array(self, keys):
        if len(keys) != self.n:
            raise ValueError("Wrong ring dimension")
        values = []
        for key in keys:
            values.extend(list(key.pk) if isinstance(key, KeyPair) else unpack_values(key, 1024, 0, Q-1))
        return (I32*(1024*self.n))(*values)

    def sign_native(self, message, ring_array, signer, key, *, max_attempts=0, mode=SignMode.VALIDATE):
        self._live()
        if not isinstance(message, bytes) or not 0 <= signer < self.n:
            raise ValueError("Invalid message/signer")
        if not isinstance(max_attempts, int) or not 0 <= max_attempts < 2**64:
            raise ValueError("Invalid signing safety limit")
        if len(ring_array) != self.n*1024 or len(key.sk) != 2048:
            raise ValueError("Wrong native array dimension")
        if not isinstance(mode, SignMode):
            raise ValueError("Signing mode must be a SignMode enum")
        sig, attempts, elapsed = NativeSignature(), C.c_uint64(), C.c_double()
        status = self.lib.z_sign_with_mode(self.handle, message, len(message), ring_array, signer, key.sk,
                                max_attempts, int(mode), C.byref(sig), C.byref(attempts), C.byref(elapsed))
        if status < 0:
            raise ValueError("Native signing inputs do not match")
        if not status:
            raise SigningLimitError(attempts.value)
        return sig, attempts.value, elapsed.value

    def sign(self, message, keys, signer, *, max_attempts=0, mode=SignMode.VALIDATE):
        ring = self.ring_array(keys)
        sig, attempts, elapsed = self.sign_native(message, ring, signer, keys[signer], max_attempts=max_attempts, mode=mode)
        return SignResult(pack_signature(sig, self.n, self.tau_a, self.tau_rs), attempts, elapsed)

    def verify_native(self, message, ring, sig):
        self._live()
        if len(ring) != self.n*1024:
            raise ValueError("Wrong native ring dimension")
        elapsed = C.c_double()
        valid = self.lib.z_verify(self.handle, message, len(message), ring, C.byref(sig), C.byref(elapsed))
        return bool(valid), elapsed.value

    def verify(self, message, keys, signature):
        self._live()
        try:
            sig = unpack_signature(signature, self.n, self.tau_a, self.tau_rs, NativeSignature)
            ring = self.ring_array(keys)
        except (ValueError, TypeError, IndexError):
            return False, 0.0
        return self.verify_native(message, ring, sig)

    @property
    def parameter_id(self):
        return f"ZebraCPA-v1-B1-ta{self.tau_a}-tr{self.tau_rs}-N{self.n}"

    @property
    def sizes(self):
        return size_inventory(self.n, self.tau_a, self.tau_rs)

    @property
    def test_verify_calls(self):
        self._live()
        if not self.test_mode:
            raise ValueError("Verification counter requires explicit test RNG mode")
        return self.lib.z_test_verify_calls(self.handle)

    def force_test_rejections(self, count):
        self._live()
        if count < 0 or not self.lib.z_test_force_rejections(self.handle, count):
            raise ValueError("Fault injection requires explicit test RNG mode")
