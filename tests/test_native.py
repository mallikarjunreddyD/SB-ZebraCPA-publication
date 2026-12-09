"""Native arithmetic, transcript, sampling, protocol and wire-format regression tests."""
import ctypes as C
import hashlib
import os
import random
import struct
import unittest
from sb_zebracpa.zebracpa.backend import ZebraCPA, I32, NativeSignature, load_library, SigningLimitError
from sb_zebracpa.zebracpa.serialization import pack_values, unpack_values, pack_signature, Q, QH

LIB=os.environ.get("ZEBRACPA_LIBRARY")
def ctx(n=6, optimized=True, seed=bytes(32)):
    return ZebraCPA(n,2,2,optimized=optimized,test_seed=seed,library=LIB)
def digest(b): return hashlib.sha256(b).hexdigest()

class NativeTests(unittest.TestCase):
    def setUp(self): self.lib=load_library(LIB)
    def poly(self,a,b,q,op):
        out=(I32*256)()
        self.assertEqual(self.lib.z_poly_api(out,(I32*256)(*a),(I32*256)(*b),q,op),1)
        return list(out)

    def test_shake(self):
        for bits in (128,256):
            for msg in (b"",b"abc",bytes(range(256))*5):
                out=C.create_string_buffer(777)
                self.lib.z_shake_api(out,777,msg,len(msg),bits)
                self.assertEqual(out.raw,getattr(hashlib,f"shake_{bits}")(msg).digest(777))

    def test_arithmetic(self):
        rng=random.Random(821)
        for q in (Q,QH):
            for repetition in range(4):
                a=[rng.randrange(-q//2,q//2) for _ in range(256)]
                b=[rng.randrange(-q//2,q//2) for _ in range(256)]
                expected=[0]*256
                for i,x in enumerate(a):
                    for j,y in enumerate(b):
                        expected[(i+j)%256]+=x*y*(1 if i+j<256 else -1)
                expected=[v%q for v in expected]
                self.assertEqual(self.poly(a,b,q,0),expected)
                self.assertEqual(self.poly(a,b,q,1),expected)
                self.assertEqual(self.poly(self.poly(a,b,q,2),b,q,3),[x%q for x in a])
                self.assertEqual(self.poly(a,b,q,5),[(x+y)%q for x,y in zip(a,b)])
                self.assertEqual(self.poly(a,b,q,6),[(x-y)%q for x,y in zip(a,b)])
            a=[0,1,q//2,q//2+1,q-1,-1]+[0]*250
            self.assertEqual(self.poly(a,a,q,4)[:6],[0,1,q//2,-q//2+1,-1,-1])
        self.assertEqual(self.lib.z_poly_api((I32*256)(),(I32*256)(),(I32*256)(),42,0),0)

    def test_matrix_expansion_and_trapdoor(self):
        # Independent hashlib reconstruction of the first matrix polynomial.
        seed=hashlib.shake_256(b"ZebraCPA/test-rng/v1"+bytes(32)).digest(32)
        for n in (6,10,20):
            with ctx(n) as c, ctx(n,False) as ref:
                self.assertEqual(c.public_parameters,ref.public_parameters)
                self.assertEqual(c.tracking_key,ref.tracking_key)
                self.assertEqual(len(c.export(3)),(10+n)*256)
                self.assertEqual(c.lib.z_check_trapdoor(c.handle),1)
                for q,label,kind in ((Q,b"ck",0),(QH,b"tck",1)):
                    pre=b"ZebraCPA/matrix/v1"+seed+struct.pack("<I",len(label))+label+struct.pack("<III",0,0,q)
                    stream=hashlib.shake_128(pre).digest(8192)
                    vals=[v & ((1<<q.bit_length())-1) for (v,) in struct.iter_unpack("<I",stream)]
                    self.assertEqual(list(c.export(kind))[:256],[v for v in vals if v<q][:256])
                key=c.keygen(); other=ref.keygen()
                self.assertEqual(key.public_key,other.public_key)
                self.assertEqual(key.secret_key,other.secret_key)
                self.assertEqual(c.lib.z_check_key(c.handle,key.pk,key.sk),1)
                key.pk[0]=(key.pk[0]+1)%Q
                self.assertEqual(c.lib.z_check_key(c.handle,key.pk,key.sk),0)

    def test_protocol_all_rings_positions_and_tampering(self):
        for n in (6,10,20):
            with ctx(n) as c,ctx(n,False) as ref,ctx(n,seed=bytes([1])*32) as wrong:
                keys=[c.keygen() for _ in range(n)]
                refkeys=[ref.keygen() for _ in range(n)]
                for signer in (0,n//2,n-1):
                    msg=b"phase2"+bytes(5114)
                    signed=c.sign(msg,keys,signer,max_attempts=10000)
                    same=ref.sign(msg,refkeys,signer,max_attempts=10000)
                    self.assertEqual(signed.signature,same.signature)
                    self.assertEqual(signed.attempts,same.attempts)
                    self.assertTrue(c.verify(msg,keys,signed.signature)[0])
                    self.assertTrue(ref.verify(msg,refkeys,signed.signature)[0])
                    self.assertFalse(c.verify(msg+b"x",keys,signed.signature)[0])
                    self.assertFalse(wrong.verify(msg,keys,signed.signature)[0])
                    self.assertFalse(c.verify(msg,keys[::-1],signed.signature)[0])
                    for member in range(n):
                        keys[member].pk[0]=(keys[member].pk[0]+1)%Q
                        self.assertFalse(c.verify(msg,keys,signed.signature)[0])
                        keys[member].pk[0]=(keys[member].pk[0]-1)%Q
                    raw,_,_=c.sign_native(msg,c.ring_array(keys),signer,keys[signer],max_attempts=10000)
                    ref.sign_native(msg,ref.ring_array(refkeys),signer,refkeys[signer],max_attempts=10000)
                    for field in ("za","z","f","x","E","F","H"):
                        changed=NativeSignature.from_buffer_copy(raw)
                        p=getattr(changed,field)
                        coeff=p.c if field=="x" else p[0].c
                        coeff[0]+=1
                        self.assertFalse(c.verify_native(msg,c.ring_array(keys),changed)[0],field)
                    for hostile in (-2147483648,2147483647):
                        raw.f[0].c[0]=hostile
                        self.assertFalse(c.verify_native(msg,c.ring_array(keys),raw)[0])

    def test_retry_rng_and_sampler(self):
        with ctx() as c:
            keys=[c.keygen() for _ in range(6)]
            c.force_test_rejections(1)
            with self.assertRaises(SigningLimitError): c.sign(b"x",keys,0,max_attempts=1)
            sig=c.sign(b"x",keys,0,max_attempts=10000)
            self.assertTrue(c.verify(b"x",keys,sig.signature)[0])
            with self.assertRaises(ValueError):
                c.sign_native(b"x",c.ring_array(keys),0,keys[1])
            values=(I32*20000)()
            self.assertEqual(c.lib.z_test_gaussian(c.handle,2,3,values,len(values)),1)
            self.assertLess(abs(sum(values)/len(values)),.05)
            counts=[list(values).count(v) for v in range(-3,4)]
            self.assertGreater(counts[3],counts[0]*2)
            self.assertTrue(all(-3<=v<=3 for v in values))
            z=(I32*1)(0)
            accepted=sum(c.lib.z_test_accept(c.handle,z,z,1,2) for _ in range(6000))
            self.assertTrue(1800<accepted<2200)
        with ctx(seed=None) as a,ctx(seed=None) as b:
            self.assertNotEqual(a.public_parameters,b.public_parameters)
            with self.assertRaises(ValueError): a.force_test_rejections(1)
        with self.assertRaises(ValueError): ctx(seed=b"short")

    def test_packing_malformed(self):
        for low,high in ((-1,1),(0,Q-1),(0,QH-1),(-72,72)):
            values=[low,high,0,1]
            self.assertEqual(unpack_values(pack_values(values,low,high),4,low,high),values)
            with self.assertRaises(ValueError): pack_values([high+1],low,high)
            with self.assertRaises(ValueError): unpack_values(b"",4,low,high)
        with self.assertRaises(ValueError): unpack_values(bytes([3]),1,-1,1)
        with self.assertRaises(ValueError): unpack_values(bytes([128]),1,-1,1)
        with ctx() as c:
            keys=[c.keygen() for _ in range(6)]
            sig=c.sign(b"x",keys,0,max_attempts=10000).signature
            for bad in (b"",sig[:-1],sig+b"\0",b"NOPE"+sig[4:],sig[:6]+b"\3\2"+sig[8:]):
                self.assertFalse(c.verify(b"x",keys,bad)[0])

if __name__=="__main__": unittest.main()
