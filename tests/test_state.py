"""Deterministic correctness, adversarial and lifecycle tests for Phase 3."""
import hashlib
import json
import random
import struct
import unittest
from dataclasses import replace, FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

from sb_zebracpa.state.hashing import (DEFAULTS, DOMAIN_NODE, DOMAIN_EMPTY, DOMAIN_KEY,
    DOMAIN_LEAF, derive_registry_key, Namespace, leaf_hash, node_hash, record_hash)
from sb_zebracpa.state.models import (VehicleStateRecord, RecordStatus, SingleStateProof,
    SparseMerkleMultiProof, StateSnapshot, MAX_QUERIES)
from sb_zebracpa.state.records import encode_record, decode_record
from sb_zebracpa.state.proofs import (verify_proof, verify_multiproof, verify_evidence,
    frontier_depths, bitmap_from, bit)
from sb_zebracpa.state.smt import SparseMerkleTree
from sb_zebracpa.state.reference_smt import ReferenceSMT
from sb_zebracpa.state.registry import VehicleStateRegistry, RegistryError
from sb_zebracpa.state.serialization import (encode_single, decode_single,
    encode_multiproof, decode_multiproof)
from sb_zebracpa.state.metrics import measure

def key(i): return hashlib.sha256(b"state-test"+i.to_bytes(8,"big")).digest()
def record(i=0): return VehicleStateRecord(RecordStatus.ACTIVE,1,i,hashlib.sha256(bytes([i%256])).digest())
def populated(n=32):
    reg=VehicleStateRegistry()
    for i in range(n):reg.register(key(i),i,record(i).metadata_hash)
    return reg

class StateHashTests(unittest.TestCase):
    def test_defaults_and_one_leaf_independent_oracle(self):
        defaults=[b""]*257
        defaults[256]=hashlib.sha256(b"SB-BAuth/empty-leaf/v1").digest()
        for d in range(255,-1,-1):
            defaults[d]=hashlib.sha256(b"SB-BAuth/node/v1"+struct.pack(">H",d)+defaults[d+1]*2).digest()
        self.assertEqual(tuple(defaults),DEFAULTS)
        self.assertNotEqual(DEFAULTS[256],bytes(32))
        self.assertEqual(SparseMerkleTree().root,DEFAULTS[0])
        k=key(1);r=record()
        value=hashlib.sha256(b"SB-BAuth/leaf/v1"+k+struct.pack(">BBQI32s",1,1,1,0,r.metadata_hash)).digest()
        integer=int.from_bytes(k,"big")
        for d in range(255,-1,-1):
            pair=defaults[d+1]+value if integer & (1<<(255-d)) else value+defaults[d+1]
            value=hashlib.sha256(b"SB-BAuth/node/v1"+struct.pack(">H",d)+pair).digest()
        tree=SparseMerkleTree();tree.set(k,r)
        self.assertEqual(tree.root,value)
        self.assertEqual(tree.inspect_structure(),1)

    def test_key_domains_order_and_lengths(self):
        expected=hashlib.sha256(DOMAIN_KEY+b"\1"+struct.pack(">I",3)+b"abc").digest()
        self.assertEqual(derive_registry_key(b"abc"),expected)
        self.assertNotEqual(expected,derive_registry_key(b"abc",Namespace.POLICY))
        self.assertNotEqual(node_hash(1,key(1),key(2)),node_hash(2,key(1),key(2)))
        self.assertNotEqual(node_hash(1,key(1),key(2)),node_hash(1,key(2),key(1)))
        self.assertNotEqual(leaf_hash(key(1),record()),leaf_hash(key(2),record()))
        self.assertNotEqual(record_hash(record()),leaf_hash(key(1),record()))
        for bad in (bytearray(b"abc"),"abc",None):
            with self.assertRaises(ValueError):derive_registry_key(bad)
        with self.assertRaises(ValueError):derive_registry_key(b"abc",3)

    def test_record_wire_and_strictness(self):
        r=VehicleStateRecord(RecordStatus.REVOKED,(1<<64)-1,(1<<32)-1,bytes(range(32)))
        encoded=struct.pack(">BBQI32s",1,2,(1<<64)-1,(1<<32)-1,bytes(range(32)))
        self.assertEqual(encode_record(r),encoded)
        self.assertEqual(decode_record(encoded),r)
        for bad in (encoded[:-1],encoded+b"\0",b"\2"+encoded[1:],encoded[:1]+b"\3"+encoded[2:]):
            with self.assertRaises(ValueError):decode_record(bad)
        for kw in ({"record_version":-1},{"record_version":1<<64},{"record_version":True},
                   {"domain_id":1<<32},{"metadata_hash":bytes(31)},{"metadata_hash":bytearray(32)},{"status":"ACTIVE"}):
            with self.assertRaises(ValueError):replace(r,**kw)
        with self.assertRaises(FrozenInstanceError):r.domain_id=2

class StateLifecycleTests(unittest.TestCase):
    def test_lifecycle_versions_and_atomic_errors(self):
        reg=VehicleStateRegistry();initial=reg.snapshot()
        self.assertEqual(initial,StateSnapshot(0,DEFAULTS[0],0))
        first=reg.register(key(1),7)
        self.assertEqual(first.version,1)
        self.assertEqual(reg.lookup(key(1)).record_version,1)
        for operation in (lambda:reg.register(key(1),8),lambda:reg.revoke(key(9)),
                          lambda:reg.update(key(1)),lambda:reg.update(key(1),domain_id=-1),
                          lambda:reg.update(key(1),metadata_hash=bytes(31)),
                          lambda:reg.register(key(2),1<<32)):
            before=reg.snapshot()
            with self.assertRaises(ValueError):operation()
            self.assertEqual(reg.snapshot(),before)
        updated=reg.update(key(1),domain_id=8,metadata_hash=key(2))
        self.assertEqual(updated.version,2)
        self.assertEqual(reg.lookup(key(1)),VehicleStateRecord(RecordStatus.ACTIVE,2,8,key(2)))
        revoked=reg.revoke(key(1))
        self.assertEqual((revoked.version,revoked.record_count),(3,1))
        self.assertEqual(reg.lookup(key(1)).record_version,3)
        for operation in (lambda:reg.revoke(key(1)),lambda:reg.update(key(1),domain_id=9),lambda:reg.register(key(1),7)):
            with self.assertRaises(RegistryError):operation()
            self.assertEqual(reg.snapshot(),revoked)
        self.assertEqual(initial.root,DEFAULTS[0]);self.assertEqual(first.version,1)
        with self.assertRaises(FrozenInstanceError):first.version=77

    def test_overflow_is_atomic(self):
        reg=populated(1);reg._version=(1<<64)-1;before=reg.snapshot()
        with self.assertRaises(RegistryError):reg.revoke(key(0))
        self.assertEqual(reg.snapshot(),before)
        reg=populated(1)
        reg._tree.set(key(0),replace(reg.lookup(key(0)),record_version=(1<<64)-1))
        before=reg.snapshot()
        with self.assertRaises(ValueError):reg.revoke(key(0))
        self.assertEqual(reg.snapshot(),before)

    def test_old_membership_and_absence_remain_valid_only_for_old_roots(self):
        reg=VehicleStateRegistry();absent=reg.prove(key(1));empty=reg.snapshot()
        self.assertTrue(verify_evidence(empty.root,[key(1)],absent))
        reg.register(key(1),0);active=reg.prove(key(1));old=reg.snapshot()
        self.assertTrue(verify_evidence(empty.root,[key(1)],absent))
        self.assertFalse(verify_evidence(old.root,[key(1)],absent))
        self.assertTrue(verify_evidence(old.root,[key(1)],active))
        reg.revoke(key(1));new=reg.snapshot();revoked=reg.prove(key(1))
        self.assertTrue(verify_evidence(old.root,[key(1)],active))
        self.assertFalse(verify_evidence(new.root,[key(1)],active))
        self.assertTrue(verify_evidence(new.root,[key(1)],revoked))
        self.assertEqual(revoked.entries[0].record.status,RecordStatus.REVOKED)
        # Versions are metadata: commitment validity is not freshness.
        self.assertTrue(verify_evidence(old.root,[key(1)],replace(active,registry_version=0)))

    def test_root_order_independence_and_no_version_hash(self):
        roots=[]
        for order in (range(40),reversed(range(40)),random.Random(7).sample(range(40),40)):
            reg=VehicleStateRegistry()
            for i in order:reg.register(key(i),i,record(i).metadata_hash)
            roots.append(reg.root())
        self.assertEqual(len(set(roots)),1)
        before=reg.root();reg._version+=10
        self.assertEqual(reg.root(),before)

class StateOracleTests(unittest.TestCase):
    def test_reference_all_sizes_and_operation_orders(self):
        for seed in (7,19,83):
            rng=random.Random(seed)
            for size in (0,1,2,3,4,8,16,32,64):
                reg=VehicleStateRegistry();ref=ReferenceSMT()
                self.assertEqual(reg.root(),ref.root)
                order=list(range(size));rng.shuffle(order)
                for i in order:
                    reg.register(key(i),i,record(i).metadata_hash);ref.set(key(i),reg.lookup(key(i)))
                    self.assertEqual(reg.root(),ref.root)
                    before=reg.snapshot()
                    with self.assertRaises(RegistryError):reg.register(key(i),i)
                    self.assertEqual(reg.snapshot(),before)
                for i in order:
                    reg.update(key(i),metadata_hash=key(i+1000));ref.set(key(i),reg.lookup(key(i)))
                    self.assertEqual(reg.root(),ref.root)
                    reg.update(key(i),domain_id=i+1);ref.set(key(i),reg.lookup(key(i)))
                    self.assertEqual(reg.root(),ref.root)
                    self.assertEqual(reg.prove(key(i)).proof,ref.prove(key(i)))
                    reg.revoke(key(i));ref.set(key(i),reg.lookup(key(i)))
                    self.assertEqual(reg.root(),ref.root)
                    before=reg.snapshot()
                    with self.assertRaises(RegistryError):reg.revoke(key(i))
                    self.assertEqual(reg.snapshot(),before)
                self.assertEqual(reg._tree.inspect_structure(),max(0,2*size-1))
                self.assertEqual(reg.prove(key(10000)).proof,ref.prove(key(10000)))

    def test_randomized_state_machine(self):
        for seed in range(6):
            rng=random.Random(seed);reg=VehicleStateRegistry();ref=ReferenceSMT();expected={}
            for step in range(100):
                k=key(rng.randrange(30));op=rng.choice(("register","update","revoke"))
                before=reg.snapshot();old=expected.get(k)
                allowed=(old is None) if op=="register" else (old is not None and old.status==RecordStatus.ACTIVE)
                def perform():
                    if op=="register":return reg.register(k,step,key(step+100))
                    if op=="update":return reg.update(k,domain_id=step,metadata_hash=key(step+100))
                    return reg.revoke(k)
                if not allowed:
                    with self.assertRaises(RegistryError):perform()
                    self.assertEqual(reg.snapshot(),before)
                else:
                    perform()
                    expected[k]=(VehicleStateRecord(RecordStatus.ACTIVE,1,step,key(step+100)) if op=="register"
                        else VehicleStateRecord(RecordStatus.ACTIVE,old.record_version+1,step,key(step+100)) if op=="update"
                        else replace(old,status=RecordStatus.REVOKED,record_version=old.record_version+1))
                    self.assertEqual(reg.lookup(k),expected[k])
                    ref.set(k,expected[k])
                    self.assertEqual(reg.root(),ref.root)
                    self.assertEqual(reg.snapshot().version,before.version+1)
                queries=tuple(sorted({key(rng.randrange(40)) for _ in range(4)}))
                for query in queries:
                    e=reg.prove(query)
                    self.assertTrue(verify_evidence(reg.root(),[query],e))
                    self.assertEqual(e.proof,ref.prove(query))
                e=reg.prove_many(queries)
                self.assertTrue(verify_evidence(reg.root(),queries,e))

    def test_extreme_shared_prefixes(self):
        tree=SparseMerkleTree();ref=ReferenceSMT()
        for i in (0,1,2,3,255,256,(1<<255),(1<<256)-1):
            k=i.to_bytes(32,"big");tree.set(k,record());ref.set(k,record())
            self.assertEqual(tree.root,ref.root)
        tree.inspect_structure()
        for i in (0,1,4,257,(1<<256)-2):
            k=i.to_bytes(32,"big")
            self.assertTrue(verify_proof(tree.root,k,tree.get(k),tree.prove(k)))

class StateProofTests(unittest.TestCase):
    def test_empty_tree_compression_and_mixed_multiproof(self):
        reg=VehicleStateRegistry()
        single=reg.prove(key(1))
        self.assertEqual(len(encode_single(single.proof)),39)
        self.assertEqual(single.proof.hashes,())
        queries=tuple(sorted((key(1),key(2),key(3))))
        e=reg.prove_many(queries)
        self.assertEqual(e.proof.hashes,())
        self.assertTrue(verify_evidence(reg.root(),queries,e))
        reg.register(key(2),0)
        e=reg.prove_many(queries)
        self.assertTrue(verify_evidence(reg.root(),queries,e))
        self.assertEqual([entry.record is None for entry in e.entries],
                         [k!=key(2) for k in queries])

    def test_multiproof_is_shared_traversal_not_single_proof_list(self):
        reg=populated(128)
        for n in (6,10,20):
            keys=tuple(sorted(key(i) for i in range(n)))
            singles=[reg.prove(k).proof for k in keys]
            with patch.object(SparseMerkleTree,"prove",side_effect=AssertionError("single proof called")):
                e=reg.prove_many(keys)
            self.assertTrue(verify_evidence(reg.root(),keys,e))
            self.assertLess(len(e.proof.hashes),sum(len(p.hashes) for p in singles))
            self.assertLessEqual(len(encode_multiproof(e.proof,keys)),sum(len(encode_single(p)) for p in singles))

    def test_canonical_query_order_and_duplicates(self):
        reg=populated();keys=tuple(sorted(key(i) for i in range(6)))
        a=reg.prove_many(keys);b=reg.prove_many(keys[::-1])
        self.assertEqual(a,b)
        self.assertTrue(verify_evidence(reg.root(),keys[::-1],a))
        records=tuple(e.record for e in a.entries)
        self.assertFalse(verify_multiproof(reg.root(),keys[::-1],records[::-1],a.proof))
        with self.assertRaises(ValueError):reg.prove_many((keys[0],keys[0]))
        with self.assertRaises(ValueError):reg.prove_many(())
        with self.assertRaises(ValueError):reg.prove_many(tuple(key(i) for i in range(MAX_QUERIES+1)))
        self.assertFalse(verify_multiproof(reg.root(),(keys[0],keys[0]),records[:2],a.proof))

    def test_tampered_claims_fail_single_and_multi(self):
        reg=populated();k=key(0);single=reg.prove(k);r=single.entries[0].record
        altered=[replace(r,status=RecordStatus.REVOKED),replace(r,record_version=2),
                 replace(r,domain_id=99),replace(r,metadata_hash=bytes([r.metadata_hash[0]^1])+r.metadata_hash[1:]),None]
        for bad in altered:
            self.assertFalse(verify_proof(reg.root(),k,bad,single.proof))
        self.assertFalse(verify_proof(key(100),k,r,single.proof))
        changed=bytes([k[0]^1])+k[1:]
        self.assertFalse(verify_proof(reg.root(),changed,r,single.proof))
        keys=tuple(sorted(key(i) for i in range(6)));e=reg.prove_many(keys)
        records=[x.record for x in e.entries]
        for bad in altered:
            changed_records=list(records);changed_records[keys.index(k)]=bad
            self.assertFalse(verify_multiproof(reg.root(),keys,changed_records,e.proof))
        changed_keys=list(keys);changed_keys[0]=bytes([keys[0][0]^1])+keys[0][1:]
        paired=sorted(zip(changed_keys,records))
        self.assertFalse(verify_multiproof(reg.root(),[p[0] for p in paired],[p[1] for p in paired],e.proof))
        self.assertFalse(verify_multiproof(key(100),keys,records,e.proof))
        self.assertFalse(verify_evidence(key(100),keys,replace(e,root=key(100))))

    def test_tampered_hashes_order_and_explicit_defaults(self):
        reg=populated(64);k=key(1);single=reg.prove(k)
        hashes=list(single.proof.hashes);hashes[0]=key(500)
        self.assertFalse(verify_proof(reg.root(),k,reg.lookup(k),replace(single.proof,hashes=tuple(hashes))))
        explicit=SingleStateProof(bytes([128])+bytes(31),(DEFAULTS[1],))
        self.assertFalse(verify_proof(DEFAULTS[0],k,None,explicit))
        with self.assertRaises(ValueError):encode_single(explicit)
        keys=tuple(sorted(key(i) for i in range(6)));e=reg.prove_many(keys)
        hashes=list(e.proof.hashes);self.assertGreater(len(hashes),1)
        hashes[0],hashes[1]=hashes[1],hashes[0]
        self.assertFalse(verify_multiproof(reg.root(),keys,[x.record for x in e.entries],replace(e.proof,hashes=tuple(hashes))))
        depths=frontier_depths(keys)
        flags=[bit(e.proof.bitmap,i) for i in range(len(depths))]
        slot=flags.index(0);flags[slot]=1
        hashes=list(e.proof.hashes);hashes.insert(sum(flags[:slot]),DEFAULTS[depths[slot]])
        bad=replace(e.proof,bitmap=bitmap_from(flags),hashes=tuple(hashes))
        self.assertFalse(verify_multiproof(reg.root(),keys,[x.record for x in e.entries],bad))
        with self.assertRaises(ValueError):encode_multiproof(bad,keys)

    def test_wire_roundtrip_and_malformed(self):
        reg=populated(64);single=reg.prove(key(0)).proof
        encoded=encode_single(single)
        self.assertEqual(decode_single(encoded),single)
        for bad in (encoded[:-1],encoded+b"\0",b"XXXX"+encoded[4:],encoded[:4]+b"\2"+encoded[5:],
                    encoded[:37]+b"\xff\xff"+encoded[39:]):
            with self.assertRaises(ValueError):decode_single(bad)
        toggled=bytearray(encoded);toggled[5]^=128
        with self.assertRaises(ValueError):decode_single(bytes(toggled))
        keys=tuple(sorted(key(i) for i in range(6)));proof=reg.prove_many(keys).proof
        wire=encode_multiproof(proof,keys)
        self.assertEqual(decode_multiproof(wire,keys),proof)
        for bad in (wire[:-1],wire+b"\0",b"XXXX"+wire[4:],wire[:4]+b"\2"+wire[5:],
                    wire[:5]+b"\xff\xff"+wire[7:],wire[:7]+b"\xff"*4+wire[11:],
                    wire+proof.hashes[0]):
            with self.assertRaises(ValueError):decode_multiproof(bad,keys)
        toggled=bytearray(wire);toggled[15]^=128
        with self.assertRaises(ValueError):decode_multiproof(bytes(toggled),keys)
        with self.assertRaises(ValueError):decode_multiproof(wire,keys[::-1])
        # Unused tail bits are forbidden, even if a hash is supplied to match popcount.
        if proof.frontier_count%8:
            bitmap=proof.bitmap[:-1]+bytes([proof.bitmap[-1]|1])
            with self.assertRaises(ValueError):replace(proof,bitmap=bitmap,hashes=proof.hashes+(key(99),))

    def test_timing_and_logical_metrics(self):
        reg=populated(8);snap=measure(reg.update,key(0),domain_id=8)
        self.assertGreater(snap.elapsed_ns,0)
        generated=measure(reg.prove_many,[key(0),key(1)])
        checked=measure(verify_evidence,reg.root(),[key(0),key(1)],generated.value)
        self.assertTrue(checked.value);self.assertGreater(checked.elapsed_ns,0)
        self.assertEqual(reg.storage_stats(),{"record_count":8,"materialized_tree_nodes":15,
                         "root_bytes":32,"serialized_record_bytes":368})
