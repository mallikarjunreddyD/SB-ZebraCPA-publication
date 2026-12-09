"""Phase-4 units; fake RPC views test evidence rules, never simulate consensus."""
import unittest
from dataclasses import FrozenInstanceError, replace
from sb_zebracpa.ledger.models import AnchorReceipt,AnchoredState,QuorumFinalityEvidence
from sb_zebracpa.ledger.finality import QuorumFinalityProvider
from sb_zebracpa.ledger.rpc import quantity,hexbytes,RpcError
ROOT=bytes(range(32))
RECEIPT=AnchorReceipt(15,ROOT,b"t"*32,9,b"b"*32,b"c"*20,1337,90000)
class Rpc:
    def __init__(self,i,hash_=b"b"*32,malformed=False):
        self.url=f"http://validator-{i}"
        self.hash=hash_
        self.malformed=malformed
    def call(self,method,params=()):
        if self.malformed:
            return {}
        if method=="eth_chainId":return "0x539"
        return dict(number="0x9",hash="0x"+self.hash.hex())
def reader(rpc,receipt,tag):
    if tag!="0x9":raise AssertionError("historical block required")
    return AnchoredState(15,ROOT,9,True)
def provider(count=4):
    return QuorumFinalityProvider({str(i):Rpc(i,b"b"*32 if i<count else b"x"*32) for i in range(4)},reader)
class LedgerTests(unittest.TestCase):
    def test_models_immutable(self):
        with self.assertRaises(FrozenInstanceError):RECEIPT.block_number=10
    def test_version_bounds(self):
        for value in (-1,2**64,True,"1",1.0):
            with self.subTest(value=value),self.assertRaises(ValueError):
                replace(RECEIPT,registry_version=value)
        self.assertEqual(replace(RECEIPT,registry_version=0).registry_version,0)
    def test_root_bounds(self):
        for value in (bytes(31),bytes(33),bytearray(32),"00"*32,None):
            with self.subTest(value=value),self.assertRaises(ValueError):
                replace(RECEIPT,application_state_root=value)
    def test_zero_root_exists_separately(self):
        self.assertTrue(AnchoredState(0,bytes(32),5,True).exists)
        self.assertFalse(AnchoredState(0,bytes(32),0,False).exists)
    def test_two_insufficient(self):
        self.assertIsNone(provider(2).observe_finality(RECEIPT))
    def test_three_sufficient(self):
        result=provider(3).observe_finality(RECEIPT)
        self.assertEqual(result.agreeing_validator_ids,("0","1","2"))
        self.assertEqual(result.required_quorum,3)
        self.assertEqual(result.observed_validator_count,4)
    def test_four_sufficient(self):
        self.assertEqual(len(provider().observe_finality(RECEIPT).agreeing_validator_ids),4)
    def test_wrong_receipt_hash(self):
        self.assertIsNone(provider().observe_finality(replace(RECEIPT,block_hash=b"x"*32)))
    def test_mismatched_hashes(self):
        p=provider()
        for i,rpc in enumerate(p.validators.values()):rpc.hash=bytes([i])*32
        self.assertIsNone(p.observe_finality(RECEIPT))
    def test_duplicate_endpoints(self):
        with self.assertRaises(ValueError):
            QuorumFinalityProvider({str(i):Rpc(0) for i in range(4)},reader)
    def test_duplicate_evidence_ids(self):
        with self.assertRaises(ValueError):
            QuorumFinalityEvidence(9,b"b"*32,("a","a","b"),3,3)
    def test_malformed_rpc(self):
        p=provider()
        for rpc in p.validators.values():rpc.malformed=True
        self.assertIsNone(p.observe_finality(RECEIPT))
    def test_anchor_mismatch(self):
        p=provider()
        p.contract_reader=lambda *args:AnchoredState(15,b"x"*32,9,True)
        self.assertIsNone(p.observe_finality(RECEIPT))
    def test_anchor_missing(self):
        p=provider()
        p.contract_reader=lambda *args:AnchoredState(15,bytes(32),0,False)
        self.assertIsNone(p.observe_finality(RECEIPT))
    def test_wrong_chain(self):
        p=provider()
        for rpc in p.validators.values():
            rpc.call=lambda *args:"0x1"
        self.assertIsNone(p.observe_finality(RECEIPT))
    def test_rpc_encoding(self):
        for value in ("1","0x","0x01","0x-1","0x+1","0x 1","0xA",None):
            with self.assertRaises((ValueError,TypeError)):quantity(value)
        for value in ("0x0","abcd",None):
            with self.assertRaises((ValueError,TypeError)):hexbytes(value,32)
        self.assertEqual(quantity("0x0"),0)
    def test_unavailable_endpoint(self):
        p=provider()
        def unavailable(*args):raise RpcError("offline")
        p.validators["3"].call=unavailable
        self.assertEqual(len(p.observe_finality(RECEIPT).agreeing_validator_ids),3)
