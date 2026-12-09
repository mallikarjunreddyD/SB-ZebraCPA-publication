"""Quorum-head selection under inconsistent, malformed and unavailable RPCs."""
import unittest
from sb_zebracpa.ledger.rpc import RpcError
from sb_zebracpa.state_bound import QuorumLatestFinalizedProvider
class Rpc:
    def __init__(self,i,head,chain='0x539',hashes=None):
        self.url=f'http://validator-{i}';self.head=head;self.chain=chain;self.hashes=hashes or {};self.calls=[]
    def call(self,method,params=()):
        self.calls.append((method,params))
        if self.head is None:raise RpcError('offline')
        if method=='eth_chainId':return self.chain
        if method=='eth_blockNumber':return hex(self.head)
        height=int(params[0],16)
        return dict(number=hex(height),hash='0x'+self.hashes.get(height,bytes([height%256])*32).hex())
def make(heads):return {f'v{i}':Rpc(i,h) for i,h in enumerate(heads)}
class LatestFinalizedTests(unittest.TestCase):
    def test_equal_heads(self):self.assertEqual(QuorumLatestFinalizedProvider(make([100]*4),1337).observe().block_number,100)
    def test_one_behind(self):self.assertEqual(QuorumLatestFinalizedProvider(make([100,100,100,50]),1337).observe().block_number,100)
    def test_one_exaggerated_head(self):self.assertEqual(QuorumLatestFinalizedProvider(make([1000,100,100,100]),1337).observe().block_number,100)
    def test_fallback_after_hash_disagreement(self):
        rpcs=make([101,101,100,1000]);rpcs['v3'].hashes[101]=b'x'*32
        self.assertEqual(QuorumLatestFinalizedProvider(rpcs,1337).observe().block_number,100)
    def test_only_two(self):self.assertIsNone(QuorumLatestFinalizedProvider(make([100,100,None,None]),1337).observe())
    def test_no_hash_quorum(self):
        rpcs=make([100]*4)
        for i,rpc in enumerate(rpcs.values()):rpc.hashes[100]=bytes([i])*32
        self.assertIsNone(QuorumLatestFinalizedProvider(rpcs,1337).observe())
    def test_wrong_chain_ignored(self):
        rpcs=make([100]*4);rpcs['v3'].chain='0x1'
        self.assertEqual(len(QuorumLatestFinalizedProvider(rpcs,1337).observe().agreeing_validator_ids),3)
        rpcs['v2'].chain='0x1';self.assertIsNone(QuorumLatestFinalizedProvider(rpcs,1337).observe())
    def test_duplicate_ids_urls(self):
        pairs=list(make([100]*4).items());pairs[-1]=pairs[0]
        with self.assertRaises(ValueError):QuorumLatestFinalizedProvider(pairs,1337)
        rpcs=make([100]*4);rpcs['v3'].url=rpcs['v2'].url
        with self.assertRaises(ValueError):QuorumLatestFinalizedProvider(rpcs,1337)
    def test_malformed_blocks_and_heads(self):
        rpcs=make([100]*4)
        rpcs['v0'].call=lambda *args:{};rpcs['v1'].call=lambda *args:'0x01'
        self.assertIsNone(QuorumLatestFinalizedProvider(rpcs,1337).observe())
        rpcs=make([100]*4)
        for rpc in rpcs.values():rpc.hashes[100]=bytes(31)
        self.assertIsNone(QuorumLatestFinalizedProvider(rpcs,1337).observe())
    def test_wrong_block_number(self):
        rpcs=make([100]*4)
        for rpc in rpcs.values():
            original=rpc.call
            rpc.call=lambda method,params=(),old=original: dict(number='0x63',hash='0x'+(b'x'*32).hex()) if method=='eth_getBlockByNumber' else old(method,params)
        self.assertIsNone(QuorumLatestFinalizedProvider(rpcs,1337).observe())
    def test_no_indefinite_cache_or_rollback(self):
        rpcs=make([100]*4);provider=QuorumLatestFinalizedProvider(rpcs,1337)
        self.assertEqual(provider.observe().block_number,100)
        for rpc in rpcs.values():rpc.head=None
        self.assertIsNone(provider.observe())
        for rpc in rpcs.values():rpc.head=99
        self.assertIsNone(provider.observe())
        for rpc in rpcs.values():rpc.head=101
        self.assertEqual(provider.observe().block_number,101)
