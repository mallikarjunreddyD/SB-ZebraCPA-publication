"""Highest reported candidate with 3-of-4 trusted validator block agreement."""
from concurrent.futures import ThreadPoolExecutor
from time import monotonic_ns
from threading import Lock
from sb_zebracpa.ledger.models import uint
from sb_zebracpa.ledger.rpc import quantity, hexbytes, RpcError
from .models import LatestFinalizedReference

_ERRORS = (RpcError, OSError, TimeoutError, ValueError, TypeError, KeyError)

class QuorumLatestFinalizedProvider:
    def __init__(self, validators, chain_id):
        pairs = list(validators.items()) if hasattr(validators, 'items') else list(validators)
        ids = [ident for ident, _ in pairs]
        urls = [rpc.url for _, rpc in pairs]
        if (len(pairs) != 4 or len(set(ids)) != 4 or len(set(urls)) != 4
                or any(type(i) is not str or not i for i in ids)):
            raise ValueError('four distinct pinned validator IDs and URLs required')
        uint(chain_id, 256, 'chain_id')
        self.validators = dict(pairs)
        self.chain_id = chain_id
        self.last_observation = None
        self._lock = Lock()

    def _head(self, item):
        ident, rpc = item
        try:
            if quantity(rpc.call('eth_chainId')) != self.chain_id:
                return None
            height = quantity(rpc.call('eth_blockNumber'))
            uint(height, 256, 'head')
            return ident, height
        except _ERRORS:
            return None

    def _block(self, item):
        ident, height = item
        try:
            block = self.validators[ident].call('eth_getBlockByNumber', [hex(height), False])
            if not isinstance(block, dict) or quantity(block['number']) != height:
                return None
            return ident, hexbytes(block['hash'], 32)
        except _ERRORS:
            return None

    def observe(self):
        with self._lock:
            return self._observe_quorum()

    def _observe_quorum(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            heads = dict(item for item in pool.map(self._head, self.validators.items()) if item is not None)
            if len(heads) < 3:
                return None
            for candidate in sorted(set(heads.values()), reverse=True):
                eligible = [(ident, candidate) for ident, h in heads.items() if h >= candidate]
                if len(eligible) < 3:
                    continue
                groups = {}
                for reply in pool.map(self._block, eligible):
                    if reply is not None:
                        ident, digest = reply
                        groups.setdefault(digest, []).append(ident)
                for digest, ids in groups.items():
                    if len(ids) >= 3:
                        result = LatestFinalizedReference(self.chain_id, candidate, digest,
                            tuple(sorted(ids)), 3, len(heads), monotonic_ns())
                        previous = self.last_observation
                        if previous and (candidate < previous.block_number or
                                candidate == previous.block_number and digest != previous.block_hash):
                            return None
                        self.last_observation = result
                        return result
        # No fallback to a previously observed value when acquisition fails.
        return None
