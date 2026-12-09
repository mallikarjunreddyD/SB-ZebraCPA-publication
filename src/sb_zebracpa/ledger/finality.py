"""Quorum RPC observation, NOT independent QBFT commit-seal verification."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from time import monotonic_ns, sleep
from .models import QuorumFinalityEvidence
from .rpc import quantity, hexbytes, RpcError

class QuorumFinalityProvider:
    def __init__(self, validators, contract_reader):
        # IDs and URLs represent preconfigured distinct trusted validators.
        if len(validators) != 4 or len({r.url for r in validators.values()}) != 4:
            raise ValueError("exactly four distinct pinned validator endpoints required")
        if any(type(k) is not str or not k for k in validators):
            raise ValueError("invalid validator ID")
        self.validators = dict(validators)
        self.contract_reader = contract_reader

    def _observe(self, rpc, receipt):
        if quantity(rpc.call("eth_chainId")) != receipt.chain_id:
            return False
        block = rpc.call("eth_getBlockByNumber", [hex(receipt.block_number), False])
        if not isinstance(block, dict):
            return False
        if quantity(block["number"]) != receipt.block_number or hexbytes(block["hash"], 32) != receipt.block_hash:
            return False
        # Historical eth_call pinned to the observed block, never latest state.
        anchor = self.contract_reader(rpc, receipt, hex(receipt.block_number))
        if not (anchor.exists and anchor.registry_version == receipt.registry_version
                and anchor.application_state_root == receipt.application_state_root
                and anchor.block_number == receipt.block_number):
            return False
        # Recheck the block after the state read to detect an inconsistent RPC view.
        again = rpc.call("eth_getBlockByNumber", [hex(receipt.block_number), False])
        return isinstance(again, dict) and quantity(again["number"]) == receipt.block_number and hexbytes(again["hash"],32) == receipt.block_hash

    def observe_finality(self, receipt, first_seen=None):
        agreed = []
        responding = 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(self._observe, rpc, receipt): ident for ident, rpc in self.validators.items()}
            for future in as_completed(futures):
                ident = futures[future]
                try:
                    valid = future.result()
                    responding += 1
                except (RpcError, ValueError, TypeError, KeyError, OSError):
                    valid = False
                if valid:
                    agreed.append(ident)
                    if first_seen is not None:
                        first_seen.setdefault(ident, monotonic_ns())
        if len(agreed) < 3:
            return None
        return QuorumFinalityEvidence(receipt.block_number, receipt.block_hash,
                                      tuple(sorted(agreed)), 3, responding)

    def wait(self, receipt, timeout=60):
        deadline = monotonic_ns() + int(timeout * 1e9)
        seen = {}
        while monotonic_ns() < deadline:
            evidence = self.observe_finality(receipt, seen)
            if evidence is not None:
                # Third matching completion in the successful observation round is
                # conservatively bounded by return time; include RPC polling costs.
                return evidence, monotonic_ns(), seen
            sleep(0.05)
        raise TimeoutError("quorum anchor observation unavailable")
