"""ABI calls and local signing. Single authority process owns nonce allocation."""
import json
from pathlib import Path
from time import monotonic_ns
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
from .models import AnchoredState, AnchorReceipt, uint
from .rpc import hexbytes, quantity

def web3(url):
    client = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 3}))
    client.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    return client

class AnchorContract:
    def __init__(self, url, artifact, address=None, private_key=None, chain_id=1337):
        self.w3 = web3(url)
        self.artifact = artifact
        self.chain_id = chain_id
        self.account = self.w3.eth.account.from_key(private_key) if private_key else None
        self.contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(address) if address else None,
            abi=artifact["abi"], bytecode=artifact["creation_bytecode"])

    def send(self, function, gas=500000):
        if self.account is None:
            raise ValueError("local authority signer required")
        if self.w3.eth.chain_id != self.chain_id:
            raise ValueError("wrong chain ID")
        tx = function.build_transaction(dict(
            chainId=self.chain_id, nonce=self.w3.eth.get_transaction_count(self.account.address, "pending"),
            gas=gas, gasPrice=1000000000, **{"from": self.account.address}))
        signed = self.account.sign_transaction(tx)
        t_submit = monotonic_ns()
        tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=90, poll_latency=.05)
        t_receipt = monotonic_ns()
        return receipt, dict(t_submit_ns=t_submit, t_receipt_ns=t_receipt,
            delta_receipt_ms=(t_receipt-t_submit)/1e6,
            transaction_encoded_bytes=len(signed.raw_transaction),
            calldata_bytes=len(hexbytes(tx["data"])))

    def deploy(self):
        receipt, timing = self.send(self.contract.constructor(), gas=2000000)
        if receipt["status"] != 1:
            raise RuntimeError("deployment reverted")
        address = receipt["contractAddress"]
        self.contract = self.w3.eth.contract(address=address, abi=self.artifact["abi"])
        actual = bytes(self.w3.eth.get_code(address))
        # Solidity immutable authority patches runtime slots during construction.
        expected = bytearray(hexbytes(self.artifact["runtime_bytecode"]))
        word = bytes.fromhex(self.account.address[2:]).rjust(32, b"\0")
        for refs in self.artifact["immutable_references"].values():
            for ref in refs:
                if ref["length"] != 32:
                    raise ValueError("unexpected immutable layout")
                expected[ref["start"]:ref["start"]+32] = word
        if actual != bytes(expected):
            raise RuntimeError("deployed runtime differs from compiler artifact plus authority immutables")
        if self.contract.functions.authority().call() != self.account.address:
            raise RuntimeError("deployed authority mismatch")
        return receipt, actual, timing

    def get_anchor(self, version, block_identifier="latest"):
        uint(version, 64, "registry_version")
        root, block, exists = self.contract.functions.getAnchor(version).call(block_identifier=block_identifier)
        return AnchoredState(version, bytes(root), block, exists)

    def get_latest_anchor(self):
        exists, version, root, block = self.contract.functions.latestAnchor().call()
        return AnchoredState(version, bytes(root), block, exists)

    def anchor_snapshot(self, snapshot):
        from sb_zebracpa.state.models import StateSnapshot
        if not isinstance(snapshot, StateSnapshot):
            raise ValueError("Phase-3 StateSnapshot required")
        receipt, timing = self.send(self.contract.functions.anchor(snapshot.version, snapshot.root))
        if receipt["status"] != 1:
            raise RuntimeError("anchor reverted")
        result = AnchorReceipt(snapshot.version, snapshot.root, bytes(receipt["transactionHash"]),
            receipt["blockNumber"], bytes(receipt["blockHash"]),
            bytes.fromhex(self.contract.address[2:]), self.chain_id, receipt["gasUsed"])
        anchor = self.get_anchor(snapshot.version, receipt["blockNumber"])
        if not (anchor.exists and anchor.application_state_root == snapshot.root
                and anchor.block_number == receipt["blockNumber"]):
            raise RuntimeError("stored anchor mismatch")
        logs = self.contract.events.StateAnchored().process_receipt(receipt)
        if len(logs) != 1 or logs[0]["args"] != dict(version=snapshot.version,root=snapshot.root,blockNumber=receipt["blockNumber"]):
            raise RuntimeError("anchor event mismatch")
        timing["event_payload_bytes"] = sum(len(bytes(log["data"])) + 32*len(log["topics"]) for log in receipt["logs"])
        self.last_timing = timing
        return result

def historical_reader(artifact):
    # Encode once per requested version using the ABI; raw RPC avoids provider state.
    encoder = Web3().eth.contract(abi=artifact["abi"])
    def read(rpc, receipt, block_tag):
        data = encoder.encode_abi("getAnchor", args=[receipt.registry_version])
        result = hexbytes(rpc.call("eth_call", [{
            "to": "0x"+receipt.contract_address.hex(), "data": data}, block_tag]), 96)
        root, block, exists = result[:32], int.from_bytes(result[32:64],"big"), int.from_bytes(result[64:],"big")
        if exists not in (0,1):
            raise ValueError("invalid ABI bool")
        return AnchoredState(receipt.registry_version, root, block, bool(exists))
    return read
