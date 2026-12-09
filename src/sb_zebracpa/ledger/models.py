"""Immutable application anchor and ledger reference values."""
from dataclasses import dataclass

def uint(value, bits, name):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"{name} must be uint{bits}")

def fixed(value, size, name):
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"{name} must be bytes{size}")

@dataclass(frozen=True, slots=True)
class BlockReference:
    block_number: int
    block_hash: bytes
    def __post_init__(self):
        uint(self.block_number, 256, "block_number")
        fixed(self.block_hash, 32, "block_hash")

@dataclass(frozen=True, slots=True)
class AnchoredState:
    registry_version: int
    application_state_root: bytes
    block_number: int
    exists: bool
    def __post_init__(self):
        uint(self.registry_version, 64, "registry_version")
        fixed(self.application_state_root, 32, "application_state_root")
        uint(self.block_number, 256, "block_number")
        if type(self.exists) is not bool:
            raise ValueError("exists must be bool")

@dataclass(frozen=True, slots=True)
class AnchorReceipt:
    registry_version: int
    application_state_root: bytes
    tx_hash: bytes
    block_number: int
    block_hash: bytes
    contract_address: bytes
    chain_id: int
    gas_used: int
    def __post_init__(self):
        uint(self.registry_version, 64, "registry_version")
        uint(self.block_number, 256, "block_number")
        uint(self.chain_id, 256, "chain_id")
        uint(self.gas_used, 256, "gas_used")
        for name in ("application_state_root", "tx_hash", "block_hash"):
            fixed(getattr(self, name), 32, name)
        fixed(self.contract_address, 20, "contract_address")

@dataclass(frozen=True, slots=True)
class QuorumFinalityEvidence:
    block_number: int
    block_hash: bytes
    agreeing_validator_ids: tuple[str, ...]
    required_quorum: int
    observed_validator_count: int
    def __post_init__(self):
        BlockReference(self.block_number, self.block_hash)
        ids = self.agreeing_validator_ids
        if type(ids) is not tuple or any(type(i) is not str or not i for i in ids):
            raise ValueError("immutable nonempty validator IDs required")
        if len(set(ids)) != len(ids) or not 3 <= len(ids) <= 4:
            raise ValueError("three distinct validators required")
        if type(self.required_quorum) is not int or self.required_quorum != 3:
            raise ValueError("fixed 3-of-4 quorum required")
        if type(self.observed_validator_count) is not int or not len(ids) <= self.observed_validator_count <= 4:
            raise ValueError("invalid observation count")
