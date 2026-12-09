"""Vehicle lifecycle over application-state commitments, independent of a ledger."""
from .models import (VehicleStateRecord, RecordStatus, StateSnapshot, StateEntry,
                     StateEvidence, bytes32)
from .smt import SparseMerkleTree
from .proofs import canonical_keys, verify_proof, verify_multiproof, verify_evidence

class RegistryError(ValueError):
    pass

class VehicleStateRegistry:
    def __init__(self):
        self._tree = SparseMerkleTree()
        self._version = 0

    def snapshot(self):
        return StateSnapshot(self._version, self._tree.root, self._tree.record_count)

    def root(self):
        return self._tree.root

    def lookup(self, key):
        return self._tree.get(key)

    def _apply(self, key, record):
        if self._version == (1 << 64)-1:
            raise RegistryError("Registry version exhausted")
        self._tree.set(key, record)
        self._version += 1
        return self.snapshot()

    def register(self, key, domain_id, metadata_hash=bytes(32)):
        bytes32(key, "key")
        if self.lookup(key) is not None:
            raise RegistryError("Key already registered")
        return self._apply(key, VehicleStateRecord(RecordStatus.ACTIVE, 1, domain_id, metadata_hash))

    def _active(self, key):
        record = self.lookup(key)
        if record is None:
            raise RegistryError("Key not registered")
        if record.status != RecordStatus.ACTIVE:
            raise RegistryError("Key already revoked; reactivation is unsupported")
        return record

    def update(self, key, *, domain_id=None, metadata_hash=None):
        record = self._active(key)
        if domain_id is None and metadata_hash is None:
            raise RegistryError("Update must specify domain and/or metadata")
        new = VehicleStateRecord(RecordStatus.ACTIVE, record.record_version+1,
            record.domain_id if domain_id is None else domain_id,
            record.metadata_hash if metadata_hash is None else metadata_hash)
        return self._apply(key, new)

    def revoke(self, key):
        record = self._active(key)
        return self._apply(key, VehicleStateRecord(RecordStatus.REVOKED, record.record_version+1,
                                                 record.domain_id, record.metadata_hash))

    def prove(self, key):
        record = self.lookup(key)
        return StateEvidence(self._version, self.root(), (StateEntry(key, record),), self._tree.prove(key))

    def prove_many(self, keys):
        keys = canonical_keys(keys, sort=True)
        return StateEvidence(self._version, self.root(),
            tuple(StateEntry(key, self.lookup(key)) for key in keys), self._tree.prove_many(keys))

    verify_proof = staticmethod(verify_proof)
    verify_multiproof = staticmethod(verify_multiproof)
    verify_evidence = staticmethod(verify_evidence)

    def storage_stats(self):
        return self._tree.storage_stats()
