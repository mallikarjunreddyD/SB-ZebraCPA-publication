"""Predicates run only after authenticated state-proof verification."""
from dataclasses import dataclass
from sb_zebracpa.ledger.models import uint
from sb_zebracpa.common.models import RecordStatus
from .models import Reason

@dataclass(frozen=True, slots=True)
class RequiredDomainPolicy:
    expected_domain_id: int
    def __post_init__(self):
        uint(self.expected_domain_id, 32, 'expected_domain_id')
    def satisfied(self, records):
        return all(r.domain_id == self.expected_domain_id for r in records)

def active_records(records):
    if any(r is None for r in records):
        return Reason.STATE_ENTRY_MISSING
    if any(r.status is not RecordStatus.ACTIVE for r in records):
        return Reason.REVOKED_KEY
    return None
