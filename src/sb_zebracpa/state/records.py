"""Canonical vehicle record encoding: 46 bytes, all integers big-endian."""
import struct
from .models import VehicleStateRecord, RecordStatus

RECORD_SIZE = 46

def encode_record(record):
    if not isinstance(record, VehicleStateRecord):
        raise ValueError("Expected VehicleStateRecord")
    if record.status is RecordStatus.ACTIVE:
        status = 1
    elif record.status is RecordStatus.REVOKED:
        status = 2
    else:
        raise ValueError("Unsupported record status")
    return struct.pack(">BBQI32s", 1, status, record.record_version,
                       record.domain_id, record.metadata_hash)

def decode_record(data):
    if type(data) is not bytes or len(data) != RECORD_SIZE:
        raise ValueError("Record must be exactly 46 bytes")
    version, status, rv, domain, metadata = struct.unpack(">BBQI32s", data)
    if version != 1 or status not in (1, 2):
        raise ValueError("Unsupported record version/status")
    return VehicleStateRecord(RecordStatus.ACTIVE if status == 1 else RecordStatus.REVOKED,
                              rv, domain, metadata)
