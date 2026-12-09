"""Strict status boundary regressions; the production enum remains unchanged."""
import unittest
from enum import Enum
from sb_zebracpa.common.models import RecordStatus
from sb_zebracpa.state.models import VehicleStateRecord
from sb_zebracpa.state.records import encode_record, decode_record

class ForeignStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    UNKNOWN = "UNKNOWN"

class StateStatusTests(unittest.TestCase):
    def test_valid_status_wire_and_round_trip(self):
        for status, wire in ((RecordStatus.ACTIVE, 1), (RecordStatus.REVOKED, 2)):
            with self.subTest(status=status):
                record = VehicleStateRecord(status, 0x0102030405060708, 0x090a0b0c, bytes(range(32)))
                expected = bytes([1, wire]) + bytes.fromhex("0102030405060708090a0b0c") + bytes(range(32))
                self.assertEqual(len(expected), 46)
                self.assertEqual(encode_record(record), expected)
                self.assertEqual(decode_record(expected), record)
                self.assertEqual(encode_record(decode_record(expected)), expected)

    def test_invalid_application_status_rejected_at_model_boundary(self):
        for status in (None, 0, 1, 2, True, "ACTIVE", "REVOKED", "UNKNOWN",
                       b"REVOKED", object(), *ForeignStatus):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    VehicleStateRecord(status, 1, 0, bytes(32))

    def test_all_unsupported_wire_statuses_rejected(self):
        valid = encode_record(VehicleStateRecord(RecordStatus.ACTIVE, 1, 0, bytes(32)))
        for status in range(256):
            if status in (1, 2):
                continue
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    decode_record(valid[:1] + bytes([status]) + valid[2:])

    def test_all_unsupported_record_formats_rejected(self):
        valid = encode_record(VehicleStateRecord(RecordStatus.REVOKED, 1, 0, bytes(32)))
        for version in range(256):
            if version == 1:
                continue
            with self.subTest(version=version):
                with self.assertRaises(ValueError):
                    decode_record(bytes([version]) + valid[1:])
