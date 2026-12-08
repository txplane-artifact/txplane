"""Reject stale/padded snapshot encodings independently of actual VM execution."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g5_wire import CURRENT, SOURCES, check_wire, freeze, grant_snapshot


class SnapshotContractTests(unittest.TestCase):
    def setUp(self):
        self.budget = dict(schema=CURRENT, grant_capacity=256, grant_snapshot_version=4,
            frame_history_capacity=65, frame_history_version=3, dirty_set_snapshot_version=5,
            frame_history_slot_cap=32)

    def test_reviewed_versions_are_bound_to_actual_abi_sources(self):
        result = freeze(Path(__file__).resolve().parents[4])
        self.assertEqual(set(result), set(SOURCES))
        self.assertEqual(result[next(iter(SOURCES))]['constants'], {'FRAME_HISTORY_VERSION': 3})

    def test_published_grant_count_has_exact_length_without_reservation_bytes(self):
        for count in (0, 3, 256):
            data = struct.pack('<4I', int.from_bytes(b'GRAT', 'little'), 4, count, 16+32*count) + bytes(32*count)
            self.assertEqual(len(grant_snapshot(data, self.budget, count)), count)
            invalid = [data+b'\x00', data[:-1]]
            for index, value in ((0, 0), (1, 1), (2, count+1), (3, 0), (3, len(data)+32)):
                altered = bytearray(data);struct.pack_into('<I', altered, index*4, value);invalid.append(altered)
            for altered in invalid:
                with self.subTest(count=count), self.assertRaises(ValueError):
                    grant_snapshot(altered, self.budget, count)
        with self.assertRaises(ValueError):grant_snapshot(b'', self.budget, 257)

    def test_historical_fixed_reservation_is_explicit_and_not_a_v4_alternative(self):
        old = struct.pack('<4I', int.from_bytes(b'GRAT', 'little'), 1, 0, 0) + bytes(48*32)
        self.assertEqual(grant_snapshot(old, dict(grant_capacity=48, grant_snapshot_version=1), 0), [])
        with self.assertRaises(ValueError):grant_snapshot(old, self.budget, 0)
        current = struct.pack('<4I', int.from_bytes(b'GRAT', 'little'), 4, 0, 16)
        with self.assertRaises(ValueError):grant_snapshot(current, dict(grant_capacity=48, grant_snapshot_version=1), 0)

    def test_current_frames_validate_assigned_rows_and_actual_slot_binding_prefix(self):
        rows = [(0xffffffff, 0, 0, 1), (0, 1, 0, 1)]
        data = struct.pack('<6I', int.from_bytes(b'FRMH', 'little'), 3, 2, 2, 0, 184)
        data += struct.pack('<32I', *([0xffffffff]*32))
        data += b''.join(struct.pack('<4I', *r) for r in rows)
        self.assertEqual(check_wire(dict(frame_history_hex=data.hex()), self.budget), rows)
        for offset, value in ((4, 1), (8, 66), (12, 1), (16, 1), (20, 1192), (28, 1), (168, 1)):
            altered = bytearray(data);struct.pack_into('<I', altered, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                check_wire(dict(frame_history_hex=altered.hex()), self.budget)
        bad = deepcopy(self.budget);bad['frame_history_version'] = 1
        with self.assertRaises(ValueError):check_wire(dict(frame_history_hex=data.hex()), bad)


if __name__ == '__main__':unittest.main()
