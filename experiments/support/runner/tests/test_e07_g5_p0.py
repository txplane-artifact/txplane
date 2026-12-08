"""Mutate recorded RV32 evidence; guest source declarations alone cannot pass."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g5_oracle import verify


class G5OracleTests(unittest.TestCase):
    def setUp(self):
        self.f = json.loads((Path(__file__).parent / "fixtures/e07_g5_p0_n1.json").read_text())

    def check(self, sequence):
        return verify(sequence, self.f["request"], self.f["elf_ranges"], self.f["budget"])

    def test_recorded_one_call_admission(self):
        row, = self.check(self.f["sequence"])
        self.assertEqual((row["frames"], row["total_business_page_stores"]), (2, 16))

    def test_missing_real_store_cannot_be_replaced_by_correct_checksum(self):
        s = deepcopy(self.f["sequence"])
        user = s["transactions"][1]["receipt"]["workload_observation"]["user_execution"]
        rows = list(struct.iter_unpack("<7I", zlib.decompress(bytes.fromhex(user["memory_zlib_hex"]))))
        members = s["member_artifact_ids"]
        view, = [v for v in user["views"] if v["members"][0]["artifact_id"] == members["frame_b"]]
        start = view["members"][0]["image_base"] + self.f["elf_ranges"]["frame_b"]["rva"]
        index = next(i for i, row in enumerate(rows) if row[0] == view["id"] and row[2] == start and row[4])
        del rows[index]
        user["row_count"] -= 1
        user["memory_zlib_hex"] = zlib.compress(b"".join(struct.pack("<7I", *r) for r in rows)).hex()
        with self.assertRaisesRegex(ValueError, "private-page work"):
            self.check(s)

    def test_capacity_fee_and_policy_mutations_fail_closed(self):
        for mutation in ("grant-growth", "policy-growth", "geometry", "fee", "frames"):
            s = deepcopy(self.f["sequence"])
            row = s["transactions"][1]
            o = row["receipt"]["workload_observation"]
            if mutation == "grant-growth":
                raw = bytearray.fromhex(o["authority_diagnostics"]["grant_authority_hex"])
                struct.pack_into("<I", raw, 8, 48)
                o["authority_diagnostics"]["grant_authority_hex"] = raw.hex()
            elif mutation == "policy-growth":
                o["security_invocations"]["calls"] *= 2
            elif mutation == "geometry":
                o["authority_diagnostics"]["memory_backend_geometry"]["alloc_limit_page"] += 1
            elif mutation == "fee":
                row["gas_after"]["balance"] += 1
            else:
                raw = bytearray.fromhex(o["frame_history_hex"])
                struct.pack_into("<I", raw, 8, 65)
                o["frame_history_hex"] = raw.hex()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(s)


if __name__ == "__main__":
    unittest.main()
