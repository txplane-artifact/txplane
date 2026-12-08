import copy
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sensitive_evidence import decode, depth, late, memory, MAX_ROWS
from sensitive_workloads import security_spec, symbol_range


def packed(rows):
    raw = b"".join(struct.pack("<7I", *r) for r in rows)
    return {"schema": "txplane.user-execution.v1", "encoding": "zlib-le-u32x7-v1", "error": None,
            "row_count": len(rows), "memory_zlib_hex": zlib.compress(raw).hex(), "oog": None,
            "views": [{"id": 1, "epoch": 1, "members": [{"artifact_id": 100, "image_base": 0x1000}]}]}


class SensitiveEvidenceTests(unittest.TestCase):
    def test_trace_lossless_and_fail_closed(self):
        rows = [(1, 0x1004, 0x2000, 4, 1, 123, 0x3000)]
        value = packed(rows)
        self.assertEqual(decode(value), rows)
        for mutate in (
            lambda v: v.update(row_count=0),
            lambda v: v.update(row_count=MAX_ROWS+1),
            lambda v: v.update(error="overflow"),
            lambda v: v.update(memory_zlib_hex=v["memory_zlib_hex"][:-2]),
            lambda v: v.update(memory_zlib_hex=v["memory_zlib_hex"]+"00"),
            lambda v: v.update(views=[]),
        ):
            bad = copy.deepcopy(value)
            mutate(bad)
            with self.assertRaises(ValueError): decode(bad)

    def test_memory_same_value_stores_cannot_disappear(self):
        # One-page random write-same, with independently generated permutation.
        rows = [(1, 0x1004, 0x2000+i*4, 4, 1, i ^ 7, 0x3000+i*4) for i in range(1024)]
        i = 7
        for _ in range(1024):
            i = (i*1664525+1013904223) % 1024
            rows.extend((1, 0x1008, 0x2000+i*4, 4, s, i ^ 7, 0x3000+i*4) for s in (0, 1))
        evidence = packed(rows)
        args = ({"args": [1, 3, 7]}, evidence, rows, {"member_artifact_ids": {"bench": 100}},
                {"memory_buffer": {"rva": 4096, "size": 262144}})
        memory(*args)
        # Root code/image VA zero is valid in Suite7, including buffer RVA.
        zero = copy.deepcopy(evidence)
        zero["views"][0]["members"][0]["image_base"] = 0
        memory(args[0], zero, rows, args[3], {"memory_buffer": {"rva": 8192, "size": 262144}})
        for bad in (rows[:-1], rows[:1024] + rows[1025:], rows[:1024]+list(reversed(rows[1024:]))):
            with self.assertRaises(ValueError): memory(*args[:2], bad, *args[3:])

    def test_prefix_and_exact_user_oog_pc(self):
        rows = [(1, 0x1100, 0x9000, 4, 1, 1, 0xa000)]
        x = 1
        for _ in range(256):
            rows.append((1, 0x1104, 0x9000, 4, 0, x, 0xa000))
            x = (x*1664525+1013904223) & 0xffffffff
            rows.append((1, 0x1108, 0x9000, 4, 1, x, 0xa000))
        rows.append((1, 0x110c, 0x9000, 4, 0, x, 0xa000))
        evidence = packed(rows)
        evidence["oog"] = {"user": True, "view_id": 1, "pc": 0x1204}
        args = ({"depth": 1, "variant": "oog"}, evidence, rows, {"member_artifact_ids": {"depth0": 100}},
                {"prefix_ranges": {"depth0": {"rva": 256, "size": 32}},
                 "leaf_ranges": {"depth0": {"rva": 512, "size": 16}}})
        depth(*args)
        depth(*args[:2], rows[:-1], *args[3:])  # Register return, no extra load.
        with self.assertRaises(ValueError): depth(*args[:2], rows[:-2], *args[3:])
        for point in ({"user": False, "view_id": 1, "pc": 0x1204},
                      {"user": True, "view_id": 2, "pc": 0x1204},
                      {"user": True, "view_id": 1, "pc": 0x1210}):
            bad = {**evidence, "oog": point}
            with self.assertRaises(ValueError): depth(args[0], bad, *args[2:])

    def test_pre_deny_candidate_needs_actual_writes(self):
        cell = {"args": [1], "variant": "reject", "security": "late-reject"}
        stage = struct.pack("<12I", 48, 116, 48, 1, 88, 0, 88, 0, 88, 1, 116, 0)
        stage += struct.pack("<10I", 5, 1, 7, 9, 4096, 0, 0, 0, 0, 0)
        stage += struct.pack("<7I", 0, 0, 1, 0, 0, 0x4000, 20)
        payload = struct.pack("<8I", 76, len(stage), 0, 0, 0, 0, 0, 0)
        raw = struct.pack("<11I", 3, 0, 0, 0, 44, 32, 0, 0, 4, 76+len(stage), 0)+payload+stage
        call = {"module_id": 49, "config_hex": security_spec("late-reject")["config_hex"],
                "config_byte_reads": [1]*4, "abi_status": 0, "output_hex": struct.pack("<II", 2, 77).hex(),
                "input_hex": raw.hex(), "candidate": {"stage_hex": stage.hex(),
                    "objects": [{"physical_base": 0x3000, "data_hex": (b"\x5a"*4096).hex()}],
                    "events": [{"topics_hex": "", "payload_hex": b"late-write-candidate".hex()}]}}
        row = {"receipt": {"workload_observation": {"security_invocations": {
            "schema": "txplane.security-invocations.v1", "error": None, "calls": [call]}}}}
        rows = [(1, 0x1000, 0x2000+i, 4, 1, 0x5a5a5a5a, 0x3000+i) for i in range(0, 4096, 4)]
        cell["family"] = "late"
        late(cell, row, rows, 0)
        evidence=row['receipt']['workload_observation']['security_invocations']
        evidence['schema']='txplane.security-invocations.v2';call['borrowed']=None
        late(cell,row,rows,0)
        call['borrowed']={'invocation_abi':4}
        with self.assertRaises(ValueError):late(cell,row,rows,0)
        call['borrowed']=None
        for bad in ([], rows[:-1], [(*r[:5], 0, r[6]) for r in rows]):
            with self.assertRaises(ValueError): late(cell, row, bad, 0)
        call["output_hex"] = "0100000000000000"
        with self.assertRaises(ValueError): late(cell, row, rows, 0)

    def test_buffer_symbol_uses_load_permissions_and_bounds(self):
        elf = bytearray(512)
        elf[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<II", elf, 28, 52, 256)
        struct.pack_into("<HHHH", elf, 42, 32, 1, 40, 3)
        struct.pack_into("<8I", elf, 52, 1, 0, 0x2000, 0, 0, 4096, 6, 4096)
        struct.pack_into("<10I", elf, 296, 0, 11, 2, 0, 160, 16, 2, 0, 4, 16)
        struct.pack_into("<10I", elf, 336, 0, 3, 2, 0, 176, 13, 0, 0, 1, 0)
        elf[176:189] = b"\0PERF_MEMORY\0"
        struct.pack_into("<IIIBBH", elf, 160, 1, 0x2000, 4096, 0x11, 0, 14)
        self.assertEqual(symbol_range(elf, "PERF_MEMORY", 1), {"rva": 8192, "size": 4096})
        for flags in (4, 5, 7):
            struct.pack_into("<I", elf, 52+24, flags)
            with self.assertRaises(ValueError): symbol_range(elf, "PERF_MEMORY", 1)
        struct.pack_into("<I", elf, 52+24, 6)
        struct.pack_into("<I", elf, 160+8, 8192)
        with self.assertRaises(ValueError): symbol_range(elf, "PERF_MEMORY", 1)
