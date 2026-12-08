"""Admission regressions use synthetic ELF bytes; no compiler/native process."""
import copy
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

import script_test_paths

from build_tools.native_build_policy import native_policy
from build_tools.native_link_layout import build_evidence, inspect_elf, validate_record


def elf_image(*, function_offset=0, segment_offset=0, symbols=True):
    data = bytearray(0x1540)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0,
                     b"\x7fELF\x02\x01\x01" + b"\0" * 9,
                     3, 62, 1, 0x2000 + segment_offset, 64, 0x1400, 0,
                     64, 56, 2, 64, 5, 4)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 4, 0, 0, 0, 0x200, 0x200, 0x1000)
    struct.pack_into("<IIQQQQQQ", data, 120, 1, 5, 0x1000 + segment_offset,
                     0x2000 + segment_offset, 0x2000 + segment_offset, 128, 128, 0x1000)
    section_names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    symbol_names = b"\0_ZN10riscv32_vm21run_formal_loop_bound17hfixtureE\0"
    data[0x1200:0x1200 + len(symbol_names)] = symbol_names
    data[0x1300:0x1300 + len(section_names)] = section_names
    struct.pack_into("<IBBHQQ", data, 0x1100 + 24, 1, 2, 0, 1,
                     0x2000 + segment_offset + function_offset, 32)
    sections = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                (1, 1, 6, 0x2000 + segment_offset, 0x1000 + segment_offset, 128, 0, 0, 64, 0),
                (7, 2 if symbols else 0, 0, 0, 0x1100, 48, 3, 0, 8, 24),
                (15, 3, 0, 0, 0x1200, len(symbol_names), 0, 0, 1, 0),
                (23, 3, 0, 0, 0x1300, len(section_names), 0, 0, 1, 0)]
    for i, section in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", data, 0x1400 + 64 * i, *section)
    return bytes(data)


class NativeLinkLayoutTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.driver = Path(self.folder.name) / "driver"

    def install(self, data):
        self.driver.write_bytes(data)
        return {"driver_sha256": hashlib.sha256(data).hexdigest()}

    def test_current_claim_binds_hash_actual_segments_and_symbols(self):
        record = self.install(elf_image())
        record.update(native_build_policy=native_policy(),
                      native_link_layout=build_evidence(self.driver, native_policy()))
        actual = validate_record(self.driver, record)
        self.assertEqual(actual["provenance"], "declared-policy")
        self.assertEqual(actual["vm_functions"]["count"], 1)
        self.assertEqual(actual["vm_functions"]["formal_loops"][0]["address"], 0x2000)
        for field in ("text", "vm_functions", "load_segments"):
            corrupt = copy.deepcopy(record)
            corrupt["native_link_layout"][field] = None
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_record(self.driver, corrupt)
        self.driver.write_bytes(elf_image(function_offset=16))
        with self.assertRaisesRegex(ValueError, "digest differs"):
            validate_record(self.driver, record)

    def test_current_cache_cannot_silently_upgrade_missing_or_partial_evidence(self):
        record = self.install(elf_image())
        with self.assertRaisesRegex(ValueError, "lacks native policy/layout"):
            validate_record(self.driver, record)
        legacy = validate_record(self.driver, record, allow_legacy=True)
        self.assertEqual(legacy["provenance"], "legacy-elf")
        self.assertIsNone(legacy["policy"])
        self.assertTrue(legacy["vm_functions"]["all_aligned"])
        for field, value in (("native_build_policy", native_policy()),
                             ("native_link_layout", legacy)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "incomplete"):
                validate_record(self.driver, {**record, field: value}, allow_legacy=True)

    def test_layout_and_policy_claims_fail_closed(self):
        for options, error in (({"function_offset": 16}, "unaligned VM"),
                               ({"segment_offset": 16}, "page alignment"),
                               ({"symbols": False}, "VM function boundary")):
            with self.subTest(options=options):
                record = self.install(elf_image(**options))
                with self.assertRaisesRegex(ValueError, error):
                    build_evidence(self.driver, native_policy())
                self.assertEqual(validate_record(self.driver, record, allow_legacy=True)["provenance"],
                                 "legacy-elf")
        self.install(elf_image())
        changed = native_policy()
        changed["function_alignment"] = 16
        with self.assertRaisesRegex(ValueError, "unknown or changed"):
            build_evidence(self.driver, changed)

    def test_malformed_elf_does_not_become_legacy_evidence(self):
        original = elf_image()
        invalid_class = bytearray(original)
        invalid_class[4] = 1
        missing_text = bytearray(original)
        missing_text[0x1301:0x1306] = b"other"
        invalid_section_table = bytearray(original)
        struct.pack_into("<Q", invalid_section_table, 40, len(original) + 1)
        bad_symbol = bytearray(original)
        struct.pack_into("<Q", bad_symbol, 0x1100 + 24 + 8, 0x4000)
        for data in (b"not an elf", original[:100], invalid_class, missing_text,
                     invalid_section_table, bad_symbol):
            with self.subTest(data=len(data)):
                record = self.install(data)
                with self.assertRaises(ValueError):
                    validate_record(self.driver, record, allow_legacy=True)

    def test_executable_pages_cannot_overlap_other_loads(self):
        memory_overlap = bytearray(elf_image())
        struct.pack_into("<Q", memory_overlap, 64 + 40, 0x2080)
        file_overlap = bytearray(elf_image())
        struct.pack_into("<Q", file_overlap, 64 + 8, 0x1000)
        struct.pack_into("<Q", file_overlap, 64 + 32, 128)
        struct.pack_into("<Q", file_overlap, 64 + 40, 128)
        for data in (memory_overlap, file_overlap):
            with self.subTest(kind=data[72:80]):
                record = self.install(data)
                with self.assertRaisesRegex(ValueError, "shares a mapping page"):
                    build_evidence(self.driver, native_policy())
                self.assertEqual(validate_record(self.driver, record, allow_legacy=True)["provenance"],
                                 "legacy-elf")

    def test_record_types_are_not_coerced(self):
        record = self.install(elf_image())
        record.update(native_build_policy=native_policy(),
                      native_link_layout=build_evidence(self.driver, native_policy()))
        record["native_link_layout"]["load_segments"][0]["offset"] = False
        with self.assertRaisesRegex(ValueError, "layout differs"):
            validate_record(self.driver, record)


if __name__ == "__main__":
    unittest.main()
