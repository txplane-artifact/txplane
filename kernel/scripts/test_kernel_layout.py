#!/usr/bin/env python3
"""Layout-checker regression tests; mock tools never count as ELF acceptance."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

CHECK = Path(__file__).with_name("check-kernel-layout.sh")


class LayoutCheckerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="kernel-layout-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.elf = self.root / "fixture.elf"
        self.elf.write_bytes(b"tool-fixtureTXPLANE_KERNEL_LAYOUT_2\0")
        self.tool("nm", r'''
import os, sys
mode = os.environ.get("LAYOUT_NM_MODE", "valid")
if mode == "stripped":
    sys.exit(0)
symbols = [
    (0xfc002000, "guest_kernel_ecall_entry"),
    (0xfce00000, "boot_stack_bottom"), (0xfce40000, "boot_stack_top"),
    (0xfc040000, "hook_helper_ref_len"),
    (0xfc040040, "hook_helper_ref_read"),
    (0xfc040080, "hook_helper_authority_lookup"),
    (0xfc0400c0, "hook_helper_observe_effect_writes"),
    (0xfc0400e0, "function_service_gate"),
    (0xfc0400e4, "function_service_gate_v2"),
]
for address, name in symbols:
    if name == "hook_helper_ref_len":
        if mode == "missing":
            continue
        if mode == "shifted":
            address += 4
    if name == "function_service_gate_v2" and mode == "shifted-service":
        address += 4
    print(f"{address:08x} T {name}")
# Far larger than a pipe buffer: every early-exit reader must drain this.
for index in range(20000):
    print(f"00000000 T padding_{index}")
sys.stdout.flush()
sys.exit(9 if mode == "error" else 0)
''')
        self.tool("size", r'''
import os, sys
print(".boot 32 0")
print(".boot.stack", os.environ.get("LAYOUT_STACK_SIZE", "262144"), "0")
sys.exit(7 if os.environ.get("LAYOUT_SIZE_ERROR") else 0)
''')
        self.tool("readelf", r'''
import os
for address, filesz, memsz, flags in [
    ("fc000000", "20", "20", "R E"),
    ("fce00000", "0", "40000", "RW"),
    ("fc002000", "100", "100", "R E"),
    ("fc040000", "100", "100", "R E"),
    ("fc700000", "50000", "50000", "R E"),
    ("fc090000", "0", "100", "RW"),
    ("fc100000", "100", "100", "RW"),
    ("fc110000", "100", "100", "RW"),
]:
    if address == "fc002000" and os.environ.get("LAYOUT_WRITABLE_CODE"):
        flags = "RWE"
    if address == "fc002000" and os.environ.get("LAYOUT_ENTRY_SPAN"):
        filesz = memsz = os.environ["LAYOUT_ENTRY_SPAN"]
    if address == "fc700000":
        if os.environ.get("LAYOUT_MISSING_PRIVATE_TEXT"):
            continue
        filesz = memsz = os.environ.get("LAYOUT_PRIVATE_SPAN", filesz)
        flags = os.environ.get("LAYOUT_PRIVATE_FLAGS", flags)
    print(f" LOAD 0x0 0x{address} 0x{address} 0x{filesz} 0x{memsz} {flags} 0x1000")
''')

    def tool(self, name, script):
        path = self.root / ("riscv32-unknown-elf-" + name)
        path.write_text("#!/usr/bin/env python3\n" + script)
        path.chmod(0o755)

    def run_check(self, **env):
        return subprocess.run(
            ["bash", str(CHECK), str(self.elf)],
            env={**os.environ, "PATH": str(self.root) + os.pathsep + os.environ["PATH"], **env},
            text=True, capture_output=True, timeout=10,
        )

    def test_large_symbol_table_has_no_sigpipe_failure(self):
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("helper trampoline symbols match", result.stdout)

    def test_symbol_and_size_tool_failures_are_not_stripped_fallback(self):
        for env, message in [
            ({"LAYOUT_NM_MODE": "error"}, "cannot read symbol table"),
            ({"LAYOUT_SIZE_ERROR": "1"}, "cannot read section sizes"),
        ]:
            with self.subTest(env=env):
                result = self.run_check(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_missing_or_shifted_helper_still_fails(self):
        for mode in ("missing", "shifted"):
            with self.subTest(mode=mode):
                result = self.run_check(LAYOUT_NM_MODE=mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("hook_helper_ref_len", result.stderr)

    def test_function_gate_v2_keeps_its_four_byte_offset(self):
        result = self.run_check(LAYOUT_NM_MODE="shifted-service")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("function_service_gate_v2", result.stderr)

    def test_large_private_code_is_not_limited_by_helper_offset(self):
        for mode in ("valid", "stripped"):
            with self.subTest(mode=mode):
                result = self.run_check(LAYOUT_NM_MODE=mode, LAYOUT_PRIVATE_SPAN="100000")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("private text RX", result.stdout)

    def test_private_code_bounds_and_permissions(self):
        for env, message in (
            ({"LAYOUT_MISSING_PRIVATE_TEXT": "1"}, "PT_LOAD @ 0xfc700000"),
            ({"LAYOUT_PRIVATE_FLAGS": "RW"}, "PT_LOAD @ 0xfc700000"),
            ({"LAYOUT_PRIVATE_FLAGS": "RWE"}, "writable+executable PT_LOAD"),
            ({"LAYOUT_PRIVATE_SPAN": "700004"}, "private kernel text PT_LOAD crosses"),
            ({"LAYOUT_ENTRY_SPAN": "1004"}, "machine entry PT_LOAD crosses"),
            ({"LAYOUT_ENTRY_SPAN": "700000"}, "machine entry PT_LOAD crosses"),
        ):
            with self.subTest(env=env):
                result = self.run_check(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_permissions_and_stack_checks_remain_strict(self):
        for env, message in (
            ({"LAYOUT_STACK_SIZE": "4096"}, ".boot.stack 4096 B (expected 262144 B)"),
            ({"LAYOUT_WRITABLE_CODE": "1"}, "writable+executable PT_LOAD"),
        ):
            with self.subTest(env=env):
                result = self.run_check(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_stripped_geometry_still_checks_permissions(self):
        result = self.run_check(LAYOUT_NM_MODE="stripped")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotEqual(self.run_check(
            LAYOUT_NM_MODE="stripped", LAYOUT_WRITABLE_CODE="1").returncode, 0)


if __name__ == "__main__":
    unittest.main()
