"""Exercise T7 packaging when Cargo leaves an unchanged guest ELF in place."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
RULES = ROOT / 'contract-examples/txplane_t7_entryprobe_v2/security-modules/Makefile'


class SecurityArtifactFreshnessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='security-freshness-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.elf = self.work / 'decision_guard_allow.elf'
        self.elf.write_bytes(b'unchanged guest ELF')
        self.artifact = self.work / 'decision_guard_allow.txar'
        self.abi = self.work / 'abi-version'
        self.abi.write_text('hook=6')
        packer = self.work / 'pack.py'
        packer.write_text('''import os, sys
from pathlib import Path
args = sys.argv[1:]
output = Path(args[args.index('--output') + 1])
output.write_text(Path(os.environ['TEST_ABI']).read_text())
if os.environ.get('TEST_PACK_FAIL'): sys.exit(19)
''')
        # Use the production Make rules. Only the external Cargo/compiler and
        # packer are replaced; the former deliberately preserves the ELF mtime.
        self.makefile = self.work / 'Makefile'
        self.makefile.write_text(f'''include {RULES}
define build_security_module
\t@true
endef
ensure-riscv-toolchain:
\t@true
''')
        self.command = ['make', '--no-print-directory', '-f', str(self.makefile),
                        str(self.artifact), f'OUT_DIR={self.work}',
                        f'SECURITY_PACK=cd / && python3 {packer}']
        self.env = os.environ | {'TEST_ABI': str(self.abi)}

    def build(self):
        return subprocess.run(self.command, cwd=self.work, env=self.env,
                              capture_output=True, text=True, timeout=30)

    def test_abi_change_repackages_unchanged_elf(self):
        first = self.build()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        elf_mtime = self.elf.stat().st_mtime_ns
        self.abi.write_text('hook=7')
        second = self.build()
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(self.elf.stat().st_mtime_ns, elf_mtime)
        self.assertEqual(self.artifact.read_text(), 'hook=7')

    def test_identical_pack_keeps_artifact_mtime(self):
        self.assertEqual(self.build().returncode, 0)
        before = self.artifact.stat().st_mtime_ns
        self.assertEqual(self.build().returncode, 0)
        self.assertEqual(self.artifact.stat().st_mtime_ns, before)

    def test_pack_failure_is_reported_without_publishing_partial_output(self):
        self.assertEqual(self.build().returncode, 0)
        self.abi.write_text('partial replacement')
        self.env['TEST_PACK_FAIL'] = '1'
        self.assertNotEqual(self.build().returncode, 0)
        self.assertEqual(self.artifact.read_text(), 'hook=6')
        self.assertFalse(list(self.work.glob('*.tmp*')))


if __name__ == '__main__':
    unittest.main()
