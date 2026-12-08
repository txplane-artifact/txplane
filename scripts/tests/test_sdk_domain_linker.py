"""Shared domain scripts must survive relocation and source materialization."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / "vm/scripts"))
from configuration_fixture import seed
SHARED = Path('sdk-and-tools/crates/txplane-build/config/txplane-domain.ld')
LOCAL = Path('contract-examples/txplane_fib_entry/.platform/txplane-domain.ld')
spec = importlib.util.spec_from_file_location('compile_id', ROOT / 'scripts/build_tools/txplane-compile-id.py')
compile_id = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compile_id)


class DomainLinkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='txplane-domain-linker-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'relocated source'
        for path in (SHARED, LOCAL):
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, destination, follow_symlinks=False)
        seed(self.root)

    def test_experiment_workspace_materializes_actual_shared_linker(self):
        sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
        try:
            from build_workspace import prepare_guest
            guest = prepare_guest(ROOT, ROOT / 'contract-examples/txplane_fib_entry',
                                  Path(self.temp.name) / 'guest workspace')
        finally:
            sys.path.pop(0)
        script = guest / '.platform/txplane-domain.ld'
        self.assertFalse(script.is_symlink())
        self.assertEqual(script.read_bytes(), (ROOT / SHARED).read_bytes())

    def test_relocated_and_materialized_sources_bind_shared_script(self):
        script = self.root / LOCAL
        self.assertEqual(script.resolve(), self.root / SHARED)
        self.assertEqual(script.read_bytes(), (self.root / SHARED).read_bytes())
        # Source bundles materialize files with read_bytes/copytree's default.
        materialized = Path(self.temp.name) / 'materialized'
        shutil.copytree(self.root, materialized)
        self.assertFalse((materialized / LOCAL).is_symlink())
        self.assertEqual((materialized / LOCAL).read_bytes(), script.read_bytes())
        for name in ('common/txplane_abi/src', 'kernel/gkostd/src/shared', 'sdk-and-tools/tools/source',
                     'sdk-and-tools/tools/scripts'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        with patch.object(compile_id, 'ROOT', self.root):
            self.assertIn(self.root / SHARED, compile_id.compile_files())
            before = compile_id.compile_id()
            (self.root / SHARED).write_bytes(script.read_bytes() + b'\n/* changed */\n')
            self.assertNotEqual(before, compile_id.compile_id())
        self.assertNotEqual((materialized / LOCAL).read_bytes(), script.read_bytes())

    def test_rv32_link_is_identical_through_relocated_and_materialized_paths(self):
        toolchain = Path(os.environ.get('RISCV_TOOLCHAIN', '/opt/riscv32g-musl-new'))
        gcc = toolchain / 'bin/riscv32-linux-musl-gcc'
        if not gcc.is_file():
            self.skipTest('RV32 musl toolchain unavailable')
        work = Path(self.temp.name)
        source = work / 'probe.S'
        source.write_text('''
.section .text
.global __txplane_domain_entry
__txplane_domain_entry:
  ret
.section .rodata
.global constant
constant: .word 17
.section .data
.global value
value: .word 23
.section .bss
.space 16
''')
        subprocess.run([str(gcc), '-c', '-march=rv32im', '-mabi=ilp32',
                        str(source), '-o', str(work / 'probe.o')], check=True, capture_output=True)
        materialized = work / 'frozen.ld'
        materialized.write_bytes((self.root / LOCAL).read_bytes())
        outputs = []
        for index, script in enumerate((self.root / SHARED, self.root / LOCAL, materialized)):
            output = work / f'{index}.so'
            subprocess.run([str(gcc), '-shared', '-nostdlib', '-march=rv32im', '-mabi=ilp32',
                            '-Wl,--build-id=none', '-Wl,-z,max-page-size=4096',
                            '-Wl,-soname,libprobe.so', '-T' + str(script),
                            str(work / 'probe.o'), '-o', str(output)],
                           cwd=work, check=True, capture_output=True)
            outputs.append(output.read_bytes())
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])


if __name__ == '__main__':
    unittest.main()
