"""Exercise contract ELF rejection and cleanup using disposable artifacts."""
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
SDK = ROOT / 'sdk-and-tools'


class ContractBuildHygieneTests(unittest.TestCase):
    def test_strip_rejects_dynamic_search_paths(self):
        gcc = Path(os.environ.get('RISCV_TOOLCHAIN', '/opt/riscv32g-musl-new')) / 'bin/riscv32-linux-musl-gcc'
        if not gcc.is_file():
            self.skipTest('RV32 linker unavailable')
        with tempfile.TemporaryDirectory(prefix='contract-elf-check-') as directory:
            work = Path(directory)
            source = work / 'probe.S'
            source.write_text('.text\n.global __txplane_domain_entry\n__txplane_domain_entry:\n ret\n')
            for tag, option in [('RPATH', '--disable-new-dtags'), ('RUNPATH', '--enable-new-dtags')]:
                elf = work / f'{tag}.so'
                subprocess.run([str(gcc), '-shared', '-nostdlib', '-march=rv32im', '-mabi=ilp32',
                                '-Wl,-soname,libprobe.so', f'-Wl,{option},-rpath,/fixture',
                                str(source), '-o', str(elf)], check=True, capture_output=True)
                for example in ('txplane_foundation_acceptance', 'txplane_perf_market',
                                'txplane_perf_sensitive', 'txplane_perf_counter'):
                    module = next((ROOT/'contract-examples'/example/'modules').glob('*/makefile')).parent
                    with self.subTest(example=example, tag=tag):
                        result = subprocess.run([
                            'make', '--no-print-directory', '-C', str(module), '-o', 'build', 'strip',
                            'APP_NAME=probe', f'MODULE_SO={elf}', f'OUT_DIR={work / "out"}',
                            'OBJCOPY=true', 'STRIP=true', 'READELF=readelf'],
                            text=True, capture_output=True, timeout=30)
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn('must not contain RPATH/RUNPATH', result.stderr)

    def test_module_clean_preserves_shared_cache(self):
        with tempfile.TemporaryDirectory(prefix='contract-clean-') as directory:
            root = Path(directory) / 'contract-examples/example'
            (Path(directory)/'sdk-and-tools').symlink_to(SDK, target_is_directory=True)
            module = root / 'modules/probe'
            module.mkdir(parents=True)
            (module/'makefile').write_text('PROJECT_NAME = probe\ninclude ../../module_artifacts.mk\n')
            for name in ('module_artifacts.mk', 'config_abi_v2.mk'):
                shutil.copy2(ROOT/'contract-examples/txplane_perf_counter'/name, root/name)
            retained = root / 'shared cache/sentinel'
            retained.parent.mkdir()
            retained.write_text('keep')
            for name in ('out', 'deps', 'target-gen-meta'):
                (module/name).mkdir()
                (module/name/'sentinel').write_text('generated')
            # A workspace-wide clean must never be invoked by this target.
            fakebin = root/'bin'
            fakebin.mkdir()
            cargo = fakebin/'cargo'
            cargo.write_text('#!/bin/sh\nexit 77\n')
            cargo.chmod(0o755)
            result = subprocess.run(['make', '-C', str(module), 'clean', f'SDK_ROOT={SDK}',
                                     f'CARGO_TARGET_DIR={retained.parent}'], text=True, capture_output=True,
                                    env=os.environ | {'PATH': str(fakebin)+os.pathsep+os.environ['PATH']})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(retained.read_text(), 'keep')
            for name in ('out', 'deps', 'target-gen-meta'):
                self.assertFalse((module/name).exists())

    def test_public_clean_targets_do_not_clean_shared_cargo_cache(self):
        for makefile in sorted((ROOT/'contract-examples').glob('*/makefile')):
            if '\nclean:' not in makefile.read_text():
                continue
            with self.subTest(example=makefile.parent.name):
                result = subprocess.run(['make', '-n', '-C', str(makefile.parent), 'clean'],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                for line in result.stdout.splitlines():
                    if line.startswith('cargo clean'):
                        args = shlex.split(line)
                        self.assertTrue('-p' in args or '--package' in args,
                                        'unscoped Cargo cleanup: ' + line)


if __name__ == '__main__':
    unittest.main()
