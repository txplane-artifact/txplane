"""SDK Cargo artifact selection and the RV32 toolchain override contract."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
HELPER = ROOT / 'sdk-and-tools/crates/txplane-build/scripts/cargo_module.py'
LINKER = ROOT / 'sdk-and-tools/crates/txplane-build/scripts/riscv-linker.sh'


class ContractCargoTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='contract cargo ')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / 'out/module.so'
        self.fresh = self.root / 'external target/custom/release/libmodule.so'
        self.fresh.parent.mkdir(parents=True)
        self.fresh.write_bytes(b'FRESH ELF')
        stale = self.root / 'target/riscv32im-unknown-linux-musl/release/libmodule.so'
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b'STALE ELF')
        self.cargo = self.root / 'cargo'
        self.cargo.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
Path(os.environ['LOG']).write_text(json.dumps({'args':sys.argv[1:], 'linker':os.environ.get('CARGO_TARGET_RISCV32IM_UNKNOWN_LINUX_MUSL_LINKER'), 'rustflags':os.environ.get('RUSTFLAGS'), 'encoded':os.environ.get('CARGO_ENCODED_RUSTFLAGS')}))
if os.environ.get('FAIL'): sys.exit(19)
if not os.environ.get('MISSING'):
    kind = os.environ.get('CRATE_TYPE', 'cdylib')
    print(json.dumps({'reason':'compiler-artifact','target':{'name':'module','kind':[kind],'crate_types':[kind]}, 'filenames':[os.environ['ELF']]}))
''')
        self.cargo.chmod(0o755)
        self.env = os.environ | {'ELF': str(self.fresh), 'LOG': str(self.root/'log'),
                                 'CARGO_TARGET_DIR': str(self.root/'external target')}

    def run_build(self):
        return subprocess.run(['python3', str(HELPER), '--artifact-name', 'module',
                               '--output', str(self.output), '--', str(self.cargo),
                               'build', '--release', '--target', 'riscv32im-unknown-linux-musl.json'],
                              cwd=self.root, env=self.env, capture_output=True, text=True)

    def test_exact_cargo_artifact_with_space_containing_external_target(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), b'FRESH ELF')
        log = json.loads((self.root/'log').read_text())
        self.assertIn('--message-format=json-render-diagnostics', log['args'])
        self.assertEqual(Path(log['linker']), LINKER)

    def test_release_artifact_enables_cargo_path_trimming(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads((self.root/'log').read_text())['args']
        self.assertIn('-Ztrim-paths', args)
        self.assertIn(('--config', 'profile.release.trim-paths="object"'), zip(args, args[1:]))

    def test_failed_build_cannot_use_stale_elf(self):
        self.env['FAIL'] = '1'
        result = self.run_build()
        self.assertEqual(result.returncode, 19, result.stderr)
        self.assertFalse(self.output.exists())

    def test_existing_rust_dylib_contract_is_supported(self):
        self.env['CRATE_TYPE'] = 'dylib'
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), b'FRESH ELF')

    def test_non_dynamic_library_cannot_supply_the_artifact(self):
        self.env['CRATE_TYPE'] = 'rlib'
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_missing_artifact_cannot_use_stale_elf(self):
        self.env['MISSING'] = '1'
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('expected exactly one Cargo dynamic library', result.stderr)
        self.assertFalse(self.output.exists())

    def test_public_make_build_copies_the_reported_elf(self):
        makefile = self.root / 'makefile'
        makefile.write_text('PROJECT_NAME = module\n'
                           f'CONTRACT_RULES_ROOT := {ROOT}/contract-examples/txplane_fib_entry/\n'
                           f'include {ROOT}/sdk-and-tools/crates/txplane-build/make/module_artifacts.mk\n')
        env = self.env | {'PATH': str(self.root) + os.pathsep + self.env['PATH']}
        result = subprocess.run(['make', '-f', str(makefile), 'build',
                                 'ENSURE_RISCV_TOOLCHAIN=/bin/true',
                                 'CARGO_TARGET_DIR=' + str(self.root/'external target')],
                                cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.root/'out/.cargo/libmodule.so').read_bytes(), b'FRESH ELF')

    def test_toolchain_switch_changes_cargo_visible_configuration(self):
        commands = []
        for name in ('toolchain A', 'toolchain B'):
            self.env['RISCV_TOOLCHAIN'] = str(self.root/name)
            result = self.run_build()
            self.assertEqual(result.returncode, 0, result.stderr)
            commands.append(json.loads((self.root/'log').read_text())['args'])
        self.assertNotEqual(commands[0], commands[1], 'Cargo must not reuse a fresh ELF from another linker')

    def test_explicit_rustflags_preserve_options_and_include_toolchain_identity(self):
        for variable, key, separator in [('RUSTFLAGS', 'rustflags', ' '),
                                         ('CARGO_ENCODED_RUSTFLAGS', 'encoded', '\x1f')]:
            with self.subTest(variable=variable):
                self.env.pop('RUSTFLAGS', None)
                self.env.pop('CARGO_ENCODED_RUSTFLAGS', None)
                self.env[variable] = '-C'+separator+'link-arg=-latomic'
                result = self.run_build()
                self.assertEqual(result.returncode, 0, result.stderr)
                flags = json.loads((self.root/'log').read_text())[key]
                self.assertTrue(flags.startswith(self.env[variable]+separator))
                self.assertIn('txplane_riscv_toolchain=', flags)

    def test_every_public_module_build_uses_artifact_helper(self):
        for rules in (ROOT/'contract-examples').glob('*/module_artifacts.mk'):
            modules = sorted(rules.parent.glob('modules/*/makefile'))
            if not modules:
                continue
            with self.subTest(contract=rules.parent.name):
                result = subprocess.run(['make', '-n', '-C', str(modules[0].parent), 'build'],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                adapter = 'build_guest.py' if rules.parent.name == 'txplane_fib_entry' else 'cargo_module.py'
                self.assertIn(adapter, result.stdout)

    def test_fib_local_crates_have_workspace_relative_identities(self):
        # This workspace lives outside the checkout and may have no rustup default.
        shutil.copyfile(ROOT/"rust-toolchain.toml", self.root/"rust-toolchain.toml")
        example = Path("contract-examples/txplane_fib_entry")
        member = example / "modules/fib"
        for path in (example/"Cargo.toml", member/"Cargo.toml", member/"build_guest.py"):
            (self.root/path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/path, self.root/path)
        (self.root/member/"src").mkdir()
        (self.root/member/"src/lib.rs").touch()
        sdk = self.root / "sdk-and-tools/crates"
        crates = [sdk/"txplane-runtime", sdk/"txplane-build", self.root/"common/txplane_abi"]
        for crate in crates:
            (crate/"src").mkdir(parents=True)
            (crate/"src/lib.rs").touch()
            (crate/"Cargo.toml").write_text(f'[package]\nname="{crate.name}"\nversion="0.1.0"\nedition="2021"\n')
        with (crates[0]/"Cargo.toml").open("a") as manifest:
            manifest.write('[dependencies]\ntxplane_abi={path="../../../common/txplane_abi"}\n')
        # Forward the real host Cargo command without loading the RV32 linker.
        driver = sdk / "txplane-build/scripts/cargo_module.py"
        driver.parent.mkdir()
        driver.write_text('import subprocess, sys\nsys.exit(subprocess.call(sys.argv[sys.argv.index("--")+1:]))\n')
        cwd = self.root / member
        subprocess.run(["cargo", "generate-lockfile", "--offline"], check=True, cwd=cwd,
                       capture_output=True)
        args = ["cargo", "metadata", "--format-version=1", "--offline", "--locked"]
        native = json.loads(subprocess.check_output(args, cwd=cwd))
        shifted = json.loads(subprocess.check_output(["python3", "build_guest.py", "--", *args], cwd=cwd))
        view = Path(shifted["workspace_root"])
        sources = {p["name"]: Path(p["manifest_path"]).resolve() for p in native["packages"]}
        self.assertEqual(len(shifted["workspace_members"]), 1)
        self.assertEqual(len(shifted["packages"]), len(sources))
        for p in shifted["packages"]:
            path = Path(p["manifest_path"])
            self.assertTrue(path.is_relative_to(view), path)
            if p["name"] != "fib":
                self.assertEqual(path.resolve(), sources[p["name"]])
        self.assertEqual((view/"Cargo.lock").read_bytes(), (self.root/example/"Cargo.lock").read_bytes())

    def test_perf_modules_forward_cargo_flags_and_external_target(self):
        for example, module in [('txplane_perf_counter', 'shared_counter'),
                                ('txplane_perf_business', 'business_coin')]:
            for action in ('build', 'check'):
                with self.subTest(example=example, action=action):
                    result = subprocess.run(
                        ['make', '-n', '-C', str(ROOT/'contract-examples'/example/'modules'/module),
                         action, 'CARGO_FLAGS=--offline --locked',
                         'CARGO_TARGET_DIR=' + str(self.root/'external target')],
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('cargo_module.py', result.stdout)
                    self.assertIn(f'{action} --offline --locked', result.stdout)
                    self.assertIn(f'CARGO_TARGET_DIR="{self.root / "external target"}"', result.stdout)

    def test_alternate_toolchain_replaces_sysroot_preserving_link_options(self):
        toolchain = self.root / 'alternate toolchain'
        gcc = toolchain / 'bin/riscv32-linux-musl-gcc'
        gcc.parent.mkdir(parents=True)
        gcc.write_text('#!/usr/bin/env python3\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n')
        gcc.chmod(0o755)
        result = subprocess.run(['bash', str(LINKER), '-Wl,-Bsymbolic',
                                 '--sysroot=/opt/old', '--sysroot', '/another/old', '-latomic'],
                                env=self.env | {'RISCV_TOOLCHAIN': str(toolchain)},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['-Wl,-Bsymbolic', '-latomic',
                         '--sysroot=' + str(toolchain/'riscv32-linux-musl')])


if __name__ == '__main__':
    unittest.main()
