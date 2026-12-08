"""Exercise build-tools.sh with fake Cargo and fixture-local installation."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / "vm/scripts"))
from configuration_fixture import seed


class SdkBuildToolsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        scripts = self.root / 'sdk-and-tools/tools/scripts'
        scripts.mkdir(parents=True)
        self.script = scripts / 'build-tools.sh'
        shutil.copy2(ROOT / 'sdk-and-tools/tools/scripts/build-tools.sh', self.script)
        (self.root / 'scripts/build_tools').mkdir(parents=True)
        (self.root / 'scripts/build_tools/txplane-compile-id.py').write_text('print("fixture-id")\n')
        self.source = self.root / 'sdk-and-tools/tools/source/rust_bpa_pack'
        self.source.mkdir(parents=True)
        stale = self.source / 'target/release/rust_bpa_pack'
        stale.parent.mkdir(parents=True)
        stale.write_text('#!/bin/sh\necho STALE\n')
        stale.chmod(0o755)
        fakebin = self.root / 'fake-bin'
        fakebin.mkdir()
        cargo = fakebin / 'cargo'
        cargo.write_text('''#!/usr/bin/env python3
import json,os,pathlib,sys
a=sys.argv[1:]
with open(os.environ['CARGO_COMMAND_LOG'],'a') as f: f.write(json.dumps(a)+'\\n')
if a[0] == 'clean': sys.exit(0)
if os.environ.get('FAIL_CARGO') == '1': sys.exit(19)
if os.environ.get('NO_ARTIFACT') == '1': sys.exit(0)
target=a[a.index('--target-dir')+1] if '--target-dir' in a else os.environ['CARGO_TARGET_DIR']
p=pathlib.Path(target)/'configured-host/release/rust_bpa_pack'
p.parent.mkdir(parents=True,exist_ok=True)
p.write_text('#!/bin/sh\\necho FRESH\\n');p.chmod(0o755)
print(json.dumps({'reason':'compiler-artifact','target':{'name':'rust_bpa_pack','kind':['bin']},'executable':str(p)}))
''')
        cargo.chmod(0o755)
        # The old script ignores CARGO_INSTALL_ROOT. Prevent any writes outside
        # the fixture even while exercising its failing behavior before the fix.
        cp = fakebin / 'cp'
        cp.write_text('''#!/usr/bin/env python3
import os,pathlib,shutil,sys
a=[v for v in sys.argv[1:] if not v.startswith('-')]
source,dest=map(pathlib.Path,a)
if not dest.resolve().is_relative_to(pathlib.Path(os.environ['FIXTURE_ROOT'])): sys.exit(0)
shutil.copy2(source,dest)
''')
        cp.chmod(0o755)
        self.env = os.environ | {'PATH': str(fakebin)+os.pathsep+os.environ['PATH'],
            'FIXTURE_ROOT': str(self.root), 'CARGO_COMMAND_LOG': str(self.root / 'cargo.jsonl'),
            'CARGO_TARGET_DIR': str(self.root / 'separate target'),
            'CARGO_INSTALL_ROOT': str(self.root / 'install')}
        seed(self.root)

    def run_script(self, *args):
        return subprocess.run(['bash', str(self.script), *args], cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_installs_exact_cargo_artifact_from_external_target(self):
        result = self.run_script('--bin', 'rust_bpa_pack')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path in ('sdk-and-tools/tools/bin/rust_bpa_pack', 'install/bin/rust_bpa_pack'):
            self.assertIn('FRESH', (self.root / path).read_text())
        commands = [json.loads(line) for line in (self.root/'cargo.jsonl').read_text().splitlines()]
        self.assertIn('--locked', commands[-1])
        self.assertIn('--offline', commands[-1])

    def test_cargo_failure_never_installs_stale_binary(self):
        self.env['FAIL_CARGO'] = '1'
        result = self.run_script('--bin', 'rust_bpa_pack', '--force-build')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root/'install/bin/rust_bpa_pack').exists())
        self.assertFalse((self.root/'sdk-and-tools/tools/bin/rust_bpa_pack').exists())

    def test_missing_cargo_artifact_never_installs_stale_binary(self):
        self.env['NO_ARTIFACT'] = '1'
        result = self.run_script('--bin', 'rust_bpa_pack')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('expected exactly one Cargo executable', result.stderr)
        self.assertFalse((self.root/'install/bin/rust_bpa_pack').exists())

    def test_per_tool_override_and_relative_install_root(self):
        override = str(self.root/'tool target')
        self.env['RUST_BPA_PACK_BUILD_TARGET_DIR'] = override
        self.env['CARGO_INSTALL_ROOT'] = 'relative install'
        result = self.run_script('--bin', 'rust_bpa_pack', '--force-build')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('FRESH', (self.root/'relative install/bin/rust_bpa_pack').read_text())
        commands = [json.loads(line) for line in (self.root/'cargo.jsonl').read_text().splitlines()]
        self.assertEqual([command[0] for command in commands], ['clean', 'build'])
        for command in commands:
            self.assertEqual(command[command.index('--target-dir')+1], override)

    def test_invalid_bin_argument_fails_without_invoking_cargo(self):
        for args in (('--bin',), ('--bin', 'rust_struct_layout')):
            result = self.run_script(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.root/'cargo.jsonl').exists())

    def test_help_does_not_need_compile_identity_or_old_tools(self):
        (self.root/'scripts/build_tools/txplane-compile-id.py').unlink()
        result = self.run_script('--help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertNotIn('rust_struct_layout', result.stdout)


if __name__ == '__main__':
    unittest.main()
