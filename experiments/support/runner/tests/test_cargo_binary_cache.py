"""Exercise shared compiler decisions with real, locked offline Cargo binaries."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cargo_binary_cache as cache
import compiler_command


class CargoBinaryCache(unittest.TestCase):
    requires_native_build = True

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base/'repo'
        (self.root/'src/bin').mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parents[4]/'rust-toolchain.toml', self.root/'rust-toolchain.toml')
        self.manifest = self.root/'Cargo.toml'
        self.manifest.write_text('[package]\nname="unit"\nversion="0.1.0"\nedition="2021"\n[features]\nextra=[]\n')
        self.asset = self.root/'asset with space'
        self.asset.write_text('A')
        (self.root/'src/lib.rs').write_text('pub const VALUE:&str = include_str!("../asset with space");')
        self.chosen = self.root/'src/bin/chosen.rs'
        self.chosen.write_text('fn main(){print!("{}:{}", unit::VALUE, option_env!("TEST_BIN_TOKEN").unwrap_or("0"));}')
        self.other = self.root/'src/bin/other.rs'
        self.other.write_text('compile_error!("must not compile unselected bin");')
        subprocess.run(['cargo','generate-lockfile','--offline'], cwd=self.root, check=True, capture_output=True)
        subprocess.run(['git','init','-q'], cwd=self.root, check=True)
        subprocess.run(['git','add','.'], cwd=self.root, check=True)
        subprocess.run(['git','-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','fixture'],
                       cwd=self.root, check=True)
        self.target = self.base/'target'
        self.log = self.base/'cargo.stdout'
        self.env = os.environ | {'CARGO_TARGET_DIR':str(self.target)}
        self.calls = 0
        for fixture in (patch.dict(os.environ, TXPLANE_CACHE_ROOT=str(self.base/'cache'),
                                   TXPLANE_TIMING_LOG=str(self.base/'timing.md')),
                        patch('compiler_command.preflight', return_value={'toolchains':{}, 'linker':{}})):
            fixture.start()
            self.addCleanup(fixture.stop)

    def build(self, extra=(), transform=None):
        command = ['cargo','build','--offline','--locked','--bin','chosen', *extra]
        stderr = self.log.with_suffix('.stderr')
        def execute(argv):
            self.calls += 1
            with self.log.open('w') as out, stderr.open('w') as err:
                result = subprocess.run(argv, cwd=self.root, env=self.env, stdout=out, stderr=err)
            if transform:
                transform()
            return result.returncode, 0.0, 'finished'
        compiler_command.run(self.root, command, self.root, self.env, [self.log, stderr], execute)
        receipt = json.loads(self.log.with_suffix('.reuse.json').read_text())
        executable, = [r['executable'] for r in cache.cargo_rows(self.log) if r.get('executable')]
        return receipt, subprocess.check_output([executable], text=True)

    def test_semantic_manifest_unused_targets_and_real_transitive_inputs(self):
        first, output = self.build()
        self.assertFalse(first['hit'])
        self.assertEqual(output, 'A:0')
        self.other.unlink()
        (self.root/'LICENSE').write_text('terms')
        self.manifest.write_text('# comment only\n' + self.manifest.read_text())
        shutil.rmtree(self.target)
        second, output = self.build()
        self.assertTrue(second['hit'], second)
        self.assertEqual(self.calls, 1)
        self.assertEqual(subprocess.check_output([self.target/'debug/chosen'],text=True), output)
        self.assertEqual(first['key'], second['key'])
        self.assertNotEqual(first['manifest_sha256'], second['manifest_sha256'])
        self.assertEqual(json.loads((Path(second['origin'])/'command.json').read_text())['manifest_sha256'],
                         first['manifest_sha256'])
        (self.target/'debug/chosen').chmod(0o644)
        self.assertTrue(self.build()[0]['hit'])
        self.assertTrue(os.access(self.target/'debug/chosen', os.X_OK))
        self.asset.write_text('B')
        third, output = self.build()
        self.assertEqual(output, 'B:0')
        change, = [d for d in third['changes'] if d['path'] == self.asset.name]
        self.assertEqual((change['dependency'], change['change']), ('Cargo.toml', 'changed'))
        self.assertNotEqual(change['before'], change['after'])
        self.env['TEST_BIN_TOKEN'] = 'changed'
        fourth, output = self.build()
        self.assertFalse(fourth['hit'])
        self.assertEqual(output, 'B:changed')
        self.assertIn('TEST_BIN_TOKEN', [d['path'] for d in fourth['changes']])
        self.manifest.write_text(self.manifest.read_text() + '\n[package.metadata]\nvalue=2\n')
        self.assertFalse(self.build()[0]['hit'])
        lock = self.root/'Cargo.lock'
        lock.write_text(lock.read_text() + '# producer lock changed\n')
        self.assertIn('Cargo.lock', [d['path'] for d in self.build()[0]['changes']])

    def test_manifest_consumed_as_bytes_and_custom_build_script(self):
        self.chosen.write_text('fn main(){print!("{}",include_str!("../../Cargo.toml").len())}')
        first, old = self.build()
        self.manifest.write_text('# raw input\n' + self.manifest.read_text())
        second, new = self.build()
        self.assertFalse(second['hit'])
        self.assertNotEqual(old, new)
        self.assertIn('Cargo.toml', [d['path'] for d in second['changes']])
        script = self.root/'build.rs'
        script.write_text('fn main(){println!("cargo:rerun-if-changed=Cargo.toml");}')
        third, _ = self.build()
        self.assertFalse(third['hit'])
        self.assertIn('custom build script', third['reason'])
        self.assertFalse(self.build()[0]['hit'])

    def test_corruption_and_unavailable_depinfo(self):
        receipt, _ = self.build()
        product = Path(receipt['origin'])/'executable'
        product.write_bytes(b'changed')
        with patch.dict(os.environ, TXPLANE_ARTIFACT_POLICY='reuse-only'), self.assertRaisesRegex(ValueError,'corrupt'):
            self.build()
        rebuilt, _ = self.build()
        self.assertFalse(rebuilt['hit'])
        self.assertTrue(list(product.parent.parent.glob('.*.invalid-*')))
        self.asset.write_text('B')
        receipt, output = self.build(transform=lambda:(self.target/'debug/chosen.d').unlink())
        self.assertEqual(output, 'B:0')
        self.assertFalse(receipt['hit'])
        self.assertFalse(self.build()[0]['hit'])

    def test_invalid_unselected_workspace_member_cannot_bypass_locked_resolution(self):
        (self.root/'other/src').mkdir(parents=True)
        (self.root/'other/src/lib.rs').touch()
        sibling = self.root/'other/Cargo.toml'
        sibling.write_text('[package]\nname="sibling"\nversion="0.1.0"\nedition="2021"\n')
        self.manifest.write_text(self.manifest.read_text() + '\n[workspace]\nmembers=["other"]\n')
        subprocess.run(['cargo','generate-lockfile','--offline'], cwd=self.root, check=True, capture_output=True)
        self.assertFalse(self.build()[0]['hit'])
        sibling.write_text(sibling.read_text() + '\n[dependencies]\nmissing={path="../missing"}\n')
        with self.assertRaisesRegex(ValueError, 'compiler finished, exit'):
            self.build()
        self.assertEqual(self.calls, 2)

    def test_alternating_features_with_shared_mutable_target(self):
        self.chosen.write_text('fn main(){print!("{}",cfg!(feature="extra"));}')
        for features, expected, hit in [((), 'false', False), (('--features','extra'), 'true', False),
                                        ((), 'false', True)]:
            receipt, actual = self.build(features)
            self.assertEqual((actual,receipt['hit']), (expected,hit))
        argv = ['cargo','build','--offline','--locked','--bin','chosen','--features','extra']
        subprocess.run(argv, cwd=self.root, env=self.env, capture_output=True, check=True)
        self.assertEqual(subprocess.check_output([self.target/'debug/chosen'],text=True), 'true')


if __name__ == '__main__':
    unittest.main()
