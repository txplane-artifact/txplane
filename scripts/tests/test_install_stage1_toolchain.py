#!/usr/bin/env python3
"""Test stage1 archive formats and download selection without network or global installs."""
import os
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import script_test_paths


INSTALLER = script_test_paths.ROOT / 'sdk-and-tools/tools/scripts/install_stage1_toolchain.sh'
SCRIPTS = script_test_paths.SCRIPTS
SPEC = importlib.util.spec_from_file_location('stage1_checker', SCRIPTS / 'build_tools/check-build-toolchains.py')
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


@unittest.skipUnless(shutil.which('rustup') and shutil.which('git'), 'rustup and git required')
class Stage1ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.installer = self.root / 'sdk-and-tools/tools/scripts/install_stage1_toolchain.sh'
        self.installer.parent.mkdir(parents=True)
        shutil.copyfile(INSTALLER, self.installer)
        (self.root / 'scripts').mkdir()
        for name in ('build_tools/check-build-toolchains.py', 'build_tools/build-file-digests.py', 'environment/toolchain_assets.py'):
            (self.root / 'scripts' / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(SCRIPTS / name, self.root / 'scripts' / name)
        self.env = dict(os.environ, RUSTUP_HOME=str(self.root / 'rustup'),
                        RUSTUP=shutil.which('rustup'))
        for var in ('TOOLCHAIN_REPOSITORY', 'TXPLANE_TOOLCHAIN_BASE_URL', 'TXPLANE_TOOLCHAIN_CACHE'):
            self.env.pop(var, None)
        self.env['TXPLANE_TOOLCHAIN_CACHE'] = str(self.root / 'cache')
        stage1 = self.root / 'fixture' / 'stage1'
        (stage1 / 'bin').mkdir(parents=True)
        (stage1 / 'lib').mkdir()
        (stage1 / 'lib/librustc_driver-fixture.so').write_bytes(b'fixture')
        for name in ('rustc', 'cargo'):
            executable = stage1 / 'bin' / name
            executable.write_text('#!/bin/sh\n'
                                  'if [ "$1" = --print ] && [ "$2" = sysroot ]; then\n'
                                  '  cd "$(dirname "$0")/.." && pwd\n'
                                  'else\n'
                                  f'  echo "commit-hash: {name}-fixture"\n'
                                  '  echo "host: x86_64-unknown-linux-gnu"\n'
                                  '  echo "release: fixture"\nfi\n')
            executable.chmod(0o755)
        self.stage1 = stage1
        self.manifest = self.root / 'scripts/build-toolchains.json'
        self.manifest.write_text(json.dumps({'schema': 1, 'metadata': {
            'toolchain': 'stage1-format-test', 'rustc_commit': 'rustc-fixture',
            'cargo_commit': 'cargo-fixture', 'host': 'x86_64-unknown-linux-gnu',
            'cargo_sha256': checker.sha256(stage1 / 'bin/cargo'),
            'tree_sha256': checker.tree_identity(stage1)['sha256']}}))

        self.asset_name = 'rustc_contract_meta-stage1.tar.xz'
        self.bundled = self.root / 'sdk-and-tools/prebuilt-tools' / self.asset_name
        self.bundled.parent.mkdir()
        shutil.copyfile(self.archive('fixture.tar.xz'), self.bundled)
        notice = self.bundled.with_name(self.bundled.name + '.notices.tgz')
        notice.write_bytes(b'fixture notices')
        package = {'id': 'stage1'}
        for kind, path in [('archive', self.bundled), ('notices', notice)]:
            package[kind] = str(path.relative_to(self.root))
            package[kind + '_bytes'] = path.stat().st_size
            package[kind + '_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        register = self.root / 'sdk-and-tools/prebuilt-tools/toolchain-notices.json'
        register.write_text(json.dumps([package]))

    def archive(self, name):
        archive = self.root / name
        with tarfile.open(archive, 'w:xz' if name.endswith('.xz') else 'w:gz') as output:
            output.add(self.stage1, arcname='stage1')
        return archive

    def run_installer(self, *args):
        return subprocess.run(['bash', str(self.installer), '--channel', 'stage1-format-test',
                                 '--install-parent', str(self.root / 'install'), *args],
                                env=self.env, input='', text=True, capture_output=True)

    def install(self, *args):
        result = self.run_installer(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.root / 'install/stage1/lib/librustc_driver-fixture.so').read_bytes(),
                         b'fixture')
        return result.stdout

    def test_local_formats(self):
        for extension in ('tar.xz', 'tar.gz', 'tgz'):
            with self.subTest(extension=extension):
                self.install('--tarball', str(self.archive('fixture.' + extension)), '--force')

    def test_fixed_source_selects_only_registered_name(self):
        source = self.root / 'fixed-release'
        source.mkdir()
        for asset in (self.bundled, self.bundled.with_name(self.asset_name + '.notices.tgz')):
            asset.rename(source / asset.name)
        (source / 'rustc_contract_meta-stage1-29991231.tar.xz').write_bytes(b'newer')
        output = self.install('--base-url', source.as_uri())
        self.assertIn(str(self.root / 'cache' / self.asset_name), output)

    def test_default_uses_bundled_archive_without_fetch(self):
        output = self.install()
        self.assertIn('Using verified stage1 archive: ' + str(self.bundled), output)

    def test_matching_existing_tree_is_reused_without_archive_or_download(self):
        self.install('--tarball', str(self.archive('fixture.tar.xz')))
        before = (self.root / 'install/stage1/bin/rustc').stat().st_ino
        output = self.install('--tarball', str(self.root / 'absent.tar.xz'))
        self.assertIn('Reused existing stage1', output)
        self.assertEqual((self.root / 'install/stage1/bin/rustc').stat().st_ino, before)

    def test_healthy_old_compiler_is_rejected_and_explicit_upgrade_succeeds(self):
        archive = self.archive('fixture.tar.xz')
        self.install('--tarball', str(archive))
        installed = self.root / 'install/stage1/bin/rustc'
        old = installed.read_text().replace('rustc-fixture', 'old-rustc')
        installed.write_text(old)
        link = self.root / 'rustup/toolchains/stage1-format-test'
        before = link.readlink()
        result = self.run_installer('--tarball', str(archive))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('metadata bin/lib tree', result.stdout)
        self.assertIn('--replace-stage1', result.stderr)
        self.assertEqual(installed.read_text(), old)
        self.assertEqual(link.readlink(), before)
        self.install('--tarball', str(archive), '--force')
        self.assertIn('rustc-fixture', installed.read_text())

    def test_source_build_without_git_hash_requires_pinned_release_and_tree(self):
        pins = json.loads(self.manifest.read_text())
        expected = pins['metadata']
        for name in ('rustc', 'cargo'):
            path = self.stage1 / 'bin' / name
            path.write_text(path.read_text().replace(f'  echo "commit-hash: {name}-fixture"\n', ''))
            expected[name + '_commit'] = 'unknown'
            expected[name + '_release'] = 'fixture'
        expected['cargo_sha256'] = checker.sha256(self.stage1 / 'bin/cargo')
        expected['tree_sha256'] = checker.tree_identity(self.stage1)['sha256']
        self.manifest.write_text(json.dumps(pins))
        checker.inspect_metadata_root(self.stage1, self.manifest)
        expected['cargo_release'] = 'other'
        self.manifest.write_text(json.dumps(pins))
        with self.assertRaisesRegex(ValueError, 'metadata cargo release'):
            checker.inspect_metadata_root(self.stage1, self.manifest)

    def test_same_versions_but_changed_driver_are_not_reused(self):
        self.install('--tarball', str(self.archive('fixture.tar.xz')))
        driver = self.root / 'install/stage1/lib/librustc_driver-fixture.so'
        driver.write_bytes(b'old complete package with identical version strings')
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('metadata bin/lib tree', result.stdout)
        self.assertIn('existing stage1 does not match', result.stderr)

    def test_force_does_not_replace_valid_install_with_wrong_archive(self):
        self.install('--tarball', str(self.archive('fixture.tar.xz')))
        installed = self.root / 'install/stage1'
        before = checker.tree_identity(installed)
        (self.stage1 / 'lib/librustc_driver-fixture.so').write_bytes(b'wrong archive')
        result = self.run_installer('--tarball', str(self.archive('wrong.tar.xz')), '--force')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('archive identity mismatch', result.stderr)
        self.assertEqual(checker.tree_identity(installed), before)
        self.assertEqual((self.root / 'rustup/toolchains/stage1-format-test').resolve(), installed)

    def test_unverified_compiler_is_not_executed(self):
        sentinel = self.root / 'compiler-was-run'
        rustc = self.stage1 / 'bin/rustc'
        rustc.write_text('#!/bin/sh\ntouch "' + str(sentinel) + '"\nexit 1\n')
        result = self.run_installer('--tarball', str(self.archive('local-repack.tgz')))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('archive identity mismatch', result.stderr)
        self.assertFalse(sentinel.exists())

    def test_manifest_selection_is_explicit_and_checked(self):
        custom = self.root / 'custom.json'
        expected = json.loads(self.manifest.read_text())
        expected['metadata']['cargo_commit'] = 'different'
        custom.write_text(json.dumps(expected))
        result = self.run_installer('--tarball', str(self.archive('fixture.tar.xz')),
                                    '--manifest', str(custom))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('metadata cargo commit', result.stdout)
        self.assertFalse((self.root / 'install/stage1').exists())

    def test_missing_pinned_archive_does_not_fall_back_to_git(self):
        self.bundled.unlink()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('TXPLANE_TOOLCHAIN_BASE_URL', result.stderr)
        self.assertNotIn('git fetch', result.stdout + result.stderr)

    def test_different_registration_requires_explicit_replacement(self):
        self.install()
        original = self.root / 'install/stage1'
        other = self.root / 'other-stage1'
        shutil.copytree(original, other)
        subprocess.run([self.env['RUSTUP'], 'toolchain', 'link', 'stage1-format-test', str(other)],
                       env=self.env, check=True)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        registration = self.root / 'rustup/toolchains/stage1-format-test'
        self.assertEqual(registration.resolve(), other)
        self.install('--force')
        self.assertEqual(registration.resolve(), original)

    def test_killed_replacement_leaves_complete_active_tree_and_can_reenter(self):
        self.install()
        installed = self.root / 'install/stage1'
        (installed / 'previous-version-marker').touch()
        real = self.env['RUSTUP']
        shim = self.root / 'rustup-shim'
        shim.write_text('#!/bin/sh\nif [ "$1" = run ] && [ "$4" = -vV ]; then '
                        'kill -KILL "$PPID"; exit 1; fi\nexec "' + real + '" "$@"\n')
        shim.chmod(0o755)
        self.env['RUSTUP'] = str(shim)
        failed = self.run_installer('--force')
        self.assertNotEqual(failed.returncode, 0)
        self.assertTrue((installed / 'bin/rustc').is_file())
        self.assertFalse((installed / 'previous-version-marker').exists())
        previous = list(installed.parent.glob('.install-stage1.*/extracted/previous-version-marker'))
        self.assertEqual(len(previous), 1)
        self.env['RUSTUP'] = real
        self.assertIn('Reused existing stage1', self.install())

    def test_failure_and_interrupt_after_promotion_restore_tree_and_registration(self):
        self.install()
        installed = self.root / 'install/stage1'
        marker = installed / 'saved-user-file'
        marker.write_text('original')
        previous = self.root / 'other-stage1'
        shutil.copytree(installed, previous)
        registration = self.root / 'rustup/toolchains/stage1-format-test'
        subprocess.run([self.env['RUSTUP'], 'toolchain', 'link', 'stage1-format-test', str(previous)],
                       env=self.env, check=True)
        shim = self.root / 'rustup-shim'
        real = self.env['RUSTUP']
        self.env['RUSTUP'] = str(shim)
        for fail in ('exit 23', 'kill -TERM "$PPID"; exit 0'):
            shim.write_text('#!/bin/sh\nif [ "$1" = "run" ]; then ' + fail +
                            '; fi\nexec "' + real + '" "$@"\n')
            shim.chmod(0o755)
            result = self.run_installer('--force')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(marker.read_text(), 'original')
            self.assertEqual(registration.resolve(), previous)
            self.assertEqual(list(installed.parent.glob('.install-stage1.*')), [])
        self.env['RUSTUP'] = real
        self.install('--force')


if __name__ == '__main__':
    unittest.main()
