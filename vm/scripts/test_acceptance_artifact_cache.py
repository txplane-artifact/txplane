#!/usr/bin/env python3
"""Cache safety tests using tiny files; these are not VM acceptance evidence."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name('acceptance-artifact-cache.py')
spec = importlib.util.spec_from_file_location('artifact_cache', SCRIPT)
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'build'
        self.output.mkdir()
        self.entry = self.root / 'cache/key'
        self.restored = self.root / 'restored'
        self.restored.mkdir()
        file = self.output / 'source/fixture.bpa'
        file.parent.mkdir()
        file.write_bytes(b'source-built fixture')
        self.manifest = dict(schema=1, suite_id=7, fallback=0, source_commit='old',
                             artifacts=[dict(role=role, path='source/fixture.bpa', sha256=cache.digest(file))
                                        for role in cache.ROLES])
        (self.output / 'manifest.json').write_text(json.dumps(self.manifest))

    def test_restore_rebinds_commit_and_retains_build_provenance(self):
        cache.publish(self.entry, self.output, 'key')
        self.assertTrue(cache.restore(self.entry, self.restored, 'key', 'new'))
        manifest = json.loads((self.restored / 'manifest.json').read_text())
        self.assertEqual(manifest['source_commit'], 'new')
        self.assertEqual(manifest['cache'], dict(key='key', built_from_commit='old', hit=True))
        self.assertEqual((self.restored / 'source/fixture.bpa').read_bytes(), b'source-built fixture')
        self.assertFalse((self.restored / 'run.json').exists())

    def test_old_suite_and_missing_no_write_observer_are_rejected(self):
        for suite in (1, 5, 6):
            with self.assertRaises(ValueError):
                cache.checked_files(self.output, self.manifest | {'suite_id': suite})
        missing = self.manifest | {'artifacts': [row for row in self.manifest['artifacts']
                                                if row['role'] != 'observe_no_write_module']}
        with self.assertRaises(ValueError):
            cache.checked_files(self.output, missing)

    def test_corrupt_existing_entries_fail_closed_and_are_not_overwritten(self):
        self.assertFalse(cache.restore(self.entry,self.restored,'key','new'))
        cache.publish(self.entry,self.output,'key')
        with self.assertRaisesRegex(ValueError,'CACHE_INVALID'):
            cache.restore(self.entry,self.restored,'wrong','new')
        (self.entry/'source/fixture.bpa').write_bytes(b'corruption')
        with self.assertRaisesRegex(ValueError,'CACHE_INVALID'):
            cache.restore(self.entry,self.restored,'key','new')
        with self.assertRaisesRegex(ValueError,'refusing to overwrite'):
            cache.publish(self.entry,self.output,'key')
        (self.entry/'source/fixture.bpa').unlink()
        with self.assertRaisesRegex(ValueError,'CACHE_INVALID'):
            cache.restore(self.entry,self.restored,'key','new')
        self.assertFalse((self.restored/'manifest.json').exists())

    def test_path_escape_symlink_and_missing_roles_are_rejected(self):
        cache.publish(self.entry,self.output,'key')
        original=json.loads((self.entry/'manifest.json').read_text())
        for mutate in (lambda m:m['artifacts'][0].update(path='../outside'),lambda m:m['artifacts'].pop(),
                       lambda m:m['cache'].pop('built_from_commit'),
                       lambda m:m['cache'].update(built_from_commit='other')):
            manifest=json.loads(json.dumps(original));mutate(manifest)
            (self.entry/'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError,'CACHE_INVALID'):
                cache.restore(self.entry,self.restored,'key','new')
        (self.entry/'manifest.json').write_text(json.dumps(original))
        path=self.entry/'source/fixture.bpa';path.unlink();path.symlink_to(self.output/'source/fixture.bpa')
        with self.assertRaisesRegex(ValueError,'CACHE_INVALID'):
            cache.restore(self.entry,self.restored,'key','new')

    def test_toolchain_bytes_environment_and_cargo_config_invalidate_key(self):
        toolroot = self.root / 'tools'
        (toolroot / 'bin').mkdir(parents=True)
        (toolroot / 'lib').mkdir()
        for name in ('rustc', 'cargo', 'as', 'ld'):
            (toolroot / 'bin' / name).write_text(name)
        library = toolroot / 'lib/runtime.rlib'
        library.write_text('library')
        report = self.root / 'toolchains.json'
        report.write_text(json.dumps(dict(status='PASS', toolchains=dict(host={
            name: dict(path=str(toolroot / 'bin' / name)) for name in ('rustc', 'cargo')}),
            linker=dict(
                ld=dict(path=str(toolroot / 'bin/ld')),
                optional_strip=dict(present=False),
                guest_inputs=dict(runtime_libc=dict(present=True, sha256='fixture')),
            ))))
        cargo_home = self.root / 'cargo'
        cargo_home.mkdir()
        with patch.object(cache, 'source_inputs', return_value=[]), \
             patch.object(cache.shutil, 'which', return_value=str(toolroot / 'bin/as')), \
             patch.dict(cache.os.environ, {'CARGO_HOME': str(cargo_home)}, clear=True):
            original = cache.identity(self.root, report)
            library.write_text('new library')
            self.assertNotEqual(cache.identity(self.root, report), original)
            library.write_text('library')
            self.assertEqual(cache.identity(self.root, report), original)
            (toolroot / 'bin/rustc').write_text('new compiler, same reported version')
            self.assertNotEqual(cache.identity(self.root, report), original)
            (toolroot / 'bin/rustc').write_text('rustc')
            (toolroot / 'bin/ld').write_text('new linker, same reported version')
            self.assertNotEqual(cache.identity(self.root, report), original)
            (toolroot / 'bin/ld').write_text('ld')
            (cargo_home / 'config.toml').write_text('[build]\ntarget = "other"\n')
            self.assertNotEqual(cache.identity(self.root, report), original)
            (cargo_home / 'config.toml').unlink()
            with patch.dict(cache.os.environ, {'PROFILE': 'different'}):
                self.assertNotEqual(cache.identity(self.root, report), original)
            value = json.loads(report.read_text())
            value['linker']['guest_inputs']['runtime_libc']['sha256'] = 'changed'
            report.write_text(json.dumps(value))
            self.assertNotEqual(cache.identity(self.root, report), original)

    def test_only_build_dependencies_invalidate_source_identity(self):
        repo = self.root / 'repo'
        repo.mkdir()
        def git(*args):
            subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True)
        git('init', '-q')
        git('config', 'user.name', 'Cache test')
        git('config', 'user.email', 'cache@example.invalid')
        def commit(path, content):
            file = repo / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content)
            git('add', '.')
            git('commit', '-qm', 'fixture')
        commit('contract-examples/load/src/lib.rs', 'original')
        original = cache.source_inputs(repo)
        commit('docs/readme.md', 'documentation')
        commit('chain/txplane-chain/src/host.rs', 'host implementation')
        commit('contract-examples/load/out/load.bpa', 'generated')
        self.assertEqual(cache.source_inputs(repo), original)
        commit('common/txplane_abi/src/lib.rs', 'ABI dependency')
        self.assertNotEqual(cache.source_inputs(repo), original)
        baseline = cache.source_inputs(repo)
        commit('contract-examples/load/src/lib.rs', 'changed')
        self.assertNotEqual(cache.source_inputs(repo), baseline)
        git('rm', 'contract-examples/load/src/lib.rs')
        git('commit', '-qm', 'delete input')
        self.assertNotEqual(cache.source_inputs(repo), baseline)


if __name__ == '__main__':
    unittest.main()
