"""Dependency-local invalidation and fail-closed component publication."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from txplane_build_cache.components import Components, cache_root, crate_inputs
from t6_scan import sha


class ComponentsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        self.root.mkdir()
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        self.put('Cargo.toml', '[workspace]\nmembers=["chain/app", "common/abi"]\n')
        self.put('Cargo.lock', 'lock')
        self.put('chain/app/Cargo.toml', '[package]\nname="app"\nversion="0.1.0"\n[dependencies]\nabi={path="../../common/abi"}\n')
        self.put('chain/app/src/lib.rs', 'fn host() {}')
        self.put('common/abi/Cargo.toml', '[package]\nname="abi"\nversion="0.1.0"\n')
        self.put('common/abi/src/lib.rs', 'struct Abi;')
        self.put('kernel/Cargo.toml', '[workspace]\n[package]\nname="kernel"\nversion="0.1.0"\n[dependencies]\nabi={path="../common/abi"}\n')
        self.put('kernel/src/main.rs', 'fn kernel() {}')
        self.put('scripts/txplane_build_cache/components.py', 'recipe')
        self.report = {'toolchains': {'host': {'rustc': 'host1'}, 'kernel': {'rustc': 'kernel1'}}, 'linker': {}}
        self.context = Components(self.root, self.report)

    def put(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def key(self, kind='chain', options=None):
        manifest = 'kernel/Cargo.toml' if kind == 'kernel' else 'chain/app/Cargo.toml'
        return self.context.identity(kind, [manifest], options or {})[0]

    def test_docs_branch_and_test_changes_do_not_invalidate_binary(self):
        before = self.key()
        self.put('README.md', 'another branch')
        self.put('chain/app/README.md', 'documentation')
        self.put('chain/app/tests/smoke.rs', 'test')
        # A different branch name/HEAD is evidence, not a binary dependency.
        subprocess.run(['git', '-C', str(self.root), 'symbolic-ref', 'HEAD', 'refs/heads/other'], check=True)
        self.assertEqual(before, self.key())

    def test_host_change_does_not_invalidate_kernel(self):
        host, kernel = self.key(), self.key('kernel')
        self.put('chain/app/src/lib.rs', 'fn changed() {}')
        self.assertNotEqual(host, self.key())
        self.assertEqual(kernel, self.key('kernel'))

    def test_abi_change_invalidates_transitive_dependents(self):
        host, kernel = self.key(), self.key('kernel')
        self.put('common/abi/src/lib.rs', 'struct Changed;')
        self.assertNotEqual(host, self.key())
        self.assertNotEqual(kernel, self.key('kernel'))

    def test_backend_options_and_actual_toolchain_invalidate(self):
        self.assertNotEqual(self.key(options={'features': ['software-mmu-only']}),
                            self.key(options={'features': ['host-mmu-only']}))
        host, kernel = self.key(), self.key('kernel')
        self.report['toolchains']['host']['rustc'] = 'host2'
        self.assertNotEqual(host, self.key())
        self.assertEqual(kernel, self.key('kernel'))

    def test_compile_time_readme_is_not_excluded(self):
        self.put('chain/app/src/lib.rs', 'const X: &str = include_str!("../README.md");')
        self.put('chain/app/README.md', 'input1')
        before = self.key()
        self.put('chain/app/README.md', 'input2')
        self.assertNotEqual(before, self.key())

    def acquire(self, producer):
        # Producer HEAD is metadata; this fixture deliberately has no commits.
        original = subprocess.check_output
        def output(argv, **kwargs):
            if argv[-2:] == ['rev-parse', 'HEAD']:
                return 'producer\n'
            return original(argv, **kwargs)
        with patch('subprocess.check_output', side_effect=output):
            self.context.acquire('chain', ['chain/app/Cargo.toml'], {},
                                 {'driver': self.root / 'target/driver'}, producer)

    def test_warm_reuse_and_corruption_never_rebuilds_silently(self):
        calls = []
        def producer():
            calls.append(1)
            self.put('target/driver', 'executable')
        self.acquire(producer)
        (self.root / 'target/driver').unlink()
        self.acquire(producer)
        self.assertEqual(len(calls), 1)
        self.assertTrue(self.context.records[-1]['hit'])
        cache = self.context.store / 'chain' / self.key()
        (cache / 'driver').write_text('corrupt')
        with self.assertRaisesRegex(ValueError, 'CACHE_INVALID'):
            self.acquire(producer)
        self.assertEqual(len(calls), 1)

    def test_delivery_does_not_overwrite_cargo_hardlinks(self):
        self.acquire(lambda: self.put('target/driver', 'cached flavor'))
        output = self.root / 'target/driver'
        output.unlink()
        dependency = self.put('target/deps/other-flavor', 'other flavor')
        os.link(dependency, output)
        self.acquire(lambda: self.fail('must reuse'))
        self.assertEqual(output.read_text(), 'cached flavor')
        self.assertEqual(dependency.read_text(), 'other flavor')

    def test_interrupted_build_is_not_published(self):
        def fail():
            self.put('target/driver', 'partial')
            raise ValueError('interrupted')
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            self.acquire(fail)
        self.assertFalse((self.context.store / 'chain' / self.key()).exists())

    def test_no_build_miss_and_input_change_are_rejected(self):
        self.context.no_build = True
        with self.assertRaisesRegex(ValueError, 'component missing'):
            self.acquire(lambda: self.fail('must not build'))
        self.context.no_build = False
        def change():
            self.put('target/driver', 'binary')
            self.put('common/abi/src/lib.rs', 'changed during build')
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            self.acquire(change)

    def test_context_is_independent_of_cwd_and_symlink(self):
        alias = Path(self.tmp.name) / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(cache_root(alias), cache_root(self.root / 'chain/app'))
        with patch.dict(os.environ, {'TXPLANE_CACHE_ROOT': 'relative'}):
            with self.assertRaisesRegex(ValueError, 'absolute'):
                cache_root(self.root)

    def test_timing_recipe_change_does_not_invalidate_diagnostic(self):
        recipe = 'scripts/performance/quick_perf_driver.py'
        self.put(recipe, 'recipe1')
        before = self.context.identity('chain-timing', ['chain/app/Cargo.toml'], {}, extra=(recipe,))[0]
        diagnostic = self.key()
        self.put(recipe, 'recipe2')
        self.assertNotEqual(before, self.context.identity('chain-timing', ['chain/app/Cargo.toml'], {}, extra=(recipe,))[0])
        self.assertEqual(diagnostic, self.key())

    def test_make_overrides_are_rejected_before_cache_lookup(self):
        spec = importlib.util.spec_from_file_location('quick_perf_entry', ROOT / 'scripts/quick-perf.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for name in ('CARGOFLAGS', 'CARGO_FLAGS', 'PROFILE', 'FEATURES', 'ABI_SUITE', 'OBJCOPY', 'STRIP'):
            with self.subTest(name=name), patch.dict(os.environ, {name: 'override'}):
                with self.assertRaisesRegex(ValueError, 'unset ' + name):
                    module._prepare_builds([], False, False)
        for name in ('GEN_CONTRACT_META_RUSTC', 'GEN_CONTRACT_META_CARGO',
                     'GEN_CONTRACT_META_SHARED_TARGET_DIR', 'TXPLANE_RUSTC_ABI_COLLECT',
                     'TXPLANE_RUSTC_LAYOUT_BIN', 'TXPLANE_META_INTERNAL_WRAPPER'):
            for value in ('override', '0', ''):
                with self.subTest(name=name, value=value), patch.dict(os.environ, {name: value}):
                    with self.assertRaisesRegex(ValueError, 'GEN_CONTRACT_META_/TXPLANE_RUSTC_'):
                        module._prepare_builds([], False, False)


if __name__ == '__main__':
    unittest.main()
