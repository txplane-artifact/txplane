"""Diagnostic recipe/cache tests; subprocess execution stops before Kernel build."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_build as build
import control_counterfactual as mutant


class StopBeforeKernel(Exception):
    pass


class ControlKernelBuildTests(unittest.TestCase):
    def test_kernel_feature_changes_the_real_cache_identity(self):
        self.assertEqual(build.OPTIONS['kernel_features'], 'security-evidence')
        old = {k: v for k, v in build.OPTIONS.items() if k != 'kernel_features'}
        args = (build.RECIPE, {}, {'fixture': 'no tools run'})
        self.assertNotEqual(build.cache_key(*args, old), build.cache_key(*args, build.OPTIONS))

    def test_safe_build_executes_feature_in_options(self):
        calls = []
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            root = Path(temporary)
            output = root / 'build'
            products = root / 'products'; products.mkdir()
            source = {'files': {'Cargo.lock': 'a' * 64}, 'layout': {'Cargo.lock': {'mode': '100644', 'target': None}}}
            tools = {'status': 'PASS', 'linker': {}, 'toolchains': {'metadata': {'rustc': {'path': 'fixture-rustc'}, 'cargo': {'path': 'fixture-cargo'}}}}

            def command(argv, **kwargs):
                argv = list(map(str, argv)); calls.append(argv)
                if argv[:2] == ['make', '-C']:
                    raise StopBeforeKernel
                if '--output' in argv:
                    Path(argv[argv.index('--output') + 1]).write_text(json.dumps(tools))
                if '--capabilities' in argv:
                    kwargs['stdout'].write(b'{}')
                return (0, 0, 'finished')

            stack.enter_context(patch.object(build, 'exclusive', return_value=contextlib.nullcontext()))
            stack.enter_context(patch.object(build, 'source_identity', return_value=source['files']))
            stack.enter_context(patch.object(build, 'record_source', return_value=source))
            stack.enter_context(patch.object(build, 'tool_identity', return_value=dict(linker={})))
            stack.enter_context(patch.object(build, 'pinned_symbol_tool', return_value=dict(path='pinned-llvm-nm', sha256='a'*64, libraries={})))
            stack.enter_context(patch.object(build, 'coordination_root', return_value=root))
            stack.enter_context(patch.object(build, 'artifact_cache', return_value=contextlib.nullcontext((products, False))))
            stack.enter_context(patch.object(build, 'run', side_effect=command))
            stack.enter_context(patch.object(build.shutil, 'disk_usage', return_value=SimpleNamespace(free=16 * 1024**3)))
            stack.enter_context(patch.object(build.shutil, 'copy2'))
            stack.enter_context(patch.object(build.importlib.util, 'spec_from_file_location', return_value=SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module: None))))
            stack.enter_context(patch.object(build.importlib.util, 'module_from_spec', return_value=SimpleNamespace()))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaises(StopBeforeKernel):
                build.build(root, output)
        self.assertIn('FEATURES=' + build.OPTIONS['kernel_features'], calls[-1])

    def test_kernel_mutant_keeps_safe_kernel_diagnostic_features(self):
        import component_reuse
        import control_mutant_build
        import intra_execution
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
            root = Path(temporary)
            safe = root / 'safe'; safe.mkdir()
            source = {'files': {'Cargo.lock': 'a' * 64}}
            (safe / 'source.json').write_text(json.dumps(source))
            (safe / 'artifacts').mkdir()
            from test_r01_protocol import fixture
            options = dict(build.OPTIONS, **fixture()[0])
            (safe / 'artifacts/manifest.json').write_text(json.dumps({'options': options}))

            def overlay(root, directory, kind, files):
                directory.mkdir(parents=True)
                return {'changes': [{'file': 'kernel/src/example.rs'}]}

            stack.enter_context(patch.object(mutant, 'check_build'))
            stack.enter_context(patch.object(mutant, 'configured_options', return_value=options))
            stack.enter_context(patch.object(mutant, 'source_identity', return_value=source['files']))
            stack.enter_context(patch.object(component_reuse, 'resolve_context',
                                            return_value={'compiler_root': str(root / 'targets')}))
            stack.enter_context(patch.object(component_reuse, 'preflight', return_value={}))
            stack.enter_context(patch.object(mutant, 'exclusive', return_value=contextlib.nullcontext()))
            stack.enter_context(patch.object(mutant, 'overlay', side_effect=overlay))
            stack.enter_context(patch.object(intra_execution, 'parallel_map',
                side_effect=lambda name, items, worker, **kwargs: [worker(item) for item in items]))
            component = stack.enter_context(patch.object(control_mutant_build, 'build_components',
                                                         side_effect=StopBeforeKernel))
            with self.assertRaises(StopBeforeKernel):
                mutant.build(root, safe, root / 'mutants')
        component.assert_called_once()
        self.assertEqual(component.call_args.kwargs['kernel_features'], build.OPTIONS['kernel_features'])
        self.assertNotIn('e07-stage-trace', component.call_args.kwargs['kernel_features'])


if __name__ == '__main__':
    unittest.main()
