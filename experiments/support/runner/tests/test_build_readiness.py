"""Admission failures must be visible before any native stage starts."""
from pathlib import Path
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

RUNNER = Path(__file__).resolve().parents[1]
ROOT = RUNNER.parents[2]
sys.path[:0] = [str(RUNNER), str(ROOT/'scripts')]
import build_readiness
import compiler_command
import experiment_cargo
import reviewer_campaign


class BuildReadinessTests(unittest.TestCase):
    def test_guest_provenance_uses_the_configured_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp)/'python3'
            wrong.write_text('#!/bin/sh\necho wrong-interpreter >&2\nexit 17\n')
            wrong.chmod(0o755)
            with patch.dict(os.environ, TXPLANE_CONFIG_PYTHON=sys.executable, PATH=tmp+os.pathsep+os.environ['PATH']):
                self.assertRegex(build_readiness.guest_provenance(ROOT), r'^[0-9a-f]{64}$')

    def test_target_dependencies_include_shared_drivers_and_strict_only_when_needed(self):
        import reviewer_recipes
        self.assertEqual(set(experiment_cargo.WORKSPACES), set(reviewer_recipes.TARGETS))
        e08 = experiment_cargo.target_manifests(ROOT, 'E08', False)
        for name in (*experiment_cargo.E08, experiment_cargo.DRIVER):
            self.assertIn((ROOT/name/'Cargo.toml').resolve(), e08)
        self.assertNotIn(ROOT/'experiments/e09-application/contracts/Cargo.toml', e08)
        strict = set(experiment_cargo.stable_manifests(ROOT))
        self.assertTrue(strict <= experiment_cargo.target_manifests(ROOT, 'E07-G4', True))
        self.assertFalse(strict <= experiment_cargo.target_manifests(ROOT, 'E07-G4', False))

    def test_missing_dependency_blocks_only_its_consumers_before_dispatch(self):
        state = dict(groups={t: dict(status='pending') for t in ('E01','E02','E08')})
        state['groups']['E10'] = dict(status='published')
        missing = ROOT/experiment_cargo.W_SMOKE/'Cargo.toml'
        def metadata(path, **kwargs):
            self.assertTrue(kwargs['fetch'])
            if path == missing:
                raise ValueError('failed to download bitflags v2.13.2 in offline mode')
            return 'verified offline'
        with patch.object(build_readiness, 'locked_metadata', side_effect=metadata) as checked, \
             patch.object(build_readiness, 'toolchains'), patch.object(build_readiness, 'plot_libraries'), \
             patch.object(build_readiness, 'check_standard_library'), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            reviewer_campaign.verify_build_inputs(ROOT, state, [], ['E01','E02','E08'])
        self.assertEqual({t:r['status'] for t,r in state['groups'].items()},
                         dict(E01='failed', E02='pending', E08='failed', E10='published'))
        self.assertEqual([c.args[0] for c in checked.call_args_list].count(missing), 1)
        self.assertIn('bitflags', state['groups']['E08']['error'])

    def test_audit_never_fetches_or_accepts_missing_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = root/'Cargo.toml'
            manifest.write_text('[workspace]\n')
            self.assertEqual(list(experiment_cargo.discover(root, ('Cargo.toml',))), [manifest])
            with patch.object(experiment_cargo.subprocess, 'run') as cargo, self.assertRaisesRegex(ValueError, 'Cargo.lock'):
                experiment_cargo.locked_metadata(manifest, fetch=True)
            cargo.assert_not_called()
            manifest.with_name('Cargo.lock').touch()
            with patch.object(experiment_cargo.subprocess,'run') as cargo:
                cargo.return_value.returncode = 101
                cargo.return_value.stderr = 'failed to download crate: --offline was specified'
                with self.assertRaisesRegex(ValueError, 'failed to download crate'):
                    experiment_cargo.locked_metadata(manifest)
                self.assertEqual(cargo.call_count, 1)
                self.assertIn('--offline',cargo.call_args.args[0])

    def test_parent_workspace_cannot_substitute_its_lock(self):
        import json
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = root/'Cargo.toml'
            manifest.write_text('[workspace]\n')
            manifest.with_name('Cargo.lock').touch()
            with patch.object(experiment_cargo.subprocess, 'run') as cargo:
                cargo.return_value.returncode = 0
                cargo.return_value.stderr = ''
                cargo.return_value.stdout = json.dumps(dict(workspace_root=str(root.parent)))
                with self.assertRaisesRegex(ValueError, 'different workspace lock'):
                    experiment_cargo.locked_metadata(manifest)

    def test_cargo_metadata_accepts_a_missing_explicit_target_but_preflight_rejects_it(self):
        import subprocess
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = root/'Cargo.toml'
            manifest.write_text('[package]\nname="probe"\nversion="0.1.0"\nedition="2021"\n'
                                '[[test]]\nname="renamed"\npath="renamed.rs"\n[workspace]\n')
            channel = experiment_cargo.read_toml(ROOT/'rust-toolchain.toml')['toolchain']['channel']
            env = dict(os.environ, RUSTUP_TOOLCHAIN=channel, RUSTUP_AUTO_INSTALL='0')
            subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=root, env=env, check=True, capture_output=True)
            with self.assertRaisesRegex(experiment_cargo.MissingTargetSources, 'missing Cargo target source: .*renamed.rs'):
                experiment_cargo.locked_metadata(manifest, env=env)
            with patch.object(build_readiness, 'target_manifests', return_value=[manifest]), \
                 patch.object(build_readiness, 'toolchains'), patch.object(build_readiness, 'guest_provenance'), \
                 patch.object(build_readiness, 'plot_libraries'), patch.object(build_readiness, 'standard_libraries', return_value=[]), \
                 patch.dict(os.environ, env):
                receipt = build_readiness.preflight(root, ['E01'])
            self.assertIn('renamed.rs', receipt['missing_target_sources']['Cargo.toml'])
            (root/'renamed.rs').write_text('#[test] fn registered() {}\n')
            self.assertEqual(experiment_cargo.locked_metadata(manifest, env=env), 'verified offline')

    def test_generated_workspace_is_resolved_before_its_first_member_can_build(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            argv = ['cargo','generate-lockfile','--offline']
            with patch.object(experiment_cargo, 'locked_metadata', side_effect=ValueError('generated dependency missing')) as check:
                with self.assertRaisesRegex(ValueError, 'generated dependency missing'):
                    compiler_command.run(root,argv,root,{},[],lambda _: (0,0,'finished'))
                check.assert_called_once_with(root/'Cargo.toml',env={},cargo=['cargo'])

    def test_unknown_execution_override_keeps_its_name_and_never_reports_its_value(self):
        with patch.dict(os.environ, {'TXPLANE_PLOT_PYTHON':'plot-python','TXPLANE_FAULT_INJECTION':'private-value'},clear=True):
            with self.assertRaisesRegex(ValueError, 'TXPLANE_FAULT_INJECTION') as error:
                build_readiness.driver_settings()
            self.assertNotIn('private-value', str(error.exception))
            self.assertNotIn('PLOT_PYTHON', str(error.exception))

    def test_requested_cloc_uses_the_same_pin_before_the_batch(self):
        import r13_production
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder)/'cloc'
            tool.write_text('unregistered cloc')
            with self.assertRaisesRegex(ValueError, 'pinned upstream cloc'):
                r13_production.check_cloc(tool)

    def test_explicit_plot_interpreter_must_load_real_libraries(self):
        with patch.dict(os.environ, TXPLANE_PLOT_PYTHON='/nonexistent/plot-python'):
            with self.assertRaises(FileNotFoundError):
                build_readiness.plot_libraries(ROOT)
