#!/usr/bin/env python3
"""Check installer permissions, locks and failure handling without installing dependencies or accessing the network.
Run: python3 -B scripts/tests/test_install_env.py -v.
"""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

import script_test_paths

from environment import install_env as install
import experiment_cargo


def arguments(**overrides):
    return argparse.Namespace(**(dict(dry_run=False, check=False, system_only=False,
        skip_system=False, with_perf=False, with_storage_tools=False, with_e10_host_control=False,
        replace_stage1=False, smoke=False, install_prefix=None) | overrides))


class EnvironmentInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, text=''):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def workspace(self, folder):
        manifest = self.write(folder + '/Cargo.toml', '[workspace]\n')
        self.write(folder + '/Cargo.lock', '# immutable lock\n')
        return manifest

    def inventory(self, paths):
        self.write('scripts/stable-build-workspaces.json', json.dumps({'schema': 1,
            'workspaces': [{'manifest': p, 'stage': 'test'} for p in paths]}))

    def baseline(self):
        self.write('scripts/build-toolchains.json', json.dumps({
            'host': {'config': 'rust-toolchain.toml'},
            'kernel': {'config': 'kernel/rust-toolchain.toml'},
            'sdk': {'config': 'sdk-and-tools/crates/rust-toolchain.toml'},
            'metadata': {'toolchain': 'rustc_contract_meta'}}))

    def test_dry_run_and_help_never_invoke_external_commands(self):
        with patch.object(install.subprocess, 'run', side_effect=AssertionError('must not execute')), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(install.main(['--dry-run']), 0)
            with self.assertRaises(SystemExit) as stopped:
                install.main(['--help'])
            self.assertEqual(stopped.exception.code, 0)

    def test_conflicting_modes_rejected_before_mutation(self):
        with patch.object(install.subprocess, 'run', side_effect=AssertionError('must not execute')), \
             contextlib.redirect_stderr(io.StringIO()):
            for options in (['--system-only', '--skip-system'], ['--check', '--smoke'],
                            ['--system-only', '--replace-stage1'], ['--check', '--replace-stage1']):
                with self.subTest(options=options), self.assertRaises(SystemExit) as stopped:
                    install.main(options)
                self.assertEqual(stopped.exception.code, 2)

    def test_all_stable_and_active_locks_but_not_historical_snapshots(self):
        stable = self.workspace('kernel')
        active = self.workspace('contract-examples/example')
        self.workspace('experiments/e07/cases/old/source/kernel')
        self.workspace('contract-examples/example/target/old')
        experiments = [self.workspace(name) for name in {
            'experiments/e01-functional/adapter', 'experiments/e02-authorization/driver',
            'experiments/e02-authorization/workload', 'experiments/e08-consistency/crossover/adapter',
            'experiments/e09-application/adapter', 'experiments/e09-application/contracts'}]
        self.inventory(['kernel/Cargo.toml'])
        self.assertEqual(install.manifests(self.root), sorted([stable, active, *experiments]))

    def test_w_smoke_cold_cache_fetches_locked_and_rechecks_offline_before_crossover(self):
        paths = [self.workspace(name).parent for name in experiment_cargo.E08]
        self.assertEqual(paths[0], self.root/'experiments/e01-functional/adapter')
        missing = subprocess.CompletedProcess([], 101, stderr='failed to download bitflags v2.13.2: --offline was specified')
        fetch_env = os.environ.copy()
        fetch_env.pop('CARGO_NET_OFFLINE', None)
        def run(args, *, cwd, **kwargs):
            if args[1] == 'metadata' and cwd == paths[0] and not any(c.args[0][1] == 'fetch' for c in cargo.call_args_list):
                return missing
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(dict(workspace_root=str(cwd),
                                               workspace_members=[], packages=[])), stderr='')
        with patch.object(subprocess, 'run', side_effect=run) as cargo:
            for path in paths:
                experiment_cargo.locked_metadata(path/'Cargo.toml', fetch=True, env=fetch_env)
        calls = cargo.call_args_list
        self.assertEqual([c.kwargs['cwd'] for c in calls], [paths[0]]*3 + paths[1:])
        self.assertEqual(calls[1].args[0], ['cargo', 'fetch', '--locked', '--manifest-path', str(paths[0]/'Cargo.toml')])
        for call in (calls[0], *calls[2:]):
            self.assertEqual(call.args[0][1:4], ['metadata', '--offline', '--locked'])
        with patch.object(subprocess, 'run', return_value=missing) as offline:
            with self.assertRaisesRegex(ValueError, 'locked offline resolution failed'):
                experiment_cargo.locked_metadata(paths[0]/'Cargo.toml', fetch=True,
                                                 env=dict(fetch_env, CARGO_NET_OFFLINE='true'))
        self.assertEqual(offline.call_count, 1)
        self.assertEqual(offline.call_args.args[0][1:4], ['metadata', '--offline', '--locked'])

    def test_stale_lock_does_not_trigger_fetch(self):
        self.workspace(experiment_cargo.W_SMOKE)
        failed = subprocess.CompletedProcess([], 101, stderr='Cargo.lock needs to be updated but --locked was passed')
        with patch.object(subprocess, 'run', return_value=failed) as cargo, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'locked offline resolution failed'):
                experiment_cargo.locked_metadata(self.root/experiment_cargo.W_SMOKE/'Cargo.toml', fetch=True)
        self.assertEqual(cargo.call_count, 1)

    def test_missing_stable_lock_and_external_manifest_rejected(self):
        self.inventory(['kernel/Cargo.toml'])
        with self.assertRaisesRegex(ValueError, 'Missing required workspace manifest or lockfile'):
            install.manifests(self.root)
        self.inventory(['../outside/Cargo.toml'])
        with self.assertRaisesRegex(ValueError, 'Invalid workspace path'):
            install.manifests(self.root)

    def test_pinned_channels_merge_components_and_host_guest_target(self):
        self.baseline()
        host = {'toolchain': {'channel': '1.96.1', 'components': ['rustfmt']}}
        guest = {'toolchain': {'channel': 'nightly-2025-11-25', 'components': ['rust-src'],
                               'targets': ['riscv32im-unknown-none-elf']}}
        def config(path):
            return host if path == self.root / 'rust-toolchain.toml' else guest
        with patch.object(install, 'load_toml', side_effect=config):
            plans = install.toolchains(self.root)
        self.assertIn('llvm-tools-preview', plans['1.96.1']['components'])
        self.assertEqual(plans['1.96.1']['targets'], {'riscv32im-unknown-none-elf'})
        self.assertEqual(plans['nightly-2025-11-25']['components'], {'rust-src', 'rustfmt'})
        with patch.object(install, 'load_toml', return_value={'toolchain': {'channel': 'nightly'}}):
            with self.assertRaisesRegex(RuntimeError, 'Floating toolchain'):
                install.toolchains(self.root)

    def test_fetch_uses_workspace_cwd_locked_and_online_only_for_download(self):
        manifest = self.workspace('contract-examples/example')
        installer = install.Installer(arguments(), self.root)
        calls = []
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return str(manifest) if 'locate-project' in argv else ''
        with patch.object(install, 'manifests', return_value=[manifest]), \
             patch.object(installer, 'run', side_effect=run), patch.object(installer, 'standard_dependencies'):
            installer.fetch()
        fetch = next((a, kw) for a, kw in calls if 'fetch' in a)
        self.assertIn('--locked', fetch[0])
        self.assertEqual(fetch[1]['cwd'], manifest.parent)
        self.assertEqual(fetch[1]['extra']['CARGO_NET_OFFLINE'], 'false')
        self.assertNotIn('CARGO_NET_OFFLINE', installer.env.keys() - install.os.environ.keys())

    def test_fetch_detects_lock_mutation_without_repairing_it(self):
        manifest = self.workspace('kernel')
        installer = install.Installer(arguments(), self.root)
        def run(argv, **kwargs):
            if 'locate-project' in argv:
                return str(manifest)
            manifest.with_name('Cargo.lock').write_text('unexpected change')
        with patch.object(install, 'manifests', return_value=[manifest]), \
             patch.object(installer, 'run', side_effect=run):
            with self.assertRaisesRegex(RuntimeError, 'changed the lock'):
                installer.fetch()

    def test_stale_optional_lock_is_recorded_and_other_dependencies_continue(self):
        old = self.workspace('old')
        valid = self.workspace('valid')
        installer = install.Installer(arguments(), self.root)
        def run(argv, **kwargs):
            path = Path(argv[-1])
            if 'locate-project' in argv:
                return str(path)
            if path == old:
                raise RuntimeError('cannot update the lock file because --locked was passed')
            return ''
        with patch.object(install, 'manifests', return_value=[old, valid]), \
             patch.object(installer, 'run', side_effect=run), \
             patch.object(installer, 'standard_dependencies'), contextlib.redirect_stdout(io.StringIO()):
            installer.fetch()
        self.assertEqual(installer.checks['prefetched_workspaces'], ['valid/Cargo.toml'])
        self.assertEqual(installer.checks['workspace_source_errors'][0]['manifest'], 'old/Cargo.toml')
        self.assertEqual(old.with_name('Cargo.lock').read_text(), '# immutable lock\n')

    def test_guest_standard_library_checks_are_offline_and_use_each_compiler(self):
        self.baseline()
        sysroot = self.root / 'toolchain'
        self.write('toolchain/lib/rustlib/src/rust/library/Cargo.toml', '[workspace]\n')
        self.write('toolchain/lib/rustlib/src/rust/library/Cargo.lock', '# fixed\n')
        installer = install.Installer(arguments(), self.root)
        calls = []
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return str(sysroot) if '--print' in argv else ''
        self.write('kernel/rust-toolchain.toml', '[toolchain]\nchannel="nightly-pinned"\n')
        with patch.object(installer, 'run', side_effect=run):
            installer.standard_dependencies()
        checks = [(a, kw) for a, kw in calls if 'metadata' in a]
        self.assertEqual({a[2] for a, _ in checks}, {'nightly-pinned', 'rustc_contract_meta'})
        for argv, kwargs in checks:
            self.assertIn('--offline', argv)
            self.assertIn('--locked', argv)
            self.assertEqual(kwargs['extra']['CARGO_NET_OFFLINE'], 'true')

    def test_check_rejects_missing_rv32_target_and_accepts_llvm_component_alias(self):
        installer = install.Installer(arguments(check=True), self.root)
        requirements = {'pinned': {'components': {'llvm-tools-preview'}, 'targets': {'riscv32im-unknown-none-elf'}}}
        def run(argv, **kwargs):
            return 'llvm-tools-x86_64-unknown-linux-gnu' if 'component' in argv else ''
        with patch.object(install, 'toolchains', return_value=requirements), patch.object(installer, 'run', side_effect=run):
            with self.assertRaisesRegex(RuntimeError, 'missing targets'):
                installer.verify_components()
        with patch.object(install, 'toolchains', return_value=requirements), patch.object(installer, 'run', side_effect=[
                'llvm-tools-x86_64-unknown-linux-gnu', 'riscv32im-unknown-none-elf']):
            installer.verify_components()
        self.assertEqual(installer.checks['rust_components_and_targets'], 'PASS')

    def test_stage1_install_passes_repository_pin_and_only_explicit_replace(self):
        self.baseline()
        for replace in (False, True):
            installer = install.Installer(arguments(replace_stage1=replace), self.root)
            with patch.object(install, 'toolchains', return_value={}), \
                 patch.object(install.shutil, 'which', return_value='/bin/rustup'), \
                 patch.object(install.Path, 'home', return_value=self.root), \
                 patch.object(installer, 'run') as run:
                installer.rust()
            argv = run.call_args.args[0]
            self.assertEqual(argv[argv.index('--manifest') + 1], self.root / 'scripts/build-toolchains.json')
            self.assertEqual('--force' in argv, replace)

    def test_shell_entry_is_portable_to_another_working_directory(self):
        result = subprocess.run(['bash', str(install.ROOT / 'scripts/install-env.sh'), '--dry-run'],
                                cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(install.ROOT), result.stdout)

    def test_denied_sudo_does_not_attempt_privilege_changes(self):
        installer = install.Installer(arguments(), self.root)
        with patch.object(install.os, 'geteuid', return_value=1000), \
             patch.object(install.shutil, 'which', return_value='/usr/bin/sudo'), \
             patch.object(install.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)) as run:
            with self.assertRaisesRegex(RuntimeError, 'no sudo permission'):
                installer.privilege()
            run.assert_called_once_with(['sudo', '-v'])

    def test_build_overrides_rejected_before_installing_anything(self):
        for name in ('rust-toolchain.toml', 'scripts/build-toolchains.json', install.ASSET_CATALOG,
                     install.PYTHON_CONSTRAINTS, install.MUSL_INSTALLER,
                     'scripts/environment/toolchain_assets.py', 'scripts/environment/install_musl_toolchain.py'):
            self.write(name)
        self.write('scripts/build_tools/check-build-toolchains.py', 'OVERRIDES = ("RUSTFLAGS",)\n')
        for key in ('RUSTFLAGS', 'CC', 'CARGO_PROFILE_RELEASE_LTO'):
            installer = install.Installer(arguments(), self.root)
            installer.env = {'PATH': '/bin', key: 'override'}
            with patch.object(install.os, 'geteuid', return_value=1000):
                with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, key):
                    installer.validate()

    def test_prefix_used_by_rust_registration_linker_and_activation(self):
        self.baseline()
        self.write('target/.keep')
        self.write('kernel/rust-toolchain.toml', '[toolchain]\nchannel="guest"\n')
        prefix = self.root / "test tools"
        with patch.dict(install.os.environ, {'PATH': '/bin'}, clear=True):
            installer = install.Installer(arguments(install_prefix=prefix), self.root)
        with patch.object(install, 'toolchains', return_value={}), \
             patch.object(install.shutil, 'which', return_value='/bin/rustup'), \
             patch.object(installer, 'run') as run:
            installer.rust()
            argv = run.call_args.args[0]
            self.assertEqual(argv[argv.index('--install-parent') + 1], prefix)
            self.assertNotIn('--tarball', argv)
            run.side_effect = [str(prefix / 'guest'), 'host: x86_64-unknown-linux-gnu']
            installer.environment(write=True)
        self.assertEqual(installer.env['RUSTUP_HOME'], str(prefix / 'rustup'))
        self.assertEqual(installer.env['CARGO_HOME'], str(prefix / 'cargo'))
        self.assertEqual(installer.env['TXPLANE_MUSL_NO_SUDO'], '1')
        active = subprocess.check_output(['bash', '-c',
            'source "$1"; printf "%s\\n" "$RISCV_TOOLCHAIN" "$CARGO_HOME" "$RUSTUP_HOME"',
            'activate', self.root / install.ENV_FILE], text=True)
        self.assertEqual(active.splitlines(), [str(prefix / p) for p in ('riscv32g-musl-new', 'cargo', 'rustup')])

    def test_noninteractive_launcher_finds_rustup_proxies_with_a_separate_registry(self):
        self.baseline()
        self.write('kernel/rust-toolchain.toml', '[toolchain]\nchannel="guest"\n')
        (self.root/'target').mkdir()
        proxy = self.root/'user/.cargo/bin'
        proxy.mkdir(parents=True)
        for name in ('rustc', 'cargo', 'rustup'):
            (proxy/name).touch(mode=0o755)
        env = {'HOME': str(self.root/'user'), 'PATH': '/usr/bin:/bin'}
        prefix = self.root/'installed tools'
        with patch.dict(os.environ, env, clear=True):
            installer = install.Installer(arguments(install_prefix=prefix), self.root)
            with patch.object(installer, 'run', side_effect=['/guest', 'host: test-host']):
                installer.environment(write=True)
        linker = installer.musl/'bin/riscv32-linux-musl-gcc'
        linker.parent.mkdir(parents=True)
        linker.touch(mode=0o755)
        env['CARGO_HOME'] = str(self.root/'private-registry')
        command = ('source "$1" && load_txplane_build_env "$2" && '
                   'command -v rustup cargo rustc riscv32-linux-musl-gcc && '
                   'printf "%s\n" "$CARGO_HOME" "$RUSTUP_HOME"')
        result = subprocess.check_output(['/bin/bash','--noprofile','--norc','-c',command,
            'bash', str(install.ROOT/'scripts/environment/load-build-env.sh'), str(self.root)], env=env, text=True)
        self.assertEqual(result.splitlines(), [str(proxy/n) for n in ('rustup','cargo','rustc')] +
                         [str(linker), env['CARGO_HOME'], str(prefix/'rustup')])

    def test_guardian_install_authorizes_one_versioned_executable_and_is_repeatable(self):
        from environment import install_e10_host as guardian
        from e10_host_access import FILES, RUNNER, version
        install_dir, rules = self.root/'trusted', self.root/'rules'
        rules.mkdir()
        with patch.object(guardian, 'INSTALL', install_dir), patch.object(guardian, 'SUDOERS', rules), \
             patch.object(guardian, 'trusted_directory'), patch.object(guardian.os, 'geteuid', return_value=0), \
             patch.object(guardian.pwd, 'getpwnam', return_value=Mock(pw_uid=1234)), \
             patch.object(guardian.subprocess, 'run') as lint:
            guardian.install('testuser')
            guardian.install('testuser')
        helper = install_dir/version(RUNNER)/FILES[0]
        self.assertTrue(os.access(helper, os.X_OK))
        self.assertEqual(version(helper.parent), version(RUNNER))
        rule = rules/'txplane-e10-testuser'
        self.assertEqual(rule.read_text(), f'testuser ALL=(root) NOPASSWD: NOSETENV: {helper}\n')
        self.assertEqual(rule.stat().st_mode & 0o777, 0o440)
        self.assertEqual(lint.call_count, 2)

    def test_both_host_tools_build_with_prepared_configuration_and_workspace_toolchain(self):
        installer = install.Installer(arguments(), self.root)
        with patch.object(installer, 'run') as run:
            installer.host_tools()
        for call, name in zip(run.call_args_list, ('gen_contract_meta', 'rust_bpa_pack'), strict=True):
            self.assertEqual(call.kwargs['cwd'], self.root / 'sdk-and-tools/tools/source' / name)
            self.assertEqual(call.args[0], ['python3', '-B', self.root / 'scripts/txplane-build.py',
                                            'run', 'cargo', 'build', '--offline', '--locked', '--release'])
        self.assertIn('host_tools', installer.checks)

    def test_cli_install_uses_selected_source_checkout_configuration(self):
        wrapper = install.ROOT / 'sdk-and-tools/tools/source/gen_contract_meta/install.sh'
        crate = 'other-checkout/sdk-and-tools/tools/source/gen_contract_meta'
        self.write(crate + '/Cargo.toml', '[package]\nname="fixture"\n')
        self.write('other-checkout/scripts/txplane-build.py',
                            'import os, sys\n'
                            'assert sys.argv[1:3] == ["run", "cargo"]\n'
                            'os.environ["FIXTURE_CONFIG_PREPARED"] = "1"\n'
                            'os.execvp("cargo", sys.argv[2:])\n')
        cargo = self.write('bin/cargo', '#!/bin/sh\nset -eu\n'
                           'test "$FIXTURE_CONFIG_PREPARED" = 1\n'
                           'test "$PWD" = "$GEN_CONTRACT_META_SOURCE"\n'
                           'test "$*" = "install --path . --locked --force"\n'
                           'printf "#!/bin/sh\\necho --check\\n" > "$GEN_CONTRACT_META"\n'
                           'chmod +x "$GEN_CONTRACT_META"\n')
        cargo.chmod(0o755)
        self.write('bin/rustup', '#!/bin/sh\nexit 0\n').chmod(0o755)
        env = dict(install.os.environ, PATH=str(cargo.parent) + ':' + install.os.environ['PATH'],
                   GEN_CONTRACT_META_SOURCE=str(self.root / crate),
                   GEN_CONTRACT_META=str(self.root / 'fixture-cli'))
        result = subprocess.run(['sh', wrapper, 'install'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(Path(env['GEN_CONTRACT_META']).is_file())

    def test_existing_rustup_does_not_try_to_update_itself_in_a_new_cargo_home(self):
        self.baseline()
        installer = install.Installer(arguments(install_prefix=self.root / 'tools'), self.root)
        with patch.object(install, 'toolchains', return_value={'pinned': {'components': [], 'targets': []}}), \
             patch.object(install.shutil, 'which', return_value='/bin/rustup'), \
             patch.object(installer, 'run') as run:
            installer.rust()
        self.assertIn('--no-self-update', run.call_args_list[0].args[0])

    def test_existing_compiler_is_delegated_to_the_verifier_before_execution(self):
        self.baseline()
        for name in ('bin/rustc', 'bin/cargo', 'lib/librustc_driver-fixture.so'):
            self.write('tools/stage1/' + name)
        installer = install.Installer(arguments(install_prefix=self.root / 'tools'), self.root)
        with patch.object(install, 'toolchains', return_value={}), \
             patch.object(install.shutil, 'which', return_value='/bin/rustup'), \
             patch.object(install.subprocess, 'run', side_effect=AssertionError('unverified binary')), \
             patch.object(installer, 'run') as run:
            installer.rust()
        self.assertEqual(Path(run.call_args.args[0][1]).name, 'install_stage1_toolchain.sh')

    def test_wrong_kernel_perf_package_is_not_silently_substituted(self):
        self.assertEqual(install.perf_packages({'ID': 'debian'}, 'custom', lambda _: False), ['linux-perf'])
        with self.assertRaisesRegex(RuntimeError, 'matching-kernel'):
            install.perf_packages({'ID': 'ubuntu'}, 'custom', lambda _: False)

    def test_existing_broken_venv_is_not_overwritten(self):
        self.write('target/quick-perf-venv/user-data', 'keep')
        installer = install.Installer(arguments(), self.root)
        with patch.object(installer, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'Refusing to overwrite'):
                installer.python()
            run.assert_not_called()
        self.assertEqual((self.root / 'target/quick-perf-venv/user-data').read_text(), 'keep')

    def simulate(self, options, fail_at=None):
        installer = install.Installer(arguments(**options), self.root)
        calls = []
        with contextlib.ExitStack() as stack:
            if options.get('system_only'):
                system_log = self.root / 'admin-log'
                system_log.mkdir()
                stack.enter_context(patch.object(install.tempfile, 'mkdtemp', return_value=str(system_log)))
            for name in ('validate', 'system', 'run', 'python', 'python_modules', 'rust',
                         'environment', 'fetch', 'verify', 'host_tools'):
                def action(*args, name=name, **kwargs):
                    calls.append((name, kwargs))
                    if name == fail_at:
                        raise RuntimeError('simulated dependency failure')
                stack.enter_context(patch.object(installer, name, side_effect=action))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            code = installer.execute()
        report = json.loads((installer.folder / 'summary.json').read_text())
        return code, calls, report

    def test_missing_inputs_stop_install_before_first_host_compilation(self):
        code, calls, report = self.simulate({}, fail_at='verify')
        self.assertEqual((code, report['status']), (1, 'FAIL'))
        self.assertNotIn('host_tools', [name for name, _ in calls])

    def test_check_mode_only_checks_and_writes_report(self):
        code, calls, report = self.simulate({'check': True})
        self.assertEqual(code, 0)
        self.assertEqual([n for n, _ in calls], ['validate', 'python_modules', 'environment', 'verify'])
        self.assertEqual(next(kw for n, kw in calls if n == 'environment'), {'write': False})
        self.assertEqual(report['functional_tests'], 'NOT_RUN')

    def test_system_only_never_creates_user_rust_or_venvs(self):
        code, calls, report = self.simulate({'system_only': True})
        self.assertEqual(code, 0)
        self.assertEqual([n for n, _ in calls], ['validate', 'system'])
        self.assertEqual(report['status'], 'SYSTEM_READY')
        self.assertFalse((self.root / 'target').exists())

    def test_permission_failure_stops_before_user_downloads(self):
        code, calls, report = self.simulate({}, fail_at='system')
        self.assertEqual(code, 1)
        self.assertEqual([n for n, _ in calls], ['validate', 'system'])
        self.assertEqual(report['status'], 'FAIL')

    def test_failed_offline_preflight_never_reports_ready(self):
        code, calls, report = self.simulate({}, fail_at='verify')
        self.assertEqual(code, 1)
        self.assertEqual(report['status'], 'FAIL')
        self.assertIn('simulated', report['error'])
        self.assertFalse(any(n == 'environment' and kw.get('write') for n, kw in calls))


if __name__ == '__main__':
    unittest.main()
