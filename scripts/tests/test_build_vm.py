"""Default-on PGO, explicit opt-out, and rejection of incompatible training."""
from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from build_tools import build_vm as b


class VmBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root/'training/build-source'; self.source.mkdir(parents=True)
        (self.source/'input.rs').write_text('fn original() {}')
        self.build = self.root/'training/software-mmu/builds/pgo-self'; self.build.mkdir(parents=True)
        self.default_panel = self.root/'target/vm-pgo/panel'
        self.default_panel.parent.mkdir(parents=True)
        self.default_panel.symlink_to(self.root/'training', target_is_directory=True)
        (self.build/'driver').write_bytes(b'original-pgo-driver')
        self.profile = self.root/'training/software-mmu/training/self/merged.profdata'
        self.profile.parent.mkdir(parents=True); self.profile.write_bytes(b'trained-profile')
        self.inputs = b.p.inventory(self.source)
        self.protocol = {'backends': ['software-mmu'], 'rustc': 'rustc test\nhost: test-target',
                         'cargo': 'cargo test', 'target': 'test-target',
                         'sources': {'candidate': {'files': self.inputs}}}
        self.record = {'variant': 'pgo-self', 'cwd': str(self.source),
                       'driver_sha256': b.p.sha(self.build/'driver'),
                       'profile_sha256': b.p.sha(self.profile),
                       'resolved_features': {'txplane_chain': ['riscv32-vm','software-mmu','software-mmu-only'],
                          'riscv32_vm': ['software-mmu','software-mmu-only'], 'txplane_abi': []},
                       'rustflags': ['--remap-path-prefix', str(self.source)+'=/txplane-pgo-source',
                                     '-C','profile-use='+str(self.profile),
                                     '-C','llvm-args=-pgo-warn-missing-function']}
        self.save()
        self.addCleanup(patch.stopall)
        patch.object(b, 'current_inputs', return_value=self.inputs).start()
        patch.object(b, 'crate_inputs', return_value=self.inputs).start()
        patch.object(b.p, 'capture', side_effect=lambda argv, **kw:
                     self.protocol['rustc'] if argv[0]=='rustc' else
                     self.protocol['cargo'] if argv[0]=='cargo' else 'commit').start()
        patch.object(b.p, 'check_build_environment').start()

    def save(self):
        b.p.write(self.root/'training/protocol.json', self.protocol)
        b.p.write(self.build/'build.json', self.record)

    def validate(self):
        return b.validate_profile(self.build, 'software-mmu', self.root)

    def test_default_build_uses_release_and_validated_backend_profile(self):
        args = b.parser().parse_args([])
        plan = b.build_plan(args, self.root)
        self.assertTrue(plan['vm_pgo']['enabled'])
        self.assertEqual(plan['vm_pgo']['build'], str(self.build))
        self.assertEqual(plan['mode'], 'release')
        self.assertIn('--release', plan['command'])
        self.assertIn('profile-use=', plan['environment_overrides']['CARGO_ENCODED_RUSTFLAGS'])

    def test_profile_check_keeps_live_import_root_on_success_and_rejection(self):
        calls = []
        def inspect(root, inputs):
            # The configuration adapter adds each inspected checkout's scripts.
            calls.append(root)
            b.sys.path.insert(0, str(root/'scripts'))
            return inputs

        with patch.object(b.sys, 'path', b.sys.path.copy()), \
             patch.object(b.p, 'configured_inputs', side_effect=inspect), \
             patch.object(b, 'current_inputs', side_effect=lambda root: inspect(root, self.inputs)):
            original = b.sys.path.copy()
            self.validate()
            self.assertEqual(calls, [self.root, self.source])
            self.assertEqual(b.sys.path, original)
            with patch.object(b.p, 'configured_options', side_effect=ValueError('invalid configuration')):
                with self.assertRaisesRegex(ValueError, 'invalid configuration'):
                    self.validate()
            self.assertEqual(b.sys.path, original)

    def test_explicit_opt_out_never_loads_profile_or_injects_flags(self):
        args = b.parser().parse_args(['--no-vm-pgo','--offline'])
        with patch.object(b, 'validate_profile', side_effect=AssertionError('PGO must stay off')):
            plan = b.build_plan(args, self.root)
        self.assertEqual(plan['vm_pgo'], {'enabled': False})
        self.assertEqual(plan['environment_overrides'], {})
        self.assertNotIn('--target', plan['command'])
        self.assertIn('--no-default-features', plan['command'])

    def test_debug_requires_opt_out_and_rejects_profile_when_disabled(self):
        for argv in (['--debug'], ['--vm-pgo','--debug'], ['--no-vm-pgo','--pgo-build','x']):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                b.build_plan(b.parser().parse_args(argv), self.root)
        plan = b.build_plan(b.parser().parse_args(['--debug','--no-vm-pgo']), self.root)
        self.assertEqual(plan['mode'], 'debug')
        self.assertNotIn('--release', plan['command'])

    def test_missing_default_profile_rejected_and_explicit_override_supported(self):
        self.default_panel.unlink()
        with self.assertRaisesRegex(ValueError, 'training build is missing'):
            b.build_plan(b.parser().parse_args([]), self.root)
        plan = b.build_plan(b.parser().parse_args(['--pgo-build', str(self.build)]), self.root)
        self.assertTrue(plan['vm_pgo']['enabled'])
        # The available Software-MMU profile must not satisfy a Host-MMU default.
        with self.assertRaisesRegex(ValueError, 'host-mmu/builds/pgo-self'):
            b.build_plan(b.parser().parse_args(['--memory-backend','host-mmu']), self.root)

    def test_shell_entrypoints_expose_opt_out_and_reject_conflicting_profile(self):
        for script in ('scripts/build_tools/build-vm.sh', 'chain/scripts/build-host-mmu-only-artifact.sh'):
            entry=b.ROOT/script
            help_result=b.subprocess.run(['bash',str(entry),'--help'],capture_output=True,text=True)
            self.assertEqual(help_result.returncode, 0, help_result.stderr)
            self.assertIn('--vm-pgo', help_result.stdout)
            self.assertIn('--no-vm-pgo', help_result.stdout)
            rejected=b.subprocess.run(['bash',str(entry),'--no-vm-pgo','--pgo-build','missing',
                                      *(['--dry-run'] if script.startswith('scripts/') else ['unused'])],
                                     capture_output=True,text=True)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertIn('conflicts', rejected.stderr)

    def test_host_packaging_defaults_to_pgo_and_does_not_fall_back(self):
        checkout = self.root/'packaging'
        script = checkout/'chain/scripts/build-host-mmu-only-artifact.sh'
        script.parent.mkdir(parents=True)
        script.write_bytes((b.ROOT/'chain/scripts/build-host-mmu-only-artifact.sh').read_bytes())
        helper = checkout/'scripts/build_tools/build-vm.sh'
        helper.parent.mkdir(parents=True)
        helper.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$PGO_ARGS_FILE"\nexit 37\n')
        helper.chmod(0o755)
        plain = checkout/'scripts/txplane-build.py'
        plain.write_text('import os,sys\nfrom pathlib import Path\n'
                         'Path(os.environ["PLAIN_ARGS_FILE"]).write_text("\\n".join(sys.argv[1:]))\n'
                         'sys.exit(38)\n')
        for name,extra,expected in [('default',[],37),('custom',['--pgo-build',str(self.build)],37),
                                    ('off',['--no-vm-pgo'],38)]:
            pgo_args = self.root/(name+'-pgo.txt')
            plain_args = self.root/(name+'-plain.txt')
            result = b.subprocess.run(['bash',str(script),'--allow-dirty',*extra,str(checkout/name)],
                capture_output=True,text=True,
                env=b.os.environ|{'PGO_ARGS_FILE':str(pgo_args),'PLAIN_ARGS_FILE':str(plain_args)})
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(pgo_args.exists(), name!='off')
            self.assertEqual(plain_args.exists(), name=='off')
            if name!='off':
                argv=pgo_args.read_text().splitlines()
                self.assertIn('--vm-pgo',argv)
                self.assertEqual(argv[argv.index('--memory-backend')+1], 'host-mmu')
                self.assertEqual('--pgo-build' in argv,name=='custom')

    def test_pgo_uses_training_source_flags_and_isolated_cache(self):
        args = b.parser().parse_args(['--release','--vm-pgo','--pgo-build',str(self.build)])
        on = b.build_plan(args, self.root)
        off = b.build_plan(b.parser().parse_args(['--release','--no-vm-pgo']), self.root)
        self.assertEqual(on['cwd'], str(self.source))
        self.assertIn('--target', on['command'])
        self.assertEqual(on['environment_overrides']['CARGO_ENCODED_RUSTFLAGS'], '\x1f'.join(self.record['rustflags']))
        self.assertNotEqual(on['command'][on['command'].index('--target-dir')+1],
                            off['command'][off['command'].index('--target-dir')+1])

    def test_wrong_backend_and_instrumented_build_rejected(self):
        with self.assertRaisesRegex(ValueError, 'backend differs'):
            b.validate_profile(self.build, 'host-mmu', self.root)
        with self.assertRaisesRegex(ValueError, 'actual PGO build'):
            b.validate_profile(self.build.parent/'instrumented', 'software-mmu', self.root)

    def test_replacing_profile_at_same_path_invalidates_build_cache(self):
        args=b.parser().parse_args(['--release','--vm-pgo','--pgo-build',str(self.build)])
        before=b.build_plan(args,self.root)['command']
        self.profile.write_bytes(b'new-training-counts')
        self.record['profile_sha256']=b.p.sha(self.profile); self.save()
        after=b.build_plan(args,self.root)['command']
        self.assertNotEqual(before[before.index('--target-dir')+1],after[after.index('--target-dir')+1])

    def test_changed_profile_binary_and_source_rejected(self):
        for path in (self.profile, self.build/'driver', self.source/'input.rs'):
            original = path.read_bytes(); path.write_bytes(b'corruption')
            with self.subTest(path=path), self.assertRaises(ValueError): self.validate()
            path.write_bytes(original)
        with patch.object(b, 'current_inputs', return_value={'new.rs':'new'}):
            with self.assertRaisesRegex(ValueError, 'current Host/VM source differs'): self.validate()

    def test_compiler_feature_and_extra_flags_rejected(self):
        with patch.object(b.p, 'capture', return_value='other compiler'):
            with self.assertRaisesRegex(ValueError, 'rustc differs'): self.validate()
        self.record['resolved_features']['riscv32_vm'].append('workload-measurement'); self.save()
        with self.assertRaisesRegex(ValueError, 'unexpected'): self.validate()
        self.record['resolved_features']['riscv32_vm'].pop()
        self.record['rustflags'] += ['-C','profile-generate=/tmp/accidental']; self.save()
        with self.assertRaisesRegex(ValueError, 'unrecognized'): self.validate()

    def test_training_configuration_cannot_change_after_profile_build(self):
        self.record['configuration'] = {'configuration': 'stale'}
        self.save()
        with self.assertRaisesRegex(ValueError, 'training configuration differs'):
            self.validate()

    def test_native_profile_needs_matching_cpu_identity(self):
        self.record['rustflags'][2:2] = ['-C','target-cpu=native']; self.save()
        with patch.object(b, 'cpu_cfg', return_value='cpu-a'):
            with self.assertRaisesRegex(ValueError, 'CPU identity'): self.validate()
            self.record['cpu_cfg']='cpu-a'; self.save(); self.assertTrue(self.validate()['enabled'])
        with patch.object(b, 'cpu_cfg', return_value='cpu-b'):
            with self.assertRaisesRegex(ValueError, 'CPU identity'): self.validate()

    def test_rejection_never_runs_cargo_or_falls_back(self):
        self.profile.write_bytes(b'bad')
        args=b.parser().parse_args(['--release','--vm-pgo','--pgo-build',str(self.build)])
        with patch.object(b, 'exclusive', return_value=nullcontext()), patch.object(b.subprocess, 'run') as cargo:
            with self.assertRaises(ValueError): b.run_build(args)
            cargo.assert_not_called()

    def test_existing_quick_perf_admits_pgo_and_rechecks_identity(self):
        from performance import quick_perf_build as quick
        self.record.update(source_commit='commit', command=['cargo','build'],
                           capabilities={'t6': {'mode':'t6'}, 'workload': {'mode':'workload'}},
                           effective_rustflags_environment={'RUSTFLAGS':'profile-use=test'})
        self.save()
        with patch.dict('os.environ', {}, clear=True), \
             patch('performance_host.exclusive', side_effect=nullcontext), \
             patch('build_tools.native_link_layout.build_evidence', return_value={}), \
             patch('performance.quick_perf_driver.probe_capabilities', side_effect=lambda binary,mode,**kw:{'mode':mode}), \
             patch.object(b, 'run_build') as compile:
            # Recorded-build admission must see only this fixture's inputs.
            record=quick.prepare_pgo_timing('software-mmu',build=self.build)
            compile.assert_not_called()
            self.assertEqual(record['path'],str(self.build/'driver'))
            self.assertTrue(record['vm_pgo']['enabled'])
            self.assertEqual(record['driver_sha256'],b.p.sha(self.build/'driver'))
            quick.validate_pgo_timing(record)
            self.profile.write_bytes(b'corrupt')
            with self.assertRaisesRegex(ValueError,'profile checksum'):
                quick.validate_pgo_timing(record)
            with self.assertRaisesRegex(ValueError,'profile checksum'):
                quick.prepare_pgo_timing('software-mmu',build=self.build)
            compile.assert_not_called()
            with patch('txplane_build_cache.components.preflight') as preflight:
                with self.assertRaisesRegex(ValueError,'profile checksum'):
                    b.p.quick._prepare_builds([],False,False,vm_pgo=True,pgo_build=self.build)
                preflight.assert_not_called()

    def test_existing_quick_perf_rebuild_uses_pgo_build_entry(self):
        from performance import quick_perf_build as quick
        self.record.update(source_commit='commit', command=['cargo','build'],
                           capabilities={'t6': {'mode':'t6'}, 'workload': {'mode':'workload'}},
                           effective_rustflags_environment={'RUSTFLAGS':'profile-use=test'})
        self.save()
        rebuilt={'vm_pgo':self.validate(), 'resolved_features':self.record['resolved_features'],
                 'command':self.record['command'], 'effective_rustflags_environment':self.record['effective_rustflags_environment'],
                 'binaries':{'txplane-contract-runner':{'path':str(self.build/'driver'),
                              'sha256':b.p.sha(self.build/'driver')}}}
        with patch('performance_host.exclusive', side_effect=nullcontext), \
             patch('build_tools.native_link_layout.build_evidence', return_value={}), \
             patch('performance.quick_perf_driver.probe_capabilities', side_effect=lambda binary,mode,**kw:{'mode':mode}), \
             patch.object(b, 'run_build', return_value=rebuilt) as compile:
            record=quick.prepare_pgo_timing('software-mmu',build=self.build,rebuild=True)
            self.assertFalse(record['component_cache']['hit'])
            args=compile.call_args.args[0]
            self.assertTrue(args.vm_pgo and args.release)
            self.assertEqual(args.bins,['txplane-contract-runner'])


if __name__ == '__main__':
    unittest.main()
