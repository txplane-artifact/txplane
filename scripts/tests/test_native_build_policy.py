"""Native policy scope, PGO preservation and cache ownership; never compiles."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'experiments/support/runner'), str(ROOT/'vm/scripts')]
from build_tools import native_build_policy as policy
from configuration_fixture import seed
from txplane_config.integration import build_environment, component_inputs
from configured_build import environment as configured_environment, options as configured_options


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/filename)
    module = importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


class NativePolicyTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='native-policy-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        seed(self.root)
        self.env={'CARGO_HOME':str(self.root/'cargo-home')}
        self.host=patch.object(policy,'supported_host',return_value=True)
        self.host.start();self.addCleanup(self.host.stop)

    def prepared(self, args, env=None, **kwargs):
        return policy.prepare_environment(args, self.env | (env or {}), root=self.root, **kwargs)

    def test_native_leaf_all_profiles_and_maintained_packages(self):
        for args in (
            ['cargo','build','--release','-p','txplane-chain','--bin','txplane-contract-runner'],
            ['cargo','test','--manifest-path','vm/tests/Cargo.toml'],
            ['/usr/bin/cargo','+host','build','--manifest-path','experiments/support/transaction-driver/Cargo.toml'],
            ['cargo','build','--examples'], ['cargo','check'], ['cargo','clippy'],
        ):
            with self.subTest(args=args):
                self.assertEqual(self.prepared(args)[policy.HOST_RUSTFLAGS], ' '.join(policy.FLAGS))

    def test_outer_commands_and_guest_targets_preserve_flags(self):
        external={'RUSTFLAGS':'-Cllvm-args=-align-all-functions=3','CARGO_ENCODED_RUSTFLAGS':'--cfg\x1fguest'}
        for args in (['bash','acceptance.sh'],['make','-C','kernel'],['cargo','metadata'],
                     ['cargo','build','--target','riscv32im-unknown-none-elf'],
                     ['cargo','build','--target=guest.json'],['cargo','build','--target','x86_64-unknown-linux-musl']):
            with self.subTest(args=args): self.assertEqual(self.prepared(args,external),self.env|external)
        with patch.object(policy,'supported_host',return_value=False):
            self.assertEqual(self.prepared(['cargo','build'],external),self.env|external)

    def test_cwd_default_guest_target_does_not_use_manifest_directory(self):
        cwd=self.root/'guest';(cwd/'.cargo').mkdir(parents=True)
        (cwd/'.cargo/config.toml').write_text('[build]\ntarget="riscv32im-unknown-none-elf"\n')
        external={'RUSTFLAGS':'-Crelocation-model=static'}
        command=['cargo','build','--manifest-path',str(self.root/'native/Cargo.toml')]
        self.assertEqual(self.prepared(command,external,cwd=cwd),self.env|external)
        # The common snapshot adapter must carry the actual subprocess cwd too.
        with patch('txplane_config.integration.prepare_environment',side_effect=lambda e,**kw:e):
            actual=configured_environment(self.root,command,self.env|external,cwd=cwd)
        self.assertEqual(actual['RUSTFLAGS'],external['RUSTFLAGS'])
        self.assertNotIn(policy.HOST_RUSTFLAGS,actual)
        # Conversely --manifest-path alone never makes Cargo read that project's config.
        self.assertIn(policy.HOST_RUSTFLAGS,self.prepared(['cargo','build','--manifest-path',str(cwd/'Cargo.toml')]))

    def test_cargo_target_precedence_and_runtime_arguments(self):
        external={'CARGO_BUILD_TARGET':'riscv32im-unknown-none-elf','RUSTFLAGS':'--cfg guest'}
        self.assertEqual(self.prepared(['cargo','build'],external),self.env|external)
        result=self.prepared(['cargo','build','--target',policy.HOST_TARGET],external)
        self.assertIn('--cfg guest',result[policy.HOST_RUSTFLAGS])
        result=self.prepared(['cargo','--config',f'build.target="{policy.HOST_TARGET}"','build'],external)
        self.assertIn(policy.HOST_RUSTFLAGS,result)
        result=self.prepared(['cargo','run','--','--target','riscv32im-unknown-none-elf'])
        self.assertIn(policy.HOST_RUSTFLAGS,result)

    def test_config_build_arrays_merge_across_cli_override(self):
        folder=self.root/'.cargo';folder.mkdir()
        (folder/'config.toml').write_text('[build]\nrustflags=["--cfg=from_file"]\n')
        result=self.prepared(['cargo','build','--config','build.rustflags=["--cfg=from_cli"]'])
        self.assertEqual(result[policy.HOST_RUSTFLAGS].split(),
                         ['--cfg=from_file','--cfg=from_cli',*policy.FLAGS])
        (folder/'config.toml').write_text('[build]\ntarget=["riscv32im-unknown-none-elf"]\n')
        with self.assertRaisesRegex(ValueError,'mixed Cargo targets'):
            self.prepared(['cargo','build','--config',f'build.target=["{policy.HOST_TARGET}"]'])

    def test_ambiguous_build_array_and_environment_is_explicit_error(self):
        folder=self.root/'.cargo';folder.mkdir()
        (folder/'config.toml').write_text('[build]\nrustflags=["--cfg=from_file"]\n')
        with self.assertRaisesRegex(ValueError,'CARGO_BUILD_RUSTFLAGS.*config arrays'):
            self.prepared(['cargo','build'],{'CARGO_BUILD_RUSTFLAGS':'--cfg=from_env'})
        # A higher-precedence global source still masks all build.rustflags.
        result=self.prepared(['cargo','build'],{'RUSTFLAGS':'--cfg=global','CARGO_BUILD_RUSTFLAGS':'--cfg=from_env'})
        self.assertEqual(result[policy.HOST_RUSTFLAGS].split(),['--cfg=global',*policy.FLAGS])

    def test_encoded_pgo_precedence_preserves_only_effective_flags(self):
        external={'CARGO_ENCODED_RUSTFLAGS':'-C\x1fprofile-use=/work/pgo.profdata\x1f-C\x1fllvm-args=-pgo-warn-missing-function',
                  'RUSTFLAGS':'-Cprofile-generate=/work/ignored',policy.HOST_RUSTFLAGS:'-Copt-level=0',
                  'CARGO_BUILD_RUSTFLAGS':'-Copt-level=1'}
        result=self.prepared(['cargo','build','--target',policy.HOST_TARGET],external)
        self.assertNotIn('CARGO_ENCODED_RUSTFLAGS',result);self.assertNotIn('RUSTFLAGS',result)
        flags=result[policy.HOST_RUSTFLAGS]
        self.assertIn('profile-use=/work/pgo.profdata',flags)
        self.assertIn('llvm-args=-pgo-warn-missing-function',flags)
        self.assertNotIn('profile-generate',flags);self.assertNotIn('opt-level=0',flags)
        self.assertNotIn('opt-level=1',flags)
        for flag in policy.FLAGS:self.assertIn(flag,flags)

    def test_plain_pgo_and_target_flags_compose_without_extra_global_flags(self):
        for key in ('RUSTFLAGS',policy.HOST_RUSTFLAGS,'CARGO_BUILD_RUSTFLAGS'):
            result=self.prepared(['cargo','build'],{key:'-Cprofile-generate=/work/pgo -Ctarget-cpu=native'})
            self.assertIn('profile-generate=/work/pgo',result[policy.HOST_RUSTFLAGS])
            self.assertIn('target-cpu=native',result[policy.HOST_RUSTFLAGS])
            self.assertNotIn('RUSTFLAGS',result);self.assertNotIn('CARGO_ENCODED_RUSTFLAGS',result)

    def test_repeat_preparation_and_nested_rv32_are_idempotent(self):
        first=self.prepared(['cargo','build'],{'RUSTFLAGS':'-Cprofile-generate=/work/pgo'})
        second=policy.prepare_environment(['cargo','build'],first,root=self.root)
        self.assertEqual(first,second)
        guest=policy.prepare_environment(['cargo','build','--target','riscv32im-unknown-none-elf'],second,root=self.root)
        self.assertEqual(guest,second)
        self.assertNotIn('RUSTFLAGS',guest);self.assertNotIn('CARGO_ENCODED_RUSTFLAGS',guest)
        self.assertNotIn('CARGO_TARGET_RISCV32IM_UNKNOWN_NONE_ELF_RUSTFLAGS',guest)
        self.assertEqual(guest[policy.HOST_RUSTFLAGS].count(policy.FLAGS[0]),1)

    def test_conflicts_and_unrepresentable_or_mixed_targets_fail(self):
        for flags in ('-Cllvm-args=-align-all-functions=5','-C llvm-args=-align-all-functions=7',
                      '--codegen=link-arg=-Wl,-z,noseparate-code','-Clink-args=-z,noseparate-code'):
            with self.subTest(flags=flags),self.assertRaisesRegex(ValueError,'conflict'):
                self.prepared(['cargo','build'],{'RUSTFLAGS':flags})
        with self.assertRaisesRegex(ValueError,'whitespace'):
            self.prepared(['cargo','build'],{'CARGO_ENCODED_RUSTFLAGS':'-Cprofile-use=/work/a path/file'})
        with self.assertRaisesRegex(ValueError,'mixed Cargo targets'):
            self.prepared(['cargo','build','--target',policy.HOST_TARGET,'--target','riscv32im-unknown-none-elf'])
        with self.assertRaisesRegex(ValueError,'conflict'):
            self.prepared(['cargo','rustc','--','-Clink-arg=-Wl,-z,noseparate-code'])

    def test_equivalent_split_policy_flags_are_not_duplicated(self):
        flags='-C llvm-args=-align-all-functions=6 -C link-arg=-Wl,-z,separate-code'
        result=self.prepared(['cargo','build'],{'RUSTFLAGS':flags})
        self.assertEqual(result[policy.HOST_RUSTFLAGS],flags)
        empty=self.prepared(['cargo','build'],{'CARGO_ENCODED_RUSTFLAGS':'','RUSTFLAGS':'-Cprofile-use=/ignored'})
        self.assertEqual(empty[policy.HOST_RUSTFLAGS],' '.join(policy.FLAGS))

    def test_unsafe_config_override_is_rejected_without_modifying_input(self):
        folder=self.root/'.cargo';folder.mkdir()
        for content in ('[target.x86_64-unknown-linux-gnu]\nrustflags=["-Copt-level=1"]\n',
                        '[target.\'cfg(target_os="linux")\']\nrustflags=["-Copt-level=1"]\n',
                        '[env]\nRUSTFLAGS="-Copt-level=1"\n'):
            (folder/'config.toml').write_text(content)
            with self.subTest(content=content),self.assertRaises(ValueError):self.prepared(['cargo','build'])
        (folder/'config.toml').unlink()
        with self.assertRaisesRegex(ValueError,'--config target rustflags'):
            self.prepared(['cargo','build','--config',f'target.{policy.HOST_TARGET}.rustflags=["-Copt-level=1"]'])

    def test_native_and_sdk_cache_identities_bind_policy_source_guest_abi_does_not(self):
        with patch.dict(os.environ,{},clear=True):
            before={kind:component_inputs(self.root,kind) for kind in ('chain-timing','tool-packer','kernel','guest')}
            adapter_before=configured_options(self.root,{})
            helper=self.root/'scripts/build_tools/native_build_policy.py';helper.write_text(helper.read_text()+'\n# identity probe\n')
            after={kind:component_inputs(self.root,kind) for kind in before}
            adapter_after=configured_options(self.root,{})
        for kind in ('chain-timing','tool-packer'):self.assertNotEqual(before[kind],after[kind])
        for kind in ('kernel','guest'):self.assertEqual(before[kind],after[kind])
        self.assertNotEqual(adapter_before,adapter_after)
        compile_id=load('native_compile_identity','scripts/build_tools/txplane-compile-id.py')
        for folder in ('common/txplane_abi/src','kernel/gkostd/src/shared','sdk-and-tools/crates',
                       'sdk-and-tools/tools/source','sdk-and-tools/tools/scripts'):
            (self.root/folder).mkdir(parents=True,exist_ok=True)
        primitive=self.root/'kernel/gkostd/src/shared/bytes.rs'
        primitive.write_text('// shared primitive fixture\n')
        with patch.object(compile_id,'ROOT',self.root):
            inputs=compile_id.compile_files()
        self.assertIn(helper,inputs)
        self.assertIn(primitive,inputs)

    def test_current_snapshot_cannot_omit_policy_but_historical_snapshot_can(self):
        helper=self.root/'scripts/build_tools/native_build_policy.py';helper.unlink()
        with self.assertRaisesRegex(ValueError,'missing from source snapshot'):
            configured_options(self.root,{})
        with self.assertRaisesRegex(ValueError,'missing from source snapshot'):
            component_inputs(self.root,'chain-timing')
        # Historic integration never requested the policy.
        (self.root/'scripts/txplane_config/integration.py').write_text('# historical adapter\n')
        self.assertIsNone(policy.source_identity(self.root))

    def test_pgo_snapshot_records_policy_only_when_present_in_frozen_commit(self):
        pgo=load('native_pgo_snapshot','scripts/performance/pgo_panel.py')
        policy_path = 'scripts/build_tools/native_build_policy.py'
        trees = {
            'new': ['kernel/kernel_abi/Cargo.toml', 'txplane.toml', 'scripts/build-toolchains.json', policy_path],
            'old': ['kernel/rbpf_abi/Cargo.toml', 'Cargo.toml'],
        }
        def capture(args):
            if args[1] == 'show':
                return (ROOT / 'txplane.toml').read_text()
            return '\n'.join(trees[args[-1]])
        with patch.object(pgo, 'capture', side_effect=capture):
            self.assertIn(policy_path, pgo.snapshot_paths('new'))
            self.assertNotIn(policy_path, pgo.snapshot_paths('old'))

    def test_wrapper_direct_cargo_passes_current_cwd_and_no_parent_run_policy(self):
        wrapper=load('native_wrapper','scripts/txplane-build.py')
        environment={'PATH':os.environ['PATH']}
        with patch.object(sys,'argv',['txplane-build.py','cargo','check']),patch.object(wrapper,'prepare_environment',return_value=environment),patch.object(wrapper.os,'execvpe') as execute:
            wrapper.main()
        self.assertEqual(execute.call_args.args[2][policy.HOST_RUSTFLAGS],' '.join(policy.FLAGS))
        with patch.object(sys,'argv',['txplane-build.py','run','bash','test.sh']),patch.object(wrapper,'prepare_environment',return_value=environment),patch.object(wrapper.os,'execvpe') as execute:
            wrapper.main()
        self.assertEqual(execute.call_args.args[2],environment)


if __name__=='__main__':unittest.main()
