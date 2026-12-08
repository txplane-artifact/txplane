"""Exercise immutable producer Make recipes without compiling or touching repo artifacts."""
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
NAMES = ('txplane_coin_function cost_guard scale_guard scale_function fault_probe '
         'callback_topology_guard range_guard decision_guard security_upgrade_guard merkle_verify effect_guards').split()
CASES = [
    ('sdk-and-tools/crates/system-bpa/coin-service', 'Makefile', 'all', ['out/coin-function.so']),
    ('contract-examples/txplane_perf_sensitive/security-modules', 'Makefile', 'build', ['out/cost_guard.elf', 'out/scale_guard.elf', 'out/scale_function.elf']),
    ('contract-examples/txplane_t9_serial_callback/security-modules', 'Makefile', 'fault-probe', ['out/fault_probe.elf']),
    ('contract-examples/txplane_t9_serial_callback/security-modules', 'Makefile', 'callback_topology_guard', ['out/callback_topology_guard.elf']),
    ('contract-examples/txplane_governed_business/security-modules', 'Makefile', 'out/range_guard.elf', ['out/range_guard.elf']),
    ('contract-examples/txplane_t7_entryprobe_v2/security-modules', 'Makefile', 'out/decision_guard_allow.elf', ['out/decision_guard_allow.elf']),
    ('contract-examples/txplane_t8_security_kernel_upgrade', 'Makefile', 'out/security_upgrade_guard.elf', ['out/security_upgrade_guard.elf']),
    ('contract-examples/txplane_t8_function_kcall/modules/merkle_verify', 'makefile', 'ABS_ELF', ['out/merkle_verify.elf']),
    ('sdk-and-tools/security-modules', 'Makefile', 'stable-effect-guards', ['out/event_obligation_guard.elf', 'out/grant_lineage_object_invariant_guard.elf']),
]


class ImmutableBuildTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='immutable-build-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for relative, name, _, _ in CASES:
            directory = self.root / relative
            directory.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT/relative/name, directory/name)
        for relative in ['sdk-and-tools/crates/txplane-security-sdk/src/lib.rs',
                         'contract-examples/txplane_t7_entryprobe_v2/security-modules/decision_guard/src/lib.rs',
                         'contract-examples/txplane_t8_function_kcall/rust-toolchain.toml']:
            path = self.root/relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        for relative in ['contract-examples/txplane_t8_security_kernel_upgrade',
                         'contract-examples/txplane_t8_function_kcall/modules/merkle_verify']:
            for name in ['src/lib.rs', 'build.rs', 'Cargo.toml']:
                path = self.root/relative/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
        helper_dir = self.root/'sdk-and-tools/crates/txplane-build/scripts'
        helper_dir.mkdir(parents=True)
        for name in ['cargo_module.py', 'riscv-linker.sh']:
            shutil.copy2(ROOT/'sdk-and-tools/crates/txplane-build/scripts'/name, helper_dir/name)
        ensure = self.root/'sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh'
        ensure.parent.mkdir(parents=True)
        ensure.write_text('#!/bin/sh\nexit 0\n'); ensure.chmod(0o755)
        toolchain = self.root/'alternate toolchain'
        gcc = toolchain/'bin/riscv32-linux-musl-gcc'
        gcc.parent.mkdir(parents=True)
        gcc.write_text('#!/usr/bin/env python3\nimport os,json,sys\n'
                       'with open(os.environ["LINK_LOG"],"a") as f: f.write(json.dumps(sys.argv[1:])+"\\n")\n')
        gcc.chmod(0o755)
        readelf = toolchain/'bin/riscv32-linux-musl-readelf'
        readelf.write_text('#!/bin/sh\necho "Type: DYN"\n'); readelf.chmod(0o755)
        fakebin = self.root/'bin'; fakebin.mkdir()
        cargo = fakebin/'cargo'
        cargo.write_text('''#!/usr/bin/env python3
import json,os,sys,subprocess
from pathlib import Path
if 'clean' in sys.argv: sys.exit(0)
if 'run' in sys.argv:
    if '--example' in sys.argv:
        source=Path(sys.argv[sys.argv.index('--')+1]); assert source.read_bytes()==b'FRESH ELF'
        # The real coin-function example calls fs::write without mkdir.
        Path(sys.argv[sys.argv.index('--')+2]).write_bytes(b'FRESH TXAR')
    sys.exit(0)
if os.environ.get('FAIL_CARGO'): sys.exit(19)
if os.environ.get('MISSING_ARTIFACT'): sys.exit(0)
with open(os.environ['BUILD_LOG'],'a') as f: f.write(json.dumps(os.environ['CARGO_TARGET_DIR'])+'\\n')
linker=os.environ.get('CARGO_TARGET_RISCV32IM_UNKNOWN_LINUX_MUSL_LINKER')
if linker: subprocess.run([linker, '--sysroot=/opt/old', '-Wl,-Bsymbolic'],check=True)
for name in os.environ['ARTIFACT_NAMES'].split():
    path=Path(os.environ['CARGO_TARGET_DIR'])/'actual-custom-target/release'/('lib'+name+'.so')
    path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(b'FRESH ELF')
    print(json.dumps({'reason':'compiler-artifact','target':{'name':name,'crate_types':['cdylib']},'filenames':[str(path)]}))
'''); cargo.chmod(0o755)
        self.env = os.environ | {'PATH': str(fakebin)+os.pathsep+os.environ['PATH'],
            'CARGO_TARGET_DIR': str(self.root/'external cache'), 'RISCV_TOOLCHAIN': str(toolchain),
            'ARTIFACT_NAMES': ' '.join(NAMES), 'LINK_LOG': str(self.root/'link.jsonl'),
            'BUILD_LOG': str(self.root/'build.jsonl')}
        for relative, _, _, _ in CASES:
            for name in NAMES:
                stale=self.root/relative/'target/riscv32im-unknown-linux-musl/release'/('lib'+name+'.so')
                stale.parent.mkdir(parents=True,exist_ok=True); stale.write_bytes(b'STALE ELF')
        seed(self.root)

    def run_case(self, case):
        relative, _, target, _ = case
        if target == 'ABS_ELF': target = str(self.root/relative) + '//out/merkle_verify.elf'
        return subprocess.run(['make', target], cwd=self.root/relative, env=self.env,
                              text=True, capture_output=True, timeout=15)

    def test_all_producers_use_reported_artifact_and_selected_linker(self):
        for case in CASES:
            with self.subTest(producer=case[0], target=case[2]):
                log=self.root/'link.jsonl'; log.unlink(missing_ok=True)
                result=self.run_case(case)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                for output in case[3]:
                    self.assertEqual((self.root/case[0]/output).read_bytes(),b'FRESH ELF')
                self.assertTrue(log.exists(), 'Cargo must use selected linker wrapper')
                for cache in map(json.loads, (self.root/'build.jsonl').read_text().splitlines()):
                    self.assertTrue(Path(cache).is_relative_to(self.env['CARGO_TARGET_DIR']), cache)
                for args in map(json.loads,log.read_text().splitlines()):
                    self.assertEqual(args,['-Wl,-Bsymbolic','--sysroot='+self.env['RISCV_TOOLCHAIN']+'/riscv32-linux-musl'])
                # A fresh Cargo artifact must not force repacking unchanged TXARs.
                stamps = [(self.root/case[0]/output).stat().st_mtime_ns for output in case[3]]
                result = self.run_case(case)
                self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
                self.assertEqual(stamps, [(self.root/case[0]/output).stat().st_mtime_ns for output in case[3]])

    def test_missing_artifact_never_falls_back_to_local_stale_elf(self):
        self.env['MISSING_ARTIFACT']='1'
        for case in CASES:
            with self.subTest(producer=case[0],target=case[2]):
                result=self.run_case(case)
                self.assertNotEqual(result.returncode,0,result.stdout)
                for output in case[3]: self.assertFalse((self.root/case[0]/output).exists())

    def test_clean_coin_build_creates_txar_parent_with_external_cache(self):
        case = CASES[0]
        local_target = self.root/case[0]/'target'
        shutil.rmtree(local_target)
        self.assertFalse(local_target.exists())
        result = self.run_case(case)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertEqual((local_target/'coin-function.txar').read_bytes(), b'FRESH TXAR')

    def test_failed_cargo_never_publishes_local_stale_elf(self):
        self.env['FAIL_CARGO'] = '1'
        for case in CASES:
            with self.subTest(producer=case[0], target=case[2]):
                result = self.run_case(case)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                for output in case[3]:
                    self.assertFalse((self.root/case[0]/output).exists())

    def test_clean_preserves_other_packages_in_external_cache(self):
        marker = Path(self.env['CARGO_TARGET_DIR'])/'other-package/marker'
        marker.parent.mkdir(parents=True)
        marker.write_bytes(b'other package')
        for case in CASES:
            if case[2] not in ('ABS_ELF', 'out/security_upgrade_guard.elf', 'out/decision_guard_allow.elf'):
                continue
            with self.subTest(producer=case[0]):
                result = subprocess.run(['make', 'clean'], cwd=self.root/case[0], env=self.env,
                                        text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
                self.assertEqual(marker.read_bytes(), b'other package')

    def test_sdk_effect_guards_resolve_relative_cache_before_changing_directory(self):
        self.env['CARGO_TARGET_DIR'] = 'relative cache'
        case = CASES[-1]
        result = self.run_case(case)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        paths = list(map(json.loads, (self.root/'build.jsonl').read_text().splitlines()))
        self.assertTrue(paths)
        self.assertEqual(set(paths), {str(self.root/case[0]/'relative cache')})

    def test_rpath_and_runpath_are_rejected_by_actual_recipe_pattern(self):
        text=(ROOT/'sdk-and-tools/crates/txplane-build/make/module_artifacts.mk').read_text()
        line=next(line for line in text.splitlines() if 'RPATH|RUNPATH' in line)
        pattern=line.split("grep -Eq '",1)[1].split("'",1)[0]
        for tag in ['RPATH','RUNPATH']:
            result=subprocess.run(['grep','-Eq',pattern],input=f'0x001d ({tag}) Library runpath: [/tmp/example]\n',text=True)
            self.assertEqual(result.returncode,0,tag)
        self.assertEqual(subprocess.run(['grep','-Eq',pattern],input='(NEEDED) Shared library\n',text=True).returncode,1)

if __name__ == '__main__': unittest.main()
