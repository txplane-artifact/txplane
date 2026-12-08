#!/usr/bin/env python3
"""Verify the builder's cache-hit path without running guest toolchains."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from configuration_fixture import seed as seed_configuration

BUILDER = Path(__file__).with_name('build-stable-t10-artifacts.sh').resolve()


class FastPathTests(unittest.TestCase):
    def test_cache_hit_needs_no_source_checkout_or_make(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            (root / 'scripts/build_tools').mkdir(parents=True)
            (root / 'vm/scripts').mkdir(parents=True)
            # Mock external preflight/cache work; execute the real Bash builder.
            (root / "vm/scripts/build-toolchain-preflight.sh").write_text(
                "prepare_acceptance_build_cache() { :; }\n")
            (root / 'scripts/build_tools/check-build-toolchains.py').write_text('''import json,sys
from pathlib import Path
Path(sys.argv[sys.argv.index('--output')+1]).write_text(json.dumps(
    {'toolchains': {'metadata': {'rustc': {'path': '/fake/rustc'}, 'cargo': {'path': '/fake/cargo'}}}}))
''')
            (root / 'scripts/build_tools/build-file-digests.py').write_text('VALUE = 1\n')
            (root / 'vm/scripts/acceptance-artifact-cache.py').write_text('''import importlib.util,os,sys
from pathlib import Path
root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('build_file_digests', root / 'scripts/build_tools/build-file-digests.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
if os.environ.get('TEST_MUTATE_SOURCE') == '1':
    (root / 'unexpected-source.rs').write_text('// must still reject real source changes\\n')
if sys.argv[1] == 'key': print('test-key')
elif sys.argv[1] == 'restore':
    Path(sys.argv[sys.argv.index('--output-dir')+1], 'manifest.json').write_text('{"test_only":true}')
else: raise SystemExit(77)
''')
            def git(*args):
                subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True)
            seed_configuration(root)
            git('init', '-q')
            git('add', '.')
            git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')
            for name in ('target/compiler/cache.o', 'contract-examples/demo/modules/fib/out/fib.so',
                         'contract-examples/demo/.make/module-deps.modules_fib.mk'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('existing build output\n')
            original_status = subprocess.check_output(['git', '-C', str(root), 'status', '--porcelain'], text=True)
            for strict, mutate in (('0', False), ('1', False), ('1', True)):
                out = Path(tmp) / f'out-{strict}-{int(mutate)}'
                out.mkdir()
                result = subprocess.run(['bash', str(BUILDER), '--source-root', str(root),
                                         '--output-dir', str(out), '--suite-id', '7'],
                                        env=os.environ | {'TXPLANE_STRICT_SOURCE': strict,
                                            'PYTHONDONTWRITEBYTECODE': '',
                                            'PYTHONPYCACHEPREFIX': '',
                                            'TEST_MUTATE_SOURCE': str(int(mutate)),
                                            'TXPLANE_ARTIFACT_CACHE': '1',
                                            'RUST_BPA_PACK_BUILD_TARGET_DIR': str(Path(tmp) / 'packer'),
                                            'GEN_CONTRACT_META_BUILD_TARGET_DIR': str(Path(tmp) / 'metadata'),
                                            'TXPLANE_ARTIFACT_CACHE_DIR': str(Path(tmp) / 'cache')},
                                        capture_output=True, text=True)
                if mutate:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Source changed during cache restore', result.stdout + result.stderr)
                    continue
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('ARTIFACT_CACHE status=HIT', result.stdout)
                self.assertFalse((out / 'source').exists())
                self.assertTrue(json.loads((out / 'manifest.json').read_text())['test_only'])
                self.assertFalse((root / 'scripts/build_tools/__pycache__').exists())
                self.assertEqual(subprocess.check_output(
                    ['git', '-C', str(root), 'status', '--porcelain'], text=True), original_status)

    def test_cache_miss_publishes_only_selected_artifacts_and_cleans_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            for relative in (
                'scripts/build_tools', 'vm/scripts', 'contract-examples/txplane_t10_acceptance',
                'contract-examples/txplane_fib_entry', 'contract-examples/txplane_trust_group',
                'sdk-and-tools/security-modules',
            ):
                (root / relative).mkdir(parents=True, exist_ok=True)
            # This minimal repository has no product .gitignore files. Keep
            # the mock builders' known outputs out of the source-change guard,
            # while leaving arbitrary source/lock changes visible to it.
            (root / '.gitignore').write_text(
                'target/\n/contract-examples/**/out/\n/sdk-and-tools/security-modules/out/\n')
            (root / 'vm/scripts/build-toolchain-preflight.sh').write_text('''
prepare_acceptance_build_cache() { :; }
acceptance_build_kernel() {
  mkdir -p "$(dirname "$3")"
  printf 'TXPLANE_ABI_SUITE_7 TXPLANE_KERNEL_RELEASE_1\\n' >"$3"
}
acceptance_build_batch() {
  local directory="$1" job
  shift
  mkdir -p "$directory"
  for job in "$@"; do "$job" >"$directory/$job.log" 2>&1 || return; done
}
''')
            (root / 'scripts/build_tools/check-build-toolchains.py').write_text('''
import json, sys
from pathlib import Path
Path(sys.argv[sys.argv.index('--output') + 1]).write_text(json.dumps(
    {'toolchains': {'metadata': {'rustc': {'path': '/fake/rustc'},
                                 'cargo': {'path': '/fake/cargo'}}}}))
''')
            (root / 'contract-examples/txplane_t10_acceptance/build-observe.py').write_text('''
import argparse
from pathlib import Path
p = argparse.ArgumentParser(); p.add_argument('--output', required=True)
p.add_argument('--counts', nargs='+', type=int, default=(0, 1, 2, 8, 9, 20))
p.add_argument('--counts-only', action='store_true')
p.add_argument('--assembly-only', action='store_true')
p.add_argument('--jobs', type=int, default=1)
args = p.parse_args()
out = Path(args.output)
(out / 'target').mkdir(parents=True, exist_ok=True)
if not args.counts_only:
    for name in ('observe.elf', 'direct.elf', 'observe-error.elf', 'observe-no-write.elf'):
        (out / name).write_bytes(name.encode())
for count in (() if args.assembly_only else args.counts):
    path = out / f'observe-{count}/out/observe.bpa'
    path.parent.mkdir(parents=True)
    path.write_bytes(f'observe-{count}'.encode())
''')
            (root / 'contract-examples/txplane_t10_acceptance/build-cross.py').write_text('''
import argparse
from pathlib import Path
p = argparse.ArgumentParser(); p.add_argument('--output', required=True)
out = Path(p.parse_args().output)
(out / 'target').mkdir(parents=True)
(out / 'cross.bpa').write_bytes(b'cross')
''')
            fake_bin = Path(tmp) / 'bin'
            fake_bin.mkdir()
            fake_make = fake_bin / 'make'
            fake_make.write_text('''#!/usr/bin/env bash
set -eu
directory=""
while (($#)); do
  case "$1" in -C) directory="$2"; shift 2 ;; *) shift ;; esac
done
mkdir -p "$directory/target"
case "$directory" in
  *txplane_t10_acceptance) output="$directory/out/txplane_t10_acceptance.bpa" ;;
  *txplane_fib_entry) output="$directory/out/txplane_fib_entry.bpa" ;;
  *txplane_trust_group) output="$directory/out/txplane_trust_group.bpa" ;;
  *security-modules) output="$directory/out/decision_guard_deny.elf" ;;
  *) exit 0 ;;
esac
mkdir -p "$(dirname "$output")"
printf 'fixture' >"$output"
''')
            fake_make.chmod(0o755)

            def git(*args):
                subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True)
            seed_configuration(root)
            git('init', '-q')
            git('add', '.')
            git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')

            output = Path(tmp) / 'output'
            output.mkdir()
            result = subprocess.run(
                ['bash', str(BUILDER), '--source-root', str(root), '--output-dir', str(output), '--suite-id', '7'],
                env=os.environ | {'PATH': str(fake_bin) + os.pathsep + os.environ['PATH'],
                                  'TXPLANE_ARTIFACT_CACHE': '0',
                                  'TXPLANE_KEEP_BUILD_WORKTREE': '0'},
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((output / '.artifact-work').exists())
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertEqual(manifest['suite_id'], 7)
            self.assertEqual({row['role'] for row in manifest['artifacts']}, {
                'kernel', 'object_reader', 'object_writer', 'multi_member', 'byte_return',
                'observe_module', 'direct_module', 'observe_error_module', 'observe_no_write_module', 'cross_view',
                'call_enter_deny_module', 'observe_0', 'observe_1', 'observe_2',
                'observe_8', 'observe_9', 'observe_20',
            })
            self.assertTrue((output / 'source/kernel/kernel.elf').is_file())
            self.assertTrue((output / 'observe/observe-20/out/observe.bpa').is_file())
            self.assertTrue((output / 'cross/cross.bpa').is_file())
            self.assertTrue((output / 'observe-build.log').is_file())
            self.assertTrue((output / 'cross-build.log').is_file())


if __name__ == '__main__':
    unittest.main()
