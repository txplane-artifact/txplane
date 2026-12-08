"""PGO measurement arithmetic and frozen-input integrity checks."""
import json
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from performance import pgo_panel as pgo


class PgoPanelTests(unittest.TestCase):
    def test_first_training_preflight_explicitly_disables_pgo(self):
        from types import SimpleNamespace
        class Launched(Exception):
            pass
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            tool=root/'llvm-profdata'; tool.write_text('fixture')
            source={'depend_compile_id':'identity','files':{},'path':str(root/'source')}
            args=SimpleNamespace(cpu=next(iter(os.sched_getaffinity(0))),reference='HEAD',candidate='HEAD',
                memory_backend='software-mmu',llvm_profdata=tool,target_cpu=None,rounds=1,training_rounds=1,preflight=None)
            def capture(argv, **kwargs):
                if argv==['rustc','-vV']:
                    return 'rustc fixture\nhost: x86_64-unknown-linux-gnu\nLLVM version: 22.1.2'
                if '--version' in argv: return 'LLVM version 22.1.2'
                return 'identity'
            with patch.object(pgo,'check_build_environment'), patch.object(pgo,'check_live_host_inputs'), \
                 patch.object(pgo,'freeze_source',return_value=source), patch.object(pgo,'capture',side_effect=capture), \
                 patch.object(pgo.subprocess,'run',side_effect=Launched) as run:
                with self.assertRaises(Launched): pgo.initialize(args,root/'panel')
                argv=run.call_args.args[0]
                self.assertEqual(argv[0], pgo.sys.executable)
                self.assertIn('--no-vm-pgo',argv)
                self.assertNotIn('--pgo-build',argv)

    def test_committed_snapshot_can_run_real_build_identity_helper(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = pgo.freeze_source('HEAD', Path(temporary) / 'source')
            self.assertRegex(record['depend_compile_id'], r'^[0-9a-f]{64}$')
            if (pgo.ROOT/'txplane.toml').exists():
                frozen = Path(record['path'])
                # Compare to the selected commit even when the working tree has pending edits.
                reference = Path(temporary) / 'reference'
                reference.mkdir()
                archive = reference / 'configuration.tar'
                pgo.subprocess.run(['git', 'archive', '-o', archive, record['commit'], 'scripts', 'txplane.toml',
                                    'common/txplane_abi/src/protocol/stable_v1/mod.rs'],
                                   cwd=pgo.ROOT, check=True)
                pgo.subprocess.run(['tar', '-xf', archive], cwd=reference, check=True)
                self.assertEqual(pgo.configured_inputs(reference, {}), pgo.configured_inputs(frozen, {}))
                pgo.capture(['python3', frozen/'scripts/configure.py', 'check'], cwd=frozen)
                if (pgo.ROOT/'kernel/gkostd/Cargo.toml').is_file():
                    for name in ('gkostd/Cargo.toml','Cargo.toml','Cargo.lock',
                                 'rust-toolchain.toml','.cargo/config.toml'):
                        expected = pgo.subprocess.check_output(
                            ['git', 'show', record['commit'] + ':kernel/' + name], cwd=pgo.ROOT)
                        self.assertEqual((frozen/'kernel'/name).read_bytes(), expected)
            metadata = json.loads(pgo.capture(['cargo', 'metadata', '--offline', '--locked', '--no-deps',
                                               '--format-version=1'], cwd=Path(record['path'])))
            self.assertTrue(any(package['name'] == 'txplane-chain' for package in metadata['packages']))

    def test_live_source_check_allows_docs_but_rejects_changed_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'Cargo.toml').write_text('[workspace]\nmembers=["chain/txplane-chain"]\n')
            package=root/'chain/txplane-chain'; (package/'src').mkdir(parents=True)
            (package/'Cargo.toml').write_text('[package]\nname="test"\nversion="0.1.0"\n')
            (package/'src/lib.rs').write_text('pub fn original() {}')
            candidate={'path':str(root), 'files':pgo.inventory(root)}
            (package/'README.md').write_text('ordinary documentation')
            with patch.object(pgo, 'ROOT', root), patch.object(pgo, 'source_files', side_effect=lambda *a,**k:pgo.inventory(root)):
                pgo.check_live_host_inputs(candidate)
                (package/'src/lib.rs').write_text('pub fn changed() {}')
                with self.assertRaisesRegex(ValueError, 'Host/VM inputs differ'):
                    pgo.check_live_host_inputs(candidate)

    def test_configuration_inputs_ignore_runtime_but_bind_protocol_and_tools(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {}, clear=True):
            root = Path(temporary)
            shutil.copytree(pgo.ROOT/'scripts/txplane_config', root/'scripts/txplane_config')
            for name in ('scripts/configure.py', 'scripts/txplane-build.py', 'scripts/build_tools/native_build_policy.py', 'scripts/build-toolchains.json', 'txplane.toml',
                         'common/txplane_abi/src/protocol/stable_v1/mod.rs'):
                (root/name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(pgo.ROOT/name, root/name)
            config = root/'txplane.toml'
            original = config.read_text()
            inputs = {'src/lib.rs': 'original'}
            base = pgo.configured_inputs(root, inputs)
            config.write_text(original.replace('workers = 1', 'workers = 2') + '\n# harmless comment\n')
            self.assertEqual(base, pgo.configured_inputs(root, inputs))
            config.write_text(original.replace('max_copied_bytes_per_tx = 1_048_576', 'max_copied_bytes_per_tx = 524_288'))
            self.assertNotEqual(base, pgo.configured_inputs(root, inputs))
            config.write_text(original)
            tools = root/'scripts/build-toolchains.json'
            tools.write_text(tools.read_text() + '\n')
            self.assertNotEqual(base, pgo.configured_inputs(root, inputs))

    def test_generated_configuration_does_not_mutate_frozen_source_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'input.rs').write_text('original')
            frozen = pgo.source_inventory(root)
            generated = root/'target/config/resolved.json'
            generated.parent.mkdir(parents=True)
            generated.write_text('{}')
            self.assertEqual(frozen, pgo.source_inventory(root))
            self.assertNotEqual(frozen, pgo.inventory(root))
            (root/'input.rs').write_text('tampered')
            self.assertNotEqual(frozen, pgo.source_inventory(root))

    def test_rejects_undeclared_compiler_overrides(self):
        pgo.check_build_environment({'PATH': '/bin', 'CARGO_BUILD_JOBS': '8'})
        for name in ('RUSTC_WRAPPER', 'RUSTFLAGS', 'CARGO_PROFILE_RELEASE_LTO', 'CARGO_TARGET_DIR'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'override'):
                pgo.check_build_environment({name: 'unexpected'})

    def test_csv_preserves_business_only_transaction_metrics(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'sequences.csv'
            pgo.write_csv(path, [dict(case='minimal', warm_tps=10),
                                 dict(case='business-coin-transfer-1', warm_tps=20, warm_transaction_tps=18)])
            with path.open() as stream:
                rows = list(pgo.csv.DictReader(stream))
            self.assertEqual(rows[0]['warm_transaction_tps'], '')
            self.assertEqual(rows[1]['warm_transaction_tps'], '18')

    def test_ratio_of_medians_not_median_of_ratios(self):
        result = pgo.comparison([10, 20, 100, 30, 40, 50], [20, 60, 90, 40, 100, 70])
        self.assertEqual(result['reference_tps'], 35)
        self.assertEqual(result['pgo_tps'], 65)
        self.assertAlmostEqual(result['change_percent'], (65 / 35 - 1) * 100)

    def test_two_different_overall_summaries(self):
        rows = [dict(reference_tps=10, pgo_tps=20, change_percent=100),
                dict(reference_tps=100, pgo_tps=110, change_percent=10),
                dict(reference_tps=20, pgo_tps=15, change_percent=-25)]
        summary = pgo.aggregate(rows)
        self.assertEqual(summary['change_percent_median'], 10)
        self.assertEqual(summary['reference_tps_median'], 20)
        self.assertEqual(summary['pgo_tps_median'], 20)
        self.assertEqual(summary['improved'], 2)

    def test_strict_holdout_has_all_six_new_cases(self):
        cases = pgo.quick.cases()
        self.assertEqual(len(cases), 26)
        heldout = [c for c in cases if c['id'] not in pgo.TRAIN_FIVE]
        self.assertEqual(len(heldout), 21)
        self.assertTrue(all(c['id'] not in pgo.TRAIN_FIVE for c in cases[20:]))

    def test_freezes_nested_security_module_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / 'original.bin'
            original.write_bytes(b'kernel-bpa-module-fixture')
            digest = pgo.sha(original)
            request = dict(kernel=str(original), kernel_sha256=digest, bpa=str(original), bpa_sha256=digest,
                           module_input=dict(path=str(original), sha256=digest))
            frozen = pgo.freeze_request(request, root / 'frozen')
            self.assertEqual(request['kernel'], str(original))
            self.assertNotEqual(frozen['module_input']['path'], str(original))
            original.write_bytes(b'changed live build')
            pgo.check_artifacts(frozen)
            Path(frozen['module_input']['path']).write_bytes(b'changed frozen artifact')
            with self.assertRaisesRegex(ValueError, 'changed'):
                pgo.check_artifacts(frozen)

    def test_warm_window_includes_intercall_gaps(self):
        rows = [dict(role='deploy', service_start_ns=1, service_end_ns=2,
                     receipt=dict(status='Committed'))]
        for i in range(8):
            rows.append(dict(role='measure', service_start_ns=(i+1)*10_000_000,
                             service_end_ns=(i+1)*10_000_000+2_000_000,
                             receipt=dict(status='Committed', native_instructions=1, gas_consumed=2)))
        result = pgo.quick.sequence_statistics(dict(transactions=rows))
        self.assertAlmostEqual(result['warm_tps'], 5e9/42_000_000)
        self.assertEqual(result['warm_ms'], 2)
        rows[-1]['receipt']['status'] = 'Rejected'
        with self.assertRaisesRegex(ValueError, 'rejected'):
            pgo.quick.sequence_statistics(dict(transactions=rows))


if __name__ == '__main__':
    unittest.main()
