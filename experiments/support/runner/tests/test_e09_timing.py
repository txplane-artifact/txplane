"""Entry routing, output contamination and service aggregation boundaries."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
from e01_build import sha
from e09_timing import admitted_cases, checked_artifact_origin, invoke, silent, summarize, validate_artifact_sources


class E09TimingTests(unittest.TestCase):
    def test_new_functional_cases_do_not_silently_expand_timing_admission(self):
        with patch.dict('e09_cases.NAMES', {'E09-UNVALIDATED': 'unvalidated'}):
            selected = admitted_cases()
            self.assertEqual(len(selected), 6)
            self.assertIn('E09-TRANSFER', selected)
            self.assertIn('E09-CLMM', selected)
            self.assertNotIn('E09-UNVALIDATED', selected)
            for requested in (['E09-UNVALIDATED'], []):
                with self.assertRaisesRegex(ValueError, 'validated E09 service timing protocol'):
                    admitted_cases(requested)
            self.assertEqual(admitted_cases(['E09-COIN']), ['E09-COIN'])

    def test_artifact_reuse_binds_configuration_and_added_or_changed_sources(self):
        original = {'kernel/src/lib.rs': 'kernel', 'Cargo.lock': 'locked',
                    'experiments/e09-application/adapter/src/main.rs': 'old-host'}
        options = {'configuration': {'abi': 'fixed'}, 'workload': 'e09-application/contracts', 'members': ['app_counter']}
        manifest = {'options': options, 'source_files': original}
        with patch('configured_build.options', return_value=options) as config, \
             patch('e09_timing.source_identity') as sources:
            sources.return_value = dict(original, **{'experiments/e09-application/adapter/src/main.rs': 'new-host'})
            validate_artifact_sources(Path('unused'), manifest)
            for changed in ({'kernel/src/new.rs': 'added'}, {'Cargo.lock': 'changed'}):
                sources.return_value = dict(original, **changed)
                with self.assertRaisesRegex(ValueError, 'compilation sources'):
                    validate_artifact_sources(Path('unused'), manifest)
                with self.assertRaisesRegex(ValueError, 'compilation sources'):
                    validate_artifact_sources(Path('unused'), manifest, current_sources=sources.return_value)
            sources.return_value = original
            config.return_value = options | {'configuration': {'abi': 'different'}}
            with self.assertRaisesRegex(ValueError, 'configuration'):
                validate_artifact_sources(Path('unused'), manifest)

    def test_frozen_guest_bytes_are_checked_even_if_the_manifest_is_intact(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            kernel, guest = root / 'kernel.elf', root / 'smoke.bpa'
            kernel.write_bytes(b'original kernel')
            guest.write_bytes(b'original guest')
            manifest = {'artifacts': {p.name: sha(p) for p in (kernel, guest)}}
            guest.write_bytes(b'changed guest')
            with self.assertRaisesRegex(ValueError, 'artifact content changed: .*smoke.bpa'):
                checked_artifact_origin(root, root, manifest)
            guest.unlink()
            with self.assertRaises(FileNotFoundError):
                checked_artifact_origin(root, root, manifest)

    def test_baseline_admission_uses_full_functional_reference(self):
        for case in ('E09-TRANSFER', 'E09-COUNTER'):
            artifacts = Path('artifacts') / case
            spec, output = artifacts / 'spec.json', Path('reference') / case
            with self.subTest(case=case), patch('e09_timing.sequence_reference') as collect:
                result = invoke(Path('driver'), artifacts, spec, output, 0, 0, production=False)
                self.assertIs(result, collect.return_value)
                collect.assert_called_once_with(artifacts, spec, output, 0)

    def test_public_entry_dispatches_to_production_timing(self):
        with patch('e09_timing.main', return_value=0) as entry:
            self.assertEqual(main.cli(['timing', 'E09', '--cpu', '17', '--output', 'target/run']), 0)
            entry.assert_called_once_with(['--cpu', '17', '--output', 'target/run'])

    def test_stdout_and_stderr_contamination_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            stdout, stderr = Path(folder)/'stdout', Path(folder)/'stderr'
            for target in (stdout, stderr):
                stdout.write_bytes(b'')
                stderr.write_bytes(b'')
                silent(stdout, stderr)
                target.write_bytes(b'progress or backend report\n')
                with self.assertRaises(ValueError):
                    silent(stdout, stderr)
                self.assertNotEqual(target.read_bytes(), b'')

    def test_primary_metric_excludes_negative_and_other_steps(self):
        rows = [dict(case='E09-COIN', backend='software-mmu', phase='measurement', block=b, arm=arm,
                     operations=[dict(operation='insufficient-after-merge', status='Rejected(InvalidEffect)', elapsed_ns=9000000),
                                 dict(operation='merge-pay-change', status='Committed', elapsed_ns=1000000)])
                for b in range(6) for arm in 'AB']
        row = summarize(rows, ['E09-COIN'], ['software-mmu'])[0]
        self.assertEqual(row['median_service_ns'], 1000000)
        self.assertEqual(row['inverse_latency_tps'], 1000)
        self.assertEqual(row['aa']['bootstrap_95_percent'], [0, 0])
        rows[0]['operations'][1]['status'] = 'Rejected(InvalidEffect)'
        with self.assertRaises(ValueError):
            summarize(rows, ['E09-COIN'], ['software-mmu'])


if __name__ == '__main__':
    unittest.main()
