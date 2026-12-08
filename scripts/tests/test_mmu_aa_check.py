"""Test A/A clock alignment, calibration gates, evidence integrity and restoration of CPU affinity using synthetic samples. Reject missing or selectively retained rounds. Run: PYTHONPATH=scripts/tests python3 -B -m unittest test_mmu_aa_check."""
import tempfile
import json
from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import script_test_paths

from diagnostics import mmu_aa_check as aa
from diagnostics.mmu_aa_check import POLICY, controller_affinity, report, summarize, trace_windows, warm_cpu


class AaCalibrationTests(unittest.TestCase):
    def test_environment_gate_neither_hides_noise_nor_grants_ready_when_contended(self):
        blocked = {'status': 'ENV_BLOCKED', 'reasons': ['cpu40:unexpected_cpu_activity']}
        ready = {'status': 'READY_FOR_AA_CHECK', 'reasons': []}
        result = aa.apply_environment_gate(summarize([{'status': 'PASS'}], False), {'capture': blocked})
        self.assertEqual(result['status'], 'INCONCLUSIVE')
        self.assertEqual(result['native_aa_status'], 'INCONCLUSIVE')
        self.assertEqual(result['comparisons'], [{'status': 'PASS'}])
        result = aa.apply_environment_gate(summarize([{'status': 'INCONCLUSIVE'}], False), {'capture': ready})
        self.assertEqual(result['status'], 'INCONCLUSIVE')
        result = aa.apply_environment_gate(summarize([{'status': 'FAIL'}], False), {'capture': blocked})
        self.assertEqual(result['status'], 'FAIL')

    def blocked_preflight(self):
        before = {'siblings': [8, 40], 'cpu_ticks': {}, 'sibling_policies': {}, 'frequency_policy': {}}
        return {'cpu': 8, 'controller_cpu': 0, 'seconds': 3, 'elapsed_seconds': 3.01,
                'before': before, 'after': deepcopy(before),
                'assessment': aa.p1.environment_assess(before, before, 8, 0)}

    def test_blocked_preflight_starts_no_transactions_and_replays_without_building(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('guests', 'builds', 'sources', 'toolchains'):
                (root / (name + '.json')).write_text('{}')
            args = SimpleNamespace(directory=root, output=root/'run', rounds=3, pairs=7,
                cpu=8, controller_cpu=0, cpu_warmup_ms=0, groups='S,D-S,D-H,H', cells='minimal',
                probe_library=None, require_ready_environment=True, preflight_seconds=3)
            quick = Mock()
            quick.cases.return_value = [{'id': 'minimal'}]
            with patch.object(aa.p1, 'build_survey_module', return_value=quick), \
                 patch.object(aa.p1, 'environment_snapshot', return_value={}), \
                 patch.object(aa.p1, 'environment_preflight', return_value=self.blocked_preflight()), \
                 patch.object(aa.p1, 'exclusive', return_value=nullcontext()), \
                 patch.object(aa.p1, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(aa.p1, 'verify_build_evidence'), patch.object(aa.p1, 'assert_inputs'), \
                 patch.object(aa, 'capture') as capture:
                result = aa.measure(args)
            capture.assert_not_called()
            self.assertEqual(result['status'], 'ENV_BLOCKED')
            self.assertEqual(aa.report(args.output), result)
            self.assertEqual(json.loads((args.output/'run.json').read_text())['status'], 'ENV_BLOCKED')
            record = args.output/'environment-preflight.json'
            record.write_text(record.read_text()+' ')
            with self.assertRaisesRegex(ValueError, 'preflight evidence changed'):
                aa.report(args.output)

    def test_preflight_recompute_rejects_forged_ready_even_with_updated_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            record = self.blocked_preflight()
            record['assessment']['status'] = 'READY_FOR_AA_CHECK'
            path = folder/'environment-preflight.json'
            aa.p1.write_json(path, record)
            metadata = {'environment_policy': aa.p1.ENVIRONMENT_POLICY, 'preflight_sha256': aa.sha(path.read_bytes()),
                        'cpu': 8, 'controller_cpu': 0, 'preflight_seconds': 3}
            with self.assertRaisesRegex(ValueError, 'summary differs from raw'):
                aa.checked_preflight(folder, metadata)

    def test_ready_preflight_keeps_every_planned_round_and_arm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('guests', 'sources', 'toolchains'):
                (root / (name + '.json')).write_text('{}')
            (root/'builds.json').write_text(json.dumps({'diagnostic': {'S': {}}, 'B1': {'S': {}}}))
            args = SimpleNamespace(directory=root, output=root/'run', rounds=3, pairs=7,
                cpu=8, controller_cpu=0, cpu_warmup_ms=0, groups='S', cells='minimal',
                probe_library=None, require_ready_environment=True, preflight_seconds=3)
            quick = Mock()
            quick.cases.return_value = [{'id': 'minimal'}]
            preflight = self.blocked_preflight()
            preflight['assessment'] = {'status': 'READY_FOR_AA_CHECK', 'reasons': []}
            with patch.object(aa.p1, 'build_survey_module', return_value=quick), \
                 patch.object(aa.p1, 'environment_snapshot', return_value={}), \
                 patch.object(aa.p1, 'environment_preflight', return_value=preflight), \
                 patch.object(aa.p1, 'exclusive', return_value=nullcontext()), \
                 patch.object(aa.p1, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(aa, 'controller_affinity', return_value=nullcontext()), \
                 patch.object(aa.p1, 'verify_build_evidence'), patch.object(aa.p1, 'assert_inputs'), \
                 patch.object(aa, 'capture') as capture, patch.object(aa, 'report'):
                aa.measure(args)
            paths = [call.args[0].relative_to(args.output).as_posix() for call in capture.call_args_list]
            self.assertEqual(paths[0], 'diagnostic/S/minimal')
            expected = [f'round-{r}/S/minimal/{i}/{arm}' for r in range(3) for i in range(7)
                        for arm in (['A', 'B'] if i % 2 == 0 else ['B', 'A'])]
            self.assertEqual(paths[1:], expected)
            self.assertEqual(json.loads((args.output/'run.json').read_text())['status'], 'CAPTURED')

    def test_environment_ready_does_not_allow_probe_or_busy_conditioning(self):
        for probe, warm in [(Path('/probe.so'), 0), (None, 250)]:
            args = SimpleNamespace(directory=Path('/build'), output=Path('/output'), rounds=3, pairs=7,
                require_ready_environment=True, controller_cpu=0, probe_library=probe, cpu_warmup_ms=warm)
            with self.assertRaisesRegex(ValueError, 'cannot use probes or CPU conditioning'):
                aa.measure(args)

    def trace(self, directory, header='# total=4 capacity=4 errors=0', changed=''):
        path = Path(directory) / 'clock.csv'
        path.write_text(header + '\n' +
            'tid,wall_ns,cpu_ns,minor_faults,major_faults,voluntary_switches,involuntary_switches\n' +
            '7,1010,100,1,0,0,0\n7,1110,170,3,0,0,1\n' +
            '7,1210,200,3,0,0,1\n7,1310,290,3,0,0,1\n' + changed)
        return path

    def sequence(self):
        return {'transactions': [
            {'role': 'deploy', 'service_start_ns': 10, 'service_end_ns': 110},
            {'role': 'measure', 'service_start_ns': 210, 'service_end_ns': 310}]}

    def test_exact_clock_alignment_keeps_cpu_wait_and_faults_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = trace_windows(self.trace(directory), self.sequence())
        self.assertEqual(rows[0]['wall_ns'], 100)
        self.assertEqual(rows[0]['cpu_ns'], 70)
        self.assertEqual(rows[0]['wall_minus_cpu_ns'], 30)
        self.assertEqual(rows[0]['minor_faults'], 2)
        self.assertEqual(rows[0]['involuntary_switches'], 1)

    def test_missing_overflowed_and_ambiguous_clock_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            for header in ('# total=5 capacity=4 errors=0', '# total=4 capacity=4 errors=1',
                           '# total=3 capacity=4 errors=0'):
                with self.assertRaises(ValueError):
                    trace_windows(self.trace(directory, header), self.sequence())
            path = self.trace(directory)
            sequence = self.sequence()
            sequence['transactions'][1]['service_end_ns'] += 1
            with self.assertRaises(ValueError):
                trace_windows(path, sequence)
            extra = '8,2010,100,0,0,0,0\n8,2110,170,0,0,0,0\n8,2210,200,0,0,0,0\n8,2310,290,0,0,0,0\n'
            with self.assertRaises(ValueError):
                trace_windows(self.trace(directory, '# total=8 capacity=8 errors=0', extra), self.sequence())

    def test_one_noisy_round_cannot_be_hidden_by_other_passes(self):
        self.assertEqual(summarize([{'status': 'PASS'}, {'status': 'INCONCLUSIVE'}], False)['status'], 'INCONCLUSIVE')
        self.assertEqual(summarize([{'status': 'PASS'}], False)['status'], 'AA_READY')
        result = summarize([{'status': 'PASS'}], True)
        self.assertEqual(result['status'], 'DIAGNOSTIC_ONLY')
        self.assertIsNone(result['native_aa_status'])
        self.assertEqual(summarize([{'status': 'FAIL'}], True)['status'], 'FAIL')

    def test_controller_restores_affinity_on_failure_and_rejects_sibling(self):
        with patch('diagnostics.mmu_aa_check.os.sched_getaffinity', return_value={0, 8, 40}), \
             patch('diagnostics.mmu_aa_check.os.sched_setaffinity') as setter, \
             patch('diagnostics.mmu_aa_check.p1.environment_snapshot', return_value={'siblings': [8, 40]}):
            with self.assertRaises(ValueError):
                with controller_affinity(40, 8):
                    pass
            setter.assert_not_called()
            with self.assertRaises(RuntimeError):
                with controller_affinity(0, 8):
                    raise RuntimeError('capture failed')
            self.assertEqual(setter.call_args_list[-1].args, (0, {0, 8, 40}))

    def test_incomplete_schedule_and_relaxed_gate_cannot_be_replayed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for value in ({'status': 'RUNNING', 'policy': POLICY},
                          {'status': 'CAPTURED', 'policy': POLICY | {'aa_maximum_noise_percent': 50}}):
                (root / 'run.json').write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    report(root)

    def test_cpu_conditioning_restores_controller_after_interruption(self):
        with patch('diagnostics.mmu_aa_check.os.sched_getaffinity', return_value={0}), \
             patch('diagnostics.mmu_aa_check.os.sched_setaffinity') as setter, \
             patch('diagnostics.mmu_aa_check.time.monotonic', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                warm_cpu(4, 250)
            self.assertEqual([call.args for call in setter.call_args_list], [(0, {4}), (0, {0})])


if __name__ == '__main__':
    unittest.main()
