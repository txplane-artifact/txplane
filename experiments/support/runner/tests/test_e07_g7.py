import copy
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g7_contract import MODES, compiled, features, plan, scenes, verify_build_selection, verify_schedule
from e07_g7_stats import analyze
from e07_g7_oracle import normalize_semantic_trace
from e07_stats import paired


class G7ContractTests(unittest.TestCase):
    def test_paper_inventory_deduplication_and_position_balance(self):
        p = plan('paper')
        self.assertNotIn('paper_ready', p)
        verify_schedule(p)
        verify_schedule(dict(p, paper_ready=False))
        with self.assertRaises(ValueError):
            verify_schedule(dict(p, paper_ready=True))
        self.assertEqual(len(scenes()), 10)
        self.assertEqual(len({tuple(s[k] for k in ('calls', 'depth', 'size', 'semantic', 'write_pages')) for s in scenes()}), 10)
        self.assertEqual(len(p['jobs']), 480)
        self.assertEqual(sum(j['steady'] for j in p['jobs']), 9600)
        self.assertEqual(sum(j['warmup'] for j in p['jobs']), 960)
        self.assertEqual(sum(j['cold'] for j in p['jobs']), 480)
        for scene in scenes():
            counts = Counter((j['mode'], j['position']) for j in p['jobs'] if j['scene'] == scene['id'])
            self.assertEqual(set(counts.values()), {3})
            self.assertEqual(len(counts), 16)
        self.assertEqual(len(plan('quick')['jobs']), 40)
        bad = copy.deepcopy(p)
        bad['jobs'].pop()
        with self.assertRaises(ValueError):
            verify_schedule(bad)

    def test_rejects_old_mode_mixed_probe_and_foreign_mechanisms(self):
        with self.assertRaises(ValueError):
            features('frame-vm', 'off')
        for mode in MODES:
            for probe in ('off', 'count', 'trace'):
                selected = set(features(mode, probe)) | {'software-mmu', 'e07-execution', 'e07-reference-paths', 'e07-cleanup-dirty-pages'}
                resolved = {'txplane_chain': sorted(selected | {'riscv32-vm'}),
                            'riscv32_vm': sorted(selected | {'e07-execution-boundaries'})}
                verify_build_selection(resolved, mode, probe)
                self.assertEqual(compiled(mode, probe)['execution_mode'], MODES[mode])
                for extra in ('e07-ipc-copy', 'e07-artifact-cache-bypass', 'e07-host', 'foundation-e2e',
                              'e07-execution-' + MODES[next(m for m in MODES if m != mode)]):
                    changed = copy.deepcopy(resolved)
                    changed['txplane_chain'].append(extra)
                    with self.assertRaises(ValueError):
                        verify_build_selection(changed, mode, probe)

    def test_trace_normalization_preserves_controls_order_and_semantic_events(self):
        a = 'txplane-suite4-cache-v1;cache_hits=2;cache_misses=1;parse_ns=20;prelink_ns=30'
        b = a.replace('parse_ns=20', 'parse_ns=2000').replace('prelink_ns=30', 'prelink_ns=3000')
        trace = ['call_enter B', a, 'coin_create', 'call_return B']
        expected = normalize_semantic_trace(trace)
        self.assertEqual(expected, normalize_semantic_trace(['call_enter B', b, 'coin_create', 'call_return B']))
        self.assertEqual(trace[1], a)  # Raw evidence is immutable.
        for altered in ([a.replace('cache_hits=2', 'cache_hits=3')],
                        ['coin_create', 'call_enter B', b, 'call_return B'],
                        ['call_enter B', b, 'coin_delete', 'call_return B']):
            self.assertNotEqual(expected, normalize_semantic_trace(altered))
        for malformed in (a+';extra=1', a.replace(';cache_hits=2', ''),
                          a.replace('parse_ns=20', 'parse_ns=-1')):
            with self.assertRaisesRegex(ValueError, 'unknown cache'):
                normalize_semantic_trace([malformed])

    def test_bootstrap_uses_twelve_blocks_without_changing_other_groups(self):
        values = list(range(-6, 6))
        self.assertIsNone(paired(values, True)['ci95'])
        result = paired(values, True, expected_blocks=12)
        self.assertEqual(result, paired(values, True, expected_blocks=12))
        self.assertEqual(result['estimate'], -.5)
        self.assertIsNotNone(result['ci95'])
        self.assertEqual(paired([-8] * 10, True)['ci95'], [-8, -8])
        self.assertIsNone(paired(values[:-1], True, expected_blocks=12)['ci95'])

    @staticmethod
    def samples(p):
        values = []
        for job in p['jobs']:
            rows = [dict(role=role, service_ns=7, receipt=dict(status='Committed'))
                    for role in ['deploy', 'cold'] + ['warmup'] * job['warmup']]
            rows += [dict(role='measure', service_ns=100 + 10 * list(MODES).index(job['mode']),
                          receipt=dict(status='Committed')) for _ in range(job['steady'])]
            values.append(dict(job=job, raw=dict(terminal_status='completed', transactions=rows,
                preparation_ns=1000, sequence_ns=2000, deferred_cleanup_ns=30, full_sequence_ns=3030,
                process_memory={})))
        return values

    def test_missing_blocks_and_duplicate_samples_cannot_qualify(self):
        p = plan('paper')
        samples = self.samples(p)
        with self.assertRaisesRegex(ValueError, 'missing, duplicate'):
            analyze(p, samples[:-1])
        samples[-1] = samples[0]
        with self.assertRaisesRegex(ValueError, 'missing, duplicate'):
            analyze(p, samples)

    def test_failure_is_retained_and_only_invalidates_affected_pairs(self):
        p = plan('quick')
        samples = self.samples(p)
        failed = next(s for s in samples if s['job']['mode'] == 'F')
        failed['raw']['terminal_status'] = 'unexpected-outcome'
        failed['raw']['transactions'][-1]['receipt']['status'] = 'Rejected'
        result = analyze(p, samples)
        self.assertEqual(len(result['failures']), 1)
        affected = [r for r in result['comparisons'] if r['T_minus_reference_ns'] is None]
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0]['comparison'], 'T-F')
        good = next(r for r in result['distributions'] if r['mode'] == 'T')
        self.assertEqual(good['successful_tx_per_second'], 1e7)
        self.assertIsNone(good['p95_ns'])
        self.assertFalse(result['science_pass'])
        self.assertNotIn('paper_ready', result)

    def test_missing_warmup_or_failed_cold_never_qualifies_sampling(self):
        p = plan('paper')
        for defect in ('warmup', 'cold', 'failed-cold'):
            samples = self.samples(p)
            rows = samples[0]['raw']['transactions']
            if defect == 'failed-cold':
                next(r for r in rows if r['role'] == 'cold')['receipt']['status'] = 'Rejected'
            else:
                rows.remove(next(r for r in rows if r['role'] == defect))
            result = analyze(p, samples)
            self.assertFalse(result['paper_sampling_complete'])
            self.assertTrue(result['failures'])

    def test_throughput_uses_sum_of_elapsed_samples_not_inverse_median(self):
        p = plan('quick')
        # Exercise statistics on a longer valid profile through a three-value
        # distribution in one row list, without allowing this to qualify paper.
        samples = self.samples(p)
        first = samples[0]
        first['raw']['transactions'] += [dict(role='measure', service_ns=1000, receipt=dict(status='Committed'))]
        result = analyze(p, samples)
        row = next(r for r in result['distributions'] if r['scene'] == first['job']['scene'] and r['mode'] == first['job']['mode'])
        self.assertAlmostEqual(row['successful_tx_per_second'], 2e9 / 1100)
        self.assertTrue(result['failures'])
        self.assertFalse(result['paper_sampling_complete'])

    def test_process_failure_retains_unaffected_pairs_without_fabricating_samples(self):
        p = plan('quick')
        samples = self.samples(p)
        failed = samples.pop(1)['job']
        failures = [dict(job_id=failed['id'],outcome='signal',exit_code=-9)]
        result = analyze(p,samples,process_failures=failures)
        self.assertEqual(result['failures'],failures)
        invalid = [r for r in result['comparisons'] if r['T_minus_reference_ns'] is None]
        self.assertEqual([(r['scene'],r['comparison']) for r in invalid],[(failed['scene'],'T-'+failed['mode'])])
        missing = next(r for r in result['distributions'] if r['scene']==failed['scene'] and r['mode']==failed['mode'])
        self.assertEqual(missing['attempted'],0)
        self.assertIsNone(missing['median_ns'])
        self.assertIsNone(missing['successful_tx_per_second'])
        for invalid_failures in (failures*2,[],[dict(job_id=samples[0]['job']['id'])]):
            with self.assertRaises(ValueError):
                analyze(p,samples,process_failures=invalid_failures)

    def test_clock_gate_preserves_raw_latency_and_rejects_missing_calibration(self):
        p = plan('quick');samples = self.samples(p)
        for sample in samples:
            for row in sample['raw']['transactions']:
                row['thread_cpu_ns']=100
            sample['raw']['measurement']=dict(schema='txplane.e07.measurement.v1',
                calibration=dict(samples=128,wall_bracket_ns=[1]*128,
                    thread_cpu_bracket_ns=[1]*128,empty_loop_ns=[1]*128))
        valid = analyze(p,samples)
        self.assertTrue(valid['timer_qualified'])
        samples[0]['raw']['measurement']['calibration']['wall_bracket_ns']=[11]*128
        rejected = analyze(p,samples)
        self.assertFalse(rejected['timer_qualified'])
        self.assertEqual(valid['distributions'],rejected['distributions'])
        samples[0]['raw']['measurement']['calibration']['wall_bracket_ns'].pop()
        with self.assertRaisesRegex(ValueError,'clock calibration'):
            analyze(p,samples)


if __name__ == '__main__':
    unittest.main()
