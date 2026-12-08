"""Synthetic fixtures only. None of these values are experimental measurements."""
import copy
from contextlib import ExitStack
import csv
from dataclasses import asdict
from functools import lru_cache
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e07_g3_report as report
import e07_g3_sampling as sampling


def fixture(mode='four-positions'):
    results = []
    placements = sampling.positions(dict(mode=mode), 0)
    scenarios = sampling.selected_scenarios(dict(mode=mode))
    for scenario in scenarios:
        values = {p: [float(i+1)]*12 for i,p in enumerate(placements)}
        comparisons = {}
        for p in placements:
            if p == 'kernel-module':continue
            delta = values['kernel-module'][0]-values[p][0]
            comparisons['kernel-module minus '+p] = dict(estimate=delta, ci95=[delta,delta], paired_differences=[delta]*12, bootstrap_samples=10000, bootstrap_seed=0, resampling_unit='independent paired block')
        results.append(dict(scenario=asdict(scenario), block_steady_ms=values,
          median_steady_ms={p:v[0] for p,v in values.items()}, median_successful_tps={p:1000/v[0] for p,v in values.items()}, paired_differences_ms=comparisons))
    return json.loads(json.dumps(dict(schema='txplane.e07.g3-x5-statistics.v1', status='PASS', mode=mode, scenario_count=len(scenarios), cell_count=len(scenarios)*len(placements)*12, timing_window='submit_transaction + run_next', results=results)))


@lru_cache(maxsize=1)
def mixed_fixture():
    """Complete tool fixture; the missing archival gate deliberately stays open."""
    from e07_g3_r04_admission import REQUIRED_GATES
    config = dict(protocol_version=3)
    scenarios, cells, results = sampling.selected_scenarios(config), [], []
    for scenario in scenarios:
        levels = dict(zip(sampling.PLACEMENTS, (1., 4., 3., 2.)))
        values = {p: [levels[p]] * 12 for p in sampling.positions(config, 0)}
        cold = {p: [v[0] * 10 + b for b in range(12)] for p, v in values.items()}
        contrasts = {}
        for pair in sampling.comparisons(config):
            left, right = pair['left'], pair['right']
            delta = values[left][0] - values[right][0]
            contrasts[left + ' minus ' + right] = dict(estimate=delta, ci95=[delta, delta],
                paired_differences=[delta] * 12, bootstrap_samples=10000, bootstrap_seed=0,
                resampling_unit='independent paired block', method='percentile; interpolated quantiles')
        results.append(dict(scenario=asdict(scenario), block_steady_ms=values,
            median_steady_ms={p: v[0] for p, v in values.items()},
            median_successful_tps={p: 1000 / v[0] for p, v in values.items()},
            block_cold_ms=cold, median_cold_ms={p: v[0] + 5.5 for p, v in cold.items()},
            paired_differences_ms=contrasts,
            non_improvements=[name for name, value in contrasts.items() if value['estimate'] >= 0]))
        cells.extend(dict(scenario=scenario.id, placement=p, block=b, cold_ms=v[b],
                          preparation_ns=500, vector_preparation_ns=200)
                     for p, v in cold.items() for b in range(12))
    gates = {name: 'PASS' for name in REQUIRED_GATES}
    gates['archive-reproduction'] = 'MISSING'
    acceptance = dict(schema='txplane.e07.g3-r04-acceptance.v1', status='INCOMPLETE',
        formal_timing_eligible=False, sampling_eligible=True,
        gates=gates, gaps=['archive-reproduction'])
    return json.loads(json.dumps(dict(schema='txplane.e07.g3-x5-statistics.v3', status='PASS',
        mode='four-positions', comparisons=sampling.comparisons(config),
        scenario_count=len(scenarios), cell_count=len(cells), timing_window='submit_transaction + run_next',
        steady_sample_count=len(cells) * 100, cold_sample_count=len(cells), warmup_sample_count=len(cells) * 2,
        formal_timing_eligible=False, acceptance=acceptance, results=results), sort_keys=True)), cells


class ReportTests(unittest.TestCase):
    def test_registered_capacity_is_visible_and_cannot_claim_tps(self):
        from e07_g3_capacity import POLICY, SCENARIO
        data, _ = mixed_fixture();data=copy.deepcopy(data)
        config=dict(protocol_version=3,mode='four-positions',capacity_policy=POLICY)
        data.update(capacity_policy=POLICY,registered_scenario_count=45,
                    capacity_scenarios=sampling.capacity_rows(config),
                    scenario_count=44,cell_count=2112,steady_sample_count=211200,
                    cold_sample_count=2112,warmup_sample_count=4224)
        data['results']=[row for row in data['results'] if row['scenario']['id']!=SCENARIO]
        report.validate_statistics(data)
        data['capacity_scenarios'][0]['successful_tps']=12.
        with self.assertRaisesRegex(ValueError,'capacity coverage'):
            report.validate_statistics(data)

    def test_builtin_host_uses_paired_blocks_without_mutating_history(self):
        data = fixture()
        r = data['results'][0]
        # Median(left-right) differs from median(left)-median(right).
        left = [1., 10., 11.] * 4
        right = [1., 2., 10.] * 4
        r['block_steady_ms']['kernel-builtin'] = left
        r['block_steady_ms']['host-reference'] = right
        import statistics
        for p, values in r['block_steady_ms'].items():
            r['median_steady_ms'][p] = statistics.median(values)
            r['median_successful_tps'][p] = statistics.median(1000/x for x in values)
        for p in r['block_steady_ms']:
            if p != 'kernel-module':
                r['paired_differences_ms']['kernel-module minus '+p] = sampling.paired_ci(r['block_steady_ms']['kernel-module'], r['block_steady_ms'][p])
        original = copy.deepcopy(data)
        result = report.builtin_host_comparisons(data)
        self.assertEqual(len(result), 27)
        self.assertEqual(result[0]['estimate'], 1.)
        self.assertNotEqual(result[0]['estimate'], statistics.median(left)-statistics.median(right))
        self.assertEqual(data, original)
        self.assertIn('builtin slower', report.verdict(dict(ci95=[1, 2]), 'builtin'))

    def test_v2_rejects_missing_reversed_comparison_and_forged_ci(self):
        data = fixture()
        data['schema'] = 'txplane.e07.g3-x5-statistics.v2'
        data['comparisons'] = sampling.comparisons(dict(protocol_version=2))
        for row in data['results']:
            v = row['block_steady_ms']
            row['paired_differences_ms']['kernel-builtin minus host-reference'] = sampling.paired_ci(v['kernel-builtin'], v['host-reference'])
        report.validate_statistics(data)
        for change in ('missing', 'reverse', 'ci'):
            bad = copy.deepcopy(data)
            if change == 'missing': bad['results'][0]['paired_differences_ms'].pop('kernel-builtin minus host-reference')
            if change == 'reverse': bad['comparisons'][0]['left'] = 'host-reference'
            if change == 'ci': bad['results'][0]['paired_differences_ms']['kernel-builtin minus host-reference']['ci95'] = [-100,100]
            with self.assertRaises(ValueError): report.validate_statistics(bad)

    def test_complete_matrix_required(self):
        data = fixture(); report.validate_statistics(data)
        data['results'].pop()
        with self.assertRaises(ValueError):report.validate_statistics(data)
        with self.assertRaises(ValueError):report.validate_statistics(fixture('unbound-calibration'))
        report.validate_statistics(fixture('unbound-calibration'),'unbound-calibration')

    def test_wrong_pairing_and_tps_rejected(self):
        data = fixture(); data['results'][0]['paired_differences_ms']['kernel-module minus kernel-builtin']['paired_differences'][0] = 7
        with self.assertRaises(ValueError):report.validate_statistics(data)
        data = fixture(); data['results'][0]['median_successful_tps']['kernel-module'] *= 8
        with self.assertRaises(ValueError):report.validate_statistics(data)

    def test_no_raw_cannot_be_presented_as_formal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'statistics.json').write_text(json.dumps(fixture()))
            with self.assertRaises(FileNotFoundError):report.load_formal(p)

    def test_negative_unresolved_and_crossover_language(self):
        self.assertIn('slower',report.verdict(dict(ci95=[1,2])))
        self.assertIn('faster',report.verdict(dict(ci95=[-2,-1])))
        self.assertIn('no statistically',report.verdict(dict(ci95=[-1,1])))
        data=fixture()
        self.assertTrue(all(not n['observed_sign_change_brackets'] for n in report.crossover_notes(data)))
        point=report.axis_results(data,'S')[-1]
        point['paired_differences_ms']['kernel-module minus kernel-builtin']['ci95']=[-2,-1]
        note=next(n for n in report.crossover_notes(data) if n['axis']=='S' and n['comparison'].endswith('kernel-builtin'))
        self.assertEqual(note['observed_sign_change_brackets'],[(4096,8192)])

    def test_three_panels_and_tables_are_explicit_tool_fixtures(self):
        try:import matplotlib
        except ImportError:self.skipTest('render test requires quick-perf-venv matplotlib')
        with tempfile.TemporaryDirectory() as d:
            out=report.render(fixture(),[],Path(d)/'report',dict(tool_fixture=True),fixture('unbound-calibration'),tool_test=True)
            for extension in ('svg','pdf','png'):
                self.assertGreater((out/('synthetic-three-panels.'+extension)).stat().st_size,100)
            text=(out/'report.md').read_text()
            self.assertIn('Tool test data',text)
            self.assertIn('Static',text)
            self.assertIn('Unbound Cost Calibration',text)
            self.assertEqual(len((out/'real-seven-points.csv').read_text().splitlines()),29)
            self.assertEqual(len((out/'paired-differences.csv').read_text().splitlines()),82)
            self.assertTrue(json.loads((out/'report-manifest.json').read_text())['tool_test'])
            self.assertEqual(len((out/'builtin-host-paired.csv').read_text().splitlines()),28)


class MixedReportTests(unittest.TestCase):
    def test_late_closeout_is_reverified_after_raw_and_never_rewrites_statistics(self):
        """Loader wiring fixture; VM/oracle/delivery checks are tested separately."""
        original, _ = mixed_fixture()
        passed = copy.deepcopy(original['acceptance'])
        passed.update(status='PASS', formal_timing_eligible=True, gaps=[],
                      gates={name: 'PASS' for name in passed['gates']})
        for outcome in ('missing', 'passed', 'tampered', 'raw-mismatch'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as d, ExitStack() as stack:
                directory = Path(d)
                stats_path = directory / 'statistics.json'
                stats_path.write_text(json.dumps(original, sort_keys=True))
                plan = dict(config=dict(protocol_version=3), freeze={},
                            runner_sha256=report.sha(Path(sampling.__file__)), roles=sampling.roles(),
                            order=[['kernel-builtin']] * 12)
                (directory / 'plan.json').write_text(json.dumps(plan))
                before = stats_path.read_bytes()
                stack.enter_context(patch.object(report, 'validate_statistics', side_effect=lambda value, mode: value))
                functions = dict(validate_plan_protocol=lambda value: None, freeze=lambda config: {},
                    selected_scenarios=lambda config: [SimpleNamespace(id='fixture')],
                    positions=lambda config, block: ('kernel-builtin',),
                    verify_plan_cell=lambda *args: dict(status='PASS'),
                    finalize_statistics=lambda *args: dict(original, cell_count=0) if outcome == 'raw-mismatch' else original)
                for name, replacement in functions.items():
                    stack.enter_context(patch.object(sampling, name, side_effect=replacement))
                closeout = stack.enter_context(patch.object(sampling, 'load_closeout',
                    side_effect=ValueError('raw inventory changed') if outcome == 'tampered' else None,
                    return_value=(None, None) if outcome == 'missing' else (passed, dict(binding='verified-fixture'))))
                if outcome in ('tampered', 'raw-mismatch'):
                    with self.assertRaises(ValueError):
                        report.load_formal(directory)
                    if outcome == 'raw-mismatch':
                        closeout.assert_not_called()
                else:
                    effective, _, identity = report.load_formal(directory)
                    closeout.assert_called_once()
                    self.assertEqual(effective['formal_timing_eligible'], outcome == 'passed')
                    self.assertEqual(effective['results'], original['results'])
                    self.assertEqual('closeout' in identity, outcome == 'passed')
                    if outcome == 'passed':
                        self.assertFalse(identity['sampling_acceptance']['formal_timing_eligible'])
                self.assertEqual(stats_path.read_bytes(), before)

    def test_mixed_catalog_and_cold_are_mandatory(self):
        data, _ = mixed_fixture()
        report.validate_statistics(data)
        self.assertEqual(data['scenario_count'], 45)
        self.assertEqual([len(report.axis_results(data, axis)) for axis in ('S', 'R', 'N')], [15, 13, 12])
        self.assertEqual(report.axis_results(data, 'S')[-1]['scenario']['s'], 1048576)
        for field in ('block_cold_ms', 'median_cold_ms'):
            bad = copy.deepcopy(data)
            if field == 'block_cold_ms':
                bad['results'][0][field].pop('host-reference')
            else:
                bad['results'][0][field]['host-reference'] = 1.
            with self.subTest(field=field), self.assertRaises(ValueError):
                report.validate_statistics(bad)
        bad = copy.deepcopy(data)
        bad['results'].pop()
        bad['scenario_count'] -= 1
        bad['cell_count'] -= 48
        with self.assertRaises(ValueError):
            report.validate_statistics(bad)
        bad = copy.deepcopy(data)
        bad['results'][0]['non_improvements'] = []
        with self.assertRaises(ValueError):
            report.validate_statistics(bad)

    def test_statistics_pass_cannot_self_promote_to_formal(self):
        data, _ = mixed_fixture()
        for mutate in ('flag', 'gates', 'missing', 'hidden-gap'):
            bad = copy.deepcopy(data)
            if mutate == 'flag':
                bad['formal_timing_eligible'] = True
                bad['acceptance'].update(formal_timing_eligible=True, status='PASS')
            elif mutate == 'gates':
                bad['acceptance']['gates'] = {}
            elif mutate == 'hidden-gap':
                bad['acceptance']['gaps'] = []
            else:
                bad.pop('acceptance')
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                report.validate_statistics(bad)

    def test_incomplete_report_keeps_all_placements_negatives_and_cold(self):
        try:
            import matplotlib
        except ImportError:
            self.skipTest('render test requires matplotlib')
        data, cells = mixed_fixture()
        with tempfile.TemporaryDirectory() as d:
            out = report.render(data, cells, Path(d) / 'report', dict(tool_fixture=True), tool_test=True)
            for extension in ('svg', 'pdf', 'png'):
                self.assertGreater((out / ('mixed-three-panels.' + extension)).stat().st_size, 100)
            manifest = json.loads((out / 'report-manifest.json').read_text())
            self.assertEqual(manifest['schema'], 'txplane.e07.g3-report.v3')
            self.assertFalse(manifest['formal_timing_eligible'])
            self.assertEqual(manifest['acceptance']['status'], 'INCOMPLETE')
            text = (out / 'report.md').read_text()
            for expected in ('Tool test data', 'INCOMPLETE', 'MixedStateScanV2', 'archive-reproduction',
                             'Compare each item with the 95% confidence interval', 'The diagnostic time is not deducted from the official time of this diagram'):
                self.assertIn(expected, text)
            with (out / 'paired-differences.csv').open() as stream:
                pairs = list(csv.DictReader(stream))
            self.assertEqual(len(pairs), 180)
            self.assertEqual(sum(p['role'] == 'primary' for p in pairs), 135)
            self.assertEqual(sum(p['role'] == 'secondary' for p in pairs), 45)
            self.assertTrue(any('slower' in p['interpretation'] for p in pairs))
            self.assertEqual(len((out / 'real-seven-points.csv').read_text().splitlines()), 29)
            self.assertEqual(len((out / 'mixed-38-points.csv').read_text().splitlines()), 153)
            self.assertEqual(len((out / 'cold-and-preparation.csv').read_text().splitlines()), 2161)
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            report.render(data, cells[:-1], Path(d) / 'report', {}, tool_test=True)


if __name__=='__main__':unittest.main()
