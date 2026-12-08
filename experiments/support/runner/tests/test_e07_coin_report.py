"""Generated reports must use the current run's counts and values."""
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_coin_report as report


class MarkdownReportTests(unittest.TestCase):
    def test_run_specific_values_and_timing_boundaries_are_generated(self):
        out = Path(tempfile.mkdtemp(prefix='e07-report-test-'))
        (out / 'sampling.json').write_text(json.dumps(dict(profile='paper', blocks=7)))
        rows = [dict(operation=op, count=1, route=route, steady_samples=700,
                     mean_ns=18000000, median_ns=17000000, p95_ns=19000000,
                     cold_median_ns=25000000, genesis_median_ns=11000000, deploy_median_ns=12000000)
                for op in (0, 1, 2, 3) for route in report.ROUTES]
        api = types.SimpleNamespace(read_json=lambda p: json.loads(p.read_text()))
        report.render_report(api, out, rows, [])
        text = (out / 'experiment-report.md').read_text()
        self.assertIn('median of 7 first transactions across 7 blocks', text)
        self.assertIn('18.000 / 17.000 / 19.000 (700)', text)
        self.assertIn('| split / C | 11.00 | 12.00 | 25.00 |', text)
        self.assertIn('Excludes deployment request encoding and enqueueing', text)
        self.assertIn('Adding the three stage medians does not give the median end-to-end time', text)
        self.assertIn('No frozen build footprint matched', text)
        self.assertNotIn('must not be added again to the service time below', text)

    def test_size_text_distinguishes_module_payload_and_common_files(self):
        footprint = dict(rows=[dict(route='C', kernel_elf_bytes=300, coin_txar_bytes=50,
                                   packaged_guest_artifacts_bytes=350)], module_elf_bytes=40,
                         txar_prefix_bytes=10, common_user_bpa_bytes=70, common_probe_off_host_driver_bytes=80)
        text = report.size_explanation(footprint)
        self.assertIn('Coin module ELF is 40 B', text)
        self.assertIn('300 + (40 + 10) = 350 B', text)
        self.assertIn('excludes the shared USER BPA (70 B)', text)
        footprint['txar_prefix_bytes'] = 11
        with self.assertRaisesRegex(ValueError, 'prefix sizes'):
            report.size_explanation(footprint)


    def test_missing_diagnostics_are_not_reported_as_measured_pass(self):
        out = Path(tempfile.mkdtemp(prefix='e07-report-test-'))
        api = types.SimpleNamespace(read_json=lambda p: json.loads(p.read_text()))
        text = report.call_and_failure_section(api, out, [])
        self.assertIn('| Kernel → Coin FUNCTION module call | 0 | N | 0 |', text)
        self.assertIn('No diagnostic count records were supplied', text)
        self.assertIn('`batch=1` diagnostic transaction', text)
        self.assertIn('does not show a mean or median across transactions', text)
        self.assertIn('sums 8 Coin KCALLs without dividing by 8', text)
        self.assertIn('historical count of 90 does not apply', text)
        self.assertNotIn('comparison: **PASS**', text)

    def test_observed_counter_mismatch_is_visible(self):
        out = Path(tempfile.mkdtemp(prefix='e07-report-test-'))
        (out / 'diagnostic').mkdir()
        records = [dict(operation=2, count=8, route='C', batch=1, status='Committed',
                        coin_kcalls=[dict(returned_calls=8)], function_calls=7, hcall_handlers=[])]
        (out / 'diagnostic/diagnostic-summary.json').write_text(json.dumps(records))
        api = types.SimpleNamespace(read_json=lambda p: json.loads(p.read_text()))
        text = report.call_and_failure_section(api, out, [])
        self.assertIn('| split | 8 | C | 8 | 7 | 0 | FAIL |', text)
        self.assertIn('1 / 18', text)
        self.assertIn('incomplete', text)

    def test_resource_and_unknown_failures_and_rollback_are_distinct(self):
        out = Path(tempfile.mkdtemp(prefix='e07-report-test-'))
        api = types.SimpleNamespace(read_json=lambda p: json.loads(p.read_text()))
        runs = []
        for route, code, rollback in [('A', 0x434f1003, True), ('C', 123, False)]:
            runs.append((dict(operation=2, count=64, route=route), dict(transactions=[dict(
                rollback_equal=rollback, receipt=dict(status='Rejected', failure=dict(error_code=code)))])))
        text = report.call_and_failure_section(api, out, runs)
        self.assertIn('Coin resource exhaustion (0x434f1003) | 1 / 1', text)
        self.assertIn('Unrecognized failure: Rejected, code=123 | 0 / 1', text)
        self.assertIn('recorded **2 rejected transactions**', text)
        self.assertIn('Business snapshot rollback count (true): **1**', text)



class PairedMeanTests(unittest.TestCase):
    def samples(self):
        return [dict(operation=1,count=1,route=route,block=b,role='measure',status='Committed',service_ns=v)
                for b in range(10) for route,values in [('A',[10,10]),('C',[10,30+(2000 if b==9 else 0)])] for v in values]

    def test_mean_uses_all_blocks_and_bootstraps_blocks(self):
        from e07_coin import paired_mean_deltas
        samples=self.samples()
        samples += [dict(operation=1,count=1,route='C',block=0,role=role,status=status,service_ns=10**12)
                    for role,status in [('warmup','Committed'),('measure','Rejected')]]
        result=paired_mean_deltas(samples)
        self.assertEqual(len(result),1)
        row=result[0]
        self.assertEqual(row['mean_delta_ns'],110)  # median of these differences would be 10
        self.assertEqual(row['samples_per_block'],2)
        self.assertEqual(row['blocks'],[10]*9+[1010])
        self.assertEqual(row['ci95_ns'],[10,310])
        self.assertEqual(result,paired_mean_deltas(samples))

    def test_unequal_or_incomplete_blocks_cannot_claim_full_pairing(self):
        from e07_coin import paired_mean_deltas
        samples=self.samples();samples.append(dict(samples[2]))
        with self.assertRaises(ValueError):paired_mean_deltas(samples)
        self.assertEqual(paired_mean_deltas(self.samples()[:-4]),[])

if __name__ == '__main__':
    unittest.main()
