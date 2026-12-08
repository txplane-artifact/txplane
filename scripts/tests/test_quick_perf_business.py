"""Verify full transaction windows, reject missing and failed inputs, and recompute both backends from raw evidence. Run: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf_business."""
from pathlib import Path
import tempfile
import unittest

import script_test_paths

from test_quick_perf import load_survey, sequence


def business_sequence():
    value = sequence()
    value['workload_id'] = 'business'
    for row in value['transactions'][1:]:
        row.update(transaction_start_ns=row['service_start_ns'] - 500_000,
                   transaction_end_ns=row['service_end_ns'], fee_settlement={'fee_amount': 30})
        row['receipt'].update(changed_objects=[97], created_objects=[], deleted_objects=[], events=[])
    return value


def coin_sequence():
    value = business_sequence()
    value.update(cell_id='business-coin-pay-change', business_model='native-coin-v2')
    for index, row in enumerate(value['transactions'][1:]):
        row.update(business_effect_ids=[6, 90091 + index], system_effect_ids=[3],
                   coin_payment=120, coin_change=10000 - (index + 1) * 120,
                   fee_pool_before=index * 30, fee_pool_after=(index + 1) * 30)
    return value


class BusinessTimingTest(unittest.TestCase):
    def setUp(self):
        self.quick = load_survey()

    def test_existing_panel_keeps_original_ids_and_four_business_cases_are_added(self):
        cases = self.quick.cases()
        self.assertEqual(len(cases), 26)
        self.assertEqual(len({c['id'] for c in cases}), 26)
        self.assertEqual(cases[19]['id'], 'market-swap-series-8')
        self.assertEqual([c['id'] for c in cases[20:24]], [
            'business-coin-transfer-1', 'business-coin-transfer-3',
            'business-coin-pay-change', 'business-coin-merge-pay'])

    def test_native_coin_observations_are_kept_separate_from_receipt_effects(self):
        result = self.quick.sequence_statistics(coin_sequence())
        self.assertEqual(result['warm_business_effects'], 2)
        self.assertEqual(result['warm_system_effects'], 1)
        self.assertEqual(result['warm_coin_payment'], 120)
        self.assertEqual(result['warm_coin_change'], 9280)
        self.assertEqual(result['warm_fee_pool_delta'], 30)
        self.assertEqual(result['warm_effects'], 1)
        for key in ('business_model',):
            value = coin_sequence()
            value.pop(key)
            with self.assertRaises(ValueError):
                self.quick.sequence_statistics(value)
        for key in ('business_effect_ids', 'system_effect_ids', 'coin_payment', 'coin_change',
                    'fee_pool_before', 'fee_pool_after'):
            value = coin_sequence()
            value['transactions'][4].pop(key)
            with self.assertRaises(KeyError):
                self.quick.sequence_statistics(value)

    def test_outer_clock_does_not_change_legacy_service_statistics(self):
        result = self.quick.sequence_statistics(business_sequence())
        legacy = self.quick.sequence_statistics(sequence())
        self.assertEqual({key: result[key] for key in legacy}, legacy)
        self.assertEqual(result['cold_transaction_ms'], 100.5)
        self.assertEqual(result['warm_transaction_ms'], 5.5)
        self.assertEqual(result['warm_prepare_ms'], .5)
        self.assertAlmostEqual(result['warm_transaction_tps'], 5e9 / 29_500_000)
        self.assertEqual((result['warm_fee'], result['warm_effects'], result['warm_events']), (30, 1, 0))

    def test_outer_clock_missing_inverted_or_overlapping_is_not_accepted(self):
        for mutate in (
            lambda row: row.pop('transaction_start_ns'),
            lambda row: row.update(transaction_start_ns=row['service_start_ns'] + 1),
            lambda row: row.update(transaction_end_ns=row['service_end_ns'] - 1),
            lambda row: row.update(transaction_start_ns=0),
            lambda row: row.update(transaction_start_ns=True),
        ):
            value = business_sequence()
            mutate(value['transactions'][4])
            with self.assertRaises((ValueError, KeyError)):
                self.quick.sequence_statistics(value)

    def test_rejected_call_never_counts_as_successful_whole_transaction(self):
        value = business_sequence()
        value['transactions'][4]['receipt']['status'] = 'Rejected'
        with self.assertRaises(ValueError):
            self.quick.sequence_statistics(value)

    def test_missing_repeat_clears_all_business_metrics(self):
        case = next(c for c in self.quick.cases() if c['id'] == 'business-coin-merge-pay')
        sample = {'repetition': 0, **self.quick.sequence_statistics(business_sequence())}
        row = self.quick.summarize_case(case, [sample], ['timeout'], 2)
        self.assertEqual(row['status'], 'FAILED')
        for key in (*self.quick.BUSINESS_METRICS, *self.quick.COIN_METRICS):
            self.assertIsNone(row[key])

    def test_csv_preserves_whole_transaction_values_and_legacy_blanks(self):
        case = next(c for c in self.quick.cases() if c['id'] == 'business-coin-merge-pay')
        sample = {'repetition': 0, **self.quick.sequence_statistics(coin_sequence())}
        row = self.quick.summarize_case(case, [sample], [], 1)
        with tempfile.TemporaryDirectory() as folder:
            self.quick.write_tables(Path(folder), {'cases': [row]}, [], [sample])
            import csv
            with (Path(folder) / 'summary.csv').open() as stream:
                record = next(csv.DictReader(stream))
            self.assertEqual(float(record['warm_transaction_ms']), 5.5)
            self.assertEqual(float(record['warm_prepare_ms']), .5)
            self.assertEqual(float(record['warm_coin_payment']), 120)
            self.assertEqual(float(record['warm_fee_pool_delta']), 30)
            self.assertEqual(record['business_model'], 'native-coin-v2')

    def test_comparison_exports_extra_metrics_only_for_business(self):
        from performance.quick_perf_compare import metrics_for, write_comparison, difference
        self.assertEqual(len(metrics_for({'batch': 'sensitive'})), 3)
        metrics = metrics_for({'batch': 'business'})
        self.assertEqual(len(metrics), 6)
        comparison = {'errors': [], 'cases': [{'id': 'business-counter-read', 'errors': [],
            'status': 'PASS', 'metrics': {key: difference(100, 110) for key in metrics}}]}
        with tempfile.TemporaryDirectory() as folder:
            write_comparison(Path(folder), comparison, {})
            text = (Path(folder) / 'summary.md').read_text()
            self.assertIn('Warm full transaction TPS', text)
            self.assertIn('+10.00%', text)
            self.assertIn('Code changes require a separate before/after comparison', text)
            self.assertIn('warm_transaction_tps_software', (Path(folder) / 'comparison.csv').read_text())


if __name__ == '__main__':
    unittest.main()
