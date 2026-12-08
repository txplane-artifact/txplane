import csv
import tempfile
import unittest
from pathlib import Path

from e07_g4_catalog import COMPARISONS, PLACEMENTS, registration
from e07_g4_report import tables, csv_file, population_description


class PublicationTables(unittest.TestCase):
    def test_report_population_follows_the_recorded_revision(self):
        for revision, count in ((1,100), (2,20)):
            with self.subTest(revision=revision):
                description = population_description(registration('paper', revision))
                self.assertIn('10 independent rotated paired blocks', description)
                self.assertIn(f'1 cold transaction, 2 warmups and {count} steady-state transactions', description)

    def fixture(self):
        return dict(coin=[dict(point=dict(id='coin-unit', family='coin', N=8, operation='split'),
            classification='Committed', median_ns={p: 2500000 for p in PLACEMENTS},
            successful_service_tx_per_s={p: 400 for p in PLACEMENTS},
            comparisons={a+' minus '+b: dict(estimate=-500000, ci95=[-750000,-125000],
                independent_blocks=10, bootstrap_samples=10000) for a,b in COMPARISONS})],
            synthetic_function=[dict(point=dict(id='capacity-unit', family='synthetic-function',
                S=1024, R=1, N=64), classification='CAPACITY_REJECTION',
                successful_service_tx_per_s=None, comparisons=None)])

    def test_units_and_three_fixed_comparisons(self):
        rows, contrasts = tables(self.fixture())
        self.assertEqual(len(rows),6)
        self.assertEqual([r['placement'] for r in rows[:3]],list(PLACEMENTS))
        self.assertTrue(all(r['median_block_latency_ms']==2.5 and r['successful_service_tx_per_s']==400
                            for r in rows[:3]))
        self.assertEqual([r['comparison'] for r in contrasts[:3]], [a+' minus '+b for a,b in COMPARISONS])
        for row in contrasts[:3]:
            self.assertEqual([row[k] for k in ('median_paired_delta_ms','ci95_low_ms','ci95_high_ms')],
                             [-0.5,-0.75,-0.125])
            self.assertEqual((row['blocks'],row['bootstrap_samples']),(10,10000))

    def test_capacity_is_blank_without_invented_estimates(self):
        rows, contrasts = tables(self.fixture())
        self.assertTrue(all(r['median_paired_delta_ms'] is None and r['blocks'] is None
                            for r in contrasts[3:]))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'table.csv';csv_file(path,rows,tuple(rows[0]))
            with path.open(newline='') as stream: actual=list(csv.DictReader(stream))
        self.assertEqual(len(actual),6)
        for row in actual[3:]:
            self.assertEqual(row['median_block_latency_ms'],'')
            self.assertEqual(row['successful_service_tx_per_s'],'')
            self.assertEqual(row['N'],'64')

    def test_unknown_status_is_not_a_success(self):
        data=self.fixture();data['coin'][0]['classification']='FAILED'
        with self.assertRaises(ValueError):tables(data)
