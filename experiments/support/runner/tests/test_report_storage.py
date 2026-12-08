"""Storage equivalence and integrity only; invented vectors are not measurements."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import read, write_new, encoded, sha


class ReportStorageTests(unittest.TestCase):
    def api(self):
        import report_storage
        return report_storage

    def test_logical_hash_matches_canonical_json_for_nested_values(self):
        api = self.api()
        for value in ({'z': [None, -0.0, {'a': 'Receipts', 'b': 1.2}]}, [], {}, [1, {'b': None}], None):
            expected = sha(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                      allow_nan=False, separators=(',', ':')).encode())
            self.assertEqual(api.logical_sha(value), expected)

    def test_reference_rejects_symlinks_and_cycles(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_new(root / 'detail.json', [1])
            (root / 'link.json').symlink_to(root / 'detail.json')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                api.write_record(root / 'chart.json', {'detail': [1]}, {'detail': 'link.json'})
            write_new(root / 'chart.json', {'schema': api.SCHEMA, 'inline': {},
                      'references': {'self': {'file': 'chart.json', 'sha256': '0'*64}}, 'logical_sha256': '0'*64})
            with self.assertRaisesRegex(ValueError, 'cyclic'): api.read_record(root / 'chart.json')

    def test_reference_roundtrip_saves_bytes_and_preserves_nulls_and_failures(self):
        api = self.api()
        detail = {'rows': [{'residual': None, 'status': 'Rejected', 'data': 'abcd' * 1000}]}
        chart = {'science_pass': False, 'cost': detail, 'pairs': [1, 2]}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_new(out / 'cost.json', detail)
            api.write_record(out / 'chart.json', chart, {'cost': 'cost.json'})
            self.assertEqual(api.read_record(out / 'chart.json'), chart)
            self.assertLess((out / 'chart.json').stat().st_size, len(encoded(chart)) / 2)
            self.assertEqual(read(out / 'cost.json'), detail)
            self.assertNotIn('data', (out / 'chart.json').read_text())

    def test_nested_references_and_legacy_are_both_readable(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_new(out / 'fine.json', [1, None, 3])
            cost = {'fine': [1, None, 3], 'residual': -1}
            api.write_record(out / 'cost.json', cost, {'fine': 'fine.json'})
            api.write_record(out / 'chart.json', {'cost': cost}, {'cost': 'cost.json'})
            self.assertEqual(api.read_record(out / 'chart.json'), {'cost': cost})
            self.assertEqual(api.read_record(out / 'fine.json'), [1, None, 3])

    def test_missing_or_different_source_is_never_referenced(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with self.assertRaises((FileNotFoundError, ValueError)):
                api.write_record(out / 'chart.json', {'cost': [1]}, {'cost': 'missing.json'})
            write_new(out / 'cost.json', [2])
            with self.assertRaisesRegex(ValueError, 'differs'):
                api.write_record(out / 'chart.json', {'cost': [1]}, {'cost': 'cost.json'})
            self.assertFalse((out / 'chart.json').exists())

    def test_tampered_reference_inline_and_unsafe_path_are_rejected(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_new(out / 'cost.json', [1])
            api.write_record(out / 'chart.json', {'cost': [1], 'science_pass': False}, {'cost': 'cost.json'})
            envelope = read(out / 'chart.json')
            for mutate in (
                lambda x: x['references']['cost'].update(sha256='0' * 64),
                lambda x: x['references']['cost'].update(file='../cost.json'),
                lambda x: x['inline'].update(science_pass=True),
                lambda x: x['inline'].update(cost=[1]),
            ):
                altered = deepcopy(envelope); mutate(altered)
                (out / 'chart.json').write_bytes(encoded(altered))
                with self.assertRaises(ValueError): api.read_record(out / 'chart.json')
            (out / 'chart.json').write_bytes(encoded(envelope))
            (out / 'cost.json').write_bytes(encoded([2]))
            with self.assertRaisesRegex(ValueError, 'checksum'): api.read_record(out / 'chart.json')

    def test_real_e06_render_is_equivalent_and_does_not_rewrite_legacy(self):
        api = self.api()
        from test_e06_cost import samples, stages, analyze, CONFIG, POLICY, BASELINES
        from stage_plot import render
        values = samples(7)
        chart = stages(values)
        chart['e06_cost'] = analyze(values, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        fine = [{'cell_id': 'invented', 'guest': [], 'host_path': {'cases': []},
                 'counts': [1] * 2000, 'status': 'DIAGNOSTIC_ONLY'}]
        chart['e06_fine_diagnostics'] = fine
        chart['e06_cost']['fine_diagnostics'] = fine
        with tempfile.TemporaryDirectory() as tmp:
            legacy, compact = Path(tmp) / 'legacy', Path(tmp) / 'compact'
            render(legacy, chart)
            render(compact, chart, compact=True)
            self.assertEqual(read(legacy / 'chart-data.json'), chart)
            self.assertEqual(api.read_record(compact / 'chart-data.json'), chart)
            self.assertEqual(api.read_record(compact / 'e06-cost.json'), chart['e06_cost'])
            for name in read(compact / 'checksums.json'):
                self.assertEqual(sha((compact / name).read_bytes()), read(compact / 'checksums.json')[name])
                if name not in ('chart-data.json', 'e06-cost.json'):
                    self.assertEqual((legacy / name).read_bytes(), (compact / name).read_bytes(), name)
            self.assertLess(sum(p.stat().st_size for p in compact.iterdir()),
                            sum(p.stat().st_size for p in legacy.iterdir()))


if __name__ == '__main__':
    unittest.main()
