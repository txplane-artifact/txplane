import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g3_attribution import summarize_meter, validate_ranges, symbol_ranges, summarize_stages, summarize_counters


class AttributionTests(unittest.TestCase):
    def ranges(self):
        return [dict(mode=1, view=None, start=100, end=120, stage='material', symbol='project', image_sha256='a'*64),
                dict(mode=2, view=None, start=100, end=120, stage='rule', symbol='guard', image_sha256='b'*64)]

    def meter(self):
        return dict(transaction=1, hcalls=[[0x85000703, 1048, 0, True]],
                    g3_host_phases=[[0x85000703, 1048, [2, 3, 5, 7]]],
                    g3_pc_counts=[[1, 0, 100, 4], [2, 0, 100, 8], [0, 2, 100, 3], [1, 0, 120, 1]])

    def test_disjoint_slices_and_pc_ownership(self):
        result = summarize_meter(self.meter(), self.ranges())
        self.assertEqual(result['host_handler_inclusive_ns'], 17)
        self.assertEqual(sum(result['host_exclusive_ns'].values()), 17)
        self.assertEqual(result['charged_attempts'], 16)
        self.assertEqual(result['charged_attempts_by_stage'], dict(material=4, rule=8, unattributed=4))
        self.assertEqual(sum(result['charged_attempts_by_mode'].values()), 16)

    def test_overlapping_wildcard_and_specific_view_rejected(self):
        ranges = self.ranges()
        ranges.append(dict(ranges[0], view=3, start=110, end=130))
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            validate_ranges(ranges)

    def test_equal_addresses_in_separate_views_are_allowed(self):
        ranges = [dict(self.ranges()[0], view=1), dict(self.ranges()[0], view=2)]
        validate_ranges(ranges)

    def test_missing_or_duplicate_host_phase_rejected(self):
        for phases in ([], self.meter()['g3_host_phases'] * 2):
            meter = dict(self.meter(), g3_host_phases=phases)
            with self.assertRaisesRegex(ValueError, 'missing or duplicate'):
                summarize_meter(meter, [])

    def test_negative_phase_and_duplicate_pc_rejected(self):
        meter = self.meter()
        meter['g3_host_phases'][0][2][0] = -1
        with self.assertRaisesRegex(ValueError, 'invalid Host'):
            summarize_meter(meter, [])
        meter = self.meter()
        meter['g3_pc_counts'] *= 2
        with self.assertRaisesRegex(ValueError, 'duplicate PC'):
            summarize_meter(meter, [])

    def test_symbol_ranges_use_sizes_and_skip_data(self):
        rows = symbol_ranges('00000064 00000010 t project\n00000064 00000010 T alias\n00000080 00000008 d data\n', 'a'*64)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['end'], 116)
        self.assertEqual(rows[0]['symbol'], 'project | alias')
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            symbol_ranges('00000064 00000010 t project\n00000064 00000010 T alias\n', 'a'*64, rules=[('project', 'material')])

    def test_stage_partition_preserves_residual_and_absent_values(self):
        c=dict(first_ns=0,last_ns=50,exclusive_ns={'3':20,'5':20,'0':10},entries={'3':1,'5':1},stack=[],errors=[],marker_count=4)
        r=summarize_stages([{'g3_stages':c}],100)
        self.assertEqual(r['unattributed_ns'],60)
        self.assertIsNone(r['exclusive_ns']['sdk_access_decode'])
        self.assertEqual(sum(x for x in r['exclusive_ns'].values() if x is not None)+r['unattributed_ns'],100)

    def test_stage_overcoverage_and_unclosed_fail_explicitly(self):
        c=dict(first_ns=0,last_ns=50,exclusive_ns={'3':50},entries={'3':1},stack=[],errors=[],marker_count=2)
        with self.assertRaisesRegex(ValueError,'exceed'):
            summarize_stages([{'g3_stages':c}],49)
        c['stack']=[3]
        self.assertEqual(summarize_stages([{'g3_stages':c}],100)['status'],'invalid')
        self.assertEqual(summarize_stages([{}],100)['status'],'unavailable')

    def test_actual_counter_zero_differs_from_unobserved(self):
        c=dict(counters={'2':0,'3':160},counter_samples={'2':1,'3':2},counter_marker_count=3,errors=[])
        r=summarize_counters([{'g3_stages':c}])
        self.assertEqual(r['values']['derived_fact_rows'],0)
        self.assertEqual(r['values']['derived_fact_bytes'],160)
        self.assertIsNone(r['values']['descriptor_write_bytes'])
        c['counter_marker_count']=2
        with self.assertRaisesRegex(ValueError,'mismatch'):summarize_counters([{'g3_stages':c}])

    def test_unknown_pc_is_retained(self):
        result = summarize_meter(self.meter(), [])
        self.assertEqual(result['charged_attempts_by_stage'], dict(unattributed=16))


if __name__ == '__main__':
    unittest.main()
