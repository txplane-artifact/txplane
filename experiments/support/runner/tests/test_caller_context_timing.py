from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_symbol_timing import hotspots
from stage_stats import validate_stages
from test_execution_symbol_timing import detailed, timing, protocol_detailed
from execution_protocol import validate_common
from t6_scan import encoded, sha


def caller_detailed():
    value = detailed()
    for profile in (value['configuration'], value['execution_request']['configuration']):
        profile['e06_execution_partition']['caller_context'] = 'verified-calls-v1'
    table = value['execution_symbol_timing']
    table.update(schema='txplane.execution-symbol-map.v2', caller_context='verified-calls-v1',
                 caller_context_helper_ids=[0])
    table['symbols'][0]['symbol'] = 'memcpy'
    timing(value)['schema'] = 'txplane.execution-symbol-timing.v2'
    timing(value)['rows'][-1]['symbol_id'] = 0
    return value


class CallerContextTimingTests(unittest.TestCase):
    def test_verified_helper_can_have_distinct_contexts_without_double_counting(self):
        value = caller_detailed()
        costs, = validate_stages(value)
        self.assertEqual(costs['kernel.auth'], 10)
        self.assertEqual(costs['kernel.unclassified'], 5)
        self.assertEqual(sum(costs.values()), 100)
        rows = [row for row in hotspots(value)['rows'] if row['symbol_id'] == 0]
        self.assertEqual({row['name'] for row in rows}, {'kernel.auth', 'kernel.unclassified'})
        self.assertEqual(sum(row['exclusive_ns'] for row in rows), 11)

    def test_bad_context_metadata_and_duplicate_tuples_are_rejected(self):
        changes = [
            lambda v: v['execution_symbol_timing'].update(caller_context_helper_ids=[0, 0]),
            lambda v: v['execution_symbol_timing'].update(caller_context_helper_ids=[1]),
            lambda v: v['execution_symbol_timing'].update(caller_context_helper_ids=[]),
            lambda v: v['execution_symbol_timing']['symbols'][0].update(symbol='memcpy_unreviewed'),
            lambda v: v['execution_symbol_timing'].update(caller_context='guess-from-ra'),
            lambda v: timing(v).update(schema='txplane.execution-symbol-timing.v1'),
            lambda v: timing(v)['rows'][-1].update(symbol_id=1),
            lambda v: timing(v)['rows'].append(deepcopy(timing(v)['rows'][1])),
        ]
        for change in changes:
            with self.subTest(change=change):
                value = caller_detailed()
                change(value)
                with self.assertRaises(ValueError):
                    validate_stages(value)

    def test_wire_protocol_allows_explicit_caller_context_only_for_timing(self):
        value, request = protocol_detailed()
        for profile in (request['execution']['configuration'], value['configuration'], value['execution_request']['configuration']):
            profile['e06_execution_partition']['caller_context'] = 'verified-calls-v1'
        value['execution_symbol_timing'] = caller_detailed()['execution_symbol_timing']
        for record in value['host_stages']['transactions']:
            record['execution_partitions'][0]['symbol_timing']['schema'] = 'txplane.execution-symbol-timing.v2'
        value['request_sha256'] = sha(encoded(request))
        validate_common(value, request=request)
        for profile in (request['execution']['configuration'], value['configuration'], value['execution_request']['configuration']):
            profile['e06_execution_partition']['caller_context'] = 'guess-from-ra'
        value['request_sha256'] = sha(encoded(request))
        with self.assertRaises(ValueError):
            validate_common(value, request=request)


if __name__ == '__main__':
    unittest.main()
