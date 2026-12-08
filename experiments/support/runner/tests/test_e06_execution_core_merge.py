"""ExecutionCore migration keeps real source binding and exclusive commit costs."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_completeness import REGISTRY_SCHEMA, RUNNER_SOURCE, validate_deployment
from stage_stats import validate_stages
from t6_scan import encoded, sha
from test_e06_completeness import deployment
from test_e06_cost import clocked


class ExecutionCoreMergeTests(unittest.TestCase):
    def core_evidence(self):
        sequence, binding = deployment()
        binding['source_files'][RUNNER_SOURCE] = 'e' * 64
        binding['build']['source_files_sha256'] = sha(encoded(binding['source_files']))
        sequence['e06_path_registry'].update(
            schema=REGISTRY_SCHEMA, runner_source_sha256='e' * 64,
            source_files_sha256=binding['build']['source_files_sha256'])
        self.rebind_request(sequence, binding)
        return sequence, binding

    @staticmethod
    def rebind_request(sequence, binding):
        request = deepcopy(next(iter(binding['requests'].values())))
        request['e06_path_registry'] = deepcopy(sequence['e06_path_registry'])
        sequence['request_sha256'] = sha(encoded(request))
        binding['requests'] = {sequence['request_sha256']: request}

    def test_new_core_and_legacy_runner_evidence_bind_their_own_sources(self):
        for sequence, binding in (deployment(), self.core_evidence()):
            result = validate_deployment(sequence, binding=binding)
            self.assertIsNotNone(result)
            self.assertEqual(result['transactions'][0]['status'], 'FULL')

    def test_new_registry_cannot_claim_wrapper_hash_as_executed_deployment(self):
        sequence, binding = self.core_evidence()
        sequence['e06_path_registry']['runner_source_sha256'] = 'a' * 64
        self.rebind_request(sequence, binding)
        with self.assertRaisesRegex(ValueError, 'frozen build/source inventory'):
            validate_deployment(sequence, binding=binding)

    def test_split_prepare_and_real_commit_reconcile_without_double_counting(self):
        for prepare, commit in (
            ('chain.fee_prepare', 'chain.fee_ledger_commit'),
            ('chain.rejected_fee_commit', 'chain.rejected_ledger_commit'),
        ):
            with self.subTest(commit=commit):
                sequence = clocked('split-commit')
                sequence['transactions'][0]['receipt']['native_instructions'] = 0
                record = sequence['host_stages']['transactions'][0]
                record['spans'] = [dict(span_id=i, parent_span_id=p, name=n,
                    start_ns=a, end_ns=b) for i, (p, n, a, b) in enumerate([
                    (None, 'chain.transaction', 0, 100), (0, prepare, 10, 30),
                    (0, commit, 40, 90)])]
                costs, = validate_stages(sequence)
                self.assertEqual(costs[prepare], 20)
                self.assertEqual(costs[commit], 50)
                self.assertEqual(costs['chain.transaction'], 30)
                self.assertEqual(sum(costs.values()), 100)
                record['spans'][2]['start_ns'] = 20
                with self.assertRaisesRegex(ValueError, 'overlapping'):
                    validate_stages(sequence)


if __name__ == '__main__':
    unittest.main()
