"""Synthetic path evidence, never performance measurements."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_e06_completeness import deployment


class MechanismProofTests(unittest.TestCase):
    def evidence(self):
        trace, tb = deployment(probe='trace')
        count, cb = deployment(probe='count')
        sources = tb['source_files']
        from e06_mechanisms import SOURCES
        from t6_scan import encoded, sha
        for name in SOURCES:
            sources.setdefault(name, 'a' * 64)
        build = deepcopy(tb['build']); build['source_files_sha256'] = sha(encoded(sources))
        build['files'] = {'kernel-symbols.elf': 'e' * 64}
        bindings = []
        for seq, binding in ((count, cb), (trace, tb)):
            binding.update(build=deepcopy(build), source_files=deepcopy(sources))
            seq['e06_path_registry']['source_files_sha256'] = build['source_files_sha256']
            request = next(iter(binding['requests'].values()))
            request['e06_path_registry'] = deepcopy(seq['e06_path_registry'])
            seq['request_sha256'] = sha(encoded(request))
            binding['requests'] = {seq['request_sha256']: request}
            bindings.append(binding)
        return [dict(probe='count', sequence=count), dict(probe='trace', sequence=trace)], bindings

    def analyze(self, samples, bindings):
        from e06_mechanisms import analyze
        return analyze(samples, bindings=bindings)

    def invoke_evidence(self):
        from t6_scan import encoded, sha
        samples, bindings = self.evidence()
        for item, binding in zip(samples, bindings):
            seq = item['sequence']; tx = seq['transactions'][0]
            tx.update(role='measure', lifecycle_phase='first-invoke')
            tx['receipt']['native_instructions'] = 9
            record = seq['host_stages']['transactions'][0]
            record.pop('path_observation')
            for key in ('e06_path_registry', 'e06_deployment_input'): seq.pop(key)
            seq['configuration'].pop('e06_path_proof')
            names = ['chain.transaction', 'chain.vm_execute', 'vm.run_to_exit', 'chain.vm_cleanup']
            if item['probe'] == 'trace':
                seq['configuration']['e06_execution_partition'] = {
                    'kernel_symbols': {'path': '/test/kernel.elf', 'sha256': 'e' * 64}}
                record['spans'] = [dict(span_id=i, parent_span_id=p, name=n, start_ns=a, end_ns=b)
                    for i, (p,n,a,b) in enumerate([(None,names[0],0,100), (0,names[1],0,100),
                        (1,names[2],0,100), (0,names[3],100,100)])]
                record['execution_partitions'] = [{'schema': 'txplane.execution-partition.v1',
                    'parent_span_id': 2, 'start_ns': 0, 'end_ns': 100, 'complete': True, 'error': None,
                    'rows': [{'name': 'guest.execute', 'exclusive_ns': 50, 'segments': 1},
                             {'name': 'kernel.auth', 'exclusive_ns': 50, 'segments': 1}]}]
            else:
                record['counts'] = [{'name': name, 'count': 1} for name in names]
            seq['execution_request']['configuration'] = deepcopy(seq['configuration'])
            request = next(iter(binding['requests'].values()))
            for key in ('e06_path_registry', 'e06_deployment_input'): request.pop(key)
            request['execution'] = deepcopy(seq['execution_request'])
            seq['request_sha256'] = sha(encoded(request)); binding['requests'] = {seq['request_sha256']:request}
        return samples, bindings

    def test_closed_source_bound_observed_path_has_a_real_full_route(self):
        samples, bindings = self.invoke_evidence()
        result = self.analyze(samples, bindings)
        self.assertEqual(result['status'], 'FULL')
        self.assertTrue(result['all_mechanisms_complete'])
        self.assertEqual(result['scope'], 'observed-source-bound-service-paths')

    def test_unclassified_even_zero_time_and_missing_partition_remain_partial(self):
        for change in ('unknown', 'missing'):
            samples, bindings = self.invoke_evidence()
            record = samples[1]['sequence']['host_stages']['transactions'][0]
            if change == 'missing': record.pop('execution_partitions')
            else: record['execution_partitions'][0]['rows'].append(
                {'name': 'kernel.unclassified', 'exclusive_ns': 0, 'segments': 1})
            with self.subTest(change=change):
                self.assertEqual(self.analyze(samples, bindings)['status'], 'PARTIAL')

    def test_terminal_failure_marker_is_an_independent_counted_event(self):
        samples, bindings = self.invoke_evidence()
        for item in samples:
            item['sequence']['transactions'][0]['receipt']['raw_status'] = 'Rejected(OutOfGas)'
        samples[0]['sequence']['host_stages']['transactions'][0]['counts'].append(
            {'name': 'ledger.interpreter_out_of_gas', 'count': 1})
        samples[1]['sequence']['host_stages']['transactions'][0]['failure_boundary'] = {
            'source': 'ledger.interpreter_out_of_gas', 'at_ns': 99}
        self.assertTrue(self.analyze(samples, bindings)['transactions'][0]['host_count_match'])

    def test_deployment_proof_is_scoped_and_does_not_invent_invoke_coverage(self):
        samples, bindings = self.evidence()
        report = self.analyze(samples, bindings)
        self.assertEqual(report['status'], 'PARTIAL')
        self.assertEqual(report['transactions'][0]['host_count_match'], True)
        self.assertEqual(report['transactions'][0]['deployment'], 'FULL')
        self.assertFalse(report['all_mechanisms_complete'])
        self.assertIn('NO_INVOKE_EVIDENCE', report['blockers'])

    def test_missing_count_pair_is_not_timed_completeness(self):
        samples, bindings = self.evidence()
        report = self.analyze(samples[1:], bindings[1:])
        self.assertFalse(report['all_mechanisms_complete'])
        self.assertIn('MISSING_COUNT_PAIR', report['transactions'][0]['issues'])

    def test_different_count_paths_cannot_pass(self):
        samples, bindings = self.evidence()
        samples[0]['sequence']['host_stages']['transactions'][0]['counts'][2]['count'] += 1
        report = self.analyze(samples, bindings)
        self.assertFalse(report['transactions'][0]['host_count_match'])
        self.assertIn('HOST_PATH_COUNTS_DIFFER', report['transactions'][0]['issues'])

    def test_external_source_or_request_drift_fails(self):
        for field in ('source_files', 'requests'):
            samples, bindings = self.evidence(); bindings[1][field] = {}
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.analyze(samples, bindings)

    def test_missing_or_extra_input_binding_is_rejected(self):
        samples, bindings = self.evidence()
        with self.assertRaises(ValueError): self.analyze(samples, bindings[:1])

    def reports(self):
        from e06_cost import analyze, CONFIG, POLICY, BASELINES
        from t6_scan import read
        samples, bindings = self.invoke_evidence()
        plan = {'cells': [{'id': samples[0]['sequence']['cell_id'], 'mechanism_proof': 'observed-paths-v1'}]}
        reports = []
        for sample, binding in zip(samples, bindings):
            off = deepcopy(sample['sequence']); off['process_instance_id'] = 'off-' + sample['probe']
            comparison = 'probe-' + sample['probe']
            costs = analyze([{'probe': 'off', 'sequence': off}, sample], read(CONFIG / POLICY),
                read(CONFIG / BASELINES), comparison=comparison, plan=plan, proof_binding=binding)
            reports.append({'comparison': comparison, 'plan_sha256': 'same-plan', 'costs': costs})
        return reports

    def test_cost_to_acceptance_join_proves_only_matching_frozen_paths(self):
        from e06_mechanisms import apply_coverage
        reports = self.reports()
        costs = {'checks': {'all_required_mechanisms_fully_attributed': False}}
        apply_coverage(costs, reports)
        self.assertTrue(costs['checks']['all_required_mechanisms_fully_attributed'])
        self.assertTrue(all(r['status'] == 'FULL' for r in costs['coverage_by_cell_arm']))
        self.assertTrue(all(r['scope'] == 'observed-source-bound-service-paths' for r in costs['coverage_by_cell_arm']))
        proof, = costs['mechanism_completeness']
        # Formal reduction must not expand millions of identical per-tx maps.
        self.assertNotIn('transactions', proof)
        self.assertEqual(sum(r['transactions'] for r in proof['populations']), 1)
        self.assertTrue(all(r['costs']['status'] == 'DIAGNOSTIC_ONLY' for r in reports))
        self.assertFalse(reports[1]['costs']['science_pass'])

    def test_other_plan_or_unknown_path_cannot_upgrade_acceptance(self):
        from e06_mechanisms import apply_coverage
        for change in ('plan', 'unknown'):
            reports = self.reports()
            if change == 'plan': reports[0]['plan_sha256'] = 'other-plan'
            else: reports[1]['costs']['mechanism_evidence'][0]['patterns'][0]['kernel_unknown'] = True
            costs = {'checks': {'all_required_mechanisms_fully_attributed': False}}
            apply_coverage(costs, reports)
            with self.subTest(change=change):
                self.assertFalse(costs['checks']['all_required_mechanisms_fully_attributed'])
                self.assertNotIn('FULL', {r['status'] for r in costs['coverage_by_cell_arm']})

    def test_legacy_reports_do_not_gain_mechanism_proof(self):
        from e06_mechanisms import apply_coverage
        reports = self.reports()
        for report in reports: report['costs'].pop('mechanism_evidence')
        costs = {'checks': {'all_required_mechanisms_fully_attributed': False}}
        original = deepcopy(costs)
        apply_coverage(costs, reports)
        self.assertEqual(costs, original)

    def test_count_control_must_match_non_probe_execution_configuration(self):
        from e06_mechanisms import observe, reconcile
        from t6_scan import encoded, sha
        samples, bindings = self.invoke_evidence()
        seq, binding = samples[1]['sequence'], bindings[1]
        seq['configuration']['execution_condition'] = 'cold-rebuild-v1'
        seq['execution_request']['configuration'] = deepcopy(seq['configuration'])
        request = next(iter(binding['requests'].values()))
        request['execution'] = deepcopy(seq['execution_request'])
        seq['request_sha256'] = sha(encoded(request)); binding['requests'] = {seq['request_sha256']: request}
        records = observe(samples, bindings=bindings)
        result = reconcile(records)
        self.assertFalse(result['all_mechanisms_complete'])
        self.assertIn('SAME_CONDITION_COUNT_UNAVAILABLE', result['transactions'][0]['issues'])
        # Even identical events do not establish a matched execution condition.
        self.assertNotEqual(records[0]['execution_condition_sha256'], records[1]['execution_condition_sha256'])

    def test_admission_observations_preserve_replayable_proof_without_granting_other_gates(self):
        from e06_mechanisms import apply_coverage
        from e06_acceptance import _gate_report
        reports = self.reports()
        costs = {'checks': {}, 'policy': reports[0]['costs']['policy']}
        apply_coverage(costs, reports)
        gates, observations = _gate_report({}, costs, [], [],
            {'counts': {}, 'independent_process_sequences': 0}, {'status': 'INCOMPLETE'},
            {'status': 'NOT_OBSERVED'}, [], [], {'status': 'INSUFFICIENT'}, failure={'status': 'NOT_ADMITTED'})
        self.assertEqual(observations['mechanism_completeness'], costs['mechanism_completeness'])
        self.assertEqual(set(gates.values()), {False})


if __name__ == '__main__': unittest.main()
