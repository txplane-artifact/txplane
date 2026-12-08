"""Paired sampling must accept both backends and reject mismatched panels/configs."""
import copy
import hashlib
import json
import importlib.util
from pathlib import Path
import unittest
import tempfile

import script_test_paths

spec = importlib.util.spec_from_file_location('paired', (script_test_paths.SCRIPTS / 'performance/compare-quick-perf-revisions.py'))
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)


def summary(backend, count):
    return {'status': 'PASS', 'source_changed_during_measurement': False, 'cases': paired.quick.cases()[:count],
            'timing_build': {'host_build': {'features': [backend + '-only']}, 'resolved_features': {}},
            'builds': {'normal': {'kernel_sha256': 'same-kernel'}}, 'sampling': {'calls': 8},
            'memory_backend': backend, 'interpreter_loop': 'host-bounded-segment' if backend == 'host-mmu' else 'reference-with-step-quiet'}


class PairedProtocolTests(unittest.TestCase):
    def test_eng003_allows_only_declared_artifact_bindings(self):
        spec = importlib.util.spec_from_file_location('revisions', (script_test_paths.SCRIPTS / 'performance/compare-quick-perf-revisions.py'))
        revisions = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(revisions)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            def request(label):
                result = {'execution': {'gas': 100, 'logical_sequence_id': label}, 'payload': '01'}
                for kind, data in [('kernel', label.encode()), ('bpa', b'unchanged Guest')]:
                    path = folder / (label + kind)
                    path.write_bytes(data)
                    result[kind] = str(path)
                    result[kind + '_sha256'] = hashlib.sha256(data).hexdigest()
                return result
            a, b = request('A'), request('B')
            revisions.assert_eng003_inputs(json.dumps(a), json.dumps(b))
            for field, value in [('payload', '02'), ('bpa_sha256', 'tampered')]:
                changed = dict(b, **{field: value})
                with self.assertRaises(AssertionError):
                    revisions.assert_eng003_inputs(json.dumps(a), json.dumps(changed))
            b['execution']['gas'] += 1
            with self.assertRaises(AssertionError):
                revisions.assert_eng003_inputs(json.dumps(a), json.dumps(b))
            b['execution']['gas'] -= 1
            Path(b['bpa']).write_bytes(b'rebuilt Guest')
            b['bpa_sha256'] = hashlib.sha256(b'rebuilt Guest').hexdigest()
            with self.assertRaises(AssertionError):
                revisions.assert_eng003_inputs(json.dumps(a), json.dumps(b))
            declarations = {'bpa': [{'baseline_sha256': a['bpa_sha256'],
                'candidate_sha256': b['bpa_sha256'], 'reason': 'recorded configuration dependency rebuild'}]}
            revisions.assert_eng003_inputs(json.dumps(a), json.dumps(b), declarations)
            b['execution']['logical_sequence_id'] = 'validation B'
            shared, recorded = revisions.shared_baseline_guest(json.dumps(a), json.dumps(b))
            from t6_scan import encoded
            self.assertEqual(shared, encoded(json.loads(shared)))
            self.assertEqual(hashlib.sha256(shared).hexdigest(),
                             hashlib.sha256(encoded(json.loads(shared))).hexdigest())
            revisions.assert_eng003_inputs(json.dumps(a), shared)
            self.assertEqual(json.loads(shared)['kernel_sha256'], b['kernel_sha256'])
            self.assertEqual(recorded['bpa'][0]['candidate_sha256'], b['bpa_sha256'])
            b['payload'] = '02'
            with self.assertRaises(AssertionError):
                revisions.assert_eng003_inputs(json.dumps(a), json.dumps(b), declarations)
            with self.assertRaises(AssertionError):
                revisions.shared_baseline_guest(json.dumps(a), json.dumps(b))

    def test_full_and_original_panels_for_both_backends(self):
        for backend in ('software-mmu', 'host-mmu'):
            for count in (20, 26):
                a = summary(backend, count)
                self.assertEqual(paired.validate_summaries(a, copy.deepcopy(a))[:2], (backend, count))

    def test_frozen_inputs_are_not_reported_as_measured_surveys(self):
        a = summary('host-mmu', 26)
        a['status'] = 'FROZEN_INPUTS'
        with self.assertRaisesRegex(AssertionError, 'measured PASS'):
            paired.validate_summaries(a, copy.deepcopy(a))
        b = copy.deepcopy(a)
        b['status'] = 'RUNNING'
        with self.assertRaises(AssertionError):
            paired.validate_summaries(a, b)

    def test_rejects_missing_cases_and_mixed_inputs_or_configuration(self):
        a = summary('host-mmu', 26)
        for field, value in [('memory_backend', 'software-mmu'), ('interpreter_loop', 'formal-specialized-quiet'),
                             ('cases', a['cases'][:-1]), ('source_changed_during_measurement', True),
                             ('timing_build', {'host_build': {}, 'resolved_features': {}})]:
            b = copy.deepcopy(a)
            b[field] = value
            with self.assertRaises(AssertionError, msg=field):
                paired.validate_summaries(a, b)
        b = copy.deepcopy(a)
        b['cases'][0], b['cases'][1] = b['cases'][1], b['cases'][0]
        with self.assertRaises(AssertionError):
            paired.validate_summaries(b, b)


if __name__ == '__main__':
    unittest.main()
