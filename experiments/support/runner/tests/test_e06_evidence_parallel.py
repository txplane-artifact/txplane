"""Parallel evidence ledgers must preserve the serial scientific results."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_acceptance as acceptance
from t6_scan import encoded, sha, write_new


class InlineExecutor:
    def __init__(self):
        self.jobs = []

    def map(self, stage, jobs, function):
        self.jobs.extend(jobs)
        return [function(job['arguments']) for job in jobs]


class EvidenceParallelTests(unittest.TestCase):
    def fixture(self, root):
        samples, paths, comparisons = [], [], []
        for comparison in ('reference-aa', 'direct-copy', 'ipc-copy', 'cold-rebuild'):
            for cell in ('success', 'early-1-reject', 'late-1-reject', 'depth-4-oog'):
                index = len(paths)
                path = root / f'{index:03}-{comparison}'
                paths.append(path); comparisons.append(comparison)
                jobs, checksums = [], {}
                for n, arm in enumerate(('reference-a', comparison)):
                    status = 'Committed' if cell == 'success' else 'Rejected(OutOfGas)' if cell == 'depth-4-oog' else 'Rejected(InvalidEffect)'
                    tx = {'role': 'measure', 'lifecycle_phase': 'first-invoke', 'service_start_ns': 1, 'service_end_ns': 11,
                          'module': 'm', 'function': 'f', 'payload_hex': '00', 'resource_limit': 10,
                          'receipt': {'raw_status': status, 'transaction_id': str(n),
                                      'changed_objects': [], 'created_objects': [], 'deleted_objects': [], 'events': []}}
                    recovery = {**tx, 'role': 'recovery', 'receipt': {**tx['receipt'], 'raw_status': 'Committed'}}
                    sequence = {'cell_id': cell, 'seed': 1, 'repetition': n, 'process_instance_id': f'{index}-{n}',
                                'transactions': [tx, copy.deepcopy(tx), recovery]}
                    # One missing process and repeated identity exercise global set/count reductions.
                    if index == 0:
                        sequence['process_instance_id'] = None
                    elif index == 1:
                        sequence['process_instance_id'] = 'shared'
                    payload = path / 'raw' / f'{n:04}' / 'sequence.json'
                    write_new(payload, sequence)
                    write_new(payload.parent / 'attempt.json', {'probe': arm})
                    checksums[str(payload.relative_to(path))] = sha(payload.read_bytes())
                    fields = {'probe': arm, '_comparison': comparison, '_source_run_id': str(index), '_source_run_index': index}
                    samples.append(acceptance.ReferencedSample(fields, payload, checksums[str(payload.relative_to(path))]))
                    jobs.append({'probe': arm, 'identity': {k: sequence[k] for k in ('cell_id', 'seed', 'repetition')}})
                diagnostic = copy.deepcopy(sequence)
                for tx in diagnostic['transactions']:
                    tx.update(objects_before=[1], objects_after=[1])
                diagnostic_path = path / 'raw/0002/sequence.json'
                write_new(diagnostic_path, diagnostic)
                write_new(diagnostic_path.parent / 'attempt.json', {'probe': 'diagnostic'})
                digest = sha(diagnostic_path.read_bytes())
                checksums[str(diagnostic_path.relative_to(path))] = digest
                for sample in samples[-2:]:
                    sample.diagnostic = (diagnostic_path, digest)
                jobs.append({'probe': 'diagnostic'})
                write_new(path / 'config/selection.json', {'plan': {'cells': [{'id': cell}]}, 'comparison': comparison, 'jobs': jobs})
                write_new(path / 'checksums.json', {'files': checksums})
        matrix = root / 'matrix.json'
        write_new(matrix, {'dimensions': {}, 'sampling': {'independent_process_sequences': 1}})
        return paths, samples, comparisons, matrix

    def test_per_run_jobs_match_serial_results_and_read_each_payload_once(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, samples, comparisons, matrix = self.fixture(Path(directory))
            expected = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix)
            self.assertEqual(expected['failure-matrix']['status'], 'PASS')
            executor, reads = InlineExecutor(), []
            original = acceptance.ReferencedSample.payload
            def counted(path, digest):
                reads.append(path)
                return original(path, digest)
            with patch.object(acceptance.ReferencedSample, 'payload', side_effect=counted):
                actual = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, executor)
            self.assertEqual(actual, expected)
            self.assertEqual(len(executor.jobs), len(paths), 'campaign-wide jobs still serialize all images')
            for sample in samples:
                self.assertEqual(reads.count(sample.path), 1)
                self.assertEqual(reads.count(sample.diagnostic[0]), 1)
            for job, path in zip(executor.jobs, paths):
                self.assertEqual(job['inputs'], [str(path)])

    def test_real_process_executor_and_resume_match_serial(self):
        from e06_processing import Executor
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths, samples, comparisons, matrix = self.fixture(root)
            expected = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix)
            executor = Executor(root / 'cache', workers=4, memory_bytes=112 * 2**30, binding='synthetic')
            actual = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, executor)
            self.assertEqual(actual, expected)
            with patch('e06_evidence_analysis.unit', side_effect=AssertionError('valid checkpoint was not reused')):
                self.assertEqual(acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, executor), expected)

    def test_host_path_diagnostic_without_timing_binding_and_matrix_mutation(self):
        from test_e06_diagnostics import sequence
        with tempfile.TemporaryDirectory() as directory:
            paths, samples, comparisons, matrix = self.fixture(Path(directory))
            diagnostic = paths[0] / 'raw/0002/sequence.json'
            diagnostic.write_bytes(encoded(sequence()))
            checksums = __import__('json').loads((paths[0] / 'checksums.json').read_text())
            checksums['files']['raw/0002/sequence.json'] = sha(diagnostic.read_bytes())
            (paths[0] / 'checksums.json').write_bytes(encoded(checksums))
            for sample in samples[:2]:
                sample.diagnostic = None
            expected = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix)
            self.assertTrue(expected['host-path'])
            self.assertEqual(acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, InlineExecutor()), expected)
            class MutatingExecutor(InlineExecutor):
                def map(self, *args):
                    result = super().map(*args)
                    matrix.write_text('{"dimensions": {"missing": [1]}}')
                    return result
            with self.assertRaisesRegex(ValueError, 'evidence changed'):
                acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, MutatingExecutor())

    def test_missing_retry_and_changed_diagnostic_are_not_hidden(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, samples, comparisons, matrix = self.fixture(Path(directory))
            bad = samples[10]
            data = acceptance.ReferencedSample.payload(bad.path, bad.digest)
            data['transactions'] = data['transactions'][:1]
            bad.path.write_bytes(encoded(data)); bad.digest = sha(bad.path.read_bytes())
            expected = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix)
            actual = acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, InlineExecutor())
            self.assertEqual(actual, expected)
            self.assertEqual(actual['failure-matrix']['status'], 'NOT_ADMITTED')
            bad.diagnostic[0].write_text('{}')
            with self.assertRaisesRegex(ValueError, 'referenced sequence changed'):
                acceptance._auxiliary_analyses(paths[0], samples, paths, comparisons, matrix, InlineExecutor())


if __name__ == '__main__':
    unittest.main()
