import unittest
import os
from pathlib import Path
import tempfile

import script_test_paths

from e06 import e06_postprocess_progress as progress


class ProgressTests(unittest.TestCase):
    def test_validation_overall_progress_distinguishes_reuse_and_new_work(self):
        data = {'time':'now', 'status':'VALIDATING_AND_ACCEPTING', 'service':{'ActiveState':'active'},
                'phase':'validation', 'step':'validation', 'completed':20, 'total':345,
                'parallel_active':[], 'parallel_workers':4, 'checkpoint_reused':19,
                'output':'/results', 'log':'/results/accept.log'}
        text = '\n'.join(progress.render(data))
        self.assertIn('Overall item validation: 20/345 (5.8%)', text)
        self.assertIn('1 new', text)
        self.assertIn('19 reused from checkpoints', text)
        data.update(phase='precheck', completed=None, total=None, checkpoint_available=19, validation_total=345)
        data.pop('parallel_active')
        text = '\n'.join(progress.render(data))
        self.assertIn('Existing checkpoints: 19/345 (5.5%)', text)
        self.assertIn('not yet counted in this run', text)

    def test_open_evidence_position_is_observed_without_reading_payload(self):
        self.assertTrue(callable(getattr(progress, 'reader_position', None)))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'sequence.json'
            source.write_bytes(b'0123456789')
            with source.open('rb', buffering=0) as stream:
                stream.read(3)
                value = progress.reader_position(os.getpid(), root)
                self.assertEqual(value['file_position'], 3)
                self.assertEqual(value['file_bytes'], 10)
                self.assertEqual(value['current_file'], str(source))
                self.assertEqual(stream.tell(), 3)

    def test_starting_a_unit_does_not_count_it_as_completed(self):
        value = progress.parse_log('E06 validated run 26/345: 025-reference-aa; elapsed=31.0s\n'
            'E06 validating run 27/345: 026-reference-aa\n')
        self.assertEqual((value['phase'], value['completed'], value['total']), ('validation', 26, 345))
        self.assertEqual(value['unit'], '026-reference-aa')

    def test_diagnostic_binding_preserves_unit_progress(self):
        value = progress.parse_log('E06 validating run 27/345: 026-reference-aa\n'
            'E06 capture checked run 27/345: 026-reference-aa; elapsed=20.0s; binding diagnostics\n'
            'E06 hashing diagnostic once: 026-reference-aa/raw/0000\n')
        self.assertEqual(value['completed'], 26)
        self.assertEqual(value['step'], 'Computing the diagnostic summary for this unit')
        self.assertEqual(value['unit'], '026-reference-aa')

    def test_analysis_and_replay_have_separate_denominators(self):
        value = progress.parse_log('E06 validated run 345/345: 344-cold-rebuild; elapsed=20s\n'
                                  'E06 analyzing run 2/345\n')
        self.assertEqual((value['phase'], value['completed']), ('analysis', 1))
        value = progress.parse_log('E06 checking reference 3/349: extra-attempt\n')
        self.assertEqual((value['phase'], value['completed'], value['total']), ('references', 2, 349))

    def test_empty_log_has_no_invented_completion_percentage(self):
        value = progress.parse_log('')
        self.assertEqual(value['phase'], 'precheck')
        self.assertIsNone(value['completed'])
        self.assertIsNone(value['total'])

    def test_parallel_status_reports_completed_count_instead_of_started_index(self):
        view = progress.parallel_view({'namespace': 'accept', 'phase': 'validation', 'status': 'RUNNING',
            'completed': 3, 'total': 345, 'workers': 4, 'reused': 2,
            'active': [{'id': '299-reference-aa', 'pid': 20, 'started_unix': 0},
                       {'id': '008-probe', 'pid': 21, 'started_unix': 0}]}, 'VALIDATING_AND_ACCEPTING')
        self.assertEqual((view['completed'], view['total']), (3, 345))
        self.assertEqual(len(view['parallel_active']), 2)
        self.assertIsNone(progress.parallel_view({'namespace':'accept', 'phase':'validation'}, 'REPLAYING'))

    def test_failed_postprocessing_is_visible_despite_old_progress(self):
        lines = progress.render({'time':'2026-10-21 08:00:00', 'status':'FAILED',
            'phase':'validation', 'step':'Reading and validating semantics', 'completed':26, 'total':345,
            'unit':'026-reference-aa', 'service':{'ActiveState':'failed'},
            'elapsed_seconds':120, 'error':'invalid receipt', 'collection_complete':345,
            'collection_total':345, 'output':'/results', 'log':'/results/accept.log'})
        text = '\n'.join(lines)
        self.assertIn('FAILED', text)
        self.assertIn('invalid receipt', text)
        self.assertNotIn('Postprocessing running', text)
        self.assertNotIn('storage maintenance', text)

    def test_failed_parallel_validation_retains_verified_count_and_cause(self):
        view = progress.parallel_view({'namespace':'accept', 'phase':'validation', 'status':'FAILED',
            'completed':19, 'total':345, 'workers':4, 'reused':19, 'active':[],
            'error':'evidence changed during processing: 034'}, 'FAILED')
        self.assertIsNotNone(view)
        text = '\n'.join(progress.render({**view, 'time':'now', 'status':'FAILED',
            'service':{'ActiveState':'failed'}, 'output':'/results', 'log':'/results/accept.log',
            'error':'accept failed with exit 1'}))
        self.assertIn('Overall item validation: 19/345 (5.5%)', text)
        self.assertIn('0 new, 19 reused from checkpoints', text)
        self.assertIn('evidence changed during processing: 034', text)
        self.assertNotIn('Postprocessing running', text)


if __name__ == '__main__':
    unittest.main()
