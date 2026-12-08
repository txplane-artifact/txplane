import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from e06 import e06_postprocess as post


class ReportPreviewTests(unittest.TestCase):
    def fixture(self, root):
        archive = root / 'archive'
        for name, value in {
            'acceptance.json': {'status': 'ARCHIVED_NOT_ADMITTED', 'gates': {'residual': False}},
            'archive-seal.json': {},
            'derived/coverage-matrix.json': {'status': 'OBSERVED', 'observed_measurement_jobs': 2,
                                             'expected_measurement_jobs': 2},
            'derived/baseline-equivalence.json': {'rows': []},
            'derived/uncovered-pending.json': {'items': []},
            'derived/sample-statistics.json': {'counts': {}},
        }.items():
            post.save(archive / name, value)
        return archive

    def test_preview_reports_observations_without_claiming_completed_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.fixture(root)
            with patch.object(post, '_plot') as plot:
                post.report(archive, root / 'preview', replay_status='PENDING')
            self.assertEqual(plot.call_count, 2)
            text = (root / 'preview/report.md').read_text()
            self.assertIn('Archive replay is pending', text)
            self.assertNotIn('Archive replay is complete', text)
            self.assertIn('ARCHIVED_NOT_ADMITTED', text)
            self.assertEqual(post.read(root / 'preview/report.json')['replay_status'], 'PENDING')
            self.assertFalse(post.read(root / 'preview/report.json')['science_pass'])

    def test_normal_report_keeps_completed_replay_label(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.fixture(root)
            with patch.object(post, '_plot'):
                post.report(archive, root / 'report')
            self.assertIn('Archive replay is complete', (root / 'report/report.md').read_text())
            self.assertEqual(post.read(root / 'report/report.json')['replay_status'], 'COMPLETED')

    def test_unknown_replay_status_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'replay status'):
                post.report(root / 'archive', root / 'preview', replay_status='PASS')
            self.assertFalse((root / 'preview').exists())


if __name__ == '__main__':
    unittest.main()
