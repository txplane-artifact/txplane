"""Working-tree drift is optional; frozen artifact validation is independent."""
import contextlib
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import runtime_source


class RuntimeSourceTests(unittest.TestCase):
    def test_default_and_explicit_modes(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(runtime_source.strict_source())
        for value, expected in [('0', False), ('1', True)]:
            with patch.dict(os.environ, {'TXPLANE_STRICT_SOURCE': value}):
                self.assertIs(runtime_source.strict_source(), expected)
        with patch.dict(os.environ, {'TXPLANE_STRICT_SOURCE': 'false'}):
            with self.assertRaisesRegex(ValueError, 'must be 0 or 1'):
                runtime_source.strict_source()

    def test_drift_warns_by_default_and_is_recorded(self):
        output = io.StringIO()
        with patch('runtime_source.e01_build.identity', return_value={'guest': 'new'}), contextlib.redirect_stdout(output):
            result = runtime_source.check(Path('/unused'), {'source_files': {'guest': 'old'}}, False)
        self.assertEqual(result, dict(strict=False, matches_worktree=False, execution_source='frozen-batch'))
        self.assertIn('freeze', output.getvalue())

    def test_strict_drift_rejected_and_matching_source_accepted(self):
        with patch('runtime_source.e01_build.identity', return_value={'guest': 'new'}):
            with self.assertRaisesRegex(ValueError, 'source differs'):
                runtime_source.check(Path('/unused'), {'source_files': {'guest': 'old'}}, True)
            result = runtime_source.check(Path('/unused'), {'source_files': {'guest': 'new'}}, True)
        self.assertTrue(result['matches_worktree'])


if __name__ == '__main__':
    unittest.main()
