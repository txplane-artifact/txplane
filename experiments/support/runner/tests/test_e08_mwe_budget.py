"""Reconstruction supervision must retain timeouts instead of claiming PASS."""
from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import e01_build
import e08_mwe
import main as runner


class MweBudgetTests(unittest.TestCase):
    def test_failed_native_supervision_is_retained_even_with_exit_zero(self):
        for code, outcome in ((0, 'timeout'), (0, 'interrupted'), (1, 'finished')):
            with self.subTest(code=code, outcome=outcome), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                checkout = root / 'checkout'
                output = root / 'output'
                checkout.mkdir()
                output.mkdir()
                with patch.object(e01_build, 'build'), \
                     patch.object(e08_mwe.subprocess, 'check_output', return_value=''), \
                     patch.object(e08_mwe, 'exclusive', return_value=nullcontext()), \
                     patch.object(e08_mwe, 'run', return_value=(code, 300, outcome)) as execute:
                    with self.assertRaisesRegex(ValueError, 'native driver failed'):
                        e08_mwe.child(checkout, output)
                attempt = json.loads((output / 'native-attempt.json').read_bytes())
                self.assertEqual(attempt['outcome'], outcome)
                self.assertEqual(attempt['returncode'], code)
                self.assertEqual(execute.call_args.kwargs['timeout'], 300)
                self.assertFalse((output / 'git-status-after.txt').exists())

    def test_rebuild_budget_does_not_change_native_samples(self):
        experiment = dict(id='E08', directory='e08-consistency')
        profile = runner.profile_config('quick')
        for path in sorted((runner.EXP/'e08-consistency/cases').glob('*/case.toml')):
            case = dict(runner.toml(path), manifest_path=path.relative_to(runner.ROOT).as_posix())
            if case['id'] not in ('E08-A','E08-B','E08-C','E08-D','E08-F'):
                continue
            actual = runner.resolved(experiment, case, profile)['profile']
            for field in ('seeds','warmup','repetitions'):
                self.assertEqual(actual[field], profile[field])
            if case['id'] == 'E08-F':
                budget = actual['reconstruction_budget']
                self.assertGreaterEqual(actual['timeout_seconds'],
                    budget['rebuild_timeout_seconds'] + budget['replay_timeout_seconds'])
                self.assertEqual(budget['native_timeout_seconds'], 300)
            else:
                self.assertEqual(actual['timeout_seconds'], 300)
                self.assertNotIn('reconstruction_budget', actual)


if __name__ == '__main__':
    unittest.main()
