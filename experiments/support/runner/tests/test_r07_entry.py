import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main


class R07EntryTests(unittest.TestCase):
    def test_domain_pilot_and_measurement_use_the_same_automatic_or_explicit_lanes(self):
        import r07
        for workers in (None,4):
            with patch('domain_experiment.prepare') as prepare,patch('domain_experiment.execute',
                    return_value=dict(matrix_complete=True,failures=[])),patch.object(r07,'verify_domain_result'):
                r07.domain_measurements(Path('/unused'),'paper',workers=workers)
            self.assertEqual([call.kwargs['workers'] for call in prepare.call_args_list],[workers,workers])
            self.assertEqual(prepare.call_args_list[1].kwargs['pilot'],Path('/unused/pilot'))

    def args(self, action):
        return SimpleNamespace(action=action, target='E03', case=None, dry_run=False,
                               profile='perf', run_id='r07-entry-test', r07_scope='business',
                               r07_resource_owner=Path('owner.json'), r07_strict=None)

    def test_reports_do_not_become_process_exit_codes(self):
        for action in ('prepare', 'all', 'collect', 'verify'):
            with self.subTest(action=action), patch('r07.run', return_value={'rows':[1]}) as run, \
                    patch('r07.verify', return_value={'rows':[1]}) as replay, redirect_stdout(io.StringIO()) as log:
                args=self.args(action)
                self.assertEqual(main.dispatch(args), 0)
                self.assertEqual(json.loads(log.getvalue()), dict(status='COMPLETED', action=action,
                                                                  group='E03', run_id=args.run_id))
                if action in ('collect', 'verify'):
                    replay.assert_called_once_with(main.ROOT/'experiments/results/E03/perf'/args.run_id,
                                                   write_reports=action == 'collect')
                    run.assert_not_called()
                else:
                    run.assert_called_once()
                    replay.assert_not_called()

    def test_failed_validation_still_reaches_the_cli(self):
        with patch('r07.verify', side_effect=ValueError('invalid receipt')), redirect_stdout(io.StringIO()) as log:
            with self.assertRaisesRegex(ValueError, 'invalid receipt'):
                main.dispatch(self.args('verify'))
            self.assertEqual(log.getvalue(), '')

    def test_runtime_protection_scope_reaches_r07_and_requires_all_29_sequences(self):
        import r07
        args = self.args('all')
        args.profile = 'quick'
        args.r07_scope = 'runtime-protection'
        with patch('r07.run', return_value={}) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(main.dispatch(args), 0)
        self.assertEqual(run.call_args.kwargs['scope'], 'runtime-protection')
        self.assertEqual(run.call_args.kwargs['profile'], 'quick')
        good = dict(matrix_complete=False, failures=[], verified_cases=29, required_cases=29,
                    verified_sequences=29, expected_sequences=29)
        r07.verify_domain_result(good, 'quick', 'runtime-protection')
        for field, value in [('matrix_complete', True), ('verified_cases', 28),
                             ('verified_sequences', 28), ('failures', ['boundary failed'])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                r07.verify_domain_result(dict(good, **{field: value}), 'quick', 'runtime-protection')
