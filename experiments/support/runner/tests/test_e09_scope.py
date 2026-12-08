"""Retired R09 cannot launch work; the two studies and frozen replay survive."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e09_adapter
import e09_batch
import e09_cases
import e09_scope
from e09_study_report import catalog, coverage
import main as runner


def request(**changes):
    return SimpleNamespace(**dict(dict(target='E09', profile='paper', action='all',
        batch_id=None, run_id=None, dry_run=False, until=None, case=None,
        resume=False, skip_existing=False), **changes))


class E09ScopeTests(unittest.TestCase):
    def test_current_catalog_keeps_all_business_and_service_cases(self):
        self.assertEqual(len(e09_cases.CATALOG), 28)
        self.assertEqual(len(e09_cases.PRIMARY), 27)
        self.assertEqual(e09_cases.SEQUENCE_CASES,
            {'E09-TRANSFER', 'E09-COUNTER', 'E09-COIN-SPLIT-MERGE'})
        for case, row in e09_cases.CATALOG.items():
            with self.subTest(case=case):
                self.assertNotIn('paper', row['profiles'])
                self.assertFalse(row['application']['continuous_batch'])
        self.assertFalse(any(row['continuous'] for row in catalog().values()))
        _, study = e09_cases.study('E09-APP-FIT')
        self.assertEqual(study['cost_windows'], ['run_next'])
        from experiment_preflight import catalog as preflight
        group = preflight()['groups']['E09']
        self.assertEqual(group['studies'], ['E09-APP-FIT', 'E09-PGO-HOLDOUT'])
        self.assertEqual((group['functional_catalog'], group['service_cases']), (28, 27))
        self.assertNotIn('sampling', group)

    def test_quick_plan_keeps_full_functional_catalog_without_builds(self):
        output = io.StringIO()
        with patch.object(e09_batch.e01_build, 'build') as build, redirect_stdout(output):
            self.assertEqual(runner.cli(['--profile', 'quick', '--dry-run', 'all', 'E09',
                '--study', 'E09-APP-FIT']), 0)
        build.assert_not_called()
        configs = json.loads(output.getvalue())['configs']
        self.assertEqual({c['case']['id'] for c in configs}, set(e09_cases.CATALOG))
        self.assertTrue(all('application_sampling' not in c['profile'] for c in configs))

    def test_retired_cli_fails_before_lock_build_or_output(self):
        with patch('storage.maintenance_lock') as lock, patch.object(e09_batch.e01_build, 'build') as build:
            for action in ('prepare', 'run', 'all'):
                for target in ('E09', 'all'):
                    for preview in ([], ['--dry-run']):
                        with self.subTest(action=action, target=target, preview=preview):
                            with self.assertRaisesRegex(ValueError, 'sampling is retired'):
                                runner.cli(['--profile', 'paper', *preview, action, target])
            lock.assert_not_called()
            build.assert_not_called()
        # Other paper experiments remain selectable, including bounded campaigns.
        for args in (request(target='E08'), request(target='all', until='E08'),
                     request(target='all', case='E01-EXEC'), request(profile='quick')):
            e09_scope.validate_request(args)

    def test_removed_options_are_not_silently_ignored(self):
        for flag in ('--e09-sequences-only', '--e09-pgo-build', '--e09-pgo-reference',
                     '--e09-strict', '--e09-quick'):
            with self.subTest(flag=flag), redirect_stderr(io.StringIO()), patch.object(runner, 'dispatch') as dispatch:
                with self.assertRaises(SystemExit) as error:
                    runner.cli(['--profile', 'quick', 'all', 'E09', flag])
                self.assertEqual(error.exception.code, 2)
                dispatch.assert_not_called()
        import branch_tasks
        with redirect_stderr(io.StringIO()), patch.object(branch_tasks, 'read') as read, \
                patch.object(sys, 'argv', ['branch_tasks.py', 'E09-PGO', '--run-id', 'retired',
                                         '--resource-owner', 'must-not-be-read.json']):
            with self.assertRaises(SystemExit) as error:
                branch_tasks.main()
            self.assertEqual(error.exception.code, 2)
            read.assert_not_called()

    def test_direct_prepare_and_adapter_cannot_resample_paper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root/'existing'
            (run/'config').mkdir(parents=True)
            config = dict(experiment_id='E09', profile=dict(name='paper'))
            (run/'config/effective.json').write_text(json.dumps(config))
            with patch.object(runner, 'executable') as validate:
                with self.assertRaisesRegex(ValueError, 'sampling is retired'):
                    runner.prepare(config, {}, 'retired')
                validate.assert_not_called()
            with patch.dict(os.environ, TXPLANE_RUN_DIR=str(run), TXPLANE_SAMPLE_DIR=str(root/'sample')), \
                    patch.object(e09_adapter, 'artifacts_for') as artifacts, \
                    patch.object(e09_adapter, 'launch') as launch:
                with self.assertRaisesRegex(ValueError, 'sampling is retired'):
                    e09_adapter.main()
                artifacts.assert_not_called()
                launch.assert_not_called()
            self.assertFalse((root/'sample').exists())

    def test_historical_replay_requires_explicit_existing_batch(self):
        for action in e09_scope.LEGACY_ACTIONS:
            with self.subTest(action=action):
                args = request(action=action, batch_id='frozen')
                e09_scope.validate_request(args)
                with patch.object(e09_batch, 'lifecycle', return_value=0) as replay, \
                        patch.object(runner, 'resolved') as resolve:
                    self.assertEqual(runner.dispatch(args), 0)
                    replay.assert_called_once_with(args, [], runner)
                    resolve.assert_not_called()
                for change in (dict(batch_id=None), dict(run_id='one'), dict(dry_run=True)):
                    with self.assertRaisesRegex(ValueError, 'sampling is retired'):
                        options = dict(action=action, batch_id='frozen')
                        options.update(change)
                        e09_scope.validate_request(request(**options))
        with tempfile.TemporaryDirectory() as tmp, patch.object(e09_batch.e01_build, 'build') as build:
            missing = Path(tmp)/'missing'
            with patch.object(runner, 'batch_path', return_value=missing):
                with self.assertRaisesRegex(ValueError, 'sampling is retired'):
                    e09_batch.lifecycle(request(action='verify', batch_id='missing'), [], runner)
            self.assertFalse(missing.exists())
            build.assert_not_called()

    def test_functional_acceptance_is_separate_from_retired_tps_and_pgo(self):
        # Mock native verdicts exercise orchestration only, not business correctness.
        # Existing E09 oracle tests cover the native business and negative matrix.
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            batch = root/'batches'/'functional'
            batch.mkdir(parents=True)
            cases = sorted(e09_cases.CATALOG)
            binding = dict(runs={c: c for c in cases}, cases={c: dict(case=c) for c in cases})
            runner.write(batch/'batch.json', dict(batch_id='functional', profile='quick',
                cases=cases, binding=binding, admission_lock={}))
            runner.write(batch/'batch-lock.json', dict(sha256=runner.digest(batch/'batch.json')))
            for case in cases:
                run = root/case
                runner.write(run/'config/effective.json', dict(e09=binding['cases'][case]))
                runner.write(run/'config/inputs'/e09_cases.specification(case), dict(steps=[]))
                runner.write(run/'status.json', dict(state='verified'))
                runner.write(run/'derived/verification.json', dict(verdicts=[dict(status='pass', semantic_sha256='same')]))
            stack.enter_context(patch.object(runner, 'batch_path', return_value=batch))
            stack.enter_context(patch.object(runner, 'run_path', side_effect=lambda e,p,c: root/c))
            stack.enter_context(patch.object(runner, 'integrity'))
            stack.enter_context(patch.object(runner, 'collect'))
            verify = stack.enter_context(patch.object(runner, 'verify', return_value=True))
            stack.enter_context(patch.object(runner, 'plot'))
            stack.enter_context(patch.object(e09_batch, 'export'))
            stack.enter_context(patch('e09_study_report.application'))
            execute = stack.enter_context(patch.object(runner, 'execute'))
            build = stack.enter_context(patch.object(e09_batch.e01_build, 'build'))
            def negatives(command, **kwargs):
                case = Path(command[-1]).name
                count = (6 if case in e09_cases.SCENARIOS else
                         8 if case == 'E09-COIN-SPLIT-MERGE' else 14)
                return json.dumps(dict(status='pass', count=count))
            stack.enter_context(patch.object(runner.subprocess, 'check_output', side_effect=negatives))
            for selected, expected in ((None, True), ('E09-TRANSFER', False)):
                with self.subTest(case=selected), redirect_stdout(io.StringIO()):
                    args = request(profile='quick', action='verify', batch_id='functional', case=selected)
                    self.assertEqual(e09_batch.lifecycle(args, [], runner), 0)
                    summary = runner.read(batch/'summary.json')
                    self.assertIs(summary['science_pass'], expected)
                    self.assertNotIn('paper_ready', summary)
                    self.assertFalse(summary['paper_candidate'])
                    self.assertEqual(summary['study_id'], 'E09-APP-FIT')
                    self.assertNotIn('formal_sampling', summary)
            self.assertEqual(verify.call_count, len(cases)+1)
            execute.assert_not_called()
            build.assert_not_called()

    def test_current_report_has_no_empty_tps_obligation_but_old_inputs_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            inputs = dict(catalog={'X': dict(contract='v1', category='test',
                description='business', limits='local', spec_sha256='spec', continuous=False)}, batches=[])
            coverage(out, inputs)
            table = out/'application-coverage.tsv'
            self.assertNotIn('continuous_batch_tps', table.read_text())
            inputs['catalog']['X']['continuous'] = True
            inputs['batches'] = [{'X': dict(contract='v1', spec_sha256='spec', state='verified',
                operations=['pay'], run_id='historical', batch_tps=[dict(rounds=1, estimate=123)])}]
            coverage(out, inputs)
            self.assertIn('continuous_batch_tps', table.read_text())
            self.assertIn('1: 123', table.read_text())


if __name__ == '__main__':
    unittest.main()
