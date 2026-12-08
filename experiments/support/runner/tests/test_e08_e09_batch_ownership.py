from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e08_batch
import e09_batch
import main as runner


@contextmanager
def saved_batch(module, experiment, case):
    with TemporaryDirectory() as temporary, patch.object(runner, 'RESULTS', Path(temporary)):
        batch = runner.batch_path(experiment, 'quick', 'saved')
        batch.mkdir(parents=True)
        binding = {'runs': {case: 'saved-'+case}}
        runner.write(batch/'batch.json', dict(batch_id='saved', profile='quick', cases=[case], binding=binding))
        runner.write(batch/'batch-lock.json', {'sha256': runner.digest(batch/'batch.json')})
        runner.write(batch/'summary.json', {'status': 'scoped-pass', 'cases': {case: {'state': 'verified'}}})
        run = runner.run_path(experiment, 'quick', 'saved-'+case)
        (run/'config').mkdir(parents=True)
        runner.write(run/'config/effective.json', {experiment.lower(): binding, 'case': {'id': case}})
        with runner.locked(batch):
            pass
        args = SimpleNamespace(profile='quick', resume=False, skip_existing=False, run_id=None,
                               batch_id='saved', action='verify', case=case)
        yield batch, args, lambda: module.lifecycle(args, [{'case': {'id': case}}], runner)


def snapshot(batch):
    return {path.relative_to(batch): path.read_bytes() for path in batch.rglob('*') if path.is_file()}


class BatchOwnership(unittest.TestCase):
    groups = ((e08_batch, 'E08', 'E08-A'), (e09_batch, 'E09', 'E09-TRANSFER'))

    def test_unknown_case_competing_lock_and_reprepare_preserve_evidence(self):
        for module, experiment, case in self.groups:
            with self.subTest(group=experiment), saved_batch(module, experiment, case) as (batch, args, call):
                original = snapshot(batch)
                args.case = 'unregistered'
                with self.assertRaisesRegex(ValueError, 'case absent'):
                    call()
                args.case = case
                with runner.locked(batch), self.assertRaisesRegex(ValueError, 'in use'):
                    call()
                args.action = 'prepare'
                with patch.object(runner, 'integrity') as integrity:
                    self.assertEqual(call(), 0)
                    integrity.assert_called_once()
                self.assertEqual(snapshot(batch), original)
                self.assertFalse((runner.RESULTS/'validation').exists())

    def test_existing_batch_oracle_exception_has_an_independent_receipt(self):
        for module, experiment, case in self.groups:
            with self.subTest(group=experiment), saved_batch(module, experiment, case) as (batch, args, call):
                original = snapshot(batch)
                with patch.object(runner, 'integrity', side_effect=ValueError('bad receipt')):
                    with self.assertRaisesRegex(ValueError, 'bad receipt'):
                        call()
                receipts = list((runner.RESULTS/'validation'/(experiment.lower()+'-batch-errors')).glob('*.json'))
                self.assertEqual(len(receipts), 1)
                failure = runner.read(receipts[0])
                self.assertEqual((failure['reason'], failure['action'], failure['batch_id'], failure['case']),
                                 ('bad receipt', 'verify', 'saved', case))
                self.assertEqual(snapshot(batch), original)
