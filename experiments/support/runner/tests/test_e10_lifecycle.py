from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e10_experiment as experiment
from e10_release import register
from release_index import index_path


class E10FullAdmission(unittest.TestCase):
    def setUp(self):
        cleanup = ExitStack()
        self.addCleanup(cleanup.close)
        self.root = Path(cleanup.enter_context(TemporaryDirectory()))
        self.out = self.root/'full'
        self.out.mkdir()
        self.source = dict(dirty=False, files={}, layout={})
        self.strict = {}
        for backend in ('software-mmu', 'host-mmu'):
            run = self.root/'strict'/backend/'run-001'
            run.mkdir(parents=True)
            experiment.write(run/'proof.json', dict(memory_backend=backend))
            self.strict[backend] = str(run)
        cleanup.enter_context(patch('control_strict.verify_build',
            side_effect=lambda path, out, **kwargs: experiment.read(path/'proof.json')))

    def freeze(self, **options):
        config = dict(strict=self.strict, **options)
        experiment.write(self.out/'configuration.json', config)
        experiment.freeze_admission(self.root, self.out, self.source, config)

    def replay(self):
        return experiment.verify_admission(self.root, self.out, self.source, for_sampling=True)

    def test_direct_full_keeps_both_strict_proofs_and_skips_quick(self):
        retained = Path('retained-stage-artifacts/source-artifacts/guest/target/sealed.elf')
        for run in self.strict.values():
            artifact = Path(run) / retained
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b'retained test artifact')
        with patch.object(experiment, 'collect') as quick:
            self.freeze(skip_quick=True)
            receipt = self.replay()
            self.assertEqual(set(receipt['strict']), set(self.strict))
            for backend in self.strict:
                self.assertEqual((self.out/'admission'/backend/'run-001'/retained).read_bytes(), b'retained test artifact')
            self.assertIsNone(receipt['quick'])
            self.assertFalse((self.out/'admission/quick').exists())
            quick.assert_not_called()
        experiment.write(self.out/'configuration.json', dict(strict=self.strict))
        with self.assertRaisesRegex(ValueError, 'quick proof missing'):
            self.replay()
        experiment.write(self.out/'configuration.json', dict(strict=self.strict, skip_quick=True))
        experiment.write(self.out/'admission/host-mmu/run-001/proof.json', dict(memory_backend='software-mmu'))
        with self.assertRaisesRegex(ValueError, 'backend changed'):
            self.replay()

    def test_explicit_quick_evidence_survives_copy_and_is_rechecked(self):
        batch = self.root/'quick'
        batch.mkdir()
        summary = dict(status='PASS', profile='quick', formal_sampling=False)
        experiment.write(batch/'protocol.json', experiment.plan('quick'))
        experiment.write(batch/'summary.json', summary)
        with patch.object(experiment, 'collect', return_value=summary) as collect, \
                patch.object(experiment, 'verify_provenance', return_value=self.source), \
                patch('source_applicability.require_applicable', return_value={}), \
                patch('source_applicability.verify'):
            self.freeze(quick=str(batch))
            self.assertEqual(self.replay()['quick'], 'admission/quick')
            collect.assert_called_with(self.root, self.out/'admission/quick', persist=False)
            experiment.write(self.out/'admission/quick/summary.json', {})
            with self.assertRaisesRegex(ValueError, 'quick summary changed'):
                self.replay()


class E10Lifecycle(unittest.TestCase):
    def setUp(self):
        cleanup = ExitStack()
        self.addCleanup(cleanup.close)
        self.root = Path(cleanup.enter_context(TemporaryDirectory()))
        self.out = self.root / 'experiments/results/E10/quick/staged'
        self.config = self.root / 'input.json'
        owner = self.root/'owner.json'
        experiment.write(owner, {'activity_lock': '/frozen/shared-lock'})
        experiment.write(self.config, {'schema': 'txplane.e10.configuration.v1', 'resource_owner': str(owner),
                                       'host_policy': experiment.plan('quick')['host_policy']})
        self.args = SimpleNamespace(action='prepare', profile='quick', case=None, batch_id=None,
                                    dry_run=False, run_id='staged', resume=False, skip_existing=False,
                                    e10_config=self.config)
        self.runner = SimpleNamespace(ROOT=self.root, ID=re.compile(r'[a-z]+'),
                                      run_path=lambda *_: self.out)
        self.prepare = cleanup.enter_context(patch.object(experiment, '_prepare_inputs', side_effect=self._freeze))
        cleanup.enter_context(patch.object(experiment, 'exclusive', nullcontext))
        self.resource = cleanup.enter_context(patch.object(experiment, 'require_released'))
        cleanup.enter_context(patch.dict(os.environ))
        self.execute = cleanup.enter_context(patch.object(experiment, 'execute'))
        self.collect = cleanup.enter_context(patch.object(
            experiment, 'collect', return_value={'status': 'PASS', 'formal_sampling': False}))
        self.register = cleanup.enter_context(patch('e10_release.register'))

    def _freeze(self, root, out, profile, config):
        experiment.write(out/'source.json', {})
        experiment.write(out/'protocol.json', experiment.plan(profile))
        experiment.write(out/'configuration.json', experiment.read(config))
        experiment.write(out/'coordination.json', {'owner': experiment.read(experiment.read(config)['resource_owner'])})
        experiment.write(out/'configuration-lock.json', {'sha256': experiment.sha(out/'configuration.json'),
                                                          'coordination_sha256': experiment.sha(out/'coordination.json')})

    def call(self, action):
        self.args.action = action
        return experiment.lifecycle(self.args, self.runner)

    def snapshot(self):
        return {path.relative_to(self.out): path.read_bytes()
                for path in self.out.rglob('*') if path.is_file()}

    def registration_error(self):
        directory = self.root/'experiments/results/validation/e10-registration-errors'
        receipts = list(directory.glob('*.json'))
        self.assertEqual(len(receipts), 1)
        receipt = experiment.read(receipts[0])
        self.assertEqual(receipt['run_dir'], str(self.out.relative_to(self.root)))
        return receipt

    def test_prepare_then_run_once_without_refreezing(self):
        self.assertEqual(self.call('prepare'), 0)
        self.register.assert_not_called()
        self.args.e10_config = None
        self.assertEqual(self.call('run'), 0)
        self.prepare.assert_called_once()
        self.assertEqual(os.environ['TXPLANE_ACTIVITY_LOCK'], '/frozen/shared-lock')
        self.execute.assert_called_once_with(self.root, self.out)
        self.register.assert_called_once()
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'COMPLETED')
        original = self.snapshot()
        for action in ('prepare','run','all'):
            with self.subTest(action=action), self.assertRaises(ValueError):
                self.call(action)
            self.assertEqual(self.snapshot(), original)
        self.register.assert_called_once()

    def test_rejected_claims_preserve_prepared_batch_and_r00(self):
        self.call('prepare')
        original = self.snapshot()
        experiment.write(self.config, {'changed': True})
        with self.assertRaisesRegex(ValueError, 'configuration differs'):
            self.call('run')
        self.assertEqual(self.snapshot(), original)
        self.args.e10_config = None
        self.resource.side_effect = ValueError('shared activity busy')
        with self.assertRaisesRegex(ValueError, 'busy'):
            self.call('all')
        self.assertEqual(self.snapshot(), original)
        self.resource.side_effect = None
        index = index_path(self.root, 'r10-development')
        index.parent.mkdir(parents=True)
        experiment.write(index, {'entries': [{'experiment_id': 'E10', 'profile': 'quick', 'run_id': 'staged'}]})
        with self.assertRaisesRegex(ValueError, 'already registered'):
            self.call('run')
        self.assertEqual(self.snapshot(), original)
        self.execute.assert_not_called()
        self.register.assert_not_called()

    def test_wrong_coordination_rejected_for_new_and_historical_prepared_inputs(self):
        self.call('prepare')
        coordination = self.out/'coordination.json'
        experiment.write(coordination, {'owner': {'activity_lock': '/another/lock'}})
        with self.assertRaisesRegex(ValueError, 'frozen coordination changed'):
            self.call('run')
        experiment.write(self.out/'configuration-lock.json', {'sha256': experiment.sha(self.out/'configuration.json')})
        with self.assertRaisesRegex(ValueError, 'configured owner'):
            self.call('run')
        self.resource.assert_not_called()
        self.execute.assert_not_called()
        self.assertFalse((self.out/'execution-started.json').exists())
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'PREPARED')

    def test_nested_contender_cannot_replace_the_owners_outcome(self):
        self.call('prepare')

        def while_owned(*_):
            original = self.snapshot()
            with self.assertRaisesRegex(ValueError, 'already attempted'):
                self.call('run')
            self.assertEqual(self.snapshot(), original)

        self.execute.side_effect = while_owned
        self.call('run')
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'COMPLETED')
        self.assertFalse(list(self.out.glob('failure-*.json')))
        self.register.assert_called_once()

    def test_two_ready_processes_have_one_atomic_execution_claim(self):
        self.call('prepare')
        ready = Barrier(2)
        self.resource.side_effect = lambda owner: ready.wait(timeout=5)
        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [workers.submit(self.call, 'run') for _ in range(2)]
            errors = [attempt.exception() for attempt in attempts]
        self.assertEqual(sum(error is None for error in errors), 1)
        self.assertEqual(sum(isinstance(error, FileExistsError) for error in errors), 1)
        self.execute.assert_called_once()
        self.register.assert_called_once()
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'COMPLETED')
        self.assertFalse(list(self.out.glob('failure-*.json')))

    def test_registration_error_and_interruption_have_distinct_receipts(self):
        self.register.side_effect = RuntimeError('index unavailable')
        self.execute.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.call('all')
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'INTERRUPTED')
        self.assertIn('index unavailable', self.registration_error()['error'])
        self.assertEqual(len(list(self.out.glob('failure-*.json'))), 1)
        original = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'attempted batch'):
            self.call('run')
        self.assertEqual(self.snapshot(), original)

    def test_completed_execution_reports_registration_error_to_caller(self):
        self.register.side_effect = RuntimeError('index unavailable')
        with self.assertRaisesRegex(RuntimeError, 'index unavailable'):
            self.call('all')
        self.assertEqual(experiment.read(self.out/'completion.json')['status'], 'COMPLETED')
        self.assertIn('index unavailable', self.registration_error()['error'])
        self.assertFalse((self.out/'registration-error.json').exists())
        self.assertEqual(list(self.out.glob('failure-*.json')), [])

    def test_verify_and_report_regeneration_leave_receipts_untouched(self):
        self.call('all')
        before = self.snapshot()
        self.call('verify')
        self.collect.assert_called_with(self.root, self.out, persist=False, report_directory=None)
        self.call('plot')
        destination = self.collect.call_args.kwargs['report_directory']
        self.assertEqual(destination.parent, self.root/'experiments/results/validation')
        self.assertTrue(self.collect.call_args.kwargs['persist'])
        self.collect.side_effect = ValueError('native receipt differs')
        with self.assertRaisesRegex(ValueError, 'native receipt differs'):
            self.call('verify')
        self.assertEqual(self.snapshot(), before)
        self.register.assert_called_once()

    def test_prepared_state_cannot_be_published_directly(self):
        self.call('prepare')
        with self.assertRaisesRegex(ValueError, 'terminal E10'):
            register(self.root, self.out)
        self.assertFalse(index_path(self.root, 'r10-development').exists())
