"""Completed replay can resume reporting, but changed evidence cannot reuse it."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from e06 import e06_postprocess as post


class ReplayResumeTests(unittest.TestCase):
    def setUp(self):
        path = script_test_paths.ROOT / 'experiments/support/runner/e06_processing.py'
        spec = importlib.util.spec_from_file_location('e06_processing', path)
        pool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pool)
        self.modules = patch.dict(sys.modules, {'e06_processing': pool})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / 'output'
        self.output.mkdir()
        self.archive = self.output / 'archive'
        self.archive.mkdir()
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'sequence.json').write_text('{"sample":1}')
        self.retained = self.root / 'interrupted'
        self.retained.mkdir()
        (self.retained / 'sequence.json').write_text('{"partial":1}')
        post.save(self.archive / 'source-references.json', {
            'sources': [{'path': str(self.source)}],
            'retained': {'000-00': {'path': str(self.retained)}}})
        post.save(self.archive / 'acceptance.json', {
            'run_id': 'run-1', 'status': 'ARCHIVED_NOT_ADMITTED', 'gates': {'residual': False}})
        post.save(self.archive / 'archive-seal.json', {})
        self.operator = self.root / 'operator'
        self.operator.mkdir()
        (self.operator / 'validator.py').write_text('frozen validator')
        post.save(self.operator / 'operator.json', {
            'files': {'validator.py': post.digest(self.operator / 'validator.py')}})
        self.config = {'output': str(self.output), 'minimum_output_free_bytes': 0,
                       'operator': str(self.operator),
                       'operator_sha256': post.digest(self.operator / 'operator.json')}
        post.save(self.output / 'postprocess-binding.json', self.config)
        self.calls = []
        self.reports = []

    def command(self, action, archive, result):
        self.calls.append(action)
        self.assertEqual(action, 'verify')
        post.save(result, {'status': 'E06_ARCHIVE_REPRODUCED', 'run_id': 'run-1',
                           'acceptance_status': 'ARCHIVED_NOT_ADMITTED'})

    def run_pipeline(self, **kwargs):
        post.pipeline(self.config, command=kwargs.get('command', self.command),
                      reporter=kwargs.get('reporter', lambda a, r: self.reports.append(a)))

    def test_reporting_failure_resumes_without_repeating_successful_replay(self):
        def fail_report(*args):
            raise OSError('plot interrupted')
        with self.assertRaisesRegex(OSError, 'plot interrupted'):
            self.run_pipeline(reporter=fail_report)
        self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])
        self.assertEqual(len(self.reports), 1)
        self.assertEqual(post.read(self.output / 'status.json')['status'], 'COMPLETE_NOT_ADMITTED')

    def test_successful_restart_does_not_replay_or_read_raw_contents_again(self):
        self.run_pipeline()
        original_read = Path.read_bytes
        def no_raw_read(path):
            if path.is_relative_to(self.source) or path.is_relative_to(self.retained):
                self.fail('resume reread raw content')
            return original_read(path)
        with patch.object(Path, 'read_bytes', no_raw_read):
            self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])

    def test_changed_raw_retained_or_derived_input_requires_replay(self):
        for path in (self.source / 'sequence.json', self.retained / 'sequence.json',
                     self.archive / 'new-derived.json'):
            with self.subTest(path=path):
                self.run_pipeline()
                before = len(self.calls)
                path.write_text('{"changed":true}')
                self.run_pipeline()
                self.assertEqual(len(self.calls), before + 1)

    def test_replay_result_alone_is_not_a_completion_receipt(self):
        self.command('verify', self.archive, self.output / 'replay-result.json')
        self.calls.clear()
        self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])

    def test_corrupted_result_or_receipt_cannot_skip_replay(self):
        for name in ('replay-result.json', 'replay-completion.json'):
            with self.subTest(name=name):
                self.run_pipeline()
                before = len(self.calls)
                (self.output / name).write_text('{}')
                self.run_pipeline()
                self.assertEqual(len(self.calls), before + 1)

    def test_failed_replay_cannot_produce_a_reusable_completion(self):
        def fail(*args):
            raise ValueError('raw mismatch')
        with self.assertRaisesRegex(ValueError, 'raw mismatch'):
            self.run_pipeline(command=fail)
        self.assertFalse((self.output / 'replay-completion.json').exists())
        self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])

    def test_inputs_changed_during_replay_reject_completion(self):
        def mutate(action, archive, result):
            self.command(action, archive, result)
            (self.source / 'sequence.json').write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, 'changed during replay'):
            self.run_pipeline(command=mutate)
        self.assertEqual(self.reports, [])
        self.assertFalse((self.output / 'replay-completion.json').exists())

    def test_foreign_run_result_is_not_accepted(self):
        def foreign(action, archive, result):
            self.command(action, archive, result)
            value = post.read(result)
            value['run_id'] = 'another-run'
            post.save(result, value)
        with self.assertRaisesRegex(ValueError, 'does not match acceptance'):
            self.run_pipeline(command=foreign)
        self.assertEqual(self.reports, [])

    def test_changed_operator_cannot_reuse_replay(self):
        self.run_pipeline()
        (self.operator / 'validator.py').write_text('changed validator')
        with self.assertRaisesRegex(ValueError, 'operator'):
            self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])

    def test_restoring_raw_mtime_does_not_hide_content_change(self):
        self.run_pipeline()
        path = self.source / 'sequence.json'
        before = path.stat()
        path.write_text('{"sample":2}')
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.run_pipeline()
        self.assertEqual(self.calls, ['verify', 'verify'])

    def test_host_restart_invalidates_receipt(self):
        self.run_pipeline()
        original_read = Path.read_text
        def new_boot(path, *args, **kwargs):
            if str(path) == '/proc/sys/kernel/random/boot_id':
                return 'different-boot'
            return original_read(path, *args, **kwargs)
        with patch.object(Path, 'read_text', new_boot):
            self.run_pipeline()
        self.assertEqual(self.calls, ['verify', 'verify'])

    def test_dependency_checkout_is_checked_even_when_replay_can_be_reused(self):
        manifest = post.read(self.operator / 'operator.json')
        repository = str(self.root / 'repository')
        manifest.update(measurement_repository=repository, measurement_commit='frozen-commit')
        post.save(self.operator / 'operator.json', manifest)
        self.config.update(repository=repository, operator_sha256=post.digest(self.operator / 'operator.json'))
        post.save(self.output / 'postprocess-binding.json', self.config)
        with patch.object(post.subprocess, 'check_output', side_effect=['frozen-commit', '', 'frozen-commit', '']):
            self.run_pipeline()
        for responses in (['changed-commit'], ['frozen-commit', ' M validator.py']):
            with self.subTest(responses=responses), patch.object(post.subprocess, 'check_output', side_effect=responses):
                with self.assertRaisesRegex(ValueError, 'repository changed'):
                    self.run_pipeline()
        self.assertEqual(self.calls, ['verify'])


if __name__ == '__main__':
    unittest.main()
