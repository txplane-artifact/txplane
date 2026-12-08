import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from e07_plot_support import PREFIX, frozen_plot_environment


class FrozenPlotSupportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / 'checkout'
        self.root.mkdir()
        self.batch = self.base / 'batch'
        self.batch.mkdir()
        self.module = self.root / PREFIX / 'experiment_hooks.py'
        self.module.parent.mkdir(parents=True)
        self.module.write_text('VALUE = "recorded"\n')
        self.source = dict(base_commit='0' * 40, dirty=False,
                           files={PREFIX + 'experiment_hooks.py': self.sha(self.module)})
        self.save_source()

    @staticmethod
    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def save_source(self):
        (self.batch / 'source.json').write_text(json.dumps(self.source))

    def git(self, *arguments):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        return subprocess.check_output(['git', '-c', 'core.hooksPath=' + os.devnull,
            '-c', 'commit.gpgsign=false', '-c', 'user.name=Test fixture',
            '-c', 'user.email=fixture@localhost', *arguments], cwd=self.root, env=env,
            stderr=subprocess.PIPE, text=True).strip()

    def commit_original(self):
        self.git('init', '-q')
        self.git('add', '.')
        self.git('commit', '-qm', 'Recorded plotting dependency')
        self.source['base_commit'] = self.git('rev-parse', 'HEAD')
        self.save_source()

    def imported_value(self, environment):
        return subprocess.check_output([sys.executable, '-B', '-c',
            'import experiment_hooks; print(experiment_hooks.VALUE)'],
            cwd=environment['PYTHONPATH'], env=environment, text=True).strip()

    def test_legacy_replay_imports_only_recorded_files_and_cleans_temporary_copy(self):
        before = self.module.read_bytes()
        (self.module.parent / 'unrecorded.py').write_text('VALUE = "wrong"\n')
        with patch.dict(os.environ, {'PYTHONPATH': str(self.module.parent)}):
            with frozen_plot_environment(self.batch, self.root) as (environment, proof):
                imports = Path(environment['PYTHONPATH'])
                self.assertEqual(self.imported_value(environment), 'recorded')
                self.assertEqual(sorted(p.name for p in imports.iterdir()), ['experiment_hooks.py'])
                self.assertEqual(proof['files'], self.source['files'])
                self.assertEqual(proof['source_sha256'], self.sha(self.batch / 'source.json'))
                self.assertNotEqual(imports, self.module.parent)
        self.assertFalse(imports.exists())
        self.assertEqual(self.module.read_bytes(), before)

    def test_newer_working_tree_uses_original_git_bytes(self):
        self.commit_original()
        self.module.write_text('VALUE = "newer"\n')
        with frozen_plot_environment(self.batch, self.root) as (environment, proof):
            self.assertEqual(self.imported_value(environment), 'recorded')
            self.assertEqual(set(proof['origins'].values()), {'recorded-git-blob'})
        self.assertEqual(self.module.read_text(), 'VALUE = "newer"\n')

    def test_internal_source_symlink_is_copied_as_verified_bytes(self):
        target = self.root / 'shared_hook.py'
        self.module.replace(target)
        self.module.symlink_to(target)
        with frozen_plot_environment(self.batch, self.root) as (environment, proof):
            copied = Path(environment['PYTHONPATH']) / self.module.name
            self.assertFalse(copied.is_symlink())
            self.assertEqual(self.imported_value(environment), 'recorded')
            self.assertEqual(set(proof['origins'].values()), {'matching-working-tree-bytes'})

    def test_hash_mismatch_cannot_silently_use_newer_code(self):
        self.commit_original()
        self.source['files'][PREFIX + 'experiment_hooks.py'] = 'f' * 64
        self.save_source()
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            with frozen_plot_environment(self.batch, self.root):
                self.fail('unverified imports were exposed')

    def test_git_fallback_follows_recorded_internal_symlink_and_checks_target(self):
        name = PREFIX + 'experiment_hooks.py'
        target = self.module.parent / 'shared.py'
        self.module.replace(target)
        self.module.symlink_to('shared.py')
        self.source['layout'] = {name: dict(mode='120000', target='shared.py')}
        self.commit_original()
        target.write_text('VALUE = "newer"\n')
        with frozen_plot_environment(self.batch, self.root) as (environment, proof):
            self.assertEqual(self.imported_value(environment), 'recorded')
            self.assertFalse((Path(environment['PYTHONPATH']) / self.module.name).is_symlink())
            self.assertEqual(set(proof['origins'].values()), {'recorded-git-blob'})
        self.source['layout'][name]['target'] = '../../../../../outside.py'
        self.save_source()
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            with frozen_plot_environment(self.batch, self.root):
                self.fail('changed recorded link accepted')

    def test_recorded_symlink_cycle_does_not_loop_or_expose_link_contents(self):
        self.module.unlink()
        self.module.symlink_to('experiment_hooks.py')
        self.source['layout'] = {PREFIX + self.module.name:
                               dict(mode='120000', target=self.module.name)}
        self.commit_original()
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            with frozen_plot_environment(self.batch, self.root):
                self.fail('cyclic dependency accepted')

    def test_missing_uncommitted_original_is_rejected_without_executing_git(self):
        self.source['dirty'] = True
        self.save_source()
        self.module.unlink()
        with patch('e07_plot_support.subprocess.run') as git:
            with self.assertRaisesRegex(ValueError, 'do not resample'):
                with frozen_plot_environment(self.batch, self.root):
                    self.fail('missing original accepted')
            git.assert_not_called()

    def test_dependency_path_cannot_escape_snapshot(self):
        self.source['files'][PREFIX + '../unrecorded.py'] = 'f' * 64
        self.save_source()
        with self.assertRaisesRegex(ValueError, 'Invalid G1 plot dependency'):
            with frozen_plot_environment(self.batch, self.root):
                self.fail('escaping dependency accepted')


if __name__ == '__main__':
    unittest.main()
