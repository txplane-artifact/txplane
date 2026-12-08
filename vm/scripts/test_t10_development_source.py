#!/usr/bin/env python3
"""Development snapshots include working edits without mutating the source repo."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('dev_source', Path(__file__).with_name('prepare-t10-development-source.py'))
dev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev)


class SnapshotTests(unittest.TestCase):
    def test_staged_unstaged_added_deleted_ignored_and_executable_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            dev.git(root, 'init', '-q')
            for path, text in {'.gitignore': 'target/\n', 'staged.rs': 'old',
                               'unstaged.rs': 'old', 'deleted.rs': 'old',
                               'contract-examples/load/out/load.bpa': 'baseline'}.items():
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
            dev.git(root, 'add', '.')
            dev.git(root, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'baseline')
            head = dev.git(root, 'rev-parse', 'HEAD')
            (root / 'staged.rs').write_text('staged')
            dev.git(root, 'add', 'staged.rs')
            (root / 'unstaged.rs').write_text('working tree')
            (root / 'deleted.rs').unlink()
            (root / 'new.sh').write_text('#!/bin/sh\n')
            (root / 'new.sh').chmod(0o755)
            (root / 'target').mkdir()
            (root / 'target/ignored').write_text('ignored')
            (root / 'contract-examples/load/out/load.bpa').write_text('generated')
            status = dev.git(root, 'status', '--porcelain')
            index = dev.git(root, 'diff', '--cached', '--binary')
            snapshot = Path(tmp) / 'snapshot'
            report = dev.snapshot(root, snapshot)
            self.assertEqual((snapshot / 'staged.rs').read_text(), 'staged')
            self.assertEqual((snapshot / 'unstaged.rs').read_text(), 'working tree')
            self.assertFalse((snapshot / 'deleted.rs').exists())
            self.assertTrue((snapshot / 'new.sh').stat().st_mode & 0o111)
            self.assertFalse((snapshot / 'target/ignored').exists())
            self.assertEqual((snapshot / 'contract-examples/load/out/load.bpa').read_text(), 'generated')
            self.assertEqual(dev.git(snapshot, 'status', '--porcelain'), b'')
            self.assertEqual(dev.git(root, 'rev-parse', 'HEAD'), head)
            self.assertEqual(dev.git(root, 'status', '--porcelain'), status)
            self.assertEqual(dev.git(root, 'diff', '--cached', '--binary'), index)
            self.assertEqual(report['source_head'], head.decode().strip())
            self.assertEqual(report['source_dirty'], 1)
            self.assertNotEqual(report['snapshot_commit'], report['source_head'])
            # Warm snapshots retain both commit and mtimes: Cargo sees the same
            # source paths, while ignored intermediates survive source updates.
            (snapshot / 'target').mkdir(exist_ok=True)
            (snapshot / 'target/intermediate').write_text('cached compilation')
            timestamp = (snapshot / 'unstaged.rs').stat().st_mtime_ns
            warm = dev.snapshot(root, snapshot, reuse=True)
            self.assertTrue(warm['reused'])
            self.assertEqual(warm['snapshot_commit'], report['snapshot_commit'])
            self.assertEqual((snapshot / 'unstaged.rs').stat().st_mtime_ns, timestamp)
            (root / 'unstaged.rs').write_text('second edit')
            updated = dev.snapshot(root, snapshot, reuse=True)
            self.assertFalse(updated['reused'])
            self.assertEqual((snapshot / 'unstaged.rs').read_text(), 'second edit')
            self.assertEqual((snapshot / 'target/intermediate').read_text(), 'cached compilation')
            self.assertEqual(dev.git(root, 'rev-parse', 'HEAD'), head)
            regression = Path(tmp) / 'regression'
            dev.checkout(snapshot, regression, updated['snapshot_commit'])
            (regression / 'target').mkdir()
            (regression / 'target/compiled').write_text('keep')
            (regression / 'unstaged.rs').write_text('generated overwrite')
            dev.checkout(snapshot, regression, updated['snapshot_commit'])
            self.assertEqual((regression / 'unstaged.rs').read_text(), 'second edit')
            self.assertEqual((regression / 'target/compiled').read_text(), 'keep')
            with self.assertRaises(ValueError):
                dev.checkout(root, root, report['source_head'])

    def test_unignored_generated_outputs_are_not_copied_or_committed_on_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            dev.git(root, 'init', '-q')
            (root / 'input.rs').write_text('original')
            dev.git(root, 'add', '.')
            dev.git(root, '-c', 'user.name=test', '-c', 'user.email=test@invalid',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'baseline')
            generated = ('target/config/build-inputs.json',
                         'contract-examples/demo/modules/a/target-gen-meta/build.o',
                         'contract-examples/demo/modules/a/deps/0x1/package.abi',
                         'contract-examples/demo/.make/module-deps.modules_a.mk',
                         'contract-examples/demo/out/demo.bpa')
            for name in generated:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('generated')
            manual = root / 'contract-examples/demo/.make/manual.mk'
            manual.write_text('real build input')
            literal = 'input[1].rs'
            (root / literal).write_text('new source')
            original_status = dev.git(root, 'status', '--porcelain')
            index = (root / '.git/index').read_bytes()
            target = Path(tmp) / 'snapshot'
            report = dev.snapshot(root, target)
            self.assertEqual(set(report['changes']), {str(manual.relative_to(root)), literal})
            for name in generated:
                self.assertFalse((target / name).exists())
            cache = target / 'target/reused-cache.o'
            cache.parent.mkdir()
            cache.write_text('retain this cached output')
            cached_mtime = cache.stat().st_mtime_ns
            self.assertTrue(dev.snapshot(root, target, reuse=True)['reused'])
            (root / 'input.rs').write_text('edited')
            self.assertFalse(dev.snapshot(root, target, reuse=True)['reused'])
            self.assertEqual((target / 'input.rs').read_text(), 'edited')
            self.assertEqual(cache.stat().st_mtime_ns, cached_mtime)
            self.assertNotIn(b'target/reused-cache.o', dev.git(target, 'ls-files'))
            self.assertEqual((root / '.git/index').read_bytes(), index)
            (root / 'input.rs').write_text('original')
            self.assertEqual(dev.git(root, 'status', '--porcelain'), original_status)

    def test_hidden_index_edits_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            dev.git(root, 'init', '-q')
            (root / 'input.rs').write_text('original')
            dev.git(root, 'add', '.')
            dev.git(root, '-c', 'user.name=test', '-c', 'user.email=test@invalid',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'baseline')
            for flag in ('assume-unchanged', 'skip-worktree'):
                with self.subTest(flag=flag):
                    dev.git(root, 'update-index', '--' + flag, 'input.rs')
                    (root / 'input.rs').write_text('hidden edit')
                    with self.assertRaisesRegex(ValueError, 'hidden index flags'):
                        dev.snapshot(root, Path(tmp) / 'snapshot')
                    dev.git(root, 'update-index', '--no-' + flag, 'input.rs')
                    (root / 'input.rs').write_text('original')


if __name__ == '__main__':
    unittest.main()
