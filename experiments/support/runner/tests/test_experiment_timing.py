import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import experiment_timing as timing


class Timing(unittest.TestCase):
    def test_nested_durations_percentages_and_storage(self):
        with tempfile.TemporaryDirectory() as folder:
            log=Path(folder)/'times.md';binary=Path(folder)/'driver';binary.write_bytes(b'12345')
            with patch.dict(os.environ,TXPLANE_TIMING_LOG=str(log)),patch.object(timing,'audit_clock',side_effect=[0,2,5,10]):
                with timing.stage('Experiment entry','E09'):
                    with timing.stage('Compile','shared adapter',paths=[binary]):pass
            text=log.read_text();rows=[json.loads(line) for line in log.with_suffix('.jsonl').read_text().splitlines()]
            child=rows[1];root=rows[0]
            self.assertEqual(child['parent'],root['id']);self.assertEqual(child['experiment'],root['id'])
            self.assertIn('30.00%',text);self.assertIn('100.00%',text)
            self.assertIn('5 B',text);self.assertIn(str(binary),text)
            self.assertEqual(rows[2]['seconds'],3);self.assertEqual(rows[3]['seconds'],10)

    def test_failed_stage_is_visible_and_context_restored(self):
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,TXPLANE_TIMING_LOG=folder+'/times.md'):
            previous=os.environ.get('TXPLANE_TIMING_CONTEXT')
            with self.assertRaises(RuntimeError):
                with timing.stage('Prepare','bad input'):raise RuntimeError('bad')
            self.assertEqual(os.environ.get('TXPLANE_TIMING_CONTEXT'),previous)
            self.assertIn('FAILED',Path(folder,'times.md').read_text())

    def test_detached_oracle_never_writes_to_its_sealed_tree(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(tempfile, 'gettempdir', return_value=temp), \
             patch.dict(os.environ,{},clear=True),patch('workspace_paths.repository_root',return_value=None):
            (Path(temp)/'txplane-experiment-timing').touch()
            destination=timing.destination()
            self.assertEqual(timing.destination(), destination)
            self.assertEqual(destination.parent.stat().st_mode & 0o777, 0o700)
            with timing.stage('Review', 'offline'):
                pass
            self.assertTrue(destination.is_file())
            self.assertNotIn('experiments',destination.parts)

    def test_complete_source_export_without_git_stays_immutable(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/'Cargo.toml').write_text('[workspace]\n')
            (root/'chain').mkdir();(root/'chain/Cargo.toml').write_text('[package]\n')
            with patch.dict(os.environ,{},clear=True),patch('workspace_paths.repository_root',return_value=root):
                self.assertFalse(timing.destination().is_relative_to(root))
                (root/'.git').write_text('gitdir: /some/worktree\n')
                self.assertTrue(timing.destination().is_relative_to(root))

    def test_child_in_other_directory_inherits_default_log_and_experiment(self):
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ):
            log=Path(folder)/'times.md'
            os.environ.pop('TXPLANE_TIMING_LOG',None)
            os.environ.pop('TXPLANE_TIMING_CONTEXT',None)
            os.environ['PYTHONPATH']=str(Path(timing.__file__).parent)
            with patch.object(timing,'destination',return_value=log):
                with timing.stage('Experiment entry','E03'):
                    subprocess.run([sys.executable,'-B','-c',
                        'from experiment_timing import stage\nwith stage("Verification", "child"): pass'],
                        cwd=folder,check=True,capture_output=True,timeout=20)
            self.assertNotIn('TXPLANE_TIMING_LOG',os.environ)
            self.assertNotIn('TXPLANE_TIMING_CONTEXT',os.environ)
            rows=[json.loads(line) for line in log.with_suffix('.jsonl').read_text().splitlines()]
            self.assertEqual([row['event'] for row in rows],['START','START','END','END'])
            self.assertEqual(rows[1]['experiment'],rows[0]['id'])
            self.assertEqual(rows[1]['parent'],rows[0]['id'])
            self.assertNotEqual(rows[1]['pid'],rows[0]['pid'])

    def test_log_failure_restores_context_and_relative_destination(self):
        for failed_event in ('START','END'):
            with self.subTest(event=failed_event),patch.dict(os.environ,TXPLANE_TIMING_LOG='relative.md'):
                previous_context=os.environ.get('TXPLANE_TIMING_CONTEXT');previous_active=timing._ACTIVE.get()
                def emit(row,path):
                    if row['event']==failed_event:raise OSError('disk full')
                with patch.object(timing,'emit',side_effect=emit),self.assertRaises(OSError):
                    with timing.stage('Prepare','unwritable log'):pass
                self.assertEqual(os.environ['TXPLANE_TIMING_LOG'],'relative.md')
                self.assertEqual(os.environ.get('TXPLANE_TIMING_CONTEXT'),previous_context)
                self.assertEqual(timing._ACTIVE.get(),previous_active)

    def test_unclosed_child_has_unknown_percentage_after_parent_finishes(self):
        with tempfile.TemporaryDirectory() as folder:
            log=Path(folder)/'times.md'
            timing.emit(dict(id='root',experiment='root',event='START',stage='Experiment entry',task='E09'),log)
            timing.emit(dict(id='child',parent='root',experiment='root',event='START',stage='Compile',task='killed'),log)
            timing.emit(dict(id='root',experiment='root',event='END',seconds=10,status='INTERRUPTED'),log)
            child=next(line for line in log.read_text().splitlines() if 'killed' in line)
            self.assertIn('Unfinished: duration unknown',child)
            self.assertIn('| — | — |',child)
            self.assertNotIn('%',child)

    def test_allocated_disk_bytes_do_not_double_count_hardlinks(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);file=root/'driver';file.write_bytes(b'payload')
            os.link(file,root/'same-driver')
            row,=timing.storage([root],recursive=True)
            self.assertEqual(row['files'],2);self.assertEqual(row['bytes'],14)
            self.assertEqual(row['allocated_bytes'],file.stat().st_blocks*512)


if __name__=='__main__':unittest.main()
