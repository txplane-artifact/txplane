"""TOOL TESTS for process evidence; no fixture here is an executed VM result."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from e07_g3_execution import verify_command
from e07_security import sha


class ProcessEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.directory = self.root / 'sample'; self.directory.mkdir()
        self.build = self.root / 'build'; self.build.mkdir()
        self.driver = self.build / 'plain-off-driver'
        self.driver.write_text('TOOL TEST executable identity only')
        (self.build/'resolved.json').write_text(json.dumps(dict(compiled_probe='off',
            files={self.driver.name: sha(self.driver)})))
        self.request = dict(vectors=[dict(probe='off')], marker='TOOL TEST')
        (self.directory/'request.json').write_text(json.dumps(self.request))
        (self.directory/'raw.jsonl').write_text('{"marker":"TOOL TEST complete footer before failed fsync"}\n')
        (self.directory/'command-000.log').write_text('TOOL TEST process log\n')
        self.commands = [dict(argv=['env','-u','TXPLANE_CACHE_ROOT',str(self.driver),
            '--control-sequence',str(self.directory/'request.json'),str(self.directory/'raw.jsonl')],
            cwd=str(self.root), environment={}, elapsed_seconds=1.0, exit_code=0,
            outcome='finished', log='command-000.log')]
        self.write(self.commands)

    def write(self, commands):
        (self.directory/'commands.json').write_text(json.dumps(commands))

    def test_complete_footer_never_overrides_failed_process(self):
        proof = verify_command(self.directory,self.request,self.driver)
        self.assertEqual(proof['driver']['sha256'],sha(self.driver))
        self.assertEqual(set(proof['files']),{'commands.json','command-000.log'})
        for exit_code,outcome in ((1,'finished'),(-9,'finished'),(0,'timeout'),(False,'finished')):
            commands=copy.deepcopy(self.commands); commands[0].update(exit_code=exit_code,outcome=outcome)
            self.write(commands)
            with self.assertRaisesRegex(ValueError,'failed/incomplete'):
                verify_command(self.directory,self.request,self.driver)

    def test_exact_invocation_logs_and_driver_identity_are_required(self):
        for index,value in ((3,str(self.build/'host-off-driver')),
                            (5,str(self.directory/'other-request.json')),
                            (6,str(self.directory/'other-raw.jsonl'))):
            commands=copy.deepcopy(self.commands); commands[0]['argv'][index]=value
            self.write(commands)
            with self.assertRaisesRegex(ValueError,'frozen driver/request/raw'):
                verify_command(self.directory,self.request,self.driver)
        commands=copy.deepcopy(self.commands); commands[0]['environment']={'TXPLANE_SEMANTIC_OVERRIDE':'1'}
        self.write(commands)
        with self.assertRaisesRegex(ValueError,'environment'):
            verify_command(self.directory,self.request,self.driver)
        self.write(self.commands)
        (self.directory/'command-001.log').write_text('unrecorded failed retry')
        with self.assertRaisesRegex(ValueError,'unrecorded'):
            verify_command(self.directory,self.request,self.driver)
        (self.directory/'command-001.log').unlink()
        self.driver.write_text('changed TOOL TEST driver')
        with self.assertRaisesRegex(ValueError,'sealed build'):
            verify_command(self.directory,self.request,self.driver)

    def test_relocation_checks_original_locators_without_running_command(self):
        relocated=self.root/'moved'; shutil.copytree(self.directory,relocated)
        moved_build=self.root/'moved-build'; shutil.copytree(self.build,moved_build)
        expected=verify_command(self.directory,self.request,self.driver)
        proof=verify_command(relocated,self.request,moved_build/self.driver.name,
            original_directory=self.directory,original_driver=self.driver)
        self.assertEqual(proof,expected)
        with self.assertRaisesRegex(ValueError,'frozen driver/request/raw'):
            verify_command(relocated,self.request,moved_build/self.driver.name)

    def test_declared_cpu_requires_exact_explicit_taskset_binding(self):
        # Gates without a declared timing CPU retain the original invocation.
        verify_command(self.directory,self.request,self.driver)
        with self.assertRaisesRegex(ValueError,'taskset CPU'):
            verify_command(self.directory,self.request,self.driver,expected_cpu=4)
        commands=copy.deepcopy(self.commands)
        commands[0]['argv'][3:3]=['taskset','-c','4']
        self.write(commands)
        verify_command(self.directory,self.request,self.driver,expected_cpu=4)
        with self.assertRaisesRegex(ValueError,'taskset CPU'):
            verify_command(self.directory,self.request,self.driver,expected_cpu=3)
        with self.assertRaisesRegex(ValueError,'invalid frozen process CPU'):
            verify_command(self.directory,self.request,self.driver,expected_cpu=False)

    def test_prior_build_commands_are_explicit_and_all_must_succeed(self):
        commands=copy.deepcopy(self.commands)
        commands[0]['log']='command-001.log'
        commands.insert(0,dict(argv=['cargo','build'],cwd=str(self.root),environment={},
            elapsed_seconds=1.0,exit_code=0,outcome='finished',log='command-000.log'))
        (self.directory/'command-001.log').write_text('TOOL TEST execution log')
        self.write(commands)
        with self.assertRaisesRegex(ValueError,'command count'):
            verify_command(self.directory,self.request,self.driver)
        verify_command(self.directory,self.request,self.driver,allow_setup=True)
        commands[0]['exit_code']=1; self.write(commands)
        with self.assertRaisesRegex(ValueError,'failed/incomplete'):
            verify_command(self.directory,self.request,self.driver,allow_setup=True)


if __name__=='__main__':
    unittest.main()
