"""Transport fixtures: original locators are absent and no VM is executed."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import e07_g3_r04_admission as admission
import e07_g3_sampling as sampling
from e07_g3_execution import verify_command
from test_e07_g3_r04_archive import build, process_fixture, put


class ArchiveRelocation(unittest.TestCase):
    def exercise(self, failed=False):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            builds={family:build(root/'builds'/family,family) for family in ('mixed','nr','gs')}
            old=Path('/unavailable-g3-original')
            old_builds={family:str(old/'builds'/family) for family in builds}
            config=dict(protocol_version=4,mode='four-positions',builds=old_builds)
            plan=dict(config=config,runner_sha256=admission.sha(Path(sampling.__file__)),
                      cpu=2,sampling_directory=str(old/'sampling'))
            directory=root/'sampling';put(directory/'plan.json',plan)
            scenario=SimpleNamespace(id='fixture',rule='MixedStateScanV2')
            request=dict(artifact=dict(path=str(old/'kernel.elf'),sha256='a'*64),
                         vectors=[dict(probe='off')],payload='TOOL TEST')
            for block in range(12):
                for place in sampling.PLACEMENTS:
                    cell=directory/'fixture'/f'{block:02}'/place
                    put(cell/'request.json',request);put(cell/'raw.jsonl','TOOL TEST raw\n')
                    process_fixture(cell,builds['mixed'],scenario,place,
                        original_build=Path(old_builds['mixed']),original_directory=old/'sampling/fixture'/f'{block:02}'/place)
            if failed:
                path=directory/'fixture/00/kernel-builtin/commands.json'
                commands=admission.read(path);commands[0]['exit_code']=1;put(path,commands)
            evidence=dict(files={p.relative_to(root).as_posix():admission.sha(p)
                                 for p in directory.rglob('*') if p.is_file()})
            relocated=dict(config,builds={key:str(value) for key,value in builds.items()})
            opened=Path.open
            def guard(path,*args,**kwargs):
                self.assertFalse(path.is_relative_to(old),'oracle tried to read original evidence')
                return opened(path,*args,**kwargs)
            def resolve(path):
                path=Path(path);self.assertTrue(path.is_relative_to(old))
                return root/path.relative_to(old)
            def expected(actual,sc,place,block,config):
                self.assertEqual(actual,builds['mixed'])
                self.assertEqual(config,relocated)
                return dict(request,artifact=dict(path=str(root/'kernel.elf'),sha256='a'*64))
            def verify(cell,sc,place,*,process,config):
                self.assertEqual(config,plan['config'])
                result=verify_command(cell,admission.read(cell/'request.json'),**process)
                return dict(scenario='fixture',placement=place,process=result)
            with patch.object(Path,'open',guard),patch.object(sampling,'validate_plan_protocol'), \
                 patch.object(sampling,'selected_scenarios',return_value=[scenario]), \
                 patch.object(sampling,'verify_host_cell'),patch.object(sampling,'request_for',side_effect=expected), \
                 patch.object(sampling,'verify_cell',side_effect=verify), \
                 patch.object(sampling,'summarize',side_effect=lambda cells,config:dict(status='PASS',cells=len(cells))):
                return admission.replay_schedule(root,evidence,'sampling',relocated,'four-positions',builds,
                                                 path_resolver=resolve)

    def test_relocated_schedule_uses_delivered_builds_and_original_invocations(self):
        self.assertEqual(self.exercise(),dict(status='PASS',cells=48))

    def test_relocation_does_not_hide_failed_original_process(self):
        with self.assertRaisesRegex(ValueError,'failed/incomplete process'):
            self.exercise(failed=True)


if __name__=='__main__':unittest.main()
