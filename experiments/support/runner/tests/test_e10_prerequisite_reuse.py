"""Frozen-input reuse exercises the native reader, never its producer."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import e10_inputs as inputs
from e10_prepare import existing_prerequisite
from e10_provenance import sha
from test_source_applicability import source


def write(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,sort_keys=True)+'\n')


def seal(path,record):
    path.mkdir(parents=True,exist_ok=True);(path/'source.patch').write_bytes(b'')
    write(path/'source.json',dict(record,schema='txplane.source-provenance.v1',patch_sha256=sha(path/'source.patch')))


class FrozenPrerequisites(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.out=self.root/'experiments/results/prerequisites/inputs'
        self.original=source({'vm/src/lib.rs':'fn execute() {}','README.md':'old'})
        self.consumer=source({'vm/src/lib.rs':'fn execute() {}','README.md':'new'},'b')
        seal(self.out/'source',self.original)
        for name,(project,members) in inputs.FIXTURES.items():
            folder=self.out/'fixtures'/name;seal(folder/'source',self.original)
            (folder/'kernel.elf').write_bytes(b'kernel');(folder/'guest.bpa').write_bytes(name.encode())
            write(folder/'manifest.json',dict(project='contract-examples/'+project,members=list(members),
                source_sha256=sha(folder/'source/source.json'),configuration=dict(pgo=False),tools={'tool':'fixed'},
                artifacts={n:sha(folder/n) for n in ('kernel.elf','guest.bpa')}))
        driver=self.out/'generator/driver';driver.parent.mkdir();driver.write_bytes(b'generator')
        write(driver.parent/'build.json',dict(binary_sha256=sha(driver),options=dict(pgo=False)))
        write(driver.parent/'build.command.json',dict(argv=inputs.generator_command(),exit_code=0,outcome='finished'))
        self.jobs=[dict(id='minimal-p0',purpose='measurement',workload='minimal',count=2,seed=42,
                        conflict_rate='0',version_mode='ordered-version',shared_gas='false')]
        write(self.out/'schedule.json',dict(profile='paper',jobs=self.jobs))
        job=self.jobs[0];self.input=self.out/'inputs/minimal-p0/input.json'
        cfg=dict(count=2,seed=42,workload='minimal',object_bytes=4096,hot_objects=4,
                 conflict_rate=0.,shared_gas=False,version_mode='ordered-version')
        kernel=sha(self.out/'fixtures/minimal/kernel.elf');bpa=sha(self.out/'fixtures/minimal/guest.bpa')
        write(self.input,dict(manifest=dict(config=cfg,kernel_sha256=kernel,bpa_sha256=bpa),ordered_transactions=[{},{}]))
        self.index=[dict(job=job,file='inputs/minimal-p0/input.json',sha256=sha(self.input),kernel_sha256=kernel,bpa_sha256=bpa)]
        write(self.out/'inputs.json',self.index)
        write(self.input.parent/'exit.json',dict(returncode=0))
        write(self.input.parent/'command.json',dict(binary_sha256=sha(driver)))
        self.schedule=patch.object(inputs,'schedule',return_value=self.jobs).start()
        self.addCleanup(patch.stopall)

    def resolve(self,**kw):
        return existing_prerequisite(self.root,self.consumer,'inputs','paper',tools=kw.get('tools',{'tool':'fixed'}))

    def test_hit_reads_all_original_products_without_calling_producer_or_modifying_origin(self):
        before={str(p.relative_to(self.out)):sha(p) for p in self.out.rglob('*') if p.is_file()}
        with patch.object(inputs,'prepare',side_effect=AssertionError('producer must not execute')):
            result=self.resolve()
        self.assertTrue(result['hit'],result)
        self.assertEqual(result['verification']['inputs'],1)
        self.assertTrue(result['verification']['source_applicability']['applicable'])
        self.assertEqual(before,{str(p.relative_to(self.out)):sha(p) for p in self.out.rglob('*') if p.is_file()})

    def test_changed_seed_even_with_self_consistent_index_does_not_gain_reuse(self):
        changed=copy.deepcopy(self.jobs);changed[0]['seed']=43
        self.schedule.return_value=changed
        result=self.resolve();self.assertFalse(result['hit'])
        self.assertIn('protocol/parameters/seeds',result['rejected'][0]['reason'])

    def test_original_artifact_tool_and_missing_config_rejected(self):
        self.assertFalse(self.resolve(tools={'tool':'changed'})['hit'])
        path=self.out/'fixtures/fib/manifest.json';value=json.loads(path.read_text());del value['configuration'];write(path,value)
        self.assertFalse(self.resolve()['hit'])
        value['configuration']=dict(pgo=False);write(path,value)
        (self.out/'fixtures/minimal/kernel.elf').write_bytes(b'tampered')
        result=self.resolve();self.assertFalse(result['hit'])
        self.assertIn('artifact changed',result['rejected'][0]['reason'])

    def test_current_source_change_cannot_be_hidden_by_original_complete_files(self):
        self.consumer['files']['vm/src/lib.rs']='f'*64
        self.assertFalse(self.resolve()['hit'])

    def test_generator_flags_are_checked_even_if_source_and_products_are_identical(self):
        path=self.out/'generator/build.command.json';value=json.loads(path.read_text())
        value['argv']=[v.replace('software-mmu-only','host-mmu-only') for v in value['argv']]
        write(path,value)
        result=self.resolve();self.assertFalse(result['hit'])
        self.assertIn('generator compiler recipe',result['rejected'][0]['reason'])


if __name__=='__main__':unittest.main()
