"""Pure rejection checks for the existing PGO builder's frozen input list."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[4]
spec=importlib.util.spec_from_file_location('e10_pgo_recipe',ROOT/'experiments/parallel/build-process-pgo.py')
recipe=importlib.util.module_from_spec(spec);spec.loader.exec_module(recipe)


class PgoInputs(unittest.TestCase):
    def test_freeze_copies_cargo_inputs_outside_the_static_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = 'kernel/gkostd/Cargo.toml'
            manifest = root/name
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[package]\nname = "gkostd"\nversion = "1.0.0"\n')
            inputs = {name: recipe.sha(manifest)}
            with patch.object(recipe, 'ROOT', root), patch.object(recipe, 'source_files', return_value=inputs), \
                    patch.object(recipe, 'current_inputs', return_value=inputs), \
                    patch.object(recipe, 'build_inputs', side_effect=lambda root, paths: {name: paths[name]}), \
                    patch.object(recipe, 'capture', return_value='test'):
                frozen = recipe.freeze(root/'snapshot')
            self.assertEqual(frozen['files'], inputs)
            self.assertEqual((root/'snapshot'/name).read_bytes(), manifest.read_bytes())

    def inputs(self):
        return [dict(manifest=dict(config=dict(workload=name,count=2,conflict_rate=0,shared_gas=False),
                                  conflicts=dict(rates=dict(business=0,gas=0,binding=0,allocator=0,any=0))),
                     ordered_transactions=['first','second']) for name in ('minimal','object-update')]

    def validate(self,values):
        with tempfile.TemporaryDirectory() as temporary:
            paths=[]
            for i,value in enumerate(values):
                path=Path(temporary)/f'{i}.json';path.write_text(json.dumps(value));paths.append(path)
            return recipe.training_inputs(paths)

    def test_both_workloads_have_equal_transaction_weights(self):
        rows=self.validate(self.inputs())
        self.assertEqual([r['workload'] for r in rows],['minimal','object-update'])
        self.assertEqual([r['count'] for r in rows],[2,2])

    def test_weight_change_duplicate_actual_conflict_and_shared_gas_rejected(self):
        for mutate in ('weight','duplicate','actual-conflict','shared-gas'):
            values=self.inputs()
            if mutate=='weight':
                values[1]['ordered_transactions'].append('third');values[1]['manifest']['config']['count']=3
            elif mutate=='duplicate':values[1]['manifest']['config']['workload']='minimal'
            elif mutate=='actual-conflict':values[1]['manifest']['conflicts']['rates']['binding']=1
            else:values[1]['manifest']['config']['shared_gas']=True
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.validate(values)


if __name__=='__main__':unittest.main()
