"""Exercise public acquisition and saved-run routing without a native runner."""
from contextlib import nullcontext, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import e07_g3_r04 as g3
import e07_g3_sampling
import e07_g4 as g4
import e07_g4_sampling
import main


class PlacementDispatchTests(unittest.TestCase):
    def call(self, *argv):
        with patch('storage.maintenance_lock', return_value=nullcontext()), redirect_stdout(io.StringIO()):
            return main.cli(list(argv))

    def test_new_paper_rejects_incomplete_config_before_any_native_action(self):
        with patch('real_batch.lifecycle') as native, patch('e07_security.lifecycle') as legacy:
            for action in ('prepare', 'run', 'all'):
                with self.assertRaisesRegex(ValueError, '--e07-g3-config'):
                    self.call('--profile', 'paper', action, 'all', '--until', 'E07', '--run-id', 'example')
            for case, flag in ((g3.CASE, 'g3'), (g4.CASE, 'g4')):
                with self.assertRaisesRegex(ValueError, '--e07-' + flag + '-config'):
                    self.call('--profile', 'paper', 'all', 'E07', '--case', case, '--run-id', 'example')
            native.assert_not_called()
            legacy.assert_not_called()

    def test_new_public_plans_and_old_quick_routing(self):
        for case, owner, historical in ((g3.CASE, 'e07_g3_r04', 'e07_security'), (g4.CASE, 'e07_g4', 'e07_coin')):
            with self.subTest(case=case), patch(owner+'.lifecycle', return_value=0) as current, \
                    patch(historical+'.lifecycle', return_value=0) as legacy:
                self.assertEqual(self.call('--profile', 'paper', 'list', 'E07', '--case', case), 0)
                current.assert_called_once()
                self.assertEqual(self.call('--profile', 'quick', 'run', 'E07', '--case', case), 0)
                legacy.assert_called_once()

    def test_offline_routing_uses_saved_schema_and_accepts_historical_records(self):
        for case, owner, historical, schema in (
                (g3.CASE, 'e07_g3_r04', 'e07_security', g3.SCHEMA),
                (g4.CASE, 'e07_g4', 'e07_coin', 'txplane.e07.g4-r05-plan.v1')):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp, \
                    patch.object(main, 'RESULTS', Path(temp)), patch(owner+'.lifecycle', return_value=0) as current, \
                    patch(historical+'.lifecycle', return_value=0) as legacy:
                directory = Path(temp)/'E07/paper/archive'
                directory.mkdir(parents=True)
                for action in ('collect','verify','plot'):
                    argv = ['--profile','paper',action,'E07','--case',case,'--run-id','archive']
                    (directory/'registration.json').write_text(json.dumps(dict(schema='historical')))
                    self.assertEqual(self.call(*argv), 0)
                    (directory/'registration.json').write_text(json.dumps(dict(schema=schema)))
                    self.assertEqual(self.call(*argv), 0)
                self.assertEqual((legacy.call_count, current.call_count), (3, 3))
                if case == g3.CASE:
                    (directory/'registration.json').unlink()
                    (directory/'plan.json').write_text(json.dumps(dict(schema='txplane.e07.g3-x5-plan.v4')))
                    self.assertEqual(self.call(*argv), 0)
                    self.assertEqual(current.call_count,4)

    def test_sampler_refuses_superseded_revision_before_creating_output(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/'never-created'
            for key in ('sampling_revision', 'capacity_policy'):
                config = g3.current_config()
                del config[key]
                with self.assertRaisesRegex(ValueError, key):
                    e07_g3_sampling.run(config, out)
            with self.assertRaisesRegex(ValueError, 'sampling_revision=2'):
                e07_g4_sampling.sample(Path(temp), out, 'paper', config={'sampling_revision': 1})
            self.assertFalse(out.exists())

    def test_aggregate_dispatch_and_r06_exit_code(self):
        rows = [dict(id=g3.CASE, profiles=['paper']), dict(id=g4.CASE, profiles=['paper'])]
        with tempfile.TemporaryDirectory() as temp, patch.object(main, 'registries', return_value=[dict(id='E07', case_configs=rows)]), \
                patch.object(main, 'resolved', side_effect=lambda e,c,p,*args: dict(experiment_id=e['id'],case=c)), \
                patch.object(g3, 'lifecycle', return_value=0) as g3_run, patch.object(g4, 'lifecycle', return_value=0) as g4_run:
            root = Path(temp)
            (root/'resolved.json').write_text('{}')
            owner = root/'owner.json'; owner.write_text('{}')
            first = root/'g3.json'; second = root/'g4.json'
            first.write_text(json.dumps(g3.current_config() | dict(builds={k: temp for k in ('nr','gs','mixed')},
                admission=dict(path=str(owner),sha256=g3.sha(owner)))))
            second.write_text(json.dumps(dict(resource_owner=str(owner), build=temp, admission={key: temp for key in
                ('strict','off_gates','trace_build','trace_gates','calibration')})))
            self.assertEqual(self.call('--profile','paper','all','all','--until','E07','--run-id','example','--e07-g3-config',str(first),
                '--e07-g4-config',str(second)), 0)
            self.assertEqual((g3_run.call_args.args[0].run_id, g4_run.call_args.args[0].run_id), ('example-g3','example-g4'))
        with patch('e07_r06.run', return_value={'group_result':'fixture'}) as r06:
            self.assertEqual(self.call('--profile','quick','prepare','E07','--case','E07-COST-CLEANUP','--run-id',
                                       'r06-fixture','--e07-r06-owner','owner.json'), 0)
            r06.assert_called_once()
