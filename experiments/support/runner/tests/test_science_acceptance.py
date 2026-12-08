"""Qualification cannot be obtained by selecting fewer cells or a winning curve."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from science_acceptance import result, semantic_profile, stage_record
from e07_g2_statistics import ACCEPTANCE_POLICY, measurement_status


class ScienceTests(unittest.TestCase):
    def test_every_obligation_must_be_recomputed(self):
        passed = result('finite matrix',dict(semantics=True,coverage=True))
        failed = result('finite matrix',dict(semantics=True,coverage=False))
        self.assertTrue(passed['science_pass'])
        self.assertFalse(failed['science_pass'])
        self.assertEqual(failed['science_acceptance']['missing'], ['coverage'])
        for outcome in (passed, failed):
            self.assertNotIn('paper_ready', outcome)
        for checks in ({},dict(semantics='PASS'),dict(semantics=1)):
            with self.assertRaises(ValueError):result('finite matrix',checks)

    def test_only_the_literal_legacy_placeholder_is_accepted_on_a_stage(self):
        before = dict(status='HOLD', paper_ready=False, missing=['samples'])
        self.assertEqual(stage_record(before), dict(status='HOLD', missing=['samples']))
        self.assertIn('paper_ready', before)
        for invalid in (True, 0, None, 'false'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                stage_record(dict(before, paper_ready=invalid))

    def test_functional_paper_does_not_repeat_latency_protocol(self):
        old=dict(name='paper',repetitions=30,warmup=5,seeds=[0,1,2])
        for group in ('E01','E08'):
            current=semantic_profile(group,group+'-A',old)
            self.assertEqual((current['repetitions'],current['warmup'],current['seeds']),(1,0,[0,1,2]))
        self.assertEqual(semantic_profile('E08','E08-F',old)['seeds'],[0])
        self.assertEqual(semantic_profile('E09','E09-X',old),old)
        self.assertEqual(old['repetitions'],30)

    def test_real_entry_accepts_only_the_registered_finite_profiles(self):
        from copy import deepcopy
        import main as runner
        from e08_batch import NATIVE
        for experiment in runner.registries():
            if experiment['id'] not in ('E01','E08'):continue
            for case in experiment['case_configs']:
                if experiment['id']=='E08' and case['id'] not in NATIVE:continue
                config=runner.resolved(experiment,case,runner.profile_config('paper'))
                runner.executable(config)
                bad=deepcopy(config);bad['profile']['repetitions']=2
                with self.assertRaises(ValueError):runner.executable(bad)

    def test_module_reuse_uses_the_selected_python_even_with_broken_system_python(self):
        import os
        import subprocess
        import tempfile
        root=Path(__file__).resolve().parents[4]
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            fake=out/'python3';fake.write_text('#!/bin/sh\nexit 91\n');fake.chmod(0o755)
            helper=out/'helper.py'
            helper.write_text('import sys\nif sys.argv[1] == "module-input": print("frozen-input")\n')
            makefile=out/'Makefile'
            makefile.write_text(f'SDK_ROOT := {root}/sdk-and-tools\nPROJECT_NAME := probe\n'
                                f'include {root}/scripts/txplane-module-reuse.mk\n')
            checked=subprocess.run(['make','-f',str(makefile),'artifacts',
                'TXPLANE_CONFIG_PYTHON='+sys.executable,'COMPILE_ID_HELPER='+str(helper)],
                cwd=out,env=dict(os.environ,PATH=str(out)+os.pathsep+os.environ['PATH']),capture_output=True,text=True)
            self.assertEqual(checked.returncode,0,checked.stderr)
            self.assertIn('Reusing probe artifacts',checked.stdout)

    def test_negative_result_is_valid_measurement_not_supported_hypothesis(self):
        self.assertEqual(measurement_status(dict(status='FAIL')),'PASS')
        self.assertEqual(measurement_status(dict(status='FAIL'),None),'ORDERING_NOT_MET')
        self.assertEqual(measurement_status(dict(status='NOT_MEASURED')),'PREPARED')
        with self.assertRaises(ValueError):measurement_status(dict(status='PASS'),'made-up')

    def test_new_native_replay_keeps_reversals_and_checks_registered_policy(self):
        import json
        import tempfile
        from e07_g2_native_control import verify_recorded
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            comparisons=[dict(baseline='copy',target='cow',saved_pct=-10)]
            (root/'manifest.json').write_text(json.dumps(dict(acceptance_policy=ACCEPTANCE_POLICY)))
            (root/'verification.json').write_text(json.dumps(dict(semantic_verification='PASS',
                acceptance_policy=ACCEPTANCE_POLICY,page_work_comparisons=1,page_work_nonpositive=1)))
            (root/'crossing-comparisons.json').write_text(json.dumps(comparisons))
            self.assertEqual(verify_recorded(root,[],comparisons,True),0)
            with self.assertRaises(ValueError):verify_recorded(root,[],[dict(comparisons[0],saved_pct=10)],True)
            (root/'manifest.json').write_text('{}')
            with self.assertRaises(ValueError):verify_recorded(root,[],comparisons,True)


if __name__=='__main__':unittest.main()
