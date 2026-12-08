"""Unified E04 entrypoint must expose incomplete work without making a run."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_experiment as experiment
import control_workloads as workload
from control_inventory import require


class ControlExperimentTests(unittest.TestCase):
    def args(self, **changes):
        return SimpleNamespace(**(dict(profile="paper", jobs=4, case=None, skip_existing=False,
                                       action="all", dry_run=True) | changes))

    def test_preview_preserves_denominators_and_has_no_claimed_cost(self):
        with patch.object(experiment, "host_budget", return_value={"workers": 4}), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(experiment.lifecycle(self.args(), SimpleNamespace(require=require)), 0)
        record = json.loads(output.getvalue())
        self.assertFalse(record["admitted"])
        self.assertFalse(record["science_pass"])
        self.assertEqual(record["logical_case_count"], 6)
        self.assertEqual(record["sampling"], {"seeds": [0, 1, 2], "repetitions": 1, "warmup": 0})
        self.assertIsNone(record["frozen_execution_count"])
        self.assertEqual(record["efficiency"]["status"], "UNMEASURED")
        self.assertEqual(record["coverage_denominators"], {k: len(v) for k, v in workload.draft_plan("paper")["case_targets"].items()})

    def test_verified_engineering_never_promotes_incomplete_science(self):
        import re
        import control_closeout
        runner = SimpleNamespace(require=require,ID=re.compile('[a-z-]+'),
                                 run_path=lambda *_:Path('/unused-e04-batch'))
        result=dict(status='INCOMPLETE',engineering_status='PASS',science_pass=False)
        with patch.object(experiment, "host_budget", return_value={"workers": 1}), \
             patch.object(control_closeout,'collect',return_value=result), redirect_stdout(io.StringIO()) as output:
            rc=experiment.lifecycle(self.args(action='collect',dry_run=False,run_id='test-run'),runner)
        self.assertEqual(rc,2)
        self.assertFalse(json.loads(output.getvalue())['science_pass'])

    def test_scientific_matrix_cannot_hide_unproved_external_target_or_history(self):
        import control_closeout
        cases={case:dict(status='PASS') for case in workload.CASES}
        science=dict(status='PASS',interactions=dict(status='PASS'))
        good=dict(status='PASS')
        args=(cases,science,True,good,good,good,[good],[],good)
        self.assertTrue(control_closeout.e04_science_gate(*args))
        cases['E04-COVER']=dict(status='INCOMPLETE',unknown=['check/object-access/Grant'])
        self.assertFalse(control_closeout.e04_science_gate(*args))
        cases['E04-COVER']=dict(status='PASS')
        science['interactions']=dict(status='INCOMPLETE')
        self.assertFalse(control_closeout.e04_science_gate(*args))

    def test_strict_evidence_uses_the_stable_scripts_backend_directory(self):
        import control_closeout
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'strict-t1-t10'
            run=root/'software-mmu'/'run-test'
            run.mkdir(parents=True)
            self.assertEqual(control_closeout.strict_run(temporary),run)
            extra=root/'host-mmu'
            extra.mkdir()
            with self.assertRaisesRegex(ValueError,'exactly one real backend'):
                control_closeout.strict_run(temporary)
            extra.rmdir()
            (root/'software-mmu'/'run-other').mkdir()
            with self.assertRaisesRegex(ValueError,'exactly one complete run'):
                control_closeout.strict_run(temporary)

    def test_causal_resume_reuses_sealed_build_but_never_retries_failed_run(self):
        import control_closeout as closeout
        import control_counterfactual as causal
        import control_h0
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)
            mutants=directory/'counterfactual-build';mutants.mkdir()
            (mutants/'seal.json').write_text('{}')
            config=dict(inputs={},schedule=[],science_plan=None)
            with patch.object(closeout,'prepared',return_value=(config,{})), \
                 patch.object(closeout,'check_seal'), patch.object(closeout,'seal'), \
                 patch.object(closeout.control_family, 'launch'), patch.object(control_h0,'execute'), \
                 patch.object(causal,'check_mutants') as checked, \
                 patch.object(causal,'build') as built, patch.object(causal,'validate') as validated:
                closeout.execute(directory,1,resume=True)
                checked.assert_called_once_with(directory/'build',mutants)
                built.assert_not_called()
                validated.assert_called_once()
                runs=directory/'counterfactual-runs';runs.mkdir()
                (runs/'report.json').write_text('{"status":"FAIL"}')
                validated.reset_mock()
                with self.assertRaisesRegex(ValueError,'cannot be retried'):
                    closeout.execute(directory,1,resume=True)
                validated.assert_not_called()


if __name__ == "__main__":
    unittest.main()
