"""Admission and denominator tests; fixtures here are not experimental vectors."""
from copy import deepcopy
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_inventory as inventory
import control_workloads as workload


class ControlWorkloadTests(unittest.TestCase):
    def test_frozen_matrix_never_admits_an_unexecuted_experiment(self):
        selected = workload.plan("quick")
        self.assertEqual(len(selected["vectors"]), 143)
        status = workload.readiness()
        self.assertEqual(status["status"], "INCOMPLETE")
        self.assertFalse(status["admitted"])
        self.assertFalse(status["implementation_complete"])
        self.assertFalse(status["science_pass"])
        self.assertTrue(status["frozen_matrix_present"])
        with patch.object(workload, "plan", return_value={"fake_presence_for_unit_test": True}):
            self.assertFalse(workload.readiness()["admitted"])

    def test_draft_cannot_be_passed_to_executable_request(self):
        draft = workload.draft_plan("paper")
        self.assertEqual(draft["seeds"], [0, 1, 2])
        self.assertEqual(draft["trace_scope"], "security-only")
        self.assertFalse(draft["admitted"])
        self.assertEqual([v["mode"] for v in draft["normal_draft"]["vectors"]],
                         [0, 1, 14, 15, 16, 17, 18, 0, 0])
        self.assertEqual(draft["normal_draft"]["vectors"][-1]["covers"], ["normal", "callback-return"])
        with self.assertRaisesRegex(ValueError, "draft is not an executable"):
            workload.request(draft, ["core-normal"], "unit-only", 0, {}, {})

    def test_denominator_does_not_come_from_vectors(self):
        dummy = {"id": "unit-only", "path_targets": ["invented-target"], "case_ids": ["E04-COVER"]}
        with patch.object(workload, "vectors", return_value=[dummy]), patch.object(workload, "sha", return_value="0" * 64):
            selected = workload.plan("quick")
        with patch.object(workload, "vectors", return_value=[]), patch.object(workload, "sha", return_value="0" * 64):
            empty = workload.plan("quick")
        self.assertEqual(selected["case_targets"], inventory.coverage_targets())
        self.assertEqual(selected["coverage_target"], empty["coverage_target"])
        self.assertNotIn("invented-target", selected["coverage_target"])
        self.assertIn("object/cross-page-store", selected["case_targets"]["E04-COVER"])
        self.assertIn("app/liquidation/callback-return", selected["case_targets"]["E04-ATTACK-APP-LIQUIDATION"])

    def test_empty_or_normal_only_json_does_not_replace_full_matrix(self):
        original = workload.WORKLOAD
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            for name in ("contract.json", "inventory.json"):
                (temp / name).write_bytes((original / name).read_bytes())
            (temp / "vectors.json").write_text("[]")
            with patch.object(workload, "WORKLOAD", temp):
                with self.assertRaisesRegex(workload.IncompleteControlExperiment, "empty/duplicate"):
                    workload.vectors()
                (temp / "vectors.json").write_text(json.dumps([dict(id="normal", family="control")]))
                with self.assertRaisesRegex(workload.IncompleteControlExperiment, "missing attack family"):
                    workload.vectors()
                (temp / "vectors.json").write_text("{incomplete")
                with self.assertRaisesRegex(workload.IncompleteControlExperiment, "frozen input is invalid"):
                    workload.vectors()

    def test_request_is_security_scope_and_omits_oracle_predictions(self):
        # An in-memory unit fixture isolates serialization; no producer is called here.
        row = dict(id="unit-normal", family="control", case_ids=["E04-EFFECT"], path_targets=["effect/single-stage"],
                   recipe=deepcopy(workload.draft_plan()["normal_draft"]["vectors"][0]["recipe"]), mutation=None,
                   expected={"outcome": "commit"}, workload="core")
        selected = dict(schema="txplane.control-security.plan.v1", profile="quick", seeds=[0], vectors=[row],
                        probe_modes=["off", "count", "trace"], contract_id="unit-only", source_contract_sha256="0" * 64)
        artifacts = {"kernel": {"path": "unit-only", "sha256": "0" * 64}}
        with patch.object(workload, "plan", return_value=selected):
            request = workload.request(selected, [row["id"]], "unit-only", 0, artifacts, {})
            self.assertEqual(request["vectors"][0]["trace_scope"], "security-only")
            self.assertNotIn("expected", request["vectors"][0])
            self.assertEqual(workload.check_request(request, selected), request)
            changed = deepcopy(request); changed["vectors"][0]["trace_scope"] = "full"
            with self.assertRaisesRegex(ValueError, "changed frozen"):
                workload.check_request(changed, selected)
            with self.assertRaisesRegex(ValueError, "empty/missing"):
                workload.check_request({"vectors": []}, selected)


if __name__ == "__main__":
    unittest.main()
