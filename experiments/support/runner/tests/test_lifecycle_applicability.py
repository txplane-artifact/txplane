"""Applicability is an auditable inventory, never a gate waiver or zero cost."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lifecycle_cost import analyze
from lifecycle_protocol import make_plan
from t6_scan import encoded, sha
from test_lifecycle_protocol import fixture


def bound_sequence(*, module=False, recovery=False, probe=None):
    value = fixture(module=module)
    if not recovery:
        value["transactions"][3]["role"] = "measure"
    steps = [{"role": row["role"]} for row in value["transactions"][1:]]
    value["lifecycle_cost_plan"] = make_plan(steps)
    value["lifecycle_observation"]["denominator_transaction_ids"] = value["lifecycle_cost_plan"]["denominator"]["transaction_ids"][:]
    config = {"probe_policy": "workload-measurement"}
    if probe is not None:
        config["host_stage_probe"] = probe
    request = {"schema": "txplane.workload-sequence.request.v2", "steps": steps,
               "diagnostic": False, "module_input": {"sha256": "a" * 64} if module else None,
               "execution": {"logical_sequence_id": "synthetic", "attempt_id": 1, "configuration": config},
               "lifecycle_cost_plan": deepcopy(value["lifecycle_cost_plan"])}
    value.update(request_sha256=sha(encoded(request)), configuration=deepcopy(config),
                 execution_request=deepcopy(request["execution"]))
    return value


def ledger(value, arm="off"):
    return analyze([{"probe": arm, "sequence": value}])


def obligations(result):
    record = result["records"][0]
    return {row["phase"]: row for row in record["applicability"]["obligations"]}


class LifecycleApplicabilityTests(unittest.TestCase):
    def test_v2_declares_applicability_without_rewriting_observation_status(self):
        value = bound_sequence()
        result = ledger(value)
        self.assertIn("applicability", result["records"][0])
        inventory = result["records"][0]["applicability"]
        self.assertEqual(inventory["schema"], "txplane.e06-lifecycle-applicability.v1")
        self.assertEqual(inventory["request_sha256"], value["request_sha256"])
        self.assertEqual(inventory["policy_inputs"]["transactions"], [
            {"transaction_id": 1, "role": "deploy"}, {"transaction_id": 2, "role": "warmup"},
            {"transaction_id": 3, "role": "measure"}, {"transaction_id": 4, "role": "measure"},
            {"transaction_id": 5, "role": "measure"}])
        phases = obligations(result)
        self.assertEqual(phases["prepare"]["obligation"], "REQUIRED")
        self.assertEqual(phases["prepare"]["observation_path"], "one_time_preparation")
        self.assertEqual(phases["host prepare"]["obligation"], "INTENTIONALLY_UNMEASURED")
        self.assertTrue(phases["host prepare"]["paired_timing_required"])
        self.assertEqual(phases["activate"]["obligation"], "NOT_APPLICABLE")
        self.assertEqual(phases["recovery"]["obligation"], "NOT_APPLICABLE")
        self.assertEqual(phases["eviction/rebuild"]["obligation"], "UNPROVEN")
        self.assertEqual(phases["amortized cost"]["superseded_by"], "amortized e2e")
        self.assertEqual(phases["amortized e2e"]["expected_transaction_ids"], [3, 4, 5])
        self.assertEqual(result["records"][0]["phases"]["activate"]["status"], "NOT_OBSERVED")
        self.assertIsNone(result["records"][0]["phases"]["activate"]["cost_ns"])
        self.assertEqual(result["records"][0]["phases"]["amortized cost"]["status"], "NOT_COMPUTED")
        self.assertFalse(result["applicability"]["formal_policy_integrated"])
        self.assertFalse(result["applicability"]["gate_exemptions_applied"])
        from e06_acceptance import _uncovered_report
        uncovered = _uncovered_report({"coverage": []}, result, {"rows": []},
                                      {"status": "COVERAGE_COMPLETE"}, {"status": "CAPACITY_SUFFICIENT"})
        missing = {row["name"] for row in uncovered["items"] if row["kind"] == "lifecycle"}
        self.assertTrue({"activate", "recovery", "amortized cost", "reclaim/reset"} <= missing)

    def test_required_module_and_recovery_keep_exact_frozen_ids(self):
        value = bound_sequence(module=True, recovery=True, probe="trace")
        result = ledger(value, "trace")
        phases = obligations(result)
        self.assertEqual(phases["activate"]["obligation"], "REQUIRED")
        self.assertEqual(phases["activate"]["expected_events"], 1)
        self.assertEqual(phases["recovery"]["expected_transaction_ids"], [4])
        self.assertEqual(phases["recovery"]["obligation"], "REQUIRED")
        self.assertEqual(phases["host prepare"]["obligation"], "REQUIRED")
        self.assertEqual(phases["reclaim/reset"]["obligation"], "REQUIRED")
        self.assertEqual(result["records"][0]["applicability"]["policy_inputs"]["module_sha256"], "a" * 64)

    def test_probe_configuration_determines_host_obligation_not_arm_label(self):
        for probe, expected in ((None, "INTENTIONALLY_UNMEASURED"), ("count", "INTENTIONALLY_UNMEASURED"),
                                ("coarse-v1", "REQUIRED"), ("trace", "REQUIRED")):
            with self.subTest(probe=probe):
                phases = obligations(ledger(bound_sequence(probe=probe), "arbitrary-arm-label"))
                self.assertEqual(phases["host prepare"]["obligation"], expected)
                self.assertEqual(phases["reclaim/reset"]["obligation"], expected)

    def test_legacy_or_unbound_metadata_remains_unproven(self):
        mutations = [
            lambda v: v.pop("request_sha256"),
            lambda v: v.update(request_sha256="bad"),
            lambda v: v.pop("execution_request"),
            lambda v: v["execution_request"]["configuration"].update(host_stage_probe="trace"),
            lambda v: v["configuration"].update(host_stage_probe="unsupported"),
        ]
        for mutate in mutations:
            value = bound_sequence()
            mutate(value)
            with self.subTest(value=value):
                self.assertEqual({row["obligation"] for row in obligations(ledger(value)).values()}, {"UNPROVEN"})
        value = bound_sequence()
        value.pop("lifecycle_cost_plan")
        value.pop("lifecycle_observation")
        value.pop("activation_observation")
        self.assertEqual({row["obligation"] for row in obligations(ledger(value)).values()}, {"UNPROVEN"})

    def test_declared_denominator_cannot_hide_actual_transaction_membership(self):
        for mutate in (
            lambda v: v["lifecycle_cost_plan"]["denominator"].update(transaction_ids=[3]),
            lambda v: v["lifecycle_observation"].update(transaction_ids=[1, 2, 3, 5]),
        ):
            value = bound_sequence(module=True, recovery=True)
            mutate(value)
            with self.assertRaises(ValueError):
                ledger(value)

    def test_mixed_cell_inventory_preserves_unproven_cells_and_raw_missing_counts(self):
        good = bound_sequence(module=True, recovery=True)
        legacy = bound_sequence()
        legacy.update(cell_id="legacy-cell", process_instance_id="legacy-process", sequence_id="legacy-sequence")
        legacy.pop("lifecycle_cost_plan")
        legacy.pop("lifecycle_observation")
        legacy.pop("activation_observation")
        result = analyze([{"probe": "off", "sequence": good}, {"probe": "count", "sequence": legacy}])
        inventory = result["applicability"]["records"]
        self.assertEqual(len(inventory), 2)
        missing = next(row for row in inventory if row["cell_id"] == "legacy-cell")
        self.assertEqual(missing["arm"], "count")
        self.assertEqual({row["obligation"] for row in missing["obligations"]}, {"UNPROVEN"})
        self.assertEqual(result["summary"]["activate"]["status"], "PARTIALLY_OBSERVED")
        self.assertEqual(result["summary"]["amortized e2e"]["missing_sequences"], 1)


if __name__ == "__main__":
    unittest.main()
