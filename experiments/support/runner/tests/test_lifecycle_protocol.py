"""Synthetic wire records test accounting invariants, never performance evidence."""
import copy
import json
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lifecycle_cost import analyze
from t6_scan import sha

CLOCK = "process-relative std::time::Instant nanoseconds"


def fixture(module=True):
    roles = ["deploy", "warmup", "measure", "recovery", "measure"]
    rows = []
    for i, role in enumerate(roles):
        start = 100 + i * 100
        rows.append({"role": role, "receipt": {"transaction_id": i + 1},
                     "lifecycle_phase": "deploy" if i == 0 else "first-invoke" if i == 1 else "materials-reused-new-session",
                     "prepare_start_ns": start - 10, "service_start_ns": start,
                     "service_end_ns": start + 60})
    plan = {"schema": "txplane.e06-lifecycle-plan.v2",
            "boundary": "artifact-read-through-runner-drop",
            "numerator_includes": ["setup", "module-prepare", "activate", "deploy", "first-invoke", "warmup", "measure", "recovery", "finish"],
            "numerator_excludes": ["request-decode-and-validation", "measurement-session-setup-and-finalization", "output-publication-and-serialization"],
            "denominator": {"policy": "measure-role-all-outcomes", "transaction_ids": [3, 5]}}
    return {"sequence_id": "synthetic", "cell_id": "cell-a", "process_instance_id": "process-a", "clock": CLOCK,
            "diagnostic": False, "terminal_status": "completed", "transactions": rows,
            "activation": {"before_hex": "00", "active_hex": "01" if module else "00", "final_hex": "01" if module else "00",
                           "deployment": {"declared_types": 0, "configuration_sha256": sha(bytes([int(module)]))},
                           "module_sha256": "a" * 64 if module else None},
            "activation_observation": {"schema": "txplane.e06-activation.v1", "clock": CLOCK, "height": 2,
                                       "start_ns": 60, "end_ns": 80, "operation": "set_block_height"} if module else None,
            "lifecycle_cost_plan": plan,
            "lifecycle_observation": {"schema": "txplane.e06-lifecycle-observation.v1", "clock": CLOCK,
                                      "sequence_start_ns": 0, "sequence_end_ns": 600,
                                      "setup": {"start_ns": 0, "end_ns": 30},
                                      "module_prepare": {"start_ns": 30, "end_ns": 60} if module else None,
                                      "deploy": {"start_ns": 90, "end_ns": 160},
                                      "finish": {"start_ns": 560, "end_ns": 600},
                                      "transaction_ids": [1, 2, 3, 4, 5], "denominator_transaction_ids": [3, 5]}}


def ledger(value):
    return analyze([{"probe": "off", "sequence": value}])


class LifecycleProtocolTests(unittest.TestCase):
    def test_request_builder_requires_explicit_plan_and_freezes_ids(self):
        from lifecycle_workloads import plan as lifecycle_plan
        from workload_protocol import request_for
        plan = lifecycle_plan({"warmup": 0, "repetitions": 1, "seeds": [7]})
        cell = next(c for c in plan["cells"] if c["id"] == "persistent-updates-256")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "handoff").mkdir()
            (root / "handoff/manifest.json").write_text(json.dumps({
                "entries": {cell["id"]: {"entry_id": 1}},
                "files": {name: {"sha256": "0" * 64} for name in ("artifacts/sensitive.bpa", "kernel.elf")}}))
            identity = {"seed": 7, "repetition": 0, "diagnostic": False, "cell_id": cell["id"]}
            old = request_for(root, plan, cell, identity, "test")
            self.assertNotIn("lifecycle_cost_plan", old)
            declaration = copy.deepcopy(fixture()["lifecycle_cost_plan"])
            declaration["denominator"]["transaction_ids"] = list(range(2, 258))
            selected = {**cell, "lifecycle_cost_plan": declaration}
            new = request_for(root, plan, selected, identity, "test")
            self.assertEqual(new.get("lifecycle_cost_plan"), declaration)
            for changes in ({"diagnostic": True},):
                with self.assertRaises(ValueError):
                    request_for(root, plan, selected, {**identity, **changes}, "test")
            declaration["denominator"]["transaction_ids"] = [2]
            with self.assertRaises(ValueError):
                request_for(root, plan, selected, identity, "test")

    def test_helper_rejects_hidden_deploys_arrival_and_production_mode(self):
        from lifecycle_protocol import validate_plan
        request = {"schema": "txplane.workload-sequence.request.v2", "diagnostic": False,
                   "execution": {"configuration": {"probe_policy": "workload-measurement"}},
                   "steps": [{"role": role} for role in ("warmup", "measure", "recovery", "measure")]}
        declaration = fixture()["lifecycle_cost_plan"]
        self.assertEqual(validate_plan(declaration, request), [3, 5])
        for key, value in (("e06_first_invoke_sequence", {"measure": 2}), ("arrival", {"rate": 1}), ("diagnostic", True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_plan(declaration, {**request, key: value})
        request["execution"]["configuration"]["probe_policy"] = "production-no-observers"
        with self.assertRaises(ValueError):
            validate_plan(declaration, request)

    def test_complete_e2e_includes_setup_deploy_warmup_recovery_and_finish(self):
        result = ledger(fixture())
        phase = result["records"][0]["phases"]["amortized e2e"]
        self.assertEqual(phase["cost_ns"], [300])
        self.assertEqual(phase["sequence_e2e_ns"], 600)
        self.assertEqual(phase["denominator_transaction_ids"], [3, 5])
        self.assertEqual(phase["observed_transactions"], 2)
        self.assertEqual(result["records"][0]["one_time_preparation"]["cost_ns"], [60])
        self.assertEqual(result["records"][0]["per_transaction_preparation"]["cost_ns"], [10] * 5)
        self.assertEqual(result["summary"]["amortized e2e"]["status"], "OBSERVED_DIRECT")

    def test_no_module_records_no_activation_and_can_measure_complete_sequence(self):
        result = ledger(fixture(module=False))
        self.assertEqual(result["summary"]["amortized e2e"]["cost_ns"], [300])
        self.assertEqual(result["summary"]["activate"]["status"], "NOT_OBSERVED")
        self.assertEqual(result["records"][0]["one_time_preparation"]["cost_ns"], [30])

    def test_complete_sequence_requires_activation_identity_even_without_module(self):
        for module in (False, True):
            value = fixture(module=module)
            value.pop("activation")
            with self.subTest(module=module), self.assertRaises(ValueError):
                ledger(value)

    def test_legacy_records_cannot_be_upgraded_to_complete_e2e(self):
        value = fixture()
        del value["lifecycle_cost_plan"], value["lifecycle_observation"]
        value.pop("activation_observation")
        phase = ledger(value)["summary"]["amortized e2e"]
        self.assertEqual(phase["status"], "NOT_COMPUTED")
        self.assertIsNone(phase["total_ns"])

    def test_mixed_cell_and_arm_coverage_remains_partial(self):
        missing = fixture()
        missing.update(cell_id="cell-b", process_instance_id="process-b")
        missing.pop("lifecycle_cost_plan")
        missing.pop("lifecycle_observation")
        missing.pop("activation_observation")
        result = analyze([{"probe": "off", "sequence": fixture()}, {"probe": "trace", "sequence": missing}])
        self.assertEqual(result["summary"]["activate"]["status"], "PARTIALLY_OBSERVED")
        self.assertEqual(result["summary"]["amortized e2e"]["missing_sequences"], 1)
        rows = [r for r in result["coverage"] if r["cell_id"] == "cell-b" and r["phase"] == "amortized e2e"]
        self.assertEqual(rows[0]["missing_sequences"], 1)
        self.assertEqual(rows[0]["arm"], "trace")

    def test_bad_timestamps_clock_denominator_and_unbounded_numerator_fail_closed(self):
        mutations = [
            lambda v: v["lifecycle_observation"].update(clock="wall-clock"),
            lambda v: v["lifecycle_observation"].pop("sequence_end_ns"),
            lambda v: v["lifecycle_observation"].update(sequence_end_ns=True),
            lambda v: v["lifecycle_observation"]["finish"].update(end_ns=601),
            lambda v: v["lifecycle_observation"]["setup"].update(end_ns=61),
            lambda v: v["activation_observation"].update(start_ns=81),
            lambda v: v["activation_observation"].update(clock="other"),
            lambda v: v.pop("activation_observation"),
            lambda v: v["lifecycle_observation"].update(transaction_ids=[1, 2, 3, 5]),
            lambda v: v["lifecycle_observation"].update(transaction_ids=[True, 2, 3, 4, 5]),
            lambda v: v["transactions"][1].update(lifecycle_phase="steady-state"),
            lambda v: v.update(fresh_session_ids=["hidden-ledger"]),
            lambda v: v["lifecycle_observation"].update(denominator_transaction_ids=[3, 4]),
            lambda v: v["lifecycle_cost_plan"]["denominator"].update(transaction_ids=[3, 3]),
            lambda v: v["lifecycle_cost_plan"]["denominator"].update(transaction_ids=[2, 3, 4, 5]),
            lambda v: v["lifecycle_cost_plan"].update(numerator_includes=["measure"]),
            lambda v: v["transactions"][2].update(prepare_start_ns=301),
            lambda v: v["transactions"][2].update(service_end_ns=500),
            lambda v: v.update(diagnostic=True),
            lambda v: v.update(terminal_status="unexpected-rejection"),
        ]
        for mutate in mutations:
            value = fixture()
            mutate(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                ledger(value)

    def test_unrequested_observation_is_rejected(self):
        value = fixture()
        value.pop("lifecycle_cost_plan")
        with self.assertRaises(ValueError):
            ledger(value)


if __name__ == "__main__":
    unittest.main()
