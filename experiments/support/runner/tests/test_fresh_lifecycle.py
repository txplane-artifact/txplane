"""Fresh-ledger boundary tests use synthetic clocks, never performance evidence."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lifecycle_protocol import validate_plan, validate_observation
from lifecycle_cost import analyze
from t6_scan import sha

CLOCK = "process-relative std::time::Instant nanoseconds"


def fixture():
    roles = ["warmup", "measure", "measure"]
    plan = {
        "schema": "txplane.e06-lifecycle-plan.v3", "mode": "fresh-ledger-per-invoke",
        "boundary": "artifact-read-through-all-fresh-runner-drops",
        "numerator_includes": ["setup", "session-setup", "module-prepare", "activate", "deploy", "first-invoke",
                               "warmup", "measure", "recovery", "session-finish", "finish"],
        "numerator_excludes": ["request-decode-and-validation", "measurement-session-setup-and-finalization",
                               "output-publication-and-serialization", "receipt-decoding-and-row-construction"],
        "session_policy": {"module_input": "unsupported", "recovery": "unsupported", "deployments_per_session": 1,
                           "invocations_per_session": 1, "maximum_sessions": 2048},
        "sessions": [{"published_transaction_id": i + 2, "role": role,
                      "deploy_receipt_transaction_id": 1, "invoke_receipt_transaction_id": 2}
                     for i, role in enumerate(roles)],
        "denominator": {"policy": "published-measure-role-all-outcomes", "transaction_ids": [3, 4]}}
    request = {"schema": "txplane.workload-sequence.request.v2", "diagnostic": False,
               "workload": "sensitive", "genesis": "plain", "module_input": None,
               "execution": {"configuration": {"probe_policy": "workload-measurement"}},
               "e06_first_invoke_sequence": {"warmup": 1, "measure": 2, "order": "fresh-ledger-per-invoke"},
               "steps": [{"role": role, "module": "bench", "function": "minimal", "expected": "Committed"}
                         for role in roles], "lifecycle_cost_plan": plan}
    sessions, rows = [], []
    for i, role in enumerate(roles):
        base = 100 + i * 100
        identity = f"process:invoke:{i}"
        deploy = {"transaction_id": 1, "status": "Committed"}
        row = {"role": role, "published_transaction_id": i + 2,
               "session_instance_id": identity, "ledger_instance_id": identity + ":ledger",
               "factory_instance_id": identity + ":factory", "deployment_receipt": deploy,
               "receipt": {"transaction_id": 2, "status": "Committed"}, "lifecycle_phase": "first-invoke",
               "prepare_start_ns": base + 40, "service_start_ns": base + 50, "service_end_ns": base + 80}
        rows.append(row)
        sessions.append({"session_instance_id": identity, "ledger_instance_id": identity + ":ledger",
                         "factory_instance_id": identity + ":factory", "published_transaction_id": i + 2,
                         "role": role, "clock": CLOCK, "start_ns": base, "end_ns": base + 90,
                         "setup": {"start_ns": base, "end_ns": base + 10}, "module_prepare": None,
                         "activation_observation": None,
                         "activation": {"before_hex": "a0", "active_hex": "a0", "final_hex": "a0", "module_sha256": None,
                                        "deployment": {"declared_types": 0, "configuration_sha256": sha(bytes.fromhex("a0"))}},
                         "deploy": {"start_ns": base + 10, "service_start_ns": base + 20,
                                    "end_ns": base + 40, "receipt_transaction_id": 1},
                         "invoke": {"start_ns": base + 40, "service_start_ns": base + 50,
                                    "end_ns": base + 80, "receipt_transaction_id": 2},
                         "finish": {"start_ns": base + 80, "end_ns": base + 90}})
    first = {"role": "deploy", "published_transaction_id": 1, "lifecycle_phase": "deploy",
             "prepare_start_ns": 110, "service_start_ns": 120, "service_end_ns": 140,
             "receipt": copy.deepcopy(rows[0]["deployment_receipt"])}
    config = {"probe_policy": "workload-measurement"}
    sequence = {"sequence_id": "fresh", "cell_id": "fresh-a", "process_instance_id": "process", "clock": CLOCK,
                "diagnostic": False, "terminal_status": "completed", "request_sha256": "a" * 64,
                "configuration": config, "execution_request": {"configuration": config},
                "transactions": [first] + rows, "fresh_session_ids": [s["session_instance_id"] for s in sessions],
                "activation": copy.deepcopy(sessions[0]["activation"]),
                "lifecycle_cost_plan": plan,
                "lifecycle_observation": {"schema": "txplane.e06-fresh-invoke-lifecycle-observation.v1", "clock": CLOCK,
                    "sequence_start_ns": 0, "sequence_end_ns": 400, "setup": {"start_ns": 0, "end_ns": 100},
                    "finish": {"start_ns": 390, "end_ns": 400}, "sessions": sessions,
                    "transaction_ids": [1, 2, 3, 4], "denominator_transaction_ids": [3, 4],
                    "deployment_count": 3, "hidden_deployment_count": 2}}
    return request, sequence


class FreshLifecycleTests(unittest.TestCase):
    def test_explicit_cell_plan_reaches_request_builder_and_full_sequence_validator(self):
        import main
        import sensitive_workloads
        from workload_protocol import request_for, validate_sequence
        from experiments.support.runner.tests.test_workload_sequence import envelope
        selected = sensitive_workloads.plan(main.profile_config("e06-formal"))
        cell = copy.deepcopy(next(c for c in selected["cells"] if c["id"] == "minimal"))
        _, observation = fixture()
        cell["first_invoke_sequence"] = {"warmup": 1, "measure": 2, "order": "fresh-ledger-per-invoke"}
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            (bundle / "handoff").mkdir()
            (bundle / "handoff/manifest.json").write_text(json.dumps({
                "entries": {"minimal": {"entry_id": 0}},
                "files": {name: {"sha256": "a" * 64} for name in ("artifacts/sensitive.bpa", "kernel.elf")}}))
            identity = {"cell_id": "minimal", "seed": 0, "repetition": 0, "diagnostic": False}
            old = request_for(bundle, selected, cell, identity, "fresh-test")
            self.assertNotIn("lifecycle_cost_plan", old)
            cell["lifecycle_cost_plan"] = observation["lifecycle_cost_plan"]
            request = request_for(bundle, selected, cell, identity, "fresh-test")
        value = envelope(request)
        for key in ("lifecycle_cost_plan", "lifecycle_observation", "fresh_session_ids", "activation"):
            value[key] = copy.deepcopy(observation[key])
        deployed = copy.deepcopy(value["transactions"][0]["receipt"])
        for row, observed in zip(value["transactions"], observation["transactions"]):
            receipt = {**row["receipt"], **observed["receipt"]}
            row.update(copy.deepcopy(observed), receipt=receipt)
            if row["role"] != "deploy":
                row["deployment_receipt"] = copy.deepcopy(deployed)
        value["measure_start_ns"] = 250
        value["measure_end_ns"] = 380
        validate_sequence(value, request, "test-driver")
        value["transactions"][2]["published_transaction_id"] = 2
        with self.assertRaises(ValueError):
            validate_sequence(value, request, "test-driver")

    def test_complete_fresh_sequence_counts_hidden_deploys_and_unique_published_ids(self):
        request, value = fixture()
        try:
            result = validate_observation(value, request)
        except ValueError as error:
            self.fail(f"explicit bounded fresh lifecycle must be accepted: {error}")
        self.assertEqual(result["sequence_e2e_ns"], 400)
        self.assertEqual(result["amortized_e2e_ns"], 200)
        self.assertEqual(result["denominator_transaction_ids"], [3, 4])
        self.assertEqual(result["one_time_preparation_ns"], 100)
        self.assertEqual(result["per_session_preparation_ns"], [10, 10, 10])
        self.assertEqual(result["per_transaction_preparation_ns"], [10] * 6)
        self.assertEqual(result["hidden_deployment_count"], 2)
        self.assertEqual([row["published_transaction_id"] for row in result["preparation_transaction_membership"]],
                         [1, 2, None, 3, None, 4])

    def test_session_membership_and_boundaries_cannot_be_hidden_or_relabelled(self):
        mutations = [
            lambda v: v["lifecycle_observation"]["sessions"].pop(),
            lambda v: v["lifecycle_observation"]["sessions"].reverse(),
            lambda v: v["fresh_session_ids"].reverse(),
            lambda v: v["lifecycle_observation"].update(hidden_deployment_count=1),
            lambda v: v["lifecycle_observation"].update(deployment_count=True),
            lambda v: v["lifecycle_observation"].update(denominator_transaction_ids=[2, 3, 4]),
            lambda v: v["lifecycle_cost_plan"]["denominator"].update(transaction_ids=[3]),
            lambda v: v["lifecycle_observation"]["sessions"][1].update(clock="other"),
            lambda v: v["lifecycle_observation"]["sessions"][1]["setup"].update(start_ns=190),
            lambda v: v["lifecycle_observation"]["sessions"][1]["deploy"].update(end_ns=280),
            lambda v: v["lifecycle_observation"]["sessions"][1]["finish"].update(end_ns=301),
            lambda v: v["lifecycle_observation"]["sessions"][1]["invoke"].update(receipt_transaction_id=3),
            lambda v: v["lifecycle_observation"]["sessions"][1].update(module_prepare={"start_ns": 210, "end_ns": 211}),
            lambda v: v["lifecycle_observation"]["sessions"][1]["activation"].update(final_hex="b0"),
            lambda v: v["lifecycle_observation"]["sessions"][1]["activation"].update(before_hex="not-hex", active_hex="not-hex", final_hex="not-hex"),
            lambda v: v["transactions"][2].update(published_transaction_id=2),
            lambda v: v["transactions"][2]["deployment_receipt"].update(transaction_id=2),
            lambda v: v["transactions"][2].update(service_start_ns=251),
            lambda v: v["transactions"][2].update(role="recovery"),
            lambda v: v["lifecycle_observation"]["finish"].update(end_ns=399),
            lambda v: v.update(terminal_status="unexpected-rejection"),
        ]
        for index, mutate in enumerate(mutations):
            _, value = fixture()
            mutate(value)
            with self.subTest(index=index), self.assertRaises(ValueError):
                validate_observation(value)

    def test_frozen_schedule_scope_and_capacity_are_enforced(self):
        from lifecycle_protocol import make_fresh_plan
        request, value = fixture()
        self.assertEqual(make_fresh_plan(request["steps"]), value["lifecycle_cost_plan"])
        self.assertEqual(validate_plan(value["lifecycle_cost_plan"], request), [3, 4])
        for changes in ({"arrival": {}}, {"module_input": {"sha256": "a" * 64}}, {"diagnostic": True},
                        {"e06_first_invoke_sequence": None}, {"genesis": "foundation"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_plan(value["lifecycle_cost_plan"], {**request, **changes})
        for roles in (["measure"], ["measure", "warmup", "measure"], ["measure", "recovery", "measure"], ["measure"] * 2049):
            with self.subTest(roles=roles[:3]), self.assertRaises(ValueError):
                make_fresh_plan([{"role": role} for role in roles])

    def test_cost_inventory_preserves_per_session_work_and_mixed_missing_cell(self):
        _, value = fixture()
        old = copy.deepcopy(value)
        old["cell_id"] = "legacy-fresh"
        old.pop("lifecycle_cost_plan")
        old.pop("lifecycle_observation")
        try:
            report = analyze([{"sequence": value, "probe": "off"}, {"sequence": old, "probe": "off"}])
        except ValueError as error:
            self.fail(f"fresh lifecycle cost ledger must accept explicit complete evidence: {error}")
        self.assertEqual(report["summary"]["amortized e2e"]["status"], "PARTIALLY_OBSERVED")
        record = report["records"][0]
        self.assertEqual(record["per_session_preparation"]["cost_ns"], [10, 10, 10])
        self.assertEqual(record["phases"]["amortized e2e"]["hidden_deployment_count"], 2)
        obligations = {r["phase"]: r for r in record["applicability"]["obligations"]}
        self.assertEqual(obligations["first transaction"]["expected_transaction_ids"], [2, 3, 4])
        self.assertEqual(obligations["steady state"]["obligation"], "NOT_APPLICABLE")
        self.assertEqual(obligations["eviction/rebuild"]["obligation"], "UNPROVEN")
        self.assertFalse(record["applicability"]["gate_exemptions_applied"])
        self.assertTrue(any(r["cell_id"] == "legacy-fresh" and r["phase"] == "amortized e2e"
                            and r["missing_sequences"] == 1 for r in report["coverage"]))


if __name__ == "__main__":
    unittest.main()
