"""Counterexamples for the T9 invariant aggregation gate (no VM substitutes)."""
import copy
import json
import runpy
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
evaluate = runpy.run_path(str(ROOT / "scripts/acceptance/t9-invariant-report.py"))["evaluate_invariants"]
verify_types = runpy.run_path(str(ROOT / "scripts/acceptance/t9-type-evidence.py"))["verify_type_evidence"]


class InvariantVerdicts(unittest.TestCase):
    def setUp(self):
        folder = ROOT / "contract-examples/txplane_t9_serial_callback/contracts"
        self.spec = json.loads((folder / "invariant-map.json").read_text())
        self.cases = [{"case_id": c["id"], "status": "PASS", "evidence_suites": ["test-only"]}
                      for c in json.loads((folder / "cases.json").read_text())["cases"]]
        self.gates = [{"kind": "GATE", "name": name, "status": "PASS"}
                      for name in ("grant-evidence", "lifecycle-observer", "grant-publication-oracle", "stable-release", "stable-module", "typed-projection-evidence")]

    def test_all_case_pass_does_not_fill_missing_fields(self):
        self.assertEqual(evaluate(self.spec, self.cases, self.gates)[1]["PASS"], 10)
        # A new evidence gap must still prevent PASS even when all case labels
        # are green. This is synthetic aggregation input, not a N05c result.
        for index in (3, 5):
            self.spec["invariants"][index]["pending_evidence"] = ["TEST_MISSING_EVIDENCE"]
        verdicts, counts = evaluate(self.spec, self.cases, self.gates)
        self.assertEqual(counts["PARTIAL"], 2)
        self.assertEqual(verdicts[4]["status"], "PASS")
        self.assertEqual(verdicts[8]["status"], "PASS")

    def test_n05c_blocks_three_invariants(self):
        next(c for c in self.cases if c["case_id"] == "N05c")["status"] = "BLOCKED"
        verdicts, counts = evaluate(self.spec, self.cases, self.gates)
        self.assertEqual([v["invariant_id"] for v in verdicts if v["status"] == "BLOCKED"], [4, 6, 8])
        self.assertEqual(counts, {"PASS": 7, "FAIL": 0, "BLOCKED": 3, "PARTIAL": 0, "NOT_RUN": 0})
        next(c for c in self.cases if c["case_id"] == "N16")["status"] = "FAIL"
        self.assertEqual(evaluate(self.spec, self.cases, self.gates)[0][7]["status"], "FAIL")

    def test_candidate_requires_type_evidence_even_if_all_cases_pass(self):
        gates = [g for g in self.gates if g["name"] not in ("stable-release", "stable-module", "typed-projection-evidence")] + [{"kind": "GATE", "name": name, "status": "PASS"}
                             for name in ("stable-release", "stable-module")]
        verdicts, _ = evaluate(self.spec, self.cases, gates, 7)
        self.assertEqual([v["invariant_id"] for v in verdicts if v["status"] == "NOT_RUN"], [4, 6, 8])
        for status, expected in (("FAIL", "FAIL"), ("PASS", "PASS")):
            verdicts, _ = evaluate(self.spec, self.cases, gates + [{"kind": "GATE", "name": "typed-projection-evidence", "status": status}], 7)
            self.assertEqual([verdicts[i]["status"] for i in (3, 5, 7)], [expected] * 3)

    def test_typed_evidence_counterexamples(self):
        # Synthetic records exercise the aggregator only, not the runtime proof.
        records = []
        for matched in (True, False):
            records.append(dict(schema_version=1, suite_id=7, transaction_id=10 + matched,
                matching_type=matched, frame_id=2, expected_types=[59011, 59013 if matched else 59012],
                rows=[dict(index=i, object_id=i, actual_type=t, rights=r, parent_grant_id=i, source_kind=1)
                      for i, (t, r) in enumerate(((59011, 3), (59013, 1)))],
                committed=matched, failure_code=None if matched else 80, failure_frame=None if matched else 2,
                call_enter_reconciled=True, target_published=matched, object_state_unchanged=not matched,
                event_count=1 if matched else 0, object_effect_count=1 if matched else 0,
                host_abort=not matched, host_commit=matched))
        verify_types(records)
        for field, value in (("failure_code", 79), ("target_published", True), ("host_commit", True),
                             ("object_state_unchanged", False), ("call_enter_reconciled", False),
                             ("suite_id", 4), ("frame_id", 1), ("event_count", 1), ("object_effect_count", 1)):
            bad = copy.deepcopy(records)
            bad[1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_types(bad)
        for mutate in (lambda r: r.pop(), lambda r: r[1].pop("rows"),
                       lambda r: r[1]["rows"][1].update(rights=3),
                       lambda r: r[1]["rows"][1].update(actual_type=59012)):
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                verify_types(bad)

    def test_missing_or_failed_grant_gate_never_passes(self):
        self.assertEqual(evaluate(self.spec, self.cases, [])[0][8]["status"], "NOT_RUN")
        self.gates[0]["status"] = "FAIL"
        self.assertEqual(evaluate(self.spec, self.cases, self.gates)[0][8]["status"], "FAIL")

    def test_unrun_case_is_not_evidence(self):
        next(c for c in self.cases if c["case_id"] == "N06a")["status"] = "NOT_RUN"
        self.assertEqual(evaluate(self.spec, self.cases, self.gates)[0][2]["status"], "NOT_RUN")

    def test_publication_gate_is_mandatory(self):
        for status, expected in (("NOT_RUN", "NOT_RUN"), ("FAIL", "FAIL")):
            next(g for g in self.gates if g["name"] == "grant-publication-oracle")["status"] = status
            verdicts, _ = evaluate(self.spec, self.cases, self.gates)
            self.assertEqual([verdicts[i]["status"] for i in (3, 5)], [expected, expected])

    def test_incomplete_or_unknown_maps_are_rejected(self):
        for bad in (self.spec["invariants"][:-1], self.spec["invariants"] + [self.spec["invariants"][0]]):
            with self.assertRaises(ValueError):
                evaluate({"schema_version": 1, "invariants": bad}, self.cases, self.gates)
        for cases in ([], ["unknown"], ["H01", "H01"]):
            spec = copy.deepcopy(self.spec)
            spec["invariants"][0]["cases"] = cases
            with self.assertRaises(ValueError):
                evaluate(spec, self.cases, self.gates)


if __name__ == "__main__":
    unittest.main()
