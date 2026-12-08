from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from extension_admission import pairs, evaluate, budgets_valid, validate_order, interleaved
from unittest.mock import patch
from contextlib import nullcontext
from noise_admission import calibrate


def data(prefix, start, value=100):
    return {"identity": {"kind": "market-observation", "plan_seal": "p", "host": {}},
            "started": start, "ended": start+1, "seal": prefix, "rss": [100], "attempts": {"0": (start, start+1)},
            "groups": {("cell", "measure", "Committed", "steady"): {
                r: dict(service_ns=value, process=f"{prefix}-{r}", count=32, copied_bytes=0, peak_memory_bytes=100)
                for r in range(7)}}}


class ExtensionTests(unittest.TestCase):
    def fixture(self):
        a, b, c, reference = data("a", 2), data("b", 4), data("c", 10), data("reference", 8)
        record = dict(created_unix_ns=6, registration_unix_ns=1, seals=["a", "b"],
                      budgets=dict(receipt_growth_percent=0, max_diagnostic_rss_kib=200),
                      policy=calibrate({"comparison": "reference-aa", "pairs": pairs(a, b)}))
        return record, a, b, c, reference

    def test_scoped_pass_not_tails_or_full_host_resources(self):
        result = evaluate(*self.fixture())
        self.assertEqual(result["status"], "SCOPED_NO_REGRESSION")
        self.assertEqual(result["tails"], "NOT_ADMITTED")
        self.assertEqual(result["authorization_rss"], "NOT_OBSERVED")

    def test_regression_not_hidden_by_business_pass(self):
        for edit in (lambda c: c.update(rss=[201]),
                     lambda c: c["groups"][("cell", "measure", "Committed", "steady")][0].update(copied_bytes=1),
                     lambda c: [s.update(service_ns=150) for g in c["groups"].values() for s in g.values()]):
            record, a, b, c, reference = self.fixture(); edit(c)
            self.assertEqual(evaluate(record, a, b, c, reference)["status"], "REGRESSION")

    def test_chronology_coverage_identity_and_reuse_fail_closed(self):
        for edit in (lambda c: c.update(started=5), lambda c: c["identity"].update(plan_seal="changed"),
                     lambda c: c["groups"][("cell", "measure", "Committed", "steady")].pop(0),
                     lambda c: c["groups"][("cell", "measure", "Committed", "steady")][0].update(process="a-0")):
            record, a, b, c, reference = self.fixture(); edit(c)
            with self.assertRaises(ValueError): evaluate(record, a, b, c, reference)

    def test_changed_noise_and_invalid_budget_rejected(self):
        record, a, b, c, reference = self.fixture()
        record["policy"]["strata"][0]["allowed_regression_percent"] = 100
        with self.assertRaises(ValueError): evaluate(record, a, b, c, reference)
        for value in (-1, True, float("nan"), float("inf")):
            with self.assertRaises(ValueError): budgets_valid(dict(receipt_growth_percent=value, max_diagnostic_rss_kib=100))

    def test_noisy_extension_calibration_does_not_widen_regression_gate(self):
        record, a, b, c, reference = self.fixture()
        b["groups"][("cell", "measure", "Committed", "steady")][6]["service_ns"] = 10000
        with self.assertRaisesRegex(ValueError, "INSUFFICIENT_MEASUREMENT"):
            evaluate(record, a, b, c, reference)

    def test_formal_order_alternates_and_rejects_blocks_overlap_or_missing(self):
        a = {"attempts": {"0": (10, 11), "1": (16, 17)}}
        b = {"attempts": {"0": (12, 13), "1": (14, 15)}}
        validate_order(a, b, 9)
        for times in ({"0": (18, 19), "1": (20, 21)},
                      {"0": (10, 12), "1": (14, 15)}, {"0": (12, 13)}):
            with self.assertRaises(ValueError): validate_order(a, {"attempts": times}, 9)

    def test_formal_reference_not_calibration_is_used_for_resource_gate(self):
        record, a, b, c, reference = self.fixture()
        for group in reference["groups"].values():
            for row in group.values(): row["peak_memory_bytes"] = 99
        self.assertEqual(evaluate(record, a, b, c, reference)["status"], "REGRESSION")

    def test_driver_alternates_actual_process_order_and_closes_on_error(self):
        order, closed = [], []
        class Module:
            @staticmethod
            def run_attempts(plan, arm):
                try:
                    for i in range(3):
                        order.append((arm, i)); yield str(i)
                finally: closed.append(arm)
        with patch("performance_host.exclusive", nullcontext):
            interleaved(Module, None, "a", "b")
        self.assertEqual(order, [("a",0),("b",0),("b",1),("a",1),("a",2),("b",2)])
        self.assertEqual(set(closed), {"a", "b"})
