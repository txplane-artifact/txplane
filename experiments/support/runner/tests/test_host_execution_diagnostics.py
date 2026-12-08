"""Invented counter vectors only; never performance evidence."""
from copy import deepcopy
import unittest

from test_e06_cost import clocked
from e06_cost import validate_clocks
from host_execution_diagnostics import validate


def observed():
    value = clocked("counter-unit")
    value["host_execution_diagnostics"] = {
        "schema": "txplane.host-execution-diagnostics.v1", "admission": "DIAGNOSTIC_ONLY",
        "counter_scope": "calling thread, user instructions only",
        "counter_availability": {"cycles": {"status": "AVAILABLE"},
                                 "ref_cycles": {"status": "UNAVAILABLE", "reason": "unsupported"}},
        "transactions": [{"transaction_id": 1, "window_wall_ns": 110,
            "cpu_before": 14, "cpu_after": 14,
            "scheduler": {"user_cpu_ns": 80, "system_cpu_ns": 10, "voluntary_switches": 0,
                          "involuntary_switches": 1, "minor_faults": 2, "major_faults": 0},
            "pmu": {"status": "MEASURED", "time_enabled_ns": 100, "time_running_ns": 100,
                    "counters": {"cycles": 220}, "scaling": "none"}}]}
    return value


class HostDiagnosticsTests(unittest.TestCase):
    def test_requires_explicit_diagnostic_path_for_existing_cost_analysis(self):
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            validate_clocks(observed())
        validate_clocks(observed(), allow_host_diagnostics=True)

    def test_unavailable_counter_is_not_zero(self):
        rows = validate(observed())
        self.assertEqual(rows[0]["pmu"]["counters"], {"cycles": 220})

    def test_missing_duplicate_wrong_transaction_and_negative_counts_rejected(self):
        for mutation in (lambda d: d["transactions"].clear(),
                         lambda d: d["transactions"].append(deepcopy(d["transactions"][0])),
                         lambda d: d["transactions"][0].update(transaction_id=9),
                         lambda d: d["transactions"][0]["scheduler"].update(involuntary_switches=-1),
                         lambda d: d["transactions"][0]["pmu"]["counters"].update(ref_cycles=0)):
            value = observed(); mutation(value["host_execution_diagnostics"])
            with self.assertRaises(ValueError): validate(value)

    def test_unscheduled_or_multiplexed_counter_cannot_claim_measured(self):
        for running in (0, 90, 101):
            value = observed(); value["host_execution_diagnostics"]["transactions"][0]["pmu"]["time_running_ns"] = running
            with self.assertRaises(ValueError): validate(value)

    def test_unavailable_group_has_no_numeric_fallback(self):
        value = observed(); d = value["host_execution_diagnostics"]
        d["counter_availability"]["cycles"] = {"status": "UNAVAILABLE", "reason": "permission denied"}
        d["transactions"][0]["pmu"] = {"status": "UNAVAILABLE", "reason": "no counters", "counters": None}
        validate(value)
        d["transactions"][0]["pmu"]["counters"] = {"cycles": 0}
        with self.assertRaises(ValueError): validate(value)
