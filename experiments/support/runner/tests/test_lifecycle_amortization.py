"""Synthetic lifecycle counts exercise validation, never benchmark evidence."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lifecycle_cost import analyze


def sequence(steady_count, declared):
    transactions, records = [], []
    for index in range(steady_count + 1):
        start = 100 + 200 * index
        transactions.append({
            "role": "measure", "receipt": {
                "transaction_id": index + 1, "native_instructions": 9, "raw_status": "Committed"},
            "lifecycle_phase": "first-invoke" if index == 0 else "materials-reused-new-session",
            "service_start_ns": start, "service_end_ns": start + 100,
        })
        spans = [
            (None, "chain.transaction", 10, 90),
            (0, "chain.input_prepare", 10, 20),
            (0, "chain.vm_execute", 20, 70),
            (2, "vm.run_to_exit", 25, 65),
            (0, "chain.vm_cleanup", 70, 80),
        ]
        records.append({
            "transaction_id": index + 1, "service_start_ns": start,
            "service_end_ns": start + 100, "error": None,
            "spans": [dict(span_id=i, parent_span_id=parent, name=name,
                           start_ns=start + left, end_ns=start + right)
                      for i, (parent, name, left, right) in enumerate(spans)],
        })
    return {
        "process_instance_id": "synthetic", "transactions": transactions,
        "activation_observation": {"start_ns": 10, "end_ns": 70},
        "lifecycle_cost_plan": {"steady_state_transactions": declared},
        "host_stages": {
            "schema": "txplane.host-stages.v1", "probe": "coarse-v1",
            "thread_id": "ThreadId(1)", "background": "not-observed",
            "clock": "sequence-relative std::time::Instant nanoseconds",
            "transactions": records,
        },
    }


def amortized(value):
    return analyze([{"probe": "coarse-v1", "sequence": value}])["records"][0]["phases"]["amortized cost"]


class LifecycleAmortizationTests(unittest.TestCase):
    def test_declared_count_must_match_direct_steady_observations(self):
        for declared in (1, 3):
            with self.subTest(declared=declared):
                phase = amortized(sequence(2, declared))
                self.assertEqual(phase["status"], "NOT_COMPUTED")
                self.assertIsNone(phase["cost_ns"])
                self.assertIsNone(phase["total_ns"])
                self.assertEqual(phase["observed_steady_state_transactions"], 2)
                self.assertIn("steady-state count", phase["reason"])

    def test_zero_steady_observations_cannot_amortize_preparation(self):
        phase = amortized(sequence(0, 3))
        self.assertEqual(phase["status"], "NOT_COMPUTED")
        self.assertIsNone(phase["total_ns"])
        self.assertEqual(phase["observed_steady_state_transactions"], 0)
        self.assertIn("steady-state count", phase["reason"])

    def test_recovery_does_not_satisfy_declared_steady_count(self):
        value = sequence(2, 2)
        value["transactions"][-1]["role"] = "recovery"
        phase = amortized(value)
        self.assertEqual(phase["status"], "NOT_COMPUTED")
        self.assertEqual(phase["observed_steady_state_transactions"], 1)

    def test_matching_count_preserves_existing_amortization(self):
        phase = amortized(sequence(2, 2))
        self.assertEqual(phase["status"], "OBSERVED_DIRECT")
        # Three preparation spans of 10 ns, one activation of 60 ns, two steady calls.
        self.assertEqual(phase["cost_ns"], [45])
        self.assertEqual(phase["steady_state_transactions"], 2)
        self.assertEqual(phase.get("observed_steady_state_transactions"), 2)


if __name__ == "__main__":
    unittest.main()
