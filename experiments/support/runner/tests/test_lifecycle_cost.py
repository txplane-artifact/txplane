import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lifecycle_cost import analyze
from test_stages import sequence


class LifecycleCostTests(unittest.TestCase):
    def test_v2_cleanup_accounts_for_nested_vm_reset(self):
        value = sequence()
        obs = value["host_stages"]
        obs.update(schema="txplane.host-stages.v2", span_capacity=512, count_capacity=256)
        obs["transactions"][0]["spans"] += [
            {"span_id":4,"parent_span_id":3,"name":"vm.reclaim","start_ns":71,"end_ns":79},
            {"span_id":5,"parent_span_id":4,"name":"vm.reclaim_reset","start_ns":72,"end_ns":78}]
        result = analyze([{"probe":"trace","sequence":value}])
        self.assertEqual(result["summary"]["reclaim/reset"]["total_ns"],10)

    def test_direct_service_and_named_cleanup_are_separate(self):
        value = sequence()
        result = analyze([{"probe": "coarse-v1", "sequence": value}])
        self.assertEqual(result["summary"]["first transaction"]["status"], "OBSERVED_DIRECT")
        self.assertEqual(result["summary"]["first transaction"]["total_ns"], 100)
        self.assertEqual(result["summary"]["reclaim/reset"]["status"], "OBSERVED_DIRECT")
        self.assertEqual(result["summary"]["reclaim/reset"]["total_ns"], 10)
        self.assertEqual(result["summary"]["activate"]["status"], "NOT_OBSERVED")
        self.assertEqual(result["summary"]["amortized cost"]["status"], "NOT_COMPUTED")
        self.assertFalse(result["accounting"]["subtraction_from_whole_vm"])

    def test_config_digest_does_not_become_activation_cost(self):
        value = sequence()
        value["activation"] = {"before_hex": "00", "active_hex": "01", "final_hex": "01"}
        result = analyze([{"probe": "coarse-v1", "sequence": value}])
        phase = result["records"][0]["phases"]["activate"]
        self.assertEqual(phase["status"], "NOT_OBSERVED")
        self.assertEqual(phase["total_ns"], None)
        self.assertIn("configuration digests", phase["reason"])

    def test_eviction_uses_inclusive_operation_span_only_when_present(self):
        value = sequence()
        value["transactions"][0]["receipt"]["workload_observation"] = {
            "stage_observation": {"records": [
                {"stage": "eviction/rebuild", "span_samples": 1, "total_ns": 23},
            ]}
        }
        result = analyze([{"probe": "coarse-v1", "sequence": value}])
        phase = result["records"][0]["phases"]["eviction/rebuild"]
        self.assertEqual(phase["source"], "stage_observation.inclusive_span")
        self.assertEqual(phase["total_ns"], 23)

    def test_explicit_activation_and_declared_amortization_are_direct_only(self):
        value = sequence()
        value["activation_observation"] = {"start_ns": 200, "end_ns": 260}
        value["transactions"][0]["activation"] = {"start_ns": 200, "end_ns": 260}
        value["lifecycle_cost_plan"] = {"steady_state_transactions": 3}
        result = analyze([{"probe": "coarse-v1", "sequence": value}])
        phase = result["records"][0]["phases"]["activate"]
        self.assertEqual(phase["status"], "OBSERVED_DIRECT")
        self.assertEqual(phase["total_ns"], 60)
        self.assertEqual(result["records"][0]["phases"]["amortized cost"]["status"], "NOT_COMPUTED")

    def test_e07_handoff_is_not_a_cost_or_optimization_verdict(self):
        result = analyze([{"probe": "coarse-v1", "sequence": sequence()}])
        handoff = result["e07_handoff"]
        self.assertEqual(handoff["owner"], "E07 paired baselines")
        self.assertIn("write-watch benefit", handoff["excluded"])
        self.assertFalse(result["science_pass"])


if __name__ == "__main__":
    unittest.main()
