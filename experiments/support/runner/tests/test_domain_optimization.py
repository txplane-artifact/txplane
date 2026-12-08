"""Synthetic admission checks, never experiment evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_optimization import optimization_validation, OPTIMIZATION_RULE


CELLS = [dict(id="cold-case", temperature="cold"), dict(id="warm-case", temperature="warm")]


def rows():
    output = []
    for case in CELLS:
        for block in range(3):
            for phase in (["performance", "serial-reference", "setup-reference"]
                          if case["temperature"] == "cold" else ["performance", "serial-reference"]):
                identity = f'{case["id"]}:{block}:{phase}'
                output.append(dict(case_id=case["id"], block=block, phase=phase, cpu=block,
                    process_instance_id="process:" + identity, sequence_id=identity,
                    observations=[dict(wall_ns=1000, cpu_ns=500, gas=100 + i, instructions=200 + i,
                                       cross_domain_calls=2, address_space_capacity_bytes=1 << 20) for i in range(20)],
                    semantic_digests=[f"state:{i}" for i in range(20)]))
    return output


class DomainOptimizationTests(unittest.TestCase):
    def test_complete_coverage_and_offline_replay_preserve_all_inputs(self):
        data = rows()
        before = deepcopy(data)
        proof = optimization_validation(data, CELLS)
        self.assertEqual(proof["status"], "passed")
        self.assertEqual(proof["result"], dict(comparisons=9, passed=9, failed=0, warned=0))
        self.assertEqual(proof["rule"], OPTIMIZATION_RULE)
        self.assertEqual(proof["rows"], before)
        self.assertEqual(data, before)
        self.assertEqual(optimization_validation(proof["rows"], proof["required_cells"]), proof)
        data[0]["observations"][0]["gas"] = 999
        self.assertEqual(proof["rows"], before)

    def test_each_deterministic_metric_failure_keeps_bad_block_and_sample(self):
        for metric in ("gas", "instructions", "cross_domain_calls", "address_space_capacity_bytes"):
            with self.subTest(metric=metric):
                data = rows()
                original = data[0]["observations"][7][metric]
                data[0]["observations"][7][metric] += 1
                proof = optimization_validation(data, CELLS)
                self.assertEqual(proof["status"], "failed")
                self.assertEqual(proof["result"]["comparisons"], 9)
                failures = [c for c in proof["comparisons"] if not c["passed"]]
                self.assertEqual(len(failures), 1)
                self.assertEqual(failures[0]["deterministic_metrics"][metric]["mismatches"],
                                 [dict(sample_index=7, candidate=original + 1, baseline=original)])
                self.assertEqual(proof["rows"], data)

    def test_semantic_sample_order_cannot_be_sorted_away(self):
        data = rows()
        data[0]["semantic_digests"].reverse()
        proof = optimization_validation(data, CELLS)
        self.assertEqual(proof["status"], "failed")
        self.assertEqual(len(proof["comparisons"][0]["semantic_digests"]["mismatches"]), 20)

    def test_both_time_metrics_warn_outside_absolute_inclusive_ten_percent_limit(self):
        for metric, center in (("wall_ns", 1000), ("cpu_ns", 500)):
            for cost, expected in ((center * 11 // 10, "passed"), (center * 9 // 10, "passed"),
                                   (center * 11 // 10 + 1, "warning"), (center * 9 // 10 - 1, "warning")):
                with self.subTest(metric=metric, cost=cost):
                    data = rows()
                    for obs in data[0]["observations"]:
                        obs[metric] = cost
                    proof = optimization_validation(data, CELLS)
                    self.assertEqual(proof["status"], expected)
                    self.assertEqual(proof["result"], dict(comparisons=9, passed=9, failed=0,
                                                          warned=int(expected == "warning")))
                    self.assertTrue(proof["comparisons"][0]["passed"])
                    self.assertEqual(proof["comparisons"][0]["timing_passed"], expected == "passed")
                    self.assertEqual(proof["comparisons"][0]["timing"][metric]["passed"], expected == "passed")
                    self.assertEqual(proof["comparisons"][0]["timing"][metric]["candidate_median_ns"], cost)
                    self.assertEqual(proof["rows"], data)
                    self.assertEqual(optimization_validation(proof["rows"], proof["required_cells"]), proof)

    def test_timing_warning_does_not_mask_correctness_or_cpu_failure(self):
        for failure in ("gas", "instructions", "cross_domain_calls", "address_space_capacity_bytes", "semantics", "cpu"):
            with self.subTest(failure=failure):
                data = rows()
                for observation in data[0]["observations"]:
                    observation.update(wall_ns=2000, cpu_ns=1000)
                if failure == "semantics":
                    data[0]["semantic_digests"][0] = "wrong-state"
                elif failure == "cpu":
                    data[0]["cpu"] += 1
                else:
                    data[0]["observations"][0][failure] += 1
                proof = optimization_validation(data, CELLS)
                self.assertEqual(proof["status"], "failed")
                self.assertEqual(proof["result"], dict(comparisons=9, passed=8, failed=1, warned=1))
                self.assertFalse(proof["comparisons"][0]["passed"])
                self.assertFalse(proof["comparisons"][0]["timing_passed"])

    def test_setup_reference_uses_fresh_baseline_and_its_cpu(self):
        data = rows()
        for obs in data[2]["observations"]:
            obs["wall_ns"] = 1200
        proof = optimization_validation(data, CELLS)
        self.assertTrue(proof["comparisons"][0]["passed"])
        setup = proof["comparisons"][1]
        self.assertEqual(setup["kind"], "cold_setup")
        self.assertTrue(setup["passed"])
        self.assertFalse(setup["timing_passed"])
        self.assertEqual(proof["status"], "warning")
        self.assertEqual(setup["timing"]["wall_ns"]["baseline_median_ns"], 1200)
        data = rows()
        data[2]["cpu"] = 12
        proof = optimization_validation(data, CELLS)
        self.assertFalse(proof["comparisons"][1]["same_cpu"])
        self.assertEqual(proof["status"], "failed")

    def test_missing_duplicate_and_unplanned_coverage_is_incomplete(self):
        for changed in (rows()[:-1], rows() + [rows()[0]], []):
            with self.assertRaises(ValueError):
                optimization_validation(changed, CELLS)
        data = rows()
        data[0]["block"] = 3
        with self.assertRaises(ValueError):
            optimization_validation(data, CELLS)
        with self.assertRaises(ValueError):
            optimization_validation(rows(), CELLS + [CELLS[0]])

    def test_process_and_sequence_identity_must_be_independent(self):
        for field in ("process_instance_id", "sequence_id"):
            data = rows()
            data[-1][field] = data[0][field]
            with self.assertRaises(ValueError):
                optimization_validation(data, CELLS)

    def test_invalid_and_truncated_observations_are_not_survivor_filtered(self):
        for metric in ("gas", "wall_ns", "cpu_ns"):
            for bad in (None, float("nan"), -1, True, 1.5):
                with self.subTest(metric=metric, bad=bad):
                    data = rows()
                    data[0]["observations"][19][metric] = bad
                    with self.assertRaises(ValueError):
                        optimization_validation(data, CELLS)
        for field in ("observations", "semantic_digests"):
            data = rows()
            data[0][field].pop()
            with self.assertRaises(ValueError):
                optimization_validation(data, CELLS)


if __name__ == "__main__":
    unittest.main()
