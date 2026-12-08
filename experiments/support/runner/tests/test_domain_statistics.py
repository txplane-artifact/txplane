"""Synthetic E03 statistics only: these are not experiment measurements."""
from copy import deepcopy
import math
from pathlib import Path
import random
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_statistics import (distribution, freeze_policy, paired_comparison,
                               probe_calibration, stopping_decision, timing_calibration,
                               threshold_warnings, _cluster_quantiles, QUANTILES)
from benchmark_stats import quantile
from t6_scan import encoded


def reference_cluster_quantiles(values, replicates, seed, quantiles=QUANTILES):
    """The previous weighted linear scan, kept independent of the CDF index."""
    count = len(values)
    ordered = sorted((value, i) for i, block in enumerate(values) for value in block)
    sizes = [len(block) for block in values]
    rng = random.Random(seed)
    output = {name: [] for name in quantiles}
    for _ in range(replicates):
        weights = [0] * count
        for _ in range(count):
            weights[rng.randrange(count)] += 1
        n = sum(size * weight for size, weight in zip(sizes, weights))
        indices = {name: (n - 1) * fraction for name, fraction in quantiles.items()}
        targets = sorted({int(i) for i in indices.values()} | {math.ceil(i) for i in indices.values()})
        found, cumulative, target = {}, 0, 0
        for value, cluster in ordered:
            cumulative += weights[cluster]
            while target < len(targets) and targets[target] < cumulative:
                found[targets[target]] = value
                target += 1
            if target == len(targets):
                break
        for name, index in indices.items():
            low = int(index)
            output[name].append(found[low] + (found[math.ceil(index)] - found[low]) * (index - low))
    return {name: [quantile(points, .025), quantile(points, .975)] for name, points in output.items()}


def policy(**kwargs):
    kwargs.setdefault("revision", 1)  # Historical reference population used by the byte-compatibility tests.
    return freeze_policy("pilot-only", "a" * 64, ["test-cell"], 8, **kwargs)


def clusters(prefix="off", blocks=3, samples=5, cost=100):
    return [dict(block_id=i, sequence_id=f"{prefix}:{i}", process_instance_id=f"process:{prefix}:{i}", run_id="paper-new",
                 attempt=1, status="valid", probe=prefix, input_sha256="b" * 64, artifact_sha256="c" * 64,
                 semantic_digests=[f"state:{j}" for j in range(samples)],
                 observations=[dict(wall_ns=cost, cpu_ns=cost // 2) for _ in range(samples)])
            for i in range(blocks)]


class DomainStatisticsTests(unittest.TestCase):
    def test_current_p95_is_descriptive_and_does_not_extend_the_population(self):
        current = policy(revision=3)
        population = clusters(blocks=20, samples=50)
        for row in population[10:]:
            for item in row["observations"]:
                item["wall_ns"] *= 10
        result = distribution(population, range(20), current)
        self.assertEqual(set(result["quantiles"]), {"p50", "p95"})
        tail = result["quantiles"]["p95"]
        self.assertFalse(tail["qualified"])
        self.assertGreater(tail["diagnostic_estimate"], 0)
        self.assertEqual(len(tail["ci95"]), 2)
        self.assertEqual(stopping_decision(current, 20, {cell: result for cell in current["cells"]})["action"],
                         "stop-valid")
        incomplete = result | {"quantiles": {"p50": result["quantiles"]["p50"]}}
        self.assertEqual(stopping_decision(current,20,{"test-cell":incomplete})["action"], "stop-diagnostic")

    def test_indexed_bootstrap_is_byte_exact_with_previous_algorithm(self):
        rng = random.Random(9103)
        populations = [
            [[7]], [[0] * 9, [0] * 9], [[0] * 10, [100] * 10],
            [[0, -0.0, 0.0, 1, 1.0], [1.0, 1, 2.0, 2, 2 ** 60, float(2 ** 60)]],
            [[rng.randrange(100) + rng.random() for _ in range(size)] for size in (1, 7, 29, 113)],
            [[rng.randrange(1000000) for _ in range(500)] for _ in range(20)],
        ]
        for values in populations:
            for seed, repeats in ((0, 1), (303, 1000), (2 ** 32 - 1, 41)):
                with self.subTest(sizes=list(map(len, values)), seed=seed, repeats=repeats):
                    self.assertEqual(encoded(_cluster_quantiles(values, repeats, seed)),
                                     encoded(reference_cluster_quantiles(values, repeats, seed)))

    def test_complete_distribution_remains_byte_exact(self):
        rows = clusters(blocks=20, samples=500)
        rng = random.Random(303)
        for i, row in enumerate(rows):
            for point in row["observations"]:
                point["wall_ns"] = 100000 + rng.randrange(1200) + i * 3
        rows[2]["observations"][499]["wall_ns"] = 10 ** 12  # Retain a genuine tail outlier.
        actual = distribution(rows, range(20), policy())
        with patch("domain_statistics._cluster_quantiles", reference_cluster_quantiles):
            expected = distribution(rows, range(20), policy())
        self.assertEqual(encoded(actual), encoded(expected))

    def test_missing_duplicate_unplanned_and_reused_blocks_fail(self):
        rows = clusters()
        for changed in (rows[:-1], rows + [deepcopy(rows[0])], rows + clusters("extra", 4)[-1:]):
            with self.assertRaises(ValueError):
                distribution(changed, range(3), policy())
        rows[1]["process_instance_id"] = rows[0]["process_instance_id"]
        with self.assertRaisesRegex(ValueError, "process"):
            distribution(rows, range(3), policy())

    def test_failed_block_never_summarizes_survivors(self):
        rows = clusters()
        rows[1]["status"] = "business-failure"
        rows[1]["failure"] = "oracle mismatch"
        result = distribution(rows, range(3), policy())
        self.assertEqual(result["status"], "invalid")
        self.assertNotIn("median", result)
        self.assertEqual(len(result["attempts"]), 3)

    def test_only_documented_infrastructure_retry_and_all_attempts_retained(self):
        rows = clusters()
        failed = deepcopy(rows[0])
        failed.update(sequence_id="failed", process_instance_id="failed-process", status="infrastructure-failure",
                      failure="process launch interrupted", observations=[])
        rows[0]["attempt"] = 2
        result = distribution([failed] + rows, range(3), policy())
        self.assertEqual(len(result["attempts"]), 4)
        self.assertEqual(result["failure_attempts"], 1)
        failed["status"] = "business-failure"
        with self.assertRaisesRegex(ValueError, "infrastructure"):
            distribution([failed] + rows, range(3), policy())
        failed["status"] = "valid"
        with self.assertRaisesRegex(ValueError, "infrastructure"):
            distribution([failed] + rows, range(3), policy())

    def test_small_population_never_promotes_tails(self):
        result = distribution(clusters(), range(3), policy())
        for name in ("p95", "p99"):
            self.assertIsNone(result["quantiles"][name]["estimate"])
            self.assertEqual(result["quantiles"][name]["diagnostic_estimate"], 100)
            self.assertIn("insufficient independent clusters", result["quantiles"][name]["unavailable_reasons"])

    def test_1000_is_not_10000_and_cluster_unit_is_not_transaction(self):
        result = distribution(clusters(blocks=20, samples=50), range(20), policy())
        self.assertTrue(result["quantiles"]["p95"]["qualified"])
        self.assertFalse(result["quantiles"]["p99"]["qualified"])
        # Transactions inside each constant block remain perfectly correlated.
        a = _cluster_quantiles([[0] * 10, [100] * 10], 1000, 303)
        b = _cluster_quantiles([[0] * 100, [100] * 100], 1000, 303)
        self.assertEqual(a, b)
        self.assertEqual(a["p50"], [0, 100])

    def test_full_population_requires_stability_not_only_count(self):
        rows = clusters(blocks=20, samples=500)
        result = distribution(rows, range(20), policy())
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["n"], 10000)
        for row in rows[10:]:
            for point in row["observations"]:
                point["wall_ns"] = 200
        unstable = distribution(rows, range(20), policy())
        self.assertEqual(unstable["status"], "diagnostic")
        self.assertFalse(unstable["quantiles"]["p50"]["qualified"])
        self.assertIn("first/last block halves drift beyond frozen limit",
                      unstable["quantiles"]["p50"]["unavailable_reasons"])

    def test_every_revision_finishes_noisy_population_without_promoting_precision(self):
        for revision, samples in ((1, 500), (2, 50), (3, 50)):
            with self.subTest(revision=revision):
                frozen = policy(revision=revision)
                rows = clusters(blocks=20, samples=samples)
                for row in rows[10:]:
                    for point in row["observations"]:
                        point["wall_ns"] *= 10
                original = deepcopy(rows)
                report = distribution(rows, range(20), frozen)
                self.assertEqual(report["status"], "diagnostic")
                self.assertFalse(report["quantiles"]["p50"]["qualified"])
                warnings = threshold_warnings(report, frozen)
                self.assertEqual({w["metric"] for w in warnings}, {"relative_ci_width", "split_relative_drift"})
                self.assertEqual(stopping_decision(frozen, 20, {"test-cell": report})["action"], "stop-valid")
                self.assertEqual(rows, original)
                incomplete = report | dict(n=report["n"] - 1)
                self.assertEqual(stopping_decision(frozen, 20, {"test-cell": incomplete})["action"], "stop-diagnostic")

    def test_outlier_is_retained_and_never_retried_for_better_timing(self):
        rows = clusters()
        rows[0]["observations"][0]["wall_ns"] = 1000000
        result = distribution(rows, range(3), policy())
        self.assertEqual(result["maximum"], 1000000)
        self.assertEqual(result["n"], 15)
        self.assertGreater(result["mean"], 60000)
        self.assertEqual(result, distribution(rows, range(3), policy()))

    def test_pairing_preserves_negative_benefit_and_mismatches_fail(self):
        off, trace = clusters(), clusters("trace", cost=120)
        paired = paired_comparison(off, trace, range(3), policy())
        self.assertAlmostEqual(paired["overhead_percent"]["estimate"], 20)
        self.assertEqual(paired["delta"]["ci95"], [20, 20])
        trace[0]["input_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "input"):
            paired_comparison(off, trace, range(3), policy())
        trace = clusters("trace")
        trace[0]["semantic_digests"].pop()
        with self.assertRaisesRegex(ValueError, "semantic"):
            paired_comparison(off, trace, range(3), policy())
        with self.assertRaisesRegex(ValueError, "reuse"):
            paired_comparison(off, off, range(3), policy())

    def test_calibration_exact_probes_artifacts_and_failures_preserved(self):
        probes = {p: clusters(p) for p in ("off", "count", "trace")}
        result = probe_calibration(probes, range(3), policy())
        self.assertFalse(result["timing_subtraction"])
        probes["trace"][1].update(status="business-failure", failure="bad result")
        result = probe_calibration(probes, range(3), policy())
        self.assertEqual(result["increments"]["trace"]["status"], "invalid")
        probes = {p: clusters(p) for p in ("off", "count", "trace")}
        for row in probes["trace"]:
            row["artifact_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "artifact"):
            probe_calibration(probes, range(3), policy())
        with self.assertRaisesRegex(ValueError, "incomplete"):
            probe_calibration({"off": probes["off"]}, range(3), policy())

    def test_clock_threshold_requires_real_batch_or_coarser_stage(self):
        unresolved = timing_calibration([100] * 32, [110] * 32, [500] * 32)
        self.assertEqual(unresolved["status"], "requires-legal-batching-or-coarser-stage")
        self.assertIsNone(unresolved["median_per_operation_ns"])
        resolved = timing_calibration([100] * 32, [110] * 32, [2000] * 32, batch_size=10)
        self.assertEqual(resolved["median_per_operation_ns"], 200)
        self.assertEqual(resolved["subtraction_ns"], 0)

    def test_policy_freeze_and_stopping_ignore_benefit(self):
        frozen = policy(extension_blocks=(40,))
        self.assertEqual(stopping_decision(frozen, 3, {})["action"], "continue")
        invalid = dict(policy_sha256=frozen["policy_sha256"], status="diagnostic",
                       independent_clusters=20, n=10000, improvement_percent=99.99,
                       samples_per_cluster=[500] * 20, source_run_ids=["paper-new"])
        self.assertEqual(stopping_decision(frozen, 20, {"test-cell": invalid})["action"], "stop-valid")
        valid = invalid | dict(status="qualified", improvement_percent=-100)
        self.assertEqual(stopping_decision(frozen, 20, {"test-cell": valid})["action"], "stop-valid")
        valid["source_run_ids"] = ["pilot-only"]
        self.assertEqual(stopping_decision(frozen, 20, {"test-cell": valid})["action"], "extend-fixed-batch")
        valid["source_run_ids"] = ["paper-new"]
        valid["n"] -= 1
        self.assertEqual(stopping_decision(frozen, 20, {"test-cell": valid})["action"], "extend-fixed-batch")
        with self.assertRaisesRegex(ValueError, "required cell"):
            stopping_decision(frozen, 20, {})
        frozen["minimum_observations"]["p99"] = 1
        with self.assertRaisesRegex(ValueError, "changed"):
            distribution(clusters(), range(3), frozen)

    def test_missing_or_nonfinite_metric_is_not_silently_dropped(self):
        for invalid in (None, float("nan"), float("inf"), -1, True):
            rows = clusters()
            rows[1]["observations"][0]["wall_ns"] = invalid
            with self.assertRaisesRegex(ValueError, "metric"):
                distribution(rows, range(3), policy())


if __name__ == "__main__":
    unittest.main()
