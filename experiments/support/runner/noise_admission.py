"""Pre-candidate engineering admission from independent, same-build A/A pairs.

This is a deterministic observed-envelope rule, NOT a confidence interval or a
calibrated tail/memory gate. Every cell/result/role/lifecycle must be covered.
Thresholds never use candidate observations, and no pairs are discarded.
"""
from collections import defaultdict
import math
import statistics

from t6_scan import encoded, require, sha

LEGACY_METHOD = {"version": "observed-aa-envelope-v1", "minimum_independent_pairs": 7,
          "minimum_detectable_percent": 0.5, "benefit_noise_multiplier": 2,
          "regression_noise_multiplier": 1,
          "rule": "all observed pair deltas retained; per-stratum maximum absolute symmetric A/A delta",
          "scope": "service means only; not tail, RSS, background or whole-stage completion"}
METHOD = {**LEGACY_METHOD, "version": "bounded-aa-envelope-v2",
          "maximum_aa_noise_percent": 10.0,
          "quality_rule": "reject entire calibration if any stratum exceeds the frozen symmetric A/A ceiling"}
KEYS = ("cell_id", "role", "raw_status", "lifecycle_phase")


def require_quality(deltas, key):
    envelope = max(abs(d) for d in deltas)
    require(envelope <= METHOD["maximum_aa_noise_percent"],
            f"INSUFFICIENT_MEASUREMENT: A/A noise for {key} is {envelope:.6g}% "
            f"above frozen {METHOD['maximum_aa_noise_percent']}% ceiling; retain all samples, do not widen thresholds")


def validate_policy(policy):
    """Current admission only. Legacy evidence is replayed under its own method."""
    require(policy.get("schema") == "txplane.noise-policy.v1" and policy.get("method") == METHOD,
            "noise policy is not current; preserve historical evidence and freeze a new calibration")
    require(policy["strata"], "empty noise policy")
    keys = set()
    for row in policy["strata"]:
        key = tuple(row[k] for k in KEYS)
        require(key not in keys, "duplicate noise stratum")
        keys.add(key)
        deltas = row["symmetric_deltas_percent"]
        require(len(deltas) == row["pairs"] and len(deltas) >= METHOD["minimum_independent_pairs"]
                and all(type(d) in (int, float) and math.isfinite(d) and abs(d) < 200 for d in deltas),
                "invalid calibration samples")
        require_quality(deltas, key)
        envelope = max(abs(d) for d in deltas)
        require(row["noise_envelope_percent"] == envelope and
                row["allowed_regression_percent"] == max(METHOD["minimum_detectable_percent"], envelope) and
                row["minimum_benefit_percent"] == max(METHOD["minimum_detectable_percent"], 2 * envelope),
                "noise thresholds changed")


def grouped(chart):
    groups, identities = defaultdict(list), set()
    for row in chart["pairs"]:
        key = tuple(row[k] for k in KEYS)
        identity = (*key, row["seed"], row["repetition"])
        require(identity not in identities, "duplicate independent noise pair")
        identities.add(identity)
        left, right = row["off_mean_ns"], row["on_mean_ns"]
        require(all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in (left, right)),
                "invalid paired service mean")
        groups[key].append((right - left) / ((left + right) / 2) * 100)
    require(groups, "empty noise comparison")
    return groups


def calibrate(chart, *, method=None):
    # Explicit legacy mode is only for historical record validation, never
    # selected by a candidate or by a CLI flag.
    method = METHOD if method is None else method
    require(method in (METHOD, LEGACY_METHOD), "unknown calibration method")
    require(chart["comparison"] == "reference-aa", "noise reference must execute the SAME reference implementation twice")
    groups = grouped(chart)
    result = []
    for key, deltas in sorted(groups.items()):
        require(len(deltas) >= METHOD["minimum_independent_pairs"], "insufficient independent A/A pairs")
        envelope = max(abs(d) for d in deltas)
        if method == METHOD:
            require_quality(deltas, key)
        result.append({**dict(zip(KEYS, key)), "pairs": len(deltas), "symmetric_deltas_percent": deltas,
            "noise_envelope_percent": envelope,
            "allowed_regression_percent": max(METHOD["minimum_detectable_percent"], envelope),
            "minimum_benefit_percent": max(METHOD["minimum_detectable_percent"], 2 * envelope)})
    return {"schema": "txplane.noise-policy.v1", "method": dict(method), "strata": result,
            "reference_pairs_sha256": sha(encoded(chart["pairs"]))}


def admit(chart, policy):
    require(chart["comparison"] in ("formal-loop", "static-validation", "version-regression"), "noise gate requires an actual candidate")
    validate_policy(policy)
    groups = grouped(chart)
    thresholds = {tuple(row[k] for k in KEYS): row for row in policy["strata"]}
    require(len(thresholds) == len(policy["strata"]) and set(thresholds) == set(groups), "noise reference coverage differs")
    rows = []
    for key, deltas in sorted(groups.items()):
        limits = thresholds[key]
        median = statistics.median(deltas)
        if len(deltas) < METHOD["minimum_independent_pairs"]:
            status = "INSUFFICIENT_PAIRS"
        elif median > limits["allowed_regression_percent"]:
            status = "REGRESSION"
        elif median < -limits["minimum_benefit_percent"]:
            status = "IMPROVEMENT_ABOVE_OBSERVED_NOISE"
        else:
            status = "WITHIN_OBSERVED_NOISE"
        rows.append({**dict(zip(KEYS, key)), "status": status, "independent_pairs": len(deltas),
                     "median_symmetric_delta_percent": median,
                     "allowed_regression_percent": limits["allowed_regression_percent"],
                     "minimum_benefit_percent": limits["minimum_benefit_percent"]})
    return {"schema": "txplane.noise-admission.v1", "method": METHOD,
            "policy_sha256": sha(encoded(policy)), "science_pass": False,
            "status": "REGRESSION" if any(r["status"] == "REGRESSION" for r in rows) else
                "INSUFFICIENT_PAIRS" if any(r["status"] == "INSUFFICIENT_PAIRS" for r in rows) else
                "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE",
            "strata": rows}
