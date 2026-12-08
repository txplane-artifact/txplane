"""Fixed E03 admission checks for parallel collection and cold ledger setup.

Only oracle-verified observations enter this pure check. All planned blocks and
sample positions are retained; timing drift is advisory and never selects a new
sample. Correctness and evidence-integrity failures still block admission.
"""
from copy import deepcopy


DETERMINISTIC_METRICS = ("gas", "instructions", "cross_domain_calls", "address_space_capacity_bytes")
TIMING_METRICS = ("wall_ns", "cpu_ns")
OPTIMIZATION_RULE = dict(
    version="domain-optimization-admission-v2",
    blocks=[0, 1, 2], samples_per_block=20,
    comparisons=dict(parallel=["performance", "serial-reference"],
                     cold_setup=["serial-reference", "setup-reference"]),
    deterministic_metrics=list(DETERMINISTIC_METRICS),
    semantics="exact ordered per-sample digest equality",
    timing_metrics=list(TIMING_METRICS), timing_statistic="within-block median",
    maximum_absolute_relative_deviation=.10,
    timing_deviation_action="warning; does not block admission",
    baseline="second phase in each comparison",
    cpu="same logical CPU for both phases of every comparison",
    processes="distinct process and sequence identities across every input row",
    selection="all planned blocks and all sample positions; no exclusions or retries",
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _mismatches(candidate, baseline):
    return [dict(sample_index=i, candidate=a, baseline=b)
            for i, (a, b) in enumerate(zip(candidate, baseline)) if a != b]


def _timing(candidate, baseline):
    # Exactly compare the sum of the two central integer observations. Avoid
    # floating-point rounding at the predeclared 10% boundary.
    candidate = sorted(candidate)
    baseline = sorted(baseline)
    a, b = candidate[9] + candidate[10], baseline[9] + baseline[10]
    delta = abs(a - b)
    return dict(candidate_median_ns=a / 2, baseline_median_ns=b / 2,
                candidate_median_twice_ns=a, baseline_median_twice_ns=b,
                absolute_relative_deviation=delta / b, passed=delta * 10 <= b)


def optimization_validation(rows, required_cells):
    """Return passed/warning/failed; malformed or missing data raises.

    ``required_cells`` is the caller's complete performance-cell list, with
    canonical ``id`` and ``temperature`` fields. It is not silently filtered.
    Each row contains 20 oracle observations and 20 ordered semantic digests.
    """
    _require(isinstance(rows, (list, tuple)) and isinstance(required_cells, (list, tuple)),
             "optimization inputs must be row and canonical-cell sequences")
    cells = {}
    for case in required_cells:
        _require(isinstance(case, dict) and isinstance(case.get("id"), str) and case["id"]
                 and case.get("temperature") in ("cold", "warm"), "invalid optimization cell")
        _require(case["id"] not in cells, "duplicate optimization cell")
        cells[case["id"]] = case
    _require(cells, "empty optimization cell coverage")
    expected = {(identity, block, phase) for identity, case in cells.items()
                for block in range(3)
                for phase in (("performance", "serial-reference", "setup-reference")
                              if case["temperature"] == "cold" else ("performance", "serial-reference"))}
    indexed, processes, sequences = {}, set(), set()
    for row in rows:
        _require(isinstance(row, dict), "invalid optimization row")
        identity, block, phase = row.get("case_id"), row.get("block"), row.get("phase")
        _require(isinstance(identity, str) and type(block) is int and isinstance(phase, str),
                 "invalid optimization row identity")
        key = (identity, block, phase)
        _require(key in expected and key not in indexed, "unplanned/duplicate optimization block")
        _require(type(row.get("cpu")) is int and row["cpu"] >= 0, "missing/invalid optimization CPU")
        for field, seen in (("process_instance_id", processes), ("sequence_id", sequences)):
            value = row.get(field)
            _require(isinstance(value, str) and value and value not in seen,
                     "missing/reused optimization " + field)
            seen.add(value)
        observations, digests = row.get("observations"), row.get("semantic_digests")
        _require(isinstance(observations, list) and len(observations) == 20,
                 "optimization block needs exactly 20 observations")
        _require(isinstance(digests, list) and len(digests) == 20
                 and all(isinstance(value, str) and value for value in digests),
                 "optimization block needs 20 ordered semantic digests")
        for observation in observations:
            _require(isinstance(observation, dict), "invalid optimization observation")
            for metric in DETERMINISTIC_METRICS + TIMING_METRICS:
                value = observation.get(metric)
                _require(type(value) is int and value >= (1 if metric in TIMING_METRICS else 0),
                         "missing/noninteger/negative optimization metric: " + metric)
                _require(metric not in TIMING_METRICS or value < 1 << 64,
                         "optimization timestamp exceeds the producer's uint64 clock")
        indexed[key] = row
    _require(set(indexed) == expected, "missing optimization cell/block/phase coverage")

    comparisons = []
    for identity, case in cells.items():
        pairs = [("parallel", "performance", "serial-reference")]
        if case["temperature"] == "cold":
            pairs.append(("cold_setup", "serial-reference", "setup-reference"))
        for block in range(3):
            for kind, candidate_phase, baseline_phase in pairs:
                a, b = indexed[(identity, block, candidate_phase)], indexed[(identity, block, baseline_phase)]
                metrics = {}
                for metric in DETERMINISTIC_METRICS:
                    mismatch = _mismatches([o[metric] for o in a["observations"]],
                                           [o[metric] for o in b["observations"]])
                    metrics[metric] = dict(passed=not mismatch, mismatches=mismatch)
                mismatch = _mismatches(a["semantic_digests"], b["semantic_digests"])
                semantic = dict(passed=not mismatch, mismatches=mismatch)
                timing = {metric: _timing([o[metric] for o in a["observations"]],
                                          [o[metric] for o in b["observations"]]) for metric in TIMING_METRICS}
                same_cpu = a["cpu"] == b["cpu"]
                comparisons.append(dict(case_id=identity, block=block, kind=kind,
                    candidate_phase=candidate_phase, baseline_phase=baseline_phase,
                    candidate_sequence_id=a["sequence_id"], baseline_sequence_id=b["sequence_id"],
                    candidate_cpu=a["cpu"], baseline_cpu=b["cpu"], same_cpu=same_cpu,
                    deterministic_metrics=metrics, semantic_digests=semantic, timing=timing,
                    timing_passed=all(m["passed"] for m in timing.values()),
                    passed=same_cpu and semantic["passed"] and all(m["passed"] for m in metrics.values())))
    passed = sum(c["passed"] for c in comparisons)
    warned = sum(not c["timing_passed"] for c in comparisons)
    return dict(schema="txplane.domain-optimization-validation.v2", rule=deepcopy(OPTIMIZATION_RULE),
                status="failed" if passed != len(comparisons) else "warning" if warned else "passed",
                result=dict(comparisons=len(comparisons), passed=passed, failed=len(comparisons) - passed, warned=warned),
                comparisons=comparisons, rows=deepcopy(list(rows)), required_cells=deepcopy(list(required_cells)))
