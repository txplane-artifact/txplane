"""Frozen scheduling hints, separate from performance admission and sampling.

The shared queue has no CPU owners. An idle lane reserves a whole group only
after the ordinary launch budgets pass. Exact historical elapsed times affect
priority, never acceptance or selection of measured samples.
"""
from fractions import Fraction
from t6_scan import encoded, require, sha

POLICY = "shared-longest-group-first-v1"
POOL = "unassigned"


def enabled(policy):
    return policy.get("scheduling", {}).get("policy") == POLICY


def work(plan, comparison):
    from stage_experiment import jobs
    selected = jobs(plan, comparison)
    return {"sequences": len(selected), "jobs_sha256": sha(encoded(selected))}


def check_work(campaign, index, plan):
    if enabled(campaign.get("execution", {})):
        entry = campaign["entries"][index]
        require(entry.get("scheduling_work") == work(plan, entry["comparison"]),
                "scheduling work differs from executable sequences")


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _median(values):
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[middle] if len(ordered) % 2 else Fraction(ordered[middle - 1] + ordered[middle], 2)


def _key(row):
    return tuple(row[k] for k in ("build_sha256", "plan_sha256", "comparison", "sequences"))


def freeze(request, entries):
    require(isinstance(request, dict) and set(request) == {"policy", "history"}
            and request["policy"] == POLICY and isinstance(request["history"], list),
            "invalid work scheduling request")
    for entry in entries:
        count = entry.get("scheduling_work")
        require(isinstance(count, dict) and set(count) == {"sequences", "jobs_sha256"}
                and type(count["sequences"]) is int and count["sequences"] > 0
                and _digest(count["jobs_sha256"]), "missing/invalid executable scheduling work")
    wanted = {_key({**e, **e["scheduling_work"]}) for e in entries}
    observations, sources = {}, set()
    for row in request["history"]:
        require(isinstance(row, dict) and set(row) == {
            "build_sha256", "plan_sha256", "comparison", "sequences", "elapsed_ns", "evidence_sha256"},
            "invalid scheduling history")
        require(all(_digest(row[k]) for k in ("build_sha256", "plan_sha256", "evidence_sha256"))
                and isinstance(row["comparison"], str)
                and all(type(row[k]) is int and row[k] > 0 for k in ("sequences", "elapsed_ns")),
                "invalid scheduling history values")
        require(row["evidence_sha256"] not in sources, "duplicate scheduling history evidence")
        sources.add(row["evidence_sha256"])
        if _key(row) in wanted:
            observations.setdefault(_key(row), []).append(row["elapsed_ns"])
    # With no usable elapsed evidence, weights are sequences, not invented ETAs.
    # For partially observed workloads use a common median per-sequence rate.
    rate = (_median([Fraction(int(_median(times)), key[-1])
                     for key, times in observations.items()]) if observations else None)
    costs = []
    for entry in entries:
        count = entry["scheduling_work"]["sequences"]
        times = observations.get(_key({**entry, **entry["scheduling_work"]}))
        estimate = int(_median(times)) if times else max(1, int(rate * count)) if rate is not None else None
        costs.append({"sequences": count, "estimated_ns": estimate, "weight": estimate or count,
                      "source": "matched-history-median" if times else
                                "median-sequence-rate" if rate is not None else "sequence-count"})
    return {"policy": POLICY, "weight_basis": "estimated-nanoseconds" if observations else "sequences",
            "entries": costs, "history_sha256": sha(encoded(request["history"]))}
