"""One statistics layer for the three OPT-004 batches; never executes guests.

Inputs have already passed their independent business oracle. Pair independent
sequences, not correlated transactions; retain invalid/missing cells as N/A.
"""
import statistics

from benchmark_stats import improvement, quantile
from measurement import sequence_metrics
from t6_scan import encoded, require, sha
from coverage_index import observed_backends

METRICS = {
    "service_ns": ("ns/transaction", "lower-is-better"),
    "success_tps": ("committed transactions/second", "higher-is-better"),
    "rejected_tps": ("rejected transactions/second", "higher-is-better"),
    "recovery_service_ns": ("ns/recovery transaction", "lower-is-better"),
    "native_instructions": ("guest instructions/transaction", "lower-is-better"),
    "gas_consumed": ("gas/transaction", "lower-is-better"),
}


def kind(plan):
    return plan["schema"].split(".")[1].replace("t6-scan", "t6")


def policy(cells, workload):
    """Frozen before execution; no best-point/baseline selection from results."""
    result = {}
    for c in cells:
        reference, relation, scales = None, "absolute-only; no equivalent reference declared", []
        family = c.get("family", c.get("workload", "t6"))
        if workload == "t6":
            reference = f'd1-separate-c{c["calls"]}-b{c["object_bytes"]}'
            relation = "domain tradeoff; equal business, different isolation/Gas/instructions"
            scales = [{"axis": "calls", "x": c["calls"], "facet": f'bytes={c["object_bytes"]}', "series": c["variant"]},
                      {"axis": "object_bytes", "x": c["object_bytes"], "facet": f'calls={c["calls"]}', "series": c["variant"]}]
        elif workload == "application":
            # The fixed three-object market cases differ in semantics, not
            # scale. Keep absolute rows; do not connect failures into a fake
            # size curve at the same x coordinate.
            if c.get("module") != "market":
                scales = [{"axis": "assets_per_batch", "x": c["assets"], "facet": family, "series": c["group"]}]
        elif workload == "lifecycle":
            if c.get("recovery") and c["group"] == "failure-cost":
                reference = {"early": "recovery-control-rw-zero", "late": "recovery-control-late", "depth": "recovery-control-plain"}[family]
                relation = "recovery-only; equal final business state and followup, not pure cleanup"
            scales = [{"axis": "assets_per_batch" if family == "distribution" else "transactions",
                       "x": c["args"][0] if family == "distribution" else c["transactions"],
                       "facet": family, "series": c["group"]}]
        elif workload == "scale":
            if family == "function-scale":
                size, count = c["args"]
                scales = [{"axis": "request_bytes", "x": size, "facet": f"calls={count}", "series": family},
                          {"axis": "calls", "x": count, "facet": f"request_bytes={size}", "series": family}]
            else:
                axis = {"return-scale": "return_bytes", "security-config": "config_bytes", "security-modules": "module_count",
                        "security-bindings": "binding_count"}.get(family)
                scales = [{"axis": axis or "count", "x": c[axis] if axis else c["args"][0],
                           "facet": family, "series": c.get("variant", family)}]
        elif family == "security":
            variant = c["variant"]
            if variant != "unbound":
                reference = f'security-{c["hook"]["id"]}-' + ("unbound" if variant == "fixed-allow" else "fixed-allow")
                relation = "module dispatch/rule cost; not equivalent security strength"
        elif family in ("early", "late", "depth"):
            if c["group"] == "failure-cost":
                reference = c["id"].rsplit("-", 1)[0] + "-control"
                relation = "recovery-only: preceding failure versus control, not pure cleanup"
            axis = {"early": "pages", "late": "objects", "depth": "depth"}[family]
            x = c["pages"] if family == "early" else c["depth"] if family == "depth" else c["args"][0]
            scales = [{"axis": axis, "x": x, "facet": family, "series": c["variant"]}]
        elif family == "memory":
            scales = [{"axis": "pages", "x": c["args"][0], "facet": "memory", "series": c["id"].split("-", 2)[2]}]
        elif family in ("compute", "create", "updates"):
            axis = {"compute": "iterations", "create": "objects", "updates": "pages"}[family]
            scales = [{"axis": axis, "x": c["pages"] if family == "updates" else c["args"][0],
                       "facet": family, "series": family}]
        elif family == "events":
            count, size = c["args"]
            scales = [{"axis": "payload_bytes", "x": size, "facet": f"events count={count}", "series": "events"},
                      {"axis": "events", "x": count, "facet": f"events bytes={size}", "series": "events"}]
        elif family in ("compute-shape", "imported-memory", "multi-object"):
            axis, x = ("iterations", c["args"][0]) if family == "compute-shape" else (("pages", c["pages"]) if family == "imported-memory" else ("objects", c["objects"]))
            scales = [{"axis": axis, "x": x, "facet": family, "series": c["variant"]}]
        if reference == c["id"]:
            reference, relation = None, "reference cell; no self-pairs"
        result[c["id"]] = {"baseline_cell": reference, "relation": relation, "scales": scales}
    return {"version": 1, "sampling_unit": "independent-process-sequence", "minimum_repeats": 7,
            "center": "median of paired changes", "interval": "IQR, not confidence interval",
            "regression_threshold": None, "p95_minimum": 1000, "p99_minimum": 10000,
            "cells": result}


def sequence_values(s):
    values = sequence_metrics(s)
    recovery = [t["service_end_ns"]-t["service_start_ns"] for t in s["transactions"] if t["role"] == "recovery"]
    values["recovery_service_ns"] = statistics.mean(recovery) if recovery else None
    measured = [t for t in s["transactions"] if t["role"] == "measure"]
    for key in ("native_instructions", "gas_consumed"):
        raw = [t["receipt"].get(key) for t in measured]
        values[key] = statistics.mean(raw) if raw and all(v is not None for v in raw) else None
    return {"seed": s["seed"], "repetition": s["repetition"], "sequence_id": s["sequence_id"],
            "process_instance_id": s["process_instance_id"], **values}


def population(plan, report, verdict):
    expected = {(i["cell_id"], i["seed"], i["repetition"]) for i in plan["schedule"]}
    valid = {c["cell_id"] for c in verdict.get("cells", []) if c["status"] == "MEASUREMENTS_VALIDATED"}
    if "cells" not in verdict and verdict["status"] == "MEASUREMENTS_VALIDATED":
        valid = {c["id"] for c in plan["cells"]}
    rows, seen, processes = {c["id"]: [] for c in plan["cells"]}, set(), set()
    for s in report["sequences"]:
        if s.get("diagnostic", False):
            continue
        key = (s["cell_id"], s["seed"], s["repetition"])
        require(key in expected and key not in seen, "unplanned/duplicate statistical sample")
        require(s["process_instance_id"] not in processes, "independent sequences reused a process")
        seen.add(key); processes.add(s["process_instance_id"])
        if s["cell_id"] in valid:
            rows[s["cell_id"]].append(sequence_values(s))
    for cell in valid:
        require({k for k in seen if k[0] == cell} == {k for k in expected if k[0] == cell}, "validated cell missing timing repeats")
    return rows, valid


def analyze(plan, report, verdict, *, run_id, baseline_report=None, baseline_verdict=None, baseline_run_id=None):
    backends = observed_backends(report["sequences"])
    if baseline_report is not None:
        require(backends == observed_backends(baseline_report["sequences"]),
                "baseline memory backend differs; no implicit cross-backend performance pairing")
    workload = kind(plan)
    declared = policy(plan["cells"], workload)
    require(plan.get("report_policy") == declared, "report policy not frozen or changed")
    samples, valid = population(plan, report, verdict)
    other, other_valid = (population(plan, baseline_report, baseline_verdict) if baseline_report is not None else (samples, valid))
    absolute, comparisons, distributions = [], [], []
    for c in plan["cells"]:
        identity, values = c["id"], samples[c["id"]]
        rule = declared["cells"][identity]
        group, family = c.get("group", "normal"), c.get("family", c.get("workload", "t6"))
        baseline_id = identity if baseline_report is not None else rule["baseline_cell"]
        relation = "same-artifact host version; separately run blocks" if baseline_report is not None else rule["relation"]
        bm = {(s["seed"], s["repetition"]): s for s in other.get(baseline_id, [])}
        lifecycle = c.get("lifecycle", "materials-reused-new-session" if plan.get("sampling", {}).get("warmup_transactions") else "first-and-reused sequence")
        for metric, (unit, direction) in METRICS.items():
            v = [s[metric] for s in values if s[metric] is not None]
            reason = None if len(v) == len(values) and v else "measurement invalid/missing" if identity not in valid else "metric not collected/not applicable"
            row = {"run_id": run_id, "cell_id": identity, "group": group, "family": family, "lifecycle": lifecycle,
                   "metric": metric, "unit": unit, "direction": direction, "value": statistics.median(v) if reason is None else None,
                   "q25": quantile(v, .25) if reason is None else None, "q75": quantile(v, .75) if reason is None else None,
                   "independent_sequences": len(values), "transactions": sum(s["transactions"] for s in values),
                   "samples": [{k: s[k] for k in ("seed", "repetition", "sequence_id", "process_instance_id", "transactions", "sequence_ns")}
                               | {"value": s[metric]} for s in values], "missing_reason": reason,
                   "qualification": "INVALID_OR_UNAVAILABLE" if reason else "MEASURED_NOT_CALIBRATED" if len(v) >= 7 else "DIAGNOSTIC_INSUFFICIENT_REPEATS"}
            absolute.append(row)
            pair_reason = reason
            if baseline_id is None:
                pair_reason = rule["relation"]
            elif baseline_id not in other_valid:
                pair_reason = "baseline missing/invalid"
            elif baseline_report is None and group == "failure-cost" and metric != "recovery_service_ns":
                pair_reason = "different outcomes/work; compare absolute cost curves, not speedup"
            pairs = []
            if pair_reason is None:
                for b in values:
                    a = bm.get((b["seed"], b["repetition"]))
                    if a is None or a[metric] is None:
                        pair_reason = "incomplete baseline pairs"; break
                    require(a["process_instance_id"] != b["process_instance_id"] and a["sequence_id"] != b["sequence_id"], "self/reused statistical pair")
                    pairs.append({"seed": b["seed"], "repetition": b["repetition"],
                                  "baseline_sequence_id": a["sequence_id"], "candidate_sequence_id": b["sequence_id"],
                                  "baseline": a[metric], "candidate": b[metric], "absolute_delta": b[metric]-a[metric],
                                  "improvement_percent": improvement(a[metric], b[metric], direction)})
            if pair_reason is not None:
                pairs = []  # Keep the cell, never summarize a surviving subset.
            changes = [p["improvement_percent"] for p in pairs if p["improvement_percent"] is not None]
            if pairs and len(changes) != len(pairs):
                pair_reason = "zero baseline; percentage unavailable, absolute deltas retained"
            comparisons.append({**{k: row[k] for k in ("cell_id", "group", "family", "lifecycle", "metric", "unit", "direction")},
                "run_id": run_id, "baseline_run_id": baseline_run_id or run_id, "baseline_cell_id": baseline_id,
                "relation": relation, "candidate": row["value"],
                "baseline": statistics.median(p["baseline"] for p in pairs) if pairs else None,
                "pairs": pairs, "independent_pairs": len(pairs), "transactions": row["transactions"],
                "improvement_percent": statistics.median(changes) if changes and pair_reason is None else None,
                "q25": quantile(changes, .25) if changes and pair_reason is None else None,
                "q75": quantile(changes, .75) if changes and pair_reason is None else None,
                "missing_reason": pair_reason, "regression_verdict": "NOT_CALIBRATED"})
        # Keep lifecycle/result groups separate. No mean-of-p99 or tail claim
        # from the seven cold-start samples or correlated per-sequence calls.
        groups = {}
        if identity in valid:
            for s in report["sequences"]:
                if s.get("diagnostic", False) or s["cell_id"] != identity: continue
                for t in s["transactions"]:
                    if t["role"] not in ("measure", "recovery"): continue
                    key = (t["role"], t["receipt"]["status"], t["lifecycle_phase"])
                    groups.setdefault(key, []).append({"sequence_id": s["sequence_id"], "transaction_id": t["receipt"]["transaction_id"],
                                                      "service_ns": t["service_end_ns"]-t["service_start_ns"]})
        for (role, status, phase), points in groups.items():
            distributions.append({"cell_id": identity, "role": role, "status": status, "lifecycle": phase,
                "samples": points, "n": len(points), "independent_sequences": len({p["sequence_id"] for p in points}),
                "p50_ns": quantile([p["service_ns"] for p in points], .5), "p95_ns": None, "p99_ns": None,
                "unavailable_reason": "tail stability not calibrated; 1000/10000 samples and independent repeats are prerequisites"})
    return {"schema": "txplane.performance-report.v1", "run_id": run_id, "workload": workload,
        "memory_backends": backends,
            "plan_sha256": sha(encoded(plan)), "parameters": plan["cells"],
            "baseline_run_id": baseline_run_id, "comparison_mode": "separate-version-blocks" if baseline_report else "declared-within-run-mechanisms",
            "policy": declared, "absolute": absolute, "comparisons": comparisons, "latency_distributions": distributions,
            "coverage": {"planned_cells": len(plan["cells"]), "validated_cells": len(valid), "missing_or_invalid_cells": len(plan["cells"])-len(valid)},
            "report_sha256": sha(encoded(report)), "baseline_report_sha256": sha(encoded(baseline_report)) if baseline_report else None,
            "statistics": {"absolute": "median of independent sequence arithmetic means/rates", "changes": "median of independent paired changes",
                           "interval": "IQR, not confidence", "quantile": "linear interpolation (n-1)*p", "selection": "all planned cells; diagnostics excluded"},
            "science_pass": False, "paper_candidate": False}
