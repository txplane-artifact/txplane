#!/usr/bin/env python3
"""A/A calibration followed by fresh, alternating reference/candidate processes.

Reuses observed-aa-envelope-v1, never changes historical thresholds. Receipt
resources are not Host RSS. Only market diagnostic RSS is sampled; authorization
RSS and all tails remain unassessed. Replay is excluded from timing groups.
"""
import argparse
from collections import defaultdict
import importlib
import math
from pathlib import Path
import statistics
import time

from authorization_workloads import check_seal
from noise_admission import KEYS, calibrate, admit
from t6_scan import encoded, read, require, sha, write_new

MODULES = {"authorization": "authorization_workloads", "market-observation": "market_observation"}


def load(kind, plan, output):
    require(kind in MODULES, "unknown extension")
    check_seal(plan); check_seal(output)
    spec = read(plan/"plan.json")
    require(spec["profile"] == "perf" and spec["repetitions"] >= 7, "formal independent perf repetitions required")
    actual = importlib.import_module(MODULES[kind]).report(plan, output)
    require(actual == read(output/"report.json"), "report differs from independently validated raw")
    groups, rss, starts, ends, processes, attempts = defaultdict(dict), [], [], [], set(), {}
    for path in sorted(output.glob("*/result.json")):
        from authorization_workloads import read_result, stratum
        value, request = (read_result(path) if kind == "authorization" else read(path)), read(path.parent/"request.json")
        attempt = read(path.parent/"attempt.json")
        starts.append(attempt["before"]["unix_ns"]); ends.append(attempt["after"]["unix_ns"])
        attempts[path.parent.name] = (starts[-1], ends[-1])
        rep = int(path.parent.name.split("-", 1)[0])
        if kind == "market-observation":
            if value["diagnostic"]:
                samples = value["resource_samples"]
                require(samples and all(type(s.get("process_rss_kib")) is int and s["process_rss_kib"] > 0 for s in samples),
                        "market diagnostic RSS missing")
                rss.append(max(s["process_rss_kib"] for s in samples))
                continue
            if request["execution"]["configuration"].get("host_stage_probe"): continue
            cell, process = value["cell_id"], value["process_instance_id"]
            rows = [t for t in value["transactions"] if t["role"] in ("measure", "recovery")]
        else:
            cell = path.parent.name[3:]
            process = value["process_id"]
            rows = value["transactions"]
        require(process not in processes, "duplicate independent process")
        processes.add(process)
        local = defaultdict(list)
        recovery_position = 0
        for row in rows:
            role = row.get("role", "measure")
            phase = row.get("phase", row.get("lifecycle_phase"))
            if kind == "authorization": phase = stratum(row)
            # Recovery positions have different costs; don't pool four positions.
            if role == "recovery":
                recovery_position += 1
                phase = f"followup-{recovery_position}"
            local[(cell, role, row["receipt"]["raw_status"], phase)].append(row)
        for key, transactions in local.items():
            require(rep not in groups[key], "duplicate process stratum")
            timing = statistics.mean(t["service_end_ns"]-t["service_start_ns"] for t in transactions)
            metrics = {k: max(t["receipt"][k] for t in transactions) for k in ("copied_bytes", "peak_memory_bytes")}
            require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in metrics.values()) and timing > 0,
                    "invalid measured metric")
            groups[key][rep] = {"service_ns": timing, "process": process, "count": len(transactions), **metrics}
    require(groups and all(set(g) == set(range(spec["repetitions"])) for g in groups.values()), "missing independent strata")
    return {"identity": {"kind": kind, "plan_seal": sha((plan/"checksums.json").read_bytes()),
                         "host": read(output/"host.json"), "environment": read(output/"environment.json")},
            "groups": dict(groups), "rss": rss, "started": min(starts), "ended": max(ends),
            "seal": sha((output/"checksums.json").read_bytes()), "attempts": attempts}


def interleaved(module, plan, reference, candidate):
    """AB/BA alternation is fixed before sampling, never selected from results."""
    from performance_host import exclusive
    from contextlib import closing
    with exclusive(), closing(module.run_attempts(plan, reference)) as a, closing(module.run_attempts(plan, candidate)) as b:
        index = 0
        while True:
            order = (a, b) if index % 2 == 0 else (b, a)
            names = [next(stream, None) for stream in order]
            require(names[0] == names[1], "paired execution has missing/extra attempts")
            if names[0] is None:
                break
            index += 1


def validate_order(reference, candidate, frozen_at):
    require(reference["attempts"].keys() == candidate["attempts"].keys(), "paired attempts differ")
    # Attempt chronology, not lexical case order (JSON keys are sorted).
    names = sorted(reference["attempts"], key=lambda n: min(reference["attempts"][n][0], candidate["attempts"][n][0]))
    previous = frozen_at
    for index, name in enumerate(names):
        a, b = reference["attempts"][name], candidate["attempts"][name]
        first, second = (a, b) if index % 2 == 0 else (b, a)
        require(previous < first[0] <= first[1] < second[0] <= second[1], "formal pairs must follow frozen AB/BA order")
        previous = second[1]


def pairs(left, right):
    require(left["identity"] == right["identity"] and left["groups"].keys() == right["groups"].keys(), "incomparable extension inputs/host/strata")
    left_ids = {s["process"] for g in left["groups"].values() for s in g.values()}
    right_ids = {s["process"] for g in right["groups"].values() for s in g.values()}
    require(not left_ids & right_ids, "process reused between arms")
    result = []
    for key in sorted(left["groups"]):
        a, b = left["groups"][key], right["groups"][key]
        require(a.keys() == b.keys(), "incomplete independent pairs")
        for repetition in sorted(a):
            require(a[repetition]["count"] == b[repetition]["count"], "changed transaction count")
            result.append({**dict(zip(KEYS, key)), "seed": 0, "repetition": repetition,
                "off_mean_ns": a[repetition]["service_ns"], "on_mean_ns": b[repetition]["service_ns"]})
    return result


def budgets_valid(budgets):
    require(type(budgets["receipt_growth_percent"]) in (int, float) and math.isfinite(budgets["receipt_growth_percent"])
            and budgets["receipt_growth_percent"] >= 0, "invalid receipt budget")
    require(type(budgets["max_diagnostic_rss_kib"]) is int and budgets["max_diagnostic_rss_kib"] > 0, "invalid RSS budget")


def evaluate(record, left, right, candidate, reference):
    budgets_valid(record["budgets"])
    require(left["ended"] < right["started"] and right["ended"] < record["created_unix_ns"] < candidate["started"],
            "A/A must precede frozen thresholds and candidate")
    require(record["registration_unix_ns"] < left["started"], "resource budgets must precede reference samples")
    require(record["seals"] == [left["seal"], right["seal"]], "A/A evidence changed")
    policy = calibrate({"comparison": "reference-aa", "pairs": pairs(left, right)})
    require(policy == record["policy"], "noise thresholds changed")
    validate_order(reference, candidate, record["created_unix_ns"])
    # Validate identity and disjoint processes against both calibration arms too.
    for calibration in (left, right):
        pairs(calibration, reference)
        pairs(calibration, candidate)
    service = admit({"comparison": "version-regression", "pairs": pairs(reference, candidate)}, policy)
    rows = []
    for key, group in candidate["groups"].items():
        for rep, value in group.items():
            for metric in ("copied_bytes", "peak_memory_bytes"):
                baseline = reference["groups"][key][rep][metric]
                limit = baseline * (1 + record["budgets"]["receipt_growth_percent"] / 100)
                rows.append({**dict(zip(KEYS, key)), "repetition": rep, "metric": metric,
                    "baseline": baseline, "candidate": value[metric], "status": "WITHIN_BUDGET" if value[metric] <= limit else "REGRESSION"})
    if candidate["identity"]["kind"] == "market-observation":
        require(candidate["rss"], "diagnostic RSS required")
    rss_pass = all(x <= record["budgets"]["max_diagnostic_rss_kib"] for x in candidate["rss"])
    passed = service["status"] == "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE" and rss_pass and all(r["status"] == "WITHIN_BUDGET" for r in rows)
    return {"schema": "txplane.extension-admission.v2", "status": "SCOPED_NO_REGRESSION" if passed else "REGRESSION",
        "service": service, "receipt_resources": rows, "diagnostic_rss": candidate["rss"], "rss_within_budget": rss_pass,
        "authorization_rss": "NOT_OBSERVED", "tails": "NOT_ADMITTED", "baseline_promoted": False,
        "candidate_seal": candidate["seal"], "reference_seal": reference["seal"],
        "formal_order": "per-attempt AB/BA; independent of calibration", "scope": __doc__}


def report(root):
    registration = read(root/"registration.json")
    record = read(root/"noise-policy.json")
    require(record["budgets"] == registration["budgets"] and record["registration_unix_ns"] == registration["created_unix_ns"],
            "preregistered resource budget changed")
    data = [load(registration["kind"], root/"plan", root/arm) for arm in ("aa-left", "aa-right", "candidate", "reference")]
    return evaluate(record, *data)


def run(kind, build, root, budgets):
    require(kind in MODULES, "unknown extension")
    budgets_valid(budgets)
    require(not root.exists() and not root.is_symlink() and not root.is_relative_to(build), "new campaign outside build required")
    from t6_build import check_build
    check_build(build)
    sources = read(build/"source-files.json")
    require(all(sources.get("experiments/support/runner/"+p.name) == sha(p.read_bytes())
                for p in Path(__file__).parent.glob("*.py")), "extension tools changed after recorded build; rebuild before sampling")
    module = importlib.import_module(MODULES[kind])
    root.mkdir(parents=True)
    write_new(root/"registration.json", {"schema": "txplane.extension-campaign.v2", "kind": kind,
        "formal_order": "per-attempt AB/BA; independent of calibration",
        "created_unix_ns": time.time_ns(), "budgets": budgets, "build": str(build), "scope": __doc__})
    try:
        module.prepare(build, root/"plan", "perf")
        for arm in ("aa-left", "aa-right"):
            module.run(root/"plan", root/arm)
        a, b = [load(kind, root/"plan", root/arm) for arm in ("aa-left", "aa-right")]
        require(a["ended"] < b["started"], "serial A/A required")
        policy = calibrate({"comparison": "reference-aa", "pairs": pairs(a, b)})
        write_new(root/"noise-policy.json", {"created_unix_ns": time.time_ns(), "policy": policy,
            "registration_unix_ns": read(root/"registration.json")["created_unix_ns"], "budgets": budgets,
            "seals": [a["seal"], b["seal"]]})
        interleaved(module, root/"plan", root/"reference", root/"candidate")
        value = report(root)
        write_new(root/"admission.json", value)
        return value
    except BaseException as error:
        write_new(root/"stopped.json", {"reason": str(error) or type(error).__name__, "scope": "preserved; no automatic retry"})
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("run", "report"))
    p.add_argument("--kind", choices=MODULES)
    p.add_argument("--build", type=Path)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--receipt-growth-percent", type=float, default=0)
    p.add_argument("--max-diagnostic-rss-kib", type=int, default=4194304)
    a = p.parse_args()
    if a.command == "run":
        require(a.kind is not None and a.build is not None, "kind and build required")
        value = run(a.kind, a.build.resolve(), a.directory.resolve(), {"receipt_growth_percent": a.receipt_growth_percent,
            "max_diagnostic_rss_kib": a.max_diagnostic_rss_kib})
    else:
        import json
        value = report(a.directory.resolve())
        print(json.dumps(value, sort_keys=True))
    raise SystemExit(0 if value["status"] == "SCOPED_NO_REGRESSION" else 1)
