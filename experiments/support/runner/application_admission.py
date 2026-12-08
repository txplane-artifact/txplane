#!/usr/bin/env python3
"""Pre-candidate A/A service-mean gate; no tail or resource performance claim."""
import argparse
from collections import defaultdict
from pathlib import Path
import statistics
import time

from noise_admission import METHOD, calibrate, grouped, KEYS, admit as admit_service
from phase5_delivery import chart_from_raw, validate_application
from t6_scan import encoded, read, require, sha, write_new
from workload_protocol import exact


def load(run):
    chart, measurements, plan = chart_from_raw(run)
    validate_application(chart, measurements, plan)
    require(chart["workload"] == "application" and read(run/"run.json")["profile"] == "perf", "application perf required")
    build = read(run/"config/build/build.json")
    artifacts = read(run/"config/build/handoff/manifest.json")["files"]
    identity = {"plan": sha(encoded(plan)), "environment": read(run/"prepare.json")["environment"],
        "kernel": build["kernel_sha256"], "host_build": build["host_build"],
        "bpas": {k: v["sha256"] for k,v in artifacts.items() if k.endswith(".bpa")}}
    groups = defaultdict(dict)
    for s in measurements["sequences"]:
        if s["diagnostic"]: continue
        local = defaultdict(list)
        for row in s["transactions"]:
            if row["role"] not in ("measure", "recovery"): continue
            key = (s["cell_id"], row["role"], row["receipt"]["raw_status"], row["lifecycle_phase"])
            local[key].append(row["service_end_ns"]-row["service_start_ns"])
        for key, values in local.items():
            pair = (s["seed"], s["repetition"])
            require(pair not in groups[key], "duplicate sample")
            groups[key][pair] = {"value": statistics.mean(values), "process": s["process_instance_id"]}
    attempts = [read(p) for p in run.glob("raw/*/attempt.json")]
    return {"identity": identity, "groups": dict(groups), "seal": chart["raw_seal"],
            "started": min(a["started_at_unix_ns"] for a in attempts),
            "ended": max(a["ended_at_unix_ns"] for a in attempts), "build": build}


def pairs(left, right):
    exact(left["identity"], right["identity"], "incomparable workload/artifacts/host/profile")
    exact(sorted(left["groups"]), sorted(right["groups"]), "stratum coverage differs")
    result = []
    for key, values in left["groups"].items():
        exact(sorted(values), sorted(right["groups"][key]), "incomplete independent pairs")
        for (seed, repetition), a in values.items():
            b = right["groups"][key][seed, repetition]
            require(a["process"] != b["process"], "same process used as independent A/A")
            result.append({**dict(zip(KEYS,key)), "seed": seed, "repetition": repetition,
                           "off_mean_ns": a["value"], "on_mean_ns": b["value"]})
    return result


def noise(left_path, right_path, output):
    require(left_path.resolve() != right_path.resolve(), "A/A requires independent runs")
    left, right = load(left_path), load(right_path)
    require(left["build"]["driver_sha256"] == right["build"]["driver_sha256"] and
            left["build"]["source_files_sha256"] == right["build"]["source_files_sha256"], "A/A must use same build")
    require(left["ended"] < right["started"], "A/A blocks must run serially")
    policy = calibrate({"comparison": "reference-aa", "pairs": pairs(left,right)})
    write_new(output, {"schema": "txplane.application.noise.v1", "policy": policy,
        "created_unix_ns": time.time_ns(), "identity": left["identity"],
        "left": str(left_path.resolve()), "right": str(right_path.resolve()),
        "seals": [left["seal"], right["seal"]], "baseline": "left block, never auto-promoted",
        "scope": "observed A/A envelope for these service means only; not a confidence interval"})


def admit(policy_path, candidate_path, output):
    require(not output.exists() and not output.is_symlink() and
            not output.resolve().is_relative_to(candidate_path.resolve()), "new external report required")
    record = read(policy_path)
    left, right, candidate = load(Path(record["left"])), load(Path(record["right"])), load(candidate_path)
    value = evaluate(record, left, right, candidate, sha(policy_path.read_bytes()), str(candidate_path.resolve()))
    write_new(output, value)
    return value


def evaluate(record, left, right, candidate, policy_sha256, candidate_name):
    """Pure re-evaluation, also used with relocated, independently sealed raw."""
    exact([left["seal"], right["seal"]], record["seals"], "A/A source changed")
    recalculated = calibrate({"comparison": "reference-aa", "pairs": pairs(left,right)})
    exact(recalculated, record["policy"], "noise thresholds altered")
    exact(candidate["identity"], record["identity"], "candidate incomparable")
    require(candidate["started"] > record["created_unix_ns"] > right["ended"], "thresholds not frozen before candidate")
    deltas = grouped({"pairs": pairs(left,candidate)})
    service = admit_service({"comparison": "version-regression", "pairs": pairs(left, candidate)}, recalculated)
    limits = {tuple(r[k] for k in KEYS): r for r in service["strata"]}
    rows = []
    for key, values in sorted(deltas.items()):
        median = statistics.median(values)
        limit = limits[key]
        state = limit["status"]
        rows.append({**dict(zip(KEYS,key)), "status": state, "pairs": len(values),
            "median_symmetric_delta_percent": median, "all_deltas_percent": values,
            "allowed_regression_percent": limit["allowed_regression_percent"]})
    value = {"schema": "txplane.application.admission.v1", "method": METHOD,
        "status": service["status"],
        "strata": rows, "policy_sha256": policy_sha256, "candidate_raw_seal": candidate["seal"],
        "candidate": candidate_name, "tails": "NOT_ADMITTED", "resources": "NOT_GATED",
        "science_pass": False, "baseline_promoted": False}
    return value


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("calibrate", "admit"))
    for name in ("left", "right", "policy", "candidate"):
        p.add_argument("--"+name, type=Path)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.command == "calibrate":
        require(not a.output.resolve().is_relative_to(a.left.resolve()) and
                not a.output.resolve().is_relative_to(a.right.resolve()), "do not write into A/A evidence")
        noise(a.left, a.right, a.output)
    else:
        value = admit(a.policy, a.candidate, a.output)
        raise SystemExit(0 if value["status"] == "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE" else 1)
