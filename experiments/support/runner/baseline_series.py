#!/usr/bin/env python3
"""Explicit baseline-series transition, preregistered before new reference samples.

Never promotes a candidate or relaxes compatible_build. A transition records a
comparison break; it is not a claim of improvement across different artifacts.
"""
import argparse
from pathlib import Path
import time

from regression_gate import KINDS, bindings, check
from stage_matrix import protect_output
from t6_build import check_build
from t6_experiment import host_environment
from t6_scan import encoded, read, require, sha, write_new


def identity(path, build, environment):
    manifest = read(path/"handoff/manifest.json")
    return {"environment": environment, "kernel": build["kernel_sha256"], "host_build": build["host_build"],
            "artifacts": {k: v["sha256"] for k, v in manifest["files"].items() if k.endswith((".bpa", ".txar", ".elf"))}}


def changes(old, new):
    return [key for key in sorted(set(old) | set(new)) if old.get(key) != new.get(key)]


def prepare(previous, builds, output, reason, *, verified_previous=None):
    require(reason.strip(), "explicit transition reason required")
    require(set(builds) == set(KINDS), "all six builds required")
    old = check(read(previous)) if verified_previous is None else verified_previous
    require(old == read(previous), "verified historical baseline changed")
    roots = [previous, *builds.values(), *[Path(s["path"]) for b in old["batches"].values() for s in b["sources"].values()]]
    protect_output(output, roots)
    env, rows, sources = host_environment(), {}, set()
    for kind, path in builds.items():
        build = check_build(path)
        require(build["workload"] == kind, "matching perf build required")
        from continuous_suite import check_sampling
        check_sampling(read(path/"handoff/plan.json"), "perf")
        sources.add((build["source_files_sha256"], build["driver_sha256"]))
        new = identity(path, build, env)
        prior = old["batches"][kind]["sources"]["baseline"]["snapshot"]
        plan = read(path/"handoff/plan.json")
        delta = changes(prior["identity"], new)
        if prior["plan"] != plan: delta.append("workload_plan")
        rows[kind] = {"identity": new, "plan": plan, "build": str(path.resolve()),
                      "source_files_sha256": build["source_files_sha256"], "driver_sha256": build["driver_sha256"],
                      "build_sha256": sha((path/"build.json").read_bytes()), "comparison_breaks": delta}
    require(len(sources) == 1, "new series builds must share source and driver")
    write_new(output, {"schema": "txplane.baseline-series-plan.v1", "created_unix_ns": time.time_ns(),
        "previous": str(previous.resolve()), "previous_sha256": sha(previous.read_bytes()),
        "reason": reason, "resources": old["resources"], "batches": rows,
        "baseline_promoted": False, "scope": __doc__})


def validate_transition(plan, previous, current):
    require(plan["schema"] == "txplane.baseline-series-plan.v1" and set(plan["batches"]) == set(KINDS), "series plan schema/coverage")
    require(current["created_unix_ns"] > plan["created_unix_ns"] > previous["created_unix_ns"], "transition chronology")
    require(current["resources"] == plan["resources"] == previous["resources"], "resource budgets cannot change in this transition")
    rows = []
    for kind, expected in plan["batches"].items():
        old = previous["batches"][kind]["sources"]["baseline"]["snapshot"]
        delta = changes(old["identity"], expected["identity"])
        if old["plan"] != expected["plan"]: delta.append("workload_plan")
        require(delta == expected["comparison_breaks"], "comparison breaks changed")
        for source in current["batches"][kind]["sources"].values():
            data = source["snapshot"]
            require(data["started"] > plan["created_unix_ns"], "new reference predates preregistration")
            require(data["identity"] == expected["identity"] and data["plan"] == expected["plan"], "new reference differs from registered series")
            require(data["build"] == {"source_files_sha256": expected["source_files_sha256"],
                "driver_sha256": expected["driver_sha256"], "kernel_sha256": expected["identity"]["kernel"],
                "host_build": expected["identity"]["host_build"]}, "reference source differs from registered build")
        rows.append({"batch": kind, "comparison_breaks": delta,
                     "trend": "DISCONNECTED" if delta else "COMPARABLE_INPUTS_NO_GAIN_ASSESSED"})
    return rows


def finalize(plan_path, baseline, output):
    plan = read(plan_path)
    previous = Path(plan["previous"])
    require(sha(previous.read_bytes()) == plan["previous_sha256"], "previous baseline changed")
    current = check(read(baseline))
    old = check(read(previous))
    roots = [plan_path, previous, baseline, *[Path(s["path"]) for b in current["batches"].values() for s in b["sources"].values()],
             *[Path(s["path"]) for b in old["batches"].values() for s in b["sources"].values()],
             *[Path(b["build"]) for b in plan["batches"].values()]]
    protect_output(output, roots)
    rows = validate_transition(plan, old, current)
    write_new(output, {"schema": "txplane.baseline-series.v1", "status": "EXPLICIT_NEW_REFERENCE_SERIES",
        "plan_sha256": sha(plan_path.read_bytes()), "previous_sha256": plan["previous_sha256"],
        "baseline_sha256": sha(baseline.read_bytes()), "baseline": str(baseline.resolve()),
        "reason": plan["reason"], "rows": rows, "baseline_promoted": False,
        "performance_admission": "NOT_ASSESSED_BY_REGISTRATION"})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("prepare", "finalize"))
    p.add_argument("--previous", type=Path)
    p.add_argument("--build", action="append", default=[])
    p.add_argument("--reason")
    p.add_argument("--plan", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.command == "prepare":
        require(a.previous is not None and a.reason is not None, "previous and reason required")
        prepare(a.previous.resolve(), bindings(a.build), a.output, a.reason)
    else:
        require(a.plan is not None and a.baseline is not None, "plan and new baseline required")
        finalize(a.plan.resolve(), a.baseline.resolve(), a.output)
