#!/usr/bin/env python3
"""Predeclare the complete phase-3 engineering matrix; revalidate raw runs.

No chart JSON is trusted as evidence. Full OPT-001 and OPT-002 remain pending.
Existing stage_experiment runs execute A/A and candidates; this is a coverage
gate above their per-stratum noise gate, not another measurement driver.
"""
import argparse
from importlib import import_module
from pathlib import Path
import time

from main import profile_config
from noise_admission import METHOD, admit, calibrate
from stage_stats import analyze
from t6_build import check_build
from t6_scan import encoded, plan as t6_plan, read, require, sha, write_new
from coverage_index import OPTIMIZATION_PENDING
from execution_protocol import require_software_workflow

BATCHES = ("t6", "normal", "sensitive", "shape", "scale")
IDENTITY = ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")
PENDING = OPTIMIZATION_PENDING


def canonical_plan(kind):
    profile = profile_config("perf")
    return t6_plan(profile) if kind == "t6" else import_module(kind + "_workloads").plan(profile)


def protect_output(output, roots):
    require(output.suffix == ".json" and not output.exists() and not output.is_symlink(),
            "output must be a new .json file")
    require(all(not output.resolve().is_relative_to(root.resolve()) for root in roots),
            "output must be outside frozen builds/runs")


def check_selection(build, entry, selected):
    # Tie coverage to the independently sealed build, not only a user-editable
    # matrix entry. Editing both entry.cells and entry.plan_sha256 cannot admit
    # a cropped run from an otherwise complete build.
    require(build["plan_sha256"] == entry["plan_sha256"] == sha(encoded(selected)) and
            [c["id"] for c in selected["cells"]] == entry["cells"], "partial matrix selection")


def check_reference(recorded, reference):
    calculated = calibrate(reference)
    require(all(recorded[k] == v for k, v in calculated.items()) and
            recorded["reference_run_id"] == reference["source_run_id"] and
            recorded["reference_checksums_sha256"] == reference["source_checksums_sha256"],
            "candidate used a different A/A calibration")


def prepare(builds, output):
    from stage_experiment import check_tools
    protect_output(output, builds)
    entries, identity = {}, None
    for path in builds:
        path = path.resolve()
        build = check_build(path)
        require_software_workflow(build, "five-batch formal-loop matrix")
        check_tools(path)
        kind = build["workload"]
        require(kind in BATCHES and kind not in entries, "unknown/duplicate matrix batch")
        plan = read(path / "handoff/plan.json")
        require(encoded(plan) == encoded(canonical_plan(kind)), "matrix requires complete current perf plan")
        current = {k: build[k] for k in IDENTITY}
        require(identity is None or identity == current, "matrix builds differ in source/driver/kernel/Host build")
        identity = current
        entries[kind] = {"build_path": str(path), "build_sha256": sha(encoded(build)),
                         "plan_sha256": sha(encoded(plan)), "cells": [c["id"] for c in plan["cells"]]}
    require(set(entries) == set(BATCHES), "matrix requires all five batches")
    write_new(output, {"schema": "txplane.stage-matrix.v1", "created_unix_ns": time.time_ns(),
        "build_identity": identity, "batches": entries, "noise_method": METHOD,
        "required_comparison": "formal-loop", "pending": PENDING, "science_pass": False})


def evaluate(batches):
    """Coverage and noise are separate: a quiet subset cannot pass the matrix."""
    require(set(batches) <= set(BATCHES), "unknown matrix batch")
    rows = []
    for kind in BATCHES:
        runs = batches.get(kind, {})
        require(set(runs) <= {"reference-aa", "formal-loop"}, "unsupported matrix comparison")
        aa, candidate = runs.get("reference-aa"), runs.get("formal-loop")
        if aa is None:
            status = "PENDING_AA"
        else:
            policy = calibrate(aa)
            status = "PENDING_CANDIDATE_RUN" if candidate is None else admit(candidate, policy)["status"]
        # Missing raw failure boundary must not be silently treated as zero cost.
        gaps = sum(r["status"] != "HOST_TERMINAL_BOUNDARY_OBSERVED"
                   for chart in runs.values() for r in chart.get("failure_termination", []))
        if gaps:
            status = "INCOMPLETE_FAILURE_OBSERVATION"
        rows.append({"batch": kind, "status": status, "missing_failure_boundaries": gaps})
    passed = all(r["status"] == "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE" for r in rows)
    return {"schema": "txplane.stage-matrix-admission.v1", "rows": rows,
            "status": "ENGINEERING_MATRIX_NO_REGRESSION" if passed else "NOT_ADMITTED",
            "science_pass": False, "pending": PENDING,
            "scope": "complete current five-batch OPT-003 service-mean matrix; not all OPT-001/002, tails or long-run acceptance"}


def report(matrix_path, runs, output):
    from stage_experiment import collect
    protect_output(output, runs)
    matrix = read(matrix_path)
    require(matrix["schema"] == "txplane.stage-matrix.v1" and matrix["noise_method"] == METHOD
            and matrix["required_comparison"] == "formal-loop" and matrix["pending"] == PENDING
            and set(matrix["batches"]) == set(BATCHES), "unknown/incomplete matrix policy")
    protect_output(output, [Path(entry["build_path"]) for entry in matrix["batches"].values()])
    batches, evidence, environments = {}, [], []
    for path in runs:
        path = path.resolve()
        metadata, build, samples = collect(path)  # raw seals, requests, business oracles, A/A chronology
        kind = build["workload"]
        require(kind in BATCHES, "unknown batch")
        entry = matrix["batches"][kind]
        require(sha(encoded(build)) == entry["build_sha256"] and
                {k: build[k] for k in IDENTITY} == matrix["build_identity"], "run differs from frozen matrix build")
        config = read(path / "config/selection.json")
        selected = config["plan"]
        check_selection(build, entry, selected)
        mode = config["comparison"]
        require(mode in ("reference-aa", "formal-loop"), "matrix requires reference-aa or formal-loop")
        group = batches.setdefault(kind, {})
        require(mode not in group, "duplicate matrix run; no best-of selection")
        first = min(read(p)["host_before"]["unix_ns"] for p in (path / "raw").glob("*/attempt.json"))
        require(type(matrix["created_unix_ns"]) is int and matrix["created_unix_ns"] < first,
                "matrix must be frozen before A/A or candidate execution")
        environment = read(path / "prepare.json")["environment"]
        require(not environments or environment == environments[0], "matrix Host environment differs")
        environments.append(environment)
        chart = analyze(samples, mode)
        chart["source_run_id"] = metadata["run_id"]
        chart["source_checksums_sha256"] = sha((path / "checksums.json").read_bytes())
        if mode == "formal-loop":
            require((path / "config/noise-policy.json").is_file(), "candidate missing pre-run A/A policy")
            chart["recorded_noise_policy"] = read(path / "config/noise-policy.json")
        group[mode] = chart
        evidence.append({"batch": kind, "comparison": mode, "run_id": metadata["run_id"],
                         "raw_checksums_sha256": sha((path / "checksums.json").read_bytes())})
    for group in batches.values():
        if "formal-loop" in group and "reference-aa" in group:
            check_reference(group["formal-loop"]["recorded_noise_policy"], group["reference-aa"])
    result = evaluate(batches)
    result.update(matrix_sha256=sha(matrix_path.read_bytes()), evidence=evidence,
                  matrix_tool_sha256=sha(Path(__file__).read_bytes()))
    write_new(output, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--build", type=Path, action="append", required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    report_parser = sub.add_parser("report")
    report_parser.add_argument("--matrix", type=Path, required=True)
    report_parser.add_argument("--run", type=Path, action="append", default=[])
    report_parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            prepare(args.build, args.output)
        else:
            result = report(args.matrix, args.run, args.output)
            print(result["status"])
            return 0 if result["status"] == "ENGINEERING_MATRIX_NO_REGRESSION" else 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"stage matrix error: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
