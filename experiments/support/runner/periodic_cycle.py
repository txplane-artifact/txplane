#!/usr/bin/env python3
"""One fresh periodic cycle, frozen sources, no retries or baseline promotion."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from t6_build import source_files
from t6_experiment import host_environment
from t6_scan import ROOT, encoded, read, require, sha, write_new
from regression_gate import check as check_baseline, compatible_build


def run(args):
    from execution_protocol import require_software_workflow
    backend = getattr(args, "memory_backend", "software-mmu")
    require_software_workflow({"memory_backend": backend}, "complete periodic cycle")
    root = args.directory.resolve()
    require(not root.exists() and root.is_relative_to(ROOT/"target"), "new cycle under target required")
    require(args.history.is_file(), "explicit prior G5/G6 history required")
    require(args.baseline.is_file(), "explicit fixed performance --baseline required")
    baseline = check_baseline(read(args.baseline))
    baseline_sha = sha(args.baseline.read_bytes())
    require(shutil.disk_usage(ROOT).free >= 50*1024**3, "at least 50 GiB free required before periodic")
    root.mkdir(parents=True)
    tools = Path(__file__).parent
    frozen, host = source_files(), host_environment()
    prefix = root.name
    write_new(root/"registration.json", {"created_unix_ns": time.time_ns(), "source_files": frozen,
        "source_files_sha256": sha(encoded(frozen)), "host": host,
        "history_sha256": sha(args.history.read_bytes()), "history": str(args.history.resolve()),
        "baseline": str(args.baseline.resolve()), "baseline_sha256": baseline_sha,
        "scope": "fresh seven builds; application A/A before candidate; full periodic; no resumed samples",
        "memory_backend": backend,
        "phase4": {"repetitions": 7, "transactions": 10000, "soak_ms": 900000},
        "step_timeout_seconds": args.step_timeout_seconds,
        "archive": "separate export command after completion; preserve incomplete cycles"})
    steps = []
    def call(label, tool, *values):
        require(source_files() == frozen and host_environment() == host, "source/host changed during cycle")
        require(sha(args.baseline.read_bytes()) == baseline_sha, "fixed baseline changed during cycle")
        argv = list(map(str, [sys.executable, "-B", tools/tool, *values]))
        started = time.time_ns()
        write_new(root/(label+"-started.json"), {"argv": argv, "unix_ns": started})
        print("START "+label, flush=True)
        with (root/(label+".log")).open("x") as log:
            from process_budget import run as supervised
            code, elapsed, outcome = supervised(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                timeout=args.step_timeout_seconds)
        result = {"step": label, "exit_code": code, "outcome": outcome, "elapsed_seconds": elapsed,
                  "started_unix_ns": started, "ended_unix_ns": time.time_ns()}
        write_new(root/(label+"-finished.json"), result); steps.append(result)
        gate_rejection = (label == "suite-run" and code == 1 and (root/"suite/result.json").is_file()
                          and read(root/"suite/result.json")["measurement_status"] == "VALIDATED")
        require(outcome == "finished" and (code == 0 or gate_rejection), "cycle stopped at "+label+"; attempt retained, no retries")
        print("COMPLETE "+label, flush=True)
    try:
        builds = {k: root/("build-"+k) for k in ("application", "normal", "sensitive", "shape", "scale", "t6", "lifecycle")}
        for kind, path in builds.items():
            call("build-"+kind, "t6_build.py", "build", "--workload", kind, "--profile", "perf", "--directory", path,
                 "--memory-backend", backend)
            if kind != "lifecycle":
                compatible_build(kind, path, read(path/"build.json"), baseline, host)
            if kind == "normal":
                call("activation-preflight", "activation_replay.py", "--build", path, "--output", root/"activation-preflight")
        for arm in ("aa-left", "aa-right"):
            call(arm, "main.py", "all", "E06", "--case", "E06-APPLICATION", "--profile", "perf",
                 "--workload-build", builds["application"], "--run-id", prefix+"-"+arm)
        base = ROOT/"experiments/results/E06/perf"
        call("calibrate", "application_admission.py", "calibrate", "--left", base/(prefix+"-aa-left"),
             "--right", base/(prefix+"-aa-right"), "--output", root/"noise-policy.json")
        call("pilot", "main.py", "all", "E03", "--case", "E03-DOMAIN", "--profile", "perf",
             "--t6-build", builds["t6"], "--t6-cell", "d2-partial-c1-b4", "--run-id", prefix+"-pilot")
        call("campaign-prepare", "phase4_campaign.py", "prepare", "--build", builds["lifecycle"],
             "--directory", root/"campaign", "--history", args.history.resolve(), "--cpu", host["affinity"][0])
        bindings = [v for k,p in builds.items() if k != "lifecycle" for v in ("--build", f"{k}={p}")]
        call("suite-prepare", "continuous_suite.py", "prepare", "--tier", "periodic", "--prefix", prefix,
             "--directory", root/"suite", *bindings, "--phase4", root/"campaign", "--t6-pilot",
             ROOT/"experiments/results/E03/perf"/(prefix+"-pilot"), "--noise-policy", root/"noise-policy.json",
             "--baseline", args.baseline.resolve())
        call("suite-run", "continuous_suite.py", "run", "--directory", root/"suite")
        require(source_files() == frozen and host_environment() == host, "source/host changed")
        write_new(root/"completed.json", {"steps": steps, "result": read(root/"suite/result.json"),
            "ended_unix_ns": time.time_ns(), "history_preserved": sha(args.history.read_bytes()) == read(root/"registration.json")["history_sha256"]})
    except BaseException as error:
        write_new(root/"stopped.json", {"steps": steps, "reason": str(error) or type(error).__name__, "ended_unix_ns": time.time_ns()})
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--history", type=Path, required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--memory-backend", choices=("software-mmu", "host-mmu"), default="software-mmu")
    p.add_argument("--step-timeout-seconds", type=int, default=172800, help="outer deadline per cycle step, including full suite")
    args = p.parse_args()
    require(args.step_timeout_seconds > 0, "positive step timeout required")
    run(args)
    if read(args.directory.resolve()/"suite/result.json")["performance_admission"] != "ENGINEERING_CONTINUOUS_NO_REGRESSION":
        raise SystemExit(1)
