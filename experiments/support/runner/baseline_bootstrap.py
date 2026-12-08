#!/usr/bin/env python3
"""Build a NEW preregistered reference series; never overwrite/select the old one.

This is reference acquisition, not daily/periodic candidate acceptance. Callers
must subsequently pass the explicit new baseline to those entrypoints.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import time

from baseline_series import prepare as prepare_series, finalize
from regression_gate import KINDS, check, freeze
from stage_matrix import BATCHES
from t6_build import source_files
from t6_experiment import host_environment
from t6_scan import ROOT, encoded, read, require, sha, write_new
from process_budget import run as supervised


def reference_jobs(root):
    """All five A/A blocks finish before any formal-loop reference block."""
    tools = Path(__file__).parent
    result = []
    for mode in ("reference-aa", "formal-loop"):
        for kind in BATCHES:
            output = root/(kind+"-"+mode)
            argv = [sys.executable, "-B", str(tools/"stage_experiment.py"), "run", "--build", str(root/("build-"+kind)),
                    "--comparison", mode, "--output", str(output)]
            if mode == "formal-loop": argv += ["--noise-reference", str(root/(kind+"-reference-aa"))]
            result.append((kind+"-"+mode, argv))
    for arm in ("aa-left", "aa-right", "reference"):
        result.append(("application-"+arm, [sys.executable, "-B", str(tools/"main.py"), "all", "E06",
            "--case", "E06-APPLICATION", "--profile", "perf", "--workload-build", str(root/"build-application"),
            "--run-id", root.name+"-application-"+arm]))
        if arm == "aa-right":
            base = ROOT/"experiments/results/E06/perf"
            result.append(("application-calibrate", [sys.executable, "-B", str(tools/"application_admission.py"), "calibrate",
                "--left", str(base/(root.name+"-application-aa-left")), "--right", str(base/(root.name+"-application-aa-right")),
                "--output", str(root/"application-noise.json")]))
    return result


def run(previous, root, reason, timeout):
    require(root.is_relative_to(ROOT/"target") and not root.exists() and not root.is_symlink(), "new reference directory under target required")
    require(reason.strip() and timeout > 0, "reason and positive deadline required")
    require(shutil.disk_usage(ROOT).free >= 50*1024**3, "at least 50 GiB free required")
    historical = check(read(previous))
    frozen, environment = source_files(), host_environment()
    seal = sha(previous.read_bytes())
    root.mkdir(parents=True)
    write_new(root/"registration.json", {"schema": "txplane.baseline-bootstrap.v1", "created_unix_ns": time.time_ns(),
        "previous": str(previous), "previous_sha256": seal, "reason": reason, "resources": historical["resources"],
        "source_files_sha256": sha(encoded(frozen)), "environment": environment, "step_timeout_seconds": timeout,
        "scope": __doc__, "baseline_promoted": False})
    steps = []
    def unchanged():
        require(source_files() == frozen and host_environment() == environment, "source/environment changed; no resume")
        require(sha(previous.read_bytes()) == seal, "previous baseline changed")
    def execute(label, argv):
        unchanged()
        print("START " + label, flush=True)
        write_new(root/(label+"-started.json"), {"argv": argv, "unix_ns": time.time_ns()})
        with (root/(label+".log")).open("x") as log:
            code, elapsed, outcome = supervised(argv, timeout=timeout, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        row = {"step": label, "exit_code": code, "outcome": outcome, "elapsed_seconds": elapsed}
        write_new(root/(label+"-finished.json"), row); steps.append(row)
        require(code == 0 and outcome == "finished", "reference acquisition stopped at " + label)
        unchanged()
        print("COMPLETE " + label, flush=True)
    try:
        builds = {kind: root/("build-"+kind) for kind in KINDS}
        for kind, path in builds.items():
            execute("build-"+kind, [sys.executable, "-B", str(Path(__file__).with_name("t6_build.py")), "build",
                "--workload", kind, "--profile", "perf", "--directory", str(path)])
        prepare_series(previous, builds, root/"series-plan.json", reason, verified_previous=historical)
        for kind, workload in (("authorization", "normal"), ("market-observation", "application")):
            tool = Path(__file__).with_name(kind.replace("-", "_")+"_workloads.py" if kind == "authorization" else "market_observation.py")
            plan = root/(kind+"-quick-plan")
            execute(kind+"-quick-prepare", [sys.executable, "-B", str(tool), "prepare", "--build", str(builds[workload]),
                "--output", str(plan), "--profile", "quick"])
            execute(kind+"-quick", [sys.executable, "-B", str(tool), "run", "--plan", str(plan), "--output", str(root/(kind+"-quick"))])
        for label, argv in reference_jobs(root): execute(label, argv)
        unchanged()
        paths = {kind: root/(kind+"-formal-loop") for kind in BATCHES}
        paths["application"] = ROOT/"experiments/results/E06/perf"/(root.name+"-application-reference")
        freeze(paths, root/"application-noise.json", root/"baseline.json",
               historical["resources"]["max_diagnostic_rss_kib"], historical["resources"]["receipt_regression_percent"])
        finalize(root/"series-plan.json", root/"baseline.json", root/"series.json")
        unchanged()
        write_new(root/"completed.json", {"status": "NEW_REFERENCE_SERIES_RECORDED", "steps": steps,
            "baseline_sha256": sha((root/"baseline.json").read_bytes()), "previous_preserved": True,
            "performance_admission": "DAILY_AND_PERIODIC_NOT_RUN", "baseline_promoted": False})
    except BaseException as error:
        write_new(root/"stopped.json", {"steps": steps, "reason": str(error) or type(error).__name__,
                                     "scope": "all partial samples retained; do not resume or splice"})
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous", type=Path, required=True)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--step-timeout-seconds", type=int, default=86400)
    a = p.parse_args()
    run(a.previous.resolve(), a.directory.resolve(), a.reason, a.step_timeout_seconds)
