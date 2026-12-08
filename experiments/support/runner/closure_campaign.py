#!/usr/bin/env python3
"""One immutable closure: reference, extensions, daily, periodic, durable archive.

Infrastructure/semantic failures stop. A measured regression is preserved and
does not erase otherwise valid evidence or prevent archival. No timer is enabled,
no baseline promoted, and stopped campaigns cannot be resumed/spliced.
"""
import argparse
from pathlib import Path
import subprocess
import sys
import time

from process_budget import run as supervised
from t6_build import source_files
from t6_experiment import host_environment
from t6_scan import ROOT, encoded, read, require, sha, write_new


def acceptable(code, outcome, verdict):
    if outcome != "finished": return False
    if code == 0: return True
    return code == 1 and verdict is not None and (
        verdict.get("status") == "REGRESSION" or
        (verdict.get("measurement_status") == "VALIDATED" and verdict.get("business_status") == "VALIDATED"))


def run(args):
    root = args.directory.resolve()
    require(root.is_relative_to(ROOT/"target") and not root.exists(), "new closure directory under target required")
    require(args.timeout_seconds > 0 and args.previous.is_file() and args.history.is_file(), "explicit inputs/deadline required")
    sources, host = source_files(), host_environment()
    root.mkdir(parents=True)
    tools = Path(__file__).parent
    inputs = {str(p.resolve()): sha(p.read_bytes()) for p in (args.previous, args.history)}
    write_new(root/"registration.json", {"schema": "txplane.closure-campaign.v1", "created_unix_ns": time.time_ns(),
        "source_files_sha256": sha(encoded(sources)), "environment": host, "inputs": inputs,
        "timeout_seconds": args.timeout_seconds, "archive_store": str(args.archive_store.resolve()),
        "scope": __doc__, "baseline_promoted": False})
    steps = []
    def unchanged():
        require(source_files() == sources and host_environment() == host, "source/environment changed; stop without retry")
        require(all(sha(Path(p).read_bytes()) == h for p,h in inputs.items()), "historical input changed")
    def call(label, tool, *argv, verdict=None):
        unchanged()
        command = list(map(str, [sys.executable, "-B", tools/tool, *argv]))
        write_new(root/(label+"-started.json"), {"argv": command, "unix_ns": time.time_ns()})
        print("START "+label, flush=True)
        with (root/(label+".log")).open("x") as log:
            code, elapsed, outcome = supervised(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, timeout=args.timeout_seconds)
        row = dict(step=label, exit_code=code, outcome=outcome, elapsed_seconds=elapsed)
        write_new(root/(label+"-finished.json"), row); steps.append(row)
        require(acceptable(code, outcome, read(verdict) if verdict and verdict.is_file() else None), "stopped at "+label)
        unchanged()
        print("COMPLETE "+label, flush=True)
    try:
        reference = root/(root.name+"-reference")
        call("reference", "baseline_bootstrap.py", "--previous", args.previous.resolve(), "--directory", reference,
             "--reason", "post-merge OOG/discard and continuous activation closure; old series retained, incompatible trends disconnected")
        baseline = reference/"baseline.json"
        budgets = read(baseline)["resources"]
        for kind, workload in (("authorization", "normal"), ("market-observation", "application")):
            campaign = root/(kind+"-campaign")
            call(kind, "extension_admission.py", "run", "--kind", kind, "--build", reference/("build-"+workload),
                 "--directory", campaign, "--receipt-growth-percent", budgets["receipt_regression_percent"],
                 "--max-diagnostic-rss-kib", budgets["max_diagnostic_rss_kib"], verdict=campaign/"admission.json")
        from regression_gate import KINDS
        bindings = [arg for kind in KINDS for arg in ("--build", f"{kind}={reference/('build-'+kind)}")]
        daily = root/"daily"
        call("daily-prepare", "continuous_suite.py", "prepare", "--tier", "daily", "--directory", daily,
             "--prefix", root.name+"-daily", *bindings, "--baseline", baseline,
             "--noise-policy", reference/"application-noise.json")
        call("daily", "continuous_suite.py", "run", "--directory", daily, verdict=daily/"result.json")
        periodic = root/(root.name+"-periodic")
        call("periodic", "periodic_cycle.py", "--directory", periodic, "--history", args.history.resolve(),
             "--baseline", baseline, verdict=periodic/"suite/result.json")
        call("archive", "archive_store.py", "publish", "--suite", periodic/"suite", "--store", args.archive_store.resolve(),
             "--name", root.name)
        write_new(root/"completed.json", {"schema": "txplane.closure-campaign.v1", "steps": steps,
            "business_status": "VALIDATED", "measurement_status": "VALIDATED",
            "daily": read(daily/"result.json")["performance_admission"],
            "periodic": read(periodic/"suite/result.json")["performance_admission"],
            "extensions": {k: read(root/(k+"-campaign")/"admission.json")["status"] for k in ("authorization", "market-observation")},
            "baseline": str(baseline), "historical_inputs_preserved": True, "baseline_promoted": False,
            "archive": str(args.archive_store.resolve()/root.name), "ended_unix_ns": time.time_ns()})
    except BaseException as error:
        write_new(root/"stopped.json", {"steps": steps, "reason": str(error) or type(error).__name__,
            "ended_unix_ns": time.time_ns(), "scope": "retain all partial evidence; do not resume/splice"})
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--previous", type=Path, required=True)
    p.add_argument("--history", type=Path, required=True)
    p.add_argument("--archive-store", type=Path, required=True)
    p.add_argument("--timeout-seconds", type=int, default=259200)
    run(p.parse_args())
