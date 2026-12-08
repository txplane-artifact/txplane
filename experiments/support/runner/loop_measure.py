"""E06 cyclic measurement collection: No summary probes, all attempts are retained, no performance qualifications are granted automatically."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import time

from loop_artifacts import require, verify_frozen
from loop_pair import guest_environment, loadgen_command, workload, validate_security_input


def schedule():
    # Start a separate loadgen each round. Warm up host code and files only. No transaction-local VM is retained.
    for phase, count in (("warmup", 5), ("measure", 7)):
        for pair in range(count):
            order = ("reference", "candidate") if pair % 2 == 0 else ("candidate", "reference")
            for variant in order:
                yield phase, pair, variant


def run_measurements(artifacts: Path, contract_path: Path, sample: Path, cpu=0, timeout=60):
    require(type(cpu) is int and cpu >= 0, "Invalid CPU number")
    require(type(timeout) is int and timeout > 0, "The timeout budget is invalid")
    artifacts = artifacts.resolve()
    contract, contract_sha = workload(contract_path)
    identity = verify_frozen(artifacts)
    validate_security_input(contract, identity)
    original_affinity = os.sched_getaffinity(0)
    require(cpu in original_affinity, "The required CPU is not in the allowed set; silent core switching is not allowed")
    sample.mkdir(parents=True, exist_ok=False)
    sample = sample.resolve()
    environment = guest_environment(artifacts, contract)
    attempts = []
    try:
        os.sched_setaffinity(0, {cpu})
        require(os.sched_getaffinity(0) == {cpu}, "The binding has not taken effect yet")
        for phase, pair, variant in schedule():
            name = f"{phase}-{pair:02d}-{variant}"
            command = loadgen_command(artifacts, contract, variant, sample / f"{name}-resources.csv")
            # Open logs, verify artifacts and serialize results outside the process timing window.
            with (sample / f"{name}.log").open("xb") as log:
                started = time.perf_counter_ns()
                try:
                    child = subprocess.run(command, cwd=sample, env=environment, stdout=log,
                                           stderr=subprocess.STDOUT, timeout=timeout, check=False)
                    code, outcome = child.returncode, "finished"
                except subprocess.TimeoutExpired:
                    code, outcome = 124, "timeout"
                except OSError as error:
                    code, outcome = 127, "spawn-error"
                    log.write(str(error).encode("utf-8"))
                elapsed = time.perf_counter_ns() - started
            attempt = {"phase": phase, "pair": pair, "variant": variant, "name": name,
                       "command": command, "returncode": code, "outcome": outcome,
                       "process_elapsed_ns": elapsed}
            # Persist each attempt immediately so interruption preserves completed and failed samples.
            with (sample / f"{name}.json").open("x") as stream:
                json.dump(attempt, stream, sort_keys=True, indent=2)
                stream.write("\n")
            attempts.append(attempt)
            if outcome != "finished":
                break
        require(verify_frozen(artifacts) == identity, "Changes in artifacts occur during the measurement period")
    finally:
        os.sched_setaffinity(0, original_affinity)
    result = {
        "schema_version": 1,
        "terminal_status": "recorded" if len(attempts) == 24 and all(a["outcome"] == "finished" for a in attempts) else "incomplete",
        "window": "supervised-process-wall-clock-including-output", "cpu": cpu,
        "warmup_per_variant": 5, "pairs": 7, "order": "alternating-R-O-O-R",
        "initialization": "fresh-process-each-attempt", "semantic_probe": False,
        # Only declare sidecar availability here. The independent oracle verifies both sides, diagnostics, warmup
        # and per-transaction boundaries.
        "vm_execution_time_available": any(sample.glob("*-resources.vm.csv")), "pmu": "not-collected",
        "science_pass": False, "workload_sha256": contract_sha, "artifacts": identity,
        "attempts": attempts,
    }
    with (sample / "measurements.json").open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    args = parser.parse_args()
    return 0 if run_measurements(args.artifacts, args.workload, args.sample)["terminal_status"] == "recorded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
