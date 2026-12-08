"""Independent verification of cyclic measurements and diagnosis of the same artifact E08; descriptive statistics do not qualify for performance adoption."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import statistics

from loop_artifacts import require, unique_object, verify_frozen
from loop_pair_oracle import NUMBER, RESOURCE_FIELDS, read_file, read_rows, verify_pair
from loop_pair import validate_security_input


def read_json(root, name):
    return json.loads(read_file(root, name), object_pairs_hook=unique_object)


def stats(values):
    median = statistics.median(values)
    return {"samples": values, "median": median,
            "mad": statistics.median(abs(value - median) for value in values)}


def paired_stats(reference, candidate):
    require(len(reference) == len(candidate) == 7, "Seven pairs of official samples must be retained")
    return {"reference": stats(reference), "candidate": stats(candidate),
            "paired_change_percent": stats([(c - r) * 100 / r for r, c in zip(reference, candidate)])
            if all(r > 0 for r in reference) else None}


def resources(root, name):
    rows = read_rows(root, name, RESOURCE_FIELDS)
    latency = 0
    for row in rows:
        for field in RESOURCE_FIELDS[5:]:
            require(NUMBER.fullmatch(row[field]), "Illegal resources or delayed values")
        latency += int(row.pop("latency_ns"))
    return rows, latency


VM_FIELDS = ["sequence", "transaction_id", "window_count", "vm_execution_ns"]


def vm_window(root, resource_name):
    """Independently verify each transaction; if it is not executed within zero time, no warm-up or failed calls should be overlooked."""
    rows = read_rows(root, resource_name, RESOURCE_FIELDS)
    windows = read_rows(root, str(Path(resource_name).with_suffix(".vm.csv")), VM_FIELDS)
    require(len(rows) == len(windows), "The number of transactions in the VM window does not match")
    elapsed = 0
    for row, window in zip(rows, windows):
        require(all(window[key] == row[key] for key in ("sequence", "transaction_id")),
                "VM window transaction identity does not match")
        if row["kind"] == "deploy":
            require(window["window_count"] == "0" and window["vm_execution_ns"] == "",
                    "The deployment should not falsify the execution time of the VM")
        else:
            require(row["kind"] == "invoke" and window["window_count"] == "1",
                    "Calling without a unique VM window")
            value = window["vm_execution_ns"]
            require(NUMBER.fullmatch(value) and NUMBER.fullmatch(row["latency_ns"]),
                    "The time taken for the VM window or transaction is not a non-negative integer")
            require(0 < int(value) <= int(row["latency_ns"]), "The VM window exceeds the transaction boundary or is zero")
            elapsed += int(value)
    return elapsed


def verify_measurements(sample: Path, artifacts: Path, contract_path: Path, diagnostic: Path):
    raw_contract = contract_path.read_bytes()
    contract = json.loads(raw_contract, object_pairs_hook=unique_object)
    contract_sha = hashlib.sha256(raw_contract).hexdigest()
    identity = verify_frozen(artifacts)
    validate_security_input(contract, identity)
    evidence = read_json(diagnostic, "result.json")
    require(evidence.get("case_id") == "E08-LOOP-PAIR"
            and evidence.get("terminal_status") == "recorded"
            and evidence.get("timing_valid") is False, "Missing complete E08 diagnosis")
    require(evidence.get("artifacts") == identity and evidence.get("workload_sha256") == contract_sha,
            "The artifacts or loads involved in diagnosis and measurement are different")
    semantic = verify_pair(diagnostic, contract)
    result = read_json(sample, "measurements.json")
    for key, expected in {
        "schema_version": 1, "terminal_status": "recorded", "cpu": 0,
        "window": "supervised-process-wall-clock-including-output",
        "warmup_per_variant": 5, "pairs": 7, "order": "alternating-R-O-O-R",
        "initialization": "fresh-process-each-attempt", "semantic_probe": False,
        "pmu": "not-collected", "science_pass": False,
        "workload_sha256": contract_sha,
    }.items():
        require(type(result.get(key)) is type(expected) and result[key] == expected,
                f"Measurement contract discrepancy: {key}")
    require(result.get("artifacts") == identity, "The measured artifact’s identity does not match")
    attempts = result.get("attempts")
    require(isinstance(attempts, list) and len(attempts) == 24, "Preheating or formal attempts are missing")
    expected_exit = 1 if any(row["status"] != "committed" for row in contract["transactions"]) else 0
    process = {"reference": [], "candidate": []}
    transaction = {"reference": [], "candidate": []}
    vm = {"reference": [], "candidate": []}
    timing_paths = [diagnostic / f"{v}-resources.vm.csv" for v in vm]
    timing_paths += [sample / f"{a['name']}-resources.vm.csv" for a in attempts]
    vm_available = any(path.exists() for path in timing_paths)
    require(type(result.get("vm_execution_time_available")) is bool
            and result["vm_execution_time_available"] == vm_available,
            "The declaration of the VM window being available does not match the original evidence")
    if vm_available:
        require(all(path.is_file() and not path.is_symlink() for path in timing_paths),
                "Missing VM window, asymmetrical on both sides, or connection issues")
        for variant in vm:
            vm_window(diagnostic, f"{variant}-resources.csv")
    baseline = {v: resources(diagnostic, f"{v}-resources.csv")[0] for v in process}
    for position, attempt in enumerate(attempts):
        phase = "warmup" if position < 10 else "measure"
        offset = position if phase == "warmup" else position - 10
        pair = offset // 2
        variant = ("reference", "candidate")[(offset % 2) ^ (pair % 2)]
        name = f"{phase}-{pair:02d}-{variant}"
        require(attempt.get("phase") == phase and type(attempt.get("pair")) is int
                and attempt["pair"] == pair and attempt.get("variant") == variant
                and attempt.get("name") == name, "Attempt to remove, rearrange, or duplicate the artifact")
        require(read_json(sample, f"{name}.json") == attempt, "The original attempt is different from the overall list")
        require(attempt.get("outcome") == "finished" and type(attempt.get("returncode")) is int
                and attempt["returncode"] == expected_exit, "The attempt failure or exit code does not match")
        elapsed = attempt.get("process_elapsed_ns")
        require(type(elapsed) is int and elapsed > 0, "Invalid process timer")
        command = [str(artifacts.resolve() / variant), "--guest", contract["guest"], "--quiet"]
        for field, flag in (("count", "--count"), ("redeploy_every", "--redeploy-every"),
                            ("limit", "--limit"), ("imports", "--imports"), ("object_bytes", "--object-bytes")):
            command.extend([flag, str(contract[field])])
        command.extend(["--samples", str(sample.resolve() / f"{name}-resources.csv")])
        if "security_hook" in contract:
            command.extend(["--security-txar", str(artifacts.resolve() / "security_txar"),
                            "--security-hook", contract["security_hook"]])
        require(attempt.get("command") == command, "The measurement command does not involve freezing the load or requiring additional probes")
        rows, latency = resources(sample, f"{name}-resources.csv")
        require(rows == baseline[variant], "Measuring resources, transaction identities, or outcomes that differ from those identified in the diagnosis")
        vm_elapsed = vm_window(sample, f"{name}-resources.csv") if vm_available else None
        log = read_file(sample, f"{name}.log")
        require("diagnostic_semantics=" not in log, "Measurement contains summary probes")
        # Success markers and mechanism outputs must match the independently verified diagnostic. Exclude timings
        # and paths from comparison.
        def mechanism(text):
            return [line for line in text.splitlines() if line.startswith(
                ("TXPLANE_LOADGEN_RESULT ", "kcalls=", "  reentry ", "  t7_cross_domain_add_one ", "  loop_mix ",
                 "object_effects_checked=", "  object update ", "object_bulk_checked=", "  object bulk "))]
        require(mechanism(log) == mechanism(read_file(diagnostic, f"{variant}.log")),
                "The evidence from the backend or object mechanism does not match")
        if phase == "measure":
            process[variant].append(elapsed)
            transaction[variant].append(latency)
            if vm_available:
                vm[variant].append(vm_elapsed)
    return {"schema_version": 1, "status": "verified-descriptive-only", "science_pass": False,
            "adoption_eligible": False, "semantic_equivalence": semantic["semantic_equivalence"],
            "process_wall_ns": paired_stats(process["reference"], process["candidate"]),
            "sum_receipt_latency_ns": paired_stats(transaction["reference"], transaction["candidate"]),
            "vm_execution_time_available": vm_available,
            "sum_vm_execution_ns": paired_stats(vm["reference"], vm["candidate"]) if vm_available else None,
            "vm_window": "run_to_exit_status-including-synchronous-hcalls" if vm_available else None,
            "extreme_tail_claim": False,
            "warmup_attempts": 10, "measured_attempts": 14}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sample", "artifacts", "workload", "diagnostic"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    result = verify_measurements(args.sample, args.artifacts, args.workload, args.diagnostic)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
