"""Run the diagnostic adapter for freezing loadgen pairing; the independent oracle determines the semantic result."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from loop_artifacts import require, unique_object, verify_frozen


def workload(path):
    require(path.stat().st_size <= 1024 * 1024, "The load list exceeds the budget")
    raw = path.read_bytes()
    value = json.loads(raw, object_pairs_hook=unique_object)
    fields = {
        "schema_version", "guest", "count", "redeploy_every", "limit", "imports",
        "object_bytes", "transactions",
    }
    require(isinstance(value, dict) and set(value) in (fields, fields | {"security_hook"}),
            "The load field is missing or unknown")
    if "security_hook" in value:
        require(value["security_hook"] in ("call-enter", "tx-effect-check"), "Illegal SECURITY hook")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1, "Load version error")
    require(value["guest"] in ("fib", "cross-domain", "reentry", "loop-mix", "object-effects", "object-bulk"), "Unregistered actual load")
    for key, low, high in (("count", 1, 10000), ("redeploy_every", 0, 10000),
                           ("limit", 1, 2**63 - 1), ("imports", 1, 1000),
                           ("object_bytes", 1, 1024 * 1024)):
        require(type(value[key]) is int and low <= value[key] <= high, f"Illegal load parameters: {key}")
    rows = value["transactions"]
    require(isinstance(rows, list) and rows, "Lack of anticipation for frozen transactions")
    require(all(isinstance(row, dict) and set(row) == {"kind", "status"}
                and row["kind"] in ("deploy", "invoke")
                and row["status"] in ("committed", "rejected:ResourceExhausted") for row in rows),
            "Illegal transaction expectations")
    require(sum(row["kind"] == "invoke" for row in rows) == value["count"], "The number of calls does not match expectations")
    return value, hashlib.sha256(raw).hexdigest()


def validate_security_input(contract, identity):
    require(("security_hook" in contract) == ("security_txar" in identity),
            "The declared SECURITY workload differs from the frozen artifact")
    if "security_hook" in contract:
        require(contract["security_hook"] in ("call-enter", "tx-effect-check"), "Illegal SECURITY hook")


def guest_environment(artifacts: Path, contract: dict):
    environment = {
        "PATH": os.defpath, "LANG": "C", "LC_ALL": "C",
        "TXPLANE_RISCV32_KERNEL": str(artifacts / "kernel"),
        "TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL": "1",
    }
    bpa_env = {"fib": "TXPLANE_FIB_BPA", "cross-domain": "TXPLANE_CALL_ROUTER_BPA",
               "reentry": "TXPLANE_REENTRY_BPA", "loop-mix": "TXPLANE_LOOP_MIX_BPA",
               "object-effects": "TXPLANE_OBJECT_EFFECTS_BPA",
               "object-bulk": "TXPLANE_OBJECT_EFFECTS_BPA"}[contract["guest"]]
    environment[bpa_env] = str(artifacts / "bpa")
    return environment


def loadgen_command(artifacts: Path, contract: dict, variant: str, resources: Path):
    require(variant in ("reference", "candidate"), "Unknown paired variant")
    command = [str(artifacts / variant), "--guest", contract["guest"], "--quiet"]
    for key, flag in (("count", "--count"), ("redeploy_every", "--redeploy-every"),
                      ("limit", "--limit"), ("imports", "--imports"), ("object_bytes", "--object-bytes")):
        command.extend([flag, str(contract[key])])
    command.extend(["--samples", str(resources)])
    if "security_hook" in contract:
        command.extend(["--security-txar", str(artifacts / "security_txar"),
                        "--security-hook", contract["security_hook"]])
    return command


def run_pair(artifacts: Path, contract_path: Path, sample: Path, timeout=60):
    require(type(timeout) is int and timeout > 0, "The timeout budget is invalid")
    artifacts = artifacts.resolve()
    contract, contract_sha = workload(contract_path)
    identity = verify_frozen(artifacts)
    validate_security_input(contract, identity)
    # Allow the runner to precreate an empty sample directory. Never overwrite raw files from prior attempts.
    sample.mkdir(parents=True, exist_ok=True)
    # The runner opens these two logs before starting the subprocess. Accept only empty logs and leave them intact.
    require(all(path.name in ("stdout.log", "stderr.log") and not path.is_symlink()
                and path.is_file() and path.stat().st_size == 0 for path in sample.iterdir()),
            "The sample directory contains old evidence")
    sample = sample.resolve()
    environment = guest_environment(artifacts, contract)
    attempts = []
    for variant in ("reference", "candidate"):
        command = loadgen_command(artifacts, contract, variant, sample / f"{variant}-resources.csv")
        command.extend(["--semantic-samples", str(sample / f"{variant}-semantic.csv")])
        with (sample / f"{variant}.log").open("xb") as log:
            try:
                child = subprocess.run(command, cwd=sample, env=environment, stdout=log,
                                       stderr=subprocess.STDOUT, timeout=timeout, check=False)
                code, outcome = child.returncode, "finished"
            except subprocess.TimeoutExpired:
                code, outcome = 124, "timeout"
        with (sample / f"{variant}.exit").open("x") as output:
            output.write(f"{code}\n")
        attempts.append({"variant": variant, "command": command, "returncode": code, "outcome": outcome})
        if outcome != "finished":
            break
    require(verify_frozen(artifacts) == identity, "The identity of the artifact changes during operation")
    result = {
        "schema_version": 1, "case_id": "E08-LOOP-PAIR", "run_kind": "partial-real",
        "fixture_kind": "real-guest", "seed": int(os.environ.get("TXPLANE_SEED", "0")),
        "iteration": int(os.environ.get("TXPLANE_ITERATION", "0")),
        "terminal_status": "recorded" if len(attempts) == 2 and all(a["outcome"] == "finished" for a in attempts) else "incomplete",
        "timing_valid": False, "workload_sha256": contract_sha,
        "artifacts": identity, "attempts": attempts,
    }
    with (sample / "result.json").open("x") as output:
        json.dump(result, output, sort_keys=True, indent=2)
        output.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    parser.add_argument("--sample", type=Path, default=os.environ.get("TXPLANE_SAMPLE_DIR"))
    args = parser.parse_args()
    require(args.sample is not None, "Missing sample directory")
    result = run_pair(args.artifacts, args.workload, args.sample)
    # Recorded means the subprocess ended. Semantic acceptance is evaluated separately from the adapter.
    return 0 if result["terminal_status"] == "recorded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
