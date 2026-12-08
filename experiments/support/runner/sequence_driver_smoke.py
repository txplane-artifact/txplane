#!/usr/bin/env python3
"""Real-ledger protocol smoke across both frontends; NOT a performance run.

Reuses explicitly supplied hash-checked BPA/Kernel/TXAR bundles. This does not
certify that historical bundles were built from today's source. For performance
admission use t6_build.py and the normal experiment lifecycle instead.
"""
import argparse
from pathlib import Path
import subprocess

from execution_protocol import execution_environment, probe_capabilities
from measurement import validate_sequence as validate_t6
from t6_experiment import sequence_request
from t6_scan import read, require, sha, write_new
from workload_protocol import check_business, validate_sequence


def run(drivers, bundles, output):
    output.mkdir(parents=True, exist_ok=False)
    cases = {"t6": ["d1-separate-c1-b4", "d2-partial-c1-b4"],
        "normal": ["foundation-ReadWriteOneStore", "function-known-pair"] +
                  [f"security-{hook}-{variant}" for hook in ("call-enter", "kcall-request", "tx-effect-check")
                   for variant in ("unbound", "fixed-allow", "checked-allow")],
        "sensitive": ["minimal", "updates-1", "early-1-reject", "late-1-reject", "depth-2-oog"]}
    results = []
    for index, driver in enumerate(drivers):
        driver = driver.resolve(strict=True)
        driver_hash = sha(driver.read_bytes())
        for mode in ("t6", "workload"):
            write_new(output / f"driver-{index}-{mode}-capabilities.json", probe_capabilities(driver, mode))
        for workload, bundle in bundles.items():
            bundle = bundle.resolve(strict=True)
            selected = read(bundle / "handoff/plan.json")
            manifest = read(bundle / "handoff/manifest.json")
            build = {"kernel_sha256": manifest["files"]["kernel.elf"]["sha256"]}
            for case_index, case in enumerate(cases[workload]):
                identity = {"cell_id": case, "seed": 0, "repetition": 0}
                if workload != "t6":
                    identity["diagnostic"] = True
                request = sequence_request(bundle, build, selected, identity, f"smoke-{workload}", case_index, 1)
                if workload == "t6":
                    # Explicit smoke bounds, not a mutation of the frozen benchmark plan.
                    request.update(warmup_transactions=1, measured_transactions=2)
                sample = output / f"{index}-{case}"
                sample.mkdir()
                write_new(sample / "request.json", request)
                mode = "t6" if workload == "t6" else "workload"
                argv = [str(driver), f"--{mode}-sequence", str(sample / "request.json"), str(sample / "sequence.json")]
                with (sample / "stdout.log").open("xb") as stdout, (sample / "stderr.log").open("xb") as stderr:
                    result = subprocess.run(argv, env=execution_environment(), stdout=stdout, stderr=stderr, timeout=120)
                require(result.returncode == 0, f"sequence failed; inspect {sample}")
                evidence = read(sample / "sequence.json")
                cell = next(cell for cell in selected["cells"] if cell["id"] == case)
                if workload == "t6":
                    validate_t6(evidence, roles=["deploy", "warmup", "measure", "measure"],
                                driver_sha256=driver_hash, entry_id=request["entry_id"], request=request)
                    require(evidence["object_before"] == evidence["object_after"], "read-only scan changed object")
                    for row in evidence["transactions"][1:]:
                        receipt = row["receipt"]
                        require(receipt["returned_hex"] == (7 * cell["calls"]).to_bytes(4, "little").hex(), "wrong scan sum")
                        require(receipt["loaded_members"] == cell["loaded_members"], "wrong scan load set")
                    gaps = []
                else:
                    validate_sequence(evidence, request, driver_hash)
                    gaps = check_business(selected, cell, evidence, manifest)
                results.append({"driver": str(driver), "driver_sha256": driver_hash, "cell_id": case,
                    "sample": sample.name, "transactions": len(evidence["transactions"]),
                    "status": "PASS", "unavailable_cost_evidence": gaps})
                print(f"PASS {driver.name}: {case} ({len(evidence['transactions'])} transactions)", flush=True)
    report = {"schema": "txplane.sequence-driver-smoke.v1", "status": "PASS",
              "performance_admitted": False, "provenance": "explicit historical artifact inputs, current driver",
              "cases": results}
    write_new(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, action="append", required=True)
    parser.add_argument("--t6-bundle", type=Path, required=True)
    parser.add_argument("--normal-bundle", type=Path, required=True)
    parser.add_argument("--sensitive-bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.driver, {"t6": args.t6_bundle, "normal": args.normal_bundle, "sensitive": args.sensitive_bundle}, args.output.resolve())


if __name__ == "__main__":
    main()
