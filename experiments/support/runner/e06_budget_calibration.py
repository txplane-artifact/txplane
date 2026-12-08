#!/usr/bin/env python3
"""Calibrate process deadlines with full frozen requests, never formal samples.

One diagnostic and one independent comparison pair per selected cell. Sampling, Gas,
observers and binaries are unchanged. New output only; no resume or auto-retry.
"""
import argparse
from pathlib import Path
import shutil
import uuid

import main as lifecycle
import performance_host
import stage_experiment as stage
from e06_execution_budget import resolve, for_job
from execution_protocol import execution_environment
from t6_build import check_build
from t6_scan import encoded, read, require, sha, write_new
from workload_protocol import check_business, comparable, exact, validate_sequence


COMPARISONS = ("reference-aa", "cold-rebuild", "direct-copy", "ipc-copy", "probe-count", "probe-trace")


def calibration_jobs(plan, comparison="reference-aa"):
    require(comparison in COMPARISONS, "unsupported calibration comparison")
    require(stage.shared.workload_kind(plan) != "t6", "budget calibration currently requires a batch workload")
    first = {}
    for row in plan["schedule"]:
        first.setdefault(row["cell_id"], row)
    require(set(first) == {cell["id"] for cell in plan["cells"]}, "cell has no calibration identity")
    return [job for job in stage.jobs(plan, comparison)
            if all(job["identity"][key] == first[job["identity"]["cell_id"]][key]
                   for key in ("seed", "repetition"))]


def within_budget(elapsed, timeout, percent):
    import math
    require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0,
            "invalid elapsed calibration time")
    return elapsed <= timeout * percent / 100


def transport_receipts(sequence):
    from e06_transport import validate, comparable_receipt
    validate(sequence)
    return [comparable_receipt(tx["receipt"]) for tx in sequence["transactions"]]


def run(build_path, output, cells, *, comparison="reference-aa"):
    require(comparison in COMPARISONS, "unsupported calibration comparison")
    build_path, output = Path(build_path).resolve(), Path(output).absolute()
    require(cells, "select explicit calibration cells")
    require(not output.exists() and not output.is_symlink(), "calibration output must be new; no resume")
    require(not output.resolve().is_relative_to(build_path), "calibration output inside build")
    with performance_host.exclusive():
        stage.prepare(build_path, cells, comparison)
        build = check_build(build_path)
        plan = stage.select(read(build_path / "handoff/plan.json"), cells)
        budget = resolve(plan, explicit=True)
        jobs = calibration_jobs(plan, comparison)
        host = stage.shared.host_environment()
        output.mkdir()
        shutil.copytree(build_path, output / "config/build")
        bundle = output / "config/build"
        identifier = "budget-calibration-" + uuid.uuid4().hex
        write_new(output / "plan.json", {
            "schema": "txplane.e06-budget-calibration.v2", "status": "CALIBRATION_NOT_FORMAL",
            "comparison": comparison,
            "science_pass": False, "run_id": identifier, "environment": host,
            "build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(plan)),
            "source_dirty": build["source_dirty"], "selection": cells, "jobs": jobs,
            "execution_budget": budget, "sampling_policy": "full original request; one comparison pair, never pooled into formal repeats",
        })
        lifecycle.seal(output)
        reference, results = {}, []
        receipts, receiver_consumed = {}, False
        try:
            for index, job in enumerate(jobs):
                lifecycle.integrity(output, readonly=True)
                frozen = read(output / "checksums.json")["files"]
                destination = output / "raw" / f"{index:04}"
                destination.mkdir(parents=True)
                request = stage.request_for(bundle, build, plan, job, identifier, index, e06_clocks=True)
                write_new(destination / "request.json", request)
                deadline = for_job(plan, job)
                argv = [shutil.which("taskset"), "-c", str(host["affinity"][0]), str(bundle / "driver"),
                        "--workload-sequence", str(destination / "request.json"), str(destination / "sequence.json")]
                print(f'calibration {index+1}/{len(jobs)}: {job["identity"]["cell_id"]} {job["probe"]} timeout={deadline["timeout_seconds"]}s', flush=True)
                before = performance_host.snapshot(host["affinity"][0])
                performance_host.check_snapshot(host["topology"], before)
                code, elapsed, outcome = lifecycle.invoke(argv, execution_environment(), destination / "stdout.log",
                                                         destination / "stderr.log", deadline["timeout_seconds"])
                attempt = {"index": index, **job, **deadline, "command": argv, "returncode": code,
                           "outcome": outcome, "process_seconds_diagnostic_only": elapsed,
                           "host_before": before, "host_after": performance_host.snapshot(host["affinity"][0])}
                write_new(destination / "attempt.json", attempt)
                lifecycle.unchanged(output, frozen)
                lifecycle.seal(output)
                performance_host.check_attempt(host, attempt)
                require(code == 0 and outcome == "finished", "calibration capture failed; no automatic retry")
                sequence = read(destination / "sequence.json")
                validate_sequence(sequence, request, build["driver_sha256"])
                cell = next(c for c in plan["cells"] if c["id"] == sequence["cell_id"])
                if job["probe"] == "diagnostic":
                    from e06_diagnostics import validate
                    validate(sequence)
                    require(not check_business(plan, cell, sequence, read(bundle / "handoff/manifest.json")),
                            "calibration business evidence gaps")
                    reference[cell["id"]] = comparable(sequence)
                else:
                    exact(comparable(sequence), reference[cell["id"]], "calibration probe changed state/Gas/business")
                    if comparison in ("direct-copy", "ipc-copy"):
                        observed = transport_receipts(sequence)
                        if cell["id"] in receipts:
                            exact(observed, receipts.pop(cell["id"]), "transport changed canonical receipt")
                        else:
                            receipts[cell["id"]] = observed
                        if job["probe"] == comparison:
                            from e06_transport import validate
                            receiver_consumed |= validate(sequence)["actual_receiver_consumed"]
                results.append({"cell_id": cell["id"], "probe": job["probe"], **deadline,
                    "elapsed_seconds_diagnostic_only": elapsed, "transactions_with_deploy": len(sequence["transactions"]),
                    "headroom_pass": within_budget(elapsed, deadline["timeout_seconds"], budget["calibration_max_utilization_percent"])})
                del sequence
            require(not receipts, "incomplete transport calibration pair")
            if comparison in ("direct-copy", "ipc-copy"):
                require(receiver_consumed or (comparison == "ipc-copy" and
                        all(c["id"] == "ipc-entry-reject" for c in plan["cells"])),
                        "transport comparison never consumed a copied receiver")
            passed = all(row["headroom_pass"] for row in results)
            write_new(output / "calibration.json", {"status": "CALIBRATED_NOT_ADMITTED" if passed else "INSUFFICIENT_HEADROOM",
                "science_pass": False, "rows": results,
                "comparison": comparison,
                "scope": f"selected cells, diagnostic and {comparison} modes only; no inference for unmeasured modes/cells"})
            require(passed, "budget headroom insufficient; freeze a new plan, do not extend this run")
        except BaseException as error:
            write_new(output / "interrupted.json", {"error": str(error), "status": "CALIBRATION_FAILED",
                "restart": "new output; preserve all previous samples"})
            raise
        finally:
            lifecycle.unchanged(output, read(output / "checksums.json")["files"])
            lifecycle.seal(output)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cell", action="append", required=True)
    parser.add_argument("--comparison", choices=COMPARISONS, default="reference-aa")
    args = parser.parse_args()
    try:
        run(args.build, args.output, args.cell, comparison=args.comparison)
        print("CALIBRATED_NOT_ADMITTED")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"E06 budget calibration error: {error}\n")
