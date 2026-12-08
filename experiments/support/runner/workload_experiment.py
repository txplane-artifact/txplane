"""Batch 2/3 lifecycle adapter sharing T6 build, execution and sealed-raw handling."""
from pathlib import Path
import statistics
import uuid

import main as lifecycle
import t6_experiment as shared
from benchmark_stats import quantile
import performance_stats
import performance_plot
from measurement import sequence_metrics
from t6_scan import encoded, read, require, sha
from workload_protocol import check_business, comparable, exact, validate_sequence


def collect(run):
    metadata, bundle, build, selected = shared.context(run)
    latest, sequences, issues = shared.latest_attempts(run), [], []
    for index, identity in enumerate(shared.schedule(selected)):
        attempt = latest.get(index)
        try:
            require(attempt is not None, "sequence not run")
            sample = run / attempt["sample"]
            value = read(sample / "sequence.json")
            request = shared.validate_recorded_request(sample, bundle, build, selected, identity,
                                                      metadata["run_id"], index, attempt, value)
            require(attempt["outcome"] == "finished" and attempt["returncode"] == 0,
                    f'producer failed: {value.get("error", value.get("terminal_status"))}; {attempt["sample"]}')
            validate_sequence(value, request, build["driver_sha256"])
            sequences.append(value)
        except (OSError, ValueError, KeyError, TypeError, StopIteration) as error:
            issues.append({**identity, "reason": str(error), "sample": attempt["sample"] if attempt else None})
    report = {"schema": "txplane.workload.measurements.v1", "test_only": False, "run_id": metadata["run_id"],
              "plan_sha256": sha(encoded(selected)), "sequences": sequences, "issues": issues,
              "raw_checksums_sha256": lifecycle.digest(run / "checksums.json")}
    lifecycle.write(run / "derived/measurements.json", report)
    lifecycle.write(run / "derived/collection.json", {"issues": issues, "planned_sequences": len(shared.schedule(selected)),
        "collected_sequences": len(sequences), "all_attempts": shared.attempts(run)})
    return report


def evaluate(selected, report, manifest=None):
    """Retain every planned cell; gaps/failures never become successful samples."""
    cells = []
    for cell in selected["cells"]:
        items = [s for s in report["sequences"] if s["cell_id"] == cell["id"]]
        diagnostic = {s["seed"]: s for s in items if s["diagnostic"]}
        timed = [s for s in items if not s["diagnostic"]]
        errors = [i["reason"] for i in report["issues"] if i["cell_id"] == cell["id"]]
        gaps = []
        try:
            required = [i for i in selected["schedule"] if i["cell_id"] == cell["id"]]
            exact(sorted((s["seed"], s["repetition"]) for s in timed),
                  sorted((i["seed"], i["repetition"]) for i in required), "incomplete/duplicate timing repeats")
            exact(sorted(diagnostic), sorted({i["seed"] for i in required}), "missing independent diagnostic")
            for sample in diagnostic.values():
                gaps.extend(check_business(selected, cell, sample, manifest))
            for sample in timed:
                require(sample["process_instance_id"] != diagnostic[sample["seed"]]["process_instance_id"], "diagnostic reused as timing")
                exact(comparable(sample), comparable(diagnostic[sample["seed"]]), "timed business/state differs from diagnostic")
        except (ValueError, KeyError, TypeError, IndexError) as error:
            errors.append(str(error))
        # Never pool different workloads, failed attempts, diagnostics or warmup.
        status = "EXECUTION_OR_VALIDATION_FAILED" if errors else "COST_OBSERVATION_GAP" if gaps else "MEASUREMENTS_VALIDATED"
        metrics = [sequence_metrics(s) for s in timed] if not errors and not gaps else []
        recovery = [r["service_end_ns"] - r["service_start_ns"] for s in timed for r in s["transactions"] if r["role"] == "recovery"]
        services = [m["service_ns"] for m in metrics]
        cells.append({"cell_id": cell["id"], "family": cell.get("family", cell.get("workload")),
            "group": cell.get("group", "normal"), "status": status, "errors": errors, "missing_evidence": sorted(set(gaps)),
            "independent_sequences": len(timed), "diagnostic_sequences": len(diagnostic),
            "measured_transactions": sum(sum(t["role"] == "measure" for t in s["transactions"]) for s in timed),
            "service_ns": statistics.median(services) if services else None,
            "service_q25_ns": quantile(services, .25) if services else None, "service_q75_ns": quantile(services, .75) if services else None,
            "success_tps": statistics.median(m["success_tps"] for m in metrics) if metrics else None,
            "rejected_tps": statistics.median(m["rejected_tps"] for m in metrics) if metrics else None,
            "recovery_service_ns": statistics.median(recovery) if recovery and metrics else None,
            "qualification": "DIAGNOSTIC_INSUFFICIENT_REPEATS" if len(timed) < 7 else "ENGINEERING_NOT_CALIBRATED",
            "p95_ns": None, "p99_ns": None})
    return {"schema": "txplane.workload.verification.v1", "cells": cells,
        "status": "MEASUREMENTS_VALIDATED" if all(r["status"] == "MEASUREMENTS_VALIDATED" for r in cells) else "PARTIAL_NOT_ADMITTED",
        "summary": {status: sum(r["status"] == status for r in cells) for status in
                    ("MEASUREMENTS_VALIDATED", "COST_OBSERVATION_GAP", "EXECUTION_OR_VALIDATION_FAILED")},
        "raw_checksums_sha256": report["raw_checksums_sha256"], "science_pass": False, "paper_candidate": False,
        "statistics": "median of independent sequence means/rates; IQR is not confidence; diagnostics excluded",
        "limitations": ["local provenance, not signed Host evidence", "no exclusive stages/PMU/RSS or calibrated regression thresholds",
                        "checksum/event success alone does not attest memory work, late candidate writes or OOG location",
                        "SEV1 records hook sites, not per-module invocation/config consumption", "recovery is not normal throughput"]}


def verify(run):
    _, bundle, _, selected = shared.context(run)
    report = collect(run)
    verdict = evaluate(selected, report, read(bundle / "handoff/manifest.json"))
    lifecycle.write(run / "derived/verification.json", verdict)
    # A report about missing samples must not erase a resumable infrastructure
    # interruption. Resume restarts the whole failed ledger sequence.
    if read(run / "status.json")["state"] not in ("interrupted", "infrastructure-fail"):
        lifecycle.set_status(run, "verified" if verdict["status"] == "MEASUREMENTS_VALIDATED" else "partial-not-admitted")
    print(f'{verdict["status"]}: {verdict["summary"]}', flush=True)
    return verdict


def render(run, verdict, selected, report, provenance):
    """The same statistics/data/render path as T6, preserving invalid cells."""
    chart = performance_stats.analyze(selected, report, verdict, run_id=report["run_id"])
    chart.update(provenance)
    chart["verification"] = verdict
    chart["raw_checksums_sha256"] = verdict["raw_checksums_sha256"]
    output = run / "figures" / ("performance-" + uuid.uuid4().hex[:12])
    performance_plot.render(output, chart)
    print(f"G1/G2, pairs and absolute tables: {output}")
    return output


def dispatch(args, config):
    require(args.target == "E06" and args.profile in ("quick", "perf"), "batch sequences require E06 quick/perf")
    require("workload_plan" in config, "invalid batch sampling plan")
    require(not args.resume or args.action in ("run", "all"), "--resume applies to run/all")
    if args.action in ("collect", "verify", "plot") or args.resume or args.skip_existing:
        require(args.run_id, "saved sequence stages require --run-id")
        run = lifecycle.run_path("E06", args.profile, args.run_id)
    else:
        require(args.workload_build, "use --workload-build from t6_build.py --workload normal|sensitive; handoff alone is insufficient")
        run = shared.prepare(config, Path(args.workload_build).resolve(), args.run_id or "batch-" + uuid.uuid4().hex[:16])
    print(f"Batch run: {run}")
    with lifecycle.locked(run):
        shared.context(run)
        exact(read(run / "config/effective.json"), config, "requested plan/profile differs from saved run")
        if args.action == "prepare":
            return 0
        if args.action == "collect":
            return int(bool(collect(run)["issues"]))
        if args.skip_existing:
            require(read(run / "status.json")["state"] == "verified", "existing run is not verified")
        if args.action not in ("verify", "plot") and not args.skip_existing:
            shared.execute(run)
        if args.action == "run":
            return int(bool(collect(run)["issues"]))
        verdict = verify(run)
        if args.action in ("all", "plot"):
            metadata, _, build, selected = shared.context(run)
            render(run, verdict, selected, read(run / "derived/measurements.json"), {
                "environment": read(run / "prepare.json")["environment"], "source": metadata["source"],
                "build_sha256": metadata["build_sha256"],
                "build_provenance": {k: build[k] for k in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")}})
        return int(verdict["status"] != "MEASUREMENTS_VALIDATED")
