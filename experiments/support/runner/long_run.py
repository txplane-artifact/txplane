#!/usr/bin/env python3
"""Frozen long-run plans and streaming evidence validation, not tail admission.

The existing recorded build supplies the driver/Kernel/BPA. No rebuild, resume,
retry or ledger reset is performed by run. Resource stops are NOT passes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from execution_protocol import configuration, execution_environment, select_loop
from performance_host import exclusive, snapshot, topology
from t6_build import check_build, inventory
from t6_scan import encoded, read, require, sha, write_new

TAIL_POLICY = {"version": "long-run-tail-v1", "minimum_independent_runs": 7,
               "p95_minimum_samples": 1000, "p99_minimum_samples": 10000,
               "windows_per_run": 4, "minimum_window_samples": 100,
               "maximum_window_relative_spread": 0.10, "quantile": "nearest-rank",
               "scope": "same recipe, result and recovery stratum; engineering gate, not confidence interval"}


def file_sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def prepare(args):
    build = args.build.resolve()
    record = check_build(build)
    from execution_protocol import require_software_workflow
    require_software_workflow(record, "long-run plan")
    require(record["workload"] in ("sensitive", "shape", "scale", "lifecycle"), "requires sensitive contract build")
    require(args.cpu in os.sched_getaffinity(0), "CPU outside allowed affinity")
    require(1 <= args.segment_transactions <= 256 and args.max_transactions > 0 and
            args.max_duration_ms > 0 and args.max_rss_kib > 0 and args.max_history_ids >= 2 and
            args.max_output_bytes >= 524288 and args.supervisor_grace_seconds > 0, "invalid budgets")
    output = args.output.resolve()
    require(not args.output.is_symlink() and not output.exists(), "plan must be new")
    require(not output.is_relative_to(build), "do not write into recorded build")
    source = read(build / "source-files.json")
    require(source.get("chain/txplane-chain/src/workloads/long_run.rs"), "rebuild driver with long-run support")
    output.mkdir(parents=True)
    (output / "tools").mkdir()
    for tool in Path(__file__).parent.glob("*.py"):
        shutil.copy2(tool, output / "tools" / tool.name)
    for src, dst in (("driver", "driver"), ("handoff/kernel.elf", "kernel.elf"),
                     ("handoff/artifacts/sensitive.bpa", "contract.bpa"), ("build.json", "recorded-build.json"),
                     ("source-files.json", "source-files.json"), ("source.tar.gz", "source.tar.gz")):
        shutil.copy2(build / src, output / dst)
    config = configuration()
    select_loop(config, "formal-specialized-quiet")
    config["receipt_buffer_limit"] = args.segment_transactions
    if args.stages:
        config["host_stage_probe"] = "coarse-v1"
    request = {"schema": "txplane.long-run.request.v1", "execution": {
        "logical_sequence_id": output.name, "attempt_id": 1, "configuration": config},
        "bpa": str(output / "contract.bpa"), "bpa_sha256": sha((output / "contract.bpa").read_bytes()),
        "kernel": str(output / "kernel.elf"), "kernel_sha256": record["kernel_sha256"],
        "workload": args.workload, "max_transactions": args.max_transactions,
        "max_duration_ms": args.max_duration_ms, "max_rss_kib": args.max_rss_kib,
        "max_output_bytes": args.max_output_bytes, "max_history_ids": args.max_history_ids,
        "segment_transactions": args.segment_transactions, "resource_limit": 5000000}
    if args.failure_cycle:
        require(0 <= args.repetition < args.independent_runs <= 100, "invalid preregistered repetition")
        pattern = args.failure_cycle.split(",")
        require(args.workload == "persistent-update" and 1 <= len(pattern) <= 256 and
                "update" in pattern and any(s != "update" for s in pattern) and
                set(pattern) <= {"update", "early", "late", "oog"} and 1 <= args.recovery_window <= 16,
                "invalid frozen failure cycle")
        mix = {"pattern": pattern, "mode": args.mix_mode, "recovery_window": args.recovery_window}
        for kind in ("early", "late"):
            src = build / f"handoff/security/{kind}-reject.txar"
            dst = output / f"{kind}.txar"
            shutil.copy2(src, dst)
            mix[kind+"_txar"] = str(dst)
            mix[kind+"_sha256"] = file_sha(dst)
        request["mix"] = mix
    if args.workload == "cache-activation":
        from residency_run import validate_spec
        spec = {"cache_entries": args.cache_entries, "access_cycle": args.access_cycle.split(","),
                "before_cycles": args.before_cycles, "after_cycles": args.after_cycles}
        request["residency"] = spec
        validate_spec(request)
        for source, destination, field in ((build / "governance.bpa", output / "governance.bpa", "governance"),
                (build / "handoff/security/early-reject.txar", output / "security.txar", "security")):
            shutil.copy2(source, destination)
            spec[field + ("_bpa" if field == "governance" else "_txar")] = str(destination)
            spec[field+"_sha256"] = file_sha(destination)
    write_new(output / "request.json", request)
    write_new(output / "plan.json", {"schema": "txplane.long-run.plan.v1", "created_unix_ns":time.time_ns(), "build_sha256": sha(encoded(record)),
        "driver_sha256": record["driver_sha256"], "source_files_sha256": record["source_files_sha256"],
        "cpu": args.cpu, "topology": topology(args.cpu), "host": list(os.uname()),
        "supervisor_grace_seconds": args.supervisor_grace_seconds,
        "output_budget_scope": "raw driver evidence only; frozen inputs and bounded supervisor metadata excluded",
        "stop_policy": "first limit at transaction boundary; resource stops not admitted; no resume",
        "tool_sha256": sha(Path(__file__).read_bytes()), "tail_policy": TAIL_POLICY,
        "repetition": args.repetition, "independent_runs": args.independent_runs, "science_pass": False})
    # Inventory is a local immutable-plan checksum, not remote attestation.
    write_new(output / "checksums.json", inventory(output))
    return request


def check_plan(bundle):
    expected = read(bundle / "checksums.json")
    actual = inventory(bundle)
    actual.pop("checksums.json")
    require(expected == actual, "frozen long-run plan changed")
    plan, request = read(bundle / "plan.json"), read(bundle / "request.json")
    require(plan["schema"] == "txplane.long-run.plan.v1", "plan schema")
    require(sha((bundle / "driver").read_bytes()) == plan["driver_sha256"], "driver differs")
    require(sha(Path(__file__).read_bytes()) == plan["tool_sha256"], "use frozen tool version")
    for tool in (bundle / "tools").glob("*.py"):
        require(file_sha(Path(__file__).parent / tool.name) == file_sha(tool), "use frozen validator dependencies")
    return plan, request


def verify_raw(raw, request, driver_sha, observe=None):
    """One bounded line at a time; never load all receipts/segments into RAM."""
    if request.get("residency"):
        from residency_run import verify_raw as verify_residency
        return verify_residency(raw, request, driver_sha, observe)
    summary = read(raw / "summary.json")
    require(summary["schema"] == "txplane.long-run.result.v1", "result schema")
    require(read(raw / "request.json") == request and
            sha((raw / "request.json").read_bytes()) == summary["request_sha256"], "request changed")
    require(summary["driver_sha256"] == driver_sha, "wrong executing driver")
    segment_files, size = 0, 0
    with os.scandir(raw) as entries:
        for entry in entries:
            require(not entry.is_symlink() and entry.is_file(), "unexpected directory/symlink in raw evidence")
            require(not entry.name.endswith(".partial"), "interrupted/unsealed segment")
            segment_files += int(entry.name.startswith("segment-") and entry.name.endswith(".jsonl"))
            size += entry.stat().st_size
    tx, segments, service, peak_rss, last_end = 0, 0, 0, 0, 0
    update = request["workload"] == "persistent-update"
    mix = request.get("mix")
    successful, rejected, last_failure_slot = 0, 0, None
    with (raw / "segments.jsonl").open("rb") as manifest:
        while line := manifest.readline(4097):
            require(len(line) <= 4096, "oversized manifest record")
            segment = json.loads(line)
            expected_name = f"segment-{segments:08}.jsonl"
            require(segment["file"] == expected_name and segment["first_transaction_id"] == tx + 1,
                    "segment ordering/path gap")
            require(1 <= segment["rows"] <= request["segment_transactions"], "segment bound")
            digest, rows = hashlib.sha256(), 0
            path = raw / expected_name
            require(not path.is_symlink(), "segment symlink")
            with path.open("rb") as handle:
                while data := handle.readline(131073):
                    require(len(data) <= 131072 and data.endswith(b"\n"), "oversized/truncated row")
                    digest.update(data)
                    row = json.loads(data)
                    rows += 1
                    tx += 1
                    receipt = row["receipt"]
                    require(row["transaction_id"] == receipt["transaction_id"] == tx, "transaction gap")
                    require(last_end <= row["preparing_ns"] <= row["service_start_ns"] <= row["service_end_ns"], "time ordering")
                    last_end = row["service_end_ns"]
                    require(row["role"] == ("deploy" if tx == 1 else "measure"), "wrong role")
                    scheduled = mix["pattern"][(tx-2) % len(mix["pattern"])] if mix and tx > 1 else "update"
                    operation = scheduled if mix and mix["mode"] == "mixed" and tx > 1 else "update"
                    failure = tx > 1 and operation != "update"
                    recovery = None
                    if mix and tx > 1:
                        distance = tx-2-last_failure_slot if last_failure_slot is not None else None
                        recovery = distance if scheduled == "update" and distance is not None and 1 <= distance <= mix["recovery_window"] else None
                        require(row["scheduled_kind"] == scheduled and row["operation"] == operation and
                                row["recovery_position"] == recovery, "mixture order/recovery differs from frozen plan")
                    if not failure:
                        require(receipt["status"] == "Committed", "unexpected rejection")
                    elif operation == "oog":
                        require(receipt["raw_status"] == "Rejected(ResourceExhausted)" and
                                receipt["cross_domain_calls"] >= 3, "wrong deep OOG outcome")
                    else:
                        require(receipt["raw_status"] == "Rejected(InvalidEffect)" and
                                receipt["failure"]["error_code"] == 77, "wrong planned DENY outcome")
                    require(row["runner_history_counts_before_archive"] == [rows, tx], "history/receipt bound differs")
                    peak_rss = max(peak_rss, row["process_rss_kib"])
                    if request["execution"]["configuration"].get("host_stage_probe"):
                        require(len(row["stages"]) == 1 and row["stages"][0]["transaction_id"] == tx
                                and row["stages"][0]["error"] is None, "missing/invalid bounded stage observation")
                    else:
                        require(row["stages"] is None, "unexpected stages")
                    if tx > 1:
                        service += row["service_end_ns"] - row["service_start_ns"]
                        require(receipt["native_instructions"] > 0, "not real guest execution")
                        require(row["imports"] == ([{"id": 97, "version": successful}] if update and operation in ("update", "early") else []), "version sequence reset")
                        expected = (((successful+1)*1024) & 0xffffffff).to_bytes(4, "little").hex() if update and not failure else ""
                        require(receipt["returned_hex"] == expected, "independent return oracle")
                        require(receipt["changed_objects"] == ([97] if update and not failure else []) and
                                all(receipt[k] == [] for k in ("created_objects", "deleted_objects", "events", "events_hex")), "unexpected effects")
                        if failure: rejected += 1
                        else: successful += 1
                        if scheduled != "update": last_failure_slot = tx-2
                        if observe is not None:
                            category = (operation if failure else
                                        "control-"+scheduled if scheduled != "update" else
                                        f"recovery-{recovery}" if recovery else "first" if tx == 2 else "normal")
                            observe(row, category, failure)
            require(rows == segment["rows"] and segment["last_transaction_id"] == tx and
                    digest.hexdigest() == segment["sha256"], "segment checksum/count mismatch")
            segments += 1
    require(segment_files == segments, "extra segment")
    require(summary["segments"] == segments and summary["completed_invocations"] == max(0, tx-1)
            and summary["service_ns"] == service and summary["history_counts"] == [0, tx], "summary counters mismatch")
    require(summary["peak_sampled_process_rss_kib"] >= peak_rss and summary["elapsed_ns"] >= last_end, "resource/time summary")
    require(size <= request["max_output_bytes"], "output budget exceeded")
    require(tx <= request["max_history_ids"], "dedup budget exceeded")
    if update:
        obj = summary["final_object"]
        completed = successful
        word = (completed & 0xffffffff).to_bytes(4, "little")
        require(obj["id"] == 97 and obj["version"] == completed and obj["data_hex"] == (word*1024).hex() and obj["valid"], "final state oracle")
    reason = summary["stop_reason"]
    if reason == "transaction-limit":
        require(tx-1 == request["max_transactions"], "early transaction completion")
    elif reason == "duration-limit":
        require(summary["elapsed_ns"] >= request["max_duration_ms"]*1000000, "early duration completion")
    else:
        require(reason in ("rss-budget", "history-budget", "output-budget", "semantic-failure", "insufficient-work"), "unknown stop reason")
    if reason == "insufficient-work":
        require(tx <= 1 and summary["elapsed_ns"] >= request["max_duration_ms"]*1000000, "wrong insufficient-work stop")
    require(summary["terminal_status"] == ("completed" if reason in ("duration-limit", "transaction-limit") else "stopped"), "stop misclassified")
    if mix:
        require(summary["successful_invocations"] == successful and summary["rejected_invocations"] == rejected,
                "success/rejection counters differ")
    return {"status": "MEASUREMENTS_VALIDATED" if summary["terminal_status"] == "completed" else "NOT_ADMITTED",
            "stop_reason": reason, "transactions": tx, "segments": segments,
            "successful": successful, "rejected": rejected, "science_pass": False}


def run(bundle, output):
    plan, request = check_plan(bundle)
    require(not output.is_symlink() and not output.exists() and not output.resolve().is_relative_to(bundle.resolve()), "run directory must be new, outside plan")
    with exclusive():
        output.mkdir(parents=True)
        cpu = plan["cpu"]
        require(cpu in os.sched_getaffinity(0), "frozen CPU unavailable")
        if "host" in plan:
            require(plan["host"] == list(os.uname()) and plan["topology"] == topology(cpu), "frozen host/topology changed")
        before = snapshot(cpu)
        started = time.time_ns()
        exit_code, interrupted = None, None
        try:
            # taskset changes only the child; no global host tuning. No unbounded logs.
            result = subprocess.run(["taskset", "-c", str(cpu), str(bundle / "driver"), "--long-run",
                                     str(bundle / "request.json"), str(output / "raw")],
                                    env=execution_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=request["max_duration_ms"]/1000 + plan["supervisor_grace_seconds"])
            exit_code = result.returncode
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            interrupted = type(error).__name__
        write_new(output / "supervisor.json", {"exit_code": exit_code, "interrupted": interrupted,
            "started_unix_ns": started, "ended_unix_ns": time.time_ns(), "before": before, "after": snapshot(cpu),
            "plan_sha256": sha((bundle / "checksums.json").read_bytes()), "cpu": cpu,
            "host": list(os.uname()),
            "evidence": {name: file_sha(output / "raw" / name) for name in ("summary.json", "segments.jsonl")
                         if (output / "raw" / name).is_file()},
            "resume_policy": "none; preserve partial run and start a NEW ledger/run for another attempt"})
        require(not interrupted, "interrupted: partial evidence retained; not admitted")
        result = verify_raw(output / "raw", request, plan["driver_sha256"])
        require(exit_code == 0 or result["status"] == "NOT_ADMITTED", "driver exit contradicts completed evidence")
        write_new(output / "validation.json", result)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--workload", choices=("minimal", "persistent-update", "cache-activation"), required=True)
    p.add_argument("--cache-entries", type=int, default=2)
    p.add_argument("--access-cycle", default="bench,bench,state,state,depth3,depth3,bench")
    p.add_argument("--before-cycles", type=int, default=2)
    p.add_argument("--after-cycles", type=int, default=4)
    for name in ("max-transactions", "max-duration-ms", "max-rss-kib", "max-output-bytes", "max-history-ids", "segment-transactions", "cpu", "supervisor-grace-seconds"):
        p.add_argument("--"+name, type=int, required=True)
    p.add_argument("--stages", action="store_true")
    p.add_argument("--failure-cycle", help="repeat this exact comma-separated cycle: update,early,late,oog")
    p.add_argument("--mix-mode", choices=("mixed", "zero-failure"), default="mixed")
    p.add_argument("--recovery-window", type=int, default=4)
    p.add_argument("--repetition", type=int, default=0)
    p.add_argument("--independent-runs", type=int, default=7)
    for command in ("run", "verify"):
        p = sub.add_parser(command)
        p.add_argument("--plan", type=Path, required=True)
        p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args)
            return
        if args.command == "run":
            result = run(args.plan.resolve(), args.output.resolve())
        else:
            plan, request = check_plan(args.plan.resolve())
            supervisor = read(args.output / "supervisor.json")
            require(supervisor["plan_sha256"] == sha((args.plan / "checksums.json").read_bytes()) and
                    not supervisor["interrupted"], "wrong/interrupted supervisor run")
            require(supervisor["evidence"] == {name: file_sha(args.output / "raw" / name)
                    for name in ("summary.json", "segments.jsonl")}, "sealed result/segment index changed")
            result = verify_raw(args.output / "raw", request, plan["driver_sha256"])
            require(supervisor["exit_code"] == 0 or result["status"] == "NOT_ADMITTED", "unexpected exit")
        print(json.dumps(result, sort_keys=True))
        if result["status"] != "MEASUREMENTS_VALIDATED":
            raise SystemExit(1)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(2, f"long-run error: {error}\n")


if __name__ == "__main__":
    main()
