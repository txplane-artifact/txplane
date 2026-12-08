#!/usr/bin/env python3
"""Preregistered bounded open-loop, one-page updates in a real persistent ledger.

Separate producer and one worker; no network, concurrent ledger execution or
unbounded long-run claim. Dropped/uncompleted requests remain in every report.
"""
import argparse
from collections import Counter
import os
from pathlib import Path
import shutil
import sys
import time

from execution_protocol import execution_request, select_loop, execution_environment, validate_common
from performance_host import exclusive, snapshot, topology, selected_cpu
from t6_build import check_build, inventory
from t6_scan import encoded, read, require, sha, write_new
from workload_protocol import exact, validate_type_publication
from sensitive_workloads import manifest_from_abi, state_type


def recipe(profile, workload="update"):
    require(profile in ("quick", "perf"), "unknown profile")
    require(workload in ("update", "market"), "unknown arrival workload")
    count = 32 if profile == "quick" else 128
    repeats = 1 if profile == "quick" else 7
    cases = [{"id": "low", "rate": 10, "capacity": 8, "drain_ns": 2_000_000_000},
             {"id": "overload", "rate": 1000, "capacity": 8, "drain_ns": 2_000_000_000},
             {"id": "deadline", "rate": 1000, "capacity": 8, "drain_ns": 1}]
    return {"profile": profile, "workload": workload, "count": count, "repeats": repeats, "cases": cases,
            "schedule": [{"case": c["id"], "repetition": r} for r in range(repeats)
                         for c in (cases if r % 2 == 0 else list(reversed(cases)))],
            "tail_policy": {"p95": None, "p99": None, "reason": "bounded pilots; no tail stability admission"},
            "worker_count": 1, "clock": "producer and worker share process Instant",
            "budgets": {"timeout_seconds": 60, "max_sequence_bytes": 32*1024*1024,
                        "rss_limit": "not enforced", "queue": 8, "requests": count,
                        "receipt_and_dedup": "retain <=257 transactions until process exit"},
            "stop": "planned arrivals plus drain deadline; in-flight transaction completes, overrun reported"}


def prepare(build, output, profile, workload="update"):
    require(not output.exists() and not output.is_symlink(), "new plan directory required")
    record = check_build(build)
    from execution_protocol import require_software_workflow
    require_software_workflow(record, "open-arrival plan")
    require(record["workload"] in ("application", "sensitive", "lifecycle", "shape", "scale"),
            "recorded sensitive BPA required")
    require("bounded-open-arrival-v1" in read(build/"capabilities.json")["capabilities"], "rebuild for open arrivals")
    require(workload != "market" or record["workload"] == "application", "market requires application build")
    sources = read(build/"source-files.json")
    for tool in Path(__file__).parent.glob("*.py"):
        require(sources.get("experiments/support/runner/"+tool.name) == sha(tool.read_bytes()),
                "tools changed after recorded build: "+tool.name)
    output.mkdir(parents=True)
    shutil.copytree(build, output/"build")
    shutil.copytree(Path(__file__).parent, output/"tools", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    cpu = selected_cpu()
    plan = recipe(profile, workload)
    plan.update(schema="txplane.arrival.plan.v1", cpu=cpu, host=list(os.uname()), topology=topology(cpu),
                recorded_directory=str(output),
                build_sha256=sha((build/"build.json").read_bytes()), created_unix_ns=time.time_ns())
    write_new(output/"plan.json", plan)
    write_new(output/"seal.json", inventory(output))


def check(plan_dir):
    seal = read(plan_dir/"seal.json")
    actual = inventory(plan_dir)
    actual.pop("seal.json")
    require(seal == actual, "arrival plan/build/tools changed")
    plan = read(plan_dir/"plan.json")
    expected = recipe(plan["profile"], plan["workload"])
    exact({k: plan[k] for k in expected}, expected, "arrival recipe changed")
    return plan


def request(plan_dir, plan, case, repetition):
    build = plan_dir/"build"
    manifest = read(build/"handoff/manifest.json")
    meta = manifest_from_abi(build/"handoff/members/state/out/package.abi")
    entry = next(e for e in meta["entries"] if e["name"] == "update")
    identity = f'arrival-{case["id"]}-r{repetition}'
    execution = execution_request(identity)
    select_loop(execution["configuration"], "formal-specialized-quiet")
    result = {"schema": "txplane.workload-sequence.request.v2", "execution": execution,
        "sequence_id": identity, "cell_id": case["id"], "seed": 0, "repetition": repetition,
        "workload": "sensitive", "diagnostic": False, "genesis": "rw-zero", "object_bytes": 4096,
        "bpa": str(build/"handoff/artifacts/sensitive.bpa"),
        "kernel": str(build/"handoff/kernel.elf"),
        "bpa_sha256": manifest["files"]["artifacts/sensitive.bpa"]["sha256"],
        "kernel_sha256": manifest["files"]["kernel.elf"]["sha256"],
        "module_input": None, "lifecycle_pilot": True,
        "arrival": {"interval_ns": 1_000_000_000//case["rate"], "capacity": case["capacity"], "drain_ns": case["drain_ns"]},
        "steps": [{"module": "state", "function": "update", "entry_id": entry["entry_id"],
                   "payload_hex": "01000000", "role": "measure", "resource_limit": 5_000_000,
                   "access": "Write", "expected": "Committed"} for _ in range(plan["count"])]}
    if plan["workload"] == "market":
        meta = manifest_from_abi(build/"handoff/market/member/out/package.abi")
        entry = next(e for e in meta["entries"] if e["name"] == "swap")
        result.update(workload="application", genesis="market", object_count=3, object_bytes=0, lifecycle_pilot=False,
                      bpa=str(build/"handoff/artifacts/market.bpa"),
                      bpa_sha256=manifest["files"]["artifacts/market.bpa"]["sha256"])
        for step in result["steps"]:
            step.update(module="market", function="swap", entry_id=entry["entry_id"])
    return result


def validate(value, req, driver_hash):
    validate_common(value, request=req)
    validate_type_publication(value, req)
    require(value["terminal_status"] == "completed" and value["test_only"] is False, "incomplete real sequence")
    for k in ("sequence_id", "cell_id", "seed", "repetition", "bpa_sha256", "kernel_sha256"):
        exact(value[k], req[k], "arrival identity differs: "+k)
    exact(value["driver_sha256"], driver_hash, "arrival driver changed")
    process = value["process_instance_id"]
    exact([value["ledger_instance_id"], value["factory_instance_id"]],
          [process+":ledger", process+":factory"], "ledger/process reset")
    q = value["arrivals"]
    exact(q["schema"], "txplane.open-arrival.v1", "arrival protocol")
    exact(q["plan"], req["arrival"], "arrival schedule changed")
    require(q["worker_count"] == 1 and 0 <= q["peak_queue"] <= req["arrival"]["capacity"], "queue bound")
    records = q["records"]
    exact(len(records), len(req["steps"]), "uncompleted arrivals omitted")
    exact(q["deadline_ns"], q["origin_ns"]+(len(records)-1)*req["arrival"]["interval_ns"]+req["arrival"]["drain_ns"],
          "deadline changed")
    rows = value["transactions"]
    require(rows[0]["receipt"]["raw_status"] == "Committed" and rows[0]["receipt"]["instruction_verification"] == "passed",
            "deployment not verified")
    require(q["origin_ns"] >= rows[0]["service_end_ns"], "producer started before deployment")
    completed, previous_attempt, previous_end = [], q["origin_ns"], q["origin_ns"]
    events = []
    for i, r in enumerate(records):
        exact([r["index"], r["scheduled_ns"]], [i, q["origin_ns"]+i*req["arrival"]["interval_ns"]], "schedule drift")
        require(type(r["attempted_ns"]) is int and r["attempted_ns"] >= max(r["scheduled_ns"], previous_attempt),
                "producer omitted or backdated arrival")
        previous_attempt = r["attempted_ns"]
        require(r["state"] in ("committed", "queue-full", "deadline-before-enqueue", "drain-expired"),
                "unexpected outcome or transaction rejection")
        if r["enqueued_ns"] is None:
            require(r["state"] in ("queue-full", "deadline-before-enqueue") and
                    all(r[k] is None for k in ("service_start_ns", "completed_ns", "transaction_id")), "dropped request executed")
            require((r["attempted_ns"] >= q["deadline_ns"]) == (r["state"] == "deadline-before-enqueue"), "false deadline")
            if r["state"] == "queue-full":
                events.append((r["attempted_ns"], 2, 0))
        else:
            exact(r["enqueued_ns"], r["attempted_ns"], "enqueue clock changed")
            require(r["enqueued_ns"] < q["deadline_ns"], "late admission")
            events.append((r["enqueued_ns"], 0, 1))
            if r["state"] == "committed":
                require(max(r["enqueued_ns"], previous_end) <= r["service_start_ns"] < q["deadline_ns"],
                        "overlapping worker or post-deadline start")
                require(r["completed_ns"] > r["service_start_ns"], "bad completion clock")
                events.append((r["service_start_ns"], 1, -1))
                previous_end = r["completed_ns"]
                completed.append(r)
            else:
                require(r["state"] == "drain-expired" and all(r[k] is None for k in
                        ("service_start_ns", "completed_ns", "transaction_id")), "lost completion")
    require(q["end_ns"] >= max(previous_attempt, previous_end), "truncated queue clock")
    if any(r["state"] == "drain-expired" for r in records):
        require(q["end_ns"] >= q["deadline_ns"], "premature drain stop")
    depth, peak = 0, 0
    for _, action, change in sorted(events):
        if action == 2:
            exact(depth, req["arrival"]["capacity"], "queue-full without actual backlog")
        depth += change
        require(0 <= depth <= req["arrival"]["capacity"], "queue occupancy not bounded")
        peak = max(peak, depth)
    exact(peak, q["peak_queue"], "queue peak differs from timeline")
    exact(len(rows), len(completed)+1, "receipt/arrival count mismatch")
    market = req.get("workload") == "application"
    if market:
        from application_market import cells, verify
        cell = {**cells()[0], "transactions": len(completed), "args": [1], "payload_hex": "01000000"}
        verify(cell, value, per_transaction_snapshots=False)
    else:
        initial = {"id": 97, "version": 0, "owner": {"kind": "Account", "id": 42},
                   "type_id": state_type(value), "length": 4096, "data_hex": bytes(4096).hex(),
                   "data_sha256": sha(bytes(4096))}
        exact(value["objects_before"], [initial], "nonzero genesis")
    total_gas = 0
    for n, (r, row) in enumerate(zip(completed, rows[1:]), 1):
        receipt = row["receipt"]
        exact(r["transaction_id"], n+1, "arrival/receipt identity")
        require(r["service_start_ns"] <= row["service_start_ns"] < row["service_end_ns"] == r["completed_ns"],
                "receipt outside service")
        for k in ("module", "function", "entry_id", "payload_hex", "role", "resource_limit"):
            exact(row[k], req["steps"][r["index"]][k], "wrong admitted request")
        require(receipt["raw_status"] == "Committed" and receipt["failure"] is None and
                receipt["native_instructions"] > 0 and receipt["canonical_receipt_hex"], "no real successful execution")
        if not market:
            exact(receipt["returned_hex"], (n*1024).to_bytes(4, "little").hex(), "update return oracle")
            exact([receipt[k] for k in ("changed_objects", "created_objects", "deleted_objects", "events")],
                  [[97], [], [], []], "update effects")
        exact(row["imports"], [{"id": 97, "version": n-1, "access": "Write"}], "latest version not imported")
        require(0 < receipt["gas_consumed"] <= row["resource_limit"], "invalid gas")
        exact(row["fee_settlement"], {"gas_object_id": 90, "gas_used": receipt["gas_consumed"],
                                     "fee_amount": receipt["gas_consumed"]}, "incorrect fee")
        total_gas += receipt["gas_consumed"]
    data = len(completed).to_bytes(4, "little")*1024
    if not market:
        exact(value["objects_after"], [{**initial, "version": len(completed), "data_hex": data.hex(), "data_sha256": sha(data)}],
              "persistent ledger updates lost or duplicated")
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    exact(value["gas_before"], gas, "gas genesis")
    exact(value["gas_after"], {**gas, "version": len(completed), "balance": gas["balance"]-total_gas}, "gas debit")
    return {"case": req["cell_id"], "repetition": req["repetition"], "process": process,
        "counts": dict(Counter(r["state"] for r in records)), "planned": len(records),
        "completed": len(completed), "uncompleted": len(records)-len(completed),
        "drain_overrun_ns": max(0, previous_end-q["deadline_ns"]),
        "producer_lateness_ns": [r["attempted_ns"]-r["scheduled_ns"] for r in records],
        "queue_ns": [r["service_start_ns"]-r["enqueued_ns"] for r in completed],
        "service_ns": [r["completed_ns"]-r["service_start_ns"] for r in completed],
        "end_to_end_ns": [r["completed_ns"]-r["scheduled_ns"] for r in completed],
        "offered_rate": 1_000_000_000/req["arrival"]["interval_ns"],
        "completed_tps": len(completed)*1e9/(q["end_ns"]-q["origin_ns"]),
        "p95_ns": None, "p99_ns": None, "qualification": "BOUNDED_OPEN_LOOP_ENGINEERING"}


def run(plan_dir, output):
    from main import invoke
    plan = check(plan_dir)
    require(not output.exists() and not output.is_symlink() and not output.is_relative_to(plan_dir), "new run outside frozen plan required")
    with exclusive():
        output.mkdir(parents=True)
        require(plan["host"] == list(os.uname()) and plan["topology"] == topology(plan["cpu"]), "host changed")
        rows = []
        for number, item in enumerate(plan["schedule"]):
            case = next(c for c in plan["cases"] if c["id"] == item["case"])
            sample = output/f"{number:03}-{case['id']}"
            sample.mkdir()
            req = request(plan_dir, plan, case, item["repetition"])
            write_new(sample/"request.json", req)
            started, before = time.time_ns(), snapshot(plan["cpu"])
            argv = ["taskset", "-c", str(plan["cpu"]), str(plan_dir/"build/driver"), "--workload-sequence",
                    str(sample/"request.json"), str(sample/"sequence.json")]
            code, elapsed, outcome = invoke(argv, execution_environment(), sample/"stdout.log", sample/"stderr.log", 60)
            write_new(sample/"attempt.json", {"exit_code": code, "outcome": outcome, "elapsed": elapsed,
                "started_unix_ns": started, "ended_unix_ns": time.time_ns(), "host_before": before, "host_after": snapshot(plan["cpu"])})
            require(code == 0 and outcome == "finished", "arrival infrastructure failure; attempt retained")
            require((sample/"sequence.json").stat().st_size <= plan["budgets"]["max_sequence_bytes"], "raw budget exceeded")
            rows.append(validate(read(sample/"sequence.json"), req, read(plan_dir/"build/build.json")["driver_sha256"]))
            print(f'arrival {number+1}/{len(plan["schedule"])} {case["id"]}: {rows[-1]["counts"]}', flush=True)
        write_new(output/"raw-seal.json", inventory(output))
        report(plan_dir, output)


def report(plan_dir, output):
    plan = check(plan_dir)
    raw = read(output/"raw-seal.json")
    for name, digest in raw.items():
        require(sha((output/name).read_bytes()) == digest, "arrival raw changed")
    require({str(p.relative_to(output)) for p in output.glob("*/*") if p.is_file()} == set(raw), "missing/extra arrival raw")
    results, processes = [], set()
    for number, item in enumerate(plan["schedule"]):
        case = next(c for c in plan["cases"] if c["id"] == item["case"])
        sample = output/f"{number:03}-{case['id']}"
        req = request(plan_dir, plan, case, item["repetition"])
        # Preserve original byte-sealed requests after relocation. Only these
        # two input paths are reconstructed; artifacts are checked locally by
        # check(plan_dir), never loaded from the historical absolute paths.
        original = Path(plan["recorded_directory"])/"build"
        for key in ("bpa", "kernel"):
            req[key] = str(original / Path(req[key]).relative_to(plan_dir/"build"))
        exact(read(sample/"request.json"), req, "unregistered arrival input")
        attempt = read(sample/"attempt.json")
        require(attempt["exit_code"] == 0 and attempt["outcome"] == "finished", "failed arrival attempt")
        result = validate(read(sample/"sequence.json"), req, read(plan_dir/"build/build.json")["driver_sha256"])
        require(result["process"] not in processes, "repeated process is not independent")
        processes.add(result["process"])
        results.append(result)
    value = {"schema": "txplane.arrival.report.v1", "status": "MEASUREMENTS_VALIDATED",
             "plan_sha256": sha((plan_dir/"seal.json").read_bytes()), "raw": raw, "results": results,
             "tail_policy": plan["tail_policy"], "limits": ["single worker", "no network/consensus",
                "bounded <=256 arrivals per process", "completed-only delays accompanied by all losses",
                "cooperative lock, not external isolation", "no separate cleanup clock", "no RSS/cgroup enforcement",
                "market oracle uses per-receipt effects/events/fees and endpoints, no per-transaction state snapshots"],
             "workload": plan["workload"]}
    target = output/"report.json"
    if target.exists():
        exact(read(target), value, "arrival recomputation changed")
    else:
        write_new(target, value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run", "report"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    profile_argument = parser.add_argument("--profile", choices=("quick", "perf"), default=None)
    parser.add_argument("--workload", choices=("update", "market"), default="update")
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    if args.command == "prepare":
        prepare(args.build.resolve(), args.plan.resolve(), args.profile, args.workload)
    elif args.command == "run":
        run(args.plan.resolve(), args.output.resolve())
    else:
        report(args.plan.resolve(), args.output.resolve())


if __name__ == "__main__":
    main()
