#!/usr/bin/env python3
"""POLICY and real-governance extensions; preserve the historical five-batch matrix.

Service samples are real run_next durations. Replay is a semantic gate, never a
benchmark. Quick is diagnostic; seven independent perf runs do not by themselves
grant tail latency or candidate performance admission.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys

from execution_protocol import CAPABILITIES, SCHEMA, configuration, execution_environment, execution_request, select_loop
from performance_host import exclusive, snapshot, topology
from t6_build import check_build, inventory
from t6_scan import encoded, read, require, sha, write_new


def seal(root):
    write_new(root/"checksums.json", inventory(root))


def check_seal(root):
    require(read(root/"checksums.json") == {k: v for k, v in inventory(root).items() if k != "checksums.json"},
            "authorization evidence inventory changed")


def input_file(path):
    return {"path": str(path), "sha256": sha(path.read_bytes())}


def execution(identity, stream=False):
    value = execution_request(identity)
    value["configuration"]["state_readbacks"] = "authorization-oracles-outside-service"
    if stream: select_loop(value["configuration"], "reference-with-step-quiet")
    return value


def cases(build, samples):
    result = {}
    for route in ("root", "child"):
        for outcome, mode in (("builtin", 0), ("allow", 0), ("deny", 1), ("escalate", 2)):
            binding = "builtin" if outcome == "builtin" else "custom"
            result[f"policy-{route}-{outcome}"] = {"kind": "policy", "route": route, "outcome": outcome,
                "bpa": input_file(build/f"policy-packages/{route}-{binding}.bpa"),
                "policy_elf": input_file(build/f"policy-elf/policy-{mode}.elf")}
    result["governance"] = {"kind": "governance", "bpa": input_file(build/"governance.bpa"),
        "business": input_file(build/"handoff/artifacts/function.bpa"),
        "function": input_file(build/"handoff/function/merkle_verify.txar"),
        "upgrade_kernel": input_file(build/"upgrade-kernel.elf")}
    result["governance-continuous"] = {**result["governance"], "extra_kernel_activations": 4, "extra_function_activations": 3}
    requests = {name: {"schema": "txplane.authorization.request.v1", "kernel": input_file(build/"handoff/kernel.elf"),
                   "samples": samples, "scenario": scenario} for name, scenario in result.items()}
    requests["governance-longrun"] = {**requests["governance-continuous"], "samples": 3 if samples == 3 else 2048,
        "stream": {"segment_transactions": 128, "max_duration_ms": 3600000, "max_rss_kib": 524288,
                   "max_output_bytes": 268435456, "max_history_ids": 20000}}
    return requests


def read_result(path):
    """Hydrate bounded, hash-verified segments AFTER the measured process ends."""
    value = read(path)
    stream = value.get("stream")
    if stream is None: return value
    require(stream.get("schema") == "txplane.governance-stream.v1" and stream.get("stop_reason") == "workload-complete",
            "incomplete governance stream")
    require(not value["transactions"] and not value["replay"], "stream must not duplicate in-memory journal")
    root = path.with_suffix(".segments")
    for side, key in (("primary", "transactions"), ("replay", "replay")):
        folder = root/side
        require(not list(folder.glob("*.partial")), "interrupted governance segment")
        entries = [json.loads(line) for line in (folder/"segments.jsonl").read_text().splitlines()]
        rows = []
        for index, entry in enumerate(entries):
            require(entry["file"] == f"segment-{index:08}.jsonl", "segment sequence/path mismatch")
            raw = (folder/entry["file"]).read_bytes()
            require(sha(raw) == entry["sha256"], "governance segment changed")
            part = [json.loads(line) for line in raw.splitlines()]
            part = [r["row"] for r in part] if side == "primary" else part
            require(len(part) == entry["rows"] and 0 < len(part) <= stream["limits"]["segment_transactions"], "segment count mismatch")
            require([r["receipt"]["transaction_id"] for r in part] == list(range(len(rows)+1, len(rows)+len(part)+1)),
                    "segment transaction gap/reorder")
            require(entry["first_transaction_id"] == len(rows)+1 and entry["last_transaction_id"] == len(rows)+len(part), "segment range mismatch")
            rows.extend(part)
        require(len(rows) == stream["transactions"], "stream not complete")
        value[key] = rows
    return value


def stratum(row):
    return row["phase"] + (f"/cycle-{row['cycle']}" if "cycle" in row else "")


def prepare(build, output, profile):
    record = check_build(build)
    from execution_protocol import require_software_workflow
    require_software_workflow(record, "authorization sequence")
    require(record["workload"] == "normal", "new recorded normal build required")
    require(profile in ("quick", "perf"), "invalid authorization profile")
    require(not output.exists() and not output.is_symlink(), "new plan directory required")
    # Old builds are deliberately not promoted by swapping in a new driver.
    capabilities = json.loads(subprocess.check_output([str(build/"driver"), "--authorization-sequence", "--capabilities"],
        env=execution_environment(), text=True))
    require(capabilities.get("schema") == "txplane.authorization.capabilities.v1", "driver lacks authorization support")
    requests = cases(build, 3 if profile == "quick" else 32)
    output.mkdir(parents=True)
    (output/"tools").mkdir()
    for source in Path(__file__).parent.glob("*.py"):
        shutil.copyfile(source, output/"tools"/source.name)
    write_new(output/"plan.json", {"schema": "txplane.authorization.plan.v1", "profile": profile,
        "build_identity": {k: record[k] for k in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")},
        "build": str(build), "build_sha256": sha((build/"build.json").read_bytes()),
        "driver_sha256": record["driver_sha256"], "requests": requests,
        "repetitions": 1 if profile == "quick" else 7, "cpu": min(os.sched_getaffinity(0)),
        "timeout_seconds": 7500, "retry": False, "tail_admission": False, "capabilities": capabilities,
        "scope": __doc__})
    seal(output)


def validate(request, result):
    expected = configuration() | {"state_readbacks":"authorization-oracles-outside-service"}
    if request.get("stream"): select_loop(expected, "reference-with-step-quiet")
    require(result.get("schema") == SCHEMA and result.get("configuration") == expected, "execution configuration mismatch")
    require(result.get("backend") == "TxPlaneRv32" and result.get("fallback_count") == 0, "unsupported backend/fallback")
    require(type(result.get("process_id")) is int and result["process_id"] > 0, "missing process identity")
    require(result.get("execution_request") == request["execution"], "execution identity changed")
    require(result.get("capabilities") == CAPABILITIES[:7]+["policy-and-governance-sequence-v1"], "missing authorization capabilities")
    require(result.get("timing_policy") == {"service":"run_next-only", "aggregation":"per-phase-independent-process-means",
        "excluded":["deployment","historical-replay"], "activation":"separate-height-barrier",
        "process_wall_time":"diagnostic-only"}, "authorization timing policy changed")
    require(result.get("request_sha256") == sha(encoded(request)), "request digest mismatch")
    require(result.get("terminal_status") == "completed" and result.get("fees_verified") is True,
            "authorization sequence incomplete")
    if request.get("stream"):
        stream = result.get("stream") or {}
        require(stream.get("limits") == request["stream"] and stream.get("tail_admission") is False,
                "stream limits/tail scope changed")
    rows = result.get("transactions", [])
    scenario = request["scenario"]
    samples = request["samples"]
    if scenario["kind"] == "policy":
        require(result.get("workload") == "policy" and result.get("route") == scenario["route"] and
                result.get("outcome") == scenario["outcome"] and result.get("state_unchanged") is True,
                "POLICY workload/state mismatch")
        require(len(rows) == samples, "POLICY sample count mismatch")
        phases = ["first"]+["steady"]*(samples-1)
    else:
        require(result.get("workload") == "governance" and result.get("history_status") == "EXACT_WIRE_REPLAY_VALIDATED",
                "governance replay missing")
        require(result.get("activation_policy") == "ordinary-governance-transactions-then-height-barrier",
                "host scheduled update is not governance")
        require(result.get("kernel_before_sha256") != result.get("kernel_after_sha256"), "Kernel bytes unchanged")
        phases = ["before-function", "governance-function", "scheduled-not-active", "function-first"] + \
                 ["function-steady"]*samples + ["governance-kernel", "before-kernel", "kernel-first"] + ["kernel-steady"]*samples
        extra = scenario.get("extra_kernel_activations", 0)
        extra_function = scenario.get("extra_function_activations", 0)
        require(type(extra) is int and 0 <= extra <= 4, "invalid activation count")
        require(type(extra_function) is int and 0 <= extra_function <= 3, "invalid FUNCTION activation count")
        phases += (["governance-kernel-repeat", "before-kernel-repeat", "kernel-repeat-first"] +
                   ["kernel-repeat-steady"]*samples) * extra
        phases += (["before-function-repeat", "governance-function-repeat", "scheduled-function-repeat",
                    "function-repeat-first"] + ["function-repeat-steady"]*samples) * extra_function
        repeated = [r for r in rows if "repeat" in r["phase"]]
        cycles = [i for i in range(extra) for _ in range(3+samples)] + [i for i in range(extra_function) for _ in range(4+samples)]
        require([r.get("cycle") for r in repeated] == cycles, "activation cycle missing/reordered")
        replay = result.get("replay", [])
        require(len(rows) == len(replay) == len(phases), "replay/sample count mismatch")
        for original, replayed in zip(rows, replay):
            require(replayed.get("original_phase") == original.get("phase"), "replay phase changed")
            for field in ("transaction_hex", "transaction_sha256", "semantic_sha256", "configuration", "gas_after"):
                require(original.get(field) is not None and replayed.get(field) == original[field], "replay mismatch: "+field)
        activations = result.get("activations", [])
        require([a.get("height") for a in activations] == [10, 20]+[30+10*i for i in range(extra)]+[100+10*i for i in range(extra_function)], "activation barriers missing")
        require([a["configuration"]["active_kernel_artifact"] for a in activations[2:2+extra]] ==
                [84 if i % 2 == 0 else 82 for i in range(extra)], "repeated Kernel did not alternate")
        for a in activations:
            require(all(type(a.get(k)) is int and a[k] >= 0 for k in ("switch_ns", "prepare_ns", "overlap_ns", "exposed_ns", "wait_ns")),
                    "activation timing unavailable")
        require(activations[0]["configuration"]["active_kernel_artifact"] !=
                activations[1]["configuration"]["active_kernel_artifact"], "active Kernel did not switch")
    require([r.get("phase") for r in rows] == phases, "phase order mismatch")
    previous = -1
    for index, row in enumerate(rows):
        require(row.get("logical_operation_id") == request["execution"]["logical_sequence_id"]+f":tx:{index}" and
                row.get("attempt_id") == request["execution"]["attempt_id"] and
                row.get("receipt", {}).get("transaction_id") == index+1, "transaction/attempt identity mismatch")
        start, end = row.get("service_start_ns"), row.get("service_end_ns")
        require(type(start) is int and type(end) is int and previous <= start <= end and row.get("service_ns") == end-start,
                "invalid monotonic service interval")
        previous = end
        wire = bytes.fromhex(row["transaction_hex"])
        require(sha(wire) == row["transaction_sha256"], "canonical transaction changed")
        rejected = (scenario["kind"] == "policy" and scenario["outcome"] in ("deny", "escalate")) or \
                   row["phase"] in ("before-function", "scheduled-not-active", "before-function-repeat", "scheduled-function-repeat")
        receipt = row["receipt"]
        require(receipt["status"] == ("Rejected" if rejected else "Committed") and receipt["native_instructions"] > 0,
                "wrong guest outcome")
        if rejected:
            failure = receipt.get("failure") or {}
            policy = scenario["kind"] == "policy"
            require(failure.get("kind") == ("SemanticError" if policy else "UserTrap") and
                    failure.get("error_code") == (0xffffffff if policy else (-1001 & 0xffffffff)),
                    "wrong guest failure; infrastructure rejection is not expected denial")
        if scenario["kind"] == "policy":
            require(receipt.get("cross_domain_calls") == int(scenario["route"] == "child"), "authorization route not exercised")
        require(not receipt["created_objects"] and not receipt["deleted_objects"], "unexpected object effect")
        if row["phase"].startswith("governance-"):
            require(receipt["changed_objects"] == [91] and len(receipt["events_hex"]) == 1, "missing config write/event")
        else:
            require(not receipt["changed_objects"], "unexpected business state write")
    return rows


def run(plan, output):
    with exclusive():
        for _ in run_attempts(plan, output):
            pass


def run_attempts(plan, output):
    """Yield after each independent process; caller owns the common perf lock."""
    from main import invoke
    check_seal(plan)
    spec = read(plan/"plan.json")
    require(spec["schema"] == "txplane.authorization.plan.v1", "wrong plan schema")
    build = Path(spec["build"])
    check_build(build)
    require(sha((build/"build.json").read_bytes()) == spec["build_sha256"], "recorded build changed")
    require(spec["cpu"] in os.sched_getaffinity(0), "frozen CPU unavailable")
    require(not output.exists() and not output.is_symlink(), "new evidence directory required")
    output.mkdir(parents=True)
    write_new(output/"plan-reference.json", {"plan": str(plan), "sha256": sha((plan/"checksums.json").read_bytes())})
    write_new(output/"host.json", topology(spec["cpu"]))
    from t6_experiment import host_environment
    write_new(output/"environment.json", host_environment())
    for repetition in range(spec["repetitions"]):
        for name, template in spec["requests"].items():
            directory = output/f"{repetition:02}-{name}"
            directory.mkdir()
            request = template | {"execution": execution(f"authorization:{name}:{repetition}", bool(template.get("stream")))}
            write_new(directory/"request.json", request)
            argv = ["taskset", "-c", str(spec["cpu"]), str(build/"driver"), "--authorization-sequence",
                    str(directory/"request.json"), str(directory/"result.json")]
            before = snapshot(spec["cpu"])
            code, elapsed, outcome = invoke(argv, execution_environment(), directory/"stdout.log", directory/"stderr.log", spec["timeout_seconds"])
            write_new(directory/"attempt.json", {"argv": argv, "exit_code": code, "outcome": outcome,
                "elapsed": elapsed, "wall_scope": "diagnostic only", "before": before, "after": snapshot(spec["cpu"])})
            require(code == 0 and outcome == "finished", f"authorization failure; preserve {directory}")
            validate(request, read_result(directory/"result.json"))
            yield directory.name
    write_new(output/"report.json", report(plan, output))
    seal(output)


def report(plan, output):
    check_seal(plan)
    spec = read(plan/"plan.json")
    expected = {f"{r:02}-{name}" for r in range(spec["repetitions"]) for name in spec["requests"]}
    require({p.name for p in output.iterdir() if p.is_dir()} == expected, "incomplete/extra repetition directory")
    data = {}
    activation = []
    process_ids = set()
    for r in range(spec["repetitions"]):
        for name, template in spec["requests"].items():
            directory = output/f"{r:02}-{name}"
            request = template | {"execution": execution(f"authorization:{name}:{r}", bool(template.get("stream")))}
            require(read(directory/"request.json") == request, "frozen request replaced")
            attempt = read(directory/"attempt.json")
            require(attempt["exit_code"] == 0 and attempt["outcome"] == "finished", "failed/interrupted sample")
            result = read_result(directory/"result.json")
            rows = validate(request, result)
            require(result.get("driver_sha256") == spec["driver_sha256"], "wrong driver build")
            require(result["process_id"] not in process_ids, "reused process identity; not independent execution")
            process_ids.add(result["process_id"])
            for phase in sorted({stratum(row) for row in rows}):
                group = [row["service_ns"] for row in rows if stratum(row) == phase]
                data.setdefault(name+"/"+phase, []).append({"repetition": r, "count": len(group),
                                                          "mean_service_ns": statistics.mean(group)})
            activation.extend({"case": name, "repetition": r, **a} for a in result.get("activations", []))
    return {"schema": "txplane.authorization.report.v1", "status": "SEMANTICS_VALIDATED",
        "measurement_status": "QUICK_DIAGNOSTIC" if spec["profile"] == "quick" else "RAW_SERVICE_SAMPLES",
        "performance_admission": "NOT_EVALUATED", "profile": spec["profile"], "repetitions": spec["repetitions"],
        "cases": len(spec["requests"]), "independent_process_means": data, "activations": activation,
        "coverage": {"continuous_activation": "governance-continuous" in spec["requests"],
                     "activation_longrun": spec["profile"] == "perf" and "governance-longrun" in spec["requests"],
                     "function_scope": "append distinct modules/KCALL bindings; not replacement"},
        "replay": "correctness only; excluded from all performance aggregates",
        "pending": ["noise/resource admission for this new matrix", "p95/p99 sample/stability admission",
                    "SECURITY-governed bound business", "FUNCTION existing-binding replacement"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("prepare")
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    profile_argument = p.add_argument("--profile", choices=("quick", "perf"), default=None)
    for command in ("run", "report"):
        p = commands.add_parser(command)
        p.add_argument("--plan", type=Path, required=True)
        p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare" and args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    if args.command == "prepare": prepare(args.build.resolve(), args.output.resolve(), args.profile)
    elif args.command == "run": run(args.plan.resolve(), args.output.resolve())
    else:
        check_seal(args.output.resolve())
        print(json.dumps(report(args.plan.resolve(), args.output.resolve()), indent=2))
