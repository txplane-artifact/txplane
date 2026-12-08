#!/usr/bin/env python3
"""Market working sets, retained records and matched-prestate failure followups.

Independent extension, not a replacement of the historical application matrix.
Diagnostic and unprobed samples are separate processes. No tail/gain admission.
"""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import struct

from application_market import initial_objects, member_ids
from authorization_workloads import seal, check_seal
from execution_protocol import execution_request, execution_environment, select_loop
from performance_host import exclusive, snapshot, topology
from t6_build import check_build
from t6_scan import encoded, read, require, sha, write_new
from workload_protocol import exact, validate_sequence, comparable

PROBES = (True, False, "stages")


def probe_name(probe):
    return "stages" if probe == "stages" else str(int(probe))


def protect_output(output, *inputs):
    require(not output.exists() and not output.is_symlink(), "new output directory required")
    require(all(not output.resolve().is_relative_to(p.resolve()) for p in inputs),
            "output must be outside frozen inputs")


def wallet_id(index):
    return 97 if index == 0 else 1000+index


def cases():
    return {f"{mode}-{population}": {"mode": mode, "population": population}
            for mode in ("fixed", "growth", "control", "early", "late", "oog")
            for population in ((1,) if mode in ("control", "early", "late", "oog") else (1, 4, 16, 64))}


def steps(case):
    population, mode = case["population"], case["mode"]
    deferred = mode in ("control", "early", "late", "oog")
    result = []
    for i in range(6 if deferred else 1+population*2):
        function, entry, amount, expected = "swap", 0, 1, "Committed"
        if i == 1 and deferred:
            function, entry, amount, expected = {
                "control": ("observe", 4, 0, "Committed"),
                "early": ("swap", 0, 0, "Deny78"),
                "late": ("swap_then_abort", 1, 1, "Deny77"),
                "oog": ("deep_oog", 6, 3, "OutOfGas")}[mode]
        elif i and mode == "growth":
            function, entry = "swap_and_record", 5
        result.append({"module": "market", "function": function, "entry_id": entry,
            "payload_hex": struct.pack("<I", amount).hex(), "expected": expected,
            "role": "warmup" if i == 0 else "recovery" if deferred and i > 1 else "measure",
            "access": "Write", "resource_limit": 5_000_000,
            "object_index": 0 if i == 0 or deferred else (i-1) % population})
    return result


def request(spec, name, repetition, diagnostic):
    case = spec["cases"][name]
    stages = diagnostic == "stages"
    identity = f"market-observation:{name}:{repetition}:{probe_name(diagnostic)}"
    diagnostic = diagnostic is True
    execution = execution_request(identity, diagnostic=diagnostic)
    select_loop(execution["configuration"], "formal-specialized-quiet")
    if stages:
        execution["configuration"]["host_stage_probe"] = "coarse-v1"
    return {"schema": "txplane.workload-sequence.request.v2", "execution": execution,
        "sequence_id": identity, "cell_id": name, "seed": 0, "repetition": repetition,
        "workload": "application", "diagnostic": diagnostic,
        **spec["inputs"], "genesis": "market", "object_bytes": 0, "object_count": 3,
        "market_population": case["population"], "market_mode": case["mode"],
        "module_input": None, "steps": steps(case)}


def object_value(identity, values, *, type_id, owner=None, version=0):
    data = struct.pack("<"+"Q"*len(values), *values)
    return {"id": identity, "version": version, "type_id": type_id, "length": len(data),
            "owner": owner or {"kind": "Account", "id": 42}, "data_hex": data.hex(), "data_sha256": sha(data)}


def validate(req, value, driver):
    validate_sequence(value, req, driver)
    exact(value["member_artifact_ids"], member_ids(req["bpa_sha256"]), "market identity")
    population = req["market_population"]
    from sensitive_workloads import state_type
    type_id = state_type(value, "market")
    prior = {o["id"]: o for o in initial_objects("market", type_id)}
    prior.update({wallet_id(i): object_value(wallet_id(i), [100, 1200], type_id=type_id) for i in range(1, population)})
    ordered = lambda: [prior[k] for k in sorted(prior)]
    exact(value["objects_before"], ordered(), "wallets were not funded before timing")
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    exact(value["gas_before"], gas, "fee genesis")
    diagnostic = req["diagnostic"]
    sizes = []
    for step, row in zip(req["steps"], value["transactions"][1:]):
        receipt = row["receipt"]
        exact(row["objects_before"], ordered() if diagnostic else None, "prestate continuity")
        exact(row["gas_before"], gas if diagnostic else None, "fee continuity")
        wallet = wallet_id(step["object_index"])
        exact(row["imports"], [{"id": wallet, "version": prior[wallet]["version"], "access": "Write"}], "wallet input")
        used = receipt["gas_consumed"]
        require(type(used) is int and 0 < used <= 5_000_000, "invalid charged gas")
        exact(row["fee_settlement"], {"gas_object_id": 90, "gas_used": used, "fee_amount": used}, "fee settlement")
        gas = {**gas, "balance": gas["balance"]-used, "version": gas["version"]+1}
        exact(row["gas_after"], gas if diagnostic else None, "fee debit")
        exact(receipt["deleted_objects"], [], "unexpected asset deletion")
        reject, observe = step["expected"] != "Committed", step["function"] == "observe"
        if reject or observe:
            for key in ("changed_objects", "created_objects", "events"):
                exact(receipt[key], [], "rejected/noop effects escaped")
            exact(receipt["returned_hex"], "" if reject else "00000000", "noop/rejected return")
            if step["expected"] == "OutOfGas":
                exact(receipt["gas_consumed"], step["resource_limit"], "OOG budget not exhausted")
                exact(receipt["cross_domain_calls"], 3, "OOG did not reach all three external frames")
            elif reject:
                f = receipt["failure"]
                exact([f["kind"], f["error_code"], f["message_hex"]], ["UserPanic", int(step["expected"][4:]),
                    (b"market writes rollback" if step["expected"] == "Deny77" else b"market request rejected").hex()], "failure class")
        else:
            user = list(struct.unpack("<QQ", bytes.fromhex(prior[wallet]["data_hex"])))
            pool = list(struct.unpack("<QQ", bytes.fromhex(prior[98]["data_hex"])))
            book = list(struct.unpack("<QQQQ", bytes.fromhex(prior[99]["data_hex"])))
            user[0] += 1; user[1] -= 3
            pool[0] -= 1; pool[1] += 3; book[3] += 1
            for identity, words in ((wallet, user), (98, pool), (99, book)):
                prior[identity] = object_value(identity, words, owner=prior[identity]["owner"],
                                               version=prior[identity]["version"]+1, type_id=type_id)
            exact(receipt["returned_hex"], "01000000", "business return")
            exact(receipt["events"], [{"frame_id": 0, "contract_handle": 0, "event_type": 2,
                "topics_hex": "", "payload_hex": struct.pack("<QQQQQ", 0, 1, 3, 1, 100).hex()}], "trade event")
            created = receipt["created_objects"]
            growth = step["function"] == "swap_and_record"
            require(len(created) == int(growth), "wrong record growth")
            if growth:
                identity = created[0]
                require(type(identity) is int and identity not in prior and identity not in (90, 91), "record identity reused")
                prior[identity] = object_value(identity, [1+(1 << 32)], owner={"kind": "Contract", "id": 100}, type_id=type_id)
            exact(sorted(receipt["changed_objects"]), sorted([wallet, 98, 99]+created), "business write set")
        exact(row["objects_after"], ordered() if diagnostic else None, "owner/state/record/rollback mismatch")
        balances = [struct.unpack("<QQ", bytes.fromhex(prior[wallet_id(i)]["data_hex"])) for i in range(population)]
        reserve = struct.unpack("<QQ", bytes.fromhex(prior[98]["data_hex"]))
        exact([sum(b[i] for b in balances)+reserve[i] for i in (0, 1)], [population*100+600, population*1200+2000], "asset conservation")
        sizes.append({"transaction_id": receipt["transaction_id"], "objects": len(prior),
                      "logical_bytes": sum(o["length"] for o in prior.values())})
    exact(value["objects_after"], ordered(), "final ledger")
    exact(value["gas_after"], gas, "final fees")
    return sizes


def prepare(build, output, profile):
    protect_output(output, build)
    record = check_build(build)
    from execution_protocol import require_software_workflow
    require_software_workflow(record, "market observation")
    require(record["workload"] == "application", "recorded application build required")
    sources = read(build/"source-files.json")
    require(all(sources.get("experiments/support/runner/"+p.name) == sha(p.read_bytes())
                for p in Path(__file__).parent.glob("*.py")), "tools changed after recorded build")
    require(not output.exists() and not output.is_symlink(), "new plan required")
    from sensitive_workloads import manifest_from_abi
    meta = manifest_from_abi(build/"handoff/market/member/out/package.abi")
    entries = {e["name"]: e for e in meta["entries"]}
    for name, identity in (("swap", 0), ("swap_then_abort", 1), ("observe", 4), ("swap_and_record", 5), ("deep_oog", 6)):
        require(entries[name]["entry_id"] == identity and entries[name]["parameters"] == ["u32"]
                and entries[name]["returns"] == ["u32"], "extension entry ABI mismatch")
    require(meta["creatable_object_types"] == [7], "trade record CREATE authority missing")
    output.mkdir(parents=True)
    shutil.copytree(Path(__file__).parent, output/"tools", ignore=shutil.ignore_patterns("tests", "__pycache__"))
    inputs = {"bpa": str(build/"handoff/artifacts/market.bpa"), "kernel": str(build/"handoff/kernel.elf")}
    inputs.update({key+"_sha256": sha(Path(value).read_bytes()) for key, value in list(inputs.items())})
    write_new(output/"plan.json", {"schema": "txplane.market-observation.plan.v1", "build": str(build),
        "build_identity": {k: record[k] for k in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")},
        "build_sha256": sha((build/"build.json").read_bytes()), "driver_sha256": record["driver_sha256"],
        "profile": profile, "inputs": inputs, "cases": cases(), "repetitions": 1 if profile == "quick" else 7,
        "cpu": min(os.sched_getaffinity(0)), "timeout_seconds": 180, "scope": __doc__})
    seal(output)


def report(plan, output):
    check_seal(plan)
    spec = read(plan/"plan.json")
    require(spec["schema"] == "txplane.market-observation.plan.v1" and spec["cases"] == cases(), "extension plan changed")
    require(spec["profile"] in ("quick", "perf") and spec["repetitions"] == (1 if spec["profile"] == "quick" else 7),
            "incomplete independent repetition plan")
    groups, followups, processes = [], {}, set()
    expected = {f"{r:02}-{name}-{probe_name(d)}" for r in range(spec["repetitions"]) for name in spec["cases"] for d in PROBES}
    require({p.name for p in output.iterdir() if p.is_dir()} == expected, "missing/extra attempts")
    from stage_stats import validate_stages, failure_termination, guest_failure_observation
    for r in range(spec["repetitions"]):
        for name, case in spec["cases"].items():
            observed_business = None
            for diagnostic in PROBES:
                path = output/f"{r:02}-{name}-{probe_name(diagnostic)}"
                req = request(spec, name, r, diagnostic)
                exact(read(path/"request.json"), req, "request changed")
                attempt = read(path/"attempt.json")
                require(attempt["exit_code"] == 0 and attempt["outcome"] == "finished", "timeout/incomplete attempt")
                value = read(path/"result.json")
                require(value["process_instance_id"] not in processes, "duplicate process")
                processes.add(value["process_instance_id"])
                growth = validate(req, value, spec["driver_sha256"])
                business = comparable(value)
                if observed_business is not None:
                    exact(business, observed_business, "diagnostic changed business/state/gas/native work")
                observed_business = business
                stages = validate_stages(value) if diagnostic == "stages" else None
                failures = failure_termination(value) if diagnostic == "stages" else None
                guest_failures = [guest_failure_observation(t["receipt"]) for t in value["transactions"][1:]
                    if t["receipt"]["status"] == "Rejected"] if diagnostic is True else None
                if diagnostic is True and case["mode"] in ("early", "late"):
                    require(len(guest_failures) == 1 and guest_failures[0].get("event_write_epoch_discard_ns") is not None,
                            "market panic discard interval was not observed")
                groups.append({"case": name, "repetition": r, "diagnostic": diagnostic is True, "probe": probe_name(diagnostic),
                    "object_growth": growth, "exclusive_stages": stages, "failure_termination": failures,
                    "guest_failure_observation": guest_failures,
                    "service_ns": [t["service_end_ns"]-t["service_start_ns"] for t in value["transactions"][1:]],
                    "resources": value["resource_samples"]})
                if diagnostic is False and case["mode"] in ("control", "early", "late", "oog"):
                    followups[(r, case["mode"])] = groups[-1]["service_ns"][2:]
    differences = [{"repetition": r, "failure": kind, "position": i+1, "mixed_ns": a,
        "control_ns": b, "difference_ns": a-b} for r in range(spec["repetitions"])
        for kind in ("early", "late", "oog") for i, (a,b) in enumerate(zip(followups[(r, kind)], followups[(r, "control")]))]
    return {"schema": "txplane.market-observation.report.v1", "status": "SEMANTICS_VALIDATED",
        "measurement_status": "QUICK_DIAGNOSTIC" if spec["profile"] == "quick" else "RAW_SERVICE_SAMPLES",
        "performance_admission": "NOT_EVALUATED", "groups": groups, "followup_differences": differences,
        "coverage": {"deep_oog_followups": True, "panic_discard_observation": True,
                     "oog_guest_discard": "NOT_APPLICABLE_VM_TERMINAL"},
        "followup_scope": "same business prestate, imports, warmup and four followups; gas balances differ by actual charged costs; difference includes cache/preparation, NOT pure rollback",
        "pending": ["noise and resource admission", "tail sample/stability admission", "multi-worker"]}


def run(plan, output):
    with exclusive():
        for _ in run_attempts(plan, output):
            pass


def run_attempts(plan, output):
    """Yield after each independent process; caller owns the common perf lock."""
    from main import invoke
    check_seal(plan)
    spec = read(plan/"plan.json")
    build = Path(spec["build"])
    protect_output(output, plan, build)
    check_build(build)
    require(sha((build/"build.json").read_bytes()) == spec["build_sha256"], "build changed")
    require(not output.exists() and not output.is_symlink(), "new evidence directory required")
    output.mkdir(parents=True)
    write_new(output/"host.json", topology(spec["cpu"]))
    from t6_experiment import host_environment
    write_new(output/"environment.json", host_environment())
    for r in range(spec["repetitions"]):
        for name in spec["cases"]:
            for diagnostic in PROBES:
                path = output/f"{r:02}-{name}-{probe_name(diagnostic)}"; path.mkdir()
                req = request(spec, name, r, diagnostic)
                write_new(path/"request.json", req)
                argv = ["taskset", "-c", str(spec["cpu"]), str(build/"driver"), "--workload-sequence",
                        str(path/"request.json"), str(path/"result.json")]
                before = snapshot(spec["cpu"])
                code, elapsed, outcome = invoke(argv, execution_environment(), path/"stdout.log", path/"stderr.log", spec["timeout_seconds"])
                write_new(path/"attempt.json", {"exit_code": code, "outcome": outcome, "elapsed_seconds": elapsed,
                    "argv": argv, "before": before, "after": snapshot(spec["cpu"])})
                require(code == 0 and outcome == "finished", "market observation failed; preserve "+str(path))
                validate(req, read(path/"result.json"), spec["driver_sha256"])
                yield path.name
    write_new(output/"report.json", report(plan, output)); seal(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run", "report"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    profile_argument = parser.add_argument("--profile", choices=("quick", "perf"), default=None)
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    if args.command == "prepare": prepare(args.build.resolve(), args.output.resolve(), args.profile)
    elif args.command == "run": run(args.plan.resolve(), args.output.resolve())
    else:
        check_seal(args.output.resolve())
        print(json.dumps(report(args.plan.resolve(), args.output.resolve()), indent=2))
