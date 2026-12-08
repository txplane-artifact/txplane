#!/usr/bin/env python3
"""Business-only consumer checks for OPT-004 batch 2; no timing/perf admission."""
import argparse
from pathlib import Path

from normal_workloads import check_snapshot
from t6_scan import encoded, integer, read, require, sha, write_new


def exact(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


def object_value(object_id, owner, object_type, data, version=0):
    return {"id": object_id, "version": version, "owner": owner, "object_type_id": object_type, "data_hex": data.hex()}


def foundation_state(definition, cell, observed):
    genesis = definition["genesis"]
    from domain_oracle import member_artifacts
    require(definition["version"] == 2, "unsupported Foundation workload")
    owner = {"kind": "Account", "id": genesis["caller"]}
    members = observed["member_artifact_ids"]
    exact(members, member_artifacts(observed["bpa_sha256"], ("root_a", "worker_b")), "Foundation BPA members differ")
    object_type = 0x80000000
    exact(observed["deployed_type_bindings"], [
        dict(name="root_a", artifact_id=members["root_a"], type_bindings=[[genesis["object_type_id"], object_type]], create_set=[object_type]),
        dict(name="worker_b", artifact_id=members["worker_b"], type_bindings=[], create_set=[])
    ], "Foundation deployed type definition or worker write qualification differs")
    # Deployment binds this genesis object to root_a before the first invoke.
    # Its invocation prestate is not the original Account-owned genesis input.
    bound = object_value(genesis["bound_id"], {"kind": "Contract", "id": members["root_a"]},
                         object_type, genesis["bound_state"].encode())
    argument = object_value(genesis["argument_id"], owner, object_type, genesis["argument_state"].encode())
    initial = {"bound": bound, "argument": argument, "created": None}
    exact(observed["objects_before"], initial, "wrong Foundation genesis/owner/version")
    after = dict(initial)
    changed, created, deleted = [], [], []
    rule = cell["state_rule"]
    if rule == "update-v1":
        after["argument"] = {**argument, "version": 1, "data_hex": genesis["updated_state"].encode().hex()}
        changed = [argument["id"]]
    elif rule == "delete":
        after["argument"] = None
        changed = deleted = [argument["id"]]
    elif rule == "create":
        value = observed["objects_after"].get("created")
        require(isinstance(value, dict) and integer(value.get("id"), 1)
                and value["id"] not in (bound["id"], argument["id"]), "missing/colliding created object")
        members = observed["member_artifact_ids"]
        require(integer(members.get("root_a"), 1) and integer(members.get("worker_b"), 1)
                and members["root_a"] != members["worker_b"], "invalid deployed member mapping")
        after["created"] = object_value(value["id"], {"kind": "Contract", "id": members["worker_b"]},
                                        object_type, genesis["created_state"].encode())
        changed = created = [value["id"]]
    else:
        require(rule == "unchanged", "unknown state rule")
    exact(observed["objects_after"], after, "Foundation final object state mismatch")
    exact(observed["object_effects"], {"changed": changed, "created": created, "deleted": deleted},
          "Foundation receipt effects mismatch")


def events(definition, cell, observed):
    actual = observed["events"]
    require(isinstance(actual, list), "events must be a list")
    if cell["workload"] == "foundation":
        expected = [{"event_type": 1, "topics_hex": b"foundation-v1".hex(), "payload_hex": label.encode().hex()}
                    for label in cell["events"]]
        frames = {}
        for label, event in zip(cell["event_path"], actual):
            frame = event.get("frame_id")
            require(integer(frame), "missing event frame identity")
            exact(event.get("emitter_member"), "root_a" if label.startswith("A") else "worker_b", "wrong emitter")
            if label in frames:
                require(frames[label] == frame, "event continuation frame changed")
            else:
                require(frame not in frames.values(), "callback/child frame reused")
                frames[label] = frame
    else:
        if cell["workload"] == "security":
            # Independent reference, not guest output used as its own golden.
            a, b = 0, 1
            for _ in range(definition["argument"]):
                a, b = b, a + b
            text = f'Fibonacci {definition["argument"]} is {a}\n'
        else:
            text = "FunctionKCall merkle verification passed\n"
        expected = [{"event_type": 1, "topics_hex": b"txplane-runtime.println".hex(), "payload_hex": text.encode().hex()}]
    exact([{k: e.get(k) for k in ("event_type", "topics_hex", "payload_hex")} for e in actual], expected,
          "business events missing or different (println is a committed event)")


def verify_observation(selected, cell, observed):
    """One business invocation. This does not verify an entire timed sequence."""
    require(observed.get("backend") == "TxPlaneRv32" and observed.get("execution_path") == "production-deploy",
            "Host/component fixture is not a production invocation")
    exact(observed.get("fallback_count"), 0, "fallback is not admitted")
    exact(observed.get("module"), cell["module"], "wrong module")
    exact(observed.get("function"), cell["function"], "wrong function")
    exact(observed.get("payload_hex"), cell["payload_hex"], "wrong arguments")
    require(observed.get("status") == "Committed" and integer(observed.get("native_instructions"), 1),
            "normal workload did not execute/commit")
    exact(observed.get("returned_hex"), "", "all selected entries return unit, not the service result")
    require(integer(observed.get("gas_consumed")), "missing gas consumption")
    definition = selected["definitions"][cell["workload"]]
    events(definition, cell, observed)
    if cell["workload"] == "foundation":
        exact(observed.get("cross_domain_calls"), cell["cross_domain_calls"], "wrong cross-domain calls")
        exact(observed.get("object_access"), cell["access"], "wrong imported access")
        foundation_state(definition, cell, observed)
    else:
        exact(observed.get("cross_domain_calls"), 0, "unexpected cross-domain call")
        exact(observed.get("object_effects"), {"changed": [], "created": [], "deleted": []}, "unexpected object writes")
        if cell["workload"] == "security":
            security = observed["security"]
            if cell["variant"] == "unbound":
                exact(security, {"active_bindings": 0, "invocations": 0}, "baseline has a hidden security binding")
            else:
                exact(security, {"active_bindings": 1, "invocations": 1, "dispatch": "kernel-typed",
                                 "event": cell["hook"]["event"], "kcall_id": cell["hook"]["kcall_id"],
                                 "config_hex": cell["config_hex"], "decision": "ALLOW"},
                      "hook not actually dispatched/allowed with frozen config")
        else:
            service = definition["service"]
            exact(observed.get("function_service"), {
                "dispatch": "kernel-function", "kcall_id": service["kcall_id"], "module_id": 32, "export_id": 0,
                "request_hex": service["pair_hex"] + sha(bytes.fromhex(service["pair_hex"])), "result_hex": "01",
                "business_sha256_calls": 1, "business_sha256_bytes": 64, "hcall_id": service["hcall_id"]},
                "FUNCTION/Host SHA path or fixed vector mismatch")


def verify(selected, manifest, manifest_hash, report, allow_test=False):
    require(report.get("schema") == "txplane.normal.observations.v1" and type(report.get("test_only")) is bool,
            "wrong observation schema")
    require(not report["test_only"] or allow_test, "synthetic observations are not chain evidence")
    exact(report.get("plan_sha256"), sha(encoded(selected)), "wrong plan")
    exact(report.get("plan_sha256"), manifest["plan_sha256"], "plan differs from snapshot")
    exact(report.get("manifest_sha256"), manifest_hash, "wrong manifest")
    exact(report.get("kernel_sha256"), manifest["files"]["kernel.elf"]["sha256"], "wrong Kernel")
    rows = report["observations"]
    require(isinstance(rows, list) and len(rows) == len(selected["cells"]), "missing/extra business observations")
    seen = set()
    cells = {c["id"]: c for c in selected["cells"]}
    for observed in rows:
        key = observed.get("cell_id")
        require(key in cells and key not in seen, "duplicate/unknown cell")
        seen.add(key)
        cell = cells[key]
        exact(observed.get("bpa_sha256"), manifest["files"][f'artifacts/{cell["workload"]}.bpa']["sha256"], "wrong BPA")
        exact(observed.get("entry_id"), manifest["entries"][key]["entry_id"], "wrong metadata EntryID")
        txar = cell.get("security_txar") if cell["workload"] == "security" else (
            "function/merkle_verify.txar" if cell["workload"] == "function" else None)
        exact(observed.get("module_txar_sha256"), manifest["files"][txar]["sha256"] if txar else None, "wrong module TXAR")
        verify_observation(selected, cell, observed)
    return {"schema": "txplane.normal.validation.v1", "status": "TEST_OBSERVATIONS_MATCH" if report["test_only"] else "BUSINESS_OBSERVATIONS_CONSISTENT",
            "observations": len(rows), "report_sha256": sha(encoded(report)), "science_pass": False,
            "performance_verdict": "NOT_EVALUATED",
            "limitations": ["business-only checks, not a complete timed sequence or Host authenticity proof",
                            "driver integration, activation history and build provenance remain separate obligations"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--allow-test", action="store_true")
    args = parser.parse_args()
    try:
        require(not args.output.resolve().is_relative_to(args.handoff.resolve()), "output must be outside frozen snapshot")
        manifest = check_snapshot(args.handoff)
        result = verify(read(args.handoff / "plan.json"), manifest, sha((args.handoff / "manifest.json").read_bytes()),
                        read(args.report), args.allow_test)
        write_new(args.output, result)
        print(f'{result["status"]}; performance verdict NOT_EVALUATED')
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"normal oracle error: {error}\n")


if __name__ == "__main__":
    main()
