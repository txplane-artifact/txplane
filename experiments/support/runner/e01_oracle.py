"""W-SMOKE v1 independent H0 oracle. No chain/VM imports or commit algorithm."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys


def check(value, message):
    if not value:
        raise ValueError(message)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def events(execution, kind):
    # Saved v1 observations use the original checkpoint spellings.
    saved_name = {"ActiveRevisionPrepared": "Suite5ActiveRevisionPrepared",
                  "ProfileSealPrepared": "Suite5ProfileSealPrepared"}.get(kind)
    return [e for e in execution["vm_events"] + execution["host_events"]
            if e["kind"] == kind or (saved_name is not None and e["kind"] == saved_name)]


def once(execution, kind):
    rows = events(execution, kind)
    check(len(rows) == 1, f"expected exactly one {kind}, got {len(rows)}")
    return rows[0]


def sequence(execution, *kinds):
    values = [once(execution, k)["sequence"] for k in kinds]
    check(values == sorted(set(values)), f"bad phase order: {kinds}")


def meter(execution, expected, *, declared_object_bytes=None, declared_result_bytes=0):
    m, terminal, receipt = execution["meter"], execution["terminal"], execution["receipt"]
    counts = m["instructions"]
    check(len(counts) == 3 and all(type(c) is int and c >= 0 for c in counts) and sum(counts) > 0, "missing instruction evidence")
    cost = sum(c * p for c, p in zip(counts, expected["instruction_prices"]))
    check(len(m["hcalls"]) == len(events(execution, "HcallCharge")), "missing HCALL charge observation")
    rejected = []
    for row, event in zip(m["hcalls"], events(execution, "HcallCharge")):
        call_id, length, capacity, paid = row
        check(type(paid) is bool and min(length, capacity) >= 0, "invalid charge input")
        check([event["call_id"], event["a0"], event["a1"], event["status"]] == [call_id, length, capacity, int(paid)], "HCALL meter/event disagreement")
        # Frozen W-SMOKE uses context/memory/state/effect, never Observe.
        check(call_id != 0x84000003, "unregistered Observe pricing in W-SMOKE")
        price = expected["hcall_family_prices"][str(call_id >> 24)] + (length + 3) // 4 + (capacity + 3) // 4
        if paid:
            cost += price
        else:
            rejected.append((event, price))
    limit = execution["gas_limit"]
    if terminal["class"] == "Completed":
        # Current EffectStage quotes all declared object bodies, events and
        # root result before materializing (ledger_runtime::stage_borrow_bytes).
        # W-SMOKE and the object-payment workload both have an empty root result.
        object_bytes = sum(obj["length"] for stage in execution["effect_stages"] for obj in stage["objects"])
        if declared_object_bytes is not None:
            # A workload-specific independent model may know the pre-filter
            # quote. Untouched UPDATE bodies are charged before filtering.
            check(type(declared_object_bytes) is int and declared_object_bytes >= object_bytes,
                  "declared object quote smaller than published material")
            object_bytes = declared_object_bytes
        check(type(declared_result_bytes) is int and declared_result_bytes >= 0, "invalid independently specified result extent")
        cost += expected["ledger_call_price"] + expected["material_byte_price"] * (object_bytes + declared_result_bytes + sum(len(e["topics"]) + len(e["payload"]) for e in receipt["events"]))
    elif terminal["class"] == "UserError":
        cost += expected["ledger_call_price"] + expected["material_byte_price"] * len(receipt["failure"]["message"])
    if terminal["class"] == "OutOfGas":
        check(terminal["gas_left"] == 0 and cost <= limit, "OOG balance not exhausted")
        if m["instruction_failed"]:
            check(not rejected and m["failed_instruction"] is not None, "invalid instruction OOG evidence")
            word = m["failed_instruction"]
            price = 3 if word & 127 in (3, 35) else 4 if word & 127 == 51 and word >> 25 == 1 else 1
            check(limit - cost < price, "instruction had enough Gas")
        else:
            check(len(rejected) == 1 and limit - cost < rejected[0][1], "HCALL had enough Gas")
            event, _ = rejected[0]
            check(event["output_before"] == event["output_after"] and len(event["output_before"]) == event["a1"], "unpaid HCALL changed output or lacks evidence")
            check(not [e for e in events(execution, "HcallReturned") if e["sequence"] > event["sequence"]], "unpaid HCALL returned from a service")
        cost = limit  # The unpaid operation forfeits the remaining balance.
    else:
        check(not m["instruction_failed"] and not rejected and m["failed_instruction"] is None, "unexpected unpaid operation")
        check(terminal["gas_left"] == limit - cost, "independent meter differs from final VM balance")
    if terminal["class"] in ("Completed", "UserError", "OutOfGas"):
        check(receipt["fee"] == {"gas_object": 90, "gas_used": cost, "amount": cost * expected["fee_price"]}, "fee differs from independent meter")
        check(receipt["gas_consumed"] == cost, "receipt gas differs from independent meter")
        gas = dict(execution["before"]["gas"])
        gas["balance"] -= cost * expected["fee_price"]
        gas["version"] += 1
        check(execution["after"]["gas"] == gas, "gas account delta wrong")
    else:
        check(receipt["fee"] is None and execution["before"]["gas"] == execution["after"]["gas"], "node fault charged user")
    return cost


def reset(execution, expected):
    reclaimed = once(execution, "Reclaimed")
    check(set(reclaimed["reset_counts"]) == set(expected["reset_counters"]), "reset observation incomplete")
    check(all(type(v) is int and v == 0 for v in reclaimed["reset_counts"].values()), "live transaction state after reclaim")
    check(reclaimed["old_views"] and len(set(reclaimed["old_views"])) == len(reclaimed["old_views"]), "missing old view identities")
    check(len(reclaimed["old_views"]) == len(reclaimed["revoked"]) and all(v is True for v in reclaimed["revoked"]), "old view still reachable")
    sequence(execution, "CleanupBegin", "LedgerReclaimFinish", "Reclaimed", "CleanupFinish")
    return reclaimed["sequence"]


def transaction(execution, spec, expected):
    check(execution["scenario"] == spec["scenario"], "wrong trigger")
    check(sha(bytes(execution["transaction_bytes"])) == execution["transaction_sha256"], "transaction bytes/digest mismatch")
    check(execution["terminal"]["class"] == spec["terminal"], f"wrong termination: {execution['terminal']['class']} != {spec['terminal']}")
    reset(execution, expected)
    r = execution["receipt"]
    paid = [h[0] for h in execution["meter"]["hcalls"] if h[3]]
    if "failed_hcall" not in spec:
        once(execution, "LedgerImport")
        check(0x82000001 in paid and 0x81000001 in paid, "import/Memory services not executed")
    check(not r["created_objects"] and not r["deleted_objects"], "unexpected lifecycle effect")
    if spec["terminal"] == "Completed":
        evidence = execution["security_evidence"]
        check(len(evidence) == 1 and len(evidence[0]) == 80, "missing Kernel CHECK evidence")
        words = struct.unpack("<20I", bytes(evidence[0]))
        check(words[:3] == (int.from_bytes(b"SEV1", "little"),1,80) and words[13] == 1 and
              0 < words[9] < words[10] <= words[4] and words[11] == 2, "Kernel CHECK/STAGE ordering or cross-domain evidence absent")
        check(paid.count(0x84000001) == 1 and paid.count(0x80000001) >= 3, "success did not execute CONTEXT/STAGE")
        check(r["status"] == "Committed" and r["failure"] is None, "success not committed")
        obj = dict(execution["before"]["object"])
        obj.update(version=obj["version"] + 1, data=[34] + [0] * 15)
        check(execution["after"]["object"] == obj and r["changed_objects"] == [101], "wrong atomic object update")
        check(len(r["events"]) == 4, "missing/extra event")
        frames = {}
        for event, payload, contract in zip(r["events"], expected["event_payloads"], expected["event_contracts"]):
            wanted = list(payload.encode())
            read_byte = expected["event_read_bytes"].get(payload)
            if read_byte is not None:
                wanted.append(execution["before"]["object"]["data"][0] if read_byte == "ledger-before" else read_byte)
            check(event["payload"] == wanted and event["topics"] == list(expected["event_topics"].encode()) and event["type"] == 1 and event["contract"] == contract, "event/read-before-write semantic/order mismatch")
            frames.setdefault(contract, event["frame"])
            check(event["frame"] == frames[contract], "event frame changed within a call")
        check(len(set(frames.values())) == 2, "cross-domain call missing independent frame")
        sequence(execution, "GrantConverged", "LedgerStage", "CleanupBegin", "CleanupFinish", "ChainCommitBegin", "ChainCommitFinish")
        check(not events(execution, "LedgerAbort") and not execution["failure_materials"], "success used ABORT")
        stages = execution["effect_stages"]
        check(len(stages) == 1 and stages[0]["events"] == r["events"], "staged events differ from receipt")
        objects = stages[0]["objects"]
        check(len(objects) == 1, "missing/extra object material")
        m = objects[0]
        check(m["operation"] == "Update" and m["data"] == obj["data"] and m["length"] == 16 and m["type"] == obj["type"] and m["ownership"] == "None", "staged object incorrect")
        check(m["write_epochs"] and {w["frame"] for w in m["write_epochs"]} == {frames[0]}, "write escaped the defining root frame")
        check(len(execution["authority"]) == 1, "missing final authority snapshot")
        check(execution["authority"][0]["frame_rows"] == [
            dict(id=frames[0], parent=2**32-1, contract=0, entry=0, state=1),
            dict(id=frames[1], parent=frames[0], contract=1, entry=0, state=1)],
            "registered writer/read-only child frame history differs")
    else:
        check(r["status"].startswith("Rejected(") and not r["events"] and not r["changed_objects"], "failed transaction published business effects")
        check(execution["after"]["object"] == execution["before"]["object"], "failed transaction changed object")
        check(not events(execution, "LedgerStage") and not execution["effect_stages"], "failure entered STAGE")
        if spec["terminal"] == "UserError":
            check(paid.count(0x84000002) == 1 and 0x84000001 not in paid, "user failure did not execute ABORT")
            sequence(execution, "LedgerAbort", "CleanupBegin", "CleanupFinish")
            check(not events(execution, "ChainCommitBegin"), "user failure attempted business commit")
            f = r["failure"]
            check(f and [f["kind"], f["code"], f["contract"], f["message"]] == [spec["failure_kind"], spec["code"], spec["contract"], list(spec["message"].encode())], "wrong FailureMaterial")
            check(len(execution["failure_materials"]) == 1, "missing raw FailureMaterial")
            raw = execution["failure_materials"][0]
            check(len(raw) == 32, "wrong FailureMaterial size")
            fields = struct.unpack("<8I", bytes(raw))
            check(list(fields[:4]) == [f["kind"], f["code"], f["frame"], f["contract"]] and fields[6] == len(f["message"]) and fields[7] == 0, "failure wire/source/length/reserved mismatch")
            if f["kind"] == 2:
                check(fields[4:7] == (0,0,0), "trap message fields not zero")
            check(f["frame"] == spec["contract"], "failure attributed to wrong source frame")
        else:
            check(0x84000001 not in paid and 0x84000002 not in paid, "fault/OOG entered effect service")
            check(not execution["failure_materials"] and r["failure"] is None and not events(execution, "LedgerAbort"), "fault/OOG manufactured failure material")
    if "trap" in spec:
        bad = [t for t in execution["traps"] if t["cause"] != 1]
        check(len(bad) == 1 and bad[0]["cause"] == spec["trap"], "wrong or missing TrapRecord")
        check(len(bad[0]["gpr"]) == 32 and bad[0]["gpr"][0] == 0, "malformed trap registers")
    if "kernel_status" in spec:
        check(f"a0=0x{spec['kernel_status']:08X}" in execution["terminal"]["detail"], "wrong Kernel fail-stop mapping")
    if "hcall_status" in spec:
        replies = [e for e in events(execution, "HcallReturned") if e["status"] != 0]
        check(len(replies) == 1 and replies[0]["call_id"] == 0x81000001 and replies[0]["status"] == replies[0]["a0"] == spec["hcall_status"], "logical resource status lost at HCALL boundary")
    if "failed_hcall" in spec:
        failed = [e for e in events(execution, "HcallCharge") if e["status"] == 0]
        check(len(failed) == 1 and failed[0]["call_id"] == spec["failed_hcall"] and not events(execution, "LedgerImport"), "OOG executed unpaid import")
    return meter(execution, expected)


def canonical(execution):
    # Host timings, physical addresses, slots, cache counters and diagnostic
    # strings are not transaction semantics. Preserve frame relationships.
    r = execution["receipt"]
    frame_ids = {}
    def frame(value):
        return frame_ids.setdefault(value, len(frame_ids))
    ev = [dict(e, frame=frame(e["frame"])) for e in r["events"]]
    failure = dict(r["failure"], frame=frame(r["failure"]["frame"])) if r["failure"] else None
    return {"before":execution["before"], "after":execution["after"], "terminal":execution["terminal"]["class"],
            "status":r["status"],"events":ev,"failure":failure,"fee":r["fee"],
            "changed":r["changed_objects"],"created":r["created_objects"],"deleted":r["deleted_objects"]}


def verify_result(result, expected):
    check(result["schema_version"] == 1 and result["run_kind"] == "production-real" and result["fixture_kind"] == "production-deploy", "not a real deployment")
    specs = expected["cases"][result["case_id"]]
    rows = result["variants"]
    check(len(rows) == len(specs) and {r["variant"] for r in rows} == set(specs), "missing/duplicate/extra variant")
    semantics = {}
    profile_digests = set()
    for row in rows:
        spec = specs[row["variant"]]
        proof = row["deployment"]
        check(proof["suite_id"] == expected["suite_id"] and proof["receipt"]["status"] == "Committed" and proof["entry_metadata_derived"] is True and len(proof["dependencies"]) == 1, "deployment proof missing")
        check(proof["input_type_binding"] == expected["input_type_binding"], "deployment type binding differs")
        check(proof["memory_backend"] in ("SoftwareMmu", "HostMmu") and proof["backend_fallback"] is False,
              "missing actual backend identity")
        x = row["execution"]
        active = once(x, "ActiveRevisionPrepared")["digest"]
        seal = once(x, "ProfileSealPrepared")["digest"]
        check(len(active) == len(seal) == 32, "missing actual Profile digest")
        profile_digests.add((bytes(active), bytes(seal)))
        check(x["before"] == {"object":expected["object"],"gas":expected["gas"]}, "front state differs from frozen input")
        fault = events(x, "FaultInjected")
        if "fault" in spec:
            check(row["fault_hits"] == 1 and len(fault) == 1 and fault[0]["fault"] == spec["fault"] and fault[0]["owner"] == 1, "fault missed/repeated/wrong target")
        else:
            check(row["fault_hits"] is None and not fault, "unexpected controlled fault")
        transaction(x, spec, expected)
        follow, cold = row["followup"], row["fresh_engine"]
        check(follow["before"] == cold["before"] == x["after"], "reset follow-up did not use post-state")
        check(len(events(follow, "EngineReused")) == 1 and not events(cold, "EngineReused"), "not a reused-engine/fresh-engine comparison")
        for y in (follow, cold):
            check(not events(y, "FaultInjected"), "fault leaked into next transaction")
            transaction(y, {"scenario":0,"terminal":"Completed"}, expected)
        check(canonical(follow) == canonical(cold), "next transaction differs from fresh engine")
        if "failed_hcall" in spec:
            transaction(row["calibration"], {"scenario":0,"terminal":"Completed"}, expected)
            charge = next(e for e in events(row["calibration"], "HcallCharge") if e["call_id"] == spec["failed_hcall"])
            cost = expected["hcall_family_prices"][str(spec["failed_hcall"] >> 24)] + (charge["a0"] + 3) // 4 + (charge["a1"] + 3) // 4
            check(x["gas_limit"] == expected["gas_limit"] - charge["gas_remaining"] + cost - 1, "unregistered HCALL OOG budget")
        else:
            check(x["gas_limit"] == expected["gas_limit"], "unregistered Gas budget")
        semantics[row["variant"]] = {"execution":canonical(x), "next":canonical(follow)}
    check(len(profile_digests) == 1, "variants used different execution profiles")
    return sha(json.dumps(semantics, sort_keys=True, separators=(",", ":")).encode())


def verify_sample(run, sample, expected):
    config = json.loads((run / "config/effective.json").read_text())
    binding = config["e01"]
    result_path = sample / "result.json"
    result = json.loads(result_path.read_text())
    check(result["case_id"] == config["case"]["id"], "wrong sample case identity")
    check(result["seed"] == int(os.environ["TXPLANE_SEED"]) and result["iteration"] == int(os.environ["TXPLANE_ITERATION"]), "wrong repetition identity")
    artifact_root = Path(binding["artifacts"])
    manifest_bytes = (artifact_root / "manifest.json").read_bytes()
    check(sha(manifest_bytes) == binding["artifact_manifest_sha256"], "artifact manifest mismatch")
    manifest = json.loads(manifest_bytes)
    check(manifest["suite_id"] == 7 and manifest["fallback"] == 0, "nonstable/fallback artifact")
    for name in ("e01_oracle.py", "e01_adapter.py", "e01_reset.py"):
        relative = "experiments/support/runner/" + name
        check(sha((run / "config/inputs" / relative).read_bytes()) == manifest["source_files"][relative], "oracle/adapter not from frozen build source")
    if result["case_id"] == "E01-RESET":
        check(result["batch_id"] == binding["batch_id"], "RESET cross-batch mix")
        refs = result["references"]
        check(len(refs) == len(expected["cases"]) and {ref["case_id"] for ref in refs} == set(expected["cases"]), "RESET missing/duplicate terminal case")
        digests = {}
        for ref in refs:
            check(binding["runs"][ref["case_id"]] == ref["run_id"], "wrong RESET run reference")
            parent = (run.parent / ref["run_id"]).resolve()
            child = (parent / "raw" / ref["sample"]).resolve()
            check(parent.parent == run.parent.resolve() and child.parent == parent / "raw", "unsafe RESET reference")
            other = json.loads((parent / "config/effective.json").read_text())
            check(other["e01"] == binding and other["profile"] == config["profile"], "cross-batch/profile RESET source")
            files = json.loads((parent / "checksums.json").read_text())["files"]
            for relative, checksum in files.items():
                p = (parent / relative).resolve()
                check(p.is_relative_to(parent) and sha(p.read_bytes()) == checksum, "RESET source integrity failed")
            check(sha((child / "result.json").read_bytes()) == ref["result_sha256"], "RESET result changed")
            digests[ref["case_id"]] = verify_sample(parent, child, expected)
        return sha(json.dumps(digests, sort_keys=True).encode())
    provenance = json.loads((sample / "provenance.json").read_text())
    check(provenance["batch_id"] == binding["batch_id"] and provenance["artifact_manifest_sha256"] == binding["artifact_manifest_sha256"] and provenance["returncode"] == 0, "execution/artifact provenance mismatch")
    check(provenance["result_sha256"] == sha(result_path.read_bytes()), "raw result changed")
    for row in result["variants"]:
        check(row["deployment"]["kernel_sha256"] == manifest["artifacts"]["kernel.elf"] and row["deployment"]["bpa_sha256"] == manifest["artifacts"]["smoke.bpa"], "wrong deployed artifact")
    return verify_result(result, expected)


def main():
    try:
        sample = Path(os.environ["TXPLANE_SAMPLE_DIR"])
        inputs = Path(os.environ["TXPLANE_INPUT_DIR"])
        result = json.loads((sample / "result.json").read_text())
        expected = json.loads((inputs / "experiments/e01-functional/expected/w-smoke-v1.json").read_text())
        digest = verify_sample(Path(os.environ["TXPLANE_RUN_DIR"]), sample, expected)
        print(json.dumps({"schema_version":1,"status":"pass","semantic_sha256":digest,"reason":"real H0 path and per-terminal reset verified; gate_only"}))
        return 0
    except ValueError as error:
        print(json.dumps({"schema_version":1,"status":"semantic-fail","reason":str(error)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
