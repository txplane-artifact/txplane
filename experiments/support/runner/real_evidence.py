"""Independent evidence checks. Never import the chain commit algorithm."""
import hashlib
import json
import os
from pathlib import Path
import struct

CONTRACT = "design-20260921"
RESET_FIELDS = set("contract_domains dirty_pages global_mappings object_handles object_watches pc private_owners private_state profile registers resident_nonzero_bytes slot_backings spans staging termination translation_cache views write_permit".split())
FAULTS = {"illegal":"UserInstructionCorrupted", "logical-resource":"MemoryServiceExhausted",
          "kernel":"KernelContextMalformed", "host":"MemoryBeforePublish",
          "host-resource":"HostResponseAllocation"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def file_digest(path):
    # Keep the documented Python 3.10 baseline; hashlib.file_digest needs 3.11.
    with Path(path).open("rb") as stream:
        return stream_digest(stream)


def stream_digest(stream):
    result = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        result.update(chunk)
    return result.hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def effect_checkpoints(symbols):
    """Resolve CHECK witnesses from the hash-verified, same-build ELF symbols."""
    result = []
    for tag, name in ((106, "minikernel::hook::dispatch_tx_effect_seal"),
                      (107, "minikernel::grant::stamp_authority_to_metadata_page")):
        rows = [row.split() for row in symbols.splitlines() if row.endswith(name)]
        require(len(rows) == 1 and len(rows[0]) == 4, "missing unique CHECK checkpoint: " + name)
        address, size = int(rows[0][0], 16), int(rows[0][1], 16)
        require(0 <= address <= 0xffffffff and 0 < size <= 0xffffffff - address,
                "invalid CHECK checkpoint symbol: " + name)
        result.append(dict(tag=tag, symbol=name, address=address, size=size))
    return result


def bind_effect_checkpoints(row, expected):
    require(row["deployment"].get("checkpoints") == expected, "CHECK checkpoint source identity changed")
    addresses = {entry["tag"]:entry["address"] for entry in expected}
    for name in ("execution", "followup", "cold", "calibration"):
        execution = row.get(name)
        if execution is None:
            continue
        for event in execution["observations"]["vm"]:
            if event["kind"] == "KernelCheckpoint" and event["call"] in addresses:
                require(event["pc"] == addresses[event["call"]] and event["mode"] == "Kernel"
                        and event["transaction"] == execution["receipt"]["transaction"],
                        "CHECK checkpoint differs from frozen Kernel symbol/transaction")


def profile_path(reference, binding, profile_root=None):
    """Resolve new E01 references against the containing profile, even after a move."""
    path = Path(reference)
    if "path_base" not in binding:
        return path  # Old manifests and direct callers use their original path semantics.
    require(binding["path_base"] == "profile" and path.parts and not path.is_absolute()
            and ".." not in path.parts, "invalid profile-relative E01 reference")
    if profile_root is None:
        profile_root = Path(os.environ["TXPLANE_RUN_DIR"]).parent
    root = Path(profile_root).resolve()
    resolved = (root / path).resolve()
    require(resolved.is_relative_to(root), "E01 reference escapes the profile")
    return resolved


def check_artifacts(config, profile_root=None):
    real = config["real"]
    artifacts = profile_path(real["artifacts"], real, profile_root)
    require(file_digest(artifacts / "manifest.json") == real["artifact_manifest_sha256"], "artifact manifest changed")
    manifest = read(artifacts / "manifest.json")
    require(manifest["contract"] == CONTRACT and manifest["suite_id"] == 7, "wrong artifact contract/Suite")
    require({"driver", "kernel.elf", "workload.bpa", "kernel-symbols.txt", "toolchains.json"} <= manifest["artifacts"].keys(), "incomplete artifact inventory")
    for name, checksum in manifest["artifacts"].items():
        path = (artifacts / name).resolve()
        require(path.is_relative_to(artifacts.resolve()), "artifact path escaped")
        require(file_digest(path) == checksum, f"artifact changed: {name}")
    for name, checksum in manifest["design"]["documents"].items():
        require(file_digest(artifacts / "design" / name) == checksum, f"frozen design changed: {name}")
    require(read(artifacts / "design/source.json") == manifest["design"], "design source lock changed")
    require(manifest["build_logs"], "missing build logs")
    for name, checksum in manifest["build_logs"].items():
        require(Path(name).name == name and file_digest(artifacts / name) == checksum, "build log changed")
    origin = manifest.get("build_reused_from")
    if origin:
        path = Path(origin["path"])
        require(file_digest(path) == origin["sha256"], "cached build provenance changed")
        old = read(path)
        require(old["compilation_inputs"] == manifest["compilation_inputs"], "cached build input mismatch")
        for name in ("driver", "kernel.elf", "workload.bpa", "kernel-symbols.txt"):
            require(old["artifacts"][name] == manifest["artifacts"][name], "cached artifact substitution")
    if manifest.get("schema_version") in (2, 3):
        from build_storage import cache_key, tool_identity, verify_provenance
        from real_build import compilation_inputs, legacy_compilation_inputs
        from compile_policy import included, verify_origin
        require(os.access(artifacts / "driver", os.X_OK), "E01 driver is not executable")
        source = verify_provenance(artifacts)
        require(source["files"] == manifest["source_files"] and source["base_commit"] == manifest["source_commit"], "source provenance mismatch")
        origin = manifest["build_origin"]
        require(origin["path"] == "build-origin.json" and file_digest(artifacts / origin["path"]) == origin["sha256"], "local build origin changed")
        old = read(artifacts / origin["path"])
        verify_origin(artifacts, old, origin_directory=artifacts/'origin-logs')
        expected = (compilation_inputs(source["files"], included=included(manifest))
                    if 'compiler_input_policy' in manifest else legacy_compilation_inputs(source["files"]))
        require(old["inputs"] == expected, "compiled inputs differ from source provenance")
        require(old["inputs"] == manifest["compilation_inputs"] and old["commands"] == manifest["commands"]
                and old["recipe"] == manifest["recipe"] and old["options"] == manifest["options"], "cached build identity mismatch")
        require(old["tools"] == tool_identity(read(artifacts / "toolchains.json")), "cached build toolchain mismatch")
        require(old.get("layout") == {name:source["layout"][name] for name in old["inputs"]}, "compiled source mode/link identity differs")
        require(old["key"] == manifest["cache_key"] == cache_key(old["recipe"], old["inputs"], old["tools"], old["options"], old["layout"]), "cached build key mismatch")
        for name in ("driver", "kernel.elf", "workload.bpa", "kernel-symbols.txt"):
            require(old["files"][name] == manifest["artifacts"][name], "cached artifact substitution")
        for name, checksum in old["files"].items():
            if name.startswith("build-"):
                require(Path(name).name == name and file_digest(artifacts / "origin-logs" / name) == checksum, "original build log changed")
    if manifest.get("schema_version") == 3 or "protocol_adapter" in manifest:
        from r01_protocol import identity as protocol_identity
        adapter = manifest.get("protocol_adapter", {})
        require(adapter == protocol_identity(manifest["options"], adapter.get("adapter_version")),
                "R01 protocol adapter differs from frozen compiler configuration")
        workload_source = "experiments/workloads/w-transaction-v2/guest.rs"
        require(manifest.get("workload") == {"id":"W-SMOKE/2", "source":workload_source,
                    "source_sha256":manifest["source_files"].get(workload_source),
                    "artifact_sha256":manifest["artifacts"]["workload.bpa"]}
                and workload_source in manifest["compilation_inputs"], "R01 W-SMOKE/2 provenance missing")
    return artifacts, manifest


def load_sample():
    config = read(Path(os.environ["TXPLANE_RUN_DIR"]) / "config/effective.json")
    require(config["experiment_id"] == "E01", "E01-only sample reader")
    directory = "e01-functional"
    plan_path = Path(os.environ["TXPLANE_INPUT_DIR"]) / "experiments" / directory / "config/plan.json"
    plan = read(plan_path)
    raw = read(Path(os.environ["TXPLANE_SAMPLE_DIR"]) / "result.json")
    artifacts, manifest = check_artifacts(config)
    from r01_protocol import validate_watches
    require(manifest.get("schema_version") == 3 and manifest.get("protocol_adapter")
            and plan.get("workload") == "W-SMOKE/2", "R01 requires fresh W-SMOKE/2 protocol evidence")
    samples = raw.get("dependencies", []) if raw.get("case_id") == "E01-RESET" else [raw]
    checkpoints = effect_checkpoints((artifacts / "kernel-symbols.txt").read_text())
    for sample in samples:
        for row in sample.get("runs", []):
            validate_watches(row["deployment"].get("watches"), manifest["protocol_adapter"])
            bind_effect_checkpoints(row, checkpoints)
    require(raw["contract"] == plan["contract"] == CONTRACT and raw["suite_id"] == 7, "wrong experiment contract")
    require(raw["plan_sha256"] == file_digest(plan_path), "plan changed")
    require(raw["kernel_sha256"] == manifest["artifacts"]["kernel.elf"] and raw["bpa_sha256"] == manifest["artifacts"]["workload.bpa"], "wrong executed artifacts")
    require(raw["seed"] == int(os.environ["TXPLANE_SEED"]) and raw["iteration"] == int(os.environ["TXPLANE_ITERATION"]), "sample identity changed")
    require(raw["case_id"] == config["case"]["id"], "case changed")
    return config, plan, raw


def inventory(plan, raw):
    variants = [v for v in plan["variants"] if v["case"] == raw["case_id"]]
    require(variants and len({v["id"] for v in variants}) == len(variants), "empty or duplicate inventory")
    require([r["variant"] for r in raw["runs"]] == variants, "missing, reordered or changed variant")
    for row in raw["runs"]:
        proof, execution = row["deployment"], row["execution"]
        require(proof["receipt"]["status"] == "Committed" and proof["suite_id"] == 7, "no production deployment")
        require(proof["bpa_sha256"] == raw["bpa_sha256"] and proof["kernel_sha256"] == raw["kernel_sha256"], "deployment provenance mismatch")
        require(hashlib.sha256(bytes(execution["input"])).hexdigest() == execution["input_sha256"], "transaction checksum mismatch")
        if row["variant"]["fault"] != "none":
            hits = [e for e in execution["observations"]["vm"] if e["kind"] == "FaultInjected"]
            require(row["fault_hits"] == 1 and len(hits) == 1, "fault was not hit exactly once")
            require(hits[0]["fault"] == FAULTS[row["variant"]["fault"]] and hits[0]["owner"] == 1, "wrong injected fault or target")
        else:
            require(row["fault_hits"] is None and not any(e["kind"] == "FaultInjected" for e in execution["observations"]["vm"]),
                    "unregistered fault injection")
    return raw["runs"]


def dependencies(raw, expected):
    children = raw["dependencies"]
    require(len(children) == len(expected) and {c["case_id"] for c in children} == set(expected), "missing/duplicate dependency case")
    sources = raw["sources"]
    require(len(sources) == len(children) and [s["case"] for s in sources] == [c["case_id"] for c in children], "dependency source mismatch")
    for child, source in zip(children, sources):
        for key in ("contract", "suite_id", "kernel_sha256", "bpa_sha256", "plan_sha256", "seed", "iteration"):
            require(child[key] == raw[key], f"cross-batch dependency {key}")
        path = profile_path(source["result"], raw)
        require(file_digest(path) == source["sha256"] and read(path) == child, "embedded dependency changed")
    return children


def execution_controls(execution):
    inp = execution["observations"]["input"]
    require(inp and inp["suite"] == 7, "missing stable input controls")
    keys = ("suite", "profile_sha256", "config_sha256", "environment", "entry_metadata", "root_entry", "objects")
    require(all(k in inp for k in keys), "missing profile/ABI/prestate controls")
    return {**{k:inp[k] for k in keys}, "before":execution["before"]}


def objects(state):
    result = {row["id"]: row["value"] for row in state["objects"]}
    require(len(result) == len(state["objects"]), "duplicate object in state")
    return result


def terminal(execution):
    terms = execution["observations"]["termination"]
    require(len(terms) == 1 and terms[0]["transaction"] == execution["receipt"]["transaction"], "missing/duplicate termination")
    return terms[0]["class"]


def no_business_commit(execution):
    before, after, receipt = execution["before"], execution["after"], execution["receipt"]
    require(before["objects"] == after["objects"] and before["bindings"] == after["bindings"], "partial business state committed")
    require(not any(receipt[k] for k in ("changed", "created", "deleted", "events")), "partial effects/events in failure receipt")
    require(not execution["observations"]["effects"], "failure published staged effects")


def meter_cost(execution, *, completed_events=None, result_length=4, stage_objects=None):
    """Price the VM independently of whether the later ledger commit succeeds.

    A rejected atomic commit has no receipt events. Its caller must supply the
    independently checked, observed stage events, never fabricated receipt rows.
    """
    obs, receipt = execution["observations"], execution["receipt"]
    require(len(obs["meters"]) == 1, "missing instruction/HCALL meter")
    m = obs["meters"][0]
    require(m["transaction"] == receipt["transaction"], "meter belongs to another transaction")
    require(len(m["instructions"]) == 3 and all(type(n) is int and n >= 0 for n in m["instructions"]), "unknown instruction classes")
    calculated = sum(n * p for n, p in zip(m["instructions"], (1, 3, 4)))
    calls = [e for e in obs["vm"] if e["kind"] == "HcallCharge"]
    require([[e["call"], e["a0"], e["a1"], bool(e["status"])] for e in calls] == m["hcalls"], "HCALL meter/trace disagreement")
    for e in calls:
        if e["call"] == 0x84000003:
            require(e["a0"] % 4 == 0, "EFFECT_OBSERVE input is not a u32 ObjectID array")
            objects=e["a0"]//4
            cost=64 + objects*8 + ((objects+7)//8)*4
        else:
            base = {0x80: 64, 0x81: 128, 0x82: 256, 0x83: 512, 0x84: 256}.get(e["call"] >> 24)
            require(base is not None, "unregistered HCALL price")
            cost = base + (e["a0"] + 3) // 4 + (e["a1"] + 3) // 4
        require(e["status"] in (0, 1) and (e["gas_left"] >= cost) == bool(e["status"]), "incorrect precharge boundary")
        if e["status"]:
            calculated += cost
        else:
            require(e["before"] == e["output"], "OOG changed service output")
    cls = terminal(execution)
    stage = [e for e in calls if e["call"] == 0x84000001]
    abort = [e for e in calls if e["call"] == 0x84000002]
    if cls == "Completed":
        require(len(stage) == 1 and stage[0]["status"] == 1 and not abort, "success bypassed unique STAGE")
        events = receipt["events"] if completed_events is None else completed_events
        require(type(result_length) is int and result_length >= 0, "invalid returned material size")
        stages = obs["effects"]
        require(len(stages) == 1, "completed transaction has no unique staged effect")
        materials = stages[0]["objects"]
        require(all(type(m["length"]) is int and m["length"] >= 0
                    and len(m["data"]) == m["length"] for m in materials),
                "staged object copy length differs from actual material")
        # STAGE quotes every selected root object before the write bitmap
        # filters untouched UPDATEs. The trusted input table and VM bitmap
        # expose that full borrow set independently of the receipt effects.
        declared = obs["input"]["objects"]
        writes = [e for e in obs["vm"] if e["kind"] == "EffectStageWrites"]
        if stage_objects is not None:
            # E02 supplies this finite declaration from its reviewed operation
            # model before looking at VM results. It includes unfiltered UPDATE,
            # ownership-only UPDATE, CREATE and DELETE descriptors; the receipt
            # cannot be used as its own expected material quote.
            require(isinstance(stage_objects, list) and
                    [r["id"] for r in stage_objects] == sorted({r["id"] for r in stage_objects}),
                    "invalid declared stage object inventory")
            require(all(type(r["length"]) is int and r["length"] >= 0 and
                        r["operation"] in ("Create", "Update", "Delete") and
                        type(r["ownership"]) is bool for r in stage_objects),
                    "invalid declared stage object descriptor")
            require(all((r["id"] >= len(declared) if r["operation"] == "Create" else
                         0 <= r["id"] < len(declared)) and
                        (r["length"] == 0 if r["operation"] == "Delete" else True)
                        for r in stage_objects), "declared stage object identity/length differs")
            candidates = [r["id"] for r in stage_objects
                          if r["operation"] == "Update" and not r["ownership"] and
                          r["length"] == declared[r["id"]]["length"]]
            if candidates:
                require(len(writes) == 1 and writes[0]["ids"] == candidates and
                        len(writes[0]["bits"]) == len(candidates) and
                        all(type(bit) is bool for bit in writes[0]["bits"]),
                        "completed STAGE lacks the declared object bitmap")
                untouched = {i for i, dirty in zip(candidates, writes[0]["bits"]) if not dirty}
            else:
                require(not writes, "unexpected STAGE object bitmap")
                untouched = set()
            expected = [r for r in stage_objects if r["id"] not in untouched]
            actual = [dict(id=r["id"], operation=r["operation"], length=r["length"],
                           ownership=r["ownership"] is not None) for r in materials]
            require(actual == expected, "staged object set differs from independent declaration")
            object_bytes = sum(r["length"] for r in stage_objects)
        else:
            if declared:
                require(len(writes) == 1 and writes[0]["ids"]
                        and writes[0]["ids"] == sorted(set(writes[0]["ids"]))
                        and all(type(i) is int and 0 <= i < len(declared) for i in writes[0]["ids"])
                        and len(writes[0]["bits"]) == len(writes[0]["ids"]),
                        "completed STAGE lacks the full declared object bitmap")
                watched_ids, written_bits = writes[0]["ids"], writes[0]["bits"]
            else:
                # No UPDATE candidates means the production resolver is never
                # called. Require the absent bitmap and actual empty materials;
                # do not let this case excuse a missing non-empty object proof.
                require(not writes and not materials, "zero-object STAGE has object evidence")
                watched_ids, written_bits = [], []
            require([m["id"] for m in materials] ==
                    [i for i, dirty in zip(watched_ids, written_bits) if dirty],
                    "staged object set differs from the measured write bitmap")
            require(all(m["length"] == declared[m["id"]]["length"] for m in materials),
                    "staged material length differs from declared borrow")
            object_bytes = sum(declared[i]["length"] for i in watched_ids)
        require(all(type(row["length"]) is int and row["length"] >= 0
                    and row["length"] == len(execution["before"]["objects"][i]["value"]["bytes"])
                    and row["id"] == execution["before"]["objects"][i]["id"]
                    for i, row in enumerate(declared)),
                "declared object copy length differs from frozen prestate")
        calculated += (1 + result_length + object_bytes
                       + sum(len(e["topics"]) + len(e["payload"]) for e in events))
    elif cls == "UserError":
        require(len(abort) == 1 and abort[0]["status"] == 1 and not stage, "user failure bypassed unique ABORT")
        require(receipt["failure"] is not None, "UserError missing failure")
        calculated += 1 + len(receipt["failure"]["message"])
    spent = execution["limit"] - obs["termination"][0]["gas_left"]
    if cls == "OutOfGas":
        require(spent == execution["limit"], "OOG did not clear gas")
        require(m["instruction_failed"] or any(not c[3] for c in m["hcalls"]), "OOG has no failed charge")
    else:
        require(calculated == spent, f"independent Gas mismatch: {calculated} != {spent}")
    return {"instruction_cost": sum(n * p for n, p in zip(m["instructions"], (1, 3, 4))), "priced_gas": calculated, "actual_gas": spent}


def meter(execution, *, stage_objects=None):
    """Validate VM prices and ordinary terminal-dependent ledger settlement."""
    priced = meter_cost(execution, stage_objects=stage_objects)
    cls, receipt, spent = terminal(execution), execution["receipt"], priced["actual_gas"]
    if cls in ("Completed", "UserError", "OutOfGas"):
        expected_status = {"Completed":"Committed", "OutOfGas":"Rejected(ResourceExhausted)"}
        if cls == "UserError":
            # Stable V1 maps panic/semantic failures to InvalidEffect, but
            # architectural USER traps to VmExecutionFailed (still metered).
            kind = receipt["failure"]["kind"]
            require(kind in (1, 2, 3), "unknown USER failure kind")
            expected_status[cls] = "Rejected(VmExecutionFailed)" if kind == 2 else "Rejected(InvalidEffect)"
        require(receipt["status"] == expected_status[cls], "terminal/receipt status mismatch")
        require(receipt["gas"] == spent, "business receipt lost actual Gas")
        require(receipt["fee"] == {"object": 90, "gas": spent, "amount": spent}, "independent fee mismatch")
        before = execution["before"]["gas"]
        require(execution["after"]["gas"] == {**before,"balance":before["balance"]-spent,
                                              "version":before["version"]+1}, "fee object identity/owner/state changed")
    else:
        require(receipt["status"] == "Rejected(VmExecutionFailed)" and receipt["gas"] == 0, "trusted fault became a business receipt")
        require(receipt["fee"] is None and execution["before"]["gas"] == execution["after"]["gas"], "trusted fault settled business fee")
    return priced


def cleanup(execution):
    obs = execution["observations"]
    events = [e for e in obs["vm"] if e["kind"] == "Reclaimed"]
    require(len(events) == 1, "missing real engine reclaim")
    reclaimed = events[0]
    require(set(reclaimed["reset"]) == RESET_FIELDS and not any(reclaimed["reset"].values()), "live private state after reset")
    require(len(reclaimed["ids"]) == len(reclaimed["bits"]) and all(reclaimed["bits"]), "old views still reachable")
    kinds = [e["kind"] for e in obs["host"]]
    require(kinds.count("CleanupBegin") == kinds.count("CleanupFinish") == 1 and kinds.index("CleanupBegin") < kinds.index("CleanupFinish"), "cleanup ownership/order missing")
    return {"counters": reclaimed["reset"], "invalidated_views": len(reclaimed["ids"])}


def failure(execution, code=None):
    materials = execution["observations"]["failure_materials"]
    require(len(materials) == 1, "missing fixed failure material")
    b = bytes(materials[0])
    require(len(b) == 32, "failure material size")
    words = struct.unpack_from("<8I", b)
    require(words[7] == 0, "failure reserved padding")
    r = execution["receipt"]["failure"]
    require([r["kind"], r["code"], r["frame"], r["contract"]] == list(words[:4]), "failure material/receipt mismatch")
    require(len(r["message"]) == words[6], "failure message length mismatch")
    require((words[6] > 0 and words[4] > 0 and words[5] > 0) or words[4:7] == (0, 0, 0), "failure message triple")
    require(r["code"] != 999, "forbidden operation executed")
    if code is not None:
        require(r["code"] == code and bytes(r["message"]) == b"experiment-v2", "wrong panic provenance")
    return r


def canonical(execution):
    """Only logical IDs are renamed. Ownership, versions, effects, errors, Gas stay."""
    inp = execution["observations"]["input"]
    contracts = {c["artifact"]: f"contract-{i}" for i, c in enumerate(inp["contracts"])} if inp else {}
    def owner(value):
        if value and value.startswith("contract:"):
            return contracts.get(int(value.split(":")[1]), value)
        return value
    def state(s):
        return {"objects": [{"id": "input" if r["id"] == 101 else f"created-{i}", "value": None if r["value"] is None else {**r["value"], "owner": owner(r["value"]["owner"])}} for i, r in enumerate(s["objects"])],
                "bindings": [[contracts.get(c, c), k, "input" if o == 101 else o] for c, k, o in s["bindings"]], "gas": s["gas"]}
    r = execution["receipt"]
    effects = []
    for stage in execution["observations"]["effects"]:
        require(stage["trace_level"] == 1, "this oracle is frozen to EFFECT")
        # Same-layout replay compares the full observed write provenance too.
        # Equality is a determinism check, not proof of arbitrary lineage validity.
        effects.append(stage)
    return {"before": state(execution["before"]), "after": state(execution["after"]),
            "status": r["status"], "failure": r["failure"], "gas": r["gas"], "fee": r["fee"],
            "events": r["events"], "effects": effects, "returned": returned(execution)}


def returned(execution):
    prefix = "txplane-suite4-result-v1;returned="
    values = [line[len(prefix):] for line in execution["receipt"]["trace"] if line.startswith(prefix)]
    if execution["receipt"]["status"] != "Committed":
        require(len(values) <= 1 and all(v == "-" for v in values), "failure retained a successful root result")
        return None
    require(len(values) == 1, "missing/duplicate real root result observation")
    return [] if values[0] == "-" else list(bytes.fromhex(values[0]))


def differences(a, b, path=""):
    if type(a) is not type(b):
        return [{"field": path, "bind": a, "object": b}]
    if isinstance(a, dict):
        return [d for k in sorted(a.keys() | b.keys()) for d in differences(a.get(k), b.get(k), path + "/" + k)]
    if isinstance(a, list) and len(a) == len(b):
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in differences(x, y, path + f"/{i}")]
    return [] if a == b else [{"field": path, "bind": a, "object": b}]


def report(rows):
    require(rows, "zero oracle requirements")
    failed = [r for r in rows if r["status"] != "pass"]
    value = {"schema_version": 1, "status": "semantic-fail" if failed else "pass", "requirements": rows, "science_pass": False}
    print(json.dumps(value, ensure_ascii=False))
    return 1 if failed else 0
