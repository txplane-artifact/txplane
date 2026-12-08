"""Bounded, independently varied work scales on the real sequence driver.

This is a new identity: old normal/sensitive/shape grids are not extended in
place. Successful output alone is insufficient for FUNCTION/SECURITY admission.
"""
from security_observation import legacy_security_calls

from copy import deepcopy
import struct

import sensitive_workloads as artifacts
from t6_scan import encoded, packer, read, require, sha

DEFINITION = {"id": "OPT004-SCALES-V1", "version": 1, "abi_suite_id": 7,
    "contract": "contract-examples/txplane_perf_sensitive", "modules": artifacts.MODULES,
    "function_bytes": [64, 256, 1024], "counts": [1, 4, 8],
    "config_bytes": [4, 64, 256], "security_counts": [1, 2, 4], "callback_edges": [0, 2, 4],
    "return_words": [0, 1, 2, 4],
    "scope": "single-transaction scales; no long-run/eviction or arbitrary return-blob claim"}


def plan(profile):
    from performance_stats import policy
    require(profile["warmup"] == 0 and type(profile["repetitions"]) is int and profile["repetitions"] > 0
            and profile["seeds"] and len(set(profile["seeds"])) == len(profile["seeds"]), "invalid scale sampling")
    cells = []
    def add(identity, family, module, function, args, **extra):
        cells.append({"id": identity, "family": family, "group": "normal", "module": module,
            "function": function, "args": args, "parameters": ["u32"] * len(args), "returns": ["u32"],
            "payload_hex": b"".join(a.to_bytes(4, "little") for a in args).hex(), "resource_limit": 20_000_000,
            "transactions": 1, "warmup_transactions": 0, "lifecycle": "fresh-ledger-first-invoke",
            "security": None, "expected": "Committed", **extra})
    for length in DEFINITION["function_bytes"]:
        for calls in DEFINITION["counts"]:
            add(f"function-b{length}-c{calls}", "function-scale", "bench", "function_scale", [length, calls])
    for words, name in ((0, "minimal"), (1, "return_one"), (2, "return_two"), (4, "return_four")):
        add(f"return-bytes-{words*4}", "return-scale", "bench", name, [7] if words else [],
            returns=["u32"]*words, return_bytes=words*4)
    for count in DEFINITION["counts"]:
        add(f"batch-objects-{count}", "object-batch", "state", "object_batch", [count])
        add(f"serial-calls-{count}", "serial-calls", "depth0", "serial", [count])
    for edges in DEFINITION["callback_edges"]:
        add(f"callback-edges-{edges}", "callback-scale", "depth0", "callback", [edges])
    for length in DEFINITION["config_bytes"]:
        for deny in (False, True):
            variant = "deny-last" if deny else "allow"
            add(f"security-config-{length}-{variant}", "security-config", "bench", "minimal", [],
                returns=[], config_bytes=length, module_count=1, binding_count=1, variant=variant,
                expected="Deny77" if deny else "Committed", group="failure-cost" if deny else "normal")
    # Independent sweeps: modules includes activated BUT UNBOUND images;
    # bindings fixes the activated population at four, varying only selection.
    for count in DEFINITION["security_counts"]:
        add(f"security-modules-{count}", "security-modules", "bench", "minimal", [], returns=[],
            config_bytes=4, module_count=count, binding_count=1, variant="allow")
        add(f"security-bindings-{count}", "security-bindings", "bench", "minimal", [], returns=[],
            config_bytes=4, module_count=4, binding_count=count, variant="allow")
    sampling = {key: deepcopy(profile[key]) for key in ("warmup", "repetitions", "seeds")}
    if profile.get("name") == "e06-formal":
        from sensitive_schedule import freeze_success_sequence
        sampling.update({key: deepcopy(profile[key]) for key in ("name", "sequence", "e06_execution")})
        for cell in cells:
            if cell["family"] == "function-scale":
                freeze_success_sequence(cell, profile["sequence"])
            else:
                cell["sampling_blocker"] = "E06 scale long sequences support FUNCTION only"
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": rep}
        for seed in profile["seeds"] for rep in range(profile["repetitions"])
        for cell in cells[rep % len(cells):] + cells[:rep % len(cells)]]
    from e06_execution_budget import plan_fields
    return {"schema": "txplane.scale.plan.v1", **plan_fields(profile), "definition": deepcopy(DEFINITION), "definition_sha256": sha(encoded(DEFINITION)),
        "sampling": sampling, "cells": cells, "schedule": schedule, "report_policy": policy(cells, "scale"), "science_pass": False}


def guard_config(length, deny=False):
    values = list(range(0x100, 0x100 + length // 4))
    if deny:
        values[-1] = 0  # bench::minimal; only the LAST rule denies.
    return struct.pack(f"<{len(values)}I", *values)


def security_name(length, deny=False, index=0):
    return f'security/scale-{length}-{"deny" if deny else "allow"}-{index}.txar'


def security_specs():
    for length in DEFINITION["config_bytes"]:
        for deny in (False, True):
            for index in range(4 if length == 4 and not deny else 1):
                yield security_name(length, deny, index), length, deny, index


def extra_sources():
    return [f"security-modules/{name}/{file}" for name in ("scale_guard", "scale_function")
            for file in ("Cargo.toml", "src/lib.rs")] + ["security-modules/build.rs", "security-modules/Cargo.toml", "security-modules/Makefile"]


def required_extra():
    return {"security/scale_guard.elf", "function/scale_function.elf", "function/scale_function.txar",
            *(name for name, *_ in security_specs()), *("build/" + name for name in extra_sources())}


def freeze_extra(save, original, tool, tmp):
    for source in extra_sources():
        save("build/" + source, (original / source).read_bytes())
    guard = save("security/scale_guard.elf", (original / "security-modules/out/scale_guard.elf").read_bytes())
    function = save("function/scale_function.elf", (original / "security-modules/out/scale_function.elf").read_bytes())
    for name, length, deny, index in security_specs():
        candidate = tmp / "scale.txar"
        packer(tool, "pack", "--input", guard, "--output", candidate, "--module-id", 64 + index,
               "--hook-mask", 1, "--stack-budget", 1024, "--error-code", 77,
               "--config-hex", guard_config(length, deny).hex(), "--target-profile", "stable-v1")
        packer(tool, "verify", candidate, "--target-profile", "stable-v1")
        save(name, candidate.read_bytes())
    candidate = tmp / "function.txar"
    packer(tool, "pack-function", "--input", function, "--output", candidate, "--module-id", 32,
           "--max-request-bytes", 1024, "--max-result-bytes", 32,
           "--error-code", 0x9435, "--error-code", 0x9436, "--hcall-id", "0x83000001")
    packer(tool, "verify-function", candidate)
    save("function/scale_function.txar", candidate.read_bytes())


def freeze(*args):
    return artifacts.freeze(*args)


def check_snapshot(directory):
    selected = read(directory / "plan.json")
    if "e06_measurement" in selected:
        from e06_measurement_plan import prepare, bind_artifact
        declared = selected["e06_measurement"]
        expected = prepare("scale", declared["profile"], declared["mode"], declared["cells"])
        bind_artifact(expected, directory / "artifacts/sensitive.bpa")
        require(encoded(selected) == encoded(expected), "scale measurement plan was changed after declaration")
    else:
        require(selected == plan(selected["sampling"]), "scale plan was changed after declaration")
    return artifacts.check_snapshot(directory)


def module_input(bundle, manifest, cell):
    def location(name):
        return {"path": str(bundle / "handoff" / name), "sha256": manifest["files"][name]["sha256"]}
    if cell["family"] == "function-scale":
        return {**location("function/scale_function.txar"), "kind": "function", "event": 0, "kcall_id": 0x830}
    if cell["family"].startswith("security-"):
        length, deny = cell["config_bytes"], cell["variant"] == "deny-last"
        return {**location(security_name(length, deny)), "kind": "security", "event": 1, "kcall_id": None,
            "companions": [{**location(security_name(length, deny, i)), "bound": i < cell["binding_count"]}
                for i in range(1, cell["module_count"])]}
    return None


def verify(cell, sequence, manifest):
    schedule = cell.get("success_sequence")
    if schedule:
        require(cell["family"] == "function-scale" and schedule["order"] == "warmup-then-measure",
                "unsupported repeated scale operation")
        rows = sequence["transactions"][1:]
        require(len(rows) == schedule["warmup"] + schedule["measure"], "incomplete repeated FUNCTION sequence")
        require(sequence["objects_before"] == sequence["objects_after"] == [], "FUNCTION changed business state")
        for index, row in enumerate(rows):
            require(row.get("role") == ("warmup" if index < schedule["warmup"] else "measure"),
                    "repeated FUNCTION sampling role differs")
            _verify_single(cell, {**sequence, "transactions": [sequence["transactions"][0], row]}, manifest)
        return []
    return _verify_single(cell, sequence, manifest)


def _verify_single(cell, sequence, manifest):
    from workload_protocol import exact
    from sensitive_evidence import decode, member_view
    rows = sequence["transactions"][1:]
    require(len(rows) == 1, "scale is single-transaction work, not repeated invokes")
    row, = rows
    r, family = row["receipt"], cell["family"]
    exact(sequence["objects_before"], [], "unexpected genesis state")
    exact(row["objects_before"], [], "state was reset/injected")
    exact(row["imports"], [], "scale must not borrow unrelated genesis objects")
    for key in ("events", "deleted_objects"):
        exact(r[key], [], f"unexpected {key}")
    if family != "object-batch": exact(r["changed_objects"], [], "unexpected changed objects")
    observation = r["workload_observation"]
    host = observation["host_work"]
    exact(host["schema"], "txplane.host-work.v1", "missing fine Host observations")
    exact(host["error"], None, "incomplete fine Host observations")
    exact(observation["function_invocations"]["schema"], "txplane.function-invocations.v1", "missing real module observations")
    exact(observation["function_invocations"]["error"], None, "incomplete module observations")
    functions = observation["function_invocations"]["calls"]
    guards = legacy_security_calls(observation["security_invocations"])
    output, calls = b"", 0
    if family == "function-scale":
        length, count = cell["args"]
        require(len(functions) == count, "wrong FUNCTION dispatch count")
        total = 0
        for index, actual in enumerate(functions):
            request = bytes((i + index) & 255 for i in range(length))
            digest = bytes.fromhex(sha(request))
            for key, value in (("module_id", 32), ("kcall_id", 0x830), ("status", 0), ("value", 32),
                               ("request_hex", request.hex()), ("result_hex", digest.hex())):
                exact(actual[key], value, f"wrong FUNCTION {key}")
            exact(actual["sha256"], [{"hcall_id": 0x83000001, "input_hex": request.hex(), "output_hex": digest.hex()}],
                  "business SHA work differs; request padding is not consumed work")
            total = (total + int.from_bytes(digest[:4], "little")) & 0xffffffff
        output = total.to_bytes(4, "little")
        sha_rows = [row for row in host["hcall_handlers"] if row["origin"] == "function" and row["id"] == 0x83000001]
        require(len(sha_rows) == 1, "missing separately attributed business SHA cost")
        actual, = sha_rows
        exact([actual[k] for k in ("calls", "handler_errors", "successful_returns", "input_bytes", "output_bytes")],
              [count, 0, count, count*length, count*32], "FUNCTION SHA byte/count mismatch")
    else:
        exact(functions, [], "unexpected FUNCTION execution")
    if family.startswith("security-"):
        exact([v["module_id"] for v in host["registered_security_images"]],
              list(range(64, 64+cell["module_count"])), "activated/loaded module population differs")
        count = cell["binding_count"]
        require(len(guards) == count, "wrong bound SECURITY invocation count")
        for index, guard in enumerate(guards):
            exact(guard["module_id"], 64 + index, "wrong SECURITY invocation order")
            exact(guard["abi_status"], 0, "guard ABI failure")
            denied = cell["variant"] == "deny-last"
            exact(guard["config_hex"], guard_config(cell["config_bytes"], denied).hex(), "wrong config")
            reads = guard["config_byte_reads"]
            require(len(reads) == cell["config_bytes"] and all(type(n) is int and n > 0 for n in reads),
                    "not all rule bytes were consumed")
            exact(guard["output_hex"], struct.pack("<II", 2 if denied else 1, 77 if denied else 0).hex(), "wrong guard decision")
    else:
        exact(guards, [], "unexpected SECURITY execution")
    if family in ("serial-calls", "callback-scale"):
        calls = cell["args"][0]
        if family == "serial-calls":
            prefix = 2  # depth1::walk starts perf_prefix(2), not the root's 1.
            for _ in range(256): prefix = (prefix * 1664525 + 1013904223) & 0xffffffff
            value = prefix * calls & 0xffffffff
        else:
            value = calls + 1
        output = value.to_bytes(4, "little")
        from domain_oracle import frames
        history = frames(observation)
        exact(len(history), calls + 1, "wrong frame population")
        catalog = observation["contract_artifact_ids"]
        a, b = (catalog.index(sequence["member_artifact_ids"][name]) for name in ("depth0", "depth1"))
        expected = [(0xffffffff, a, manifest["entries"][cell["id"]]["entry_id"], 1)]
        for index in range(1, calls+1):
            expected.append((0 if family == "serial-calls" else index-1,
                b if family == "serial-calls" or index % 2 else a,
                0 if family == "serial-calls" else 1 if index % 2 else 2, 1))
        exact(history, expected,
              "actual frame ancestry is not the selected serial/callback topology")
    if family == "return-scale":
        output = b"".join((7+i).to_bytes(4, "little") for i in range(cell["return_bytes"]//4))
    if family == "object-batch":
        from sensitive_workloads import state_type
        type_id = state_type(sequence)
        count = cell["args"][0]
        size = 4096 // count
        after = row["objects_after"]
        require(len(after) == count and len(set(r["created_objects"])) == count, "wrong single-tx object count")
        exact(sorted(o["id"] for o in after), sorted(r["created_objects"]), "created objects do not match ledger")
        exact(sorted(r["changed_objects"]), sorted(r["created_objects"]), "created+transferred object changes differ")
        exact(sorted(o["data_hex"] for o in after), sorted((bytes([i+1])*size).hex() for i in range(count)), "wrong batch bytes")
        for o in after:
            exact([o["owner"], o["type_id"], o["version"], o["length"], o["data_sha256"]],
                  [{"kind": "Address", "hex": (42).to_bytes(32, "little").hex()}, type_id, 0, size,
                   sha(bytes.fromhex(o["data_hex"]))], "wrong batch object")
        evidence = observation["user_execution"]
        trace = decode(evidence)
        view, base = member_view(evidence, sequence, "state")
        region = manifest["scale_ranges"]["batch"]
        accesses = [r[2:6] for r in trace if r[0] == view and base+region["rva"] <= r[1] < base+region["rva"]+region["size"]]
        require(len(accesses) == 2*4096, "wrong retired batch access count (or compiler spills need explicit handling)")
        addresses = []
        for i in range(count):
            chunk = accesses[i*size*2:(i+1)*size*2]
            address = chunk[0][0]
            require(address % 4096 == 0, "unaligned object VIEW")
            addresses.append(address)
            exact(chunk, [(address+n, 1, write, i+1) for write in (1, 0) for n in range(size)],
                  "batch access order/values differ")
        require(len(set(addresses)) == count, "batch reused one object instead of keeping all live")
        output = (size * count * (count + 1) // 2).to_bytes(4, "little")
    else:
        exact(r["created_objects"], [], "unexpected objects")
        exact(row["objects_after"], [], "unexpected state")
    exact(r["cross_domain_calls"], calls, "wrong cross-domain CALL count")
    exact(r["returned_hex"], output.hex(), "wrong scale return")
    exact(sequence["objects_after"], row["objects_after"], "wrong final ledger")
    return []
