"""Batch 2/3 inputs and admission checks for the shared production runner.

Plans describe expectations; only receipts/readbacks describe observations.
Missing retired-access or module-call evidence remains an explicit cost gap.
"""
import struct

from measurement import SCHEMA
from execution_protocol import execution_request, require_defined_writer_binding, validate_common, validate_deployed_configuration
from t6_scan import encoded, integer, read, require, sha


def kind(plan):
    return {"txplane.normal.plan.v1": "normal", "txplane.sensitive.plan.v1": "sensitive", "txplane.shape.plan.v1": "shape", "txplane.scale.plan.v1": "scale", "txplane.lifecycle.plan.v1": "lifecycle", "txplane.application.plan.v3": "application", "txplane.business.plan.v2": "business", "txplane.counter.plan.v1": "counter", "txplane.steady.plan.v1": "steady"}[plan["schema"]]


def request_for(bundle, plan, cell, identity, sequence_id, *, logical_sequence_id=None, attempt_id=1, memory_backend="software-mmu"):
    manifest = read(bundle / "handoff/manifest.json")
    workload = kind(plan)
    role = cell["workload"] if workload == "normal" else "sensitive"
    bpa = f"artifacts/{role}.bpa"
    entry = manifest["entries"][cell["id"]]
    module_input, genesis, size = None, "plain", 0
    if role == "foundation":
        genesis = "foundation"
    elif workload in ("sensitive", "shape", "lifecycle") and cell["family"] in ("updates", "early", "ipc", "imported-memory", "multi-object"):
        genesis, size = "rw-zero", cell["pages"] * 4096
    if workload == "lifecycle" and cell.get("genesis_kind") == "rw-zero":
        genesis, size = "rw-zero", 4096
    txar, event, kcall = None, 0, None
    if role == "security" and cell["security_txar"]:
        txar, event, kcall = cell["security_txar"], cell["hook"]["mask"], cell["hook"]["kcall_id"]
    elif role == "function":
        txar, kcall = "function/merkle_verify.txar", 0x830
    elif workload in ("sensitive", "lifecycle") and cell["security"]:
        from sensitive_workloads import security_spec
        txar = f'security/{cell["security"]}.txar'
        event = security_spec(cell["security"])["hook_mask"]
    if txar:
        # TXAR hook_mask is a bitset (1/2/4); activation uses event kind (1/2/3).
        event = {0: 0, 1: 1, 2: 2, 4: 3}[event]
        module_input = {"path": str(bundle / "handoff" / txar), "sha256": manifest["files"][txar]["sha256"],
                        "kind": "function" if role == "function" else "security", "event": event, "kcall_id": kcall}
    if workload == "scale":
        from scale_workloads import module_input as scale_input
        module_input = scale_input(bundle, manifest, cell)
    step = {"module": cell["module"], "function": cell["function"], "entry_id": entry["entry_id"],
            "payload_hex": cell["payload_hex"], "role": "measure", "resource_limit": cell.get("resource_limit", 5_000_000),
            "access": cell.get("access") if role == "foundation" else "Write" if genesis == "rw-zero" else None,
            "expected": cell.get("expected", "Committed")}
    if workload == "normal":
        steps = [{**step, "role": role} for role in
                 ["warmup"] * cell["sequence"]["warmup_transactions"] + ["measure"] * cell["sequence"]["measured_transactions"]]
    elif cell["family"] in ("early", "late", "depth", "ipc"):
        if cell["group"] == "failure-cost":
            step["expected"] = "OutOfGas" if cell["family"] == "depth" or cell.get("variant") == "oog" else "Deny77"
        steps = [step, {"module": "bench", "function": "minimal", "entry_id": manifest["entries"]["minimal"]["entry_id"],
                        "payload_hex": "", "role": "recovery", "resource_limit": 5_000_000,
                        "access": None, "expected": "Committed"}]
    else:
        steps = [dict(step) for _ in range(cell["transactions"])]
    extra = {}
    if cell.get("success_sequence"):
        schedule = cell["success_sequence"]
        require(not cell.get("failure_sequence") and step["expected"] == "Committed"
                and schedule["order"] == "warmup-then-measure", "invalid success sampling plan")
        steps = [{**step, "role": role} for role in
                 ["warmup"] * schedule["warmup"] + ["measure"] * schedule["measure"]]
        extra["e06_success_sequence"] = schedule
    if cell.get("first_invoke_sequence"):
        schedule = cell["first_invoke_sequence"]
        require(not cell.get("success_sequence") and not cell.get("failure_sequence")
                and schedule["order"] == "fresh-ledger-per-invoke"
                and step["expected"] == "Committed", "invalid first-invoke sampling plan")
        steps = [{**step, "role": role} for role in
                 ["warmup"] * schedule["warmup"] + ["measure"] * schedule["measure"]]
        extra["e06_first_invoke_sequence"] = schedule
    if cell.get("failure_sequence"):
        schedule = cell["failure_sequence"]
        recovery = steps[-1]
        require(schedule["order"] == "failure-recovery-pairs" and schedule["measure"] == schedule["recovery"],
                "unknown/unbalanced failure-recovery schedule")
        steps = ([{**step, "role": "warmup"} for _ in range(schedule["warmup"])]
                 + [dict(item) for _ in range(schedule["measure"]) for item in (step, recovery)])
        extra["e06_failure_sequence"] = schedule
    if workload == "application":
        genesis = cell.get("genesis", "existing-assets")
        if cell["module"] == "market":
            bpa = "artifacts/market.bpa"
        extra["object_count"] = cell["assets"]
        steps = [dict(step) for _ in range(cell["transactions"]-cell["recovery"])]
        if cell["recovery"]:
            steps.append({**step, "role": "recovery", "expected": "Committed", "payload_hex": "00000000"})
            if cell["module"] == "market":
                recover = cell["recovery_function"]
                steps[-1].update(function=recover,
                    entry_id=manifest["entries"][f"market-{recover}-commit"]["entry_id"],
                    payload_hex=cell["recovery_payload_hex"])
        for item in steps:
            item["access"] = cell["access"]
    if workload == "steady":
        bpa = "artifacts/bench.bpa"
    if workload == "counter":
        genesis, size = "shared-counter", 16
        bpa = "artifacts/shared_counter.bpa"
        extra["object_count"] = 1
        for index, item in enumerate(steps):
            item.update(access=None, payload_hex=struct.pack("<I", index).hex())
    if workload == "business":
        genesis, size = cell["genesis"], 40
        bpa = f'artifacts/{cell["module"]}.bpa'
        extra["object_count"] = cell["assets"]
        for index, item in enumerate(steps):
            item.update(access=cell["access"])
            item["payload_hex"] = struct.pack("<I", index).hex()
    if workload == "lifecycle":
        extra["lifecycle_pilot"] = True
        if cell.get("recovery"):
            recovery = {"module": "bench", "function": "minimal", "entry_id": manifest["entries"]["minimal"]["entry_id"],
                        "payload_hex": "", "role": "recovery", "resource_limit": 5_000_000,
                        "access": None, "expected": "Committed"}
            steps = [steps[0]] + [dict(recovery) for _ in range(cell["recovery"])]
            if cell.get("genesis_kind"):
                steps[0]["access"] = None
    if workload == "shape" and genesis == "rw-zero":
        extra["object_count"] = cell["objects"]
        for i, item in enumerate(steps):
            item.update(object_index=i % cell["objects"], payload_hex=cell["modes"][i].to_bytes(4, "little").hex())
    result = {"schema": "txplane.workload-sequence.request.v2", "sequence_id": sequence_id, **identity, **extra,
            "execution": execution_request(logical_sequence_id or sequence_id, attempt_id,
                caller=0xA11CE if genesis == "foundation" else 42, diagnostic=identity["diagnostic"], memory_backend=memory_backend),
            "workload": "sensitive" if workload in ("shape", "scale", "lifecycle", "steady") else workload, "bpa": str(bundle / "handoff" / bpa), "kernel": str(bundle / "handoff/kernel.elf"),
            "bpa_sha256": manifest["files"][bpa]["sha256"], "kernel_sha256": manifest["files"]["kernel.elf"]["sha256"],
            "genesis": genesis, "object_bytes": size, "module_input": module_input, "steps": steps}
    if "lifecycle_cost_plan" in cell:
        from copy import deepcopy
        from lifecycle_protocol import validate_plan
        validate_plan(cell["lifecycle_cost_plan"], result)
        result["lifecycle_cost_plan"] = deepcopy(cell["lifecycle_cost_plan"])
    return result


def exact(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


def validate_type_publication(value, request):
    """Verify the real deployment for the workload and observation mode requested."""
    activation = value["activation"]
    validate_deployed_configuration(activation)
    if request["workload"] == "counter":
        exact(activation["deployment"]["declared_types"], 1, "counter must publish its single declared type")
    elif request["workload"] == "business":
        exact(activation["deployment"]["declared_types"], 0, "native Coin workload must use system types")
    elif not request.get("e06_first_invoke_sequence"):
        require_defined_writer_binding(value, "deployed_type_bindings")
        bindings = value["deployed_type_bindings"]
        if request["diagnostic"]:
            members = value["member_artifact_ids"]
            require(isinstance(bindings, list) and members and len(bindings) == len(members)
                    and {item["name"]: item["artifact_id"] for item in bindings} == members,
                    "published type evidence must cover every BPA member")
            declarations = sum(len(member["type_bindings"]) for member in bindings)
            exact(activation["deployment"]["declared_types"], declarations, "published type count differs from bindings")
        else:
            exact(bindings, [], "per-member type diagnostics inside measured sequence")


def validate_sequence(value, request, driver_hash):
    validate_common(value, caller=0xA11CE if request["genesis"] == "foundation" else 42,
                    diagnostic=request["diagnostic"], request=request)
    exact(value.get("schema"), SCHEMA, "wrong envelope")
    require(value.get("test_only") is False and value.get("terminal_status") == "completed", "not a completed real sequence")
    for key in ("sequence_id", "cell_id", "seed", "repetition", "diagnostic", "bpa_sha256", "kernel_sha256"):
        exact(value.get(key), request[key], f"wrong {key}")
    exact(value.get("workload_id"), request["workload"], "wrong workload")
    exact(value.get("driver_sha256"), driver_hash, "wrong recorded driver")
    if not request["diagnostic"]:
        exact(value.get("resource_samples", []), [], "RSS diagnostics inside measured sequence")
    exact(value.get("backend"), "TxPlaneRv32", "not RV32")
    exact(value.get("fallback_count"), 0, "fallback not admitted")
    exact(value.get("clock"), "process-relative std::time::Instant nanoseconds", "unknown clock")
    process = value.get("process_instance_id")
    require(isinstance(process, str) and process and value.get("ledger_instance_id") == process + ":ledger"
            and value.get("factory_instance_id") == process + ":factory", "missing sequence identities")
    exact(value.get("caller"), 0xA11CE if request["genesis"] == "foundation" else 42, "wrong caller")
    validate_type_publication(value, request)
    activation = value["activation"]
    exact(activation["module_sha256"], (request["module_input"] or {}).get("sha256"), "wrong activated TXAR")
    companions = (request["module_input"] or {}).get("companions", [])
    exact(activation.get("companion_sha256", []), [m["sha256"] for m in companions], "wrong activated companion TXARs")
    require((activation["before_hex"] != activation["active_hex"]) == bool(request["module_input"]), "activation did not take effect")
    rows = value["transactions"]
    require(len(rows) == len(request["steps"]) + 1 and rows[0]["role"] == "deploy", "missing deploy/steps")
    previous_end = 0
    for i, row in enumerate(rows):
        receipt = row["receipt"]
        cost = row.get("host_cost")
        if not request["diagnostic"]:
            exact(cost, None, "Host path diagnostics in timed transaction")
        elif cost is not None:
            require(cost.get("schema") == "txplane.host-cost.v1" and isinstance(cost.get("rows"), dict)
                    and len(cost["rows"]) <= 128, "invalid Host cost diagnostic")
            for counts in cost["rows"].values():
                require(isinstance(counts, list) and len(counts) == 3 and all(integer(n) for n in counts),
                        "invalid Host cost units/counters")
        require("observation_error" not in receipt, "receipt observation decoding failed")
        exact(receipt["transaction_id"], 2 if request.get("e06_first_invoke_sequence") and i else i + 1,
              "transaction/ledger reset")
        require(integer(row["service_start_ns"], previous_end) and integer(row["service_end_ns"], row["service_start_ns"] + 1),
                "overlapping/nonmonotonic timing")
        previous_end = row["service_end_ns"]
        require(receipt["canonical_receipt_hex"] and isinstance(receipt["trace"], list), "missing original receipt")
        bytes.fromhex(receipt["canonical_receipt_hex"])
        if i == 0:
            exact(receipt["raw_status"], "Committed", "deployment rejected")
            exact(receipt["instruction_verification"], "passed", "deployment not verified")
            continue
        step = request["steps"][i - 1]
        for key in ("role", "module", "function", "entry_id", "payload_hex", "resource_limit"):
            exact(row[key], step[key], f"step {key} changed")
        if request.get("e06_first_invoke_sequence"):
            exact(row["lifecycle_phase"], "first-invoke", "wrong first-invoke lifecycle")
            require(isinstance(row.get("session_instance_id"), str)
                    and row["session_instance_id"]
                    and row.get("ledger_instance_id") == row["session_instance_id"] + ":ledger"
                    and row.get("factory_instance_id") == row["session_instance_id"] + ":factory",
                    "missing fresh first-invoke identities")
        else:
            exact(row["lifecycle_phase"], "first-invoke" if i == 1 else "materials-reused-new-session", "wrong lifecycle")
        require(integer(receipt["native_instructions"], 1) and integer(receipt["gas_consumed"])
                and receipt["gas_consumed"] <= step["resource_limit"], "no native execution/invalid gas")
        expected = {"Committed": "Committed", "Deny77": "Rejected(InvalidEffect)", "Deny78": "Rejected(InvalidEffect)",
                    "OutOfGas": "Rejected(ResourceExhausted)"}[step["expected"]]
        exact(receipt["raw_status"], expected, "wrong rejection category")
        exact(receipt["status"], "Committed" if expected == "Committed" else "Rejected", "wrong success classification")
        if step["expected"] in ("Deny77", "Deny78"):
            exact((receipt.get("failure") or {}).get("error_code"), int(step["expected"][4:]), "not the expected DENY")
        elif step["expected"] == "OutOfGas":
            exact(receipt["gas_consumed"], step["resource_limit"], "not fixed-budget exhaustion")
        else:
            exact(receipt.get("failure"), None, "success with failure material")
        if not request["diagnostic"]:
            exact([row["objects_before"], row["objects_after"]], [None, None], "state diagnostics included in timed loop")
            exact(receipt.get("workload_observation", {}).get("security_invocations"), None,
                  "SECURITY instruction diagnostics included in timed loop")
            exact(receipt.get("workload_observation", {}).get("function_invocations"), None,
                  "FUNCTION diagnostics included in timed loop")
            exact(receipt.get("workload_observation", {}).get("user_execution"), None,
                  "USER diagnostics included in timed loop")
            exact(receipt.get("workload_observation", {}).get("host_work"), None,
                  "nested Host handler diagnostic clocks included in timed loop")
            exact(receipt.get("workload_observation", {}).get("failure_observation"), None,
                  "failure diagnostic clocks included in timed loop")
    measured = [r for r in rows if r["role"] == "measure"]
    if request.get("e06_first_invoke_sequence"):
        sessions = [r.get("session_instance_id") for r in rows[1:]]
        require(len(sessions) == len(set(sessions)) == len(request["steps"]),
                "first-invoke sessions were reused")
        exact(value.get("fresh_session_ids"), sessions, "fresh session inventory mismatch")
    require(integer(value["measure_start_ns"], rows[0]["service_end_ns"]) and
            value["measure_start_ns"] <= measured[0]["service_start_ns"] and
            value["measure_end_ns"] == measured[-1]["service_end_ns"], "invalid throughput window")
    warmup = [r for r in rows if r["role"] == "warmup"]
    require(not warmup or warmup[-1]["service_end_ns"] <= value["measure_start_ns"], "warmup in throughput window")
    if request["workload"] == "counter":
        from counter_workloads import plan as counter_plan, verify
        cell = next(c for c in counter_plan({"warmup": 0, "repetitions": 1, "seeds": [0]})["cells"]
                    if c["id"] == request["cell_id"])
        verify(cell, value)
    if request["workload"] == "business":
        from business_workloads import plan as business_plan, verify
        cell = next(c for c in business_plan({"warmup": 0, "repetitions": 1, "seeds": [0]})["cells"]
                    if c["id"] == request["cell_id"])
        # Independently validate timed endpoints and each receipt; do not borrow
        # expected ledger state from a separately observed diagnostic process.
        verify(cell, value)


def security_words(receipt):
    raw = receipt.get("workload_observation", {}).get("security_evidence_hex")
    require(isinstance(raw, str) and len(raw) == 160, "missing Kernel security evidence")
    words = struct.unpack("<20I", bytes.fromhex(raw))
    require(words[:3] == (int.from_bytes(b"SEV1", "little"), 1, 80), "malformed security evidence")
    return words


def comparable(sequence):
    """Timing cannot borrow a diagnostic's results: compare its own receipts/endpoints."""
    result = {k: sequence[k] for k in ("objects_before", "objects_after", "activation", "member_artifact_ids")}
    if sequence["workload_id"] == "counter":
        result.update({k: sequence[k] for k in ("counter_model", "objects_genesis", "gas_accounts_genesis",
            "gas_accounts_before", "gas_accounts_after", "bindings_genesis", "bindings_before", "bindings_after")})
    if sequence["workload_id"] == "application":
        result.update({k: sequence[k] for k in ("gas_before", "gas_after")})
    if sequence["workload_id"] == "business":
        result.update({k: sequence[k] for k in ("business_model", "objects_genesis", "gas_accounts_genesis", "native_economy_genesis",
                                                "gas_accounts_before", "gas_accounts_after", "native_economy_before", "native_economy_after",
                                                "bindings_before", "bindings_after")})
    result["transactions"] = []
    for row in sequence["transactions"][1:]:
        receipt = row["receipt"]
        result["transactions"].append({"step": {k: row[k] for k in ("role", "module", "function", "entry_id", "payload_hex", "resource_limit", "imports")},
            "receipt": {k: receipt[k] for k in ("transaction_id", "status", "raw_status", "returned_hex", "events", "failure",
                                                "changed_objects", "created_objects", "deleted_objects", "gas_consumed", "native_instructions", "cross_domain_calls")}})
        if sequence["workload_id"] in ("application", "business", "counter"):
            result["transactions"][-1]["fee_settlement"] = row["fee_settlement"]
        if sequence["workload_id"] in ("business", "counter"):
            result["transactions"][-1]["step"].update({k: row[k] for k in ("caller", "gas_payer", "transaction_hex")})
    return result


def security_invocations(cell, receipt):
    """Require actual PIC entry/return and config loads, not hook-site counters."""
    evidence = receipt.get("workload_observation", {}).get("security_invocations")
    if evidence is None:
        return ["per-module invocation/config-consumption evidence (SEV1 counts hook sites, not modules)"]
    from security_observation import legacy_security_calls
    calls = legacy_security_calls(evidence)
    exact(len(calls), 0 if cell["variant"] == "unbound" else 1, "wrong actual SECURITY invocation count")
    for call in calls:
        exact(call.get("module_id"), cell["hook"]["module_id"], "wrong executed SECURITY module")
        require(integer(call.get("image_start"), 1) and integer(call.get("entry_pc"), call["image_start"]),
                "missing actual PIC entry")
        raw = bytes.fromhex(call["input_hex"])
        require(len(raw) >= 44, "short typed SECURITY input")
        header = struct.unpack("<11I", raw[:44])
        exact(header[0], {1: 1, 2: 2, 4: 3}[cell["hook"]["mask"]], "wrong actual SECURITY event")
        require(header[9] == len(raw) and header[10] == 0 and header[4] >= 44
                and header[4] + header[5] <= len(raw), "malformed typed SECURITY snapshot")
        exact(call.get("config_hex"), cell["config_hex"], "wrong actual SECURITY config")
        exact(header[8], len(bytes.fromhex(cell["config_hex"])), "config length differs from invocation")
        exact(call.get("abi_status"), 0, "SECURITY PIC did not return ABI success")
        exact(call.get("output_hex"), "0100000000000000", "SECURITY PIC did not actually ALLOW")
        counts = call.get("config_byte_reads")
        require(isinstance(counts, list) and len(counts) == header[8]
                and all(integer(count) for count in counts), "missing config load counts")
        # CALL_ENTER checks magic/version only. The remaining fields configure
        # other hook kinds and must not be described as consumed here.
        consumed = 0 if cell["variant"] == "fixed-allow" else 8 if cell["hook"]["mask"] == 1 else len(counts)
        require(all(count > 0 for count in counts[:consumed]) and all(count == 0 for count in counts[consumed:]),
                "SECURITY config consumption differs from the checked business path")
    return []


def security_allow_evidence(cell, receipt):
    """Normal ALLOW controls can use complete native PIC observation.

    SEV1 is optional in production Kernels. Its zero reserved region is not a
    hook-order witness: require the actual module entry/config/ALLOW evidence
    instead. Negative pre-publication oracles still require their SEV1 build.
    Nonzero malformed SEV1 never takes this path.
    """
    gaps = security_invocations(cell, receipt)
    raw = receipt.get("workload_observation", {}).get("security_evidence_hex")
    if raw == "00" * 80:
        require(not gaps and receipt.get("raw_status") == "Committed",
                "SEV1-free ALLOW needs complete PIC evidence and committed business")
    else:
        words = security_words(receipt)
        require(words[14] == 0 and words[3] & 1 and words[3] & 16,
                "hook dispatcher did not allow")
    return gaps


def function_invocations(service, receipt):
    evidence = receipt.get("workload_observation", {}).get("function_invocations")
    if evidence is None:
        return ["FUNCTION request/result and business SHA256 call/byte observations"]
    exact(evidence.get("schema"), "txplane.function-invocations.v1", "unknown FUNCTION observation")
    exact(evidence.get("error"), None, "incomplete FUNCTION observation")
    calls = evidence.get("calls")
    require(isinstance(calls, list) and len(calls) == 1, "wrong actual FUNCTION invocation count")
    call = calls[0]
    for field, expected in (("module_id", service["module_id"]), ("kcall_id", service["kcall_id"]),
            ("request_hex", service["pair_hex"] + service["root_hex"]), ("status", 0), ("value", 1),
            ("result_hex", service["result_hex"])):
        exact(call.get(field), expected, f"wrong actual FUNCTION {field}")
    require(integer(call.get("entry_pc"), 1), "missing actual FUNCTION entry")
    exact(call.get("sha256"), [{"hcall_id": service["hcall_id"], "input_hex": service["pair_hex"],
                               "output_hex": sha(bytes.fromhex(service["pair_hex"]))}],
          "wrong business SHA256 calls/bytes/result")
    return []


def check_business(plan, cell, sequence, manifest=None):
    """Return unmet *cost* obligations only after all available business checks pass."""
    require(sequence["diagnostic"] is True, "business state checks require a separate diagnostic")
    if kind(plan) == "steady":
        from steady_workloads import verify
        return verify(cell, sequence, manifest)
    if kind(plan) == "counter":
        from counter_workloads import verify
        exact(sequence.get("counter_model"), plan["definition"]["counter_model"], "counter model differs from frozen plan")
        return verify(cell, sequence, manifest)
    if kind(plan) == "business":
        from business_workloads import verify
        return verify(cell, sequence, manifest)
    if kind(plan) == "application":
        from application_workloads import verify
        return verify(cell, sequence, manifest)
    if kind(plan) == "lifecycle":
        from lifecycle_workloads import verify
        return verify(cell, sequence, manifest)
    if kind(plan) == "shape":
        from shape_workloads import verify
        return verify(cell, sequence, manifest)
    if kind(plan) == "scale":
        from scale_workloads import verify
        return verify(cell, sequence, manifest)
    rows = sequence["transactions"][1:]
    gaps = []
    if kind(plan) == "normal":
        import normal_workloads_oracle as oracle
        for row in rows:
            receipt = row["receipt"]
            observed = {**receipt, "backend": "TxPlaneRv32", "execution_path": "production-deploy", "fallback_count": 0,
                        "module": row["module"], "function": row["function"], "payload_hex": row["payload_hex"],
                        "object_effects": {"changed": receipt["changed_objects"], "created": receipt["created_objects"], "deleted": receipt["deleted_objects"]}}
            if cell["workload"] == "foundation":
                def state(values):
                    objects = {v["id"]: {"id": v["id"], "version": v["version"], "owner": v["owner"],
                               "object_type_id": v["type_id"], "data_hex": v["data_hex"]} for v in values}
                    created = [v for k, v in objects.items() if k not in (0xF005, 0xF006)]
                    require(len(created) <= 1, "unexpected Foundation object")
                    return {"bound": objects.get(0xF005), "argument": objects.get(0xF006), "created": next(iter(created), None)}
                members = sequence["member_artifact_ids"]
                artifacts = receipt["workload_observation"]["contract_artifact_ids"]
                inverse = {id: name for name, id in members.items()}
                observed["events"] = [{**event, "emitter_member": inverse[artifacts[event["contract_handle"]]]} for event in receipt["events"]]
                observed.update(objects_before=state(row["objects_before"]), objects_after=state(row["objects_after"]),
                                member_artifact_ids=members, object_access=row["imports"][0]["access"] if row["imports"] else None)
                observed.update(deployed_type_bindings=sequence["deployed_type_bindings"], bpa_sha256=sequence["bpa_sha256"])
                oracle.verify_observation(plan, cell, observed)
            else:
                exact(receipt["returned_hex"], "", "unit result changed")
                exact(receipt["cross_domain_calls"], 0, "unexpected cross-domain call")
                exact(observed["object_effects"], {"changed": [], "created": [], "deleted": []}, "unexpected effects")
                exact([row["objects_before"], row["objects_after"], row["imports"]], [[], [], []], "unexpected business state")
                oracle.events(plan["definitions"][cell["workload"]], cell, observed)
                if cell["workload"] == "security":
                    gaps.extend(security_allow_evidence(cell, receipt))
                else:
                    gaps.extend(function_invocations(plan["definitions"]["function"]["service"], receipt))
    else:
        if cell["family"] == "ipc":
            from ipc_evidence import verify
            return verify(cell, sequence, manifest)
        import sensitive_oracle as oracle
        from sensitive_schedule import operation_index, rejected as is_rejected
        normalized = []
        for index, row in enumerate(rows):
            receipt = row["receipt"]
            exact(receipt["returned_hex"], oracle.expected_return(cell, index), "wrong business return")
            exact([{k: e[k] for k in ("event_type", "topics_hex", "payload_hex")} for e in receipt["events"]],
                  [{"event_type": 1, "topics_hex": "", "payload_hex": p} for p in oracle.event_payloads(cell, index)], "wrong committed events")
            imports = [{**v, "access": "RW" if v["access"] == "Write" else v["access"]} for v in row["imports"]]
            normalized.append({"objects_before": [{k: v for k, v in o.items() if k != "data_hex"} for o in row["objects_before"]],
                "objects_after": [{k: v for k, v in o.items() if k != "data_hex"} for o in row["objects_after"]],
                "imported_versions": imports, "executing_owner": {"kind": "Contract", "id": sequence["member_artifact_ids"][row["module"]]},
                "changed_business_objects": receipt["changed_objects"]})
            if cell["security"]:
                words = security_words(receipt)
                rejected = is_rejected(cell, index)
                bit = (2 if rejected else 1) if cell["family"] == "early" else (32 if rejected else 16)
                require(words[3] & bit and words[14] == int(rejected), "wrong actual hook decision")
                if cell["family"] == "early" and rejected:
                    require(words[5] > 0 and words[6] == 0 and words[10] == 0, "not a pre-publish entry denial")
            if cell["family"] == "depth" and operation_index(cell, index) is not None:
                exact(receipt["cross_domain_calls"], cell["depth"] - 1, "wrong actual depth")
        from sensitive_workloads import state_type
        type_id = state_type(sequence) if cell["family"] in ("updates", "early", "create", "late") else None
        oracle.verify_objects(cell, normalized, type_id)
        if cell["family"] in ("memory", "late", "depth"):
            from sensitive_evidence import verify_work
            gaps.extend(verify_work(cell, sequence, manifest))
    return sorted(set(gaps))
