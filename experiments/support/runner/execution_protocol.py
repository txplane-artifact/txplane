"""Shared host protocol for T6/E06. This is not a new guest wire/ABI suite.

Expected configuration is deliberately independent of the producer's reply:
admission must detect an unsupported path, not trust an echoed request label.
"""
import os
import subprocess
import json
import struct

from t6_scan import encoded, integer, require, sha

SCHEMA = "txplane.measurement.sequence.v2"
CAPABILITIES = ["execution-configuration-v1", "logical-operation-and-attempt-v1",
                "transaction-role-and-receipt-v1", "same-process-factory-and-ledger",
                "monotonic-service-and-sequence-ns", "frozen-artifact-inputs", "observed-member-load-set",
                "optional-host-stages-v1", "formal-loop-comparison-v1", "verified-arc-validation-comparison-v1",
                "optional-e06-clocks-v1", "optional-e06-host-execution-v1", "optional-e06-cold-rebuild-v1",
                "optional-e06-guest-symbols-and-host-service-v1", "optional-e06-byte-transport-v1",
                "optional-e06-execution-partition-v1", "optional-e06-symbol-timing-diagnostic-v1", "optional-e06-caller-context-v1"]
FORMAL_LOOPS = ["reference-with-step", "reference-with-step-quiet", "formal-specialized-quiet"]
DEFINED_WRITER = "defined-writer-v1"


def require_defined_writer_binding(sequence, field):
    require(sequence.get("type_identity_scheme") == "code-local-v1" and sequence.get("type_protocol") == DEFINED_WRITER
            and field in sequence, f"missing defined-writer evidence: {field}")


def validate_deployed_configuration(activation):
    active, final = activation["active_hex"], activation["final_hex"]
    require(isinstance(active, str) and active and isinstance(final, str), "missing active/final configuration")
    deployment = activation.get("deployment")
    require(isinstance(deployment, dict), "missing deployment configuration proof")
    require(set(deployment) == {"declared_types", "configuration_sha256"} and integer(deployment["declared_types"]),
            "invalid deployment configuration")
    require(sha(bytes.fromhex(final)) == deployment["configuration_sha256"], "configuration changed after deployment")
    if not deployment["declared_types"]:
        require(active == final, "unexpected configuration change at deployment")
        return
    # Publishing the directory advances its artifact version and the config object's version once.
    before, after = bytearray.fromhex(active), bytes.fromhex(final)
    require(len(before) >= 256 and len(after) == len(before), "invalid type-directory configuration length")
    magic, version, header, length = struct.unpack_from("<4sIII", before)
    require((magic, version) in ((b"KDC2", 2), (b"KDC4", 4)) and header == 256 and length == len(before)
            and int.from_bytes(before[84:92], "little") > 0, "invalid type-directory configuration header")
    for offset in (20, 92):
        previous = struct.unpack_from("<Q", before, offset)[0]
        require(previous < 2**64 - 1, "type-directory configuration version overflow")
        struct.pack_into("<Q", before, offset, previous + 1)
    require(before == after, "unexpected configuration change at deployment")


def build_backend(record):
    """Resolve a frozen build, never the invoking shell's preferred backend.

    Older software-only records lacked memory_backend. A recorded backend-only
    feature is authoritative in that case; contradictory labels fail closed.
    """
    features = record.get("host_build", {}).get("features", [])
    selected = [b for b in ("software-mmu", "host-mmu") if b + "-only" in features]
    require(len(selected) <= 1, "conflicting backend-only build features")
    backend = record.get("memory_backend", selected[0] if selected else "software-mmu")
    require(backend in ("software-mmu", "host-mmu"), "unknown recorded memory backend")
    require(not selected or selected == [backend], "recorded backend differs from build features")
    return backend


def require_software_workflow(record, workflow):
    require(build_backend(record) == "software-mmu",
            f"UNSUPPORTED_WORKFLOW: {workflow} currently requires software-mmu; "
            "host-mmu implementation exists but this orchestration is not adapted; no fallback")


def formal_loops(memory_backend):
    require(memory_backend in ("software-mmu", "host-mmu"), "unsupported memory backend")
    return ["host-bounded-segment", "reference-with-step-quiet"] if memory_backend == "host-mmu" else FORMAL_LOOPS


def select_loop(config, mode):
    require(mode in formal_loops(config["engine"]["memory_backend"]), "unsupported interpreter loop; no fallback")
    config["engine"]["interpreter_loop"] = mode
    config["engine"]["vm_logging"] = "progress-stdout" if mode == FORMAL_LOOPS[0] else "quiet"
TIMING_POLICY = {"service": "run_next-only",
    "throughput": "first-measured-input-resolution-through-last-measured-run_next",
    "numerator": "measure-role-committed-only", "rejections": "reported-separately",
    "excluded_roles": ["deploy", "warmup", "recovery"],
    "serialization": "after-sequence", "process_wall_time": "diagnostic-only"}


def configuration(caller=42, diagnostic=False, *, instrumented=True, memory_backend="software-mmu"):
    require(instrumented or not diagnostic, "production build cannot collect diagnostics")
    loop = formal_loops(memory_backend)[0]
    result = {"abi_suite_id": 7, "engine": {"backend": "TxPlaneRv32",
        "memory_backend": memory_backend, "interpreter_loop": loop,
        "execution_strategy": "ComplianceFocused", "instruction_metrics": "formal-step-and-csr",
        "vm_logging": "quiet" if memory_backend == "host-mmu" else "progress-stdout"}, "trace_level": "LINEAGE", "probe_policy": "workload-measurement",
        "state_readbacks": "per-transaction-diagnostic" if diagnostic else "endpoints-only",
        "security_invocation_observer": "bounded-pic-transitions-and-config-loads-v1" if diagnostic else "disabled",
        "function_invocation_observer": "bounded-pic-transitions-and-sha256-v1" if diagnostic else "disabled",
        "user_execution_observer": "retired-memory-zlib-candidate-and-oog-v1" if diagnostic else "disabled",
        "receipt_buffer_limit": 4096, "vm_residency": "not-assumed", "fee_terms_id": 1,
        "gas_price": 1, "caller": caller, "candidate_background": True,
        "retired_backing_eviction": False, "fallback_policy": "reject", "itext": False}
    if not instrumented:
        result.update(probe_policy="production-no-observers",
                      observer_build={"chain": False, "vm": False, "host_cost": False})
    return result


def execution_request(logical_sequence_id, attempt_id=1, *, caller=42, diagnostic=False, memory_backend="software-mmu"):
    require(isinstance(logical_sequence_id, str) and 0 < len(logical_sequence_id.encode("utf-8")) <= 256
            and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in logical_sequence_id), "invalid logical sequence ID")
    require(integer(attempt_id, 1) and attempt_id <= 0xffffffff, "invalid attempt ID")
    return {"logical_sequence_id": logical_sequence_id, "attempt_id": attempt_id,
            "configuration": configuration(caller, diagnostic, memory_backend=memory_backend)}


def preview(memory_backend="software-mmu"):
    return {"schema": SCHEMA, "base_configuration": configuration(memory_backend=memory_backend),
        "timing_policy": TIMING_POLICY, "caller": "selected by frozen genesis",
        "diagnostics": "separate sequence; per-transaction state readbacks excluded from performance",
        "probe_mode_off_means": ("no optional harness probes; LINEAGE and workload snapshots remain enabled; VM logging is quiet"
            if memory_backend == "host-mmu" else "no optional harness probes; LINEAGE, workload snapshots and VM progress logs remain enabled")}


def validate_preview(config, memory_backend="software-mmu"):
    require(encoded(config.get("execution_protocol")) == encoded(preview(memory_backend)),
            "preview profile differs from the supported execution protocol")


def execution_environment(*, runtime_manifest=None, runtime_manifest_sha256=None, environment=None):
    # Only the explicitly bound frozen runtime input can cross this boundary.
    # Inherited build/configuration/prelink controls remain excluded.
    result = {key: value for key, value in (os.environ if environment is None else environment).items()
              if not key.startswith("TXPLANE_") and key != "RISCV_ITEXT"}
    require((runtime_manifest is None) == (runtime_manifest_sha256 is None),
            "runtime manifest path and SHA256 must be supplied together")
    if runtime_manifest is not None:
        require(isinstance(runtime_manifest, str) and bool(runtime_manifest)
                and isinstance(runtime_manifest_sha256, str) and len(runtime_manifest_sha256) == 64
                and all(c in "0123456789abcdef" for c in runtime_manifest_sha256),
                "invalid runtime manifest binding")
        result["TXPLANE_RUNTIME_MANIFEST"] = runtime_manifest
        result["TXPLANE_RUNTIME_MANIFEST_SHA256"] = runtime_manifest_sha256
    return result


def workload_capabilities(mode, *, instrumented=True):
    base = CAPABILITIES if instrumented else [c for c in CAPABILITIES if not c.startswith("optional-e06-") and c not in (
        "observed-member-load-set", "optional-host-stages-v1", "verified-arc-validation-comparison-v1")]
    if mode == "domain":
        require(instrumented, "domain experiments require the measurement build")
        return base + ["domain-tradeoff-sequence-v1", "shared-group-memory-v1",
                               "expected-rejection-recovery", "cold-instance-identities-v1", "process-cpu-ns-v1"]
    result = base + (["t6-scan-sequence-v1"] if mode == "t6" else
                     ["workload-sequence-v1", "separate-state-diagnostic", "expected-rejection-recovery", "bounded-zero-object-set-v1", "bounded-open-arrival-v1"])
    if mode == "workload" and instrumented:
        result.append("optional-e06-lifecycle-v1")
        result.append("optional-e06-deployment-proof-v1")
    return result if instrumented else [c for c in result if c != "separate-state-diagnostic"]


def capabilities(mode, *, instrumented=True, memory_backend="software-mmu"):
    require(mode in ("t6", "workload", "domain"), "unknown sequence mode")
    return {"schema": "txplane.measurement.capabilities.v2", "producer": "txplane-chain::workloads",
        "mode": mode, "request_schema": f"txplane.{mode}-sequence.request.v{'1' if mode == 'domain' else '2'}", "envelope_schema": SCHEMA,
        "capabilities": workload_capabilities(mode, instrumented=instrumented),
        "configuration": configuration(instrumented=instrumented, memory_backend=memory_backend), "max_transactions": 1089 if mode == "domain" else 4096,
        "supported_roles": ["deploy", "warmup", "measure"] + ([] if mode == "t6" else ["recovery"]) + (["seed-deploy"] if mode == "domain" else []),
        "caller_policy": "fixed-42" if mode in ("t6", "domain") else "genesis-selected-42-or-659918",
        "state_diagnostics": instrumented, "activation_policy": "none" if mode == "t6" else "host-setup-before-clock-or-explicit-lifecycle-v2" if mode == "workload" and instrumented else "host-setup-before-clock",
        "supported_formal_loops": formal_loops(memory_backend) if instrumented else formal_loops(memory_backend)[:2],
        "supported_static_validation": ["full", "verified-arc-identity"] if instrumented else ["full"],
        "unsupported": ["non-stable-v1-suite", "software-mmu" if memory_backend == "host-mmu" else "hardware-mmu", "multi-caller",
                        "arbitrary-multi-object-genesis", "governance-transaction-sequence", "resident-vm-claim"]}


def validate_capabilities(value, mode, *, instrumented=True, memory_backend="software-mmu"):
    # Explicitly recognize the versioned extension while retaining historical
    # drivers for recorded comparisons. All original profile fields stay exact.
    actual = dict(value)
    runtime_schema = actual.pop("runtime_configuration_schema", None)
    require(runtime_schema in (None, "txplane.runtime-configuration.v1"),
            "unsupported runtime configuration capability")
    require(encoded(actual) == encoded(capabilities(mode, instrumented=instrumented, memory_backend=memory_backend)),
            "driver capability/profile mismatch; rebuild for the current host protocol")


def probe_capabilities(driver, mode, *, instrumented=True, memory_backend="software-mmu"):
    result = subprocess.run([str(driver), f"--{mode}-sequence", "--capabilities"],
                            env=execution_environment(), capture_output=True, text=True, timeout=30, check=True)
    value = json.loads(result.stdout)
    validate_capabilities(value, mode, instrumented=instrumented, memory_backend=memory_backend)
    return value


def validate_common(value, *, caller=42, diagnostic=False, request=None):
    require(value.get("schema") == SCHEMA, "wrong execution protocol")
    policy = request["execution"]["configuration"].get("probe_policy") if request else "workload-measurement"
    require(policy in ("workload-measurement", "production-no-observers"), "unsupported probe policy")
    instrumented = policy == "workload-measurement"
    memory_backend = request["execution"]["configuration"]["engine"]["memory_backend"] if request else "software-mmu"
    expected = configuration(caller, diagnostic, instrumented=instrumented, memory_backend=memory_backend)
    fine = request["execution"]["configuration"].get("e06_diagnostics") if request is not None else None
    if fine is not None:
        require(diagnostic and isinstance(fine, dict) and set(fine) == {"kernel_symbols", "host_path"}
                and fine["host_path"] == "sha256-v1", "invalid E06 diagnostic configuration")
        symbols = fine["kernel_symbols"]
        require(isinstance(symbols, dict) and set(symbols) == {"path", "sha256"}
                and isinstance(symbols["path"], str) and symbols["path"]
                and isinstance(symbols["sha256"], str) and len(symbols["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in symbols["sha256"]), "invalid Kernel symbol source")
        expected["e06_diagnostics"] = fine
    clocks = request["execution"]["configuration"].get("cost_measurement") if request is not None else None
    require(clocks in (None, "e06-clock-v1") and not (clocks and diagnostic), "unsupported E06 clock configuration")
    if clocks:
        expected["cost_measurement"] = clocks
    partition = request["execution"]["configuration"].get("e06_execution_partition") if request else None
    if partition is not None:
        require(instrumented and clocks and not diagnostic and fine is None
                and request["execution"]["configuration"].get("host_stage_probe") in ("coarse-v1", "trace")
                and isinstance(partition, dict) and {"kernel_symbols"} <= set(partition) <= {
                    "kernel_symbols", "symbol_timing", "caller_context"}
                and ("symbol_timing" not in partition or partition["symbol_timing"] == "exclusive-diagnostic-v1")
                and ("caller_context" not in partition or partition['caller_context'] == 'verified-calls-v1'),
                "execution partition requires separate clocked stage spans and symbol binding")
        symbols = partition["kernel_symbols"]
        require(isinstance(symbols, dict) and set(symbols) == {"path", "sha256"}
                and isinstance(symbols["path"], str) and symbols["path"]
                and isinstance(symbols["sha256"], str) and len(symbols["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in symbols["sha256"]), "invalid partition Kernel symbol source")
        expected["e06_execution_partition"] = partition
    path_proof = request['execution']['configuration'].get('e06_path_proof') if request else None
    deployment_fields = ('e06_path_registry', 'e06_deployment_input')
    if path_proof is not None:
        require(instrumented and not diagnostic and path_proof == 'deployment-v1'
                and request['execution']['configuration'].get('host_stage_probe') in ('count', 'coarse-v1', 'trace'),
                'deployment proof requires explicit count/trace measurement profile')
        require(all(name in request and encoded(value.get(name)) == encoded(request[name])
                    for name in deployment_fields), 'deployment binding differs from original request')
        expected['e06_path_proof'] = path_proof
    elif request is not None:
        require(not any(name in request for name in deployment_fields), 'unrequested deployment proof binding')
    host_diagnostics = request["execution"]["configuration"].get("host_execution_diagnostics") if request else None
    if host_diagnostics is not None:
        require(instrumented and clocks and not diagnostic and host_diagnostics == "thread-perf-v1",
                "unsupported host execution diagnostics")
        expected["host_execution_diagnostics"] = host_diagnostics
    transport = request["execution"]["configuration"].get("e06_transport") if request else None
    if transport is not None:
        require(memory_backend == "software-mmu", "E06 byte transport requires software-mmu; no fallback")
        require(transport in ("reference", "direct-copy", "ipc-copy") and clocks and not diagnostic
                and request["execution"]["configuration"].get("host_stage_probe") in ("coarse-v1", "count")
                and request["execution"]["configuration"]["engine"]["interpreter_loop"] == "reference-with-step-quiet",
                "invalid transport profile; no implicit fallback")
        expected["e06_transport"] = transport
    condition = request["execution"]["configuration"].get("execution_condition") if request is not None else None
    require(condition in (None, "cold-rebuild-v1"), "unknown execution condition")
    if condition:
        require(clocks and not diagnostic and request["execution"]["configuration"].get("host_stage_probe") in ("coarse-v1", "count"),
                "cold rebuild requires E06 clocks and stages")
        expected["execution_condition"] = condition
    domain_probe = request["execution"]["configuration"].get("domain_probe") if request else None
    if domain_probe is not None:
        require(value.get("workload_id") == "W-DOMAIN-TRADEOFF" and not diagnostic
                and domain_probe == "count-v1", "invalid domain count probe")
        expected.update(domain_probe=domain_probe, user_execution_observer="counted-control-transfers-and-views-v1")
    mode = request["execution"]["configuration"]["engine"]["interpreter_loop"] if request is not None else FORMAL_LOOPS[0]
    require(instrumented or mode in formal_loops(memory_backend)[:2], "production build requires its formal loop")
    select_loop(expected, mode)
    static_validation = request["execution"]["configuration"].get("static_validation") if request is not None else None
    require(static_validation in (None, "verified-arc-identity"), "unsupported static validation configuration")
    if static_validation is not None:
        expected["static_validation"] = static_validation
    probe = request["execution"]["configuration"].get("host_stage_probe") if request else None
    require(probe in (None, "coarse-v1", "count", "trace"), "unknown stage probe")
    stages = probe is not None
    require(instrumented or (domain_probe is None and static_validation is None and not stages
                            and fine is None and clocks is None and transport is None and condition is None),
            "production build cannot enable diagnostic or candidate modes")
    require(not (stages and diagnostic), "stage probes cannot mix with instruction diagnostics")
    if stages:
        expected["host_stage_probe"] = probe
    require(encoded(value.get("configuration")) == encoded(expected), "actual execution configuration mismatch")
    execution = value.get("execution_request", {})
    expected_request = execution_request(execution.get("logical_sequence_id"), execution.get("attempt_id"),
                                         caller=caller, diagnostic=diagnostic)
    expected_request["configuration"] = configuration(caller, diagnostic, instrumented=instrumented, memory_backend=memory_backend)
    if fine is not None:
        expected_request["configuration"]["e06_diagnostics"] = fine
    if clocks:
        expected_request["configuration"]["cost_measurement"] = clocks
    if partition is not None:
        expected_request["configuration"]["e06_execution_partition"] = partition
    if path_proof is not None:
        expected_request['configuration']['e06_path_proof'] = path_proof
    if host_diagnostics is not None:
        expected_request["configuration"]["host_execution_diagnostics"] = host_diagnostics
    if transport is not None:
        expected_request["configuration"]["e06_transport"] = transport
    if condition:
        expected_request["configuration"]["execution_condition"] = condition
    select_loop(expected_request["configuration"], mode)
    if domain_probe is not None:
        expected_request["configuration"].update(domain_probe=domain_probe, user_execution_observer="counted-control-transfers-and-views-v1")
    if static_validation is not None:
        expected_request["configuration"]["static_validation"] = static_validation
    if stages:
        expected_request["configuration"]["host_stage_probe"] = probe
    require(encoded(execution) == encoded(expected_request), "requested and actual profile differ")
    mode = {"W-T6-SCAN": "t6", "W-DOMAIN-TRADEOFF": "domain"}.get(value.get("workload_id"), "workload")
    if path_proof is not None:
        require(mode == 'workload' and request.get('e06_first_invoke_sequence') is None
                and request.get('arrival') is None, 'deployment proof requires bounded continuous workload')
    require(value.get("capabilities") == workload_capabilities(mode, instrumented=instrumented), "missing execution capabilities")
    snapshot = mode == "domain" and request is not None and request.get("cold_setup") == "ledger-snapshot"
    timing = dict(TIMING_POLICY)
    if snapshot:
        timing.update(excluded_roles=["deploy", "warmup", "recovery", "seed-deploy"],
                      serialization="after-sequence; seed receipt digest before measurements")
    require(value.get("timing_policy") == timing, "timing boundaries changed")
    require(value.get("backend") == "TxPlaneRv32" and type(value.get("fallback_count")) is int
            and value["fallback_count"] == 0, "unsupported backend/fallback")
    if request is not None:
        require(encoded(execution) == encoded(request["execution"]), "logical identity or request configuration changed")
        require(value.get("request_sha256") == sha(encoded(request)), "producer executed another frozen request")
    else:
        require(isinstance(value.get("request_sha256"), str) and len(value["request_sha256"]) == 64,
                "missing frozen request hash")
    from lifecycle_protocol import validate_observation
    validate_observation(value, request)
    rows = value.get("transactions")
    require(isinstance(rows, list) and rows, "missing transaction records")
    previous_end = 0
    for index, row in enumerate(rows):
        require(row.get("logical_operation_id") == f'{execution["logical_sequence_id"]}:tx:{index}'
                and type(row.get("attempt_id")) is int and row["attempt_id"] == execution["attempt_id"],
                "duplicate/misidentified logical operation or attempt")
        receipt_id = row.get("receipt", {}).get("transaction_id")
        first_invoke = request is not None and request.get("e06_first_invoke_sequence") is not None
        expected_id = (1 if index == 0 else 2) if first_invoke else ((1 if index == 0 else 2 * index) if snapshot else index + 1)
        if snapshot:
            require(row.get("role") == ("seed-deploy" if index == 0 else "measure"), "invalid cold snapshot role sequence")
        require(type(receipt_id) is int and receipt_id == expected_id, "transaction identity skipped or reset")
        require(integer(row.get("service_start_ns"), previous_end)
                and integer(row.get("service_end_ns"), row["service_start_ns"] + 1), "nonmonotonic service timing")
        previous_end = row["service_end_ns"]
    measured = [row for row in rows if row["role"] == "measure"]
    require(measured and integer(value.get("measure_start_ns"), rows[0]["service_end_ns"])
            and value["measure_start_ns"] <= measured[0]["service_start_ns"]
            and value.get("measure_end_ns") == measured[-1]["service_end_ns"], "invalid measurement window")
    warmup = [row for row in rows if row["role"] == "warmup"]
    require(not warmup or warmup[-1]["service_end_ns"] <= value["measure_start_ns"], "warmup in measurement window")
    from execution_symbol_timing import validate_symbol_map
    symbol_map = validate_symbol_map(value)
    if stages:
        from stage_stats import validate_stages, validate_counts
        require(value.get("host_stages", {}).get("probe") == probe, "requested/observed probe differs")
        (validate_counts if probe == "count" else validate_stages)(value)
        if condition:
            from e06_cost import validate_cold_rebuild
            validate_cold_rebuild(value)
    else:
        require("host_stages" not in value, "unrequested Host stage timings")
    from e06_completeness import has_deployment_proof, validate_deployment
    if has_deployment_proof(value):
        validate_deployment(value)
    if clocks:
        from e06_cost import validate_clocks, _validate_clock_evidence
        # This branch validates explicitly requested diagnostic captures only.
        # The public cost/clock consumers always reject symbol diagnostics.
        clock_validator = _validate_clock_evidence if symbol_map is not None else validate_clocks
        clock_validator(value, allow_host_diagnostics=host_diagnostics is not None)
    else:
        require("cost_measurement" not in value, "unrequested E06 clock timings")
    if host_diagnostics is not None:
        from host_execution_diagnostics import validate
        validate(value)
    else:
        require("host_execution_diagnostics" not in value, "unrequested host execution diagnostics")
