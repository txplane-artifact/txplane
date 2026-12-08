"""G3 synchronous exclusive costs and G4 empirical CDFs, from observed spans.

This is a probe diagnostic, not an optimization result. No unobserved cost,
background time, PMU counter or calibrated tail percentile is manufactured.
"""
from collections import defaultdict
from fractions import Fraction
import statistics

from benchmark_stats import quantile
from t6_scan import encoded, integer, require
from coverage_index import observed_backends
from execution_symbol_timing import has_symbol_timing, validate_symbol_map, validate_symbol_rows

PARENTS = {"chain.transaction": None, "chain.deploy": "chain.transaction",
    **{f"chain.{name}": "chain.transaction" for name in (
        "input_prepare", "vm_prepare", "package_encode", "vm_execute", "vm_cleanup",
        "result_validate", "rejected_fee_commit", "fee_prepare", "fee_ledger_commit")},
    "vm.run_to_exit": "chain.vm_execute", "chain.preload_materials": "chain.vm_prepare",
    **{f"vm.{name}": "chain.vm_prepare" for name in (
        "profile_prepare", "bootstrap", "domain_artifact")},
    # Kernel ELF parsing is performed by derive_profile while the enclosing
    # profile handoff span is active; preserve that observed call tree.
    "vm.kernel_validate_parse": "vm.profile_prepare",
    **{f"vm.{name}": "vm.domain_artifact" for name in (
        "member_validate_header", "artifact_cache_lookup", "domain_parse_verify", "artifact_identity_lookup")}}
REPEATED = {"vm.domain_artifact", "vm.member_validate_header", "vm.artifact_cache_lookup", "vm.domain_parse_verify", "vm.artifact_identity_lookup"}
PARENTS.update({"vm.terminal_projection": "chain.vm_execute", "vm.result_encode": "chain.vm_execute",
    "vm.reclaim": "chain.vm_cleanup", "vm.release_session": "chain.vm_cleanup",
    "chain.rejected_fee_prepare": "chain.rejected_fee_commit",
    # ExecutionCore separates preparation from actual commit; retain the old
    # parent for frozen pre-split evidence and accept the new synchronous root.
    "chain.rejected_ledger_commit": {"chain.rejected_fee_commit", "chain.transaction"}})
# commit_pending runs inside execution_core's fee_ledger_commit scope.
# Historical root-parent records require their historical validator.
PARENTS["ledger.publish_business"] = "chain.fee_ledger_commit"
FAILURE_SOURCES = {"ledger.abort_accepted", "ledger.interpreter_out_of_gas", "ledger.hcall_out_of_gas"}
PARENTS.update({"ledger.abort_request": "vm.run_to_exit",
    **{f"ledger.abort_{part}": "ledger.abort_request" for part in ("read", "validate", "materialize")}})
# Invalid abort requests may return a status and be retried by the guest.
REPEATED.update(name for name in PARENTS if name.startswith("ledger.abort_"))
PARENTS.update({"ledger.import_tx":"vm.run_to_exit", "ledger.stage_request":"vm.run_to_exit",
    **{f"ledger.stage_{part}":"ledger.stage_request" for part in ("read", "validate", "materialize")},
    **{f"ledger.stage_{part}":"ledger.stage_materialize" for part in
       ("authority", "write_watch", "events", "return", "objects")},
    **{name:"chain.vm_prepare" for name in ("chain.cold_preparation_reset", "vm.cold_factory_reset", "vm.engine_build", "vm.engine_reuse")}})
REPEATED.update(name for name in PARENTS if name.startswith("ledger.stage_") or name == "ledger.import_tx")
PARENTS.update({"chain.deploy_" + name: "chain.deploy" for name in ("validate", "normalize", "publish")})
REPEATED.update(("chain.deploy_validate", "chain.deploy_normalize"))

# Bounded aggregate buckets from the SAME host monotonic recorder. These
# partition run_to_exit's exclusive interval; they are never extra wall time.
EXECUTION_PARTITION_NAMES = {"guest.execute", "kernel.unclassified", "kernel.auth/security",
    *("kernel." + name for name in ("entry", "domain/frame", "auth", "ipc/transport",
                                    "copy/materialize", "view/map", "effect", "load"))}

# VM mechanism guards use the same host recorder/clock. Their dynamic nesting
# follows real HCALL/frame/reclaim paths; exclusive accounting below subtracts
# every child, including ledger calls inside the effect terminal boundary.
VM_MECHANISMS = {"vm." + name for name in (
    "entry_ecall", "domain_frame", "domain_frame_authority", "auth_grant",
    "copy_materialize", "copy_materialize_span", "effect_commit_abort", "view_map_publish",
    "eviction_rebuild", "eviction_restore", "eviction_restore_store", "eviction_evict", "reclaim_reset",
    "transport_install", "transport_flush", "transport_discard")}
for name in VM_MECHANISMS:
    PARENTS[name] = VM_MECHANISMS | {"vm.run_to_exit", "vm.bootstrap", "vm.reclaim", "vm.release_session"}
PARENTS["vm.transport_discard"] = PARENTS["vm.transport_discard"] | {"chain.vm_execute"}
REPEATED.update(VM_MECHANISMS)
for name in ("ledger.stage_request", "ledger.abort_request"):
    PARENTS[name] = {"vm.run_to_exit", "vm.effect_commit_abort"}
# The ledger resolves guest materials synchronously inside its own stages.
# Keep these observed return edges explicit, not a blanket ledger wildcard.
for name, parents in {
    "vm.copy_materialize": {"ledger.stage_read", "ledger.stage_events", "ledger.stage_return",
                            "ledger.abort_read", "ledger.abort_materialize"},
    "vm.copy_materialize_span": {"ledger.stage_objects"},
    "vm.auth_grant": {"ledger.stage_authority", "ledger.stage_objects"},
    "vm.domain_frame_authority": {"ledger.stage_authority", "ledger.stage_objects"},
}.items():
    PARENTS[name] = PARENTS[name] | parents

COMPARISONS = {
    "probe": ("off", "coarse-v1"),
    "probe-count": ("off", "count"),
    "probe-trace": ("off", "trace"),
    "formal-loop": ("reference-with-step-quiet", "formal-specialized-quiet"),
    "static-validation": ("static-full", "static-verified-arc"),
    "reference-aa": ("reference-a", "reference-b"),
    "cold-rebuild": ("retained", "cold-rebuild"),
    "direct-copy": ("transport-reference", "direct-copy"),
    "ipc-copy": ("transport-reference", "ipc-copy"),
    # Separate processes, same execution path; only the stage observer changes.
    **{condition + "-count": (condition, "count") for condition in
       ("cold-rebuild", "transport-reference", "direct-copy", "ipc-copy")},
}


def comparison_arms(comparison):
    require(comparison in COMPARISONS, "unknown comparison")
    return COMPARISONS[comparison]


def stage_limits(observation):
    schema = observation.get("schema")
    if schema == "txplane.host-stages.v1":
        require("span_capacity" not in observation and "count_capacity" not in observation,
                "legacy stage capacity cannot change")
        return 256, 256
    capacities = {"txplane.host-stages.v2": 512, "txplane.host-stages.v3": 1024}
    require(schema in capacities, "unknown Host stage schema")
    require(type(observation.get("span_capacity")) is int and observation["span_capacity"] == capacities[schema]
            and type(observation.get("count_capacity")) is int and observation["count_capacity"] == 256,
            "wrong fine stage capacity")
    return capacities[schema], 256


def validate_counts(sequence):
    require(not has_symbol_timing(sequence), "count probe cannot contain exclusive symbol diagnostics")
    observation = sequence.get("host_stages", {})
    _, count_capacity = stage_limits(observation)
    require(observation.get("probe") == "count"
            and observation.get("clock") == "count-only; no stage clock"
            and observation.get("background") == "not-observed"
            and isinstance(observation.get("thread_id"), str) and observation["thread_id"],
            "missing/unknown count-only observation")
    records = observation.get("transactions")
    require(isinstance(records, list) and len(records) == len(sequence["transactions"]) <= 4096,
            "missing/extra counter transactions")
    for record, tx in zip(records, sequence["transactions"]):
        require(record.get("error", "missing") is None and record.get("spans") == []
                and record.get("failure_boundary") is None and "execution_partitions" not in record,
                "count probe contains timing or truncation")
        require(record.get("transaction_id") == tx["receipt"]["transaction_id"]
                and all(record.get(k) == tx[k] for k in ("service_start_ns", "service_end_ns")),
                "counter transaction/window differs")
        counts = record.get("counts")
        require(isinstance(counts, list) and 1 <= len(counts) <= count_capacity, "missing/oversized counters")
        names = set()
        for row in counts:
            require(set(row) == {"name", "count"} and isinstance(row["name"], str) and row["name"]
                    and row["name"] not in names and type(row["count"]) is int and row["count"] > 0,
                    "invalid/duplicate counter")
            names.add(row["name"])
    return [None] * len(records)


def _execution_partitions(record, spans, children, costs, symbol_map=None):
    if "execution_partitions" not in record:
        return
    partitions = record["execution_partitions"]
    require(isinstance(partitions, list) and len(partitions) <= 1,
            "invalid/oversized execution partitions")
    for partition in partitions:
        fields = {"schema", "parent_span_id", "start_ns", "end_ns", "complete", "error", "rows"}
        if symbol_map is not None:
            fields.add("symbol_timing")
        require(isinstance(partition, dict) and set(partition) == fields
            and partition["schema"] == "txplane.execution-partition.v1",
            "unknown execution partition schema/clock")
        require(partition["complete"] is True and partition["error"] is None,
                "incomplete/truncated execution partition")
        parent = partition["parent_span_id"]
        require(integer(parent) and parent < len(spans) and spans[parent]["name"] == "vm.run_to_exit",
                "wrong execution partition parent")
        start, end = partition["start_ns"], partition["end_ns"]
        require(integer(start, spans[parent]["start_ns"]) and integer(end, start)
                and end <= spans[parent]["end_ns"], "execution partition outside parent")
        rows = partition["rows"]
        require(isinstance(rows, list) and len(rows) <= len(EXECUTION_PARTITION_NAMES),
                "invalid/oversized execution partition rows")
        names, total = set(), 0
        for row in rows:
            require(isinstance(row, dict) and set(row) == {"name", "exclusive_ns", "segments"}
                    and isinstance(row["name"], str) and row["name"] in EXECUTION_PARTITION_NAMES
                    and row["name"] not in names and integer(row["exclusive_ns"])
                    and integer(row["segments"], 1), "unknown/duplicate/invalid execution partition row")
            names.add(row["name"])
            total += row["exclusive_ns"]
        if symbol_map is not None:
            validate_symbol_rows(partition, symbol_map, EXECUTION_PARTITION_NAMES)
        # Direct children already contain their descendants. Intersect only
        # those intervals with the collector window, subtracting each once.
        excluded = sum(max(0, min(end, spans[c]["end_ns"]) - max(start, spans[c]["start_ns"]))
                       for c in children[parent])
        require(total == end - start - excluded and total <= costs["vm.run_to_exit"],
                "execution partition overlaps host spans or does not reconcile")
        costs["vm.run_to_exit"] -= total
        for row in rows:
            costs[row["name"]] = row["exclusive_ns"]


def validate_stages(sequence):
    symbol_map = validate_symbol_map(sequence)
    observation = sequence.get("host_stages", {})
    span_capacity, _ = stage_limits(observation)
    require(observation.get("probe") in ("coarse-v1", "trace"),
            "missing/unknown Host stage observation")
    require(observation.get("clock") == "sequence-relative std::time::Instant nanoseconds"
            and observation.get("background") == "not-observed" and
            isinstance(observation.get("thread_id"), str) and observation["thread_id"], "unknown stage clock/thread")
    records, rows = observation.get("transactions"), sequence["transactions"]
    require(isinstance(records, list) and len(records) == len(rows) <= 4096, "missing/extra stage transactions")
    costs = []
    for record, row in zip(records, rows):
        require(record.get("error", "missing") is None, "incomplete/truncated Host stages")
        require(type(record.get("transaction_id")) is int and record["transaction_id"] == row["receipt"]["transaction_id"],
                "stage transaction identity mismatch")
        start, end = row["service_start_ns"], row["service_end_ns"]
        require(encoded([record.get("service_start_ns"), record.get("service_end_ns")]) == encoded([start, end]),
                "stage service window differs")
        spans = record.get("spans")
        require(isinstance(spans, list) and 1 <= len(spans) <= span_capacity, "missing/oversized spans")
        children, names = defaultdict(list), set()
        for index, span in enumerate(spans):
            require(type(span.get("span_id")) is int and span["span_id"] == index, "duplicate/out-of-order span ID")
            parent, name = span.get("parent_span_id"), span.get("name")
            require(name in PARENTS and (name not in names or name in REPEATED), "unknown/duplicate stage name")
            names.add(name)
            require(parent is None or (integer(parent) and parent < index), "invalid parent span ID")
            expected = PARENTS[name]
            actual = None if parent is None else spans[parent]["name"]
            require(actual in expected if isinstance(expected, set) else actual == expected, "wrong stage parent")
            left, right = (start, end) if parent is None else (spans[parent]["start_ns"], spans[parent]["end_ns"])
            require(integer(span.get("start_ns"), left) and integer(span.get("end_ns"), span["start_ns"])
                    and span["end_ns"] <= right, "span outside parent/service")
            children[parent].append(index)
        require(spans[0]["name"] == "chain.transaction", "missing transaction root")
        for siblings in children.values():
            require(all(spans[a]["end_ns"] <= spans[b]["start_ns"] for a, b in zip(siblings, siblings[1:])),
                    "overlapping/out-of-order sibling spans")
        result = {}
        for index, span in enumerate(spans):
            result[span["name"]] = result.get(span["name"], 0) + span["end_ns"] - span["start_ns"] - sum(
                spans[c]["end_ns"] - spans[c]["start_ns"] for c in children[index])
        result["service.residual"] = end - start - sum(spans[c]["end_ns"] - spans[c]["start_ns"] for c in children[None])
        if symbol_map is not None and "vm.run_to_exit" in names:
            require(record.get("execution_partitions"), "missing executed symbol diagnostic partition")
        _execution_partitions(record, spans, children, result, symbol_map)
        require(all(v >= 0 for v in result.values()) and sum(result.values()) == end - start, "exclusive stages do not reconcile")
        marker = record.get("failure_boundary")
        if marker is not None:
            require(isinstance(marker, dict) and marker.get("source") in FAILURE_SOURCES
                    and integer(marker.get("at_ns"), start) and marker["at_ns"] <= end,
                    "invalid failure boundary")
            require(row["receipt"]["raw_status"].startswith("Rejected("), "failure boundary on committed transaction")
            require(any(s["name"] == "vm.run_to_exit" and s["start_ns"] <= marker["at_ns"] <= s["end_ns"]
                        for s in spans), "failure boundary outside interpreter")
        # Successful VM calls and the expected guest rejections must have run the
        # interpreter. An absent phase is not a fabricated zero-duration sample.
        if row["role"] != "deploy" and row["receipt"]["native_instructions"] > 0:
            require("vm.run_to_exit" in names and "chain.vm_cleanup" in names, "missing actual VM execution/cleanup")
        costs.append(result)
    return costs


def guest_failure_observation(receipt):
    """Independent diagnostic process only; never added to Host G3 costs."""
    value = (receipt.get("workload_observation") or {}).get("failure_observation")
    if value is None:
        return {"status": "NOT_OBSERVED"}
    require(value.get("schema") == "txplane.failure-observation.v1" and value.get("error") is None,
            "invalid guest failure observation")
    markers = value["markers"]
    require(len(markers) <= 16, "failure observation exceeds bound")
    previous, by_name = -1, {}
    for marker in markers:
        name, stamp, pc = marker["name"], marker["at_ns"], marker["pc"]
        require(type(stamp) is int and stamp >= previous and type(pc) is int and 0 <= pc < 2**32,
                "invalid failure marker clock/PC")
        require(name not in by_name and name in ("user.panic", "guest.discard.begin", "guest.discard.end",
                "guest.effect_abort_hcall", "vm.out_of_gas_terminal"), "unknown/duplicate failure marker")
        previous = stamp; by_name[name] = stamp
    begin, end = by_name.get("guest.discard.begin"), by_name.get("guest.discard.end")
    require((begin is None) == (end is None), "incomplete discard interval")
    if begin is not None:
        require(begin <= end <= by_name.get("guest.effect_abort_hcall", -1), "discard/abort order changed")
        labels = value.get("discard_labels")
        require(isinstance(labels, list) and len(labels) == 2 and labels[0] < labels[1], "missing discard symbol provenance")
        require(next(m["pc"] for m in markers if m["name"] == "guest.discard.begin") == labels[0],
                "discard PC differs from frozen Kernel symbol")
    if "user.panic" in by_name and begin is not None:
        require(by_name["user.panic"] <= begin, "panic after discard")
    return {"status": "DIAGNOSTIC_ONLY", "markers": markers,
        "event_write_epoch_discard_ns": None if begin is None else end-begin,
        "panic_request_to_discard_ns": None if begin is None or "user.panic" not in by_name else begin-by_name["user.panic"],
        "scope": "EventLog/EventArena and WriteEpoch routine including return; NOT all rollback; OOG may bypass Guest discard"}


def failure_termination(sequence):
    """Slice existing spans, never add this overlapping envelope to G3 totals.

    The accepted abort boundary excludes earlier guest rollback and abort decode.
    Missing markers in historical/unsupported paths remain explicitly unobserved.
    """
    exclusive = validate_stages(sequence)
    result = []
    for tx, record, costs in zip(sequence["transactions"], sequence["host_stages"]["transactions"], exclusive):
        if not tx["receipt"]["raw_status"].startswith("Rejected("):
            continue
        row = {"transaction_id": tx["receipt"]["transaction_id"], "role": tx["role"],
               "raw_status": tx["receipt"]["raw_status"], "lifecycle_phase": tx["lifecycle_phase"],
               "guest_failure_onset": "NOT_OBSERVED", "guest_effect_discard": "NOT_SEPARATELY_OBSERVED"}
        failure = tx["receipt"].get("failure") or {}
        row["failure_class"] = {key: failure.get(key) for key in ("kind", "error_code", "source_frame_id", "source_contract_handle")}
        row["abort_processing_exclusive_ns"] = {name: value for name, value in costs.items()
                                                 if name.startswith("ledger.abort_")} or None
        row["abort_scope"] = "Host request/read/validate/materialize; overlaps service, not guest rollback or post-terminal slice"
        marker = record.get("failure_boundary")
        if marker is None:
            result.append({**row, "status": "NOT_OBSERVED", "total_ns": None, "exclusive_ns": None})
            continue
        start, end = marker["at_ns"], record["service_end_ns"]
        spans = record["spans"]
        duration = lambda s: max(0, min(s["end_ns"], end) - max(s["start_ns"], start))
        costs = defaultdict(int)
        for s in spans:
            if s["end_ns"] < start:
                continue
            costs[s["name"]] += duration(s) - sum(duration(c) for c in spans if c["parent_span_id"] == s["span_id"])
        costs["service.residual"] = end - start - sum(duration(s) for s in spans if s["parent_span_id"] is None)
        require(all(v >= 0 for v in costs.values()) and sum(costs.values()) == end-start,
                "failure termination slices do not reconcile")
        result.append({**row, "status": "HOST_TERMINAL_BOUNDARY_OBSERVED", "source": marker["source"],
                       "start_ns": start, "end_ns": end, "total_ns": end-start, "exclusive_ns": dict(costs)})
    return result


def ecdf(values):
    """Exact step points; ties contribute their full mass. No smoothing."""
    counts = defaultdict(int)
    for value in values:
        require(integer(value, 1), "invalid latency")
        counts[value] += 1
    seen, points = 0, []
    for value, count in sorted(counts.items()):
        seen += count
        points.append({"latency_ns": value, "cumulative_count": seen, "sample_count": len(values),
                       "cdf": seen / len(values)})
    return points


def analyze(samples, comparison="probe"):
    baseline, candidate = comparison_arms(comparison)
    backends = observed_backends([item["sequence"] for item in samples])
    groups, pairs = defaultdict(list), defaultdict(dict)
    processes = set()
    for item in samples:
        sequence, probe = item["sequence"], item["probe"]
        require(not has_symbol_timing(sequence), "exclusive symbol timing is diagnostic-only, not stage analysis evidence")
        require(probe in (baseline, candidate), "unknown arm")
        process = sequence["process_instance_id"]
        require(process not in processes, "paired sequences must use independent processes")
        processes.add(process)
        key = (sequence["cell_id"], sequence["seed"], sequence["repetition"])
        require(probe not in pairs[key], "duplicate pair side")
        pairs[key][probe] = sequence
        stages = (validate_counts(sequence) if probe == "count" else
                  validate_stages(sequence) if probe != "off" else [None] * len(sequence["transactions"]))
        for row, cost in zip(sequence["transactions"], stages):
            if row["role"] not in ("measure", "recovery"):
                continue
            category = (sequence["cell_id"], probe, row["role"], row["receipt"]["raw_status"], row["lifecycle_phase"])
            groups[category].append((process, row["service_end_ns"] - row["service_start_ns"], cost))
    failures = [{"cell_id": s["sequence"]["cell_id"], "process_instance_id": s["sequence"]["process_instance_id"],
                 "probe": s["probe"], **row} for s in samples if s["probe"] not in ("off", "count")
                for row in failure_termination(s["sequence"])]
    absolute, cdfs = [], []
    for category, rows in sorted(groups.items()):
        cell, probe, role, status, phase = category
        identity = dict(cell_id=cell, probe=probe, role=role, raw_status=status, lifecycle_phase=phase)
        total = sum(r[1] for r in rows)
        sequence_count = len({r[0] for r in rows})
        cdfs.append({**identity, "sample_count": len(rows), "independent_sequences": sequence_count,
                     "latencies_ns": sorted(r[1] for r in rows), "points": ecdf([r[1] for r in rows]),
                     "p95_ns": None, "p99_ns": None, "tail_status": "NOT_CALIBRATED"})
        if probe in ("off", "count"):
            continue
        names = sorted({name for _, _, cost in rows for name in cost})
        totals = {name: sum(cost.get(name, 0) for _, _, cost in rows) for name in names}
        require(sum(totals.values()) == total, "G3 aggregate does not reconcile")
        absolute.append({**identity, "transactions": len(rows), "independent_sequences": sequence_count,
            "service_total_ns": total, "service_mean_ns": float(Fraction(total, len(rows))),
            "stages": [{"name": name, "exclusive_total_ns": totals[name],
                "mean_ns": float(Fraction(totals[name], len(rows))),
                "observed_transactions": sum(name in cost for _, _, cost in rows)} for name in names]})
    overhead = defaultdict(list)
    pair_rows = []
    for (cell, seed, repeat), sides in sorted(pairs.items()):
        require(set(sides) == {baseline, candidate}, "incomplete comparison pair")
        # Do not average success and failure, first invocation and reused session,
        # or recovery and primary transactions into one overhead number.
        strata = defaultdict(lambda: defaultdict(list))
        for probe, sequence in sides.items():
            for tx in sequence["transactions"]:
                if tx["role"] in ("measure", "recovery"):
                    strata[(tx["role"], tx["receipt"]["raw_status"], tx["lifecycle_phase"])][probe].append(
                        tx["service_end_ns"] - tx["service_start_ns"])
        for (role, status, phase), values in strata.items():
            require(set(values) == {baseline, candidate} and len(values[baseline]) == len(values[candidate]),
                    "pair lifecycle/result/sample count differs")
            off, on = (statistics.mean(values[p]) for p in (baseline, candidate))
            delta = (on - off) / off * 100
            category = (cell, role, status, phase)
            overhead[category].append(delta)
            pair_rows.append(dict(cell_id=cell, seed=seed, repetition=repeat, role=role, raw_status=status,
                lifecycle_phase=phase, off_mean_ns=off, on_mean_ns=on, delta_ns=on-off, delta_percent=delta))
    return {"schema": "txplane.host-stage-analysis.v1", "science_pass": False,
        "comparison": comparison, "baseline": baseline, "candidate": candidate,
        "pair_columns": "off/on mean columns denote baseline/candidate; positive delta is added latency, not improvement",
        "qualification": "ENGINEERING_NOT_CALIBRATED" if pairs and all(len(v) >= 7 for v in overhead.values()) else "DIAGNOSTIC_INSUFFICIENT_REPEATS",
        "weighting": "G3 arithmetic mean of the SAME transactions in each cell/result/role/lifecycle; exact integer totals retained",
        "limitations": [{"probe": "probe diagnostic, not optimization benefit",
            "probe-count": "count-only site observation; no stage-clock attribution",
            "probe-trace": "timed span trace at the same observation sites; not instruction trace",
            "formal-loop": "OPT-003 formal-loop comparison only; both arms quiet and stage-instrumented",
            "static-validation": "OPT-001 immutable Arc structural-validation reuse only; not all static hash cleanup",
            "reference-aa": "same implementation in both arms; calibration, never optimization benefit",
            "cold-rebuild": "B-COLD versus retained engine/materials; reset inside service, same ledger; not optimization superiority",
            "direct-copy": "temporary input receiver versus original bytes; actual consumption and writeback checked",
            "ipc-copy": "object receiver through intermediate buffer versus original pages; actual consumption checked; not zero-copy superiority",
            **{c + "-count": "same execution condition, independent timed/count observers; not optimization superiority"
               for c in ("cold-rebuild", "transport-reference", "direct-copy", "ipc-copy")}}[comparison], "no fixed probe-overhead subtraction",
            "single synchronous thread only; background work not observed", "vm.run_to_exit includes synchronous HCALLs",
            "chain.transaction is exclusive runner overhead; service.residual is uncovered service time",
            "failure total is not rollback cost; Host terminal boundary excludes earlier guest failure handling",
            "no PMU/hardware-specific cost or calibrated tails; backend identity is separate; RSS is a diagnostic sample"],
        "memory_backends": sorted(backends),
        "failure_termination": failures,
        "absolute": absolute, "ecdfs": cdfs, "pairs": pair_rows,
        "overhead": [dict(cell_id=key[0], role=key[1], raw_status=key[2], lifecycle_phase=key[3],
            independent_pairs=len(values), median_delta_percent=statistics.median(values),
            q25_delta_percent=quantile(values, .25), q75_delta_percent=quantile(values, .75))
            for key, values in sorted(overhead.items())]}
