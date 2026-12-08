"""E06 lifecycle cost ledger.

This module deliberately keeps lifecycle accounting separate from optimization
claims.  A value is emitted only when it comes from a recorded service boundary
or a named Host span in the same sequence.  In particular, it never computes a
phase by subtracting other phases from whole-VM time.
"""
from lifecycle_applicability import inventory as applicability_inventory, summarize as applicability_summary
from lifecycle_protocol import validate_observation
from stage_stats import validate_stages
from t6_scan import integer, require


PHASES = (
    "prepare",
    "activate",
    "first transaction",
    "steady state",
    "reclaim/reset",
    "eviction/rebuild",
    "recovery",
    "amortized cost",
    "amortized e2e",
)

# These are named, mutually exclusive Host-stage residuals from validate_stages.
# Nested spans are already reduced to their exclusive duration by that validator.
PREPARE_SITES = {
    "chain.input_prepare", "chain.vm_prepare", "chain.preload_materials",
    "vm.profile_prepare", "vm.kernel_validate_parse", "vm.bootstrap",
    "vm.domain_artifact", "vm.member_validate_header", "vm.artifact_cache_lookup",
    "vm.domain_parse_verify", "vm.artifact_identity_lookup",
    "chain.cold_preparation_reset", "vm.cold_factory_reset",
    "vm.engine_build", "vm.engine_reuse",
}
RECLAIM_SITES = {"chain.vm_cleanup", "vm.reclaim", "vm.release_session", "vm.reclaim_reset"}
EVICTION_SITES = {
    "vm.eviction_rebuild", "vm.eviction_restore", "vm.eviction_restore_store", "vm.eviction_evict",
    "eviction.rebuild.inclusive_ns", "eviction.restore.inclusive_ns",
    "eviction.restore_store.inclusive_ns", "eviction.evict.inclusive_ns",
}

E07_HANDOFF = {
    "scope": "optimization claims are outside E06 lifecycle accounting",
    "owner": "E07 paired baselines",
    "excluded": [
        "cache hit/miss benefit",
        "page sharing benefit",
        "lazy cleanup benefit",
        "write-watch benefit",
    ],
    "rule": "these effects require independent paired baselines; they are not subtracted from E06 phases",
}


def _phase(status, *, source=None, values=None, reason=None):
    values = list(values or [])
    row = {
        "status": status,
        "source": source,
        "sample_count": len(values),
        "cost_ns": values if values else None,
        "total_ns": sum(values) if values else None,
    }
    if reason is not None:
        row["reason"] = reason
    return row


def _activation_observations(sequence):
    """Return explicitly timed activation barriers, never config digest deltas."""
    values = []
    candidates = []
    # Prefer one sequence-level barrier.  Residency records may repeat the
    # same barrier on the activation transaction; scanning both would double
    # count it.  Fall back to the transaction record only when no direct
    # sequence-level timing exists.
    if isinstance(sequence.get("activation_observation"), dict):
        candidates = [sequence["activation_observation"]]
    else:
        activation = sequence.get("activation")
        sequence_timed = activation if isinstance(activation, dict) and {
            "start_ns", "end_ns"} <= activation.keys() else None
        if sequence_timed is not None:
            candidates = [sequence_timed]
        else:
            for tx in sequence.get("transactions", []):
                candidate = tx.get("activation_observation") or tx.get("activation")
                if isinstance(candidate, dict):
                    candidates.append(candidate)
    for value in candidates:
        if not isinstance(value, dict):
            continue
        start, end = value.get("start_ns"), value.get("end_ns")
        if start is None and end is None:
            # A before/active/final configuration digest is identity evidence,
            # not a timed activation observation.
            continue
        require(integer(start) and integer(end, start) and end > start,
                "invalid direct activation observation")
        values.append(end - start)
    return values


def _stage_observation_costs(sequence, stage):
    """Read an actual inclusive operation span, never an event/count as time."""
    values = []
    for tx in sequence.get("transactions", []):
        observation = (tx.get("receipt", {}).get("workload_observation") or {}).get("stage_observation")
        if not isinstance(observation, dict):
            continue
        for record in observation.get("records", []):
            if record.get("stage") == stage and record.get("span_samples", 0) > 0:
                require(integer(record.get("total_ns")) and record["total_ns"] > 0,
                        f"invalid {stage} direct span observation")
                values.append(record["total_ns"])
    return values


def _sequence(sequence, arm):
    complete = validate_observation(sequence)
    transactions = sequence.get("transactions")
    require(isinstance(transactions, list), "lifecycle sequence has no transactions")
    phases = {name: _phase("NOT_OBSERVED", reason="no direct observation") for name in PHASES}

    first = []
    steady = []
    recovery = []
    for tx in transactions:
        start, end = tx.get("service_start_ns"), tx.get("service_end_ns")
        if not (integer(start) and integer(end, start) and end > start):
            continue
        value = end - start
        role = tx.get("role")
        lifecycle = tx.get("lifecycle_phase")
        if lifecycle == "first-invoke":
            first.append(value)
        elif lifecycle in ("materials-reused-new-session", "steady-state") and role != "recovery":
            steady.append(value)
        if role == "recovery" or lifecycle == "recovery":
            recovery.append(value)

    if first:
        phases["first transaction"] = _phase("OBSERVED_DIRECT", source="transaction.service", values=first)
    if steady:
        phases["steady state"] = _phase("OBSERVED_DIRECT", source="transaction.service", values=steady)
    if recovery:
        phases["recovery"] = _phase("OBSERVED_DIRECT", source="transaction.service", values=recovery)

    host = sequence.get("host_stages")
    host_reclaim, host_eviction = False, False
    if isinstance(host, dict) and host.get("schema") in ("txplane.host-stages.v1", "txplane.host-stages.v2") and host.get("probe") != "count":
        costs = validate_stages(sequence)
        prepare, reclaim, eviction = [], [], []
        for cost in costs:
            p = sum(value for name, value in cost.items() if name in PREPARE_SITES)
            r = sum(value for name, value in cost.items() if name in RECLAIM_SITES)
            e = sum(value for name, value in cost.items() if name in EVICTION_SITES)
            if p:
                prepare.append(p)
            if r:
                reclaim.append(r)
            if e:
                eviction.append(e)
        if prepare:
            phases["prepare"] = _phase("OBSERVED_DIRECT", source="host_stages.exclusive_named_span", values=prepare)
        if reclaim:
            phases["reclaim/reset"] = _phase("OBSERVED_DIRECT", source="host_stages.exclusive_named_span", values=reclaim)
            host_reclaim = True
        if eviction:
            phases["eviction/rebuild"] = _phase("OBSERVED_DIRECT", source="host_stages.exclusive_named_span", values=eviction)
            host_eviction = True

    # VM-side lifecycle spans are inclusive and diagnostic.  They are useful
    # when no mutually-exclusive Host cleanup span exists, but are never added
    # to the Host ledger or used to claim an optimization benefit.
    if not host_reclaim:
        reclaim = _stage_observation_costs(sequence, "reclaim/reset")
        if reclaim:
            phases["reclaim/reset"] = _phase(
                "OBSERVED_DIRECT", source="stage_observation.inclusive_span", values=reclaim)
    if not host_eviction:
        eviction = _stage_observation_costs(sequence, "eviction/rebuild")
        if eviction:
            phases["eviction/rebuild"] = _phase(
                "OBSERVED_DIRECT", source="stage_observation.inclusive_span", values=eviction)

    activation = _activation_observations(sequence)
    if activation:
        phases["activate"] = _phase("OBSERVED_DIRECT", source="activation.observation", values=activation)
    else:
        phases["activate"] = _phase("NOT_OBSERVED", source=None,
                                     reason="configuration digests are not activation timing")

    # Amortization is intentionally gated on an explicit declaration.  A report
    # must never guess how many steady-state transactions share preparation.
    declared = sequence.get("lifecycle_cost_plan", {}).get("steady_state_transactions")
    observed = len(steady)
    if integer(declared, 1) and declared != observed:
        phases["amortized cost"] = _phase(
            "NOT_COMPUTED", reason=("declared steady-state count differs from direct observations "
                                    f"(declared={declared}, observed={observed})"))
    elif integer(declared, 1) and phases["prepare"]["total_ns"] is not None and activation:
        one_time = (phases["prepare"]["total_ns"] + phases["activate"]["total_ns"] +
                    (phases["eviction/rebuild"]["total_ns"] or 0))
        phases["amortized cost"] = _phase(
            "OBSERVED_DIRECT", source="declared.lifecycle_cost_plan",
            values=[one_time / declared],
        )
        phases["amortized cost"]["steady_state_transactions"] = declared
    else:
        phases["amortized cost"] = _phase(
            "NOT_COMPUTED", reason="requires direct prepare/activate evidence and declared steady-state count")
    phases["amortized cost"]["observed_steady_state_transactions"] = observed

    phases["amortized cost"]["interpretation"] = "legacy partial preparation allocation; not complete e2e"
    one_time = _phase("NOT_OBSERVED", reason="no explicit complete lifecycle boundary")
    per_transaction = _phase("NOT_OBSERVED", reason="no explicit transaction preparation boundary")
    phases["amortized e2e"] = _phase("NOT_COMPUTED", reason="requires versioned plan and complete same-clock sequence boundary")
    if complete is not None:
        phases["amortized e2e"] = _phase("OBSERVED_DIRECT", source="lifecycle_observation.sequence",
                                                 values=[complete["amortized_e2e_ns"]])
        phases["amortized e2e"].update({key: complete[key] for key in (
            "sequence_e2e_ns", "observed_transactions", "denominator_transaction_ids")})
        one_time = _phase("OBSERVED_DIRECT", source="lifecycle_observation.setup_and_module_prepare",
                          values=[complete["one_time_preparation_ns"]])
        one_time["amortized_preparation_ns"] = complete["one_time_preparation_ns"] / complete["observed_transactions"]
        per_transaction = _phase("OBSERVED_DIRECT", source="transaction.prepare_start_to_service_start",
                                 values=complete["per_transaction_preparation_ns"])

    record = {
        "applicability": applicability_inventory(sequence, arm, validated_lifecycle=complete),
        "one_time_preparation": one_time,
        "per_transaction_preparation": per_transaction,
        "sequence_id": sequence.get("sequence_id"),
        "process_instance_id": sequence.get("process_instance_id"),
        "cell_id": sequence.get("cell_id"),
        "seed": sequence.get("seed"),
        "repetition": sequence.get("repetition"),
        "arm": arm,
        "phases": phases,
    }
    if complete is not None and complete.get("mode") == "fresh-ledger-per-invoke":
        one_time["source"] = "lifecycle_observation.setup"
        record["per_session_preparation"] = _phase("OBSERVED_DIRECT", source="lifecycle_observation.sessions.setup",
            values=complete["per_session_preparation_ns"])
        per_transaction["source"] = "lifecycle_observation.sessions.deploy_and_invoke.prepare_to_service"
        per_transaction["includes_hidden_deployments"] = True
        per_transaction["transaction_membership"] = complete["preparation_transaction_membership"]
        phases["amortized e2e"].update({key: complete[key] for key in (
            "mode", "session_count", "deployment_count", "hidden_deployment_count")})
    return record


def analyze(samples):
    """Build a lifecycle ledger from validated same-run sequence evidence."""
    records = [_sequence(item["sequence"], item.get("probe")) for item in samples]
    return summarize(records)


def summarize(records):
    """Reduce validated records identically in serial and parallel processing."""
    aggregate = {}
    coverage = []
    for phase in PHASES:
        direct = [
            value
            for record in records
            for value in (record["phases"][phase].get("cost_ns") or [])
        ]
        independent = {
            record["process_instance_id"]
            for record in records
            if record["phases"][phase]["status"] == "OBSERVED_DIRECT"
        }
        statuses = sorted({record["phases"][phase]["status"] for record in records})
        observed = sum(record["phases"][phase]["status"] == "OBSERVED_DIRECT" for record in records)
        missing = len(records) - observed
        aggregate[phase] = {
            "status": ("PARTIALLY_OBSERVED" if missing else "OBSERVED_DIRECT") if direct else ("NOT_COMPUTED" if phase.startswith("amortized") else "NOT_OBSERVED"),
            "observed_sequences": observed,
            "missing_sequences": missing,
            "expected_sequences": len(records),
            "sources": sorted({record["phases"][phase]["source"] for record in records
                                if record["phases"][phase].get("source")}),
            "sample_count": len(direct),
            "independent_sequences": len(independent),
            "cost_ns": direct if direct else None,
            "total_ns": sum(direct) if direct else None,
            "input_statuses": statuses,
        }
        groups = {}
        for record in records:
            key = (record["cell_id"], record["arm"])
            counts = groups.setdefault(key, {"observed_sequences": 0, "missing_sequences": 0})
            counts["observed_sequences" if record["phases"][phase]["status"] == "OBSERVED_DIRECT" else "missing_sequences"] += 1
        coverage.extend({"cell_id": cell, "arm": arm, "phase": phase, **counts,
                         "expected_sequences": counts["observed_sequences"] + counts["missing_sequences"],
                         "status": (("PARTIALLY_OBSERVED" if counts["missing_sequences"] else "OBSERVED_DIRECT")
                                    if counts["observed_sequences"] else
                                    "NOT_COMPUTED" if phase.startswith("amortized") else "NOT_OBSERVED")}
                        for (cell, arm), counts in groups.items())
    return {
        "schema": "txplane.e06-lifecycle-cost.v1",
        "applicability": applicability_summary(records),
        "coverage": coverage,
        "science_pass": False,
        "status": "DIAGNOSTIC_ONLY",
        "phase_order": list(PHASES),
        "records": records,
        "summary": aggregate,
        "accounting": {
            "method": "direct named spans and direct transaction service boundaries",
            "subtraction_from_whole_vm": False,
            "phases_are_additive": False,
            "missing_value": None,
        },
        "e07_handoff": E07_HANDOFF,
    }
