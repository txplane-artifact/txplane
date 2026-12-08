"""Declared lifecycle obligations, kept separate from observation and admission.

The caller must already have validated the sequence against its frozen request.
The recorded request hash links this inventory to that validation; this module
neither authenticates a missing request nor proves runtime path completeness.
"""
from copy import deepcopy

from lifecycle_protocol import PLAN_SCHEMA, FRESH_PLAN_SCHEMA
from t6_scan import encoded, sha

SCHEMA = "txplane.e06-lifecycle-applicability.v1"
OBSERVATIONS = {
    "prepare": "one_time_preparation",
    "per-transaction preparation": "per_transaction_preparation",
    "host prepare": "phases.prepare",
    "activate": "phases.activate",
    "first transaction": "phases.first transaction",
    "steady state": "phases.steady state",
    "reclaim/reset": "phases.reclaim/reset",
    "eviction/rebuild": "phases.eviction/rebuild",
    "recovery": "phases.recovery",
    "amortized cost": "phases.amortized cost",
    "amortized e2e": "phases.amortized e2e",
}


def _hash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _row(phase, obligation, reason, **details):
    return {"phase": phase, "obligation": obligation, "reason": reason,
            "observation_path": OBSERVATIONS[phase], **details}


def inventory(sequence, arm, *, validated_lifecycle):
    """Derive obligations only from validated v2 boundaries and bound metadata.

    No receipt outcome or observed duration chooses applicability. Expected IDs
    come from the complete validated transaction membership, never the declared
    denominator alone. The denominator selects only amortized e2e's divisor.
    """
    configuration = sequence.get("configuration")
    execution = sequence.get("execution_request")
    configuration = configuration if isinstance(configuration, dict) else {}
    execution = execution if isinstance(execution, dict) else {}
    activation = sequence.get("activation")
    activation = activation if isinstance(activation, dict) else {}
    plan = sequence.get("lifecycle_cost_plan")
    fresh = isinstance(plan, dict) and plan.get("schema") == FRESH_PLAN_SCHEMA
    transactions = [{"transaction_id": row.get("published_transaction_id") if fresh else row.get("receipt", {}).get("transaction_id"), "role": row.get("role")}
                    for row in sequence.get("transactions", [])]
    probe = configuration.get("host_stage_probe")
    inputs = {"module_sha256": activation.get("module_sha256"), "transactions": transactions,
              "host_stage_probe": probe, "lifecycle_plan_schema": plan.get("schema") if isinstance(plan, dict) else None,
              "lifecycle_plan_sha256": sha(encoded(plan)) if isinstance(plan, dict) else None,
              "denominator_transaction_ids": deepcopy(plan.get("denominator", {}).get("transaction_ids"))
                  if isinstance(plan, dict) and isinstance(plan.get("denominator"), dict) else None}
    result = {"schema": SCHEMA, "status": "INVENTORY_ONLY", "cell_id": sequence.get("cell_id"), "arm": arm,
              "sequence_id": sequence.get("sequence_id"), "process_instance_id": sequence.get("process_instance_id"),
              "request_sha256": sequence.get("request_sha256"), "policy_inputs": inputs,
              "input_validation_scope": "v2 lifecycle boundaries and consistent sequence configuration; frozen-request authentication is required upstream",
              "formal_policy_integrated": False, "gate_exemptions_applied": False}
    blockers = []
    if validated_lifecycle is None or inputs["lifecycle_plan_schema"] not in (PLAN_SCHEMA, FRESH_PLAN_SCHEMA):
        blockers.append("no validated lifecycle declaration and complete boundary")
    if not _hash(result["request_sha256"]):
        blockers.append("missing valid frozen request SHA256 linkage")
    if (not configuration or execution.get("configuration") != configuration
            or configuration.get("probe_policy") != "workload-measurement"):
        blockers.append("missing or inconsistent validated execution configuration")
    if probe not in (None, "count", "coarse-v1", "trace"):
        blockers.append("unsupported host stage probe")
    if inputs["module_sha256"] is not None and not _hash(inputs["module_sha256"]):
        blockers.append("invalid activated module SHA256 linkage")
    if blockers:
        result["obligations"] = [_row(phase, "UNPROVEN", "; ".join(blockers)) for phase in OBSERVATIONS]
        return result

    all_ids = [row["transaction_id"] for row in transactions]
    first = all_ids[1:2]
    steady = [row["transaction_id"] for row in transactions[2:] if row["role"] != "recovery"]
    recovery = [row["transaction_id"] for row in transactions if row["role"] == "recovery"]
    timed_host = probe in ("coarse-v1", "trace")
    host_obligation = "REQUIRED" if timed_host else "INTENTIONALLY_UNMEASURED"
    host_reason = ("frozen configuration requests Host span timing; an observation is still required"
                   if timed_host else "this arm requests no Host span timing; a separately bound paired timing arm is still required")
    module = inputs["module_sha256"] is not None
    result["obligations"] = [
        _row("prepare", "REQUIRED", "v2 numerator includes setup and module registration; distinct from legacy per-transaction Host prepare"),
        _row("per-transaction preparation", "REQUIRED", "v2 requires preparation boundaries for every published transaction",
             expected_transaction_ids=all_ids),
        _row("host prepare", host_obligation, host_reason, expected_transaction_ids=all_ids,
             required_observation_source="host_stages.exclusive_named_span", paired_timing_required=not timed_host),
        _row("activate", "REQUIRED" if module else "NOT_APPLICABLE",
             "frozen module input schedules one shared real activation barrier" if module else
             "validated bounded workload has no module input or governance step; no activation duration is inferred",
             **({"expected_events": 1} if module else {})),
        _row("first transaction", "REQUIRED" if first else "NOT_APPLICABLE",
             "first-invoke identity follows the first frozen step, including a planned warmup",
             expected_transaction_ids=first),
        _row("steady state", "REQUIRED" if steady else "NOT_APPLICABLE",
             "existing ledger semantics include post-first non-recovery steps; the explicit ID list discloses warmups",
             expected_transaction_ids=steady),
        _row("reclaim/reset", host_obligation, host_reason, expected_transaction_ids=all_ids,
             required_observation_source="host_stages.exclusive_named_span", paired_timing_required=not timed_host),
        _row("eviction/rebuild", "UNPROVEN", "v2 lacks a frozen eviction trigger and complete event proof; absent spans cannot prove non-applicability"),
        _row("recovery", "REQUIRED" if recovery else "NOT_APPLICABLE",
             "frozen validated recovery-role IDs require direct service observations" if recovery else
             "no recovery role in this validated schedule; this does not exempt required failure/recovery matrix scenarios",
             expected_transaction_ids=recovery),
        _row("amortized cost", "NOT_APPLICABLE", "legacy partial preparation allocation is superseded in v2; its raw status and existing gate obligation remain unchanged",
             superseded_by="amortized e2e"),
        _row("amortized e2e", "REQUIRED", "complete v2 sequence numerator divided by exactly the validated measure-role IDs",
             expected_transaction_ids=deepcopy(validated_lifecycle["denominator_transaction_ids"])),
    ]
    if fresh:
        inputs["fresh_sessions"] = deepcopy(plan["sessions"])
        inputs["session_policy"] = deepcopy(plan["session_policy"])
        inputs["host_stage_publication"] = "first deployment and all invocations; other deployments have lifecycle boundaries, not published Host stage partitions"
        result["input_validation_scope"] = "v3 fresh session boundaries, published/local IDs and consistent sequence configuration; frozen-request authentication is required upstream"
        obligations = {row["phase"]: row for row in result["obligations"]}
        obligations["prepare"].update(reason="one-time artifact setup is separate from every fresh runner setup",
            additional_required_observation_path="per_session_preparation", expected_sessions=len(plan["sessions"]))
        obligations["per-transaction preparation"].update(reason="every session requires deployment and invocation preparation, including hidden deployments",
            expected_local_transactions=[{"published_transaction_id": s["published_transaction_id"],
                "receipt_transaction_ids": [1, 2]} for s in plan["sessions"]])
        obligations["first transaction"].update(expected_transaction_ids=all_ids[1:],
            reason="every frozen session contains exactly one first invocation, including warmup sessions")
        obligations["steady state"].update(obligation="NOT_APPLICABLE", expected_transaction_ids=[],
            reason="fresh ledger per invoke has no second invocation on any runner")
        obligations["activate"].update(reason="v3 explicitly excludes module input; no activation duration is inferred")
        obligations["recovery"].update(reason="v3 explicitly excludes recovery; this does not exempt failure/recovery matrix scenarios")
        obligations["eviction/rebuild"].update(reason="fresh runner creation does not prove eviction trigger/event completeness")
        obligations["amortized cost"].update(reason="legacy partial allocation is superseded by complete fresh e2e; raw status and gate remain unchanged")
        obligations["amortized e2e"].update(reason="complete v3 numerator includes all deployments and runner drops; divisor is unique published measure IDs")
    return result


def summarize(records):
    """Keep each cell/arm inventory visible; apply no coverage exemptions."""
    inventories = []
    for record in records:
        value = record.get("applicability")
        if value is None:
            value = {"schema": SCHEMA, "status": "INVENTORY_ONLY", "request_sha256": None,
                     **{key: record.get(key) for key in ("cell_id", "arm", "sequence_id", "process_instance_id")},
                     "policy_inputs": None, "formal_policy_integrated": False, "gate_exemptions_applied": False,
                     "obligations": [_row(phase, "UNPROVEN", "legacy summary lacks validated raw policy inputs")
                                     for phase in OBSERVATIONS]}
        inventories.append(value)
    return {"schema": SCHEMA, "status": "INVENTORY_ONLY", "formal_policy_integrated": False,
            "gate_exemptions_applied": False, "records": inventories,
            "remaining_proof": ["versioned formal applicability policy and request authentication",
                                "paired timing linkage and eviction trigger/event completeness",
                                "admission integration without deleting missing observations"]}
