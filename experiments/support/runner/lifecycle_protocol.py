"""Explicit bounded E06 lifecycle wire contract; legacy data is never upgraded."""
from t6_scan import encoded, integer, require
from execution_protocol import validate_deployed_configuration

PLAN_SCHEMA = "txplane.e06-lifecycle-plan.v2"
OBSERVATION_SCHEMA = "txplane.e06-lifecycle-observation.v1"
CLOCK = "process-relative std::time::Instant nanoseconds"
INCLUDES = ["setup", "module-prepare", "activate", "deploy", "first-invoke", "warmup", "measure", "recovery", "finish"]
EXCLUDES = ["request-decode-and-validation", "measurement-session-setup-and-finalization", "output-publication-and-serialization"]
FRESH_PLAN_SCHEMA = "txplane.e06-lifecycle-plan.v3"
FRESH_OBSERVATION_SCHEMA = "txplane.e06-fresh-invoke-lifecycle-observation.v1"
FRESH_INCLUDES = ["setup", "session-setup", "module-prepare", "activate", "deploy", "first-invoke",
                  "warmup", "measure", "recovery", "session-finish", "finish"]
FRESH_EXCLUDES = EXCLUDES + ["receipt-decoding-and-row-construction"]


def make_fresh_plan(steps):
    """Freeze published IDs separately from repeated per-ledger receipt IDs."""
    require(isinstance(steps, list) and 2 <= len(steps) <= 2048 and all(isinstance(s, dict) for s in steps),
            "fresh lifecycle requires 2..2048 sessions including hidden deployments")
    roles = [step.get("role") for step in steps]
    warmup, measure = roles.count("warmup"), roles.count("measure")
    require(warmup <= 64 and measure >= 2 and roles == ["warmup"] * warmup + ["measure"] * measure,
            "fresh lifecycle requires bounded warmup then measure; recovery is unsupported")
    return {"schema": FRESH_PLAN_SCHEMA, "mode": "fresh-ledger-per-invoke",
            "boundary": "artifact-read-through-all-fresh-runner-drops",
            "numerator_includes": list(FRESH_INCLUDES), "numerator_excludes": list(FRESH_EXCLUDES),
            "session_policy": {"module_input": "unsupported", "recovery": "unsupported", "deployments_per_session": 1,
                               "invocations_per_session": 1, "maximum_sessions": 2048},
            "sessions": [{"published_transaction_id": i + 2, "role": role,
                          "deploy_receipt_transaction_id": 1, "invoke_receipt_transaction_id": 2}
                         for i, role in enumerate(roles)],
            "denominator": {"policy": "published-measure-role-all-outcomes",
                            "transaction_ids": [i + 2 for i, role in enumerate(roles) if role == "measure"]}}


def _validate_fresh_plan(plan, request):
    sessions = plan.get("sessions")
    require(isinstance(sessions, list), "missing frozen fresh session schedule")
    expected = make_fresh_plan(sessions)
    require(encoded(plan) == encoded(expected), "fresh lifecycle plan boundary/session/denominator mismatch")
    if request is not None:
        require(request.get("schema") == "txplane.workload-sequence.request.v2" and request.get("diagnostic") is False
                and request.get("workload") == "sensitive" and request.get("genesis") == "plain"
                and request.get("execution", {}).get("configuration", {}).get("probe_policy") == "workload-measurement"
                and all(request.get(key) is None for key in ("module_input", "arrival", "e06_success_sequence",
                                                            "e06_failure_sequence", "market_population", "market_mode", "object_count"))
                and not request.get("lifecycle_pilot"), "unsupported fresh lifecycle request scope")
        steps = request.get("steps")
        require(isinstance(steps, list) and encoded(plan) == encoded(make_fresh_plan(steps)),
                "fresh lifecycle differs from frozen request steps")
        primary = steps[0]
        require(primary.get("module") == "bench" and primary.get("function") in (
                    "minimal", "compute", "return_one", "return_two", "return_four")
                and primary.get("expected") == "Committed" and primary.get("access") is None
                and all({k: v for k, v in step.items() if k != "role"} ==
                        {k: v for k, v in primary.items() if k != "role"} for step in steps),
                "fresh lifecycle requires the same bounded successful plain bench operation")
        warmup = sum(step["role"] == "warmup" for step in steps)
        require(encoded(request.get("e06_first_invoke_sequence")) == encoded({
            "warmup": warmup, "measure": len(steps) - warmup, "order": "fresh-ledger-per-invoke"}),
            "missing or changed fresh first-invoke schedule")
    return expected["denominator"]["transaction_ids"]


def make_plan(steps):
    """Freeze explicit receipt IDs from a bounded, continuous-ledger schedule."""
    ids = [index + 2 for index, step in enumerate(steps) if step.get("role") == "measure"]
    require(ids, "lifecycle denominator requires measure transactions")
    return {"schema": PLAN_SCHEMA, "boundary": "artifact-read-through-runner-drop",
            "numerator_includes": list(INCLUDES), "numerator_excludes": list(EXCLUDES),
            "denominator": {"policy": "measure-role-all-outcomes", "transaction_ids": ids}}


def validate_plan(plan, request=None):
    if isinstance(plan, dict) and plan.get("schema") == FRESH_PLAN_SCHEMA:
        return _validate_fresh_plan(plan, request)
    require(isinstance(plan, dict) and set(plan) == {
        "schema", "boundary", "numerator_includes", "numerator_excludes", "denominator"},
        "invalid lifecycle plan fields")
    require(plan["schema"] == PLAN_SCHEMA and plan["boundary"] == "artifact-read-through-runner-drop"
            and plan["numerator_includes"] == INCLUDES and plan["numerator_excludes"] == EXCLUDES,
            "unsupported lifecycle numerator boundary")
    denominator = plan["denominator"]
    require(isinstance(denominator, dict) and set(denominator) == {"policy", "transaction_ids"}
            and denominator["policy"] == "measure-role-all-outcomes", "invalid lifecycle denominator policy")
    ids = denominator["transaction_ids"]
    require(isinstance(ids, list) and ids and all(integer(n, 2) for n in ids)
            and ids == sorted(set(ids)), "invalid lifecycle denominator transaction IDs")
    if request is not None:
        require(request.get("schema") == "txplane.workload-sequence.request.v2"
                and request.get("diagnostic") is False
                and not request.get("e06_first_invoke_sequence") and not request.get("arrival"),
                "unsupported lifecycle mode: requires a timed bounded continuous ledger")
        require(request.get("execution", {}).get("configuration", {}).get("probe_policy") == "workload-measurement",
                "lifecycle requires measurement build")
        require(encoded(plan) == encoded(make_plan(request.get("steps", []))),
                "lifecycle denominator differs from frozen step IDs")
    return ids


def _span(value, name, lower, upper):
    require(isinstance(value, dict) and set(value) == {"start_ns", "end_ns"}, f"missing lifecycle {name} boundary")
    start, end = value["start_ns"], value["end_ns"]
    require(integer(start, lower) and integer(end, start + 1) and end <= upper,
            f"invalid lifecycle {name} timing")
    return start, end


def validate_observation(sequence, request=None):
    """Validate same-clock observations and return the measured e2e ledger.

    A missing legacy observation returns None. A requested v2 observation is
    mandatory: a digest, echoed plan, or declared count cannot supply a clock.
    """
    plan = sequence.get("lifecycle_cost_plan")
    observation = sequence.get("lifecycle_observation")
    if request is not None:
        requested = request.get("lifecycle_cost_plan")
        require(encoded(plan) == encoded(requested), "unrequested or changed lifecycle plan")
    if not isinstance(plan, dict) or "schema" not in plan:
        require(observation is None, "unrequested lifecycle observation")
        require(not (sequence.get("activation_observation") or {}).get("schema"),
                "unrequested lifecycle activation observation")
        return None
    ids = validate_plan(plan, request)
    if plan["schema"] == FRESH_PLAN_SCHEMA:
        return _validate_fresh_observation(sequence, ids)
    require(sequence.get("diagnostic") is False and sequence.get("terminal_status") == "completed"
            and not sequence.get("fresh_session_ids") and not sequence.get("arrivals"),
            "lifecycle requires completed timed bounded continuous-ledger sequence")
    require(isinstance(observation, dict) and set(observation) == {
        "schema", "clock", "sequence_start_ns", "sequence_end_ns", "setup", "module_prepare", "deploy", "finish",
        "transaction_ids", "denominator_transaction_ids"}, "missing or invalid lifecycle observation")
    require(observation["schema"] == OBSERVATION_SCHEMA and observation["clock"] == sequence.get("clock") == CLOCK,
            "lifecycle clock mismatch")
    start, end = observation["sequence_start_ns"], observation["sequence_end_ns"]
    require(type(start) is int and start == 0 and integer(end, 1), "invalid lifecycle sequence boundary")
    setup_start, setup_end = _span(observation["setup"], "setup", start, end)
    require(setup_start == start, "lifecycle setup does not start at sequence boundary")
    activation = sequence.get("activation_observation")
    identity = sequence.get("activation")
    require(isinstance(identity, dict) and {"before_hex", "active_hex", "final_hex", "module_sha256"} <= identity.keys()
            and all(isinstance(identity[key], str) and identity[key] for key in ("before_hex", "active_hex", "final_hex")),
            "missing lifecycle activation identity")
    validate_deployed_configuration(identity)
    prepare_ns = setup_end - setup_start
    before_deploy = setup_end
    if identity.get("module_sha256") is not None:
        p_start, p_end = _span(observation["module_prepare"], "module preparation", setup_end, end)
        require(isinstance(activation, dict) and activation.get("schema") == "txplane.e06-activation.v1"
                and activation.get("operation") == "set_block_height" and type(activation.get("height")) is int
                and activation["height"] == 2 and activation.get("clock") == CLOCK,
                "missing direct activation barrier")
        a_start, a_end = activation.get("start_ns"), activation.get("end_ns")
        require(integer(a_start, p_end) and integer(a_end, a_start + 1) and a_end <= end,
                "invalid direct activation boundary")
        require(identity["before_hex"] != identity["active_hex"], "activation identity did not change")
        prepare_ns += p_end - p_start
        before_deploy = a_end
    else:
        require(observation["module_prepare"] is None and activation is None,
                "activation/preparation without module")
        require(identity["before_hex"] == identity["active_hex"], "unrequested activation identity change")
    deploy_start, deploy_end = _span(observation["deploy"], "deployment", before_deploy, end)
    finish_start, finish_end = _span(observation["finish"], "finish", deploy_end, end)
    require(finish_end == end, "lifecycle finish does not end at sequence boundary")
    rows = sequence.get("transactions")
    require(isinstance(rows, list) and rows and rows[0].get("role") == "deploy", "missing lifecycle transactions")
    observed_ids, measured, preparation = [], [], []
    previous = deploy_start
    for index, row in enumerate(rows):
        tx_id = row.get("receipt", {}).get("transaction_id")
        require(type(tx_id) is int and tx_id == index + 1, "lifecycle transaction IDs skipped or reused")
        role = row.get("role")
        require(row.get("lifecycle_phase") == ("deploy" if index == 0 else
                "first-invoke" if index == 1 else "materials-reused-new-session"),
                "invalid lifecycle phase identity")
        require(role in (["deploy"] if index == 0 else ["warmup", "measure", "recovery"]), "invalid lifecycle transaction role")
        prepared, service_start, service_end = row.get("prepare_start_ns"), row.get("service_start_ns"), row.get("service_end_ns")
        require(integer(prepared, previous) and integer(service_start, prepared)
                and integer(service_end, service_start + 1) and service_end <= finish_start,
                "invalid lifecycle transaction preparation/service boundary")
        if index == 0:
            require(prepared == deploy_start and service_end == deploy_end, "deployment lifecycle boundary mismatch")
        observed_ids.append(tx_id)
        if role == "measure":
            measured.append(tx_id)
        preparation.append(service_start - prepared)
        previous = service_end
    require(all(isinstance(observation[key], list) and all(integer(tx, 1) for tx in observation[key])
                for key in ("transaction_ids", "denominator_transaction_ids")), "invalid lifecycle observed transaction IDs")
    require(observation["transaction_ids"] == observed_ids and observation["denominator_transaction_ids"] == measured
            and measured == ids, "lifecycle denominator/observed transaction membership mismatch")
    return {"sequence_e2e_ns": end - start, "observed_transactions": len(measured),
            "denominator_transaction_ids": measured, "amortized_e2e_ns": (end - start) / len(measured),
            "one_time_preparation_ns": prepare_ns, "per_transaction_preparation_ns": preparation}


def _fresh_transaction_span(value, name, lower, upper, receipt_id):
    require(isinstance(value, dict) and set(value) == {
        "start_ns", "service_start_ns", "end_ns", "receipt_transaction_id"}, f"invalid fresh {name} boundary")
    start, service, end = value["start_ns"], value["service_start_ns"], value["end_ns"]
    require(integer(start, lower) and integer(service, start) and integer(end, service + 1) and end <= upper
            and type(value["receipt_transaction_id"]) is int and value["receipt_transaction_id"] == receipt_id,
            f"invalid fresh {name} timing or local receipt identity")
    return start, service, end


def _validate_fresh_observation(sequence, ids):
    require(sequence.get("diagnostic") is False and sequence.get("terminal_status") == "completed"
            and sequence.get("arrivals") is None and sequence.get("activation_observation") is None,
            "fresh lifecycle requires completed bounded non-diagnostic execution")
    observation = sequence.get("lifecycle_observation")
    require(isinstance(observation, dict) and set(observation) == {
        "schema", "clock", "sequence_start_ns", "sequence_end_ns", "setup", "finish", "sessions",
        "transaction_ids", "denominator_transaction_ids", "deployment_count", "hidden_deployment_count"},
        "missing or invalid fresh lifecycle observation")
    require(observation["schema"] == FRESH_OBSERVATION_SCHEMA and observation["clock"] == sequence.get("clock") == CLOCK,
            "fresh lifecycle clock mismatch")
    end = observation["sequence_end_ns"]
    require(type(observation["sequence_start_ns"]) is int and observation["sequence_start_ns"] == 0 and integer(end, 1),
            "invalid fresh sequence boundary")
    setup_start, setup_end = _span(observation["setup"], "artifact setup", 0, end)
    require(setup_start == 0, "fresh setup omits artifact start")
    finish_start, finish_end = _span(observation["finish"], "sequence finish", setup_end, end)
    require(finish_end == end, "fresh sequence finish mismatch")
    frozen = sequence["lifecycle_cost_plan"]["sessions"]
    sessions, rows = observation["sessions"], sequence.get("transactions")
    require(isinstance(sessions, list) and len(sessions) == len(frozen)
            and isinstance(rows, list) and len(rows) == len(frozen) + 1
            and all(isinstance(row, dict) for row in rows), "fresh session/deployment membership mismatch")
    require(type(observation["deployment_count"]) is int and observation["deployment_count"] == len(frozen)
            and type(observation["hidden_deployment_count"]) is int and observation["hidden_deployment_count"] == len(frozen) - 1,
            "fresh hidden deployment count mismatch")
    inventory, measured, prep, session_prep, preparation_membership = [], [], [], [], []
    previous = setup_end
    for index, (session, declared, row) in enumerate(zip(sessions, frozen, rows[1:])):
        require(isinstance(session, dict) and set(session) == {
            "session_instance_id", "ledger_instance_id", "factory_instance_id", "published_transaction_id", "role", "clock",
            "start_ns", "end_ns", "setup", "module_prepare", "activation_observation", "activation", "deploy", "invoke", "finish"},
            "invalid fresh session observation")
        identity = session["session_instance_id"]
        require(isinstance(identity, str) and identity and identity not in inventory
                and session["clock"] == CLOCK and session["role"] == row.get("role") == declared["role"]
                and type(row.get("published_transaction_id")) is int
                and type(session["published_transaction_id"]) is int
                and row["published_transaction_id"] == session["published_transaction_id"] == index + 2,
                "fresh session identity/role/published ID mismatch")
        for key, suffix in (("session_instance_id", ""), ("ledger_instance_id", ":ledger"), ("factory_instance_id", ":factory")):
            require(row.get(key) == session[key] == identity + suffix, "fresh runner identity mismatch")
        start, stop = session["start_ns"], session["end_ns"]
        require(integer(start, previous) and integer(stop, start + 1) and stop <= finish_start,
                "overlapping or incomplete fresh session boundary")
        a, b = _span(session["setup"], "session setup", start, stop)
        require(a == start, "fresh session setup start mismatch")
        activation = session["activation"]
        fields = {"before_hex", "active_hex", "final_hex", "module_sha256"}
        require(isinstance(activation, dict) and set(activation) in (fields, fields | {"deployment"})
                and activation["module_sha256"] is None and isinstance(activation["before_hex"], str)
                and activation["before_hex"] and len(activation["before_hex"]) % 2 == 0
                and all(c in "0123456789abcdef" for c in activation["before_hex"])
                and activation["before_hex"] == activation["active_hex"]
                and session["module_prepare"] is None and session["activation_observation"] is None,
                "fresh plain scope has no module preparation/activation")
        validate_deployed_configuration(activation)
        require(sequence.get("activation") == activation, "fresh configuration identity differs across sessions")
        d0, d1, d2 = _fresh_transaction_span(session["deploy"], "deployment", b, stop, 1)
        i0, i1, i2 = _fresh_transaction_span(session["invoke"], "invocation", d2, stop, 2)
        f0, f1 = _span(session["finish"], "session finish", i2, stop)
        require(f0 == i2 and f1 == stop, "fresh runner-drop finish does not close session")
        require(all(integer(row.get(key)) for key in ("prepare_start_ns", "service_start_ns", "service_end_ns"))
                and row.get("lifecycle_phase") == "first-invoke" and row.get("prepare_start_ns") == i0
                and row.get("service_start_ns") == i1 and row.get("service_end_ns") == i2,
                "fresh invocation row timing mismatch")
        for key, expected_id in (("receipt", 2), ("deployment_receipt", 1)):
            receipt = row.get(key)
            require(isinstance(receipt, dict) and type(receipt.get("transaction_id")) is int
                    and receipt["transaction_id"] == expected_id and receipt.get("status") == "Committed",
                    "fresh local receipt/deployment identity or outcome mismatch")
        if index == 0:
            first = rows[0]
            require(first.get("role") == first.get("lifecycle_phase") == "deploy"
                    and type(first.get("published_transaction_id")) is int and first["published_transaction_id"] == 1
                    and first.get("prepare_start_ns") == d0 and first.get("service_start_ns") == d1
                    and first.get("service_end_ns") == d2 and first.get("receipt") == row["deployment_receipt"],
                    "published first deployment does not match its session")
        inventory.append(identity)
        if declared["role"] == "measure":
            measured.append(index + 2)
        prep.extend([d1 - d0, i1 - i0])
        preparation_membership.extend([
            {"session_instance_id": identity, "receipt_transaction_id": 1, "role": "deploy",
             "published_transaction_id": 1 if index == 0 else None},
            {"session_instance_id": identity, "receipt_transaction_id": 2, "role": declared["role"],
             "published_transaction_id": index + 2}])
        session_prep.append(b - a)
        previous = stop
    require(finish_start == previous and sequence.get("fresh_session_ids") == inventory,
            "fresh session inventory/last runner-drop mismatch")
    require(encoded(observation["transaction_ids"]) == encoded(list(range(1, len(rows) + 1)))
            and encoded(observation["denominator_transaction_ids"]) == encoded(measured) and measured == ids,
            "fresh published denominator membership mismatch")
    return {"mode": "fresh-ledger-per-invoke", "sequence_e2e_ns": end, "observed_transactions": len(measured),
            "denominator_transaction_ids": measured, "amortized_e2e_ns": end / len(measured),
            "one_time_preparation_ns": setup_end, "per_session_preparation_ns": session_prep,
            "per_transaction_preparation_ns": prep, "preparation_transaction_membership": preparation_membership,
            "session_count": len(sessions),
            "deployment_count": len(sessions), "hidden_deployment_count": len(sessions) - 1}
