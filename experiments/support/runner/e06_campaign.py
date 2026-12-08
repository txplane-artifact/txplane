#!/usr/bin/env python3
"""Freeze and execute an E06 campaign using actual, immutable driver plans.

Preflight reports unsupported/short cells; it never increases loops behind a
frozen build, fabricates dimensions, resumes interrupted sequences or runs a
partial campaign as formal evidence.
"""
from collections import Counter
from pathlib import Path
import argparse
import time

from formal_matrix import frozen
from stage_matrix import IDENTITY
from t6_scan import encoded, read, require, sha, write_new
from e06_execution_budget import resolve as execution_budget

BASE_COMPARISONS = {"reference-aa", "probe-count", "probe-trace", "direct-copy", "ipc-copy", "cold-rebuild"}
COMPARISONS = BASE_COMPARISONS | {c + '-count' for c in ('cold-rebuild', 'transport-reference', 'direct-copy', 'ipc-copy')}


def admission_level(spec):
    schema = spec.get("schema")
    require(schema in ("txplane.e06-campaign-spec.v1", "txplane.e06-campaign-spec.v2"),
            "unknown E06 campaign spec")
    if schema.endswith(".v1"):
        require("admission_level" not in spec, "legacy campaign scope cannot change")
        return "formal"
    level = spec.get("admission_level")
    require(level in ("engineering", "formal"), "v2 campaign requires explicit admission level")
    return level


def campaign_level(campaign):
    if campaign is None:
        return "formal"
    schema = campaign.get("schema")
    require(schema in ("txplane.e06-campaign.v1", "txplane.e06-campaign.v2"), "unknown E06 campaign")
    if schema.endswith(".v1"):
        require("admission_level" not in campaign, "legacy campaign scope cannot change")
        if "spec" in campaign:
            require(campaign["spec"].get("schema") == "txplane.e06-campaign-spec.v1",
                    "campaign/spec version mismatch")
            admission_level(campaign["spec"])
        return "formal"
    require(campaign.get("spec", {}).get("schema") == "txplane.e06-campaign-spec.v2",
            "campaign/spec version mismatch")
    level = admission_level(campaign["spec"])
    require(campaign.get("admission_level") == level, "campaign admission scope drift")
    return level


def sampling_check(plan, requests, matrix, *, admission_level="formal"):
    """Count executable request roles, not decorative cell metadata."""
    require(admission_level in ("engineering", "formal"), "unknown sampling admission level")
    sampling = matrix["sampling"]
    rows = []
    schedule = Counter(row["cell_id"] for row in plan["schedule"])
    unique = {(row["cell_id"], row["seed"], row["repetition"]) for row in plan["schedule"]}
    require(len(unique) == len(plan["schedule"]), "duplicate formal schedule identity")
    for cell in plan["cells"]:
        request = requests[cell["id"]]
        if "steps" in request:
            counts = Counter(step["role"] for step in request["steps"])
        else:
            # T6 encodes its actual driver iteration counts in sampling.
            counts = Counter(warmup=request["warmup_transactions"],
                             measure=request["measured_transactions"])
        issues = []
        if cell.get("sampling_blocker"):
            issues.append(cell["sampling_blocker"])
        if schedule[cell["id"]] < sampling["independent_process_sequences"]:
            issues.append("insufficient independent sequences")
        if admission_level == "formal" and counts["warmup"] < sampling["warmup_transactions"]:
            issues.append("insufficient executable warmup")
        if counts["measure"] < 1:
            issues.append("no executable measured transactions")
        if admission_level == "formal" and counts["measure"] < sampling["measured_transactions_per_sequence"]:
            issues.append("insufficient executable measured transactions")
        if admission_level == "formal" and counts["recovery"] and counts["recovery"] < matrix["tail_admission"]["p99"]["minimum_samples_per_sequence"]:
            issues.append("recovery tail needs a separate lifecycle sampling plan")
        if 1 + sum(counts.values()) > sampling["chain_sequence_transaction_limit"]:
            issues.append("deployment plus request exceeds chain capacity")
        rows.append({"cell_id": cell["id"], "independent_sequences": schedule[cell["id"]],
                     "request_roles": dict(counts), "total_with_deploy": 1 + sum(counts.values()), "blockers": issues})
    return rows


def preview_sampling(build_path, selection_path, output):
    """Validate executable sampling before commit, without launching a run.

    Dirty builds may be inspected here, never approved for formal execution.
    This is not a substitute for full campaign inspect/execute/admission.
    """
    from stage_experiment import prepare as stage_prepare, select
    from t6_build import check_build
    from t6_experiment import sequence_request
    from formal_matrix import CONFIG
    from t6_scan import ROOT
    path, selection_path = Path(build_path).resolve(), Path(selection_path).resolve()
    output = Path(output)
    require(not output.resolve().is_relative_to(path) and output.resolve() != selection_path,
            "sampling output must not overwrite frozen inputs")
    choice = read(selection_path)
    require(choice.get("schema") == "txplane.e06-sampling-selection.v1"
            and isinstance(choice.get("cells"), list) and choice["cells"], "invalid sampling selection")
    stage_prepare(path, choice["cells"], "reference-aa")
    build = check_build(path)
    require(read(path / "source-files.json").get(str(CONFIG.relative_to(ROOT))) == sha(CONFIG.read_bytes()),
            "sampling matrix differs from recorded build")
    plan = select(read(path / "handoff/plan.json"), choice["cells"])
    requests = {}
    for cell in plan["cells"]:
        identity = next(row for row in plan["schedule"] if row["cell_id"] == cell["id"])
        requests[cell["id"]] = sequence_request(path, build, plan, {**identity, "diagnostic": False},
                                                 "sampling-preview-not-executed", 0, 1)
    rows = sampling_check(plan, requests, frozen())
    blockers = [row for row in rows if row["blockers"]]
    clean = build.get("source_dirty") is False and bool(build.get("source_commit"))
    result = {"schema": "txplane.e06-sampling-preview.v1", "status": "BLOCKED" if blockers else "SAMPLING_READY",
              "build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(plan)),
              "selection_sha256": sha(selection_path.read_bytes()), "selection": choice,
              "request_sha256": {key: sha(encoded(value)) for key, value in requests.items()},
              "matrix": frozen(), "rows": rows, "execution_budget": execution_budget(plan), "clean_committed_build": clean,
              "formal_execution": "FULL_CAMPAIGN_PREFLIGHT_REQUIRED" if clean else "BLOCKED_DIRTY_BUILD",
              "executed": False, "science_pass": False}
    write_new(output, result)
    return result


def parallel_execution(spec, entries):
    from e06_parallel import freeze
    return freeze(spec, entries)


def measurement_readiness(build, plan, requests, *, capability=None, capability_sha256=None,
                          pilot_reference=None, environment=None, pilot_cache=None, comparison=None):
    """Expose structural blockers before collection, without inventing proof.

    A bound capability only declares a producer. FULL attribution additionally
    needs a verified reachable-path inventory, frozen applicability and complete
    event counts. Deployment-only proof is available; Kernel mechanism proof
    and an accepted pilot binding are still required separately.
    """
    from lifecycle_protocol import validate_plan
    bound = (isinstance(capability, dict) and isinstance(capability_sha256, str)
             and build.get("files", {}).get("capabilities.json") == capability_sha256)
    declared = capability.get("capabilities", []) if bound else []
    guest = "optional-e06-execution-partition-v1" in declared
    activation = "optional-e06-lifecycle-v1" in declared
    blockers = []
    if not guest:
        blockers.append({"code": "DIRECT_GUEST_UNAVAILABLE",
                         "reason": "no build-bound direct guest execution partition capability"})
    if not activation:
        blockers.append({"code": "DIRECT_ACTIVATION_UNAVAILABLE",
                         "reason": "no build-bound direct activation/lifecycle capability"})
    cells = []
    for cell in plan["cells"]:
        request = requests[cell["id"]]
        config = request.get("execution", {}).get("configuration", {})
        symbols = config.get("e06_execution_partition", {}).get("kernel_symbols", {})
        direct_requested = (cell.get("execution_partition") == "symbol-dispatch-v1"
            and config.get("cost_measurement") == "e06-clock-v1"
            and config.get("host_stage_probe") in ("coarse-v1", "trace")
            and isinstance(symbols.get("sha256"), str)
            and symbols["sha256"] == build.get("files", {}).get("kernel-symbols.elf")
            and isinstance(symbols.get("path"), str) and Path(symbols["path"]).is_absolute())
        if not direct_requested:
            blockers.append({"code": "DIRECT_GUEST_NOT_REQUESTED", "cell_id": cell["id"],
                             "reason": "frozen cell must request symbol-dispatch-v1 timing with build-bound Kernel symbols"})
        frozen_plan, requested = cell.get("lifecycle_cost_plan"), request.get("lifecycle_cost_plan")
        status = "MISSING"
        if frozen_plan is None or requested is None or encoded(frozen_plan) != encoded(requested):
            blockers.append({"code": "LIFECYCLE_PLAN_UNBOUND", "cell_id": cell["id"],
                             "reason": "direct lifecycle request requires the matching frozen cell plan"})
        else:
            try:
                validate_plan(frozen_plan, request)
                status = "FROZEN_REQUEST_MATCH"
            except ValueError as error:
                status = "INVALID"
                blockers.append({"code": "LIFECYCLE_PLAN_INVALID", "cell_id": cell["id"], "reason": str(error)})
        caller_status, deployment_status = "NOT_REQUESTED", "NOT_REQUESTED"
        if 'caller_context' in cell:
            caller_bound = (direct_requested and cell['caller_context'] == 'verified-calls-v1'
                and config.get('e06_execution_partition', {}).get('caller_context') == cell['caller_context']
                and 'optional-e06-caller-context-v1' in declared)
            caller_status = 'FROZEN_REQUEST_MATCH' if caller_bound else 'UNBOUND'
            if not caller_bound:
                blockers.append({'code': 'CALLER_CONTEXT_UNBOUND', 'cell_id': cell['id'],
                    'reason': 'caller attribution needs matching frozen selector, request and build capability'})
        if any(name in cell for name in ('deployment_proof', 'deployment_input')):
            from e06_completeness import MODE, validate_input, validate_registry
            try:
                validate_input(cell.get('deployment_input'))
                validate_registry(request.get('e06_path_registry'), build)
                require('optional-e06-deployment-proof-v1' in declared
                    and cell.get('deployment_proof') == config.get('e06_path_proof') == MODE
                    and encoded(cell['deployment_input']) == encoded(request.get('e06_deployment_input'))
                    and cell['deployment_input']['artifact_sha256'] == request.get('bpa_sha256')
                    and request['e06_path_registry']['source_files_sha256'] == build.get('source_files_sha256'),
                    'deployment proof requires matching frozen input, source inventory and build capability')
                deployment_status = 'FROZEN_REQUEST_MATCH'
            except ValueError as error:
                deployment_status = 'UNBOUND'
                blockers.append({'code': 'DEPLOYMENT_PROOF_UNBOUND', 'cell_id': cell['id'], 'reason': str(error)})
        from e06_mechanisms import MODE as MECHANISM_MODE
        mechanism_bound = (cell.get('mechanism_proof') == MECHANISM_MODE and direct_requested
            and caller_status == deployment_status == 'FROZEN_REQUEST_MATCH')
        # Legacy plans already fail the existing missing-proof/pilot gates.
        # Preserve their blocker contract; this check governs the new route.
        if not mechanism_bound and ('mechanism_proof' in cell or pilot_reference is not None):
            blockers.append({'code': 'MECHANISM_SCOPE_UNBOUND', 'cell_id': cell['id'],
                'reason': 'formal coverage requires frozen observed-paths-v1 and matching partition/caller/deployment bindings'})
        cells.append({"cell_id": cell["id"], "lifecycle_plan": status,
                      "mechanism_proof": "FROZEN_REQUEST_MATCH" if mechanism_bound else "UNBOUND",
                      "direct_partition": "FROZEN_REQUEST_MATCH" if direct_requested else "NOT_REQUESTED",
                      "caller_context": caller_status, "deployment_proof": deployment_status,
                      "request_sha256": sha(encoded(request))})
    pilot = None
    if pilot_reference is not None:
        from e06_measurement_pilot import verify_reference
        require(isinstance(environment, dict), "pilot verification requires current host environment")
        pilot = verify_reference(pilot_reference, build, plan, environment, cache=pilot_cache)
    proof = (pilot or {}).get("mechanism_completeness", {})
    complete = proof.get("all_mechanisms_complete") is True
    pilot_passed = pilot is not None and pilot["status"] == "PASS"
    condition = comparison.removesuffix('-count') if isinstance(comparison, str) else None
    required_controls = ({condition + '-count'} if condition in
        ('cold-rebuild', 'transport-reference', 'direct-copy', 'ipc-copy') else set())
    if condition in ('direct-copy', 'ipc-copy'):
        required_controls.add('transport-reference-count')
    missing_controls = required_controls - {r['comparison'] for r in (pilot or {}).get('runs', [])}
    if missing_controls:
        blockers.append({'code': 'SAME_CONDITION_COUNT_UNAVAILABLE',
            'reason': 'pilot lacks same-condition controls: ' + ', '.join(sorted(missing_controls))})
    if not complete:
        blockers.append({"code": "FULL_ATTRIBUTION_PROOF_UNAVAILABLE",
            "reason": "verified observed-path completeness is missing or partial; see pilot mechanism gaps"})
    if not pilot_passed:
        blockers.append({"code": "MEASUREMENT_PILOT_UNAVAILABLE",
            "reason": "same-build/plan/host pilot is missing or failed its frozen sampling, noise or residual gates"})
    return {"schema": "txplane.e06-measurement-readiness.v1",
            "status": "BLOCKED_FOR_FORMAL_ATTRIBUTION" if blockers else "READY_FOR_FORMAL_ATTRIBUTION",
            "build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(plan)),
            "capability_sha256": capability_sha256, "capability_bound_to_build": bound,
            "direct_guest": "CAPABILITY_DECLARED" if guest else "NOT_AVAILABLE",
            "direct_activation": "CAPABILITY_DECLARED" if activation else "NOT_AVAILABLE",
            "mechanism_completeness": proof.get("status", "NOT_PROVEN"),
            "pilot_binding": "VERIFIED" if pilot_passed else "NOT_VERIFIED",
            **({"measurement_pilot": pilot} if pilot is not None else {}),
            "cells": cells, "blockers": blockers, "science_pass": False}


def inspect(spec):
    from e06_acceptance import _formal_dimension_values
    from stage_experiment import prepare, select, request_for
    from t6_build import check_build
    from t6_experiment import host_environment, sequence_request
    from formal_matrix import CONFIG
    from t6_scan import ROOT
    level = admission_level(spec)
    require(isinstance(spec.get("entries"), list) and spec["entries"], "empty E06 campaign")
    matrix = frozen()
    identity, entries, blockers, seen = None, [], [], set()
    environment, pilot_cache = host_environment(), {}
    coverage = {key: set() for key in matrix["dimensions"]}
    for index, item in enumerate(spec["entries"]):
        path = Path(item["build"]).resolve()
        comparison = item["comparison"]
        require(comparison in COMPARISONS, "not an E06 comparison")
        cells = item.get("cells", [])
        prepare(path, cells, comparison)
        build = check_build(path)
        require(read(path / "source-files.json").get(str(CONFIG.relative_to(ROOT))) == sha(CONFIG.read_bytes()),
                "formal matrix differs from frozen build; rebuild first")
        current = {key: build[key] for key in IDENTITY}
        require(identity is None or current == identity, "campaign mixes source/driver/kernel/build configuration")
        identity = current
        plan = select(read(path / "handoff/plan.json"), cells)
        # Engineering perf plans retain their existing 600-second deadlines;
        # record the resolved budget in the campaign before any execution.
        # Formal tail sampling still requires an explicitly budgeted plan.
        budget = execution_budget(plan, explicit=level == "formal")
        key = (sha(encoded(build)), sha(encoded(plan)), comparison)
        require(key not in seen, "duplicate campaign entry")
        seen.add(key)
        requests, measurement_requests = {}, {}
        for cell in plan["cells"]:
            row = next(row for row in plan["schedule"] if row["cell_id"] == cell["id"])
            requests[cell["id"]] = sequence_request(path, build, plan, {**row, "diagnostic": False},
                                                     "preflight-not-executed", 0, 1)
            # Count/off controls intentionally have no partition. Exercise the
            # real trace request builder to check this plan's timed capability.
            measurement_requests[cell["id"]] = (request_for(path, build, plan,
                {"identity": {**row, "diagnostic": False}, "probe": "trace"},
                "preflight-trace-not-executed", 0, e06_clocks=True)
                if any(name in cell for name in ('execution_partition', 'caller_context', 'deployment_proof', 'deployment_input'))
                else requests[cell["id"]])
            for name, levels in matrix["dimensions"].items():
                coverage[name].update(_formal_dimension_values(cell, name, levels))
        coverage["transport"].add(comparison if comparison in ("direct-copy", "ipc-copy") else "reference")
        if comparison == "cold-rebuild":
            coverage["execution_condition"].add("cold")
            coverage["lifecycle"].add("rebuild")
        sampling = sampling_check(plan, requests, matrix, admission_level=level)
        capability_path = path / "capabilities.json"
        readiness = measurement_readiness(build, plan, measurement_requests,
            capability=read(capability_path) if capability_path.is_file() else None,
            capability_sha256=sha(capability_path.read_bytes()) if capability_path.is_file() else None,
            pilot_reference=item.get("measurement_pilot"), environment=environment, pilot_cache=pilot_cache,
            comparison=comparison)
        readiness["request_probe"] = "trace"
        entry = {"build": str(path), "build_sha256": key[0], "plan_sha256": key[1],
                 "comparison": comparison, "cells": cells, "sampling": sampling, "execution_budget": budget,
                 "measurement_readiness": readiness}
        if "scheduling" in spec.get("execution", {}):
            from e06_work_queue import work
            entry["scheduling_work"] = work(plan, comparison)
        entries.append(entry)
        if build.get("source_dirty") is not False or not build.get("source_commit"):
            blockers.append({"entry": index, "reason": "formal execution requires a clean committed build"})
        blockers.extend({"entry": index, **row} for row in sampling if row["blockers"])
        if level == "formal":
            blockers.extend({"entry": index, **row} for row in readiness["blockers"])
    missing = {name: [level for level in levels if level not in coverage[name]]
               for name, levels in matrix["dimensions"].items()}
    if any(missing.values()):
        blockers.append({"reason": "missing formal factor levels", "dimensions": missing})
    comparisons = {entry["comparison"] for entry in entries}
    if not BASE_COMPARISONS <= comparisons:
        blockers.append({"reason": "missing comparison runs", "comparisons": sorted(BASE_COMPARISONS - comparisons)})
    # Each selected workload must have its own same-plan A/A, not A/A from an
    # unrelated batch with a coincidentally matching cell name.
    aa = {(e["build_sha256"], e["plan_sha256"]) for e in entries if e["comparison"] == "reference-aa"}
    for index, entry in enumerate(entries):
        if (entry["build_sha256"], entry["plan_sha256"]) not in aa:
            blockers.append({"entry": index, "reason": "missing same-plan A/A"})
        for comparison in ("probe-count", "probe-trace"):
            if not any(e["build_sha256"] == entry["build_sha256"] and e["plan_sha256"] == entry["plan_sha256"]
                       and e["comparison"] == comparison for e in entries):
                blockers.append({"entry": index, "reason": f"missing same-plan {comparison}"})
        if any(c.get('mechanism_proof') == 'FROZEN_REQUEST_MATCH' for c in entry['measurement_readiness']['cells']):
            condition = entry['comparison'].removesuffix('-count')
            controls = ({condition + '-count'} if condition in
                ('cold-rebuild', 'direct-copy', 'ipc-copy', 'transport-reference') else set())
            if condition in ('direct-copy', 'ipc-copy'):
                controls.add('transport-reference-count')
            for control in sorted(controls):
                if not any(e['build_sha256'] == entry['build_sha256'] and e['plan_sha256'] == entry['plan_sha256']
                           and e['comparison'] == control for e in entries):
                    blockers.append({'entry': index, 'reason': f'missing same-plan {control}'})
    version = "v2" if spec["schema"].endswith(".v2") else "v1"
    scope = {"admission_level": level} if version == "v2" else {}
    return {"schema": "txplane.e06-campaign." + version, **scope, "spec": spec, "matrix": matrix,
            "build_identity": identity, "environment": environment, "entries": entries,
            **parallel_execution(spec, entries),
            "blockers": blockers, "status": "BLOCKED_BEFORE_EXECUTION" if blockers else "READY_NOT_EXECUTED",
            "science_pass": False}


def prepare(spec, output):
    require(not output.exists() and not output.is_symlink(), "campaign output must be new")
    roots = [Path(item["build"]).resolve() for item in spec["entries"]]
    require(all(not output.resolve().is_relative_to(root) for root in roots), "output inside frozen build")
    result = {**inspect(spec), "created_unix_ns": time.time_ns()}
    write_new(output, result)
    return result


def execute(campaign, output):
    from stage_experiment import run
    from t6_experiment import host_environment
    value = read(campaign)
    current = inspect(value["spec"])
    require({k: v for k, v in value.items() if k != "created_unix_ns"} == current,
            "campaign/build/host preflight changed; freeze a new campaign")
    require(value["status"] == "READY_NOT_EXECUTED", "formal campaign blocked; inspect blockers before running")
    require(not output.exists() and not output.is_symlink(), "campaign run directory must be new; no resume/splicing")
    require(all(not output.resolve().is_relative_to(Path(e["build"]).resolve()) for e in value["entries"]),
            "campaign output inside build")
    output.mkdir(parents=True)
    write_new(output / "campaign.json", value)
    if "execution" in value:
        from e06_parallel import execute as execute_parallel
        return execute_parallel(value, output)
    # Run A/A first. A failing capture stops the campaign, preserving all raw
    # outputs and the failure record; never select a surviving subset.
    order = sorted(enumerate(value["entries"]), key=lambda row: row[1]["comparison"] != "reference-aa")
    for index, entry in order:
        destination = output / f"{index:03}-{entry['comparison']}"
        try:
            require(host_environment() == value["environment"], "campaign host changed")
            run(Path(entry["build"]), destination, entry["cells"], entry["comparison"], campaign=value)
        except BaseException as error:
            write_new(output / "interrupted.json", {"entry": index, "run": destination.name,
                      "error": str(error), "restart": "new campaign output; retain this directory"})
            raise
    write_new(output / "completed.json", {"status": "EXECUTED_NOT_ADMITTED", "science_pass": False,
              "runs": [f"{index:03}-{entry['comparison']}" for index, entry in enumerate(value["entries"])]})


def archive(campaign_output, output):
    """Archive every declared run, then independently replay the sealed bundle."""
    from e06_acceptance import accept, verify
    if (campaign_output / "interrupted.json").exists():
        from e06_continuation import verify as verify_continuation
        verify_continuation(campaign_output, read(campaign_output / 'campaign.json'))
    campaign = read(campaign_output / "campaign.json")
    expected = [f"{i:03}-{entry['comparison']}" for i, entry in enumerate(campaign["entries"])]
    if "execution" in campaign:
        from e06_parallel import check_collection, destination
        selected = check_collection(campaign_output, campaign)
        expected = [str(destination(campaign_output, i, e, selected[i]).relative_to(campaign_output))
                    for i, e in enumerate(campaign["entries"])]
    require(read(campaign_output / "completed.json").get("runs") == expected, "campaign completion differs")
    paths = [campaign_output / name for name in expected]
    result = accept(paths[0], output, additional_runs=paths[1:], campaign_path=campaign_output / "campaign.json")
    verify(output)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("sampling", "prepare", "execute", "archive"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--selection", type=Path)
    parser.add_argument("--spec", type=Path)
    parser.add_argument("--campaign", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "sampling":
            require(args.build is not None and args.selection is not None, "sampling needs --build and --selection")
            result = preview_sampling(args.build, args.selection, args.output)
            print(result["status"] + "; " + result["formal_execution"])
            if result["status"] != "SAMPLING_READY":
                raise SystemExit(1)
        elif args.command == "prepare":
            require(args.spec is not None, "prepare needs --spec")
            result = prepare(read(args.spec), args.output)
            print(result["status"])
            if result["blockers"]:
                raise SystemExit(1)
        elif args.command == "execute":
            require(args.campaign is not None, "execute needs --campaign")
            execute(args.campaign, args.output)
        else:
            require(args.campaign is not None, "archive needs --campaign <completed-directory>")
            print(archive(args.campaign, args.output)["status"])
    except (OSError, KeyError, ValueError, TypeError) as error:
        parser.exit(2, f"E06 campaign error: {error}\n")
