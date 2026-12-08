#!/usr/bin/env python3
"""E06 stage diagnostics: replay frozen T6/normal/sensitive inputs, paired probes.

Uses the existing recorded build, sequence producer, independent business
oracles, capture, cooperative lock and checksum conventions. No alternate VM,
subprocess-time TPS, automatic retry or reuse of phase-2 performance samples.
"""
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import sys
import time
import uuid

import main as lifecycle
import performance_host
import t6_experiment as shared
from execution_protocol import execution_environment, probe_capabilities, select_loop, build_backend, require_software_workflow
from measurement import validate_sequence as validate_t6
from stage_stats import analyze, comparison_arms, COMPARISONS
from t6_build import check_build
from t6_scan import encoded, read, require, select_plan, sha, write_new
from t6_scan_oracle import verify as verify_t6
from workload_protocol import check_business, comparable, exact, validate_sequence
from e06_execution_budget import resolve as execution_budget, for_job as job_budget, check_attempt


def select(full, cells):
    if shared.workload_kind(full) == "t6":
        require(len(cells) <= 1, "T6 accepts one candidate (+ automatic matched D1) or all cells")
        return select_plan(full, cells[0] if cells else None)
    require(len(set(cells)) == len(cells) and set(cells) <= {c["id"] for c in full["cells"]}, "unknown/duplicate cell selection")
    selected = deepcopy(full)
    if cells:
        selected["cells"] = [c for c in full["cells"] if c["id"] in cells]
        selected["schedule"] = [s for s in full["schedule"] if s["cell_id"] in cells]
    return selected


def jobs(selected, comparison="probe"):
    arms = comparison_arms(comparison)
    result = []
    batch = shared.workload_kind(selected) != "t6"
    if batch:
        result.extend({"identity": row, "probe": "diagnostic"} for row in shared.schedule(selected) if row["diagnostic"])
    cell_indexes = {cell["id"]: i for i, cell in enumerate(selected["cells"])}
    pair_indexes = dict.fromkeys(cell_indexes, 0)
    for row in selected["schedule"]:
        identity = {**row, "diagnostic": False} if batch else dict(row)
        # Rotate every independent pair, including new seeds with repetition=0.
        reverse = (pair_indexes[row["cell_id"]] + cell_indexes[row["cell_id"]]) % 2
        pair_indexes[row["cell_id"]] += 1
        for probe in (arms if not reverse else arms[::-1]):
            result.append({"identity": identity, "probe": probe,
                **({"count_condition": arms[0]} if probe == "count" and comparison != "probe-count" else {})})
    return result


def request_for(bundle, build, selected, job, run_id, index, *, e06_clocks=False):
    condition = job.get("count_condition")
    require(condition is None or (job["probe"] == "count" and condition in
            ("cold-rebuild", "transport-reference", "direct-copy", "ipc-copy")), "invalid count condition")
    # Lifecycle intervals belong to timed processes; diagnostic readbacks have
    # a different boundary. Derive their request without mutating the frozen plan.
    request_selection = selected
    if job["probe"] == "diagnostic" and selected and any("lifecycle_cost_plan" in c for c in selected.get("cells", [])):
        request_selection = deepcopy(selected)
        for cell in request_selection["cells"]:
            cell.pop("lifecycle_cost_plan", None)
    request = shared.sequence_request(bundle, build, request_selection, job["identity"], run_id, index, 1)
    if e06_clocks and job["probe"] == "diagnostic":
        request["execution"]["configuration"]["e06_diagnostics"] = {
            "kernel_symbols": {"path":str(bundle / "kernel-symbols.elf"),
                               "sha256":build["files"]["kernel-symbols.elf"]},
            "host_path":"sha256-v1"}
    if e06_clocks and job["probe"] != "diagnostic":
        request["execution"]["configuration"]["cost_measurement"] = "e06-clock-v1"
        # Keep logging identical and outside the measurement problem. Explicit
        # formal-loop candidates below may select another quiet implementation.
        select_loop(request["execution"]["configuration"], "reference-with-step-quiet")
    if job["probe"] in ("transport-reference", "direct-copy", "ipc-copy"):
        require(e06_clocks, "transport comparison requires E06 clocks")
        request["execution"]["configuration"]["host_stage_probe"] = "coarse-v1"
        request["execution"]["configuration"]["e06_transport"] = "reference" if job["probe"] == "transport-reference" else job["probe"]
    elif job["probe"] in ("retained", "cold-rebuild"):
        require(e06_clocks, "cold comparison requires recorded E06 clocks")
        request["execution"]["configuration"]["host_stage_probe"] = "coarse-v1"
        if job["probe"] == "cold-rebuild":
            request["execution"]["configuration"]["execution_condition"] = "cold-rebuild-v1"
    elif job["probe"] in ("coarse-v1", "count", "trace"):
        request["execution"]["configuration"]["host_stage_probe"] = job["probe"]
        if condition is not None:
            require(e06_clocks, "count condition requires E06 clocks")
            config = request["execution"]["configuration"]
            if condition == "cold-rebuild":
                config["execution_condition"] = "cold-rebuild-v1"
            else:
                config["e06_transport"] = "reference" if condition == "transport-reference" else condition
    elif job["probe"] in ("reference-with-step-quiet", "formal-specialized-quiet"):
        select_loop(request["execution"]["configuration"], job["probe"])
        request["execution"]["configuration"]["host_stage_probe"] = "coarse-v1"
    elif job["probe"] in ("static-full", "static-verified-arc", "reference-a", "reference-b"):
        select_loop(request["execution"]["configuration"], "reference-with-step-quiet")
        request["execution"]["configuration"]["host_stage_probe"] = "coarse-v1"
        if job["probe"] == "static-verified-arc":
            request["execution"]["configuration"]["static_validation"] = "verified-arc-identity"
    cell = next((c for c in (selected or {}).get("cells", []) if c["id"] == job["identity"].get("cell_id")), {})
    if "execution_partition" in cell:
        require(cell["execution_partition"] == "symbol-dispatch-v1", "unknown execution partition plan")
        require(e06_clocks, "execution partition requires E06 clocks")
        config = request["execution"]["configuration"]
        if job["probe"] != "diagnostic" and config.get("host_stage_probe") in ("coarse-v1", "trace"):
            require("kernel-symbols.elf" in build.get("files", {}), "execution partition missing frozen Kernel symbols")
            config["e06_execution_partition"] = {"kernel_symbols": {
                "path": str(bundle / "kernel-symbols.elf"), "sha256": build["files"]["kernel-symbols.elf"]}}
    from e06_measurement_request import bind
    bind(request, cell, bundle, build, clocks=e06_clocks, probe=job['probe'])
    return request


def check_tools(bundle):
    files = read(bundle / "source-files.json")
    for source in shared.TOOLS.glob("*.py"):
        require(files.get("experiments/support/runner/" + source.name) == sha(source.read_bytes()),
                f"tools differ from recorded build: {source.name}; rebuild first")


def check_comparison(build, comparison):
    comparison_arms(comparison)
    if comparison in ("formal-loop", "direct-copy", "ipc-copy", "transport-reference-count", "direct-copy-count", "ipc-copy-count"):
        require_software_workflow(build, "stage comparison " + comparison)


def check_transport_selection(selected, manifest, comparison):
    """Static receiver preflight; collect still proves actual consumption.

    Entry-denial alone is a valid IPC refusal control, never a copy-cost sample.
    check_build has already bound manifest receiver ranges to the frozen ELF.
    """
    if comparison in ("direct-copy-count", "ipc-copy-count"):
        comparison = comparison.removesuffix("-count")
    cells = selected["cells"]
    if comparison == "direct-copy":
        # The empty minimal/zero-return path never consumes a KCALL input
        # receiver. Keep it in probe/cold coverage, not a no-op copy baseline.
        require(not cells or not all(c.get("module") == "bench"
                and c.get("function") == "minimal" and c.get("payload_hex") == ""
                and not c.get("security") for c in cells),
                "direct-copy selection has no copied receiver; retain empty paths in probe/cold coverage")
    if comparison != "ipc-copy":
        return
    receivers = [c for c in cells if c.get("family") == "ipc"
                 and c.get("module") == "state" and c.get("function") == "ipc_forward"
                 and c.get("variant") in ("commit", "read-reject", "write-reject", "oog")]
    entry_control = cells and all(
        c.get("id") == "ipc-entry-reject" and c.get("family") == "ipc"
        and c.get("module") == "state" and c.get("function") == "ipc_forward"
        and c.get("security") == "early-reject" and c.get("variant") == "entry-reject"
        for c in cells)
    require((receivers or entry_control) and manifest.get("ipc_ranges", {}).get("receive"),
            "transport comparison requires a real IPC receiver in the selected frozen plan; "
            "use e06-ipc-quick/e06-formal IPC cells (ipc-entry-reject alone is only an IPC refusal control)")


def prepare(build_path, cells, comparison="probe"):
    """Read-only preflight; does not build, run guests, or publish a PASS run."""
    from e06_cost import CONFIG, POLICY, BASELINES
    build = check_build(build_path)
    check_comparison(build, comparison)
    check_tools(build_path)
    selected = select(read(build_path / "handoff/plan.json"), cells)
    check_transport_selection(selected, read(build_path / "handoff/manifest.json"), comparison)
    files = read(build_path / "source-files.json")
    for name in (POLICY, BASELINES):
        from t6_scan import ROOT
        require(files.get(str((CONFIG / name).relative_to(ROOT))) == sha((CONFIG / name).read_bytes()),
                "E06 policy/baseline not frozen in this build; rebuild first")
    mode = "t6" if shared.workload_kind(selected) == "t6" else "workload"
    exact(probe_capabilities(build_path / "driver", mode, memory_backend=build_backend(build)), read(build_path / "capabilities.json"), "capability drift")
    require(shutil.which("taskset"), "taskset is required")
    return {"status":"PREPARED_NOT_EXECUTED", "science_pass":False,
        "build_sha256":sha((build_path / "build.json").read_bytes()),
        "cells":[c["id"] for c in selected["cells"]], "attempts":len(jobs(selected, comparison)),
        "comparison":comparison, "execution_budget":execution_budget(selected),
        "policy":read(CONFIG / POLICY), "baselines":read(CONFIG / BASELINES)}


def recorded_paths(request, bundle, origin):
    """Reconstruct immutable request text without reopening original input paths.

    The relocated build is independently hash-verified. Only these three known
    input path fields are mapped back to their recorded namespace for comparison;
    neither raw requests nor their hashes are rewritten during archival/replot.
    """
    origin = Path(origin)
    require(origin.is_absolute() and ".." not in origin.parts, "invalid recorded build namespace")
    request = deepcopy(request)
    for key in ("bpa", "kernel"):
        request[key] = str(origin / Path(request[key]).relative_to(bundle))
    for name in ("e06_diagnostics", "e06_execution_partition"):
        binding = request.get("execution", {}).get("configuration", {}).get(name)
        if binding:
            binding["kernel_symbols"]["path"] = str(origin / Path(binding["kernel_symbols"]["path"]).relative_to(bundle))
    if request.get("module_input"):
        request["module_input"]["path"] = str(origin / Path(request["module_input"]["path"]).relative_to(bundle))
        for companion in request["module_input"].get("companions", []):
            companion["path"] = str(origin / Path(companion["path"]).relative_to(bundle))
    return request


def noise_policy(reference, build, selected, host):
    from noise_admission import calibrate
    metadata, reference_build, samples = collect(reference)
    configuration = read(reference / "config/selection.json")
    require(configuration.get("comparison") == "reference-aa", "not an independent A/A reference")
    exact(reference_build, build, "A/A and candidate must use the same frozen build")
    exact(configuration["plan"], selected, "A/A coverage/input/repetitions differ")
    exact(read(reference / "prepare.json")["environment"], host, "A/A Host environment differs")
    policy = calibrate(analyze(samples, "reference-aa"))
    policy["reference_run_id"] = metadata["run_id"]
    policy["reference_checksums_sha256"] = sha((reference / "checksums.json").read_bytes())
    policy["reference_finished_unix_ns"] = max(read(p / "attempt.json")["host_after"]["unix_ns"]
                                               for p in (reference / "raw").iterdir())
    return policy


def check_campaign_binding(output, metadata):
    path = output / "config/campaign.json"
    if metadata.get("schema") == "txplane.stage-run.v2":
        require("campaign_sha256" in metadata, "campaign binding missing from run metadata")
    digest = metadata.get("campaign_sha256")
    require(path.is_file() == (digest is not None), "campaign binding copy missing or unexpected")
    if digest is None:
        return None
    campaign = read(path)
    from e06_campaign import campaign_level
    campaign_level(campaign)
    require(digest == sha(encoded(campaign)), "campaign binding digest differs")
    if "execution" in campaign or metadata.get("campaign_execution") is not None:
        from e06_parallel import check_run_binding
        from e06_assignments import from_run
        assignment = from_run(output, campaign, metadata)
        selection = read(output / "config/selection.json")
        check_run_binding(campaign, metadata.get("campaign_execution"),
                          read(output / "config/build/build.json"), selection["plan"],
                          selection["comparison"], read(output / "prepare.json")["environment"], assignment)
    return campaign


class CaptureIncomplete(ValueError):
    """An external sequence did not finish; evidence stays in its original run."""


def run(build_path, output, cells, comparison="probe", noise_reference=None, *, campaign=None, host_lease=None, campaign_execution=None, compact_report=False, campaign_assignment=None):
    require(not Path(output).is_symlink(), "refusing to overwrite stage run symlink")
    # Python callers (including campaign orchestration) may pass relative
    # paths, unlike the CLI. Freeze one absolute request namespace for replay.
    build_path, output = Path(build_path).resolve(), Path(output).resolve()
    noise_reference = Path(noise_reference).resolve() if noise_reference is not None else None
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite stage run")
    require(not output.resolve().is_relative_to(build_path.resolve()), "output must be outside frozen build")
    if noise_reference is not None:
        require(not output.resolve().is_relative_to(noise_reference.resolve()) and
                not noise_reference.resolve().is_relative_to(output.resolve()), "candidate and A/A directories must not be nested")
    with performance_host.exclusive(lease=host_lease):
        build = check_build(build_path)
        check_comparison(build, comparison)
        check_tools(build_path)
        full = read(build_path / "handoff/plan.json")
        selected = select(full, cells)
        check_transport_selection(selected, read(build_path / "handoff/manifest.json"), comparison)
        execution_budget(selected)  # Validate before creating any output or starting a child.
        mode = "t6" if shared.workload_kind(selected) == "t6" else "workload"
        exact(probe_capabilities(build_path / "driver", mode, memory_backend=build_backend(build)), read(build_path / "capabilities.json"), "capability drift")
        require(shutil.which("taskset"), "taskset is required")
        host = shared.host_environment()
        from e06_parallel import check_run_binding
        check_run_binding(campaign, campaign_execution, build, selected, comparison, host, campaign_assignment)
        if campaign_assignment is not None:
            require(campaign_assignment["claimed_unix_ns"] <= time.time_ns(), "group claim is in the future")
        source_identity = lifecycle.source_identity()
        if campaign_execution is not None:
            require(source_identity.get("dirty") is False and source_identity.get("commit") == build.get("source_commit"),
                    "parallel worker source commit/clean state changed; freeze a new campaign")
        require(noise_reference is None or comparison in ("formal-loop", "static-validation"), "A/A is for candidate admission only")
        policy = noise_policy(noise_reference, build, selected, host) if noise_reference else None
        output.mkdir(parents=True, exist_ok=False)
        (output / "config/tools").mkdir(parents=True)
        for folder in ("raw", "events", "figures"):
            (output / folder).mkdir()
        shutil.copytree(build_path, output / "config/build")
        for source in shared.TOOLS.glob("*.py"):
            shutil.copy2(source, output / "config/tools" / source.name)
        bundle = output / "config/build"
        from e06_cost import freeze_config, frozen_config
        freeze_config(output)
        frozen_config(output)
        if noise_reference:
            shutil.copytree(noise_reference, output / "config/noise-reference")
            write_new(output / "config/noise-policy.json", policy)
            exact(noise_policy(output / "config/noise-reference", build, selected, host), policy,
                  "archived A/A reference cannot be independently revalidated")
        run_id = "stages-" + uuid.uuid4().hex
        if campaign is not None:
            from e06_campaign import campaign_level
            campaign_level(campaign)
            write_new(output / "config/campaign.json", campaign)
        if campaign_assignment is not None:
            write_new(output / "config/campaign-assignment.json", campaign_assignment)
        write_new(output / "run.json", {"schema": "txplane.stage-run.v2", "run_id": run_id,
            "campaign_sha256": sha(encoded(campaign)) if campaign is not None else None,
            **({"campaign_execution": campaign_execution} if campaign_execution is not None else {}),
            **({"campaign_assignment_sha256": sha(encoded(campaign_assignment))} if campaign_assignment is not None else {}),
            "build_sha256": sha((bundle / "build.json").read_bytes()), "source": source_identity,
            "request_bundle_path": str(bundle),
            "cost_measurement_policy": "e06-v1",
            "science_pass": False, "profile": "frozen-build-plan"})
        write_new(output / "config/selection.json", {"cells": cells, "plan": selected, "jobs": jobs(selected, comparison), "comparison": comparison})
        write_new(output / "prepare.json", {"environment": host, "policy": "adjacent rotated arms, independent processes; separate instruction diagnostic",
            "limitations": "cooperative serialization only; OS cache, frequency, NUMA, SMT and external load uncontrolled"})
        from evidence_seal import EvidenceSeal
        from operation_timing import OperationTiming
        sealer, timing = EvidenceSeal(output), OperationTiming(output)
        with timing.phase('initial_seal'):
            sealer.checkpoint()
        try:
            for index, job in enumerate(jobs(selected, comparison)):
                with timing.phase('verify_previous', sequence=index):
                    sealer.verify()
                sample = output / "raw" / f"{index:04}"
                sample.mkdir()
                request = request_for(bundle, build, selected, job, run_id, index, e06_clocks=True)
                write_new(sample / "request.json", request)
                argv = [shutil.which("taskset"), "-c", str(host["affinity"][0]), str(bundle / "driver"),
                        f"--{mode}-sequence", str(sample / "request.json"), str(sample / "sequence.json")]
                print(f'stages {index+1}/{len(jobs(selected, comparison))}: {job["identity"]["cell_id"]} {job["probe"]}', flush=True)
                before = performance_host.snapshot(host["affinity"][0])
                performance_host.check_snapshot(host.get("topology", {}), before)
                budget = job_budget(selected, job)
                with timing.phase('capture', sequence=index, probe=job['probe']):
                    code, elapsed, outcome = lifecycle.invoke(argv, execution_environment(), sample / "stdout.log", sample / "stderr.log", budget["timeout_seconds"])
                    write_new(sample / "attempt.json", {"index": index, **job, **budget, "command": argv, "returncode": code,
                        "outcome": outcome, "process_seconds_diagnostic_only": elapsed, "host_before": before,
                        "host_after": performance_host.snapshot(host["affinity"][0])})
                with timing.phase('append_seal', sequence=index) as counters:
                    previous_bytes = sealer.hashed_bytes
                    sealer.checkpoint()
                    counters['hashed_bytes'] = sealer.hashed_bytes - previous_bytes
                performance_host.check_attempt(host, read(sample / "attempt.json"))
                if code != 0 or outcome != "finished":
                    raise CaptureIncomplete(f"failed sequence retained at {sample}; no in-place retry")
                if job["probe"] == "diagnostic":
                    with timing.phase('diagnostic_validation', sequence=index):
                        value = read(sample / "sequence.json")
                        validate_sequence(value, request, build["driver_sha256"])
                        from e06_diagnostics import validate as validate_fine
                        validate_fine(value)
                        cell = next(c for c in selected["cells"] if c["id"] == value["cell_id"])
                        require(not check_business(selected, cell, value, read(bundle / "handoff/manifest.json")),
                                f"diagnostic evidence gaps in {cell['id']}; timing not started")
                    # The recorded file remains sealed. Do not retain a multi-GB
                    # parsed diagnostic across child captures and report parsing.
                    del value
            return report(output, compact=compact_report)
        finally:
            # Never bless changed old evidence when retaining an interrupted run.
            with timing.phase('final_full_seal') as counters:
                previous_bytes = sealer.hashed_bytes
                sealer.checkpoint(full=True)
                counters['hashed_bytes'] = sealer.hashed_bytes - previous_bytes
                counters['collection_total_hashed_bytes'] = sealer.hashed_bytes


def t6_comparable(sequence):
    result = {key: sequence[key] for key in ("object_before", "object_after", "measurement_start_state")}
    fields = ("transaction_id", "status", "raw_status", "returned_hex", "events", "failure", "gas_consumed",
              "native_instructions", "kcalls", "hcalls", "cross_domain_calls", "copied_bytes", "peak_memory_bytes",
              "changed_objects", "created_objects", "deleted_objects", "loaded_members")
    result["transactions"] = [{key: tx["receipt"][key] for key in fields} for tx in sequence["transactions"]]
    return result


def collect(output, *, read_sequence=None):
    read_sequence = read if read_sequence is None else read_sequence
    lifecycle.integrity(output, readonly=True)
    metadata = read(output / "run.json")
    require(metadata.get("schema") in ("txplane.stage-run.v1", "txplane.stage-run.v2"), "not a stage run")
    check_campaign_binding(output, metadata)
    bundle = output / "config/build"
    build = check_build(bundle)
    check_tools(bundle)
    exact(metadata["build_sha256"], sha((bundle / "build.json").read_bytes()), "build identity changed")
    config = read(output / "config/selection.json")
    e06_clocks = metadata.get("cost_measurement_policy") == "e06-v1"
    require(metadata.get("cost_measurement_policy") in (None, "e06-v1"), "unknown E06 measurement policy")
    if e06_clocks:
        from e06_cost import frozen_config
        frozen_config(output)
    comparison = config.get("comparison", "probe")
    selected = select(read(bundle / "handoff/plan.json"), config["cells"])
    expected_config = {"cells": config["cells"], "plan": selected, "jobs": jobs(selected, comparison)}
    if "comparison" in config: expected_config["comparison"] = comparison
    exact(config, expected_config, "selection/schedule drift")
    expected_jobs = jobs(selected, comparison)
    require(sorted(p.name for p in (output / "raw").iterdir()) == [f"{i:04}" for i in range(len(expected_jobs))], "missing/extra attempts")
    manifest = read(bundle / "handoff/manifest.json")
    manifest_hash = sha((bundle / "handoff/manifest.json").read_bytes())
    samples, diagnostics, pairs = [], {}, {}
    t6 = shared.workload_kind(selected) == "t6"
    for index, job in enumerate(expected_jobs):
        sample = output / "raw" / f"{index:04}"
        attempt = read(sample / "attempt.json")
        performance_host.check_attempt(read(output / "prepare.json")["environment"], attempt)
        check_attempt(selected, job, attempt)
        require(attempt["returncode"] == 0 and attempt["outcome"] == "finished", "incomplete producer")
        expected_identity = {"index": index, **job}
        exact({key: attempt.get(key) for key in expected_identity}, expected_identity, "wrong attempt identity")
        require(attempt.get("count_condition") == job.get("count_condition"), "wrong attempt count condition")
        request = request_for(bundle, build, selected, job, metadata["run_id"], index, e06_clocks=e06_clocks)
        request = recorded_paths(request, bundle, metadata.get("request_bundle_path", str(bundle)))
        require((sample / "request.json").read_bytes() == encoded(request), "request differs from frozen plan")
        value = read_sequence(sample / "sequence.json")
        if request["execution"]["configuration"].get("e06_transport"):
            from e06_transport import validate as validate_transport
            validate_transport(value)
        if request["execution"]["configuration"].get("execution_condition") == "cold-rebuild-v1":
            from e06_cost import validate_cold_rebuild
            validate_cold_rebuild(value)
        if comparison != "probe" and job["probe"] != "diagnostic":
            import json
            for tx in value["transactions"]:
                if tx["role"] == "deploy": continue
                records = [json.loads(t.split(";", 1)[1]) for t in tx["receipt"]["trace"]
                           if t.startswith("txplane-workload-observation-v1;")]
                expected_loop = request["execution"]["configuration"]["engine"]["interpreter_loop"]
                require(len(records) == 1 and records[0].get("formal_loop") == expected_loop,
                        "actual VM did not observe requested formal loop")
                if comparison == "static-validation":
                    expected_static = request["execution"]["configuration"].get("static_validation", "full")
                    require(records[0].get("static_validation") == expected_static, "actual static validation mode differs")
                    require(type(records[0].get("static_identity_hits")) is int and records[0]["static_identity_hits"] >= 0,
                            "missing actual identity-hit count")
                    require(expected_static != "full" or records[0]["static_identity_hits"] == 0,
                            "reference unexpectedly skipped structural validation")
        exact({key: value[key] for key in job["identity"]}, job["identity"], "producer identity differs")
        exact(value["sequence_id"], request["sequence_id"], "sequence identity differs")
        if t6:
            roles = ["deploy"] + ["warmup"] * request["warmup_transactions"] + ["measure"] * request["measured_transactions"]
            validate_t6(value, roles=roles, driver_sha256=build["driver_sha256"], entry_id=request["entry_id"], request=request)
        else:
            validate_sequence(value, request, build["driver_sha256"])
        if job["probe"] == "diagnostic":
            if request["execution"]["configuration"].get("e06_diagnostics"):
                from e06_diagnostics import validate as validate_fine
                validate_fine(value)
            cell = next(c for c in selected["cells"] if c["id"] == value["cell_id"])
            require(not check_business(selected, cell, value, manifest), "diagnostic has unclosed cost evidence gaps")
            for tx in value["transactions"][1:]:
                mix = tx["receipt"]["workload_observation"]["instruction_mix"]
                require(mix["schema"] == "txplane.instruction-body-counts.v1" and mix["error"] is None, "missing/truncated instruction mix")
                total = tx["receipt"]["native_instructions"]
                require(mix["kernel_steps"] + sum(mix["user_steps_by_view"].values()) == sum(mix["classes"].values()) == total,
                        "diagnostic instruction mix does not reconcile with native work")
            diagnostics[value["cell_id"], value["seed"]] = value
        else:
            samples.append({"probe": job["probe"], "sequence": value})
            key = (value["cell_id"], value["seed"], value["repetition"])
            pairs.setdefault(key, {})[job["probe"]] = value
            if not t6:
                exact(comparable(value), comparable(diagnostics[value["cell_id"], value["seed"]]), "probe changed diagnostic business/state/Gas")
    arms = comparison_arms(comparison)
    transport_comparison = comparison.removesuffix("-count")
    if transport_comparison in ("direct-copy", "ipc-copy"):
        from e06_transport import validate as validate_transport
        candidates = [s['sequence'] for s in samples if s['probe'] == transport_comparison or
                      (comparison.endswith('-count') and s['probe'] == 'count')]
        # An entry refusal must NOT publish a receiver. This narrow boundary
        # comparison requires the full independent typed diagnostic above;
        # it makes no copied-byte consumption/cost claim. Generic no-op cells
        # (including root-only sensitive rejection) remain inadmissible.
        require(any(validate_transport(s)['actual_receiver_consumed'] for s in candidates)
                or (transport_comparison == "ipc-copy" and candidates
                    and all(s['cell_id'] == 'ipc-entry-reject' for s in candidates)),
                "transport comparison never consumed a copied receiver")
    for pair in pairs.values():
        require(set(pair) == set(arms), "incomplete comparison pair")
        compare = t6_comparable if t6 else comparable
        exact(compare(pair[arms[0]]), compare(pair[arms[1]]), "comparison changed business/state/Gas/guest work")
        for off, on in zip(pair[arms[0]]["transactions"], pair[arms[1]]["transactions"]):
            if transport_comparison in ("direct-copy", "ipc-copy"):
                from e06_transport import comparable_receipt
                exact(comparable_receipt(off['receipt']), comparable_receipt(on['receipt']),
                      "transport changed canonical receipt")
            fields = ("kcalls", "hcalls", "copied_bytes", "peak_memory_bytes", "loaded_members")
            exact({k: off["receipt"][k] for k in fields}, {k: on["receipt"][k] for k in fields},
                  "probe changed call/memory/load-set work")
    if t6:
        for probe in arms:
            sequences = [s["sequence"] for s in samples if s["probe"] == probe]
            verify_t6(selected, manifest, manifest_hash, {"schema": "txplane.t6-scan.measurements.v1", "test_only": False,
                "run_id": metadata["run_id"], "plan_sha256": sha(encoded(selected)), "artifact_manifest_sha256": manifest_hash,
                "abi_suite_id": 7, "sequences": sequences}, full_plan=read(bundle / "handoff/plan.json"))
    policy_path = output / "config/noise-policy.json"
    if policy_path.exists():
        require(comparison in ("formal-loop", "static-validation"), "unexpected calibration on non-candidate run")
        policy = noise_policy(output / "config/noise-reference", build, selected,
                              read(output / "prepare.json")["environment"])
        exact(read(policy_path), policy, "noise policy changed after calibration")
        first = min(read(p / "attempt.json")["host_before"]["unix_ns"] for p in (output / "raw").iterdir())
        require(policy["reference_finished_unix_ns"] < first, "noise calibration did not precede candidate execution")
    else:
        require(not (output / "config/noise-reference").exists(), "noise reference without frozen policy")
    return metadata, build, samples


def report(output, *, compact=False):
    from report_sequences import ParsedSequences
    from operation_timing import OperationTiming
    timing = OperationTiming(output)
    with timing.phase('report_total'):
        with ParsedSequences(output / "raw", read) as read_sequence:
            destination = _report(output, read_sequence, compact=compact)
        with timing.phase('report_full_integrity'):
            lifecycle.integrity(output, readonly=True)
    return destination


def _report(output, read_sequence, *, compact=False):
    from operation_timing import OperationTiming
    timing = OperationTiming(output)
    with timing.phase('collect_and_validate'):
        metadata, build, samples = collect(output, read_sequence=read_sequence)
    comparison = read(output / "config/selection.json").get("comparison", "probe")
    with timing.phase('stage_analysis'):
        chart = analyze(samples, comparison=comparison)
    if metadata.get("cost_measurement_policy") == "e06-v1":
        from e06_cost import analyze as analyze_cost, frozen_config
        from e06_completeness import binding_from_run, has_deployment_proof
        with timing.phase('cost_analysis'):
            chart["e06_cost"] = analyze_cost(samples, *frozen_config(output), comparison=comparison,
                plan=read(output / "config/selection.json")["plan"],
                proof_binding=binding_from_run(output) if any(has_deployment_proof(s['sequence']) for s in samples) else None)
    # collect() has already validated the diagnostic requests/results and their
    # identity with timed executions. Preserve these nested costs separately.
    fine, fine_stages, guest_native, guest_failures = [], [], [], []
    for path in sorted((output / "raw").glob("*/attempt.json")):
        if read(path)["probe"] != "diagnostic": continue
        sequence = read_sequence(path.parent / "sequence.json")
        if sequence["execution_request"]["configuration"].get("e06_diagnostics"):
            from e06_diagnostics import validate as validate_fine
            guest_native.append(validate_fine(sequence))
        for tx in sequence["transactions"][1:]:
            from stage_stats import guest_failure_observation
            failure = guest_failure_observation(tx["receipt"])
            if failure["status"] != "NOT_OBSERVED":
                guest_failures.append({"sequence_id": sequence["sequence_id"],
                    "transaction_id": tx["receipt"]["transaction_id"], "observation": failure})
            work = tx["receipt"]["workload_observation"].get("host_work")
            if work is not None:
                require(work["schema"] == "txplane.host-work.v1" and work["error"] is None, "incomplete Host work observation")
                fine.append({"cell_id": sequence["cell_id"], "seed": sequence["seed"],
                    "sequence_id": sequence["sequence_id"], "transaction_id": tx["receipt"]["transaction_id"],
                    "role": tx["role"], "raw_status": tx["receipt"]["raw_status"], "observation": work})
            stages = tx["receipt"]["workload_observation"].get("stage_observation")
            if stages is not None:
                require(stages["schema"] == "txplane.e06-stage-observation.v1"
                        and stages["error"] is None, "incomplete VM stage observation")
                fine_stages.append({"cell_id": sequence["cell_id"], "seed": sequence["seed"],
                    "sequence_id": sequence["sequence_id"], "transaction_id": tx["receipt"]["transaction_id"],
                    "role": tx["role"], "raw_status": tx["receipt"]["raw_status"], "observation": stages})
    chart["diagnostic_host_work"] = fine
    chart["diagnostic_stage_observation"] = fine_stages
    chart["diagnostic_guest_failures"] = guest_failures
    chart["e06_fine_diagnostics"] = guest_native
    if "e06_cost" in chart:
        chart["e06_cost"]["fine_diagnostics"] = guest_native
        from e06_transport import validate as validate_transport
        chart["e06_cost"]["transport_evidence"] = [
            {"sequence_id": s['sequence']['sequence_id'], **validate_transport(s['sequence'])}
            for s in samples if s['sequence']['execution_request']['configuration'].get('e06_transport')]
    path_costs, resources, timeline = [], [], []
    for path in sorted((output / "raw").glob("*/attempt.json")):
        attempt = read(path)
        sequence = read_sequence(path.parent / "sequence.json")
        identity = {k: sequence[k] for k in ("cell_id", "sequence_id", "seed", "repetition")}
        if attempt["probe"] == "diagnostic":
            for tx in sequence["transactions"]:
                if tx.get("host_cost") is not None:
                    path_costs.append({**identity, "transaction_id": tx["receipt"]["transaction_id"],
                                       "role": tx["role"], "observation": tx["host_cost"]})
            resources.extend({**identity, **r} for r in sequence.get("resource_samples", []))
        else:
            for tx in sequence["transactions"]:
                timeline.append({**identity, "probe": attempt["probe"], "transaction_id": tx["receipt"]["transaction_id"],
                    "role": tx["role"], "status": tx["receipt"]["raw_status"], "service_ns": tx["service_end_ns"]-tx["service_start_ns"],
                    "gas": tx["receipt"]["gas_consumed"], "instructions": tx["receipt"]["native_instructions"]})
    chart.update(diagnostic_path_costs=path_costs, diagnostic_resources=resources, transaction_timeline=timeline)
    # Lifecycle costs are a separate ledger.  It accepts only direct service
    # boundaries or named Host spans and deliberately leaves activation and
    # amortization null when the sequence did not record them.
    from lifecycle_cost import analyze as analyze_lifecycle
    chart["lifecycle_cost"] = analyze_lifecycle(samples)
    from observation_coverage import coverage
    chart["observation_coverage"] = coverage(chart)
    if comparison == "static-validation":
        import json
        counters = []
        for sample in samples:
            hits = 0
            for row in sample["sequence"]["transactions"]:
                for trace in row["receipt"]["trace"]:
                    if trace.startswith("txplane-workload-observation-v1;"):
                        hits += json.loads(trace.split(";", 1)[1])["static_identity_hits"]
            counters.append({"cell_id": sample["sequence"]["cell_id"], "seed": sample["sequence"]["seed"],
                             "repetition": sample["sequence"]["repetition"], "arm": sample["probe"], "identity_hits": hits})
        chart["static_validation_observations"] = counters
        chart["candidate_path_exercised"] = any(c["identity_hits"] > 0 for c in counters if c["arm"] == chart["candidate"])
    if (output / "config/noise-policy.json").exists():
        from noise_admission import admit
        chart["noise_admission"] = admit(chart, read(output / "config/noise-policy.json"))
        chart["qualification"] = chart["noise_admission"]["status"]
    chart.update(run_id=metadata["run_id"], raw_checksums_sha256=sha((output / "checksums.json").read_bytes()),
        environment=read(output / "prepare.json")["environment"],
        build_provenance={k: build[k] for k in ("driver_sha256", "kernel_sha256", "source_files_sha256", "host_build")})
    if "e06_cost" in chart:
        chart["e06_cost"]["provenance"] = {k: chart[k] for k in
            ("run_id", "raw_checksums_sha256", "environment", "build_provenance")}
        chart["e06_cost"]["lifecycle_cost"] = chart["lifecycle_cost"]
    from stage_plot import render
    destination = output / "figures" / ("stages-" + uuid.uuid4().hex[:12])
    with timing.phase('render', compact=compact):
        render(destination, chart, compact=compact)
    if comparison in ("formal-loop", "static-validation"):
        from performance_stats import analyze as analyze_performance
        from performance_plot import render as render_performance
        selected = read(output / "config/selection.json")["plan"]
        baseline = {"sequences": [s["sequence"] for s in samples if s["probe"] == chart["baseline"]]}
        candidate = {"sequences": [s["sequence"] for s in samples if s["probe"] == chart["candidate"]]}
        verdict = {"status": "MEASUREMENTS_VALIDATED"}  # collect validated every planned side, never surviving-only
        performance = analyze_performance(selected, candidate, verdict, run_id=metadata["run_id"] + ":candidate",
            baseline_report=baseline, baseline_verdict=verdict, baseline_run_id=metadata["run_id"] + ":reference")
        performance["comparison_mode"] = "adjacent-rotated-same-build-" + comparison
        performance["raw_checksums_sha256"] = chart["raw_checksums_sha256"]
        performance["build_provenance"] = chart["build_provenance"]
        performance["environment"] = chart["environment"]
        performance["noise_admission"] = chart.get("noise_admission")
        for row in performance["comparisons"]:
            row["relation"] = "same-build/artifact/input/strategy/gas/work; both quiet and stage-instrumented"
        render_performance(destination / "performance", performance)
    print(f'Validated probe pairs; G3/G4: {destination}; {chart["qualification"]}', flush=True)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    execute = sub.add_parser("run")
    execute.add_argument("--build", required=True, type=Path)
    execute.add_argument("--output", required=True, type=Path)
    execute.add_argument("--cell", action="append", default=[])
    execute.add_argument("--comparison", choices=tuple(COMPARISONS), default="probe")
    execute.add_argument("--noise-reference", type=Path)
    execute.add_argument("--compact-report", action="store_true", help="store repeated derived JSON fields once")
    render = sub.add_parser("report")
    render.add_argument("--run", required=True, type=Path)
    render.add_argument("--compact-report", action="store_true", help="store repeated derived JSON fields once")
    args = parser.parse_args()
    try:
        if args.action == "run":
            run(args.build.resolve(), args.output.absolute(), args.cell, args.comparison,
                args.noise_reference.resolve() if args.noise_reference else None, compact_report=args.compact_report)
        else:
            report(args.run.absolute(), compact=args.compact_report)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"stage diagnostic error: {error}\n")


if __name__ == "__main__":
    main()
