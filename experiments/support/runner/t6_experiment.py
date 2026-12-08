"""OPT-004 adapter for the existing experiment lifecycle, not a second chain."""
import os
from pathlib import Path
import platform
import shutil
import time
import uuid

import main as lifecycle
import performance_stats
import performance_plot
import performance_host
from measurement import validate_sequence
from execution_protocol import SCHEMA, execution_environment, execution_request, probe_capabilities, validate_common, validate_preview, build_backend, preview
from t6_build import check_build
from t6_scan import ROOT, encoded, read, require, sha, validate_selection, write_new
from t6_scan_oracle import verify as business_verify

ADAPTER = "t6-sequence-v2"
TOOLS = Path(__file__).resolve().parent


def host_environment(cpu=None):
    cpu = performance_host.selected_cpu() if cpu is None else cpu
    require(type(cpu) is int and cpu in os.sched_getaffinity(0), "host CPU outside allowed affinity")
    governors = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor")
    cpuinfo = Path("/proc/cpuinfo").read_text()
    return {"platform": platform.platform(), "machine": platform.machine(),
            "cpu_model": next((line.split(":", 1)[1].strip() for line in cpuinfo.splitlines() if line.startswith("model name")), "unknown"),
            "affinity": [cpu], "page_size": os.sysconf("SC_PAGE_SIZE"),
            "frequency_governor": governors.read_text().strip() if governors.exists() else None,
            "memory_budget_enforced": False, "disk_budget_enforced": False,
            "numa_policy": "not-controlled", "turbo": "not-controlled", "pmu": "not-collected",
            "host_name": platform.node(), "topology": performance_host.topology(cpu)}


def prepare(config, bundle, run_id, pilot_run=None):
    build = check_build(bundle)
    selected = config["workload_plan"]
    validate_workload_selection(read(bundle / "handoff/plan.json"), selected)
    require(build.get("workload", "t6") == workload_kind(selected), "build belongs to another workload")
    require(config["profile"]["probe_mode"] == "off" and config["profile"]["warmup"] == 0,
            "T6 adapter supports the frozen coarse observation policy only")
    require(shutil.which("taskset"), "taskset is required for recorded CPU affinity")
    environment = host_environment()
    pilot = pilot_reference(pilot_run, bundle, selected, environment) if pilot_run else None
    validate_preview(config)
    backend = build_backend(build)
    config = {**config, "execution_protocol": preview(backend)}
    capabilities = probe_capabilities(bundle / "driver", "t6" if workload_kind(selected) == "t6" else "workload", memory_backend=backend)
    require(encoded(capabilities) == encoded(read(bundle / "capabilities.json")), "driver capability changed since build")
    run = lifecycle.run_path(config["experiment_id"], config["profile"]["name"], run_id)
    run.mkdir(parents=True, exist_ok=False)
    for folder in ("config/tools", "raw", "events", "derived", "tables", "figures"):
        (run / folder).mkdir(parents=True, exist_ok=True)
    shutil.copytree(bundle, run / "config/build")
    for source in TOOLS.glob("*.py"):
        shutil.copy2(source, run / "config/tools" / source.name)
    if pilot:
        lifecycle.write(run / "config/pilot-reference.json", pilot)
    lifecycle.write(run / "config/effective.json", config)
    lifecycle.write(run / "run.json", {"schema_version": 1, "run_id": run_id, "experiment_id": config["experiment_id"],
        "case_id": config["case"]["id"], "profile": config["profile"]["name"], "adapter": ADAPTER if workload_kind(selected) == "t6" else "workload-sequence-v2",
        "run_kind": "production-real", "fixture_kind": "production-deploy", "source": lifecycle.source_identity(),
        "execution_key": sha(encoded({"config": config, "build": build["files"], "host": environment, "pilot": pilot})),
        "pilot_reference_sha256": sha(encoded(pilot)) if pilot else None,
        "build_sha256": sha((bundle / "build.json").read_bytes()), "science_pass": False, "paper_candidate": False})
    lifecycle.write(run / "prepare.json", {"schema_version": 1, "environment": environment,
        "resource_budget": config["profile"], "build_provenance": "LOCAL_BUILD_RECORDED",
        "measurement_policy": "LINEAGE + workload-measurement load-set/metadata snapshot; VM logs captured; per-step state diagnostics run separately",
        "uncontrolled": "OS page cache, frequency, NUMA and external host contention; no zero-cost probe claim"})
    for name in ("stdout.log", "stderr.log"):
        (run / name).touch(exist_ok=False)
    lifecycle.set_status(run, "prepared", science_pass=False, paper_candidate=False)
    lifecycle.seal(run)
    return run


def workload_kind(selected):
    return {"txplane.normal.plan.v1": "normal", "txplane.sensitive.plan.v1": "sensitive", "txplane.shape.plan.v1": "shape", "txplane.scale.plan.v1": "scale", "txplane.lifecycle.plan.v1": "lifecycle", "txplane.application.plan.v3": "application", "txplane.business.plan.v2": "business", "txplane.counter.plan.v1": "counter", "txplane.steady.plan.v1": "steady"}.get(selected["schema"], "t6")


def validate_workload_selection(full, selected):
    if workload_kind(selected) == "t6":
        validate_selection(full, selected)
    else:
        require(encoded(full) == encoded(selected), "batch plan differs from the recorded build")


def schedule(selected):
    if workload_kind(selected) == "t6":
        return selected["schedule"]
    # One full state diagnostic per cell/seed, independent of all timing repeats.
    seen, diagnostics = set(), []
    for item in selected["schedule"]:
        key = (item["cell_id"], item["seed"])
        if key not in seen:
            diagnostics.append({**item, "diagnostic": True})
            seen.add(key)
    return diagnostics + [{**item, "diagnostic": False} for item in selected["schedule"]]


def context(run, *, readonly=False):
    lifecycle.integrity(run, readonly=readonly)
    metadata = read(run / "run.json")
    require(metadata.get("adapter") in (ADAPTER, "workload-sequence-v2"), "not a recorded sequence v2 run; use archived tools for v1")
    bundle = run / "config/build"
    build = check_build(bundle)
    # Current implementation must match archived code before execution/analysis;
    # do not silently reinterpret old raw with a new algorithm.
    for path in (run / "config/tools").glob("*.py"):
        require((TOOLS / path.name).is_file() and sha(path.read_bytes()) == sha((TOOLS / path.name).read_bytes()),
                f"analysis/adapter changed since prepare: {path.name}; use a fresh run")
    effective = read(run / "config/effective.json")
    validate_preview(effective, build_backend(build))
    selected = effective["workload_plan"]
    validate_workload_selection(read(bundle / "handoff/plan.json"), selected)
    require(all(a["schedule_index"] < len(schedule(selected)) for a in attempts(run)),
            "unplanned sequence attempt")
    return metadata, bundle, build, selected


def attempts(run):
    rows = []
    for path in sorted((run / "raw").glob("*/attempt.json")):
        require(not path.is_symlink() and path.resolve().is_relative_to((run / "raw").resolve()), "attempt escapes raw")
        row = read(path)
        require(row.get("sample") == str(path.parent.relative_to(run)) and
                type(row.get("schedule_index")) is int and row["schedule_index"] >= 0, "invalid attempt path/index")
        rows.append(row)
    return rows


def latest_attempts(run):
    result = {}
    for attempt in attempts(run):
        result[attempt["schedule_index"]] = attempt
    return result


def terminal_state(path, outcome, code):
    """An unexpected business rejection is not a retryable transport failure."""
    if outcome == "interrupted":
        return "interrupted"
    if outcome != "finished":
        return "infrastructure-fail"
    try:
        value = read(path)
        if value.get("schema") == SCHEMA and value.get("terminal_status") == "unexpected-rejection":
            return "semantic-fail"
    except (OSError, ValueError, AttributeError):
        return "infrastructure-fail"
    return "completed" if code == 0 else "infrastructure-fail"


def sequence_request(bundle, build, selected, identity, run_id, index, attempt_id):
    """One derivation for execution, resume and read-only report validation."""
    manifest = read(bundle / "handoff/manifest.json")
    cell = next(c for c in selected["cells"] if c["id"] == identity["cell_id"])
    logical_id = f"{run_id}:{index}"
    sequence_id = f"{logical_id}:{attempt_id}"
    if workload_kind(selected) != "t6":
        from workload_protocol import request_for
        return request_for(bundle, selected, cell, identity, sequence_id,
                           logical_sequence_id=logical_id, attempt_id=attempt_id, memory_backend=build_backend(build))
    bpa_name = f'artifacts/{cell["artifact"]}.bpa'
    return {"schema": "txplane.t6-sequence.request.v2", "sequence_id": sequence_id,
        "execution": execution_request(logical_id, attempt_id, memory_backend=build_backend(build)), **identity,
        "bpa": str(bundle / "handoff" / bpa_name), "kernel": str(bundle / "handoff/kernel.elf"),
        "bpa_sha256": manifest["files"][bpa_name]["sha256"], "kernel_sha256": build["kernel_sha256"],
        "module": cell["module"], "function": cell["function"], "entry_id": manifest["entries"][cell["variant"]]["entry_id"],
        "calls": cell["calls"], "object_bytes": cell["object_bytes"], "resource_limit": 5_000_000,
        "warmup_transactions": selected["sampling"]["warmup_transactions"],
        "measured_transactions": selected["sampling"]["measured_transactions"]}


def validate_recorded_request(sample, bundle, build, selected, identity, run_id, index, attempt, value):
    require(attempt["logical_sequence_id"] == f"{run_id}:{index}", "attempt logical identity changed")
    request = sequence_request(bundle, build, selected, identity, run_id, index, attempt["attempt_id"])
    require(request["sequence_id"] == attempt["sequence_id"], "attempt ID changed")
    require((sample / "request.json").read_bytes() == encoded(request), "recorded request differs from frozen plan")
    caller = 0xA11CE if request.get("genesis") == "foundation" else 42
    validate_common(value, caller=caller, diagnostic=identity.get("diagnostic", False), request=request)
    return request


def execute(run):
    if read(run / "run.json")["profile"] == "perf":
        with performance_host.exclusive():
            return execute_serial(run)
    return execute_serial(run)


def execute_serial(run):
    metadata, bundle, build, selected = context(run)
    config = read(run / "config/effective.json")
    require(read(run / "status.json")["state"] in ("prepared", "running", "interrupted", "infrastructure-fail"),
            "cannot rerun completed/semantically failed sequence; use a fresh run")
    host = read(run / "prepare.json")["environment"]
    require(host == host_environment(), "measurement host or affinity changed; use a fresh run")
    previous = latest_attempts(run)
    lifecycle.set_status(run, "running")
    execution_schedule = schedule(selected)
    batch = workload_kind(selected) != "t6"
    failures = []
    for index, identity in enumerate(execution_schedule):
        old = previous.get(index)
        if old and old["outcome"] == "finished" and old["returncode"] == 0:
            continue
        if old and read(run / old["sample"] / "result.json")["terminal_status"] == "semantic-fail":
            failures.append(index)
            continue  # Never retry a semantic outcome on resume.
        number = 1 + sum(a["schedule_index"] == index for a in attempts(run))
        sample = run / "raw" / f"{index:04}-{number:03}"
        # A killed parent may leave logs without attempt.json. Preserve that
        # incomplete directory and restart the whole ledger sequence elsewhere.
        while sample.exists() or sample.is_symlink():
            number += 1
            sample = run / "raw" / f"{index:04}-{number:03}"
        sample.mkdir()
        request = sequence_request(bundle, build, selected, identity, metadata["run_id"], index, number)
        write_new(sample / "request.json", request)
        argv = [shutil.which("taskset"), "-c", str(host["affinity"][0]), str(bundle / "driver"),
                "--workload-sequence" if batch else "--t6-sequence", str(sample / "request.json"), str(sample / "sequence.json")]
        print(f'{workload_kind(selected)} sequence {index+1}/{len(execution_schedule)}: {identity["cell_id"]} r{identity["repetition"]}'
              + (' [diagnostic, not timing]' if identity.get("diagnostic") else ''), flush=True)
        env = execution_environment()
        frozen = read(run / "checksums.json")["files"]
        started_at_ns = time.time_ns()
        host_before = performance_host.snapshot(host["affinity"][0])
        performance_host.check_snapshot(host.get("topology", {}), host_before)
        try:
            code, elapsed, outcome = lifecycle.invoke(argv, env, sample / "stdout.log", sample / "stderr.log",
                                                       config["profile"]["timeout_seconds"])
        except OSError as error:
            code, elapsed, outcome = None, None, str(error)
        write_new(sample / "attempt.json", {"schema_version": 1, "schedule_index": index,
            "sample": str(sample.relative_to(run)), **identity, "sequence_id": request["sequence_id"],
            "logical_sequence_id": request["execution"]["logical_sequence_id"], "attempt_id": number,
            "iteration": identity["repetition"], "warmup": False,
            "started_at_unix_ns": started_at_ns, "ended_at_unix_ns": time.time_ns(),
            "host_before": host_before, "host_after": performance_host.snapshot(host["affinity"][0]),
            "command": argv, "returncode": code, "elapsed_seconds": elapsed, "outcome": outcome,
            "note": "subprocess time is diagnostic, never transaction latency or TPS"})
        measurement_file = sample / "sequence.json"
        terminal = terminal_state(measurement_file, outcome, code)
        write_new(sample / "result.json", {"schema_version": 1, "case_id": metadata["case_id"],
            "run_kind": "production-real", "fixture_kind": "production-deploy", "seed": identity["seed"],
            "iteration": identity["repetition"], "cell_id": identity["cell_id"],
            "terminal_status": terminal,
            "measurement": {"schema": SCHEMA, "path": "sequence.json",
                "sha256": sha(measurement_file.read_bytes()) if measurement_file.is_file() else None}})
        lifecycle.unchanged(run, frozen)
        lifecycle.seal(run)
        performance_host.check_attempt(host, read(sample / "attempt.json"))
        if terminal != "completed":
            if batch and terminal == "semantic-fail":
                failures.append(index)
                continue  # Independent next cell; not a retry/reset inside this ledger.
            lifecycle.set_status(run, terminal,
                reason="unexpected business rejection; no automatic retry" if terminal == "semantic-fail" else
                       "sequence failed; complete attempt retained; resume restarts the entire sequence")
            return False
    lifecycle.set_status(run, "executed", execution_failures=failures)
    return not failures


def collect(run):
    metadata, bundle, build, selected = context(run)
    latest = latest_attempts(run)
    sequences, issues = [], []
    for index, identity in enumerate(selected["schedule"]):
        attempt = latest.get(index)
        if not attempt:
            issues.append({**identity, "reason": "missing sequence"}); continue
        path = run / attempt["sample"] / "sequence.json"
        try:
            require(attempt["outcome"] == "finished" and attempt["returncode"] == 0, "failed/incomplete producer")
            performance_host.check_attempt(read(run / "prepare.json")["environment"], attempt)
            value = read(path)
            require({key: value.get(key) for key in identity} == identity and value.get("sequence_id") == attempt["sequence_id"],
                    "sequence identity mismatch")
            validate_recorded_request(path.parent, bundle, build, selected, identity,
                                      metadata["run_id"], index, attempt, value)
            sequences.append(value)
        except (OSError, ValueError, KeyError) as error:
            issues.append({**identity, "reason": str(error)})
    report = {"schema": "txplane.t6-scan.measurements.v1", "test_only": False, "run_id": metadata["run_id"],
        "abi_suite_id": 7, "plan_sha256": sha(encoded(selected)),
        "artifact_manifest_sha256": sha((bundle / "handoff/manifest.json").read_bytes()), "sequences": sequences}
    lifecycle.write(run / "derived/measurements.json", report)
    lifecycle.write(run / "derived/collection.json", {"schema_version": 1, "issues": issues,
        "planned_sequences": len(selected["schedule"]), "collected_sequences": len(sequences),
        "all_attempts": attempts(run), "raw_checksums_sha256": lifecycle.digest(run / "checksums.json")})
    return report, issues


def validate_report(bundle, build, selected, report):
    """Same admission for new results, historical baselines and pilot gates."""
    manifest = read(bundle / "handoff/manifest.json")
    cells = {c["id"]: c for c in selected["cells"]}
    roles = ["deploy"] + ["warmup"] * selected["sampling"]["warmup_transactions"] + ["measure"] * selected["sampling"]["measured_transactions"]
    for sequence in report["sequences"]:
        cell = cells[sequence["cell_id"]]
        validate_sequence(sequence, roles=roles, driver_sha256=build["driver_sha256"],
                          entry_id=manifest["entries"][cell["variant"]]["entry_id"])
    return business_verify(selected, manifest, sha((bundle / "handoff/manifest.json").read_bytes()), report,
                           full_plan=read(bundle / "handoff/plan.json"))


def verify(run):
    metadata, bundle, build, selected = context(run)
    report, issues = collect(run)
    try:
        require(not issues, "missing/failed sequences; see collection.json")
        verdict = validate_report(bundle, build, selected, report)
        verdict.update(status="MEASUREMENTS_VALIDATED", performance_verdict="MEASURED_NOT_REGRESSION_CALIBRATED",
                       limitations=["local source provenance, not a signed Host attestation",
                                    "coarse LINEAGE/load-set observations and captured VM logs included",
                                    "no measured exclusive stages, PMU or Host RSS", "no calibrated performance threshold"])
        ok = True
    except (ValueError, KeyError, TypeError) as error:
        verdict = {"status": "MEASUREMENT_INVALID", "reason": str(error), "science_pass": False,
                   "performance_verdict": "NOT_EVALUATED"}
        ok = False
    verdict["raw_checksums_sha256"] = lifecycle.digest(run / "checksums.json")
    lifecycle.write(run / "derived/verification.json", verdict)
    lifecycle.set_status(run, "verified" if ok else "semantic-fail")
    return ok


def plot(run, baseline_run=None):
    require(verify(run), "G1 requires complete independently validated measurements")
    metadata, bundle, build, selected = context(run)
    report = read(run / "derived/measurements.json")
    baseline, baseline_id, verification = None, None, None
    if baseline_run is not None:
        baseline_run = baseline_run.resolve()
        require(baseline_run != run.resolve(), "use default D1 comparison for one run")
        with lifecycle.locked(baseline_run):
            # Read-only baseline validation: never reclassify or overwrite historical evidence.
            bm, bb, br, bp = context(baseline_run, readonly=True)
            verification = read(baseline_run / "derived/verification.json")
            require(verification["status"] == "MEASUREMENTS_VALIDATED" and
                    verification["raw_checksums_sha256"] == lifecycle.digest(baseline_run / "checksums.json"), "baseline not validated")
            require(encoded(bp) == encoded(selected), "baseline plan/lifecycle changed")
            require(read(baseline_run / "prepare.json")["environment"] == read(run / "prepare.json")["environment"], "baseline host differs")
            require(br["host_build"] == build["host_build"], "baseline build settings differ")
            for artifact in ("kernel.elf", "artifacts/group.bpa", "artifacts/separate.bpa"):
                require((bb / "handoff" / artifact).read_bytes() == (bundle / "handoff" / artifact).read_bytes(),
                        "same-artifact host comparison requires identical Kernel/BPA")
            baseline, missing = collect_readonly(baseline_run)
            require(not missing, "baseline raw incomplete")
            validate_report(bb, br, bp, baseline)
            baseline_id = bm["run_id"]
    chart = performance_stats.analyze(selected, report, read(run / "derived/verification.json"),
        run_id=metadata["run_id"], baseline_report=baseline, baseline_verdict=verification, baseline_run_id=baseline_id)
    chart["environment"] = read(run / "prepare.json")["environment"]
    chart["build_sha256"] = metadata["build_sha256"]
    chart["source"] = metadata["source"]
    chart["build_provenance"] = {k: build[k] for k in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")}
    chart["raw_checksums_sha256"] = lifecycle.digest(run / "checksums.json")
    chart["pilot_reference"] = read(run / "config/pilot-reference.json") if metadata.get("pilot_reference_sha256") else None
    output = run / "figures" / ("performance-" + uuid.uuid4().hex[:12])
    performance_plot.render(output, chart)
    print(f"G1/G2, pairs and absolute tables: {output}")
    coverage = selected["coverage"]
    print(f'T6 validated: {coverage["cells"]} cells, {coverage["independent_sequences"]} independent sequences, '
          f'{coverage["measured_transactions"]} measured transactions; thresholds NOT_CALIBRATED')
    return output


def collect_readonly(run):
    """Reconstruct baseline from sealed raw, never trust mutable derived numerics."""
    metadata, bundle, build, selected = context(run, readonly=True)
    latest, sequences = latest_attempts(run), []
    for i, identity in enumerate(selected["schedule"]):
        attempt = latest.get(i)
        if not attempt or attempt["returncode"] != 0 or attempt["outcome"] != "finished":
            return None, True
        performance_host.check_attempt(read(run / "prepare.json")["environment"], attempt)
        sequence = read(run / attempt["sample"] / "sequence.json")
        require({k: sequence[k] for k in identity} == identity and sequence.get("sequence_id") == attempt["sequence_id"],
                "baseline raw identity differs")
        validate_recorded_request(run / attempt["sample"], bundle, build, selected, identity,
                                  metadata["run_id"], i, attempt, sequence)
        sequences.append(sequence)
    return {"schema": "txplane.t6-scan.measurements.v1", "test_only": False, "run_id": metadata["run_id"],
            "abi_suite_id": 7, "plan_sha256": sha(encoded(selected)),
            "artifact_manifest_sha256": sha((bundle / "handoff/manifest.json").read_bytes()), "sequences": sequences}, False


def pilot_reference(pilot_run, bundle, full_plan, environment):
    """Validate sealed pilot raw before creating a matrix run; do not reuse its samples."""
    require("selection" not in full_plan, "pilot gate applies to the full matrix only")
    pilot_run = Path(pilot_run).resolve()
    with lifecycle.locked(pilot_run):
        metadata, pilot_bundle, build, selected = context(pilot_run, readonly=True)
        require(read(pilot_run / "status.json")["state"] == "verified", "pilot is not verified")
        require(selected.get("selection", {}).get("kind") == "paired-cell", "pilot must be a paired-cell run")
        validate_selection(full_plan, selected)
        require((pilot_bundle / "build.json").read_bytes() == (bundle / "build.json").read_bytes(),
                "pilot and full matrix must use the same recorded build")
        require(read(pilot_run / "prepare.json")["environment"] == environment, "pilot host differs")
        verification = read(pilot_run / "derived/verification.json")
        raw_digest = lifecycle.digest(pilot_run / "checksums.json")
        require(verification["status"] == "MEASUREMENTS_VALIDATED" and
                verification["raw_checksums_sha256"] == raw_digest, "pilot validation does not match sealed raw")
        report, missing = collect_readonly(pilot_run)
        require(not missing, "pilot raw incomplete")
        validate_report(pilot_bundle, build, selected, report)
        chart = performance_stats.analyze(selected, report, verification, run_id=metadata["run_id"])
        return {"schema": "txplane.t6-pilot-reference.v1", "run_id": metadata["run_id"],
                "run_path": str(pilot_run), "plan_sha256": sha(encoded(selected)),
                "build_sha256": sha((bundle / "build.json").read_bytes()), "raw_checksums_sha256": raw_digest,
                "report_sha256": sha(encoded(report)), "selection": selected["selection"],
                "coverage": selected["coverage"], "comparison_rows": chart["comparisons"],
                "gate": "MEASUREMENTS_VALIDATED", "sample_reuse": False,
                "note": "validity gate, not a speedup threshold; full matrix uses fresh independent sequences"}


def dispatch(args, config):
    require(args.target == "E03" and args.case in (None, "E03-DOMAIN"), "select E03-DOMAIN")
    require(args.profile in ("quick", "perf"), "T6 timing supports quick/perf only")
    require(not args.resume or args.action in ("run", "all"), "--resume applies to run/all")
    if args.action in ("collect", "verify", "plot") or args.resume or args.skip_existing:
        require(args.run_id, "saved T6 stages require --run-id")
        run = lifecycle.run_path("E03", args.profile, args.run_id)
    else:
        require(args.t6_build, "T6 requires --t6-build DIRECTORY from t6_build.py; artifact-only snapshots are insufficient")
        run_id = args.run_id or "t6-" + uuid.uuid4().hex[:16]
        run = prepare(config, Path(args.t6_build).resolve(), run_id, args.t6_pilot_run)
    print(f"T6 run: {run}")
    with lifecycle.locked(run):
        _, bundle, _, saved_plan = context(run)
        if args.t6_cell:
            require(encoded(saved_plan) == encoded(config["workload_plan"]), "requested cell differs from saved run")
        if args.resume or args.skip_existing:
            if not args.t6_cell:
                validate_selection(config["workload_plan"], saved_plan)
                config["workload_plan"] = saved_plan
            require(encoded(read(run / "config/effective.json")) == encoded(config),
                    "requested workload/profile differs from saved run")
        if args.action == "prepare":
            return 0
        if args.skip_existing:
            require(read(run / "status.json")["state"] == "verified", "existing run is not verified")
            return 0 if verify(run) else 1
        if args.action == "collect":
            _, issues = collect(run); return int(bool(issues))
        if args.action == "verify":
            return 0 if verify(run) else 1
        if args.action == "plot":
            plot(run, Path(args.baseline_run) if args.baseline_run else None); return 0
        if not execute(run):
            collect(run); return 1
        if args.action == "all":
            if not verify(run):
                return 1
            plot(run, Path(args.baseline_run) if args.baseline_run else None)
    return 0
