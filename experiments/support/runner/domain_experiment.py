"""E03 lifecycle: one sealed build, immutable compressed raw, independent replay."""
from experiment_timing import timed
import gzip
import io
import json
import math
import os
from pathlib import Path
import subprocess
import statistics
import shutil
import sys
import tarfile
import time
import uuid

import domain_workloads as workload
import domain_oracle
import domain_execution
from domain_optimization import optimization_validation
import performance_host
from process_budget import run as run_process
from execution_protocol import execution_environment, execution_request, probe_capabilities, select_loop
from t6_scan import encoded, read, require, sha, write_new

ROOT = workload.ROOT
TOOLS = Path(__file__).resolve().parent
PERFORMANCE = {"deployment", "size", "depth", "external-ratio", "declaration"}
CHECKPOINT_SCHEMA = "txplane.domain-paper-checkpoints.v1"
WARMUP_RULE = dict(candidates=[0, 2, 4, 8, 16, 32], independent_blocks=3,
                   samples_per_block=64, check_window=8, reference_tail=32,
                   maximum_relative_median_deviation=.10,
                   selection="global maximum of earliest passing candidates; recheck every block at that global value",
                   fallback_warmup_transactions=32,
                   timing_deviation_action="warning; does not block admission, replay or export",
                   benefit_independent=True, outlier_removal=False)


def warmup_convergence(rows, required_cells):
    """Frozen, benefit-independent service-time convergence on independent runs."""
    required = set(required_cells)
    require(required and len(required) == len(required_cells), "empty/duplicate warmup cells")
    grouped, identities = {}, set()
    for row in rows:
        key = (row["case_id"], row["block"])
        require(row["case_id"] in required and row["block"] in range(3) and key not in grouped,
                "unplanned/duplicate warmup pilot block")
        require(row["process_instance_id"] and row["process_instance_id"] not in identities, "warmup pilot reused process")
        identities.add(row["process_instance_id"])
        values = row["wall_ns"]
        require(len(values) == 64 and all(type(n) is int and n > 0 for n in values), "warmup pilot needs 64 actual service times")
        reference = statistics.median(values[-32:])
        deviations = {str(n):abs(statistics.median(values[n:n + 8]) - reference) / reference for n in WARMUP_RULE["candidates"]}
        accepted = [n for n in WARMUP_RULE["candidates"] if deviations[str(n)] <= .10]
        grouped[key] = dict(case_id=row["case_id"], block=row["block"], sequence_id=row["sequence_id"],
                           process_instance_id=row["process_instance_id"], wall_ns=list(values),
                           reference_median_ns=reference, relative_deviations=deviations,
                           earliest_passing_candidate=accepted[0] if accepted else None)
    require(set(grouped) == {(cell, block) for cell in required for block in range(3)}, "missing warmup pilot block")
    candidates = [row["earliest_passing_candidate"] for row in grouped.values()]
    fallback = any(n is None for n in candidates)
    selected = WARMUP_RULE["fallback_warmup_transactions"] if fallback else max(candidates)
    warnings = [dict(kind="warmup", case_id=row["case_id"], block=row["block"], metric="wall_ns",
                     sequence_id=row["sequence_id"], warmup_transactions=selected,
                     relative_deviation=row["relative_deviations"][str(selected)],
                     threshold=WARMUP_RULE["maximum_relative_median_deviation"],
                     reference_median_ns=row["reference_median_ns"],
                     candidate_median_ns=statistics.median(row["wall_ns"][selected:selected + 8]))
                for row in grouped.values() if row["relative_deviations"][str(selected)] > .10]
    return dict(schema="txplane.domain-warmup-convergence.v2", rule=WARMUP_RULE,
                status="warning" if warnings else "converged", warmup_transactions=selected,
                converged=not warnings, fallback_used=fallback, warnings=warnings,
                blocks=list(grouped.values()), benefit_or_speedup_used=False)


def report_timing_warnings(warnings):
    """Keep numerical qualification separate from execution/correctness failures."""
    for warning in warnings:
        relative = warning["kind"] in ("warmup", "optimization", "statistics")
        fields = " ".join(f"{key}={value:.6%}" if relative and key in ("relative_deviation", "observed", "threshold")
                          else f"{key}={value}" for key, value in warning.items())
        print(f"WARNING E03 {fields}; timing threshold is advisory; continuing", file=sys.stderr, flush=True)


def timing_warnings(summary, policy, optimization, warmup):
    """Recompute advisory records for collection, replay and archived reports."""
    warnings = list((warmup or {}).get("warnings", []))
    for comparison in (optimization or {}).get("comparisons", []):
        for metric, timing in comparison["timing"].items():
            if not timing["passed"]:
                warnings.append(dict(kind="optimization", case_id=comparison["case_id"], block=comparison["block"],
                    comparison=comparison["kind"], metric=metric,
                    relative_deviation=timing["absolute_relative_deviation"],
                    threshold=optimization["rule"]["maximum_absolute_relative_deviation"],
                    baseline_median_ns=timing["baseline_median_ns"], candidate_median_ns=timing["candidate_median_ns"]))
    if policy:
        from domain_statistics import threshold_warnings
        aliases = summary.get("performance_aliases", {})
        for cell, wall in sorted(summary["statistics"].items()):
            if aliases.get(cell, cell) != cell:
                continue
            metrics = dict(wall_ns=wall, **summary["metric_statistics"].get(cell, {}))
            for metric, distribution in sorted(metrics.items()):
                warnings.extend(dict(warning, case_id=cell, measurement_metric=metric)
                                for warning in threshold_warnings(distribution, policy))
    for population, calibration in sorted(summary["timing_calibration"].items()):
        metrics = {name:calibration.get(name, {}) for name in ("service", "process_cpu")}
        for group in ("inclusive_calls", "inclusive_adapters"):
            metrics.update({group + ":" + name:clock for name, clock in calibration.get(group, {}).items()})
        for metric, clock in sorted(metrics.items()):
            if clock.get("status") == "requires-legal-batching-or-coarser-stage":
                warnings.append(dict(kind="clock-resolution", population=population, metric=metric,
                    observed_ns=clock["median_bracket_ns"], minimum_resolved_ns=clock["minimum_resolved_bracket_ns"],
                    qualification="unresolved; retain raw duration without claiming precise per-operation time"))
    return warnings


def cold_setup(case, item):
    return "ledger-snapshot" if case["temperature"] == "cold" and item["phase"] in ("performance", "serial-reference") else "fresh-deploy"


def transaction_count(case, item):
    if cold_setup(case, item) == "ledger-snapshot":
        return 1 + item["samples"]
    count = item["samples"] * (2 + item["warmup"]) if case["temperature"] == "cold" else 1 + item["warmup"] + item["samples"]
    return count + (item["samples"] if case["temperature"] == "cold" else 1) * (item["phase"] == "correctness")


def paper_budget(selected, observations, *, available_bytes, build_bytes, pilot_id, pilot_sha256, cpus=(0,)):
    """Conservative linear projection, retaining every frozen cell and sample."""
    cases = {case["id"]:case for case in selected["cases"]}
    grouped = {}
    for row in observations:
        if row["phase"] == "warmup-pilot":
            continue
        require(row["transactions"] > 0 and all(type(row[k]) is int and row[k] > 0
                for k in ("process_wall_ns", "service_ns", "raw_compressed_bytes")), "incomplete pilot resource observation")
        grouped.setdefault((row["case_id"], row["phase"], row["probe"]), []).append(row)
    projected = []
    for item in schedule(selected):
        key = (item["case_id"], item["phase"], item["probe"])
        require(key in grouped, "pilot resource coverage missing for paper schedule")
        rows = grouped[key]
        count = transaction_count(cases[item["case_id"]], item)
        projected.append(dict(case_id=item["case_id"], phase=item["phase"], probe=item["probe"], block=item["block"],
            transactions=count, **{key:math.ceil(count * max(row[key] / row["transactions"] for row in rows))
                                  for key in ("process_wall_ns", "service_ns", "raw_compressed_bytes")}))
    assignments = domain_execution.assign_cpus(schedule(selected), selected["cases"], cpus)
    wall = 0
    for parallel, indices in execution_batches(schedule(selected)):
        costs = {}
        for index in indices:
            cpu = assignments[index] if parallel else 0
            costs[cpu] = costs.get(cpu, 0) + projected[index]["process_wall_ns"]
        wall += max(costs.values()) if parallel else sum(costs.values())
    raw = sum(row["raw_compressed_bytes"] for row in projected)
    # Raw + export copy plus 50% headroom and bounded reports/configuration.
    required = math.ceil(raw * 2 * 1.5) + build_bytes + 64 * 1024**2
    require(type(available_bytes) is int and available_bytes >= 0, "invalid free disk observation")
    return dict(schema="txplane.domain-paper-budget.v1", pilot_id=pilot_id, pilot_sha256=pilot_sha256,
        estimate="maximum independent pilot block cost per actual transaction, projected onto full frozen schedule",
        time_scope="driver, oracle and raw compression; excludes compilation, strict regression and final bootstrap/plot rendering",
        benefit_independent=True, cases=len(cases), sequences=len(projected), transactions=sum(row["transactions"] for row in projected),
        cpus=list(cpus), estimated_serial_process_wall_ns=sum(row["process_wall_ns"] for row in projected),
        estimated_process_wall_ns=wall, conservative_process_wall_ns=math.ceil(wall * 1.5),
        estimated_service_ns=sum(row["service_ns"] for row in projected), estimated_raw_compressed_bytes=raw,
        safety_factor=1.5, retained_raw_copies=2, build_export_bytes=build_bytes, fixed_report_budget_bytes=64 * 1024**2,
        required_free_bytes=required, observed_free_bytes=available_bytes, admitted=available_bytes >= required,
        pilot_observations=observations, projection=projected, samples_reduced=False)


def schedule(selected):
    result = []
    # Every physical assertion gets a separate trace, including all OFAT points.
    for case in selected["cases"]:
        result.append(dict(case_id=case["id"], phase="correctness", probe="trace", block=0, samples=1, warmup=0))
        if case["factor"] in PERFORMANCE:
            result.append(dict(case_id=case["id"], phase="stages", probe="off", block=0, samples=1, warmup=0))
    for block in range(selected["blocks"]):
        cells = workload.canonical_performance_cases(selected)
        references = []
        if selected["profile"] == "perf":
            for case in cells:
                for phase in ("serial-reference", "setup-reference") if case["temperature"] == "cold" else ("serial-reference",):
                    references.append(dict(case_id=case["id"], phase=phase, probe="off", block=block,
                        samples=selected["measured_transactions"],
                        warmup=selected["warmup_transactions"] if case["temperature"] == "warm" else 0))
        if block % 2 == 0:
            result.extend(references)
        # Rotate order by block, preserving same-block deployment pairing.
        for case in cells[block % len(cells):] + cells[:block % len(cells)] if cells else []:
            result.append(dict(case_id=case["id"], phase="performance", probe="off", block=block,
                samples=selected["measured_transactions"],
                warmup=selected["warmup_transactions"] if case["temperature"] == "warm" else 0))
            if selected["profile"] == "perf" and case["temperature"] == "warm":
                result.append(dict(case_id=case["id"], phase="warmup-pilot", probe="off", block=block, samples=64, warmup=0))
        if block % 2:
            result.extend(references)
        # Probe calibration is an independent same-input sequence per anchor.
        # Never pool trace/count with the off performance population.
        for case in cells:
            if case["factor"] != "deployment":
                continue
            probes = ("off", "count", "trace")
            for probe in probes[block % 3:] + probes[:block % 3]:
                result.append(dict(case_id=case["id"], phase="calibration", probe=probe, block=block,
                    samples=min(5, selected["measured_transactions"]),
                    warmup=selected["warmup_transactions"] if case["temperature"] == "warm" else 0))
    return result


def execution_batches(timeline):
    """Only off performance/pilot sequences may overlap; phase barriers are frozen."""
    batches = []
    previous = None
    for index, item in enumerate(timeline):
        parallel = item["phase"] in ("performance", "warmup-pilot")
        key = parallel, item["block"]
        if key != previous:
            batches.append((parallel, []))
            previous = key
        batches[-1][1].append(index)
    return batches


def verify_alias_artifacts(bundle, selected):
    from domain_build import package_key
    require(selected["performance_aliases"] == workload.sampling_aliases(selected), "sampling aliases differ from complete case controls")
    packages = read(bundle / "packages.json")
    packages = packages.get("packages", packages)
    cases = {row["id"]: row for row in selected["cases"]}
    for label, canonical in selected["performance_aliases"].items():
        require(packages[package_key(cases[label])]["sha256"] == packages[package_key(cases[canonical])]["sha256"],
                "identical sampling controls have different sealed artifacts")


def request_for(bundle, packages, case, item, logical_id, *, recorded_bundle=None):
    from domain_build import package_key
    package = packages[package_key(case)]
    execution = execution_request(logical_id, diagnostic=item["probe"] == "trace")
    select_loop(execution["configuration"], "reference-with-step-quiet")
    if item["probe"] == "count":
        execution["configuration"].update(domain_probe="count-v1", user_execution_observer="counted-control-transfers-and-views-v1")
    if item["phase"] == "stages":
        execution["configuration"]["host_stage_probe"] = "coarse-v1"
    paths = bundle if recorded_bundle is None else Path(recorded_bundle)
    request = dict(schema="txplane.domain-sequence.request.v1", execution=execution,
        sequence_id=logical_id + ":1", cell_id=case["id"], bpa=str(paths / package["path"]),
        kernel=str(paths / "kernel.elf"), bpa_sha256=package["sha256"], kernel_sha256=workload.sha(bundle / "kernel.elf"),
        command=case["command"], declared_members=case["declared_members"], access=case["access"],
        probe=item["probe"], temperature=case["temperature"], cold_setup=cold_setup(case, item), warmup_transactions=item["warmup"],
        measured_transactions=item["samples"], recovery=item["phase"] == "correctness", resource_limit=5_000_000)
    if case["kind"] == "material":
        request["material_mutation"] = case["value"]
    if "input_type_definer" in package:
        request["input_type_definer"] = package["input_type_definer"]
    return request


def symbols_for(bundle, case):
    return {path.parent.name:domain_oracle.parse_symbols(path.read_text())
            for path in (bundle / "members" / case.get("flavor", "full") / case["variant"]).glob("*/symbols.txt")}


def compress(source, target):
    require(source.is_file() and not target.exists(), "raw compression must preserve a new original")
    with source.open("rb") as stream, target.open("xb") as output:
        with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as zipped:
            shutil.copyfileobj(stream, zipped)
    with gzip.open(target, "rb") as stream:
        from real_evidence import stream_digest
        require(stream_digest(stream) == workload.sha(source),
                "compressed raw failed round-trip hash")
    source.unlink()


def paper_checkpoints(value, profile):
    if value is None or value == ():
        return [20]
    require(profile == "paper", "block checkpoints are only valid for a new paper run")
    if isinstance(value, str):
        try:
            value = [int(part) for part in value.split(",")]
        except ValueError:
            raise ValueError("paper checkpoints must be comma-separated whole block counts") from None
    value = list(value)
    require(value and value[0] == 20 and all(type(n) is int for n in value)
            and value == sorted(set(value)), "paper checkpoints must start at 20 and strictly increase")
    return value


def run_plan(profile, scope=None, cells=(), *, checkpoints=None,
             sampling_revision=workload.CURRENT_SAMPLING_REVISION, paper_samples=None):
    selected = workload.plan(profile, scope, sampling_revision=sampling_revision, paper_samples=paper_samples)
    checkpoints = paper_checkpoints(checkpoints, profile)
    if profile == "paper":
        require(not cells, "paper requires the full fixed matrix")
        require(sampling_revision == 1 or checkpoints == [20], "revised E03 fixes 20 blocks without extension")
        selected["blocks"] = checkpoints[-1]
    if cells:
        require(set(cells) <= {c["id"] for c in selected["cases"]}, "unknown selected E03 cell")
        selected["cases"] = [c for c in selected["cases"] if c["id"] in cells]
        selected["performance_aliases"] = workload.sampling_aliases(selected)
    return selected, checkpoints


@timed('Prepare')
def prepare(bundle, run, profile, cells=(), pilot=None, workers=None, checkpoints=None,
            sampling_revision=workload.CURRENT_SAMPLING_REVISION, paper_samples=None):
    from domain_build import check_build, write_reference
    record = check_build(bundle)
    frozen = read(bundle / "plan.json")
    selected, checkpoints = run_plan(profile, frozen.get("case_scope"), cells, checkpoints=checkpoints,
                                    sampling_revision=sampling_revision, paper_samples=paper_samples)
    catalog = workload.plan(profile, frozen.get("case_scope"))["cases"] if cells else selected["cases"]
    require(catalog == frozen["cases"] and selected["source_contract_sha256"] == frozen["source_contract_sha256"],
            "plan cases differ from sealed build")
    sources = read(bundle / "source-files.json")
    names = ({Path(name).name for name in read(bundle / "inputs.json") if name.startswith("experiments/support/runner/")}
             if (bundle / "inputs.json").exists() else {p.name for p in TOOLS.glob("*.py")})
    tool_files = {name:workload.sha(TOOLS / name) for name in sorted(names)}
    require(all(sources.get("experiments/support/runner/" + name) == digest for name,digest in tool_files.items()),
            "runner changed since sealed build; rebuild before preparing fresh evidence")
    verify_alias_artifacts(bundle, selected)
    anchor = performance_host.selected_cpu() if 'TXPLANE_PERF_CPU' in os.environ else None
    topology = domain_execution.discover_topology(workers, anchor=anchor)
    budget, warmup_proof, optimization_proof = None, None, None
    if profile == "paper":
        require(pilot is not None, "paper requires a verified perf pilot and a frozen policy")
        proof = collect(pilot)
        require(proof["matrix_complete"] and proof["profile"] == "perf", "pilot did not complete the real matrix")
        pilot_meta = read(pilot / "run.json")
        require(pilot_meta.get("address_control") == domain_execution.ADDRESS_CONTROL,
                "paper requires the same fixed process address control as its pilot")
        require(pilot_meta["build_sha256"] == workload.sha(bundle / "build.json"), "pilot uses different build")
        pilot_topology = read(pilot / "config/execution.json")
        require(topology == pilot_topology, "paper CPU topology/workers differ from validated pilot")
        optimization_proof = proof.get("optimization_validation")
        require(optimization_proof and optimization_proof["status"] in ("passed", "warning"),
                "pilot did not validate cold setup and collection correctness")
        for comparison in optimization_proof["comparisons"]:
            for metric, timing in comparison["timing"].items():
                if not timing["passed"]:
                    print(f'WARNING E03 pilot case={comparison["case_id"]} block={comparison["block"]} '
                          f'kind={comparison["kind"]} metric={metric}: '
                          f'median deviation={timing["absolute_relative_deviation"]:.6%} exceeds '
                          f'{optimization_proof["rule"]["maximum_absolute_relative_deviation"]:.0%}; '
                          f'baseline={timing["baseline_median_ns"]} ns ({comparison["baseline_sequence_id"]}), '
                          f'candidate={timing["candidate_median_ns"]} ns ({comparison["candidate_sequence_id"]}); '
                          'timing deviation is advisory; continuing', file=sys.stderr, flush=True)
        warmup_proof = proof.get("warmup_convergence")
        require(warmup_proof and warmup_proof["status"] in ("converged", "warning")
                and warmup_proof["rule"] == WARMUP_RULE, "pilot warmup evidence is incomplete or invalid")
        warm_cells = [case["id"] for case in workload.canonical_performance_cases(selected) if case["temperature"] == "warm"]
        require(encoded(warmup_proof) == encoded(warmup_convergence(warmup_proof["blocks"], warm_cells)),
                "pilot warmup proof differs from its observations")
        report_timing_warnings(warmup_proof["warnings"])
        selected["warmup_transactions"] = warmup_proof["warmup_transactions"]
        from domain_statistics import freeze_policy
        policy = freeze_policy(pilot_meta["run_id"], workload.sha(pilot / "derived/summary.json"),
            [c["id"] for c in workload.canonical_performance_cases(selected)], selected["warmup_transactions"],
            extension_blocks=checkpoints[1:], revision=sampling_revision,
            samples_per_block=selected["measured_transactions"])
        ancestor = run.parent
        while not ancestor.exists():
            ancestor = ancestor.parent
        budget = paper_budget(selected, proof["resource_observations"], available_bytes=shutil.disk_usage(ancestor).free,
            build_bytes=sum(path.stat().st_size for path in bundle.rglob("*") if path.is_file()),
            pilot_id=pilot_meta["run_id"], pilot_sha256=workload.sha(pilot / "derived/summary.json"), cpus=topology["cpus"])
        require(budget["admitted"], f'paper requires {budget["required_free_bytes"]} free bytes; available {budget["observed_free_bytes"]}; sampling is unchanged')
    else:
        policy = None
    require(not run.exists(), "E03 runs are immutable; choose a new run ID")
    run.mkdir(parents=True)
    for directory in ("config/tools", "raw", "derived", "tables", "figures"):
        (run / directory).mkdir(parents=True)
    write_reference(run / "config/build-reference.json", bundle)
    # Only the sealed validator import closure is copied; artifacts are referenced once.
    for name in tool_files:
        shutil.copy2(TOOLS / name, run / "config/tools" / name)
    write_new(run / "config/execution.json", topology)
    write_new(run / "config/plan.json", selected)
    write_new(run / "config/schedule.json", schedule(selected))
    if policy:
        write_new(run / "config/optimization-pilot.json", optimization_proof)
        write_new(run / "config/policy.json", policy)
        write_new(run / "config/warmup-pilot.json", warmup_proof)
        write_new(run / "config/paper-budget.json", budget)
    cpu = topology["cpus"][0]
    write_new(run / "run.json", dict(schema="txplane.domain-tradeoff.run.v1", adapter="domain-sequence-v1",
        profile=profile, run_id=run.name, build_sha256=workload.sha(bundle / "build.json"),
        build_origin=str(bundle.resolve()), execution_origin=str(run.resolve()),
        address_control=domain_execution.ADDRESS_CONTROL,
        policy_sha256=workload.sha(run / "config/policy.json") if policy else None,
        warmup_proof_sha256=workload.sha(run / "config/warmup-pilot.json") if policy else None,
        budget_sha256=workload.sha(run / "config/paper-budget.json") if policy else None,
        execution_sha256=workload.sha(run / "config/execution.json"),
        optimization_proof_sha256=workload.sha(run / "config/optimization-pilot.json") if policy else None,
        driver_sha256=workload.sha(bundle / "driver"), cpu=cpu, host=performance_host.topology(cpu),
        full_matrix=not cells and "case_scope" not in frozen, science_pass=False, artifact_ready=False,
        plan_sha256=workload.sha(run / "config/plan.json"), schedule_sha256=workload.sha(run / "config/schedule.json"),
        tools=tool_files, **({"checkpoint_protocol": CHECKPOINT_SCHEMA} if len(checkpoints) > 1 else {})))
    require(probe_capabilities(bundle / "driver", "domain") == read(bundle / "capabilities.json"), "driver capabilities changed")
    return run


def context(run):
    from domain_build import resolve_reference
    meta = read(run / "run.json")
    require(meta["schema"] == "txplane.domain-tradeoff.run.v1", "not an E03 domain run")
    if "address_control" in meta:
        require(meta["address_control"] == domain_execution.ADDRESS_CONTROL
                and Path(meta["execution_origin"]).is_absolute(), "invalid frozen process address control")
    require(not any(p.is_symlink() for p in run.rglob("*")), "run evidence may not contain symlinks")
    bundle = resolve_reference(run / "config/build-reference.json")
    require(workload.sha(bundle / "build.json") == meta["build_sha256"], "build reference changed")
    tools = {p.name for p in (run / "config/tools").iterdir() if p.is_file()}
    require(tools == set(meta["tools"]), "frozen analysis tools have missing/extra files")
    sources = read(bundle / "source-files.json")
    if (bundle / "inputs.json").exists():
        require(set(meta["tools"]) == {Path(name).name for name in read(bundle / "inputs.json")
                                      if name.startswith("experiments/support/runner/")}, "incomplete validator tool binding")
    for name, checksum in meta["tools"].items():
        require(workload.sha(run / "config/tools" / name) == checksum and workload.sha(TOOLS / name) == checksum,
                f"analysis source changed: {name}; use archived tools for this run")
        require(sources.get("experiments/support/runner/" + name) == checksum, "analysis differs from built source")
    require(workload.sha(run / "config/plan.json") == meta["plan_sha256"]
            and workload.sha(run / "config/schedule.json") == meta["schedule_sha256"], "frozen plan changed")
    selected = read(run / "config/plan.json")
    frozen = read(bundle / "plan.json")
    canonical = workload.plan(meta["profile"], frozen.get("case_scope"),
        sampling_revision=selected.get("sampling_revision", 1),
        paper_samples=selected["measured_transactions"] if meta["profile"] == "paper" else None)
    require("case_scope" not in frozen or not meta["full_matrix"], "scoped build cannot qualify the full matrix")
    checkpoint_protocol = meta.get("checkpoint_protocol")
    require(checkpoint_protocol in (None, CHECKPOINT_SCHEMA)
            and (checkpoint_protocol is None or meta["profile"] == "paper"), "unknown paper checkpoint protocol")
    require(workload.sha(run / "config/execution.json") == meta["execution_sha256"], "CPU execution plan changed")
    topology = read(run / "config/execution.json")
    domain_execution.validate_topology(topology)
    require(meta["cpu"] == topology["cpus"][0], "primary CPU differs from execution plan")
    if meta["profile"] == "paper":
        from domain_statistics import validate_policy
        for name, key in (("optimization-pilot.json", "optimization_proof_sha256"), ("policy.json", "policy_sha256"), ("warmup-pilot.json", "warmup_proof_sha256"), ("paper-budget.json", "budget_sha256")):
            require(workload.sha(run / "config" / name) == meta[key], "paper admission evidence changed")
        policy = read(run / "config/policy.json")
        validate_policy(policy)
        checkpoints = paper_checkpoints(policy["block_checkpoints"], "paper") if checkpoint_protocol else [20]
        canonical["blocks"] = checkpoints[-1]
        from domain_statistics import freeze_policy
        require(policy == freeze_policy(policy["pilot_id"], policy["pilot_sha256"],
                [case["id"] for case in workload.canonical_performance_cases(canonical)], policy["warmup_transactions"],
                extension_blocks=checkpoints[1:], revision=selected.get("sampling_revision", 1),
                samples_per_block=canonical["measured_transactions"]),
                "paper policy differs from complete canonical cells and fixed statistical requirements")
        warmup = read(run / "config/warmup-pilot.json")
        optimization = read(run / "config/optimization-pilot.json")
        require(encoded(optimization) == encoded(optimization_validation(optimization["rows"], workload.canonical_performance_cases(canonical)))
                and optimization["status"] in ("passed", "warning"), "paper optimization proof invalid")
        warm_cells = [c["id"] for c in workload.canonical_performance_cases(canonical) if c["temperature"] == "warm"]
        require(encoded(warmup) == encoded(warmup_convergence(warmup["blocks"], warm_cells))
                and warmup["status"] in ("converged", "warning") and warmup["warmup_transactions"] == policy["warmup_transactions"],
                "paper warmup was not established by frozen pilot criterion")
        canonical["warmup_transactions"] = policy["warmup_transactions"]
        budget = read(run / "config/paper-budget.json")
        expected_budget = paper_budget(canonical, budget["pilot_observations"], available_bytes=budget["observed_free_bytes"],
            build_bytes=sum(path.stat().st_size for path in bundle.rglob("*") if path.is_file()),
            pilot_id=policy["pilot_id"], pilot_sha256=policy["pilot_sha256"], cpus=topology["cpus"])
        require(encoded(budget) == encoded(expected_budget) and budget["admitted"], "paper budget does not cover the complete schedule")
    else:
        require(meta["optimization_proof_sha256"] is None and not (run / "config/optimization-pilot.json").exists()
                and meta["warmup_proof_sha256"] is None and meta["budget_sha256"] is None
                and not (run / "config/warmup-pilot.json").exists() and not (run / "config/paper-budget.json").exists(),
                "unexpected paper admission evidence")
    require(canonical["cases"] == frozen["cases"] and canonical["source_contract_sha256"] == frozen["source_contract_sha256"],
            "run profile is not based on the sealed build")
    case_ids = {case["id"] for case in selected["cases"]}
    require(case_ids and len(case_ids) == len(selected["cases"]), "empty/duplicate selected cases")
    if not meta["full_matrix"]:
        canonical["cases"] = [case for case in canonical["cases"] if case["id"] in case_ids]
    canonical["performance_aliases"] = workload.sampling_aliases(canonical)
    verify_alias_artifacts(bundle, selected)
    require(encoded(selected) == encoded(canonical), "run is not the exact frozen full matrix or an explicit subset")
    require(meta["profile"] != "paper" or meta["full_matrix"], "paper requires the full matrix")
    policy_path = run / "config/policy.json"
    require((policy_path.exists() and workload.sha(policy_path) == meta["policy_sha256"])
            if meta["profile"] == "paper" else not policy_path.exists() and meta["policy_sha256"] is None,
            "frozen sampling policy changed")
    timeline = read(run / "config/schedule.json")
    require(timeline == schedule(selected), "schedule differs from frozen derivation")
    return meta, bundle, selected, timeline


def checkpoint_prefix(selected, timeline, blocks):
    require(type(blocks) is int and 20 <= blocks <= selected["blocks"], "invalid completed paper block count")
    effective = dict(selected, blocks=blocks)
    prefix = schedule(effective)
    require(prefix == timeline[:len(prefix)], "checkpoint is not a complete frozen schedule prefix")
    return effective, prefix


def paper_decision(selected, summary):
    """Apply the same coverage/probe gate to single and extended paper runs."""
    decision = summary["stopping"]
    if decision["action"] == "stop-diagnostic":
        return decision  # Retain the original frozen statistical failure reasons.
    probes = summary["probe_calibration"]
    expected_probes = {case["id"] for case in selected["cases"] if case["factor"] == "deployment"}
    if not summary["matrix_complete"] or summary["failures"]:
        decision = dict(action="stop-diagnostic", next_checkpoint=None, reasons={"coverage":"matrix or execution validation failed"})
    elif set(probes) != expected_probes or any(p.get("status") != "valid" or
            not isinstance(p.get("semantic_equivalence"), dict) or p["semantic_equivalence"].get("status") != "PASS"
            for p in probes.values()):
        decision = dict(action="stop-diagnostic", next_checkpoint=None, reasons={"probe-validity":"off/count/trace changed transaction semantics or accounting"})
    elif selected.get("sampling_revision") == 3:
        from domain_acceptance import complete_pairs
        if not complete_pairs(summary, selected):
            decision = dict(action="stop-diagnostic", next_checkpoint=None, reasons={"paired-effects":"missing or invalid frozen wall-time comparison"})
    return decision


def checkpoint_record(run, selected, timeline, blocks, summary):
    """Bind a validity decision to every attempt in the complete matrix prefix."""
    policy = read(run / "config/policy.json")
    require(blocks in policy["block_checkpoints"], "unplanned statistical checkpoint")
    _, prefix = checkpoint_prefix(selected, timeline, blocks)
    decision = paper_decision(selected, summary)
    probes = {name:{key:report.get(key) for key in ("status", "semantic_equivalence")}
              for name,report in summary["probe_calibration"].items()}
    statistics = {cell:summary["statistics"][cell] for cell in policy["cells"]}
    attempts = {f"raw/{index:05d}/attempt.json":workload.sha(run / "raw" / f"{index:05d}" / "attempt.json")
                for index in range(len(prefix))}
    return dict(schema=CHECKPOINT_SCHEMA, blocks=blocks, maximum_blocks=selected["blocks"],
        policy_sha256=workload.sha(run / "config/policy.json"), schedule_sha256=sha(encoded(timeline)),
        prefix_schedule_sha256=sha(encoded(prefix)), raw_prefix_sha256=sha(encoded(attempts)),
        completed_attempts=len(prefix), statistics_sha256=sha(encoded(statistics)),
        probe_validity_sha256=sha(encoded(probes)), decision=decision)


@timed('execute')
def execute(run):
    meta, bundle, selected, timeline = context(run)
    require(str(bundle) == meta["build_origin"], "relocated evidence supports replay; prepare a fresh run before execution")
    if meta["profile"] == "paper":
        budget = read(run / "config/paper-budget.json")
        available = shutil.disk_usage(run).free
        require(available >= budget["required_free_bytes"], "available disk fell below frozen full-paper budget; samples remain unchanged")
        write_new(run / "budget-admission.json", dict(observed_free_bytes=available,
            required_free_bytes=budget["required_free_bytes"], budget_sha256=meta["budget_sha256"], admitted=True))
    packages = read(bundle / "packages.json")
    if "packages" in packages:
        packages = packages["packages"]
    cells = {c["id"]:c for c in selected["cases"]}
    topology = read(run / "config/execution.json")
    require(set(topology["cpus"]) <= os.sched_getaffinity(0), "recorded CPUs unavailable for execution")
    assignments = domain_execution.assign_cpus(timeline, cells, topology["cpus"])
    failures, completed, cancelled = [], 0, False
    checkpoint_mode = meta.get("checkpoint_protocol") == CHECKPOINT_SCHEMA
    checkpoints = read(run / "config/policy.json")["block_checkpoints"] if checkpoint_mode else []
    boundaries = {len(checkpoint_prefix(selected, timeline, n)[1]):n for n in checkpoints}
    checkpoint_records, completed_blocks = {}, None
    from intra_execution import measurement_plan
    intra=measurement_plan('E03',timeline,dict(driver=meta['driver_sha256'],selected=selected,
        artifacts=packages,runner=workload.sha(Path(__file__))),topology['cpus'][0],run,
        strata=[item['phase']+'/'+item['case_id']+'/'+item['probe'] if item['phase'] in ('performance','warmup-pilot') else None for item in timeline],
        assignments=assignments,frozen_topology=topology,allow_prefix=checkpoint_mode)
    intra_results=[]

    def perform(index, item, cpu):
        sample = run / "raw" / f"{index:05d}"
        require(not sample.exists(), "raw attempt exists; use a new run (no silent retry)")
        sample.mkdir()
        request = request_for(bundle, packages, cells[item["case_id"]], item, f'{meta["run_id"]}:{index}')
        write_new(sample / "request.json", request)
        before = performance_host.snapshot(cpu)
        error = None
        code = None
        began = time.monotonic_ns()
        control = meta.get("address_control")
        command = domain_execution.native_command(cpu, bundle, sample, control)
        with (sample / "stdout.log").open("xb") as stdout, (sample / "stderr.log").open("xb") as stderr:
            try:
                code, _, outcome = run_process(command,
                    stdout=stdout, stderr=stderr, env=execution_environment(), timeout=1800, cwd=ROOT,
                    on_start=(lambda process: domain_execution.capture_startup(process, bundle / "driver", sample))
                        if control else None)
                if outcome != "finished":
                    error = outcome
            except (OSError, ValueError) as exc:
                error = str(exc)
        after = performance_host.snapshot(cpu)
        status = "infrastructure-failure"
        native_metrics={}
        if code == 0 and error is None:
            try:
                proof=domain_oracle.verify(read(sample / "sequence.json"), request, cells[item["case_id"]], meta["driver_sha256"],
                                     symbols=symbols_for(bundle, cells[item["case_id"]]))
                status = "valid"
                if item['phase'] in ('performance','warmup-pilot'):
                    import statistics
                    native_metrics={'wall_ns':statistics.median(o['wall_ns'] for o in proof['observations'])}
            except (ValueError, KeyError, TypeError, OSError) as exc:
                status, error = "business-failure", str(exc)
        # Compress only after the driver and measurement have stopped.
        for name in ("sequence.json", "stdout.log", "stderr.log"):
            path = sample / name
            if path.exists():
                compress(path, path.with_name(name + ".gz"))
        write_new(sample / "attempt.json", dict(index=index, **item, cpu=cpu, attempt=1, status=status, error=error,
            returncode=code, command=command, process_wall_ns=time.monotonic_ns()-began, host_before=before, host_after=after,
            files={p.name:workload.sha(p) for p in sample.iterdir() if p.is_file()}))
        print(f'E03 {index+1}/{len(timeline)} {item["phase"]} {item["case_id"]} {item["probe"]}: {status}', flush=True)
        return dict(index=index, case_id=item["case_id"], status=status, error=error,
            native_metrics=native_metrics,host_before=before,host_after=after)

    ungated_perform=perform
    def perform(index,item,cpu):
        from campaign_windows import window
        with window(label=dict(name='E03',index=index)):
            return ungated_perform(index,item,cpu)

    with performance_host.exclusive():
        for parallel, indices in execution_batches(timeline):
            if parallel and intra["concurrent"]:
                batch = domain_execution.run_lanes([timeline[i] for i in indices], [assignments[i] for i in indices],
                    lambda local, item, cpu: perform(indices[local], item, cpu))
                results = [row["value"] for row in batch["results"]]
                failures.extend(dict(row, index=indices[row["index"]] if row["index"] is not None else None)
                                for row in batch["failures"])
                cancelled = batch["cancelled"] or bool(batch["uncompleted_indices"])
            else:
                results = []
                for index in indices:
                    result = perform(index, timeline[index], assignments[index])
                    results.append(result)
                    if result["error"] == "interrupted":
                        cancelled = True
                        break
            for result in results:
                index=result['index'];cpu=assignments[index]
                intra_results.append(dict(index=index,cpu=cpu,value=dict(value=result,metrics=result['native_metrics'],cpu=cpu,
                    started_ns=result['host_before']['unix_ns'],finished_ns=result['host_after']['unix_ns'])))
            completed += len(results)
            failures.extend(row for row in results if row["status"] != "valid")
            if cancelled:
                break
            if completed in boundaries:
                completed_blocks = boundaries[completed]
                state = dict(schema=CHECKPOINT_SCHEMA, completed_attempts=completed, failures=failures,
                             cancelled=cancelled, completed_blocks=completed_blocks,
                             maximum_blocks=selected["blocks"])
                write_new(run / "checkpoints" / f"{completed_blocks}-execution.json", state)
                summary = collect(run, checkpoint=completed_blocks)
                record = checkpoint_record(run, selected, timeline, completed_blocks, summary)
                path = run / "checkpoints" / f"{completed_blocks}.json"
                write_new(path, record)
                checkpoint_records[str(completed_blocks)] = workload.sha(path)
                print(f'E03 checkpoint {completed_blocks}: {record["decision"]["action"]}', flush=True)
                if record["decision"]["action"] != "extend-fixed-batch":
                    break
    from component_reuse import write as write_intra
    from campaign_intra import publish
    publish('E03','measurement',[[c] for c in topology['cpus']] if intra['concurrent'] else [[topology['cpus'][0]]],
            'interrupted' if cancelled else 'worker-failure' if failures else 'finished',decision=intra['decision'])
    write_intra(run/'intra/E03/execution.json',dict(schema='txplane.intra-execution.v1',
        plan_sha256=workload.sha(run/'intra/E03/plan.json'),results=sorted(intra_results,key=lambda r:r['index']),
        outcome='interrupted' if cancelled else 'worker-failure' if failures else 'finished',
        cancelled=cancelled,failures=failures,uncompleted_indices=[],
        **(dict(protocol_prefix=completed) if checkpoint_mode and completed in boundaries else {})))
    execution = dict(completed_attempts=completed, failures=failures, cancelled=cancelled)
    if checkpoint_mode:
        execution.update(schema=CHECKPOINT_SCHEMA, completed_blocks=completed_blocks,
                         maximum_blocks=selected["blocks"], checkpoint_records=checkpoint_records)
    write_new(run / "execution.json", execution)
    if checkpoint_mode and completed in boundaries and not cancelled:
        # The current prefix was just fully checked above. Sealing its decision
        # does not change any raw input; avoid immediately repeating bootstrap.
        # Explicit collect/export/replay independently recompute every checkpoint.
        require(set(checkpoint_records) == {str(n) for n in checkpoints if n <= completed_blocks}
                and record["decision"]["action"] in ("stop-valid", "stop-diagnostic"),
                "cannot seal a nonterminal paper prefix")
        summary["execution_mode"]=intra["mode"]
        if intra["mode"]!="normal":
            summary.update(science_pass=False,artifact_ready=False,paper_candidate=False,formal_sampling_eligible=False)
        (run/"derived/summary.json").write_bytes(encoded(summary))
        return summary
    return collect(run)


@timed('Data recalculation')
def collect(run, *, checkpoint=None):
    intra=None;intra_error=None
    if (Path(run)/'intra/E03/execution.json').is_file():
        from intra_execution import read_plan
        try:intra=read_plan(run,'E03')
        except (ValueError,KeyError,OSError) as error:intra_error=str(error)
    meta, bundle, selected, timeline = context(run)
    maximum, maximum_timeline = selected, timeline
    checkpoint_mode = meta.get("checkpoint_protocol") == CHECKPOINT_SCHEMA
    execution_path = run / "execution.json"
    if checkpoint_mode:
        policy = read(run / "config/policy.json")
        if checkpoint is not None:
            require(not execution_path.exists(), "final execution already sealed")
            execution_path = run / "checkpoints" / f"{checkpoint}-execution.json"
        execution = read(execution_path)
        blocks = execution.get("completed_blocks")
        require(execution.get("schema") == CHECKPOINT_SCHEMA and blocks in policy["block_checkpoints"]
                and (checkpoint is None or blocks == checkpoint)
                and execution.get("maximum_blocks") == selected["blocks"], "invalid checkpoint execution record")
        selected, timeline = checkpoint_prefix(selected, timeline, blocks)
    else:
        require(checkpoint is None, "legacy run has no frozen extension checkpoints")
    packages = read(bundle / "packages.json")
    if "packages" in packages:
        packages = packages["packages"]
    cells = {c["id"]:c for c in selected["cases"]}
    valid, failures, physical, clusters, processes = [], [], {}, {}, set()
    stage_costs, clocks = {}, {}
    resource_observations, warmup_rows, optimization_rows = [], [], []
    address_biases = set()
    assignments = domain_execution.assign_cpus(maximum_timeline, cells, read(run / "config/execution.json")["cpus"])
    samples = sorted((run / "raw").iterdir())
    planned = {f"{index:05d}" for index in range(len(timeline))}
    require(all(p.is_dir() and p.name in planned for p in samples), "unplanned raw entry")

    def cluster(item, index, status, *, raw=None, proof=None, failure=None, digest=None, request=None):
        if item["phase"] not in ("performance", "calibration"):
            return
        case = cells[item["case_id"]]
        # Deployment labels/artifact identities are causal variables, not
        # business input. Pair only identical command/object/population inputs.
        inputs = {key:case[key] for key in ("command", "size", "declared", "temperature", "access", "kind")}
        inputs["flavor"] = case.get("flavor", "full")
        inputs.update(object_bytes=selected["object_bytes"], warmup=item["warmup"], samples=item["samples"])
        key = (item["case_id"], item["phase"], item["probe"])
        extra = {}
        if item["phase"] == "calibration" and raw is not None:
            from domain_statistics import probe_semantics
            extra["probe_semantics"] = probe_semantics(raw, request)
        clusters.setdefault(key, []).append(dict(block_id=item["block"], run_id=meta["run_id"],
            sequence_id=raw["sequence_id"] if raw else f'{meta["run_id"]}:{index}:1',
            process_instance_id=raw["process_instance_id"] if raw else None,
            attempt=1, status=status, probe=item["probe"], cpu=assignments[index], raw_sha256=digest, failure=failure,
            observations=proof["observations"] if proof else [], semantic_digests=proof["semantic_digests"] if proof else [],
            input_sha256=sha(encoded(inputs)), artifact_sha256=meta["build_sha256"], **extra))

    for index, item in enumerate(timeline):
        sample = run / "raw" / f"{index:05d}"
        if not (sample / "attempt.json").exists():
            failures.append(dict(index=index, error="missing attempt"))
            cluster(item, index, "infrastructure-failure", failure="missing attempt")
            continue
        attempt = None
        try:
            attempt = read(sample / "attempt.json")
            require(attempt["cpu"] == assignments[index], "attempt CPU differs from frozen assignment")
            require(attempt["index"] == index and all(attempt[k] == v for k,v in item.items()), "attempt changed schedule")
            require(set(p.name for p in sample.iterdir()) == set(attempt["files"]) | {"attempt.json"}, "extra/missing raw file")
            require(all(workload.sha(sample / name) == checksum for name,checksum in attempt["files"].items()), "raw hash mismatch")
            require(attempt["returncode"] == 0 and attempt["status"] == "valid", attempt.get("error") or "failed attempt")
            expected = request_for(bundle, packages, cells[item["case_id"]], item,
                                   f'{meta["run_id"]}:{index}', recorded_bundle=meta["build_origin"])
            require((sample / "request.json").read_bytes() == encoded(expected), "request changed")
            with gzip.open(sample / "sequence.json.gz", "rb") as stream:
                raw = json.load(stream)
            if meta.get("address_control") is not None:
                original_sample = Path(meta["execution_origin"]) / "raw" / f"{index:05d}"
                require(attempt.get("command") == domain_execution.native_command(assignments[index],
                    meta["build_origin"], original_sample, meta["address_control"]), "native launch command changed")
                bias = domain_execution.verify_startup(sample, Path(meta["build_origin"]) / "driver",
                                                       raw["process_instance_id"])
                require(not address_biases or bias in address_biases, "native executable address changed across processes")
                address_biases.add(bias)
            proof = domain_oracle.verify(raw, expected, cells[item["case_id"]], meta["driver_sha256"],
                                         symbols=symbols_for(bundle, cells[item["case_id"]]))
            clock = clocks.setdefault((item["case_id"], item["phase"], item["probe"]),
                dict(wall=[], cpu=[], loops=[], service=[], service_cpu=[], calls={}, adapters={}))
            for timing in (raw["timing_calibration"]["before"], raw["timing_calibration"]["after"]):
                require(timing["loop_iterations"] == 256, "clock calibration loop changed")
                for field in ("empty_brackets_ns", "cpu_brackets_ns", "empty_loops_ns"):
                    require(len(timing[field]) >= 32 and all(type(n) is int and n >= 0 for n in timing[field]),
                            "missing/invalid raw clock calibration")
                clock["wall"].extend(timing["empty_brackets_ns"])
                clock["cpu"].extend(timing["cpu_brackets_ns"])
                clock["loops"].extend(timing["empty_loops_ns"])
            for obs in proof["observations"]:
                clock["service"].append(obs["wall_ns"])
                clock["service_cpu"].append(obs["cpu_ns"])
                for field, target in (("business_inclusive_call_spans", "calls"),
                                      ("adapter_inclusive_call_spans", "adapters")):
                    for span in obs.get(field, []):
                        require(span["completed_count"] > 0 and span["total_ns"] >= span["max_ns"] >= 0, "invalid inclusive call span")
                        label = span["function"] if target == "calls" else span["member"] + "::" + span["function"]
                        clock[target].setdefault(label, []).append(span["total_ns"] / span["completed_count"])
            require(raw["process_instance_id"] not in processes, "independent sequences reused one process identity")
            processes.add(raw["process_instance_id"])
            valid.append(index)
            if item["phase"] == "correctness":
                physical[item["case_id"]] = proof["observations"]
            elif item["phase"] == "stages":
                from stage_stats import validate_stages
                costs = validate_stages(raw)
                stage_costs[item["case_id"]] = [dict(exclusive_ns=cost, service_ns=tx["service_end_ns"]-tx["service_start_ns"])
                    for tx,cost in zip(raw["transactions"], costs) if tx["role"] == "measure"]
            elif item["phase"] == "warmup-pilot":
                warmup_rows.append(dict(case_id=item["case_id"], block=item["block"], sequence_id=raw["sequence_id"],
                    process_instance_id=raw["process_instance_id"], wall_ns=[obs["wall_ns"] for obs in proof["observations"]]))
            else:
                cluster(item, index, "valid", raw=raw, proof=proof, digest=workload.sha(sample / "sequence.json.gz"), request=expected)
            if item["phase"] in ("performance", "serial-reference", "setup-reference"):
                optimization_rows.append(dict(case_id=item["case_id"], block=item["block"], phase=item["phase"], cpu=attempt["cpu"],
                    observations=proof["observations"], semantic_digests=proof["semantic_digests"],
                    process_instance_id=raw["process_instance_id"], sequence_id=raw["sequence_id"]))
            resource_observations.append(dict(case_id=item["case_id"], phase=item["phase"], probe=item["probe"], block=item["block"],
                sequence_id=raw["sequence_id"], transactions=len(raw["transactions"]), measured_transactions=item["samples"],
                process_wall_ns=attempt["process_wall_ns"], service_ns=sum(tx["service_end_ns"]-tx["service_start_ns"] for tx in raw["transactions"]),
                raw_compressed_bytes=sum(path.stat().st_size for path in sample.iterdir() if path.is_file())))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            failures.append(dict(index=index, case_id=item["case_id"], error=str(exc)))
            if index in valid:
                valid.remove(index)
            if item["phase"] == "correctness":
                physical.pop(item["case_id"], None)
            clock = clocks.get((item["case_id"], item["phase"], item["probe"]))
            if clock is not None:
                clock["invalid"] = True
            status = "infrastructure-failure" if attempt and attempt.get("status") == "infrastructure-failure" else "business-failure"
            cluster(item, index, status, failure=str(exc))
    if execution_path.exists():
        try:
            execution = read(execution_path)
            require(execution.get("cancelled") is False and execution.get("failures") == [],
                    "execution was cancelled or recorded scheduler/driver failures")
            require(type(execution.get("completed_attempts")) is int
                    and execution["completed_attempts"] == len(timeline), "execution did not finish every scheduled attempt")
        except (OSError, ValueError, TypeError) as error:
            failures.append(dict(error=str(error), phase="execution"))
    elif len(valid) == len(timeline):
        failures.append(dict(error="missing execution completion record", phase="execution"))
    if intra_error is not None:failures.append(dict(phase='intra-execution',error=intra_error))
    complete = len(valid) == len(timeline) and not failures
    summary = dict(schema="txplane.domain-tradeoff.summary.v1", profile=meta["profile"],
        required_cases=len(selected["cases"]), verified_cases=len(physical), expected_sequences=len(timeline),
        verified_sequences=len(valid), failures=failures, matrix_complete=complete and meta["full_matrix"],
        engineering_complete=False, engineering_pending=["strict regression", "clean replay", "mutation tests"],
        science_pass=False, artifact_ready=False, paper_candidate=False,
        material_scope="captured production prepare input replayed through production validators; no mutated USER execution",
        physical=physical, stage_costs=stage_costs, timing_calibration={}, statistics={}, metric_statistics={}, paired_comparisons={}, probe_calibration={},
        performance_aliases=selected["performance_aliases"], independent_performance_cells=len(workload.canonical_performance_cases(selected)),
        resource_observations=resource_observations,
        scientific_dependencies="C2/H0/H1/H5/H6-S and E08; H6-A reproducibility are separately required")
    if meta.get("address_control") is not None:
        summary["address_control"] = dict(rule=meta["address_control"], executable_load_biases=sorted(address_biases),
                                           verified_sequences=len(valid))
    if meta["profile"] == "perf":
        try:
            summary["optimization_validation"] = optimization_validation(optimization_rows, workload.canonical_performance_cases(selected))
        except ValueError as error:
            summary["optimization_validation"] = dict(status="incomplete", error=str(error))
        warm_cells = [c["id"] for c in workload.canonical_performance_cases(selected) if c["temperature"] == "warm"]
        if warm_cells:
            try:
                summary["warmup_convergence"] = warmup_convergence(warmup_rows, warm_cells)
            except ValueError as error:
                summary["warmup_convergence"] = dict(status="incomplete", rule=WARMUP_RULE, warmup_transactions=None, error=str(error))
    # Statistical support never promotes a quick/perf sample to a paper tail.
    policy = None
    if clusters:
        from domain_statistics import distribution, freeze_policy, paired_comparison, probe_calibration, stopping_decision
        policy = read(run / "config/policy.json") if (run / "config/policy.json").exists() else freeze_policy(
            "diagnostic-only", meta["build_sha256"], [c["id"] for c in selected["cases"] if c["factor"] in PERFORMANCE],
            selected["warmup_transactions"], revision=selected.get("sampling_revision", 1))
        for (case_id, phase, probe), rows in clusters.items():
            if phase == "performance":
                summary["statistics"][case_id] = distribution(rows, list(range(selected["blocks"])), policy)
                summary["metric_statistics"][case_id] = {metric:distribution(rows, list(range(selected["blocks"])), policy, metric)
                    for metric in ("cpu_ns", "gas", "instructions", "cross_domain_calls", "address_space_capacity_bytes")}
        for label, canonical in selected["performance_aliases"].items():
            if canonical in summary["statistics"]:
                summary["statistics"][label] = summary["statistics"][canonical]
                summary["metric_statistics"][label] = summary["metric_statistics"][canonical]
        for case in selected["cases"]:
            if case["factor"] == "deployment" and all((case["id"], "calibration", probe) in clusters for probe in ("off","count","trace")):
                summary["probe_calibration"][case["id"]] = probe_calibration(
                    {probe:clusters[(case["id"],"calibration",probe)] for probe in ("off","count","trace")},
                    list(range(selected["blocks"])), policy)
        for baseline, candidate in workload.comparison_pairs(selected):
            left = clusters.get((selected["performance_aliases"][baseline], "performance", "off"))
            right = clusters.get((selected["performance_aliases"][candidate], "performance", "off"))
            if left and right:
                summary["paired_comparisons"][baseline + "::" + candidate] = {
                    metric:paired_comparison(left, right, list(range(selected["blocks"])), policy, metric)
                    for metric in ("wall_ns", "cpu_ns", "gas", "instructions")}
        if meta["profile"] == "paper":
            summary["stopping"] = stopping_decision(policy, selected["blocks"],
                {case_id:summary["statistics"][case_id] for case_id in policy["cells"]})
            summary["stopping"] = paper_decision(selected, summary)
    if checkpoint_mode:
        # Recompute earlier decisions from their complete raw prefixes. A saved
        # PASS or its hash is never a substitute for checking the frozen rule.
        from domain_statistics import distribution, probe_equivalence, stopping_decision
        required_points = [n for n in policy["block_checkpoints"] if n <= blocks]
        records = {}
        for point in required_points:
            _, prefix = checkpoint_prefix(maximum, maximum_timeline, point)
            state = read(run / "checkpoints" / f"{point}-execution.json")
            require(state == dict(schema=CHECKPOINT_SCHEMA, completed_attempts=len(prefix), failures=[],
                                  cancelled=False, completed_blocks=point, maximum_blocks=maximum["blocks"]),
                    "checkpoint did not complete every planned attempt")
            report = summary
            if point != blocks:
                statistics = {cell:distribution([row for row in clusters[(cell, "performance", "off")]
                                                if row["block_id"] < point], range(point), policy)
                              for cell in policy["cells"]}
                probes = {}
                for case in selected["cases"]:
                    if case["factor"] == "deployment":
                        equivalent = probe_equivalence({probe:[row for row in clusters[(case["id"], "calibration", probe)]
                                                                if row["block_id"] < point]
                                                        for probe in ("off", "count", "trace")}, range(point))
                        probes[case["id"]] = dict(status="valid" if equivalent["status"] == "PASS" else "invalid",
                                                   semantic_equivalence=equivalent)
                prefix_complete = all(index in valid for index in range(len(prefix)))
                report = dict(statistics=statistics, probe_calibration=probes, matrix_complete=prefix_complete,
                              failures=[] if prefix_complete else ["invalid checkpoint prefix"],
                              stopping=stopping_decision(policy, point, statistics))
            expected = checkpoint_record(run, maximum, maximum_timeline, point, report)
            path = run / "checkpoints" / f"{point}.json"
            if checkpoint is None or point != blocks:
                require(read(path) == expected, "saved checkpoint decision differs from raw recomputation")
                records[str(point)] = workload.sha(path)
            if point != blocks:
                require(expected["decision"]["action"] == "extend-fixed-batch"
                        and expected["decision"]["next_checkpoint"] == policy["block_checkpoints"][policy["block_checkpoints"].index(point) + 1],
                        "sampling continued after an earlier terminal checkpoint")
        summary["stopping"] = expected["decision"]
        summary["checkpoint_protocol"] = dict(schema=CHECKPOINT_SCHEMA, completed_blocks=blocks,
            maximum_blocks=maximum["blocks"], block_checkpoints=policy["block_checkpoints"],
            completion_scope="all cases and all blocks in the terminal prefix required by the frozen stopping protocol")
        if checkpoint is None:
            require(execution.get("checkpoint_records") == records, "final execution checkpoint bindings differ")
            require(summary["stopping"]["action"] in ("stop-valid", "stop-diagnostic"), "final execution stopped before the next frozen checkpoint")
            expected_paths = {f"{n}{suffix}.json" for n in required_points for suffix in ("", "-execution")}
            require({p.name for p in (run / "checkpoints").iterdir()} == expected_paths,
                    "missing/extra checkpoint evidence")
    from domain_statistics import timing_calibration
    for key, clock in clocks.items():
        def calibrated(samples, brackets):
            if clock.get("invalid"):
                return dict(status="invalid-block", precise_ns=None)
            if len(samples) < 32:
                return dict(status="insufficient-stage-observations", observations=len(samples), required=32, precise_ns=None)
            result = timing_calibration(brackets, clock["loops"], samples)
            # Original clocks/spans remain once in compressed raw, not copied
            # into every derived report. Keep their sample counts here.
            for field in ("empty_brackets_ns", "empty_loops_ns", "stage_samples_ns"):
                result[field + "_count"] = len(result.pop(field))
            return result
        summary["timing_calibration"]["::".join(key)] = dict(service=calibrated(clock["service"], clock["wall"]),
            process_cpu=calibrated(clock["service_cpu"], clock["cpu"]),
            inclusive_calls={name:calibrated(samples, clock["wall"]) for name,samples in clock["calls"].items()},
            inclusive_adapters={name:calibrated(samples, clock["wall"]) for name,samples in clock["adapters"].items()},
            call_scope="trace probe inclusive matching-return spans; per-binding arithmetic mean, not uninstrumented call latency",
            adapter_scope="route entry to matching return, including callee, nested calls and trace overhead; nested spans are not additive or exclusive callee times",
            empty_loop_iterations=256, subtraction_ns=0)
    # Derived output is reproducible and replaceable; raw remains immutable.
    from domain_acceptance import optional
    quality = optional(run, bundle)
    summary["engineering_complete"] = summary["matrix_complete"] and quality["engineering_complete"]
    summary["engineering_pending"] = quality["pending"]
    summary["engineering_validation"] = quality
    from domain_acceptance import completion
    summary.update(completion(summary, read(bundle / "contract.json"), selected))
    optimization = summary.get("optimization_validation")
    warmup = summary.get("warmup_convergence")
    if meta["profile"] == "paper":
        optimization = read(run / "config/optimization-pilot.json")
        warmup = read(run / "config/warmup-pilot.json")
    summary["warnings"] = timing_warnings(summary, policy, optimization, warmup)
    report_timing_warnings(summary["warnings"])
    if intra is not None:
        summary["execution_mode"]=intra["mode"]
        if intra["mode"]!="normal":
            summary.update(science_pass=False,artifact_ready=False,paper_candidate=False,formal_sampling_eligible=False)
    with (run / "derived/summary.json").open("w") as stream:
        json.dump(summary, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
    from domain_plot import report
    report(run)
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if str(plot_support) not in sys.path:
        sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e03_paper
    export_e03_paper(run / "derived/domain-report", run / "derived/paper")
    return summary


@timed('Archive')
def export(run, output):
    """Export relocatable evidence; original request paths remain provenance."""
    meta, bundle, _, _ = context(run)
    require(collect(run)["matrix_complete"], "cannot export incomplete evidence")
    require(not output.exists() and not output.is_symlink(), "export already exists")
    reference = encoded(dict(schema="txplane.domain-tradeoff.build-reference.v1", path="../../build",
                             build_sha256=meta["build_sha256"]))
    replay = '''#!/usr/bin/env python3
"""Offline E03 verification: python3 -B verify.py (no compiler or chain run)."""
import hashlib, json, pathlib, sys, tarfile, tempfile
root = pathlib.Path(__file__).resolve().parent
expected = json.loads((root / "build/source-files.json").read_text())
with tempfile.TemporaryDirectory(prefix="e03-replay-") as temporary:
    source = pathlib.Path(temporary)
    seen = set()
    with tarfile.open(root / "build/source.tar.gz", "r:gz") as archive:
        for entry in archive:
            name = pathlib.Path(entry.name)
            if not entry.isfile() or name.is_absolute() or ".." in name.parts or entry.name not in expected or entry.name in seen:
                raise ValueError("unsafe or unexpected source archive entry")
            data = archive.extractfile(entry).read()
            if hashlib.sha256(data).hexdigest() != expected[entry.name]:
                raise ValueError("source checksum mismatch")
            seen.add(entry.name)
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    if seen != set(expected):
        raise ValueError("source archive incomplete")
    sys.path.insert(0, str(source / "experiments/support/runner"))
    import domain_experiment
    result = domain_experiment.collect(root / "run")
    print(json.dumps({key:result[key] for key in ("matrix_complete", "engineering_complete", "verified_cases", "verified_sequences", "failures")}, ensure_ascii=False))
    sys.exit(0 if result["matrix_complete"] and not result["failures"] else 1)
'''.encode()
    if (bundle / "inputs.json").exists():
        replay = '''#!/usr/bin/env python3
"""Offline E03 verification from sealed scripts/data; no source checkout needed."""
import hashlib, json, pathlib, sys
root = pathlib.Path(__file__).resolve().parent
build = root / "build"
meta = json.loads((root / "run/run.json").read_text())
if hashlib.sha256((build / "build.json").read_bytes()).hexdigest() != meta["build_sha256"]:
    raise ValueError("build manifest changed")
record = json.loads((build / "build.json").read_text())
expected = json.loads((build / "inputs.json").read_text())
if hashlib.sha256((build / "inputs.json").read_bytes()).hexdigest() != record["files"]["inputs.json"]:
    raise ValueError("validator inventory changed")
actual = {}
for path in (build / "inputs").rglob("*"):
    if path.is_symlink():
        raise ValueError("validator input symlink")
    if path.is_file():
        name = path.relative_to(build / "inputs").as_posix()
        actual[name] = hashlib.sha256(path.read_bytes()).hexdigest()
if actual != expected or any(record["files"].get("inputs/" + name) != checksum for name, checksum in actual.items()):
    raise ValueError("validator input changed")
sys.path.insert(0, str(build / "inputs/experiments/support/runner"))
import domain_experiment
result = domain_experiment.collect(root / "run")
print(json.dumps({key:result[key] for key in ("matrix_complete", "engineering_complete", "verified_cases", "verified_sequences", "failures")}, ensure_ascii=False))
sys.exit(0 if result["matrix_complete"] and not result["failures"] else 1)
'''.encode()
    with tarfile.open(output, "x:gz") as archive:
        archive.add(run, arcname="run", filter=lambda entry: None if entry.name == "run/config/build-reference.json" else entry)
        archive.add(bundle, arcname="build")
        for name, contents in (("run/config/build-reference.json", reference), ("verify.py", replay)):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(contents), 0o644
            archive.addfile(entry, io.BytesIO(contents))
    return dict(path=str(output), sha256=workload.sha(output), build_sha256=meta["build_sha256"])


def lifecycle(args, shared):
    require(args.profile in ("quick","debug","perf","paper"), "unsupported E03 profile")
    require(not args.case or args.case == "E03-DOMAIN", "unknown E03 case")
    if args.action == "list":
        print("E03 E03-DOMAIN W-DOMAIN-TRADEOFF production-real quick/debug/perf/paper")
        return 0
    if args.dry_run:
        selected, checkpoints = run_plan(args.profile, cells=args.domain_cell,
            checkpoints=getattr(args, "domain_checkpoints", None), paper_samples=getattr(args, "domain_paper_samples", None))
        if args.profile == "paper":
            selected["block_checkpoints"] = checkpoints
        print(json.dumps(selected, ensure_ascii=False, indent=2))
        return 0
    require(not (args.resume or args.skip_existing or args.overwrite), "E03 retains every attempt; choose a new run")
    identity = args.run_id or "domain-" + uuid.uuid4().hex[:12]
    require(shared.ID.fullmatch(identity), "invalid run ID")
    run = shared.run_path("E03", args.profile, identity)
    if args.action in ("prepare","run","all"):
        require(args.domain_build, "--domain-build sealed bundle is required")
        prepare(Path(args.domain_build).resolve(), run, args.profile, args.domain_cell,
                Path(args.domain_pilot).resolve() if args.domain_pilot else None, workers=args.domain_workers,
                checkpoints=getattr(args, "domain_checkpoints", None), paper_samples=getattr(args, "domain_paper_samples", None))
        if args.action == "prepare":
            print(run)
            return 0
        result = execute(run)
    else:
        require(args.run_id, "saved run requires --run-id")
        result = collect(run)
    print(json.dumps({k:result[k] for k in ("matrix_complete","engineering_complete","verified_cases","verified_sequences","failures")}, ensure_ascii=False))
    return 0 if not result["failures"] else 1
