"""E06 acceptance bundle and offline archive gate.

The command is intentionally fail-closed.  It always writes a sealed archive
of the supplied run, but it never changes the repository manifest.  A run is
promotable only when coverage, paired equivalence, residual/probe rules,
provenance and replay all pass the frozen gates.
"""
from collections import Counter, defaultdict
from collections.abc import Mapping
import copy
import csv
import json
import shutil
import time
from pathlib import Path

from t6_scan import encoded, read, require, sha, write_new


ROOT = Path(__file__).resolve().parents[2]
FORMAL = ROOT / "e06-cost-breakdown/config/formal-matrix.json"

# The stage protocol deliberately bounds one recorded sequence.  This is a
# chain/receipt capacity contract, not a runner retry limit.  Keep it explicit
# in E06 evidence so a short diagnostic run cannot be mistaken for formal tail
# coverage.
CHAIN_SEQUENCE_TRANSACTION_LIMIT = 4096
RESIDUAL_FIELDS = (
    "run_id", "comparison", "process_instance_id", "seed", "repetition",
    "cell_id", "arm", "transaction_id", "role", "status", "lifecycle",
    "service_wall_ns", "guest_wall_ns", "attributed_ns", "uncovered_ns", "residual_ns",
    "residual_ratio", "attribution_status",
)


class ReferencedSample(Mapping):
    """Re-readable sealed sample; never holds a campaign's decoded receipts."""
    def __init__(self, fields, path, digest, diagnostic=None):
        self.fields, self.path, self.digest = fields, Path(path), digest
        self.diagnostic = diagnostic

    def __iter__(self):
        yield from self.fields
        yield "sequence"
        if self.diagnostic:
            yield "_diagnostic_sequence"

    def __len__(self):
        return len(self.fields) + 1 + bool(self.diagnostic)

    @staticmethod
    def payload(path, digest):
        require(not path.is_symlink(), "referenced sequence is a symlink")
        data = path.read_bytes()
        require(sha(data) == digest, "referenced sequence changed")
        return json.loads(data)

    def __getitem__(self, key):
        if key == "sequence":
            return self.payload(self.path, self.digest)
        if key == "_diagnostic_sequence" and self.diagnostic:
            return self.payload(*self.diagnostic)
        return self.fields[key]


def _campaign_bindings(entries, campaign, attempt_selection=None, assignment_claims=None, handoff_records=None):
    from stage_matrix import IDENTITY
    from e06_campaign import campaign_level
    campaign_level(campaign)
    declared = {(e["build_sha256"], e["plan_sha256"], e["comparison"]) for e in campaign["entries"]}
    require(len(declared) == len(campaign["entries"]), "duplicate campaign declaration")
    from e06_parallel import validate as validate_parallel, expected_environment
    parallel = validate_parallel(campaign)
    import e06_assignments as assignments
    import e06_handoff as handoff
    if assignments.dynamic(campaign):
        require(isinstance(assignment_claims, dict), "dynamic archive needs collection assignment ledger")
    declared_indices = {(e["build_sha256"], e["plan_sha256"], e["comparison"]): i
                        for i, e in enumerate(campaign["entries"])}
    observed = set()
    for entry in entries:
        build, selection, path = entry["build"], entry["selection"], entry["path"]
        key = (sha(encoded(build)), sha(encoded(selection["plan"])), selection.get("comparison", "probe"))
        require(key in declared and key not in observed, "run not declared or duplicate campaign entry")
        index = declared_indices[key]
        from e06_work_queue import check_work
        check_work(campaign, index, selection["plan"])
        actual = handoff.resolve(None, campaign, index, handoff_records or {}) if parallel is not None else campaign
        digest = entry.get("metadata", {}).get("campaign_sha256")
        if campaign["schema"].endswith(".v2") or digest is not None:
            require(digest == sha(encoded(actual)), "campaign scope binding differs from recorded run")
            require((path / "config/campaign.json").is_file(), "campaign binding copy missing")
            require(read(path / "config/campaign.json") == actual, "campaign binding copy differs")
        require({key: build[key] for key in IDENTITY} == campaign["build_identity"],
                "campaign mixes source/driver/kernel/Host build")
        assignment = assignments.from_run(path, actual, entry.get("metadata", {})) if parallel is not None else None
        if assignment is not None:
            require(assignment_claims.get(assignment["group"]) == assignment, "archive assignment differs from collection")
        if parallel is not None:
            require(entry.get("metadata", {}).get("campaign_execution") ==
                    {"entry": index, "attempt": attempt_selection[index] if attempt_selection is not None else 0,
                     "cpu": assignments.cpu(actual, index, assignment)},
                    "parallel archive requires the audited primary/first complete attempt; no retry substitution")
        require(read(path / "prepare.json").get("environment") == expected_environment(actual, index, assignment),
                "run differs from campaign host")
        attempts = [read(p) for p in (path / "raw").glob("*/attempt.json")]
        require(attempts and all(row["host_before"]["unix_ns"] > actual["created_unix_ns"] for row in attempts),
                "campaign must be frozen before every run")
        observed.add(key)
    require(observed == declared, "missing campaign runs; no surviving-subset acceptance")


def _collect_run(path, index, total, bounded):
    all_samples, processes = [], set()
    path = Path(path).resolve()
    started = time.monotonic()
    print(f"E06 validating run {index + 1}/{total}: {path.name}", flush=True)
    metadata, build, samples = _collect_one(path)
    print(f"E06 capture checked run {index + 1}/{total}: {path.name}; "
          f"elapsed={time.monotonic() - started:.1f}s; binding diagnostics", flush=True)
    selection = read(path / "config/selection.json")
    diagnostics = {}
    diagnostic_hashes = {}
    checksums = read(path / "checksums.json")["files"] if bounded else {}
    raw_paths = [path / "raw" / f"{i:04}/sequence.json" for i, job in
                 enumerate(selection.get("jobs", [])) if job["probe"] != "diagnostic"]
    if bounded:
        require(len(raw_paths) == len(samples), "bounded collector sample schedule differs")
    for attempt_path in (path / "raw").glob("*/attempt.json"):
        if read(attempt_path).get("probe") == "diagnostic":
            diagnostic = read(attempt_path.parent / "sequence.json")
            key = (diagnostic["cell_id"], diagnostic["seed"])
            require(key not in diagnostics, "duplicate diagnostic source")
            diagnostics[key] = (diagnostic, str(attempt_path.parent.relative_to(path)))
    for sample_index, item in enumerate(samples):
        tagged = dict(item) if bounded else copy.deepcopy(item)
        tagged["_source_run_id"] = metadata["run_id"]
        tagged["_source_run_index"] = index
        tagged["_comparison"] = selection.get("comparison", "probe")
        tagged["_plan_sha256"] = sha(encoded(selection["plan"]))
        key = (tagged["sequence"].get("cell_id"), tagged["sequence"].get("seed"))
        if key in diagnostics and diagnostics[key][0].get("workload_id") != "W-T6-SCAN":
            from workload_protocol import comparable
            diagnostic, source = diagnostics[key]
            require(comparable(tagged["sequence"]) == comparable(diagnostic),
                    "diagnostic is not equivalent to timed receipts/endpoints")
            if key not in diagnostic_hashes:
                print(f"E06 hashing diagnostic once: {path.name}/{source}", flush=True)
                diagnostic_hashes[key] = sha(encoded(diagnostic))
            tagged["_diagnostic_sequence"] = diagnostic
            tagged["_diagnostic_source"] = {"run_id": metadata["run_id"], "raw": source,
                                            "sha256": diagnostic_hashes[key]}
        # Never rewrite the frozen schedule. Analyze each run separately;
        # source_run_id is the archive namespace, not another repetition.
        process = tagged["sequence"].get("process_instance_id")
        require(process and process not in processes, "reused E06 process identity")
        processes.add(process)
        if bounded:
            diagnostic_ref = None
            if "_diagnostic_sequence" in tagged:
                diagnostic_path = path / tagged["_diagnostic_source"]["raw"] / "sequence.json"
                diagnostic_ref = (diagnostic_path, checksums[str(diagnostic_path.relative_to(path))])
            fields = {k: v for k, v in tagged.items() if k not in ("sequence", "_diagnostic_sequence")}
            raw_path = raw_paths[sample_index]
            all_samples.append(ReferencedSample(fields, raw_path,
                checksums[str(raw_path.relative_to(path))], diagnostic_ref))
        else:
            all_samples.append(tagged)
    entry = {"path": path, "metadata": metadata, "build": build,
             "selection": selection, **({} if bounded else {"samples": samples})}
    if bounded:
        # Avoid retaining the preceding run while collect loads the next.
        del samples, diagnostics, tagged, item
        diagnostic = None
    print(f"E06 validated run {index + 1}/{total}: {path.name}; "
          f"elapsed={time.monotonic() - started:.1f}s", flush=True)
    return entry, all_samples, processes


def _pack_sample(sample):
    return {"fields": sample.fields, "path": str(sample.path), "digest": sample.digest,
            "diagnostic": [str(sample.diagnostic[0]), sample.diagnostic[1]] if sample.diagnostic else None}


def _unpack_sample(value):
    diagnostic = value["diagnostic"]
    return ReferencedSample(value["fields"], value["path"], value["digest"],
                            (Path(diagnostic[0]), diagnostic[1]) if diagnostic else None)


def _collect_run_job(arguments):
    entry, samples, processes = _collect_run(Path(arguments["path"]), arguments["index"], arguments["total"], True)
    return {"entry": {**entry, "path": str(entry["path"])},
            "samples": [_pack_sample(sample) for sample in samples], "processes": sorted(processes)}


def _collect_runs(paths, campaign=None, attempt_selection=None, assignment_claims=None, handoff_records=None,
                  *, bounded=False, executor=None):
    """Collect one or more immutable runs and tag samples with their source.

    A run remains independently validated by ``stage_experiment.collect``.
    Aggregation only combines already validated samples; it never retries,
    drops failures, or silently mixes builds/plans.
    """
    entries = []
    all_samples = []
    run_ids, processes = set(), set()
    if executor is not None:
        require(bounded, "parallel acceptance requires bounded reference storage")
        from e06_processing import memory_estimate
        jobs = [{"id": f"{index:03}:{Path(path).name}", "arguments": {"path": str(Path(path).resolve()), "index": index, "total": len(paths)},
                 "inputs": [str(Path(path).resolve())], "memory_bytes": memory_estimate(path)}
                for index, path in enumerate(paths)]
        collected = executor.map("validation", jobs, _collect_run_job)
        units = (({**row["entry"], "path": Path(row["entry"]["path"])},
                  [_unpack_sample(value) for value in row["samples"]], set(row["processes"])) for row in collected)
    else:
        units = (_collect_run(path, index, len(paths), bounded) for index, path in enumerate(paths))
    for entry, unit_samples, unit_processes in units:
        metadata = entry["metadata"]
        require(metadata.get("campaign_sha256") is None or campaign is not None,
                "recorded campaign is required; cannot drop the run's admission scope")
        require(metadata["run_id"] not in run_ids, "duplicate E06 run identity")
        require(not processes.intersection(unit_processes), "reused E06 process identity")
        run_ids.add(metadata["run_id"])
        processes.update(unit_processes)
        entries.append(entry)
        all_samples.extend(unit_samples)
    require(entries, "at least one E06 run is required")
    first = entries[0]
    for entry in entries[1:]:
        if campaign is None:
            require(entry["build"] == first["build"], "multi-run E06 archive mixes frozen builds")
            require(entry["selection"]["plan"] == first["selection"]["plan"],
                    "multi-run E06 archive mixes frozen plans")
        # An explicit parallel campaign supplies an exact environment for
        # each immutable workload assignment. Legacy runs still require one.
        if campaign is None or "execution" not in campaign:
            require(read(entry["path"] / "prepare.json").get("environment") ==
                    read(first["path"] / "prepare.json").get("environment"),
                    "multi-run E06 archive mixes host environments")
    if campaign is not None:
        _campaign_bindings(entries, campaign, attempt_selection, assignment_claims, handoff_records)
    return entries, all_samples


def _collect_one(path):
    from stage_experiment import collect
    path = Path(path).resolve()
    require(path.is_dir() and not path.is_symlink(), f"E06 run directory is missing: {path}")
    return collect(path)


def _files(root):
    from storage import sha as file_sha
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "E06 archive rejects symlinks")
        if path.is_file() and path.name != "archive-seal.json":
            result[str(path.relative_to(root))] = file_sha(path)
    return result


def _reference_job(arguments):
    path = Path(arguments["path"])
    require(path.is_absolute() and path.is_dir() and path.resolve() == path,
            "reference source missing or redirected")
    files = _files(path)
    if "expected" in arguments:
        require(files == arguments["expected"], f"reference source changed: {path}")
    return {"path": str(path), "files": files}


def write_references(archive, sources, retained=None, executor=None):
    """Local reference archive: payloads remain required external dependencies."""
    records = []
    retained = retained or {}
    paths = [Path(source).absolute() for source in [*sources, *retained.values()]]
    for source in paths:
        require(source.is_dir() and source.resolve() == source, "invalid reference source path")
        require(not archive.resolve().is_relative_to(source), "reference includes its own archive")
    if executor is None:
        for index, source in enumerate(paths):
            print(f"E06 sealing reference {index + 1}/{len(paths)}: {source.name}", flush=True)
            records.append({"path": str(source), "files": _files(source)})
    else:
        jobs = [{"id": str(source), "arguments": {"path": str(source)},
                 "inputs": [str(source)], "memory_bytes": 256 * 2**20} for source in paths]
        records = executor.map("sealing", jobs, _reference_job)
    require(records and len({r["path"] for r in records}) == len(records), "duplicate reference source")
    write_new(archive / "source-references.json", {
        "schema": "txplane.e06-source-references.v1", "self_contained": False,
        "requirement": "retain the source directories and their compressed backing images",
        "sources": records[:len(sources)],
        "retained": dict(zip(retained, records[len(sources):]))})


def _raw_hashes(sources, references=None):
    result = {}
    for index, source in enumerate(sources):
        prefix = (f"{index:03}/raw/" if references is not None else source.name + "/raw/") if len(sources) > 1 else ""
        if references is None:
            files = _files(source / "raw")
        else:
            record = references["sources"][index]
            require(record["path"] == str(source), "raw hash reference order changed")
            # This inventory was fully hashed by write_references/archived_sources.
            files = {name[4:]: checksum for name, checksum in record["files"].items()
                     if name.startswith("raw/")}
        result.update({prefix + name: checksum for name, checksum in files.items()})
    return result


def _copy_tree(source, destination):
    require(source.is_dir() and not source.is_symlink(), f"missing archive input: {source}")
    shutil.copytree(source, destination)
    require(not any(path.is_symlink() for path in destination.rglob("*")), "archive input contains symlink")


def _sample_statistics(samples):
    counts = Counter()
    by_phase = Counter()
    by_status = Counter()
    sequence_ids = set()
    measured_by_sequence = Counter()
    for item in samples:
        sequence = item["sequence"]
        sequence_ids.add(sequence.get("process_instance_id"))
        for tx in sequence.get("transactions", []):
            receipt = tx.get("receipt", {})
            raw = receipt.get("raw_status", receipt.get("status", "unknown"))
            if raw == "Committed":
                kind = "effective"
            elif raw.startswith("Rejected("):
                kind = "rejected"
            else:
                kind = "abnormal"
            counts["transactions"] += 1
            counts[kind] += 1
            by_status[raw] += 1
            by_phase[tx.get("lifecycle_phase", "unknown")] += 1
            if tx.get("role") in ("measure", "recovery"):
                process = sequence.get("process_instance_id")
                if process is not None:
                    measured_by_sequence[process] += 1
    return {
        "schema": "txplane.e06-sample-statistics.v1",
        "independent_process_sequences": len(sequence_ids - {None}),
        "counts": dict(counts),
        "by_status": dict(sorted(by_status.items())),
        "by_lifecycle_phase": dict(sorted(by_phase.items())),
        "measured_samples_by_sequence": dict(sorted(measured_by_sequence.items())),
        "max_measured_samples_per_sequence": max(measured_by_sequence.values(), default=0),
        "retention": "effective, abnormal and rejected samples are all retained; no failure is dropped",
    }


def _sampling_capacity(matrix, statistics):
    """Report the hard tail-sampling constraint without relaxing any gate.

    Capacity includes deployment/warmup/recovery. A sufficient hard limit
    does not establish observed per-stratum sample counts or tail stability.
    """
    tail = matrix.get("tail_admission", {})
    required = int(tail.get("p99", {}).get("minimum_samples_per_sequence", 0))
    observed = int(statistics.get("max_measured_samples_per_sequence", 0))
    chain_limit = int(matrix.get("sampling", {}).get(
        "chain_sequence_transaction_limit", CHAIN_SEQUENCE_TRANSACTION_LIMIT))
    if chain_limit < required:
        status = "BLOCKED_BY_CHAIN_SEQUENCE_CAPACITY"
        reason = "chain stage/receipt protocol limit is below formal p99 per-sequence requirement"
    elif observed < required:
        status = "INSUFFICIENT_OBSERVED_SAMPLES"
        reason = "recorded sequence contains fewer measured samples than formal p99 threshold"
    else:
        status = "CAPACITY_SUFFICIENT"
        reason = None
    return {
        "schema": "txplane.e06-sampling-capacity.v1",
        "status": status,
        "chain_sequence_transaction_limit": chain_limit,
        "formal_p95_samples_per_sequence": int(tail.get("p95", {}).get("minimum_samples_per_sequence", 0)),
        "formal_p99_samples_per_sequence": required,
        "observed_max_measured_samples_per_sequence": observed,
        "formal_minimum_sequences": int(tail.get("minimum_sequences", 0)),
        "reason": reason,
        "constraint_source": "chain/txplane-chain/src/workload_stages.rs::MAX_TRANSACTIONS",
        "science_pass": False,
    }


def _formal_dimension_values(cell, name, levels):
    """Return only dimensions declared by the workload, never guessed from time.

    Sensitive workload cells predate the formal E06 matrix and use workload
    names such as ``depth`` and ``pages``.  These mappings are deliberately
    narrow and recorded as a declaration in the coverage report.  A missing
    level remains missing; an unrelated field is never treated as evidence.
    """
    declared = cell.get("formal_dimensions")
    if isinstance(declared, dict) and name in declared:
        values = declared[name]
        values = values if isinstance(values, list) else [values]
        return {value for value in values if value in levels}
    values = set()
    if name == "pages" and isinstance(cell.get("pages"), int):
        values.add(cell["pages"])
    elif name == "object_bytes" and isinstance(cell.get("pages"), int):
        value = cell["pages"] * 4096
        if value in levels:
            values.add(value)
    elif name == "call_depth" and isinstance(cell.get("depth"), int):
        values.add(cell["depth"])
    elif name == "return_length" and isinstance(cell.get("return_bytes"), int):
        values.add(cell["return_bytes"])
    elif name == "read_write_ratio" and cell.get("family") == "memory":
        mode = cell.get("args", [None, None])[1]
        # Modes 0/1 perform reads only; mode 4 performs one store per page;
        # modes 2/3 store each touched word.  No claim is made for other
        # families or for a missing memory observation.
        values.add({0: "read-only", 1: "read-only", 2: "write-heavy",
                    3: "write-heavy", 4: "read-mostly"}.get(mode))
    elif name == "outcome":
        if cell.get("group") == "failure-cost":
            if str(cell.get("id", "")).startswith("early-"):
                values.add("early-reject")
            elif str(cell.get("id", "")).startswith("late-"):
                values.add("late-reject")
            elif str(cell.get("id", "")).startswith("depth-"):
                values.add("deep-oog")
            elif cell.get("family") == "ipc":
                # Receiver read rejection is NOT a CALL_ENTER rejection.
                if cell.get("variant") == "entry-reject":
                    values.add("early-reject")
                elif cell.get("variant") == "write-reject":
                    values.add("late-reject")
                elif cell.get("variant") == "oog":
                    values.add("deep-oog")
        elif cell.get("group") in ("normal", "failure-control"):
            values.add("success")
    elif name == "execution_condition":
        lifecycle = cell.get("lifecycle")
        if lifecycle == "fresh-ledger-first-invoke":
            values.add("cold")
        elif lifecycle in ("same-ledger-continuous-versions", "same-ledger-primary-then-minimal",
                           "same-ledger-repeated-success",
                           "same-ledger-identical-rejection-recovery-pairs"):
            values.add("warm")
    elif name == "lifecycle":
        lifecycle = cell.get("lifecycle")
        mapping = {"fresh-ledger-first-invoke": "first-invoke",
                   "same-ledger-continuous-versions": "steady-state",
                   "same-ledger-repeated-success": "steady-state",
                   "same-ledger-primary-then-minimal": "recovery",
                   "same-ledger-identical-rejection-recovery-pairs": "recovery"}
        if lifecycle in mapping:
            values.add(mapping[lifecycle])
        if cell.get("comparison") == "cold-rebuild":
            values.add("rebuild")
    elif name == "transport":
        comparison = cell.get("comparison", "reference")
        if comparison in levels:
            values.add(comparison)
        elif comparison in ("probe", "probe-count", "probe-trace"):
            values.add("reference")
    return {value for value in values if value in levels}


def _coverage(run, samples, matrix_path=None, run_paths=None, comparisons=None):
    matrix_path = FORMAL if matrix_path is None else matrix_path
    selection = read(run / "config/selection.json")
    plan = selection["plan"]
    run_paths = [Path(run)] if run_paths is None else [Path(path) for path in run_paths]
    selections = [read(path / "config/selection.json") for path in run_paths]
    expected_jobs = sum(len(value.get("jobs", [])) for value in selections)
    observed = set()
    for sample in samples:
        sequence = sample["sequence"]
        observed.add((sample.get("_source_run_index", 0), sequence.get("cell_id"),
                      sequence.get("seed"), sequence.get("repetition"), sample["probe"]))
    expected = {(index, j["identity"].get("cell_id"), j["identity"].get("seed"),
                 j["identity"].get("repetition"), j["probe"])
                for index, value in enumerate(selections) for j in value.get("jobs", [])
                if j["probe"] != "diagnostic"}
    expected_diagnostic = sum(j["probe"] == "diagnostic" for value in selections for j in value.get("jobs", []))
    actual_diagnostic = sum(len(list(path.joinpath("raw").glob("*/attempt.json"))) -
                            sum(1 for item in samples if item.get("_source_run_index", 0) == index)
                            for index, path in enumerate(run_paths))
    processes = defaultdict(set)
    for sample in samples:
        sequence = sample["sequence"]
        processes[(sample.get("_source_run_index", 0), sequence.get("cell_id"), sample["probe"])].add(sequence.get("process_instance_id"))
    matrix = read(matrix_path)
    dimensions = matrix.get("dimensions", {})
    comparisons = list(comparisons or [selection.get("comparison", "probe")])
    covered = {}
    missing = {}
    dimension_sources = {}
    for name, levels in dimensions.items():
        values = set()
        sources = set()
        for index, value in enumerate(selections):
            for cell in value["plan"].get("cells", []):
                declared = _formal_dimension_values(cell, name, levels)
                if declared:
                    values.update(declared)
                    sources.add(f"{index}::{cell.get('id', 'unknown')}")
        if name == "transport":
            # Transport is an execution-mode declaration, not a property of
            # the workload cell.  Only observed comparison runs may cover it.
            declared_transport = {"reference" if value in ("probe", "probe-count", "probe-trace", "reference-aa", "cold-rebuild") else value
                                  for value in comparisons}
            values.update(value for value in declared_transport if value in levels)
            if declared_transport:
                sources.update(f"comparison:{value}" for value in sorted(declared_transport))
        if "cold-rebuild" in comparisons and name in ("execution_condition", "lifecycle"):
            # collect/cost analysis verifies real reset/build spans and cache
            # misses for every cold invocation; a cell label alone is not used.
            values.add("cold" if name == "execution_condition" else "rebuild")
            sources.add("comparison:cold-rebuild")
        covered[name] = sorted(values, key=str)
        missing[name] = [level for level in levels if level not in values]
        dimension_sources[name] = sorted(sources)
    sampling = matrix.get("sampling", {})
    minimum = sampling.get("independent_process_sequences", 7)
    sequence_gate = all(len(values) >= minimum for values in processes.values()) if processes else False
    complete = (observed == expected and len(observed) == len(samples) and actual_diagnostic == expected_diagnostic
                and not any(missing.values()) and sequence_gate)
    return {
        "schema": "txplane.e06-coverage-matrix.v1",
        "status": "COVERAGE_COMPLETE" if complete else "COVERAGE_INCOMPLETE",
        # Hash the parsed/canonical matrix so replay of the archived JSON is
        # independent of whitespace emitted by the archive writer.
        "formal_matrix_sha256": sha(encoded(read(matrix_path))),
        "declared_cells": len({(sha(encoded(value["plan"])), cell["id"])
                               for value in selections for cell in value["plan"].get("cells", [])}),
        "expected_measurement_jobs": expected_jobs - expected_diagnostic,
        "observed_measurement_jobs": len(observed),
        "expected_diagnostic_jobs": expected_diagnostic,
        "observed_diagnostic_jobs": actual_diagnostic,
        "observed_processes_by_cell_and_arm": {
            f"{key[0]}::{key[1]}::{key[2]}": len(value) for key, value in sorted(processes.items())
        },
        "minimum_independent_process_sequences": minimum,
        "dimensions": {"covered": covered, "missing": missing},
        "dimension_sources": dimension_sources,
        "missing_jobs": [list(key) for key in sorted(expected - observed, key=str)],
        "extra_jobs": [list(key) for key in sorted(observed - expected, key=str)],
        "science_pass": False,
    }


def _analyze_run(source, index, total, subset, bounded, default_comparison):
    from e06_cost import analyze as cost_analyze, frozen_config
    from stage_stats import analyze as stage_analyze
    print(f"E06 analyzing run {index + 1}/{total}", flush=True)
    # References are materialized for only one analysis unit at a time.
    # Stage/cost analyzers consume timed sequences only. Materializing the
    # full Mapping would also load the same potentially huge diagnostic
    # for every repetition, although neither analyzer uses it.
    subset = [{**item.fields, "sequence": item["sequence"]}
              if isinstance(item, ReferencedSample) else item for item in subset]
    selection = read(source / "config/selection.json")
    comparison = selection.get("comparison", default_comparison)
    policy, baselines = frozen_config(source)
    from e06_completeness import binding_from_run, has_deployment_proof
    proof_binding = binding_from_run(source) if any(has_deployment_proof(item["sequence"]) for item in subset) else None
    run_id = subset[0].get("_source_run_id", read(source / "run.json")["run_id"])
    report = {"comparison": comparison, "run_id": run_id,
                    "plan_sha256": sha(encoded(selection["plan"])),
                    "chart": stage_analyze(subset, comparison),
                    "costs": cost_analyze(subset, policy, baselines,
                                           comparison=comparison, plan=selection["plan"], proof_binding=proof_binding)}
    for field in ("summary", "rows", "coverage", "coverage_by_cell_arm", "coverage_by_role", "deployment_completeness"):
        for row in report["costs"][field]:
            row.update(run_id=run_id, comparison=comparison)
    for field in ("pairs", "overhead"):
        for row in report["chart"][field]:
            row.update(run_id=run_id, comparison=comparison)
    if bounded:
        # Keep the exact sufficient inputs consumed below. Expanded stage
        # maps, calibration vectors and ECDF points remain reproducible
        # from the referenced raw source, not duplicated across the matrix.
        report["chart"] = {k: report["chart"][k] for k in
            ("comparison", "baseline", "candidate", "qualification", "pairs", "overhead")}
        reduced = {k: report["costs"][k] for k in
            ("status", "policy", "baselines", "summary", "coverage", "coverage_by_cell_arm", "coverage_by_role",
             "deployment_completeness", "checks", "domain_baselines")}
        if "mechanism_evidence" in report["costs"]:
            reduced["mechanism_evidence"] = report["costs"]["mechanism_evidence"]
        reduced["rows"] = [{key: row[key] for key in RESIDUAL_FIELDS} for row in report["costs"]["rows"]]
        domain = reduced["domain_baselines"]
        if isinstance(domain, dict):
            reduced["domain_baselines"] = {k: domain[k] for k in ("status", "baseline_ids") if k in domain}
        report["costs"] = reduced
        del subset
    return report


def _analyze_run_job(arguments):
    return _analyze_run(Path(arguments["path"]), arguments["index"], arguments["total"],
                        [_unpack_sample(value) for value in arguments["samples"]], True, "probe")


def _stage_tables(run, samples, run_paths=None, executor=None):
    from e06_cost import analyze as cost_analyze, frozen_config
    from stage_stats import analyze as stage_analyze

    selection = read(run / "config/selection.json")
    default_comparison = selection.get("comparison", "probe")
    policy, baselines = frozen_config(run)
    run_paths = [Path(run)] if run_paths is None else run_paths
    grouped_samples = defaultdict(list)
    bounded = any(isinstance(sample, ReferencedSample) for sample in samples)
    for sample in samples:
        grouped_samples[sample.get("_source_run_index", 0)].append(sample)
    reports = []
    if executor is not None:
        require(bounded, "parallel analysis requires referenced samples")
        from e06_processing import memory_estimate
        jobs = [{"id": f"{index:03}:{Path(run_paths[index]).name}",
                 "arguments": {"path": str(run_paths[index]), "index": index, "total": len(run_paths),
                               "samples": [_pack_sample(item) for item in subset]},
                 "inputs": [str(run_paths[index])], "memory_bytes": memory_estimate(run_paths[index], diagnostics=False)}
                for index, subset in sorted(grouped_samples.items())]
        reports = executor.map("analysis", jobs, _analyze_run_job)
    else:
        for index, subset in sorted(grouped_samples.items()):
            reports.append(_analyze_run(Path(run_paths[index]), index, len(run_paths), subset, bounded, default_comparison))
    require(reports, "no E06 samples to analyze")
    chart = copy.deepcopy(reports[0]["chart"])
    chart["comparison_reports"] = [{"comparison": row["comparison"], "run_id": row["run_id"],
                                    "plan_sha256": row["plan_sha256"], "chart": row["chart"],
                                    "costs": row["costs"]} for row in reports]
    chart["overhead"] = [item for row in reports if row["comparison"] in ("probe", "probe-count", "probe-trace")
                         for item in row["chart"].get("overhead", [])]
    costs = copy.deepcopy(reports[0]["costs"])
    costs["comparison_reports"] = [row["costs"] for row in reports]
    costs["summary"] = [item for row in reports for item in row["costs"]["summary"]]
    costs["rows"] = [item for row in reports for item in row["costs"]["rows"]]
    costs["coverage"] = [item for row in reports for item in row["costs"]["coverage"]]
    costs["coverage_by_cell_arm"] = [item for row in reports for item in row["costs"]["coverage_by_cell_arm"]]
    costs["coverage_by_role"] = [item for row in reports for item in row["costs"]["coverage_by_role"]]
    costs["deployment_completeness"] = [item for row in reports for item in row["costs"]["deployment_completeness"]]
    costs["checks"] = {
        key: all(row["costs"]["checks"].get(key, False) for row in reports)
        for key in reports[0]["costs"]["checks"]
    }
    from e06_mechanisms import apply_coverage
    apply_coverage(costs, reports)
    stage_rows = []
    for row in costs["summary"]:
        stage_rows.append({
            "run_id": row["run_id"], "comparison": row["comparison"],
            "cell_id": row["cell_id"], "arm": row["arm"], "role": row["role"],
            "status": row["status"], "lifecycle": row["lifecycle"],
            "independent_sequences": row["independent_sequences"],
            "samples": row["valid_samples"], "mean_wall_ns": row["mean_wall_ns"],
            "residual_ratio_max": row["residual_ratio"]["max"] if row["residual_ratio"] else None,
            "p95_ns": row["p95"]["ns"], "p95_status": row["p95"]["status"],
            "p99_ns": row["p99"]["ns"], "p99_status": row["p99"]["status"],
            "p95_relative_spread": row["p95"]["relative_spread"],
            "p99_relative_spread": row["p99"]["relative_spread"],
            "p95_sequence_quantiles": row["p95"]["sequence_quantiles"],
            "p99_sequence_quantiles": row["p99"]["sequence_quantiles"],
        })
    residual_rows = (costs["rows"] if bounded else
                     [{key: row[key] for key in RESIDUAL_FIELDS} for row in costs["rows"]])
    return chart, costs, stage_rows, residual_rows


def _auxiliary_analyses(run, samples, run_paths, comparisons, matrix_path, executor=None):
    from lifecycle_cost import analyze as lifecycle_analyze
    from e06_admission import failure_check
    functions = {
        "coverage": lambda: _coverage(run, samples, matrix_path, run_paths=run_paths, comparisons=comparisons),
        "statistics": lambda: _sample_statistics(samples),
        "lifecycle": lambda: lifecycle_analyze(samples),
        "host-path": lambda: _has_host_path(run_paths),
        "failure-matrix": lambda: failure_check(samples, _outcome_classes),
    }
    if executor is None:
        return {name: function() for name, function in functions.items()}
    from e06_evidence_analysis import analyze
    return analyze(run, samples, run_paths, comparisons, matrix_path, executor)


def _baseline_table(costs, comparison, *, comparisons=None, host_path=False):
    registry = {row["id"]: row for row in costs["baselines"]["baselines"]}
    arm_to_baseline = {
        "direct-copy": "B-DIRECT-COPY", "ipc-copy": "B-IPC-COPY",
        "cold-rebuild": "B-COLD",
    }
    comparisons = list(comparisons or [comparison])
    observed_ids = {arm_to_baseline.get(value) for value in comparisons}
    observed_ids.discard(None)
    if host_path:
        observed_ids.add("B-HOST-PATH")
    for report in costs.get("comparison_reports", []):
        domain = report.get("domain_baselines")
        if isinstance(domain, dict) and domain.get("status") == "READ_ONLY_OUTCOMES_MATCHED":
            observed_ids.update(domain.get("baseline_ids", ()))
    observed = observed_ids
    rows = []
    for identifier, row in registry.items():
        rows.append({
            "baseline": identifier,
            "registry_status": row["status"],
            "execution_status": ("OBSERVED_THIS_RUN" if len(comparisons) == 1 else "OBSERVED_ACROSS_RUNS")
            if identifier in observed else "NOT_OBSERVED",
            "comparison_kind": row["comparison_kind"],
            "equivalence_scope": row["equivalence_scope"],
            "claims_supported": row["claims_supported"],
            "claims_not_supported": row["claims_not_supported"],
            "falsifier": row["falsifier"],
        })
    return {
        "schema": "txplane.e06-baseline-equivalence.v1",
        "status": "ALL_REQUIRED_BASELINES_OBSERVED" if all(r["execution_status"] != "NOT_OBSERVED" for r in rows) else "BASELINES_INCOMPLETE",
        "comparison": comparisons,
        "rows": rows,
        "science_pass": False,
    }


def _write_tsv(path, fields, rows):
    with path.open("x", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore", delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)


def _provenance(run, metadata, build):
    environment = read(run / "prepare.json").get("environment", {})
    return {
        "schema": "txplane.e06-provenance.v1",
        "run_id": metadata["run_id"],
        "run_build_sha256": sha((run / "config/build/build.json").read_bytes()),
        "build": {key: build.get(key) for key in ("source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")},
        "toolchains_sha256": sha((run / "config/build/toolchains.json").read_bytes()) if (run / "config/build/toolchains.json").is_file() else None,
        "environment": environment,
        **({"campaign_execution": metadata["campaign_execution"]} if "campaign_execution" in metadata else {}),
        "source_files_sha256": sha((run / "config/build/source-files.json").read_bytes()),
        "source_commit": metadata.get("source", {}).get("commit"),
        "source_dirty": metadata.get("source", {}).get("dirty"),
        "build_source_commit": build.get("source_commit"),
        "build_source_dirty": build.get("source_dirty"),
        "science_pass": False,
    }


def _all_provenance(entries):
    rows = [_provenance(entry["path"], entry["metadata"], entry["build"]) for entry in entries]
    result = {**rows[0], "runs": rows}
    if any(row["environment"] != rows[0]["environment"] for row in rows[1:]):
        result["environment"] = {"scope": "per-run frozen parallel lanes; see runs"}
    return result


def _clean_provenance(provenance):
    return all(row.get("source_dirty") is False and row.get("build_source_dirty") is False
               and bool(row.get("run_build_sha256")) and bool(row.get("source_commit"))
               and row.get("source_commit") == row.get("build_source_commit")
               for row in provenance.get("runs", [provenance]))


def _has_host_path(run_paths):
    from e06_diagnostics import host_path
    for run in run_paths:
        for attempt_path in sorted((Path(run) / "raw").glob("*/attempt.json")):
            attempt = read(attempt_path)
            if attempt.get("probe") != "diagnostic":
                continue
            sequence = read(attempt_path.parent / "sequence.json")
            if isinstance(sequence.get("e06_host_path"), dict):
                if host_path(sequence)["cases"]:
                    return True
    return False


def _gate_report(chart, costs, stage_rows, residual_rows, statistics, coverage, baseline,
                 samples, comparisons, capacity, failure=None):
    """Compute explicit scientific gates; absence is never interpreted as pass."""
    residual_values = [row for row in residual_rows if row.get("residual_ratio") is not None]
    residual_gate = bool(residual_values) and all(
        row.get("attribution_status") == "MAJOR_STAGES_EXPLAINED" for row in residual_values)
    tail_rows = [row for row in stage_rows if row.get("role") in ("measure", "recovery")]
    tail_gate = bool(tail_rows) and all(
        row.get("p95_status") == "ENGINEERING_DIAGNOSTIC" and row.get("p95_ns") is not None
        and row.get("p99_status") == "ENGINEERING_DIAGNOSTIC" and row.get("p99_ns") is not None
        for row in tail_rows)
    from e06_admission import aa_check, probe_check, failure_check
    reports = chart.get("comparison_reports", [])
    aa = aa_check(reports, costs.get("policy", {}).get("aa_maximum_noise_percent"))
    probe = probe_check(reports)
    if failure is None:
        failure = failure_check(samples, _outcome_classes)
    # Classify outcomes from the declared cell and receipt material.  Comparing
    # literal status strings is insufficient: the VM reports OOG as
    # ResourceExhausted on some backends.  No class is inferred from timing.
    outcome_classes, raw_statuses = _outcome_classes(residual_rows)
    required_outcomes = {"success", "early-reject", "late-reject", "deep-oog"}
    gates = {
        "coverage": coverage["status"] == "COVERAGE_COMPLETE",
        "baseline_equivalence": baseline["status"] == "ALL_REQUIRED_BASELINES_OBSERVED",
        "probe_overhead": probe["status"] == "PASS",
        "sample_statistics": statistics["counts"].get("transactions", 0) > 0,
        "provenance": False,
        "stage_costs": bool(stage_rows) and bool(residual_rows),
        "residual": residual_gate,
        "tail": tail_gate,
        "sampling_capacity": capacity["status"] == "CAPACITY_SUFFICIENT",
        "aa_noise": aa["status"] == "PASS",
        "failure_matrix": failure["status"] == "PASS",
        "uncovered_empty": False,
    }
    return gates, {
        "schema": "txplane.e06-admission-observations.v1",
        "residual": {"status": "PASS" if residual_gate else "NOT_ADMITTED", "observed_rows": len(residual_values)},
        "tail": {"status": "PASS" if tail_gate else "NOT_ADMITTED", "observed_rows": len(tail_rows)},
        "sampling_capacity": capacity,
        "aa": aa,
        "probe": probe,
        "failure_matrix": {**failure,
                           "required_classes": sorted(required_outcomes),
                           "observed_classes": sorted(outcome_classes),
                           "observed_statuses": sorted(raw_statuses)},
        "comparisons": sorted(set(comparisons)),
        "independent_sequences": statistics["independent_process_sequences"],
        **({"mechanism_completeness": costs["mechanism_completeness"]}
           if "mechanism_completeness" in costs else {}),
    }


def _outcome_classes(rows):
    """Classify only receipt/cell evidence used by the failure gate."""
    classes, statuses = set(), set()
    for row in rows:
        status = row.get("status")
        statuses.add(status)
        cell_id = str(row.get("cell_id", ""))
        if status == "Committed":
            classes.add("success")
        elif cell_id.startswith("early-") and cell_id.endswith("-reject") and status == "Rejected(InvalidEffect)":
            classes.add("early-reject")
        elif cell_id.startswith("late-") and cell_id.endswith("-reject") and status == "Rejected(InvalidEffect)":
            classes.add("late-reject")
        elif cell_id.startswith("depth-") and cell_id.endswith("-oog") and (
                "OutOfGas" in str(status) or "ResourceExhausted" in str(status)):
            classes.add("deep-oog")
        elif cell_id == "ipc-entry-reject" and status == "Rejected(InvalidEffect)":
            classes.add("early-reject")
        elif cell_id in ("ipc-read-reject", "ipc-write-reject") and status == "Rejected(InvalidEffect)":
            classes.add("receiver-read-reject" if cell_id == "ipc-read-reject" else "late-reject")
        elif cell_id == "ipc-oog" and status == "Rejected(ResourceExhausted)":
            classes.add("deep-oog")
    return classes, statuses


# Engineering evidence may be usable before whole-mechanism attribution and
# tail/lifecycle admission. Never relabel PARTIAL observations as FULL.
ENGINEERING_GATES = frozenset(("coverage", "baseline_equivalence", "probe_overhead",
    "sample_statistics", "provenance", "stage_costs", "aa_noise", "failure_matrix"))
FORMAL_ONLY_GATES = frozenset(("residual", "tail", "sampling_capacity", "uncovered_empty"))


def admission_levels(gates, *, plan_level="formal"):
    """Two fixed scopes over the same verified evidence; no selectable thresholds."""
    require(plan_level in ("engineering", "formal"), "unknown E06 plan admission level")
    required = ENGINEERING_GATES | FORMAL_ONLY_GATES
    require(set(gates) <= required | {"campaign"}, "unknown E06 admission gate")
    require(all(type(value) is bool for value in gates.values()), "E06 gates must be boolean")
    optional = {"campaign"} if "campaign" in gates else set()
    result = {}
    for name, names, ready, scope in (
        ("engineering", ENGINEERING_GATES | optional, "READY_FOR_ENGINEERING_REVIEW",
         "complete declared matrix; paired service measurements and named-site diagnostics; "
         "no tail, complete lifecycle/attribution, candidate benefit or scientific claim"),
        ("formal", required | optional, "READY_FOR_FORMAL_PROMOTION",
         "all engineering gates plus tail capacity/stability, residual and complete coverage; "
         "separate archive replay and claim review still required"),
    ):
        failed = sorted(key for key in names if gates.get(key) is not True)
        if name == "formal" and plan_level != "formal":
            failed.append("formal_plan")
        result[name] = {"status": "NOT_ADMITTED" if failed else ready,
                        "required_gates": sorted(names), "failed_gates": failed,
                        "scope": scope, "science_pass": False}
    return result


def admission_ready(result, level="formal"):
    """Select the command's exit criterion, never rewrite the archive verdict."""
    require(level in ("engineering", "formal"), "unknown E06 admission level")
    if level == "formal":
        return result.get("status") == "READY_FOR_FORMAL_PROMOTION"
    return result.get("admission_levels", {}).get("engineering", {}).get("status") == "READY_FOR_ENGINEERING_REVIEW"


def validate_uncovered(recorded, recomputed):
    require(recorded == recomputed, "uncovered inventory replay differs from raw evidence")


def _uncovered_report(costs, lifecycle, baseline, coverage, capacity):
    uncovered = {
        "schema": "txplane.e06-uncovered.v1",
        "items": [],
        "pending": [
            "formal independent repetitions and tail admission",
            "formal p95/p99 sample capacity and segmented receipt support",
            "complete six-baseline execution matrix",
            "archive relocation replay",
        ],
    }
    for row in costs.get("coverage_by_cell_arm") or costs["coverage"]:
        if row["status"] != "FULL":
            uncovered["items"].append({"kind": "stage", "name": row["stage"], "status": row["status"], "sources": row["sources"],
                **{k: row[k] for k in ("cell_id", "arm", "run_id", "comparison", "expected_sequences", "observed_sequences", "missing_sequences") if k in row}})
    lifecycle_rows = lifecycle.get("coverage") or [{"phase": phase, **row} for phase, row in lifecycle["summary"].items()]
    for row in lifecycle_rows:
        if row["status"] not in ("OBSERVED_DIRECT",):
            uncovered["items"].append({"kind": "lifecycle", "name": row["phase"], "status": row["status"],
                **{k: row[k] for k in ("cell_id", "arm", "expected_sequences", "observed_sequences", "missing_sequences") if k in row}})
    for row in baseline["rows"]:
        if row["execution_status"] == "NOT_OBSERVED":
            uncovered["items"].append({"kind": "baseline", "name": row["baseline"], "status": row["execution_status"]})
    if coverage["status"] != "COVERAGE_COMPLETE":
        uncovered["items"].append({"kind": "matrix", "status": coverage["status"],
                                    "missing_jobs": coverage["missing_jobs"],
                                    "missing_dimensions": coverage["dimensions"]["missing"]})
    if capacity["status"] != "CAPACITY_SUFFICIENT":
        uncovered["items"].append({"kind": "sampling-capacity", "status": capacity["status"],
                                    "reason": capacity["reason"],
                                    "chain_limit": capacity["chain_sequence_transaction_limit"],
                                    "p99_per_sequence": capacity["formal_p99_samples_per_sequence"]})
    return uncovered


def copy_continuation_history(collection, audit):
    """Retain recovery evidence for both initial and later window stops."""
    for name in ('starts','attempts','logs','continuations','assignments','handoffs'):
        if (collection/name).exists(): _copy_tree(collection/name,audit/name)
    for name in ('campaign.json','interrupted.json','interrupted-recovery.json','interrupted-progress.json'):
        if (collection/name).exists(): shutil.copy2(collection/name,audit/name)


def _render_run_report(path):
    from inspect import signature
    from stage_experiment import report
    # Operational archives may use the original, frozen measurement checkout.
    # Inspect the signature rather than catching TypeError from inside report().
    return report(path, **({"compact": True} if "compact" in signature(report).parameters else {}))


def accept(run, output, *, additional_runs=None, campaign_path=None, storage_mode="copy", executor=None):
    run, output = Path(run).resolve(), Path(output).resolve()
    run_paths = [run] + [Path(path).resolve() for path in (additional_runs or [])]
    require(storage_mode in ("copy", "reference"), "unknown archive storage mode")
    reference = storage_mode == "reference"
    require(len(set(run_paths)) == len(run_paths), "duplicate E06 run input")
    require(run.is_dir() and not run.is_symlink(), "E06 run directory is missing")
    require(not output.exists() and not output.is_symlink(), "archive output must be a new directory")
    require(all(not output.is_relative_to(path) and not path.is_relative_to(output) for path in run_paths),
            "archive must be outside every run")
    campaign = read(campaign_path) if campaign_path is not None else None
    attempt_selection = None
    assignment_claims = None
    handoff_records = None
    if campaign is not None and "execution" in campaign:
        from e06_parallel import check_collection, check_capture
        collection_root = Path(campaign_path).resolve().parent
        attempt_selection = check_collection(collection_root, campaign)
        from e06_assignments import load
        assignment_claims = load(collection_root, campaign)
        import e06_handoff
        handoff_records = e06_handoff.load(collection_root, campaign)
        if (collection_root / 'interrupted.json').exists() or (collection_root / 'continuations').exists():
            from e06_continuation import verify as verify_continuation
            verify_continuation(collection_root, campaign)
        for row in read(collection_root / "completed.json")["attempts"]:
            if row["attempt"] != attempt_selection[row["entry"]]:
                check_capture(collection_root / row["run"], row)
        # Selected attempts undergo the complete raw collector below.
    entries, samples = _collect_runs(run_paths, campaign, attempt_selection, assignment_claims, handoff_records,
                                     bounded=reference, executor=executor)
    metadata, build = entries[0]["metadata"], entries[0]["build"]
    # Produce a fresh immutable figure/table directory from the validated raw
    # run before copying it into the archive.  Rendering is derived-only and
    # never changes the sealed raw inputs.
    if not reference:
        for path in run_paths:
            _render_run_report(path)
    selection = read(run / "config/selection.json")
    chart, costs, stage_rows, residual_rows = _stage_tables(run, samples, run_paths, executor=executor)
    comparisons = [entry["selection"].get("comparison", "probe") for entry in entries]
    auxiliary = _auxiliary_analyses(run, samples, run_paths, comparisons, FORMAL, executor)
    coverage, statistics, lifecycle = (auxiliary[name] for name in ("coverage", "statistics", "lifecycle"))
    capacity = _sampling_capacity(read(FORMAL), statistics)
    baseline = _baseline_table(costs, comparisons[0], comparisons=comparisons, host_path=auxiliary["host-path"])
    overhead = {
        "schema": "txplane.e06-probe-overhead.v1",
        "status": "OBSERVED" if chart["overhead"] else "NOT_OBSERVED",
        "rows": chart["overhead"],
        "qualification": chart["qualification"],
        "science_pass": False,
    }
    uncovered = _uncovered_report(costs, lifecycle, baseline, coverage, capacity)
    provenance = _all_provenance(entries)
    output.mkdir(parents=True)
    retained = {}
    if campaign is not None:
        write_new(output / "campaign.json", campaign)
        if "execution" in campaign:
            collection = Path(campaign_path).resolve().parent
            audit = output / "collection"
            audit.mkdir()
            write_new(audit / "completed.json", read(collection / "completed.json"))
            copy_continuation_history(collection,audit)
            # Selected complete attempts are already copied as source-runs.
            # Retain every other attempt, including the interrupted first run.
            for record in read(collection / "completed.json")["attempts"]:
                i, attempt = record["entry"], record["attempt"]
                if attempt != attempt_selection[i]:
                    source = collection / record["run"]
                    require(source.is_dir() and not output.is_relative_to(source.resolve()), "missing/overlapping retained attempt")
                    if reference:
                        retained[f"{i:03}-{attempt:02}"] = source
                    else:
                        _copy_tree(source, audit / "unselected" / f"{i:03}-{attempt:02}")
    if reference:
        write_references(output, run_paths, retained, executor=executor)
        source_roots = run_paths
    elif len(run_paths) == 1:
        _copy_tree(run, output / "source-run")
        source_roots = [output / "source-run"]
    else:
        (output / "source-runs").mkdir()
        source_roots = []
        width = max(2, len(str(len(run_paths) - 1)))
        for index, path in enumerate(run_paths):
            destination = output / "source-runs" / f"{index:0{width}d}-{path.name}"
            _copy_tree(path, destination)
            source_roots.append(destination)
    (output / "derived").mkdir()
    if not reference and (run / "figures").is_dir():
        _copy_tree(run / "figures", output / "figures")
    else:
        (output / "figures").mkdir()
    write_new(output / "derived/formal-matrix.json", read(FORMAL))
    write_new(output / "derived/coverage-matrix.json", coverage)
    write_new(output / "derived/stage-costs.json", {"schema": "txplane.e06-stage-costs.v1", "rows": stage_rows, "status": costs["status"]})
    write_new(output / "derived/residuals.json", {"schema": "txplane.e06-residuals.v1", "rows": residual_rows, "status": costs["status"]})
    write_new(output / "derived/baseline-equivalence.json", baseline)
    write_new(output / "derived/probe-overhead.json", overhead)
    write_new(output / "derived/sample-statistics.json", statistics)
    write_new(output / "derived/lifecycle-cost.json", lifecycle)
    write_new(output / "derived/provenance.json", provenance)
    write_new(output / "derived/uncovered-pending.json", uncovered)
    _write_tsv(output / "derived/stage-costs.tsv", list(stage_rows[0]) if stage_rows else ["status"], stage_rows)
    _write_tsv(output / "derived/residuals.tsv", list(residual_rows[0]) if residual_rows else ["status"], residual_rows)
    _write_tsv(output / "derived/probe-overhead.tsv", list(chart["overhead"][0]) if chart["overhead"] else ["status"], chart["overhead"])
    raw_files = _raw_hashes(source_roots, read(output / "source-references.json") if reference else None)
    hashes = {"schema": "txplane.e06-raw-hashes.v1", "raw": raw_files,
              "source_checksums_sha256": sha((run / "checksums.json").read_bytes())}
    write_new(output / "derived/raw-hashes.json", hashes)
    artifacts = {
        "formal_matrix": "derived/formal-matrix.json",
        "coverage_matrix": "derived/coverage-matrix.json",
        "stage_costs": "derived/stage-costs.json",
        "residuals": "derived/residuals.json",
        "baseline_equivalence": "derived/baseline-equivalence.json",
        "probe_overhead": "derived/probe-overhead.json",
        "sample_statistics": "derived/sample-statistics.json",
        "lifecycle_cost": "derived/lifecycle-cost.json",
        "provenance": "derived/provenance.json",
        "raw_hashes": "derived/raw-hashes.json",
        "admission_observations": "derived/admission-observations.json",
        "uncovered_pending": "derived/uncovered-pending.json",
        "raw_root": ("source-references.json" if reference else
                     "source-run/raw" if len(source_roots) == 1 else "source-runs/*/raw"),
        "figure_root": "figures",
    }
    write_new(output / "evidence-index.json", {
        "schema": "txplane.e06-archive-index.v1",
        "lineage": "run_id -> build hash -> source-run/raw -> derived -> figures/tables",
        "run_id": metadata["run_id"], "run_ids": [entry["metadata"]["run_id"] for entry in entries],
        "build_sha256": provenance["run_build_sha256"],
        "build_sha256_by_run": {row["run_id"]: row["run_build_sha256"] for row in provenance["runs"]},
        "artifacts": artifacts, "raw_file_count": len(raw_files), "science_pass": False,
    })
    gates, observations = _gate_report(chart, costs, stage_rows, residual_rows, statistics,
                                       coverage, baseline, samples, comparisons, capacity, failure=auxiliary["failure-matrix"])
    gates["provenance"] = _clean_provenance(provenance)
    if campaign is not None:
        gates["campaign"] = campaign["status"] == "READY_NOT_EXECUTED" and not campaign["blockers"]
    gates["uncovered_empty"] = not uncovered["items"]
    observations["provenance"] = provenance
    observations["archive"] = {"source_roots": [str(root if reference else root.relative_to(output)) for root in source_roots],
                                "raw_file_count": len(raw_files)}
    write_new(output / "derived/admission-observations.json", observations)
    from e06_campaign import campaign_level
    plan_level = campaign_level(campaign)
    levels = admission_levels(gates, plan_level=plan_level)
    accepted = levels["formal"]["status"] == "READY_FOR_FORMAL_PROMOTION"
    result = {
        "schema": "txplane.e06-acceptance.v2",
        "admission_levels": levels,
        "plan_admission_level": plan_level,
        "run_id": metadata["run_id"],
        "status": "READY_FOR_FORMAL_PROMOTION" if accepted else "ARCHIVED_NOT_ADMITTED",
        "gates": gates,
        "science_pass": False,
        "manifest_update": "not performed; EA-E06-STAGES remains not-run/conditional until every gate and replay pass",
        "uncovered_count": len(uncovered["items"]),
    }
    if reference:
        result["storage_mode"] = "reference"
        result["self_contained"] = False
    write_new(output / "acceptance.json", result)
    write_new(output / "archive-seal.json", _files(output))
    return result


def archived_sources(archive, executor=None):
    if (archive / "source-references.json").exists():
        value = read(archive / "source-references.json")
        require(value.get("schema") == "txplane.e06-source-references.v1"
                and value.get("self_contained") is False, "unknown source reference schema")
        records = value["sources"] + list(value.get("retained", {}).values())
        require(value["sources"] and len({r["path"] for r in records}) == len(records),
                "duplicate reference source")
        if executor is None:
            for index, row in enumerate(records):
                print(f"E06 checking reference {index + 1}/{len(records)}: {Path(row['path']).name}", flush=True)
                _reference_job({"path": row["path"], "expected": row["files"]})
        else:
            jobs = [{"id": row["path"], "arguments": {"path": row["path"], "expected": row["files"]},
                     "inputs": [row["path"]], "memory_bytes": 256 * 2**20} for row in records]
            executor.map("references", jobs, _reference_job)
        return [Path(row["path"]) for row in value["sources"]]
    if (archive / "source-run").is_dir():
        return [archive / "source-run"]
    paths = list((archive / "source-runs").iterdir())
    require(paths and all(p.is_dir() for p in paths), "missing archived source runs")
    ordered = sorted(paths, key=lambda p: int(p.name.split("-", 1)[0]))
    require([int(p.name.split("-", 1)[0]) for p in ordered] == list(range(len(ordered))),
            "archive source indices differ")
    return ordered


def verify(archive, *, executor=None):
    archive = Path(archive).resolve()
    manifest = read(archive / "acceptance.json")
    require(manifest.get("schema") in ("txplane.e06-acceptance.v1", "txplane.e06-acceptance.v2"),
            "unknown E06 acceptance schema")
    seal = read(archive / "archive-seal.json")
    require(seal == _files(archive), "E06 archive seal mismatch")
    source_paths = archived_sources(archive, executor=executor)
    reference = (archive / "source-references.json").is_file()
    require(reference == (manifest.get("storage_mode") == "reference"), "archive storage mode differs")
    campaign = read(archive / "campaign.json") if (archive / "campaign.json").is_file() else None
    attempt_selection = None
    assignment_claims = None
    handoff_records = None
    if campaign is not None and "execution" in campaign:
        from e06_parallel import check_collection, check_capture
        collection_root = archive / "collection"
        attempt_selection = check_collection(collection_root, campaign)
        from e06_assignments import load
        assignment_claims = load(collection_root, campaign)
        import e06_handoff
        handoff_records = e06_handoff.load(collection_root, campaign)
        retained = read(archive / "source-references.json").get("retained", {}) if reference else {}
        if (collection_root / 'interrupted.json').exists() or (collection_root / 'continuations').exists():
            from e06_continuation import verify_archive
            if reference:
                from e06_continuation import verify as verify_continuation
                mapping = {r["run"]: (source_paths[r["entry"]] if r["attempt"] == attempt_selection[r["entry"]]
                           else Path(retained[f'{r["entry"]:03}-{r["attempt"]:02}']["path"]))
                           for r in read(collection_root / "completed.json")["attempts"]}
                verify_continuation(collection_root, campaign, run_roots=mapping)
            else:
                verify_archive(collection_root, campaign, source_paths, attempt_selection)
        for row in read(collection_root / "completed.json")["attempts"]:
            index, attempt = row["entry"], row["attempt"]
            if attempt != attempt_selection[index]:
                path = (Path(retained[f"{index:03}-{attempt:02}"]["path"]) if reference
                        else collection_root / "unselected" / f"{index:03}-{attempt:02}")
                check_capture(path, row)
    entries, samples = _collect_runs(source_paths, campaign, attempt_selection, assignment_claims, handoff_records,
                                     bounded=reference, executor=executor)
    run = source_paths[0]
    metadata, build = entries[0]["metadata"], entries[0]["build"]
    chart, costs, stage_rows, residual_rows = _stage_tables(run, samples, source_paths, executor=executor)
    comparisons = [entry["selection"].get("comparison", "probe") for entry in entries]
    auxiliary = _auxiliary_analyses(run, samples, source_paths, comparisons, archive / "derived/formal-matrix.json", executor)
    coverage, statistics, lifecycle = (auxiliary[name] for name in ("coverage", "statistics", "lifecycle"))
    capacity = _sampling_capacity(read(archive / "derived/formal-matrix.json"), statistics)
    baseline = _baseline_table(costs, comparisons[0], comparisons=comparisons, host_path=auxiliary["host-path"])
    overhead = {
        "schema": "txplane.e06-probe-overhead.v1",
        "status": "OBSERVED" if chart["overhead"] else "NOT_OBSERVED",
        "rows": chart["overhead"],
        "qualification": chart["qualification"],
        "science_pass": False,
    }
    require(read(archive / "derived/coverage-matrix.json") == coverage, "coverage replay differs")
    require(read(archive / "derived/stage-costs.json") ==
            {"schema": "txplane.e06-stage-costs.v1", "rows": stage_rows, "status": costs["status"]},
            "stage cost replay differs")
    require(read(archive / "derived/residuals.json") ==
            {"schema": "txplane.e06-residuals.v1", "rows": residual_rows, "status": costs["status"]},
            "residual replay differs")
    require(read(archive / "derived/baseline-equivalence.json") == baseline, "baseline replay differs")
    require(read(archive / "derived/probe-overhead.json") == overhead, "probe overhead replay differs")
    require(read(archive / "derived/sample-statistics.json") == statistics, "sample statistics replay differs")
    require(read(archive / "derived/lifecycle-cost.json") == lifecycle, "lifecycle replay differs")
    raw = _raw_hashes(source_paths, read(archive / "source-references.json") if reference else None)
    require(read(archive / "derived/raw-hashes.json")["raw"] == raw, "raw hash replay differs")
    require(read(archive / "evidence-index.json")["run_id"] == manifest["run_id"], "archive lineage mismatch")
    observations = read(archive / "derived/admission-observations.json")
    replay_gates, replay_observations = _gate_report(
        chart, costs, stage_rows, residual_rows, statistics, coverage, baseline,
        samples, comparisons, capacity, failure=auxiliary["failure-matrix"])
    provenance = _all_provenance(entries)
    require(read(archive / "derived/provenance.json") == provenance, "provenance replay differs")
    replay_gates["provenance"] = _clean_provenance(provenance)
    if campaign is not None:
        replay_gates["campaign"] = campaign["status"] == "READY_NOT_EXECUTED" and not campaign["blockers"]
    uncovered = read(archive / "derived/uncovered-pending.json")
    validate_uncovered(uncovered, _uncovered_report(costs, lifecycle, baseline, coverage, capacity))
    require(manifest.get("uncovered_count") == len(uncovered["items"]), "uncovered count replay differs")
    replay_gates["uncovered_empty"] = not uncovered["items"]
    require(observations == {**replay_observations,
                             "provenance": provenance,
                             "archive": observations.get("archive")},
            "admission observations replay differs")
    require(replay_gates == manifest["gates"], "acceptance gates replay differs")
    from e06_campaign import campaign_level
    plan_level = campaign_level(campaign)
    if manifest["schema"] == "txplane.e06-acceptance.v2":
        require(manifest.get("plan_admission_level") == plan_level, "plan admission scope replay differs")
        require(manifest.get("admission_levels") == admission_levels(replay_gates, plan_level=plan_level),
                "admission levels replay differs")
    require(manifest["status"] == ("READY_FOR_FORMAL_PROMOTION" if all(replay_gates.values()) and plan_level == "formal"
                                   else "ARCHIVED_NOT_ADMITTED"), "acceptance status differs from gates")
    return {"status": "E06_ARCHIVE_REPRODUCED", "acceptance_status": manifest["status"],
            "run_id": manifest["run_id"], "science_pass": False}


if __name__ == "__main__":
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("accept", "verify"))
    parser.add_argument("--run", type=Path, action="append",
                        help="validated E06 run; repeat for a same-build multi-run archive")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--campaign", type=Path, help="pre-run frozen campaign for cross-workload aggregation")
    parser.add_argument("--storage-mode", choices=("copy", "reference"), default="copy")
    args = parser.parse_args()
    try:
        if args.command == "accept":
            require(args.run and args.output, "accept requires --run and --output")
            print(json.dumps(accept(args.run[0], args.output, additional_runs=args.run[1:], campaign_path=args.campaign,
                                    storage_mode=args.storage_mode),
                             ensure_ascii=False, sort_keys=True))
        else:
            require(args.archive, "verify requires --archive")
            print(json.dumps(verify(args.archive), ensure_ascii=False, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"E06 acceptance error: {error}\n")
