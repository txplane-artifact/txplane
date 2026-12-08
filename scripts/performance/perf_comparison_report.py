"""Offline reporting extension installed beside canonical compare_versions.py.

No builds, measurements, plotting, or replacement for the full comparison audit.
Reads hash-bound evidence; publishes a new, resumable report directory. A visual
review is a separate explicit action after opening both actual PNG files.
"""
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import tempfile
import time

BACKENDS = ("software-mmu", "host-mmu")
ROLES = ("before", "after")
# Reviewed frozen schedule, identified by the *measured* source digest, not HEAD.
# Unknown schedules still report verified totals/classes; never guess weights.
GAS_SCHEDULES = {
    "075c7c735821244609d6701dc25a4e7846ba7a9acbeb2a6199b4f596629f778c": (1, 2, 3),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def checked(path, expected):
    data = Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, f"Evidence changed: {path}")
    return json.loads(data)


def close(a, b):
    return (type(a) in (int, float) and type(b) in (int, float)
            and math.isfinite(a) and math.isfinite(b) and math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-9))


def verify_charts(comparison, input_hash, chart_path):
    """Independent check of full coverage, samples, arithmetic, text and images."""
    charts = read(chart_path)
    require(charts.get("status") == "PASS" and charts["input_sha256"] == input_hash, "Chart input/status mismatch")
    require({p["backend"] for p in charts["plots"]} == set(BACKENDS)
            and len(charts["plots"]) == len(BACKENDS), "Missing/duplicate backend chart")
    count = 0
    for plot in charts["plots"]:
        rows = {r["id"]: r for r in comparison["cases"] if r["backend"] == plot["backend"]}
        require(len(rows) == comparison["panel_count"] == plot["cases"], "Incomplete chart panel")
        expected = {(r["id"], r[k], role) for r in rows.values()
                    for k in ("primary_cold", "primary_warm", "primary_tps") for role in ROLES}
        require(plot["layout_checks"] == "PASS" and plot["numeric_labels"] == len(expected)
                and plot["whiskers"] == len(expected), "Missing labels/whiskers/layout check")
        seen = set()
        for label in plot["labels"]:
            key = label["case"], label["metric"], label["arm"]
            require(key in expected and key not in seen, "Unexpected/duplicate label")
            seen.add(key)
            row, metric, role = rows[key[0]], key[1], key[2]
            value = row["metrics"][metric]
            samples = [s[metric] for s in row["per_repeat"][role]]
            require(len(samples) == comparison["repetitions"] == 3
                    and all(type(v) in (int, float) and math.isfinite(v) for v in samples), "Invalid samples")
            require(close(label["median"], statistics.median(samples)) and close(label["median"], value[role])
                    and close(label["minimum"], min(samples)) and close(label["maximum"], max(samples)), "Chart sample mismatch")
            percent = (value["after"] / value["before"] - 1) * 100 if value["before"] else None
            require(value["change_percent"] is None if percent is None else close(value["change_percent"], percent),
                    "Incorrect change percentage")
            digits = 2 if metric == row["primary_tps"] else 3
            text = f"{value[role]:.{digits}f}"
            if role == "after":
                text += f"  ({percent:+.2f}%)" if percent is not None else "  (n/a)"
            require(label["label"] == text, "Chart label text mismatch")
            count += 1
        require(seen == expected, "Missing chart labels")
    outputs = charts["outputs"]
    require(set(outputs) == {b + "-comparison." + ext for b in BACKENDS for ext in ("png", "svg")}, "Missing chart formats")
    for name, digest in outputs.items():
        require(sha(Path(chart_path).parent / name) == digest, "Rendered chart changed: " + name)
    return {"status": "NUMERIC_LAYOUT_PASS_PENDING_VISUAL_REVIEW", "numeric_labels_checked": count,
            "input_sha256": input_hash, "outputs": outputs, "manifest_sha256": sha(chart_path),
            "both_pngs_visually_inspected": False}


def measured_costs(comparison):
    result, audits, resolvers, schedules = [], {}, {}, {}
    for role in ROLES:
        provenance = comparison["measurement_provenance"][role]
        audit = checked(provenance["audit_path"], provenance["audit_sha256"])
        require(audit["status"] == "PASS" and audit["commit"] == comparison[role + "_commit"], "Audit identity/status mismatch")
        require(comparison["artifact_audits"][role]["sha256"] == provenance["audit_sha256"], "Audit binding mismatch")
        audits[role] = audit
        if provenance.get("sealed_baseline"):
            from seal_baseline import SealedBaseline
            sealed = SealedBaseline(Path(provenance["sealed_baseline"]), sha)
            require(sealed.completion_sha256 == provenance["sealed_baseline_sha256"], "Sealed baseline changed")
            resolvers[role] = sealed.resolve  # No fallback to mutable original paths.
        else:
            resolvers[role] = Path
        hashes = {v for k, v in audit["checked_artifacts"].items() if k.endswith("/vm/riscv32_vm/src/core/gas.rs")}
        for inventory in audit.get("source", {}).get("inventories", []):
            if inventory.get("kind") == "chain-timing":
                inputs = checked(resolvers[role](inventory["path"]), inventory["sha256"])
                digest = inputs["files"].get("vm/riscv32_vm/src/core/gas.rs")
                if digest:
                    hashes.add(digest)
        require(len(hashes) <= 1, "Ambiguous Gas schedule evidence")
        digest = next(iter(hashes), None)
        schedules[role] = {"sha256": digest, "weights": GAS_SCHEDULES.get(digest),
                           "status": "SUPPORTED" if digest in GAS_SCHEDULES else "UNSUPPORTED_TOTALS_ONLY"}
    calls = comparison["sampling"]["warm_calls"]
    require(calls and len(calls) == len(set(calls)) and min(calls) > 0, "Invalid warm sampling")
    for row in comparison["cases"]:
        record = {"id": row["id"], "backend": row["backend"], "roles": {}}
        for role in ROLES:
            provenance = comparison["measurement_provenance"][role]
            original = Path(provenance["original_result_directory"]) / row["backend"] / "raw" / row["id"] / "diagnostic/sequence.json"
            relative = str(original.relative_to(provenance["original_archive"]))
            digest = audits[role]["evidence_sha256"][relative]
            # SealedBaseline freezes external source/artifact dependencies;
            # its contract deliberately keeps raw results in their original
            # archive. Read that audited raw path directly, never use a mutable
            # source/cache fallback for a sealed external dependency.
            actual = original
            seq = checked(actual, digest)
            measured = [tx for tx in seq["transactions"] if tx["role"] == "measure"]
            require(len(measured) == comparison["sampling"]["calls_per_sequence"], "Unexpected diagnostic sampling")
            values = []
            for call in calls:
                receipt = measured[call - 1]["receipt"]
                value = {"instructions": receipt["native_instructions"], "gas": receipt["gas_consumed"],
                         "copied_bytes": receipt["copied_bytes"],
                         **{k: len(receipt[k + "_objects"]) for k in ("created", "changed", "deleted")}}
                obs = receipt.get("workload_observation") or {}
                mix = obs.get("instruction_mix")
                if mix:
                    classes = mix["classes"]
                    require(all(type(v) is int and v >= 0 for v in classes.values())
                            and sum(classes.values()) == value["instructions"], "Instruction class total mismatch")
                    value.update(kernel=mix["kernel_steps"], user=sum(mix["user_steps_by_view"].values()), classes=classes)
                    require(value["kernel"] + value["user"] == value["instructions"], "Kernel/USER total mismatch")
                    weights = schedules[role]["weights"]
                    if weights:
                        instruction, memory, multiply = weights
                        cost = (instruction * value["instructions"] + memory * (classes.get("load", 0) + classes.get("store", 0))
                                + multiply * (classes.get("multiply", 0) + classes.get("divide-remainder", 0)))
                        require(cost <= value["gas"], "Instruction Gas exceeds total")
                        value.update(instruction_gas=cost, other_gas=value["gas"] - cost)
                work = obs.get("host_work") or {}
                if work:
                    value.update(memory_hcalls=sum(h["calls"] for h in work["hcall_handlers"] if h["id"] >> 24 == 0x81),
                                 memory_batches=work.get("memory_batches_committed"), memory_ops=work.get("memory_ops"))
                values.append(value)
            means = {k: statistics.mean(v[k] for v in values) for k in values[0]
                     if all(type(v.get(k)) in (int, float) for v in values)}
            for key, metric in (("instructions", "warm_instructions"), ("gas", "warm_gas")):
                require(close(means[key], row["metrics"][metric][role]), "Diagnostic/formal accounting differs")
                require(all(close(means[key], s[metric]) for s in row["per_repeat"][role]), "Repeat accounting differs")
            record["roles"][role] = {"path": str(actual), "original_path": str(original), "sha256": digest,
                                      "warm_calls": values, "means": means,
                                      "instruction_mix_available": all("classes" in v for v in values)}
            if record["roles"][role]["instruction_mix_available"]:
                classes = set().union(*(v["classes"] for v in values))
                record["roles"][role]["class_means"] = {
                    k: statistics.mean(v["classes"].get(k, 0) for v in values) for k in sorted(classes)}
        a, b = (record["roles"][r]["means"] for r in ROLES)
        record["deltas"] = {k: b[k] - a[k] for k in sorted(a.keys() & b.keys())}
        if all(record["roles"][role]["instruction_mix_available"] for role in ROLES):
            a, b = (record["roles"][role]["class_means"] for role in ROLES)
            record["class_deltas"] = {k: b.get(k, 0) - a.get(k, 0) for k in sorted(a.keys() | b.keys())}
        result.append(record)
    # A discrepancy is evidence to investigate, never silently averaged away.
    indexed = {(r["backend"], r["id"]): r for r in result}
    for row in result:
        if row["backend"] != BACKENDS[0]:
            continue
        other = indexed[(BACKENDS[1], row["id"])]
        for role in ROLES:
            for key in ("instructions", "gas", "kernel", "user", "copied_bytes", "created", "changed", "deleted"):
                require(row["roles"][role]["means"].get(key) == other["roles"][role]["means"].get(key), "Backend cost discrepancy")
    return {"gas_schedules": schedules, "cases": result,
            "scope": "Separate diagnostics; formal accounting cross-checked. Diagnostic time is never TPS."}


def document(comparison, costs, chart, comparison_path):
    lines = ["### TPS comparison", "",
             f"Data: [{comparison_path.name}]({comparison_path}). Status: {chart['status']}.",
             f"CPU: {comparison['cpus_by_role']}; {comparison['panel_count']} scenarios × 3 repeats per backend. Release timings exclude instrumentation. Diagnostics run separately.",
             "Coin uses full transaction windows. Other scenarios use service windows. Ranges show the minimum and maximum across all three repeats.",
             "The versions were measured at different times. All warm regressions and cold latency increases are listed below.", ""]
    for role in ROLES:
        version = comparison["versions"][role]
        lines.append(f"- {role}: `{comparison[role + '_commit']}`; source state `{version.get('source_state', 'unknown')}`; "
                     f"source digest `{version.get('source_identity')}`; dirty digest `{version.get('dirty_identity')}`; "
                     f"historical measurements reused: `{comparison['measurement_provenance'][role]['historical_data_reused']}`.")
    lines += ["", "Recorded phase durations in seconds. Historical durations are excluded from current offline processing time.", "",
              "| Role / backend | Preparation in this invocation | Measurement interval | Timed processes within interval |", "|---|---:|---:|---:|"]
    for role in ROLES:
        for backend, durations in comparison["measurement_provenance"][role].get("backend_durations", {}).items():
            values = [f"{durations[k]:.3f}" if durations.get(k) is not None else "not recorded" for k in
                      ("build_seconds", "measurement_seconds", "timed_processes_seconds")]
            lines.append("| " + role + " / " + backend + " | " + " | ".join(values) + " |")
    lines += ["", "Timed process duration includes startup and parsing. The measurement interval includes diagnostics. These intervals overlap.",
              "Cached build_seconds records the original build duration. A cache hit does not incur that build again."]
    lines += ["", "| Backend | Median per-scenario change | Increased / decreased / unchanged |", "|---|---:|---:|"]
    for backend in BACKENDS:
        changes = [r["metrics"][r["primary_tps"]]["change_percent"] for r in comparison["cases"] if r["backend"] == backend]
        lines.append(f"| {backend} | {statistics.median(changes):+.2f}% | {sum(v>0 for v in changes)} / {sum(v<0 for v in changes)} / {sum(v==0 for v in changes)} |")
    lines += ["", "| Backend / scenario | Before TPS | After TPS | TPS change | Cold latency change | Instruction delta | Gas delta |", "|---|---:|---:|---:|---:|---:|---:|"]
    indexed = {(r["backend"], r["id"]): r for r in costs["cases"]}
    for row in comparison["cases"]:
        tps, cold = (row["metrics"][row[k]] for k in ("primary_tps", "primary_cold"))
        if tps["change_percent"] < 0 or cold["change_percent"] > 0:
            delta = indexed[(row["backend"], row["id"])]["deltas"]
            lines.append(f"| {row['backend']} / {row['id']} | {tps['before']:.2f} | {tps['after']:.2f} | {tps['change_percent']:+.2f}% | {cold['change_percent']:+.2f}% | {delta['instructions']:+g} | {delta['gas']:+g} |")
    missing = sorted({r["id"] for r in costs["cases"] if not all(r["roles"][role]["instruction_mix_available"] for role in ROLES)})
    lines += ["", "Cost changes (after − before), checked for agreement across backends:", "",
              "| Scenario | Total instructions | Kernel | USER | Gas | Instruction gas | Other gas | Bytes copied |",
              "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for row in costs["cases"]:
        if row["backend"] == BACKENDS[0]:
            delta = row["deltas"]
            values = [f"{delta[k]:+g}" if k in delta else "unavailable" for k in
                      ("instructions", "kernel", "user", "gas", "instruction_gas", "other_gas", "copied_bytes")]
            lines.append("| " + row["id"] + " | " + " | ".join(values) + " |")
    lines += ["", f"Verified {chart['numeric_labels_checked']} numeric chart labels and the PNG/SVG digests.",
              f"Scenarios without classified instructions: {', '.join(missing) or 'none'}. Only total instructions and gas were checked for these scenarios.",
              f"Measured gas schedule support: { {role: value['status'] for role, value in costs['gas_schedules'].items()} }. Unknown schedules are not assigned weights from the current HEAD.",
              "See report.json for complete costs, raw sample references and durations. Regressions require further investigation.",
              "This offline check uses the recorded measurements. It runs no new builds, TPS benchmarks or T1–T10 tests.", ""]
    return "\n".join(lines)


def report(comparison_path, output, *, chart_path=None, preparation_timing=None):
    started = time.perf_counter()
    comparison_path, output = Path(comparison_path).resolve(), Path(output).resolve()
    chart_path = Path(chart_path or comparison_path.with_name("chart-labels-manifest.json"))
    digest = sha(comparison_path)
    comparison = checked(comparison_path, digest)
    require(comparison["status"] == "VALIDATED" and comparison["repetitions"] == 3, "Comparison is not validated")
    keys = {(r["backend"], r["id"]) for r in comparison["cases"]}
    require(len(keys) == len(comparison["cases"]) == 2 * comparison["panel_count"]
            and all(r["status"] == "VALIDATED" for r in comparison["cases"]), "Incomplete/duplicate comparison cases")
    chart = verify_charts(comparison, digest, chart_path)
    chart_seconds = time.perf_counter() - started
    costs = measured_costs(comparison)
    cost_seconds = time.perf_counter() - started - chart_seconds
    phases = {role: comparison["measurement_provenance"][role] for role in ROLES}
    preparation = None
    if preparation_timing:
        preparation = read(preparation_timing)
        begin, end = (datetime.fromisoformat(preparation[k]) for k in ("started_at", "finished_at"))
        require(begin.tzinfo is not None and end.tzinfo is not None and end >= begin, "Invalid preparation interval")
        preparation = {**preparation, "seconds": (end - begin).total_seconds(), "path": str(preparation_timing),
                       "sha256": sha(preparation_timing), "scope": "External preparation; do not add nested backend durations twice"}
    result = {"schema": "txplane.performance-report.v1", "status": chart["status"],
              "comparison": str(comparison_path), "comparison_sha256": digest, "chart_manifest": str(chart_path.resolve()),
              "chart_review": chart, "costs": costs, "durations_by_role": phases, "preparation": preparation,
              "timing_note": "Build and diagnostic durations may nest; producer build_seconds on cache hits is historical, not new work.",
              "performance_admission": False, "new_builds": 0, "new_workload_executions": 0,
              "processing": {"chart_seconds": chart_seconds, "cost_seconds": cost_seconds}, "tool_sha256": sha(__file__)}
    text = document(comparison, costs, chart, comparison_path)
    if preparation:
        text += f"\nSeparate preparation interval: {preparation['seconds']:.3f} seconds. Source: `{preparation['path']}`. It may overlap internal component timings.\n"
    require(sha(comparison_path) == digest, "Comparison changed during reporting")
    require(not output.exists(), "Report output already exists; use --reviewed-plots to resume review or choose a new report directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".report-partial-", dir=output.parent))
    try:
        write(stage / "report.json", result)
        (stage / "documentation.md").write_text(text)
        write(stage / "completion.json", {"status": result["status"], "comparison_sha256": digest,
              "artifact_sha256": {n: sha(stage / n) for n in ("report.json", "documentation.md")}})
        os.rename(stage, output)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return {"status": result["status"], "output": str(output), "cases": len(costs["cases"]),
            "numeric_labels_checked": chart["numeric_labels_checked"], "seconds": time.perf_counter() - started}


def review_and_fill(output, reviewer, documents=()):
    """Explicit human/agent attestation; verify the exact reviewed chart bytes again."""
    output = Path(output)
    require(reviewer and reviewer.strip(), "A reviewer identity is required")
    completion = read(output / "completion.json")
    for name in ("report.json", "documentation.md"):
        require(sha(output / name) == completion["artifact_sha256"][name], "Report changed before review")
    result = read(output / "report.json")
    comparison = checked(result["comparison"], result["comparison_sha256"])
    chart = verify_charts(comparison, result["comparison_sha256"], Path(result["chart_manifest"]))
    require(chart == result["chart_review"], "Charts changed since report; regenerate before review")
    record = {"status": "VISUALLY_REVIEWED", "reviewer": reviewer, "reviewed_at": datetime.now(timezone.utc).isoformat(),
              "completion_sha256": sha(output / "completion.json"), "outputs": chart["outputs"], "performance_admission": False}
    review = output / "visual-review.json"
    if review.exists():
        old = read(review)
        require(old["completion_sha256"] == record["completion_sha256"] and old["outputs"] == record["outputs"], "Review binding changed")
    else:
        with review.open("x") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    text = (output / "documentation.md").read_text().replace("NUMERIC_LAYOUT_PASS_PENDING_VISUAL_REVIEW", "VISUALLY_REVIEWED")
    marker = "<!-- txplane-perf-report:" + result["comparison_sha256"] + " -->"
    block = marker + "\n" + text + f"\nVisual review evidence: [{review.name}]({review.resolve()}).\n<!-- /txplane-perf-report -->\n"
    for path in map(Path, documents):
        require(path.suffix == ".md" and path.is_file() and not path.is_symlink(), "Expected existing Markdown document")
        # Append under a cooperative file lock; never overwrite concurrent notes.
        import fcntl
        with path.open("a+") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            stream.seek(0)
            old = stream.read()
            if marker in old:
                require(block in old, "An existing document block differs; review it manually")
            else:
                stream.write("\n" + block)
                stream.flush()
                os.fsync(stream.fileno())
    return {"status": "VISUALLY_REVIEWED", "documents": [str(p) for p in documents], "new_builds": 0, "new_workload_executions": 0}
