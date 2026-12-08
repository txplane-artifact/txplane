#!/usr/bin/env python3
"""Copy sealed periodic evidence and verify it without dereferencing old paths.

This is offline evidence reproduction, not a byte-identical rebuild promise.
Large external build inputs remain explicitly listed in external-inputs.json.
No execution, clock sampling or private performance lock is allowed here.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import json
import csv
import io

# An exported coordinator is separate from the immutable suite validator set.
# Putting it into that set would invalidate recorded-build tool hashes.
_frozen = Path(__file__).resolve().parent.parent/"experiments/support/runner"
if _frozen.is_dir():
    sys.path.insert(0, str(_frozen))

from long_run import file_sha
from t6_scan import inside, read, require, write_new


def files(root):
    result = {}
    for p in sorted(root.rglob("*")):
        require(not p.is_symlink(), "archive rejects symlinks")
        if p.is_file() and p != root/"archive-seal.json":
            result[str(p.relative_to(root))] = file_sha(p)
    return result


def export(suite, output):
    require(not output.exists() and not output.is_symlink(), "new archive directory required")
    result, plan = read(suite/"result.json"), read(suite/"suite.json")
    require(result["status"] == "MEASUREMENTS_VALIDATED" and plan["tier"] == "periodic", "complete periodic suite required")
    sources = {"suite": suite}
    sources.update({"jobs/"+job["id"]: Path(job["run"]) for job in plan["jobs"]})
    matrix_sources = {}
    for kind, arms in plan.get("matrix_runs", {}).items():
        for mode, path in arms.items():
            name = next((k for k, p in sources.items() if p == Path(path)), f"matrix/{kind}/{mode}")
            sources[name] = Path(path)
            matrix_sources[kind+":"+mode] = name
    gate_sources = {}
    if plan.get("baseline"):
        require(file_sha(Path(plan["baseline"])) == plan["baseline_sha256"], "baseline changed before export")
        baseline = read(Path(plan["baseline"]))
        for kind, item in baseline["batches"].items():
            for role, source in item["sources"].items():
                name = "baseline/" + kind + "/" + role
                # Baseline and A/A may share a source; preserve one copy.
                existing = next((k for k, p in sources.items() if p == Path(source["path"])), None)
                gate_sources[kind+":"+role] = existing or name
                if existing is None: sources[name] = Path(source["path"])
        for kind, path in plan["candidate_runs"].items():
            if kind != "application": sources["candidates/"+kind] = Path(path)
    if plan["noise_policy"]:
        noise = read(Path(plan["noise_policy"]))
        sources.update({"calibration/"+arm: Path(noise[arm]) for arm in ("left", "right")})
    history = read(suite/"phase4-report/history-input.json")
    records = []
    for index, record in enumerate(history["records"]):
        if "missing_reason" in record:
            records.append(record)
            continue
        base = f"history/{index:04}"
        sources[base+"/plan"] = Path(record["plan"])
        sources[base+"/run"] = Path(record["run"])
        records.append({"id": record["id"], "plan": base+"/plan", "run": base+"/run"})
    require(all(not output.is_relative_to(p.resolve()) and not p.resolve().is_relative_to(output) for p in sources.values()),
            "archive must be outside all inputs")
    output.mkdir(parents=True)
    for name, source in sources.items():
        require(not source.is_symlink() and not any(p.is_symlink() for p in source.rglob("*")), "source symlink")
        shutil.copytree(source, output/name)
    if plan["noise_policy"]:
        shutil.copy2(plan["noise_policy"], output/"noise-policy.json")
    if plan.get("baseline"):
        shutil.copy2(plan["baseline"], output/"regression-baseline.json")
    # Source-layout bootstrap keeps archived modules importable outside any
    # checkout, while performance_host.exclusive still rejects execution.
    shutil.copytree(suite/"tools", output/"tools/experiments/support/runner")
    # Upgrade the archive coordinator, not historical scientific validators.
    for name in ("delivery_archive.py", "process_budget.py"):
        (output/"tools/coordinator").mkdir(exist_ok=True)
        shutil.copy2(Path(__file__).with_name(name), output/"tools/coordinator"/name)
    for row in records:
        if "missing_reason" not in row:
            # Outside the sealed plan: check_plan must see exactly its files.
            destination = output/Path(row["plan"]).parent/"offline/experiments/support/runner"
            shutil.copytree(output/row["plan"]/"tools", destination)
    write_new(output/"archive.json", {"schema": "txplane.periodic.archive.v1", "history": records, "gate_sources": gate_sources,
        "matrix_sources": matrix_sources,
        "original_sources": {name: str(path) for name, path in sources.items()},
        "scope": __doc__, "business_status": result["business_status"],
        "performance_admission": result["performance_admission"]})
    write_new(output/"archive-seal.json", files(output))


def compare_report(recorded, rebuilt):
    """Compare semantics and the displayed timeline, not merely two seals."""
    require(read(recorded/"report.json") == read(rebuilt/"report.json"),
            "relocated residency statistics differ from raw: " + recorded.name)
    require((recorded/"timeline.tsv").read_bytes() == (rebuilt/"timeline.tsv").read_bytes(),
            "relocated residency timeline differs from raw: " + recorded.name)


def recompute_residency(root, manifest):
    """Rebuild G8's inputs using each immutable plan's own offline validator.

    All output is temporary. Original absolute paths are provenance only.
    Plan seals bind cases across historical ID naming schemes; ambiguity fails.
    """
    from process_budget import run as supervised
    campaign = read(root/"suite/phase4-report/campaign.json")
    records = {r["id"]: r for r in manifest["history"]}
    require(len(records) == len(manifest["history"]), "duplicate archived history ID")
    by_plan = {}
    for record in records.values():
        if "missing_reason" not in record:
            digest = file_sha(inside(root, record["plan"])/"checksums.json")
            by_plan.setdefault(digest, []).append(record)
    cases = [c for c in campaign["cases"] if c["kind"] == "activation"]
    require(cases and len({c["id"] for c in cases}) == len(cases), "missing/duplicate residency cases")
    with tempfile.TemporaryDirectory(prefix="txplane-residency-replay-") as temp:
        for index, case in enumerate(cases):
            matches = by_plan.get(case["plan_sha256"], [])
            require(matches, "missing raw residency source or plan identity differs")
            require(len(matches) == 1, "ambiguous archived residency plan identity")
            record = matches[0]
            plan, run = inside(root, record["plan"]), inside(root, record["run"])
            require(file_sha(plan/"checksums.json") == case["plan_sha256"], "residency plan identity differs")
            tool = plan.parent/"offline/experiments/support/runner/residency_report.py"
            output = Path(temp)/str(index)
            code, _, outcome = supervised([sys.executable, "-B", str(tool), "--plan", str(plan),
                "--run", str(run), "--output", str(output)], timeout=1800, cwd=root,
                stdout=subprocess.DEVNULL)
            require(code == 0 and outcome == "finished", "residency report replay failed or timed out")
            compare_report(inside(root/"suite/phase4-report", case["id"]), output)


def compare_delivery(directory, app, t6, g8, arrival, g7_current, g8_current):
    """Reproduce chart data and renderings with the suite's frozen generators."""
    from phase5_delivery import g7_data, g7_svg, g8_svg
    g7 = {"rows": g7_data(t6), "source_identity": t6["source_identity"], "raw_seal": t6["raw_seal"]}
    g8 = dict(g8, scope=("current-build" if g8_current else "historical") +
              " same workload bench followup; chain domain-template budgets")
    for name, value in (("g7.json", g7), ("g8.json", g8), ("application-perf.json", app), ("arrival.json", arrival)):
        require(read(directory/name) == value, "delivery report differs from raw: " + name)
    for name, value in (("g7.svg", g7_svg(g7["rows"], g7_current)), ("g8.svg", g8_svg(g8["rows"], g8_current))):
        require((directory/name).read_bytes() == value.encode("utf-8"), "delivery rendering differs: " + name)
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, ["case", "repetition", "planned", "completed", "uncompleted",
        "offered_rate", "completed_tps", "drain_overrun_ns"], delimiter="\t", extrasaction="ignore")
    writer.writeheader(); writer.writerows(arrival["results"])
    require((directory/"arrival.tsv").read_bytes() == text.getvalue().encode("utf-8"), "delivery arrival table differs")
    index = read(directory/"index.json")
    import phase5_delivery
    backend_version = getattr(phase5_delivery, "BACKEND_COVERAGE_VERSION", None)
    if backend_version is not None:
        from coverage_index import backend_rows, OPTIMIZATION_PENDING
        require(index.get("backend_coverage_version") == backend_version
                and index.get("backends") == {"application": backend_rows(app.get("memory_backends", [])),
                                     "t6": backend_rows(t6.get("memory_backends", []))}
                and index.get("optimization_admission") == OPTIMIZATION_PENDING,
                "delivery backend coverage differs from raw")
    require(index["coverage"]["G7"] == ("CURRENT_BUILD_MEASURED_GRID" if g7_current else "HISTORICAL_MEASURED_GRID")
            and index["coverage"]["G8"] == ("CURRENT_BUILD_MEASURED_RESOURCE_TRADEOFF" if g8_current else "HISTORICAL_MEASURED_RESOURCE_TRADEOFF"),
            "delivery build coverage differs")
    return g7, g8


def verify(root):
    manifest = read(root/"archive.json")
    require(manifest["schema"] == "txplane.periodic.archive.v1", "archive schema")
    seal = read(root/"archive-seal.json")
    require(seal == files(root), "archive missing/extra/changed bytes")
    from phase5_delivery import chart_from_raw, validate_application, g7_data, g8_data, sealed
    app = chart_from_raw(root/"jobs/application")
    validate_application(*app)
    # Previously only application/T6 were visited. Revisit EVERY raw workload
    # with the corresponding suite's frozen implementation after relocation.
    from workload_protocol import validate_sequence, check_business
    from stage_experiment import collect
    for job in read(root/"suite/suite.json")["jobs"]:
        path = root/"jobs"/job["id"]
        if read(path/"run.json").get("schema") in ("txplane.stage-run.v1", "txplane.stage-run.v2"):
            collect(path)
        elif job["id"] in ("normal", "sensitive"):
            _, measurements, plan = chart_from_raw(path)
            cells = {c["id"]: c for c in plan["cells"]}
            build = read(path/"config/build/build.json")
            artifact_manifest = read(path/"config/build/handoff/manifest.json")
            for raw in sorted(path.glob("raw/*/sequence.json")):
                value = read(raw)
                validate_sequence(value, read(raw.parent/"request.json"), build["driver_sha256"])
                if value["diagnostic"]:
                    require(not check_business(plan, cells[value["cell_id"]], value, artifact_manifest), "unclosed relocated workload evidence")
    if manifest.get("matrix_sources"):
        # Full matrix report also verifies pre-candidate A/A chronology and
        # exact coverage; use a fresh temporary output, never alter the archive.
        from stage_matrix import report as matrix_report
        with tempfile.TemporaryDirectory(prefix="txplane-matrix-relocation-") as temporary:
            paths = [inside(root, p) for p in manifest["matrix_sources"].values()]
            evaluated = matrix_report(root/"suite/matrix.json", paths, Path(temporary)/"report.json")
        require(evaluated == read(root/"suite/matrix-admission.json"), "relocated full matrix admission differs")
    if (root/"noise-policy.json").exists():
        from application_admission import load, evaluate
        original = read(root/"suite/application-admission.json")
        evaluated = evaluate(read(root/"noise-policy.json"), load(root/"calibration/left"), load(root/"calibration/right"),
                             load(root/"jobs/application"), file_sha(root/"noise-policy.json"), original["candidate"])
        require(evaluated == original, "relocated performance admission differs")
    if (root/"regression-baseline.json").exists():
        from regression_gate import snapshot, evaluate as evaluate_version
        baseline = read(root/"regression-baseline.json")
        cache = {}
        for kind, item in baseline["batches"].items():
            for role, source in item["sources"].items():
                path = inside(root, manifest["gate_sources"][kind+":"+role])
                if path not in cache: cache[path] = snapshot(path)
                require(cache[path] == source["snapshot"], "relocated historical raw differs")
        candidates = {kind: snapshot(root/("jobs/application" if kind == "application" else "candidates/"+kind))
                      for kind in baseline["batches"]}
        original = read(root/"suite/version-resource-admission.json")
        evaluated = evaluate_version(baseline, candidates)
        evaluated.update(baseline_sha256=file_sha(root/"regression-baseline.json"),
                         candidate_seals={kind: c["seal"] for kind,c in candidates.items()})
        require(evaluated == original, "relocated version/resource admission differs")
    recompute_residency(root, manifest)
    t6 = chart_from_raw(root/"jobs/t6")[0]
    g7 = g7_data(t6)
    g8 = g8_data(root/"suite/phase4-report")
    from arrival_experiment import report
    arrivals = {}
    for prefix in ("arrival", "market-arrival"):
        require((root/"suite"/(prefix+"-run/report.json")).is_file(), "missing archived arrival report")
        arrivals[prefix] = report(root/"suite"/(prefix+"-plan"), root/"suite"/(prefix+"-run"))
    sealed(root/"suite/delivery")
    from continuous_suite import build_identity
    identity = build_identity(read(root/"jobs/application/config/build/build.json"))
    g7_current = build_identity(read(root/"jobs/t6/config/build/build.json")) == identity
    g8_current = read(root/"suite/phase4-report/campaign.json").get("build_identity") == identity
    compare_delivery(root/"suite/delivery", app[0], t6, g8, arrivals["arrival"], g7_current, g8_current)
    sealed(root/"suite/activation-replay")
    if (root/"suite/authorization-run").exists():
        from authorization_workloads import check_seal, report as authorization_report
        authorization = root/"suite/authorization-run"
        check_seal(authorization)
        require(authorization_report(root/"suite/authorization-plan", authorization) == read(authorization/"report.json"),
                "relocated POLICY/governance evidence differs")
    if (root/"suite/market-observation-run").exists():
        from market_observation import report as market_report
        require(market_report(root/"suite/market-observation-plan", root/"suite/market-observation-run") ==
                read(root/"suite/market-observation-run/report.json"), "relocated market observations differ")
    for name in ("authorization", "market-observation"):
        campaign = root/"suite"/(name+"-campaign")
        if campaign.exists():
            from extension_admission import report as extension_report
            require(extension_report(campaign) == read(campaign/"admission.json"), "relocated extension admission differs")
    count = 0
    for row in manifest["history"]:
        if "missing_reason" in row:
            continue
        plan, run = inside(root, row["plan"]), inside(root, row["run"])
        tool = plan.parent/"offline/experiments/support/runner/long_run.py"
        from process_budget import run as supervised
        code, _, outcome = supervised([sys.executable, "-B", str(tool), "verify", "--plan", str(plan), "--output", str(run)],
                       timeout=1800, cwd=root, stdout=subprocess.DEVNULL)
        require(code == 0 and outcome == "finished", "historical verifier failed or timed out")
        count += 1
    require(seal == files(root), "offline verifier modified archive")
    return {"status": "OFFLINE_EVIDENCE_REPRODUCED", "history_runs": count, "g7_points": len(g7),
            "g8_points": len(g8["rows"]), "delivery_reports": "RECOMPUTED_AND_MATCHED",
            "scope": "raw business revalidation, residency statistics, G7/G8 JSON/SVG and arrival table; no transaction rerun or build"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("export", "verify"))
    parser.add_argument("--suite", type=Path)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "export": export(args.suite.resolve(), args.directory.resolve())
    else: print(json.dumps(verify(args.directory.resolve()), sort_keys=True))
