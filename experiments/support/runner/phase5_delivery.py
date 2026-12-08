#!/usr/bin/env python3
"""Offline G7/G8 and delivery index; historical evidence stays historical."""
import argparse
import csv
from html import escape
from pathlib import Path
import shutil
import statistics

from long_run import file_sha
from t6_scan import encoded, inside, read, require, sha, write_new
from workload_protocol import exact, comparable
from application_workloads import verify as application_verify
from performance_stats import analyze
from performance_plot import start

BACKEND_COVERAGE_VERSION = 1


def sealed(directory, filename="checksums.json", wrapped=False):
    value = read(directory/filename)
    files = value["files"] if wrapped else value
    for name, digest in files.items():
        require(file_sha(inside(directory, name)) == digest, "source checksum differs: "+name)
    return file_sha(directory/filename)


def chart_from_raw(run):
    seal = sealed(run, wrapped=True)
    measurements = read(run/"derived/measurements.json")
    verdict = read(run/"derived/verification.json")
    require(verdict["status"] == "MEASUREMENTS_VALIDATED" and verdict["raw_checksums_sha256"] == seal,
            "invalid source performance report")
    raw = {read(p)["sequence_id"]: read(p) for p in run.glob("raw/*/sequence.json")}
    require(len(raw) == len(measurements["sequences"]), "extra/missing raw sequences; do not select best attempts")
    for sequence in measurements["sequences"]:
        exact(raw[sequence["sequence_id"]], sequence, "derived sample differs from raw")
    plan = read(run/"config/build/handoff/plan.json")
    chart = analyze(plan, measurements, verdict, run_id=read(run/"run.json")["run_id"])
    chart["source_identity"] = read(run/"run.json")
    chart["raw_seal"] = seal
    return chart, measurements, plan


def g7_data(chart):
    require(chart["workload"] == "t6" and chart["coverage"]["missing_or_invalid_cells"] == 0, "complete T6 grid required")
    params = {c["id"]: c for c in chart["parameters"]}
    rows = []
    for value in chart["comparisons"]:
        if value["metric"] != "service_ns":
            continue
        c = params[value["cell_id"]]
        rows.append({**value, "calls": c["calls"], "bytes": c["object_bytes"], "variant": c["variant"]})
    require(len(rows) == len(params), "missing heatmap cells")
    return rows


def g7_svg(rows, current=False):
    out = start("G7 " + ("current-build" if current else "historical") + " T6: service reduction % vs matched D1; domain tradeoff, not equal isolation", 1150, 640)
    variants = sorted({r["variant"] for r in rows})
    xs, ys = sorted({r["calls"] for r in rows}), sorted({r["bytes"] for r in rows})
    bound = max([1]+[abs(r["improvement_percent"]) for r in rows if r["improvement_percent"] is not None])
    for v, variant in enumerate(variants):
        left = 20+v*280
        out.append(f'<text x="{left}" y="65">{escape(variant)}</text>')
        for i, y in enumerate(ys):
            for j, x in enumerate(xs):
                points = [r for r in rows if (r["variant"], r["calls"], r["bytes"]) == (variant, x, y)]
                require(len(points) <= 1, "duplicate heatmap cell")
                point = points[0] if points else None
                n = point["improvement_percent"] if point else None
                tint = int(255-160*abs(n)/bound) if n is not None else 230
                fill = f"rgb({tint},255,{tint})" if n is not None and n >= 0 else f"rgb(255,{tint},{tint})" if n is not None else "#ddd"
                label = "N/A" if n is None else f"{n:.2f}%"
                reason = (point["missing_reason"] or "") if point else "unmeasured"
                out.append(f'<rect x="{left+j*120}" y="{100+i*110}" width="115" height="100" fill="{fill}"/>'
                           f'<text x="{left+j*120+5}" y="{140+i*110}">{label}<title>{escape(reason)}</title></text>'
                           f'<text x="{left+j*120+5}" y="{165+i*110}">calls={x}, bytes={y}</text>')
    out.append(f'<text x="20" y="540">Symmetric color range [-{bound:.2f}%, +{bound:.2f}%]; green positive, red negative, gray unavailable.</text>')
    out.append('<text x="20" y="570">Categorical measured grid; no interpolation. Every pair and absolute value retained in g7.json.</text>')
    return "\n".join(out+["</svg>"])


def g8_data(directory):
    seal = sealed(directory)
    campaign = read(directory/"campaign.json")
    rows = []
    for case in campaign["cases"]:
        if case["kind"] != "activation":
            continue
        report = read(directory/case["id"]/"report.json")
        require(report["status"] == "MEASUREMENTS_VALIDATED", "unvalidated cache evidence")
        groups = {k: v for k, v in report["groups"].items() if k.startswith("post-activation-followup:bench:")}
        require(groups and all(v["count"] > 0 for v in groups.values()), "missing equivalent followup")
        rows.append({"id": case["id"], "budget_entries": case["budget"], "repetition": case["repetition"],
            "sampled_peak_process_rss_kib": max(v["rss_max_kib"] for v in groups.values()),
            "service_ns": sum(v["service_ns"] for v in groups.values()) / sum(v["count"] for v in groups.values()),
            "transactions": sum(v["count"] for v in groups.values()), "groups": groups,
            "run_evidence": report["run_evidence"], "source_report_sha256": file_sha(directory/case["id"]/"report.json")})
    require(rows and all(sum(r["budget_entries"] == budget for r in rows) == campaign["repetitions"]
                         for budget in {r["budget_entries"] for r in rows}), "incomplete cache repeats")
    return {"source_seal": seal, "rows": rows, "scope": "historical same workload bench followup; chain domain-template budgets",
            "resource_scope": "sampled process RSS includes ledger/driver; NOT cache-exclusive bytes or unobserved true peak",
            "pending": campaign["pending"]}


def g8_svg(rows, current=False):
    out = start("G8 " + ("current-build" if current else "historical") + " cache budgets: sampled process RSS vs mean bench followup service", 1050, 540)
    xmax = max(r["sampled_peak_process_rss_kib"] for r in rows)*1.1
    ymax = max(r["service_ns"] for r in rows)*1.1
    out.append('<path d="M90 60 V440 H970" fill="none" stroke="black"/>')
    for i in range(6):
        out.append(f'<text x="{90+i*170}" y="462">{xmax*i/5/1024:.1f}</text>'
                   f'<text x="10" y="{440-i*74}">{ymax*i/5/1e6:.2f} ms</text>')
    for row in rows:
        x = 90+850*row["sampled_peak_process_rss_kib"]/xmax
        y = 440-370*row["service_ns"]/ymax
        color = "#1769aa" if row["budget_entries"] == 2 else "#b54025"
        out.append(f'<circle cx="{x:.3f}" cy="{y:.3f}" r="5" fill="{color}"><title>{escape(row["id"])}</title></circle>')
    out += ['<text x="90" y="493">X: sampled process RSS MiB; blue=2 entries, red=4. All independent runs, no frontier claim.</text>',
            '<text x="90" y="520">RSS includes ledger and driver. '+('Current-build measurements.' if current else 'Historical evidence, not this build.')+' See g8.json for exact data.</text>']
    return "\n".join(out+["</svg>"])


def validate_application(app_chart, app_raw, app_plan):
    require(app_chart["workload"] == "application" and app_plan["sampling"]["repetitions"] >= 7, "formal application perf required")
    diagnostics = {(s["cell_id"], s["seed"]): s for s in app_raw["sequences"] if s["diagnostic"]}
    for cell in app_plan["cells"]:
        for sample in [s for s in app_raw["sequences"] if s["cell_id"] == cell["id"]]:
            if sample["diagnostic"]:
                application_verify(cell, sample)
            else:
                exact(comparable(sample), comparable(diagnostics[(cell["id"], sample["seed"])]), "application measured business mismatch")


def extension_inputs(args, output):
    extensions, campaigns = {}, {}
    for name, prefix in (("authorization", "authorization"), ("market-observation", "market_observation")):
        plan, run = getattr(args, prefix+"_plan", None), getattr(args, prefix+"_run", None)
        campaign = getattr(args, prefix+"_campaign", None)
        require((plan is None) == (run is None), "extension needs both plan and run")
        require(campaign is None or plan is not None, "campaign requires matching plan/run")
        if plan is not None:
            plan, run = plan.resolve(), run.resolve()
            require(not any(output.is_relative_to(p) or p.is_relative_to(output) for p in (plan, run)),
                    "delivery cannot overlap extension evidence")
            extensions[name] = (plan, run)
            campaigns[name] = campaign
        if campaign is not None:
            require(not output.is_relative_to(campaign.resolve()) and not campaign.resolve().is_relative_to(output),
                    "delivery cannot overlap extension A/A or calibration evidence")
    return extensions, campaigns


def build(args):
    output = args.output.resolve()
    sources = [args.application.resolve(), args.t6.resolve(), args.phase4.resolve(), args.arrival_plan.resolve(), args.arrival_run.resolve()]
    require(not output.exists() and not args.output.is_symlink() and
            not any(output.is_relative_to(p) or p.is_relative_to(output) for p in sources), "new report outside evidence required")
    from coverage_index import load_extensions, extension_rows, pending, backend_rows, OPTIMIZATION_PENDING
    extensions, campaigns = extension_inputs(args, output)
    extension_reports = load_extensions(extensions, campaigns)
    app_chart, app_raw, app_plan = chart_from_raw(sources[0])
    validate_application(app_chart, app_raw, app_plan)
    t6, _, _ = chart_from_raw(sources[1])
    from arrival_experiment import report
    arrival = report(sources[3], sources[4])
    g7 = {"rows": g7_data(t6), "source_identity": t6["source_identity"], "raw_seal": t6["raw_seal"]}
    g8 = g8_data(sources[2])
    from continuous_suite import build_identity
    identity = build_identity(read(sources[0]/"config/build/build.json"))
    for plan, run in extensions.values():
        require(read(plan/"plan.json").get("build_identity") == identity,
                "extension and delivery build identities differ; do not relabel historical measurements")
    g7_current = build_identity(read(sources[1]/"config/build/build.json")) == identity
    g8_current = read(sources[2]/"campaign.json").get("build_identity") == identity
    g8["scope"] = ("current-build" if g8_current else "historical") + " same workload bench followup; chain domain-template budgets"
    output.mkdir(parents=True)
    for name, data in (("g7.json", g7), ("g8.json", g8), ("application-perf.json", app_chart), ("arrival.json", arrival)):
        write_new(output/name, data)
    (output/"g7.svg").write_text(g7_svg(g7["rows"], g7_current), encoding="utf-8")
    (output/"g8.svg").write_text(g8_svg(g8["rows"], g8_current), encoding="utf-8")
    with (output/"arrival.tsv").open("x") as f:
        fields = ["case", "repetition", "planned", "completed", "uncompleted", "offered_rate", "completed_tps", "drain_overrun_ns"]
        writer = csv.DictWriter(f, fields, delimiter="\t", extrasaction="ignore")
        writer.writeheader(); writer.writerows(arrival["results"])
    index = {"schema": "txplane.phase5.delivery.v1",
        "backend_coverage_version": BACKEND_COVERAGE_VERSION,
        "backends": {"application": backend_rows(app_chart.get("memory_backends", [])),
                     "t6": backend_rows(t6.get("memory_backends", []))},
        "optimization_admission": OPTIMIZATION_PENDING,
        "sources": [{"role": role, "path": str(p)} for role, p in zip(
            ("application-perf", "current-build-t6" if g7_current else "historical-t6",
             "current-build-phase4" if g8_current else "historical-phase4", "arrival-plan", "arrival-run"), sources)],
        "coverage": {"application": "PERF_EXECUTED_BUSINESS_VALIDATED", "open_arrival": "BOUNDED_SINGLE_WORKER_EXECUTED",
                     "G7": "CURRENT_BUILD_MEASURED_GRID" if g7_current else "HISTORICAL_MEASURED_GRID",
                     "G8": "CURRENT_BUILD_MEASURED_RESOURCE_TRADEOFF" if g8_current else "HISTORICAL_MEASURED_RESOURCE_TRADEOFF",
                     "tails": "NOT_ADMITTED", "performance_regression": "NO_PREDECLARED_APP_AA_BASELINE",
                     "multi_worker_network": "NOT_IMPLEMENTED", "periodic_full_suite": "NOT_ASSESSED_BY_THIS_REPORT"},
        "archive": "recorded source.tar.gz, driver, Kernel/BPA and tools remain in source run config/build and arrival plan/build",
        "extensions": extension_rows(extension_reports),
        "pending": ["calibrated application A/A regression admission", *pending(extension_reports), *g8["pending"]],
        "science_pass": False, "history_policy": "append-only; never relabel old builds or overwrite raw"}
    if args.noise_policy:
        from application_admission import admit
        admission = admit(args.noise_policy.resolve(), sources[0], output/"application-admission.json")
        index["coverage"]["performance_regression"] = admission["status"]
        index["pending"].remove("calibrated application A/A regression admission")
        index["sources"].append({"role": "frozen-application-noise-policy", "path": str(args.noise_policy.resolve()),
                                 "sha256": file_sha(args.noise_policy)})
    for name, (plan, run) in extensions.items():
        index["sources"].append({"role": name, "plan": str(plan), "path": str(run),
                                 "plan_seal": file_sha(plan/"checksums.json"), "run_seal": file_sha(run/"checksums.json")})
    write_new(output/"index.json", index)
    links = ''.join(f'<li>{escape(s["role"])}: {escape(s["path"])}</li>' for s in index["sources"])
    (output/"index.html").write_text('<!doctype html><meta charset="utf-8"><h1>OPT-004 phase 5</h1>'
        '<p>Engineering evidence, not blanket performance acceptance. G7/G8 build identity is checked independently; see coverage. '
        'Full periodic completion belongs to the parent suite result, not this chart report.</p>'
        '<p><a href="index.json">Coverage/archive index</a> · <a href="application-perf.json">Application</a> · '
        '<a href="arrival.tsv">All arrivals/losses</a></p><ul>'+links+'</ul>'
        '<img src="g7.svg"><img src="g8.svg">', encoding="utf-8")
    shutil.copy2(__file__, output/"generator.py")
    write_new(output/"checksums.json", {str(p.relative_to(output)): file_sha(p) for p in sorted(output.iterdir()) if p.is_file()})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("application", "t6", "phase4", "arrival-plan", "arrival-run", "output"):
        p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--noise-policy", type=Path)
    for prefix in ("authorization", "market-observation"):
        for suffix in ("plan", "run", "campaign"):
            p.add_argument("--"+prefix+"-"+suffix, type=Path)
    build(p.parse_args())
