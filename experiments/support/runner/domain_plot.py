"""Reproducible E03 tables and Matplotlib SVGs from verified aggregate statistics.

No re-aggregation, outlier removal, or inference from unqualified tail estimates.
Install experiments/requirements.txt in the experiment's local Python environment.
"""
from collections import defaultdict
import csv
import hashlib
import io
from importlib.metadata import distribution
import json
import math
from pathlib import Path

FACTORS = ("deployment", "size", "depth", "external-ratio", "declaration")
VARIANTS = ("separate", "group", "static")
METRICS = {"wall_ns": ("Service wall time (ms)", 1e6),
           "cpu_ns": ("Process CPU time (ms)", 1e6), "gas": ("Gas", 1)}
COLORS = dict(zip(VARIANTS, ("#1967a3", "#b54d28", "#368451")))
COLUMNS = ("case_id", "sampling_case_id", "factor", "value", "variant", "shape", "temperature", "metric",
           "quantile", "estimate", "ci95_low", "ci95_high", "qualified", "n",
           "independent_clusters", "status", "unavailable_reasons")


def renderer_dependencies():
    """Record the installed renderer's actual dependency graph, not an old list.

    For example, newer python-dateutil does not necessarily install six.
    Missing *required* distributions still fail rather than losing provenance.
    """
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name
    versions, pending = {}, ['matplotlib']
    while pending:
        name = canonicalize_name(pending.pop())
        if name in versions:
            continue
        installed = distribution(name)
        versions[name] = installed.version
        for raw in installed.requires or ():
            required = Requirement(raw)
            if required.marker is None or required.marker.evaluate({'extra': ''}):
                pending.append(required.name)
    return dict(sorted(versions.items()))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows(plan, summary):
    """Retain every planned performance cell, including missing/failed cells."""
    if summary.get("schema") != "txplane.domain-tradeoff.summary.v1":
        raise ValueError("unknown E03 summary schema")
    paper = plan.get("profile") == summary.get("profile") == "paper"
    current = plan.get("sampling_revision") == 3
    result = []
    for case in plan["cases"]:
        if case["factor"] not in FACTORS:
            continue
        canonical = plan.get("performance_aliases", {}).get(case["id"], case["id"])
        clocks = summary.get("timing_calibration", {}).get(canonical + "::performance::off", {})
        for metric in METRICS:
            stats = (summary.get("statistics", {}).get(case["id"], {}) if metric == "wall_ns"
                     else summary.get("metric_statistics", {}).get(case["id"], {}).get(metric, {}))
            clock = {"wall_ns": "service", "cpu_ns": "process_cpu"}.get(metric)
            resolution = clocks.get(clock, {}).get("status", "missing") if clock else "resolved"
            for name in (("p50", "p95") if current else ("p50", "p95", "p99")):
                q = stats.get("quantiles", {}).get(name, {})
                valid = bool(stats) and stats.get("status") != "invalid"
                qualified = valid and paper and resolution == "resolved" and q.get("qualified") is True
                reasons = list(q.get("unavailable_reasons", []))
                if not valid:
                    reasons.append(stats.get("unavailable_reason", "no validated population"))
                if not paper:
                    reasons.append("non-paper profile; diagnostic only")
                if resolution != "resolved":
                    reasons.append(f"canonical performance off {clock} timing calibration: {resolution}")
                estimate = q.get("estimate") if valid and (qualified or name == "p50") else None
                if current and name == "p95" and valid and resolution == "resolved":
                    estimate = q.get("diagnostic_estimate")
                if estimate is not None and (not isinstance(estimate, (int, float)) or not math.isfinite(estimate)):
                    raise ValueError("non-finite E03 aggregate estimate")
                interval = q.get("ci95") if valid and resolution == "resolved" else None
                # Resolved but statistically unqualified CIs remain diagnostic
                # in TSV; unresolved clocks publish neither CIs nor tail points.
                status = stats.get("status", "missing")
                if not qualified and status == "qualified":
                    status = "diagnostic"
                result.append({"case_id": case["id"],
                    "sampling_case_id": canonical,
                    **{key: case[key] for key in
                    ("factor", "value", "variant", "shape", "temperature")}, "metric": metric,
                    "quantile": name, "estimate": estimate,
                    "ci95_low": interval[0] if interval else None,
                    "ci95_high": interval[1] if interval else None,
                    "qualified": qualified, "n": stats.get("n", 0),
                    "independent_clusters": stats.get("independent_clusters", 0),
                    "status": status,
                    "unavailable_reasons": "; ".join(dict.fromkeys(reasons))})
    return result


def _figure(plt, points, key, output, *, diagnostic_intervals=False):
    factor, shape, temperature, quantile = key
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.4), layout="constrained")
    diagnostic = any(not row["qualified"] for row in points)
    title = f"E03 {factor} | {shape} | {temperature} | {quantile}"
    fig.suptitle(title + (" | diagnostic; inference gate not met" if diagnostic else " | qualified"))
    numeric = factor != "deployment"
    xs = sorted({row["value"] for row in points}) if numeric else list(VARIANTS)
    for axis, (metric, (label, scale)) in zip(axes, METRICS.items()):
        subset = [row for row in points if row["metric"] == metric]
        axis.set_ylabel(label)
        axis.set_xlabel("declared members (of 8)" if factor == "declaration" else
                        factor + (" (%)" if factor == "external-ratio" else ""))
        axis.grid(axis="y", alpha=.2)
        axis.set_xticks(xs if numeric else range(len(xs)), xs)
        for variant in VARIANTS:
            series = sorted((row for row in subset if row["variant"] == variant), key=lambda row: row["value"])
            if not series:
                continue
            xvalues = [row["value"] if numeric else VARIANTS.index(variant) for row in series]
            yvalues = [row["estimate"] / scale if row["estimate"] is not None else math.nan for row in series]
            axis.plot(xvalues, yvalues, marker="o", markersize=4, color=COLORS[variant],
                      linestyle="-" if numeric else "none", label=variant)
            for x, y, row in zip(xvalues, yvalues, series):
                if row["estimate"] is None:
                    axis.annotate("N/A", (x, .03), xycoords=("data", "axes fraction"),
                                  color=COLORS[variant], ha="center", fontsize=8)
                    continue
                if (row["qualified"] or diagnostic_intervals) and row["ci95_low"] is not None:
                    axis.vlines(x, row["ci95_low"] / scale, row["ci95_high"] / scale,
                                color=COLORS[variant], linewidth=1.6,
                                linestyles="solid" if row["qualified"] else "dashed")
                axis.annotate(f"n={row['n']}; k={row['independent_clusters']}" +
                              ("*" if not row["qualified"] else ""), (x, y),
                              xytext=(3, 5), textcoords="offset points", fontsize=6.5,
                              color=COLORS[variant])
        axis.margins(x=.14, y=.24)
        axis.legend(fontsize=8, loc="best")
    legend = ("Bars show whole-block bootstrap 95% CIs. Dashed bars are diagnostic. " if diagnostic_intervals
              else "qualification gate unmet. Qualified bars: whole-block bootstrap 95% CI. ")
    fig.supxlabel("n: transactions; k: independent sequences/blocks. *: diagnostic point; " + legend +
                  "Repeated controls share samples; see sampling_case_id in TSV.", fontsize=8)
    name = "-".join(key) + ".svg"
    fig.savefig(output / name, format="svg", metadata={"Date": None, "Title": title})
    plt.close(fig)
    return name


def report(run):
    run = Path(run)
    summary_path, plan_path = run / "derived/summary.json", run / "config/plan.json"
    plan, summary = json.loads(plan_path.read_text()), json.loads(summary_path.read_text())
    data = rows(plan, summary)
    output = run / "derived/domain-report"
    output.mkdir(parents=True, exist_ok=True)
    table = io.StringIO()
    writer = csv.DictWriter(table, fieldnames=COLUMNS, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows({key: "N/A" if row[key] is None else row[key] for key in COLUMNS} for row in data)
    (output / "metrics.tsv").write_text(table.getvalue())
    evidence = dict(schema="txplane.domain-report.v1", summary_sha256=digest(summary_path),
                    plan_sha256=digest(plan_path), figures=[], omitted_tails=[],
                    table="metrics.tsv", status="complete", renderer=None,
                    qualification="copied from frozen aggregate policy; no trimming or re-aggregation")
    if plan.get("sampling_revision") == 3:
        from domain_workloads import comparison_pairs
        evidence["reported_quantiles"] = ["p50", "p95"]
        evidence["paired_effects"] = "paired-wall.tsv"
        with (output / "paired-wall.tsv").open("w", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(("baseline", "candidate", "baseline_population", "candidate_population",
                             "independent_pairs", "delta_ns", "ci95_low_ns", "ci95_high_ns", "status"))
            aliases = plan["performance_aliases"]
            for left, right in comparison_pairs(plan):
                row = summary.get("paired_comparisons", {}).get(left + "::" + right, {}).get("wall_ns", {})
                delta = row.get("delta", {})
                clocks = summary.get("timing_calibration", {})
                resolved = all(clocks.get(aliases[arm] + "::performance::off", {}).get("service", {}).get("status")
                               == "resolved" for arm in (left, right))
                interval = delta.get("ci95") if resolved else None
                estimate = delta.get("estimate") if resolved else None
                writer.writerow((left, right, aliases[left], aliases[right], row.get("independent_pairs", 0),
                                 estimate if estimate is not None else "N/A", *(interval or ("N/A", "N/A")),
                                 row.get("status", "missing") if resolved else "timing-unresolved"))
    panels = defaultdict(list)
    for row in data:
        panels[(row["factor"], row["shape"], row["temperature"], row["quantile"])].append(row)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        evidence.update(status="figures-unavailable", reason="install experiments/requirements.txt in the experiment Python environment")
    else:
        evidence["renderer"] = "matplotlib " + matplotlib.__version__
        evidence["renderer_dependencies"] = renderer_dependencies()
        with plt.rc_context({"svg.fonttype": "none", "svg.hashsalt": "txplane-e03-v1", "font.size": 9}):
            for key, points in sorted(panels.items()):
                if plan.get("sampling_revision") != 3 and key[-1] != "p50" and not all(row["qualified"] for row in points):
                    evidence["omitted_tails"].append(dict(panel=list(key), reason="not every planned cell/metric has a qualified tail"))
                    continue
                if not any(row["estimate"] is not None for row in points):
                    continue
                evidence["figures"].append(_figure(plt, points, key, output,
                                                   diagnostic_intervals=plan.get("sampling_revision") == 3))
    # Remove only this renderer's stale SVGs after regenerating the complete
    # planned report, so a later invalid run cannot retain an earlier curve.
    for path in output.glob("*.svg"):
        if path.name not in evidence["figures"]:
            path.unlink()
    evidence["files"] = {path.name: digest(path) for path in sorted(output.iterdir()) if path.name != "report.json"}
    (output / "report.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence
