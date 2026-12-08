"""T6 engineering comparisons: independent pairs, explicit eligibility, no p99 fiction."""
import csv
import html
import io
import statistics

from measurement import sequence_metrics
from t6_scan import encoded, require, sha, write_new


def quantile(values, fraction):
    require(values and 0 <= fraction <= 1, "empty/invalid quantile")
    values = sorted(values)
    index = (len(values) - 1) * fraction
    low = int(index)
    return values[low] + (values[min(low + 1, len(values) - 1)] - values[low]) * (index - low)


def improvement(baseline, candidate, direction):
    require(direction in ("lower-is-better", "higher-is-better"), "unknown metric direction")
    if baseline is None or candidate is None or baseline == 0:
        return None
    ratio = candidate / baseline
    return (1 - ratio if direction == "lower-is-better" else ratio - 1) * 100


def analyze(plan, report, *, run_id, baseline_report=None, baseline_run_id=None):
    """Only independently verified reports enter here; plot consumes the result as-is."""
    # E03 offline replay also imports quantile; it must not require the E06
    # matrix or its frozen configuration unless this analysis is requested.
    from formal_matrix import tail as formal_tail

    source = {(s["cell_id"], s["seed"], s["repetition"]): s for s in report["sequences"]}
    other = {(s["cell_id"], s["seed"], s["repetition"]): s for s in (baseline_report or report)["sequences"]}
    rows, distributions = [], []
    for cell in plan["cells"]:
        candidates = [s for s in report["sequences"] if s["cell_id"] == cell["id"]]
        for phase in ("first-invoke", "materials-reused-new-session"):
            by_sequence = {
                s["process_instance_id"]: [t["service_end_ns"] - t["service_start_ns"] for t in s["transactions"]
                    if t["role"] == "measure" and t["lifecycle_phase"] == phase
                    and t["receipt"].get("raw_status", t["receipt"].get("status")) == "Committed"]
                for s in candidates
            }
            by_sequence = {key: values for key, values in by_sequence.items() if values}
            latencies = [value for values in by_sequence.values() for value in values]
            failures = sum(1 for s in candidates for t in s["transactions"]
                           if t["role"] in ("measure", "recovery")
                           and t["receipt"].get("raw_status", t["receipt"].get("status")) != "Committed")
            if latencies:
                p95 = formal_tail(by_sequence, 95)
                p99 = formal_tail(by_sequence, 99)
                distributions.append({"cell_id": cell["id"], "lifecycle": phase, "result": "Committed", "n": len(latencies),
                    "p50_ns": quantile(latencies, .5),
                    "p95_ns": p95["value"], "p99_ns": p99["value"],
                    "p95_status": p95["status"], "p99_status": p99["status"],
                    "failed_samples_retained": failures,
                    "tail_qualification": "diagnostic-only; formal admission remains disabled",
                    "unavailable_reason": None if p95["value"] is not None and p99["value"] is not None
                        else "sample thresholds, per-sequence minimums or stability gate not met"})
        baseline_cell = cell["id"] if baseline_report else f'd1-separate-c{cell["calls"]}-b{cell["object_bytes"]}'
        for metric, direction, unit in (("service_ns", "lower-is-better", "ns/transaction"),
                                         ("success_tps", "higher-is-better", "transactions/second")):
            pairs = []
            for seed in plan["sampling"]["seeds"]:
                for repetition in range(plan["sampling"]["independent_repetitions"]):
                    a = other.get((baseline_cell, seed, repetition))
                    b = source.get((cell["id"], seed, repetition))
                    if a is None or b is None:
                        continue
                    av, bv = sequence_metrics(a), sequence_metrics(b)
                    pairs.append({"seed": seed, "repetition": repetition,
                                  "baseline_sequence_id": a["sequence_id"], "candidate_sequence_id": b["sequence_id"],
                                  "baseline": av[metric], "candidate": bv[metric],
                                  "baseline_transactions": av["transactions"], "candidate_transactions": bv["transactions"],
                                  "baseline_window_ns": av["sequence_ns"], "candidate_window_ns": bv["sequence_ns"],
                                  "improvement_percent": improvement(av[metric], bv[metric], direction)})
            expected = len(plan["sampling"]["seeds"]) * plan["sampling"]["independent_repetitions"]
            require(len(pairs) == expected, f'missing pairs for {cell["id"]}')
            changes = [p["improvement_percent"] for p in pairs if p["improvement_percent"] is not None]
            row = {"run_id": run_id, "baseline_run_id": baseline_run_id or run_id,
                   "cell_id": cell["id"], "baseline_cell_id": baseline_cell, "metric": metric, "unit": unit,
                   "direction": direction, "pairs": pairs, "independent_pairs": len(pairs),
                   "transactions": sum(p["candidate_transactions"] for p in pairs),
                   "baseline": statistics.median(p["baseline"] for p in pairs),
                   "candidate": statistics.median(p["candidate"] for p in pairs),
                   "improvement_percent": statistics.median(changes) if changes else None,
                   "q25": quantile(changes, .25) if changes else None, "q75": quantile(changes, .75) if changes else None,
                   "qualification": "MEASURED" if len(pairs) >= 7 else "DIAGNOSTIC_INSUFFICIENT_PAIRS",
                   "regression_verdict": "NOT_CALIBRATED", "missing_reason": None if changes else "zero baseline"}
            rows.append(row)
    return {"schema": "txplane.benchmark.chart-data.v1", "run_id": run_id,
        "baseline_run_id": baseline_run_id or run_id,
        "comparison": "same-artifact-host-version" if baseline_report else "T6 domain tradeoff against D1; not isolation-equivalent",
        "baseline_report_sha256": sha(encoded(baseline_report or report)), "report_sha256": sha(encoded(report)),
        "rows": rows, "latency_distributions": distributions, "planned_cells": len(plan["cells"]),
        "actual_cells": len({s["cell_id"] for s in report["sequences"]}),
        "selection": plan.get("selection"), "coverage": plan["coverage"],
        "statistics": {"version": 1, "absolute": "median of sequence arithmetic means/rates",
            "center": "median of independently paired improvements", "interval": "IQR, not confidence interval",
            "quantile": "linear interpolation at (n-1)*p", "regression_threshold": None,
            "service_population": "declared measure roles; quick includes first invoke, perf excludes inner warmup",
            "version_pairing": "separate run blocks; no claim of interleaved host-version execution" if baseline_report else "interleaved variants in frozen schedule"},
        "science_pass": False, "paper_candidate": False}


def svg(chart, metric):
    rows = [row for row in chart["rows"] if row["metric"] == metric]
    width, height, left, right = 1120, 115 + 34 * len(rows), 380, 890
    points = [p["improvement_percent"] for r in rows for p in r["pairs"] if p["improvement_percent"] is not None]
    span = max([10] + [abs(p) for p in points]) * 1.12
    x = lambda v: left + (v + span) / (2 * span) * (right - left)
    esc = html.escape
    elements = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
                '<rect width="100%" height="100%" fill="white"/>', '<g font-family="sans-serif" font-size="12">',
                f'<text x="20" y="24">G1 {esc(metric)} — positive = improvement; dots = independent pairs; bar = IQR</text>',
                f'<text x="20" y="44">{esc(chart["comparison"])}; performance thresholds NOT_CALIBRATED</text>',
                f'<line x1="{x(0):.2f}" x2="{x(0):.2f}" y1="65" y2="{height-35}" stroke="#888"/>']
    for index, row in enumerate(rows):
        y = 80 + index * 34
        elements.append(f'<text x="15" y="{y+4}">{esc(row["cell_id"])}</text>')
        for pair in row["pairs"]:
            p = pair["improvement_percent"]
            if p is not None:
                elements.append(f'<circle cx="{x(p):.2f}" cy="{y}" r="2.5" fill="#9cb9d6"/>')
        value = row["improvement_percent"]
        if value is not None:
            color = "#c04d25" if value < 0 else "#2465a4"
            elements.extend([f'<line x1="{x(row["q25"]):.2f}" x2="{x(row["q75"]):.2f}" y1="{y}" y2="{y}" stroke="{color}" stroke-width="3"/>',
                             f'<circle cx="{x(value):.2f}" cy="{y}" r="4" fill="{color}"/>',
                             f'<text x="910" y="{y+4}">{value:+.2f}% (pairs={row["independent_pairs"]}, tx={row["transactions"]})</text>'])
        else:
            elements.append(f'<text x="910" y="{y+4}">N/A: {esc(row["missing_reason"])}</text>')
    for tick in (-span, 0, span):
        elements.append(f'<text x="{x(tick):.2f}" y="{height-10}">{tick:+.1f}%</text>')
    elements.append('</g></svg>\n')
    return "\n".join(elements)


def render(output, chart):
    """New analysis directory; no independent filtering/statistical recomputation."""
    output.mkdir(parents=True, exist_ok=False)
    write_new(output / "chart-data.json", chart)
    fields = ("run_id", "baseline_run_id", "cell_id", "baseline_cell_id", "metric", "unit", "baseline", "candidate", "improvement_percent",
              "q25", "q75", "independent_pairs", "transactions", "qualification", "regression_verdict")
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", extrasaction="ignore")
    writer.writeheader(); writer.writerows(chart["rows"])
    (output / "benchmark.tsv").write_text(stream.getvalue())
    for metric in ("service_ns", "success_tps"):
        (output / f"G1-{metric}.svg").write_text(svg(chart, metric))
    (output / "report.html").write_text('<!doctype html><meta charset="utf-8"><title>T6 measurements</title>'
        '<h1>T6 engineering measurements</h1><p>Local recorded build; no calibrated regression verdict. '
        'Intervals show IQR, not confidence. All planned cells are retained.</p>'
        f'<p>Scope: {"paired-cell pilot (candidate + D1 baseline)" if chart["selection"] else "full 16-cell matrix"}; '
        f'{chart["coverage"]["independent_sequences"]} independent sequences; '
        f'{chart["coverage"]["measured_transactions"]} measured transactions.</p>'
        f'<p>Pilot gate: {html.escape(chart.get("pilot_reference", {}).get("run_id", "not requested") if chart.get("pilot_reference") else "not requested")}; '
        'pilot samples are not reused in a full matrix.</p>'
        '<a href="benchmark.tsv">Absolute values and pairs</a> · <a href="chart-data.json">Source data</a>'
        '<object data="G1-service_ns.svg" type="image/svg+xml"></object>'
        '<object data="G1-success_tps.svg" type="image/svg+xml"></object>')
    write_new(output / "lineage.json", {"schema": "txplane.chart-lineage.v1", "run_id": chart["run_id"],
        "baseline_run_id": chart["baseline_run_id"], "statistics": chart["statistics"], "renderer_version": 1,
        "files": {p.name: sha(p.read_bytes()) for p in sorted(output.iterdir()) if p.is_file()},
        "filter": "all planned T6 cells; Committed measurement roles only; independent sequence pairs"})
