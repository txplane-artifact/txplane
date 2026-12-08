"""Offline G3/G4 figures and absolute tables from one validated numerical source."""
import csv
from html import escape

from t6_scan import sha, write_new

COLORS = ("#2563eb", "#059669", "#d97706", "#9333ea", "#dc2626", "#0891b2",
          "#4d7c0f", "#db2777", "#475569", "#7c3aed", "#a16207", "#0284c7")


def title(row):
    return f'{row["cell_id"]} | {row["role"]} | {row["raw_status"]} | {row["lifecycle_phase"]}'


def svg(body, height):
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="1080" height="{height}" viewBox="0 0 1080 {height}"><rect width="100%" height="100%" fill="white"/><g font-family="sans-serif" font-size="13">{body}</g></svg>\n'


def g3(rows):
    names = sorted({stage["name"] for row in rows for stage in row["stages"]})
    colors = {name: COLORS[i % len(COLORS)] for i, name in enumerate(names)}
    largest = max((r["service_mean_ns"] for r in rows), default=1)
    body = '<text x="20" y="25">G3: synchronous exclusive means (probe ON); absolute ns, NOT percentages</text>'
    body += '<text x="20" y="48">Same transaction denominator for every stack; unobserved background costs excluded</text>'
    for index, row in enumerate(rows):
        y = 85 + index * 75
        body += f'<text x="20" y="{y}">{escape(title(row))} | {escape(row["probe"])}</text>'
        x = 20.0
        for stage in row["stages"]:
            width = stage["mean_ns"] / largest * 850
            label = escape(f'{stage["name"]}: {stage["mean_ns"]:.3f} ns; observed {stage["observed_transactions"]}/{row["transactions"]}')
            body += f'<rect x="{x:.6f}" y="{y+10}" width="{width:.6f}" height="22" fill="{colors[stage["name"]]}"><title>{label}</title></rect>'
            x += width
        body += f'<text x="{x+8:.6f}" y="{y+26}">{row["service_mean_ns"]:.3f} ns</text>'
    y = 95 + len(rows) * 75
    for index, name in enumerate(names):
        body += f'<rect x="20" y="{y+index*22}" width="12" height="12" fill="{colors[name]}"/><text x="42" y="{y+index*22+11}">{name}</text>'
    return svg(body, y + len(names) * 22 + 25)


def g4(rows):
    largest = max((p["latency_ns"] for r in rows for p in r["points"]), default=1)
    body = f'<text x="20" y="25">G4: empirical latency step CDF — {escape(title(rows[0]))}</text>'
    body += '<text x="20" y="48">Transaction samples nested in independent sequences; no calibrated p95/p99 claim</text>'
    body += '<path d="M 75 90 V 390 H 980" fill="none" stroke="#111"/>'
    for percent in (0, 25, 50, 75, 100):
        y = 390 - 3 * percent
        body += f'<text x="20" y="{y+5}">{percent}%</text>'
    for tick in range(5):
        value = largest * tick / 4
        body += f'<text x="{75+900*tick/4}" y="415">{value:.0f}</text>'
    body += '<text x="430" y="442">service latency (ns)</text>'
    for i, row in enumerate(rows):
        commands = ["M 75 390"]
        for point in row["points"]:
            x, y = 75 + point["latency_ns"] / largest * 900, 390 - point["cdf"] * 300
            commands.append(f"H {x:.6f} V {y:.6f}")
        body += f'<path d="{" ".join(commands)}" fill="none" stroke="{COLORS[i]}" stroke-width="2"/>'
        body += f'<text x="85" y="{465+22*i}" fill="{COLORS[i]}">{row["probe"]}: {row["sample_count"]} transactions / {row["independent_sequences"]} sequences</text>'
    return svg(body, 520)


def render(output, chart, *, compact=False):
    output.mkdir(parents=True, exist_ok=False)
    if not compact:
        write_new(output / "chart-data.json", chart)
    write_new(output / "failure-termination.json", chart.get("failure_termination", []))
    write_new(output / "observation-coverage.json", chart.get("observation_coverage", {}))
    from lifecycle_report import render_details
    render_details(output, chart)
    if "e06_cost" in chart:
        write_new(output / "e06-fine-diagnostics.json", chart.get("e06_fine_diagnostics", []))
        from e06_cost import render as render_cost
        render_cost(output, chart["e06_cost"], compact=compact)
    fine = chart.get("diagnostic_host_work", [])
    write_new(output / "diagnostic-host-work.json", fine)
    write_new(output / "diagnostic-stage-observation.json", chart.get("diagnostic_stage_observation", []))
    with (output / "diagnostic-stage-observation.tsv").open("x", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["cell", "seed", "sequence", "transaction", "role", "status", "stage",
                         "calls", "completed", "failed", "span_samples", "total_ns", "min_ns", "max_ns",
                         "bytes", "pages", "cache_hits", "cache_misses"])
        for record in chart.get("diagnostic_stage_observation", []):
            for row in record["observation"]["records"]:
                writer.writerow([record[k] for k in ("cell_id", "seed", "sequence_id", "transaction_id", "role", "raw_status")]
                                + [row.get(k) for k in ("stage", "calls", "completed", "failed", "span_samples",
                                                        "total_ns", "min_ns", "max_ns", "bytes", "pages",
                                                        "cache_hits", "cache_misses")])
    with (output / "diagnostic-hcall-costs.tsv").open("x", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        fields = ["id", "origin", "calls", "handler_errors", "successful_returns", "input_bytes", "output_capacity", "output_bytes", "handler_ns"]
        writer.writerow(["cell", "seed", "sequence", "transaction", "role", "status", *fields])
        for record in fine:
            for row in record["observation"]["hcall_handlers"]:
                writer.writerow([record[k] for k in ("cell_id", "seed", "sequence_id", "transaction_id", "role", "raw_status")] + [row[k] for k in fields])
    with (output / "diagnostic-memory-ops.tsv").open("x", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["cell", "seed", "transaction", "opcode", "committed_ops", "declared_pages_not_resolved_copy_bytes"])
        for record in fine:
            for row in record["observation"]["memory_ops"]:
                writer.writerow([record["cell_id"], record["seed"], record["transaction_id"], row["opcode"], row["committed_ops"], row["declared_pages"]])
    (output / "g3-exclusive.svg").write_text(g3(chart["absolute"]))
    with (output / "absolute-stages.tsv").open("x", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["cell", "arm", "role", "status", "lifecycle", "transactions", "service_total_ns", "stage", "observed_transactions", "exclusive_total_ns", "mean_ns"])
        for row in chart["absolute"]:
            for stage in row["stages"]:
                writer.writerow([row["cell_id"], row["probe"], row["role"], row["raw_status"], row["lifecycle_phase"], row["transactions"],
                    row["service_total_ns"], stage["name"], stage["observed_transactions"], stage["exclusive_total_ns"], stage["mean_ns"]])
    with (output / "probe-pairs.tsv").open("x", newline="") as handle:
        fields = ["cell_id", "seed", "repetition", "role", "raw_status", "lifecycle_phase", "off_mean_ns", "on_mean_ns", "delta_ns", "delta_percent"]
        writer = csv.DictWriter(handle, fieldnames=fields, delimiter="\t")
        writer.writeheader()
        writer.writerows(chart["pairs"])
    cdfs = {}
    for row in chart["ecdfs"]:
        cdfs.setdefault(title(row), []).append(row)
    images = ["g3-exclusive.svg"]
    for index, (_, rows) in enumerate(sorted(cdfs.items())):
        name = f"g4-{index:03}.svg"
        (output / name).write_text(g4(rows))
        images.append(name)
    with (output / "ecdf.tsv").open("x", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(["cell", "probe", "role", "status", "lifecycle", "latency_ns", "cumulative_count", "sample_count", "cdf"])
        for row in chart["ecdfs"]:
            for p in row["points"]:
                writer.writerow([row["cell_id"], row["probe"], row["role"], row["raw_status"], row["lifecycle_phase"],
                                 p["latency_ns"], p["cumulative_count"], p["sample_count"], p["cdf"]])
    (output / "index.html").write_text('<!doctype html><meta charset="utf-8"><title>Host stage diagnostic</title>'
        '<h1>G3/G4: ' + escape(chart["comparison"]) + '</h1><p>' + escape(chart["qualification"]) + '</p>'
        + ('<h2>E06 attribution: DIAGNOSTIC_ONLY</h2>'
           '<p><a href="e06.html">E06 coverage and cost report</a> · <a href="e06-cost.json">Residual ledger, CPU/calibration, cluster confidence intervals</a> · '
           '<a href="e06-transactions.tsv">Every transaction</a> · <a href="e06-coverage.json">Required stages/baselines</a> · '
           '<a href="e06-fine-diagnostics.json">Guest PC counts and matched native service</a></p>'
           '<p>Exact G3 accounting is not complete mechanism attribution. Unclassified VM/runner time remains residual; '
           'no paper readiness or optimization claim is granted.</p>' if "e06_cost" in chart else '')
        +
        '<p>' + escape(chart["baseline"] + ' → ' + chart["candidate"] + '; ' + chart["pair_columns"]) + '</p>'
        + ('<p><a href="performance/report.html">G1/G2, absolute values and every paired sample</a></p>' if chart["comparison"] in ("formal-loop", "static-validation") else '')
        +
        '<p>Exact totals: absolute-stages.tsv; paired arm costs: probe-pairs.tsv (arm mapping above); raw CDF points: ecdf.tsv.</p>'
        '<p><a href="failure-termination.json">Host failure termination slices</a> (not guest rollback time); '
        '<a href="observation-coverage.json">named-site coverage and unobserved items</a>. '
        'Failure slices overlap G3 and must not be added to it.</p>'
        '<p><a href="lifecycle.html">Per-transaction timeline, recovery positions, diagnostic RSS and path costs</a>'
        + (' · <a href="lifecycle-cost.html">E06 lifecycle cost layers</a>'
           if "lifecycle_cost" in chart else '') + '</p>'
        '<p>Separate diagnostic-only handler costs: <a href="diagnostic-hcall-costs.tsv">HCALL TSV</a>; '
        '<a href="diagnostic-memory-ops.tsv">committed memory operations</a>. These costs are nested, not additive to G3, '
        'and are not performance timing samples. Missing internal costs remain unavailable in diagnostic-host-work.json.</p>'
        + ''.join(f'<p>{escape(note)}</p>' for note in chart["limitations"])
        + ''.join(f'<object data="{name}" type="image/svg+xml"></object>' for name in images))
    if compact:
        from report_storage import write_chart
        write_chart(output / 'chart-data.json', chart)
    write_new(output / "checksums.json", {p.name: sha(p.read_bytes()) for p in sorted(output.iterdir()) if p.is_file()})
