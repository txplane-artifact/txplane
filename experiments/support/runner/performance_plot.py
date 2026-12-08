"""Offline G1/G2 and tables from one frozen chart-data object, no re-aggregation."""
import csv
import html
import io
from collections import defaultdict

from t6_scan import encoded, sha, write_new

COLORS = ("#1769aa", "#b54025", "#29804b", "#7955a3", "#89651a")


def escape(value):
    return html.escape(str(value), quote=True)


def number(value):
    return "N/A" if value is None else f"{value:.6g}" if isinstance(value, (int, float)) else str(value)


def table(path, rows, columns):
    stream = io.StringIO()
    writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow("N/A" if row.get(k) is None else row[k] for k in columns)
    path.write_text(stream.getvalue(), encoding="utf-8")


def start(title, width, height):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
            '<rect width="100%" height="100%" fill="white"/>',
            '<style>text {font:12px sans-serif;fill:#222}</style>',
            f'<text x="12" y="24">{escape(title)}</text>']


def g1(rows, metric):
    """Every pair, median and IQR; missing comparison occupies its own row."""
    height = 110 + 32 * len(rows)
    out = start(f"G1 {metric}: positive = improvement; IQR, not confidence interval", 1160, height)
    values = [p["improvement_percent"] for r in rows for p in r["pairs"] if p["improvement_percent"] is not None]
    low, high = min([0] + values), max([0] + values)
    pad = max((high-low)*.07, 1)
    low, high = low-pad, high+pad
    x = lambda v: 510 + 610 * (v-low)/(high-low)
    for i in range(5):
        v = low + (high-low)*i/4
        out.append(f'<text x="{x(v):.3f}" y="48" text-anchor="middle">{number(v)}%</text>')
    out.append(f'<path d="M{x(0):.3f},56 V{height-30}" stroke="#888"/>')
    for index, row in enumerate(rows):
        y = 80 + index*32
        out.append(f'<text x="12" y="{y}">{escape(row["cell_id"])}</text>')
        if row["improvement_percent"] is None:
            out.append(f'<text x="510" y="{y}">N/A<title>{escape(row["missing_reason"])}</title></text>')
            continue
        for i, p in enumerate(row["pairs"]):
            # Fixed vertical offset avoids hiding repeated values; never random jitter.
            out.append(f'<circle cx="{x(p["improvement_percent"]):.3f}" cy="{y-4+(i%5-2)*3}" r="2.5" fill="#7899b5">'
                       f'<title>{escape(p["baseline_sequence_id"])} → {escape(p["candidate_sequence_id"])}</title></circle>')
        out.append(f'<path d="M{x(row["q25"]):.3f},{y-4} H{x(row["q75"]):.3f}" stroke="#1769aa" stroke-width="3"/>')
        out.append(f'<circle cx="{x(row["improvement_percent"]):.3f}" cy="{y-4}" r="4" fill="#102e50"/>')
    return "\n".join(out + ['</svg>'])


def scale_panels(chart):
    panels = defaultdict(list)
    for row in chart["absolute"]:
        if row["metric"] not in ("service_ns", "success_tps", "rejected_tps", "recovery_service_ns"):
            continue
        for scale in chart["policy"]["cells"][row["cell_id"]]["scales"]:
            # Memory modes have independent page curves; keep five modes legible.
            facet = scale["facet"] + (" " + scale["series"] if row["family"] == "memory" else "")
            panels[(row["metric"], scale["axis"], facet)].append({**row, **scale})
    return {k: v for k, v in panels.items() if len({p["x"] for p in v}) >= 2
            and any(p["value"] is not None for p in v)}


def g2(key, points):
    metric, axis, facet = key
    out = start(f"G2 {metric} vs {axis}; {facet}; sequence medians and IQR", 960, 470)
    xs = sorted({p["x"] for p in points})
    ys = [p["q75"] for p in points if p["q75"] is not None]
    xmax, xmin, ymax = max(xs), min(xs), max([1] + ys) * 1.08
    x = lambda value: 110 + 800 * (value-xmin)/(xmax-xmin)
    y = lambda value: 340 - 270 * value/ymax
    out.append('<path d="M110,70 V340 H910" fill="none" stroke="#888"/>')
    for value in xs:
        out.append(f'<text data-x="{value}" x="{x(value):.3f}" y="360" text-anchor="middle">{number(value)}</text>')
    for i in range(5):
        value = ymax*i/4
        out.append(f'<text x="100" y="{y(value):.3f}" text-anchor="end">{number(value)}</text>')
    for index, series in enumerate(sorted({p["series"] for p in points})):
        color = COLORS[index % len(COLORS)]
        out.append(f'<text x="{110+(index%3)*280}" y="{395+(index//3)*20}" style="fill:{color}">{escape(series)}</text>')
        previous = None
        for p in sorted((p for p in points if p["series"] == series), key=lambda p: p["x"]):
            if p["value"] is None:
                out.append(f'<text x="{x(p["x"]):.3f}" y="330">N/A<title>{escape(p["cell_id"])}</title></text>')
                previous = None  # No interpolation across invalid observations.
                continue
            px, py = x(p["x"]), y(p["value"])
            if previous is not None:
                out.append(f'<path class="segment" d="M{previous[0]:.3f},{previous[1]:.3f} L{px:.3f},{py:.3f}" stroke="{color}"/>')
            out.append(f'<path d="M{px:.3f},{y(p["q25"]):.3f} V{y(p["q75"]):.3f}" stroke="{color}"/>')
            out.append(f'<circle cx="{px:.3f}" cy="{py:.3f}" r="4" fill="{color}"><title>{escape(p["cell_id"])}: {number(p["value"])}</title></circle>')
            previous = px, py
    out.append(f'<text x="12" y="454">Units: {escape(points[0]["unit"])}. Numeric x spacing; no invented points; all planned cells remain in tables.</text>')
    return "\n".join(out + ['</svg>'])


def render(output, chart):
    output.mkdir(parents=False, exist_ok=False)
    write_new(output / "chart-data.json", chart)
    absolute_columns = ("cell_id", "family", "group", "lifecycle", "metric", "unit", "direction", "value", "q25", "q75",
                        "independent_sequences", "transactions", "qualification", "missing_reason")
    comparison_columns = ("cell_id", "baseline_cell_id", "metric", "relation", "baseline", "candidate", "independent_pairs",
                          "improvement_percent", "q25", "q75", "regression_verdict", "missing_reason")
    table(output / "absolute.tsv", chart["absolute"], absolute_columns)
    table(output / "comparisons.tsv", chart["comparisons"], comparison_columns)
    table(output / "pairs.tsv", [{"cell_id": r["cell_id"], "metric": r["metric"], **p}
                               for r in chart["comparisons"] for p in r["pairs"]],
          ("cell_id", "metric", "seed", "repetition", "baseline_sequence_id", "candidate_sequence_id", "baseline", "candidate",
           "absolute_delta", "improvement_percent"))
    figures = []
    for metric in ("service_ns", "success_tps", "recovery_service_ns"):
        groups = sorted({(r["group"], r["family"]) for r in chart["comparisons"] if r["baseline_cell_id"]})
        for group, family in groups:
            rows = [r for r in chart["comparisons"] if (r["group"], r["family"], r["metric"]) == (group, family, metric) and r["baseline_cell_id"]]
            if not any(r["pairs"] for r in rows): continue
            name = f"g1-{len(figures):03}.svg"
            (output / name).write_text(g1(rows, metric), encoding="utf-8")
            figures.append((name, f"G1 {group}/{family} {metric}"))
    for key, points in sorted(scale_panels(chart).items()):
        name = f"g2-{len(figures):03}.svg"
        (output / name).write_text(g2(key, points), encoding="utf-8")
        figures.append((name, "G2 " + " / ".join(key)))
    body = ['<!doctype html><html><head><meta charset="utf-8"><title>OPT-004 performance</title>',
            '<style>body{font:14px sans-serif}td,th{padding:5px;border-bottom:1px solid #ddd}table{border-collapse:collapse}input{padding:8px}</style></head><body>',
            f'<h1>{escape(chart["run_id"])}</h1>',
            '<p>MEASURED_NOT_CALIBRATED. G1: independent pairs, positive improvement, IQR (not CI). '
            'Absolute medians do not imply the median paired change. G2: one numeric scale; other conditions fixed.</p>',
            '<p>No cross-family speedup; domain/security comparisons change protection. Failure cost is not pure rollback; '
            'recovery latency is not pure cleanup. N/A is not zero. Diagnostics, warmup and deployment excluded. '
            'Tail stability and regression thresholds are not calibrated. This is not a science/paper pass.</p>',
            '<p><a href="absolute.tsv">Absolute table</a> · <a href="comparisons.tsv">Comparisons</a> · '
            '<a href="pairs.tsv">All pairs</a> · <a href="chart-data.json">Data and provenance</a> · <a href="lineage.json">Checksums</a></p>',
            '<label>Filter tables (cell / family / metric): <input id="filter" type="search"></label>']
    for title, rows, columns in (("Absolute values", chart["absolute"], absolute_columns),
                                 ("Declared comparisons", chart["comparisons"], comparison_columns)):
        body.append('<h2>' + title + '</h2><table><thead><tr>' + ''.join('<th>'+escape(k)+'</th>' for k in columns) + '</tr></thead><tbody>')
        for row in rows:
            body.append('<tr class="data">'+''.join('<td>'+escape(number(row.get(k)))+'</td>' for k in columns)+'</tr>')
        body.append('</tbody></table>')
    body.append('<h2>Figures</h2><p>Full planned scope; table filtering does not change statistics or figures.</p>')
    body.extend(f'<details><summary>{escape(label)}</summary><img src="{name}" alt="{escape(label)}"></details>' for name, label in figures)
    body.append('<script>document.getElementById("filter").addEventListener("input",function(){const q=this.value.toLowerCase();document.querySelectorAll("tr.data").forEach(r=>{r.hidden=!r.textContent.toLowerCase().includes(q)});});</script></body></html>')
    (output / "report.html").write_text('\n'.join(body), encoding="utf-8")
    write_new(output / "lineage.json", {"schema": "txplane.performance-lineage.v1", "run_id": chart["run_id"],
        "report_sha256": chart["report_sha256"], "raw_checksums_sha256": chart.get("raw_checksums_sha256"),
        "chart_data_sha256": sha(encoded(chart)), "statistics": chart["statistics"],
        "files": {p.name: sha(p.read_bytes()) for p in sorted(output.iterdir())}})
    return output
