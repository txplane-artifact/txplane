"""Deterministic per-position tables, not a pooled tail or leak verdict."""
import csv
from html import escape
from t6_scan import write_new


def render_details(output, chart):
    def table(name, fields, rows):
        with (output / name).open("x", newline="") as handle:
            writer = csv.DictWriter(handle, fields, delimiter="\t", extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    timeline = chart.get("transaction_timeline", [])
    table("transaction-timeline.tsv", ["cell_id", "sequence_id", "seed", "repetition", "probe", "transaction_id",
                                      "role", "status", "service_ns", "gas", "instructions"], timeline)
    costs = []
    for record in chart.get("diagnostic_path_costs", []):
        for name, (calls, byte_count, ns) in sorted(record["observation"]["rows"].items()):
            costs.append({**record, "name": name, "calls": calls, "bytes": byte_count, "inclusive_ns": ns})
    table("diagnostic-path-costs.tsv", ["cell_id", "sequence_id", "transaction_id", "role", "name", "calls", "bytes", "inclusive_ns"], costs)
    resources = chart.get("diagnostic_resources", [])
    write_new(output / "diagnostic-resources.json", resources)
    lifecycle = chart.get("lifecycle_cost")
    if lifecycle is not None:
        write_new(output / "lifecycle-cost.json", lifecycle)
        rows = []
        for record in lifecycle["records"]:
            for phase in lifecycle["phase_order"]:
                value = record["phases"][phase]
                rows.append({
                    "sequence_id": record["sequence_id"],
                    "process_instance_id": record["process_instance_id"],
                    "cell_id": record["cell_id"],
                    "arm": record["arm"],
                    "phase": phase,
                    "status": value["status"],
                    "source": value.get("source"),
                    "sample_count": value["sample_count"],
                    "total_ns": value.get("total_ns"),
                    "reason": value.get("reason"),
                })
        table("lifecycle-cost.tsv", ["sequence_id", "process_instance_id", "cell_id", "arm", "phase",
                                     "status", "source", "sample_count", "total_ns", "reason"], rows)
        summary_rows = []
        for phase in lifecycle["phase_order"]:
            value = lifecycle["summary"][phase]
            summary_rows.append(
                f'<tr><td>{escape(phase)}</td><td>{escape(value["status"])}</td>'
                f'<td>{escape(", ".join(value["sources"]) or "N/A")}</td>'
                f'<td>{value["sample_count"]}</td><td>{value["independent_sequences"]}</td>'
                f'<td>{escape(str(value["total_ns"]) if value["total_ns"] is not None else "N/A")}</td></tr>'
            )
        handoff = lifecycle["e07_handoff"]
        (output / "lifecycle-cost.html").write_text(
            '<!doctype html><meta charset="utf-8"><title>E06 lifecycle cost</title>'
            '<h1>E06 lifecycle cost layers</h1>'
            '<p>Diagnostic only. Values are direct named spans or direct transaction service boundaries; '
            'no phase is computed by subtracting whole-VM time or another phase.</p>'
            '<table border="1"><tr><th>Phase</th><th>Status</th><th>Source</th><th>Samples</th>'
            '<th>Independent sequences</th><th>Total ns</th></tr>' + ''.join(summary_rows) + '</table>'
            '<h2>E07 handoff</h2><p>' + escape(handoff["rule"]) + '</p>'
            '<ul>' + ''.join(f'<li>{escape(item)}</li>' for item in handoff["excluded"]) + '</ul>'
            '<p><a href="lifecycle-cost.json">Machine-readable lifecycle ledger</a> · '
            '<a href="lifecycle-cost.tsv">Per-sequence phase rows</a></p>'
        )
    handoff = lifecycle["e07_handoff"] if lifecycle is not None else {
        "scope": "optimization claims are outside E06 lifecycle accounting",
        "owner": "E07 paired baselines",
        "excluded": [],
        "rule": "no E06 optimization claim",
    }
    write_new(output / "optimization-handoff.json", {
        "scope": "OPT-004 measurement infrastructure, not optimization acceptance",
        "OPT-001": {"interface": "--comparison static-validation", "status": "limited candidate adapter present; full candidate acceptance pending",
                    "requires": ["frozen candidate identity", "declared same-Kernel or new-Kernel equivalence", "complete workload selection", "independent A/A noise admission"]},
        "OPT-002": {"interface": "execution.configuration.engine.memory_backend", "status": "hardware-mmu unsupported; reject, never fallback",
                    "requires": ["real hardware backend capability", "memory authority/rollback gates", "software reference pairing", "mapping and lifetime observations"]},
        "science_pass": False,
        "E07": handoff})
    groups = {}
    for r in timeline:
        if r["role"] != "deploy": groups.setdefault((r["cell_id"], r["sequence_id"], r["probe"]), []).append(r)
    plots = []
    for (cell, sequence, probe), rows in sorted(groups.items()):
        maximum = max(r["service_ns"] for r in rows)
        points = " ".join(f'{40+800*i/max(1,len(rows)-1):.3f},{180-140*r["service_ns"]/max(1,maximum):.3f}' for i,r in enumerate(rows))
        plots.append(f'<h3>{escape(cell)} / {escape(sequence)} / {escape(probe)}</h3>'
                     f'<p>All non-deploy positions, including recovery; maximum {maximum} ns. No smoothing.</p>'
                     f'<svg viewBox="0 0 880 210" width="880" height="210"><path d="M40 30 V180 H850" fill="none" stroke="black"/>'
                     f'<polyline points="{points}" fill="none" stroke="#2563eb"/></svg>')
    (output / "lifecycle.html").write_text('<!doctype html><meta charset="utf-8"><title>OPT-004 sequence evidence</title>'
        '<h1>Sequence position / recovery / resources</h1><p>G5-style bounded pilot timelines, not hours-long stress or G6 history. '
        'No calibrated p95/p99. Raw status and every position retained in transaction-timeline.tsv.</p>'
        '<p>RSS is from separate diagnostic processes and includes ledger/receipt/driver buffers; do not attribute growth to VM leakage. '
        'Read diagnostic-resources.json for retained receipt/ID counts. Missing RSS stays null.</p>'
        '<p>diagnostic-path-costs.tsv: actual named sites only; inclusive durations overlap. '
        'Requested translation bytes are not copied bytes. Release counts cover private pages in reclaim, not every allocator. '
        'No sum is claimed to be all Host memory or all hashes.</p>' + ''.join(plots))
