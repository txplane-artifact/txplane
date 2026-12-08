"""Internal dual-backend orchestration and reports for quick-perf.py.

The public CLI is quick-perf.py --memory-backend both (or --report).
Each backend uses the same single-backend runner and evidence gates.
"""
from datetime import datetime, timezone
from html import escape
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import textwrap
import zipfile

ROOT = Path(__file__).resolve().parents[2]
from performance.quick_perf_compare import BACKENDS, compare, write_comparison


def write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def run_backend(command, log):
    """Stream progress. On interruption, reap only processes launched by this run and their descendants."""
    from process_budget import terminate_group
    from performance_host import inherited_lease
    process = None
    pending = False
    cleaning = False
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def interrupt(signum, frame):
        nonlocal pending
        pending = True
        # Record interrupts that arrive before Popen returns. Repeated Ctrl-C during cleanup must not interrupt
        # child collection.
        if process is not None and not cleaning:
            raise KeyboardInterrupt

    try:
        for sig in previous:
            signal.signal(sig, interrupt)
        if pending:
            raise KeyboardInterrupt
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, start_new_session=True,
                                   pass_fds=inherited_lease() or ())
        if pending:
            raise KeyboardInterrupt
        for line in process.stdout:
            log.write(line)
            log.flush()
            print(line, end="", flush=True)
        return process.wait()
    except BaseException:
        cleaning = True
        if process is not None:
            terminate_group(process)
        raise
    finally:
        if process is not None and process.stdout is not None:
            process.stdout.close()
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def business_comparison(output, comparison, reports=None):
    """Present full transaction metrics separately and show missing historical timings as unavailable."""
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from performance.quick_perf_report import number
    rows = [r for r in comparison['cases'] if 'warm_transaction_tps' in r['metrics']]
    if not rows:
        return ''
    fig, axes = plt.subplots(1, 2, figsize=(16, max(4, len(rows) * .8 + 2)))
    table = []
    for ax, metric, label in zip(axes, ('warm_transaction_ms', 'warm_transaction_tps'),
                                ('Whole transaction / ms (lower is faster)', 'Whole transaction / TPS (higher is faster)')):
        for i, row in enumerate(rows):
            values = row['metrics'][metric]
            for offset, key, color in ((-.18, 'software', '#168a86'), (.18, 'host', '#d39149')):
                if values is None:
                    ax.text(0, i + offset, key + ': N/A', va='center', fontsize=8)
                    continue
                value = values[key]
                ax.barh(i + offset, value, height=.32, color=color)
                suffix = f" ({values['change_percent']:+.1f}% vs S)" if key == 'host' else ''
                ax.text(value, i + offset, f'  {number(value)}{suffix}', va='center', fontsize=8)
        ax.set_yticks(range(len(rows)), [r['id'] for r in rows])
        ax.invert_yaxis()
        ax.set_title(label)
        ax.set_xlim(0, ax.get_xlim()[1] * 1.6)
        ax.grid(axis='x', alpha=.2)
        ax.set_axisbelow(True)
    fig.suptitle('Business transactions / Software & Host MMU')
    fig.legend(handles=[Patch(color='#168a86', label='Software MMU (S)'),
                        Patch(color='#d39149', label='Host MMU (H)')],
               loc='upper center', bbox_to_anchor=(.5, .90), ncol=2, frameon=False)
    if reports:
        fig.text(.5, .91, ' | '.join(
            f"{b}: {reports.get(b, {}).get('source_commit', 'N/A')[:8]}"
            f"{' + working tree' if reports.get(b, {}).get('source_status') else ''} / CPU {reports.get(b, {}).get('cpu', 'N/A')} / "
            f"{reports.get(b, {}).get('repetitions', 'N/A')} repeats / CPU prime {reports.get(b, {}).get('cpu_conditioning', {}).get('milliseconds', 0)} ms / {reports.get(b, {}).get('created_at', 'N/A')}"
            for b in BACKENDS), ha='center', fontsize=8)
    fig.text(.02, .02, 'Includes request preparation, submission and run_next. Excludes deployment, output JSON, network and consensus.', fontsize=9)
    fig.tight_layout(rect=(0, .06, 1, .82))
    for suffix in ('png', 'svg'):
        fig.savefig(output / f'business-comparison.{suffix}', dpi=160)
    plt.close(fig)
    for row in rows:
        cells = [row['id'], row['status']]
        for metric in ('warm_transaction_ms', 'warm_transaction_tps'):
            value = row['metrics'][metric]
            cells += ['N/A'] * 3 if value is None else [number(value['software']), number(value['host']), f"{value['change_percent']:+.2f}%"]
        table.append('<tr>' + ''.join(f'<td>{escape(str(c))}</td>' for c in cells) + '</tr>')
    return ('<section><h2>Full business transaction comparison</h2><p>The Coin cases cover whole and batch payments, splitting with change, and merging before payment. '
            'Native Coin funds Gas and fees enter the pool. The cases independently verify receipts, balances, object lifecycles and supply conservation. Legacy object measurements retain their original definitions. '
            'Full latency covers request construction, version lookup, submission and run_next. It excludes deployment, final JSON output, RPC, networking, consensus and persistence. '
            'Service metrics retain their original definition. Total latency cannot isolate individual VM/MMU phases.</p>'
            '<img src="business-comparison.png" alt="Full transaction latency and TPS for Software and Host MMU">'
            '<table><tr><th>Workload</th><th>Status</th><th>S full ms</th><th>H full ms</th><th>Latency change</th>'
            '<th>S full TPS</th><th>H full TPS</th><th>TPS change</th></tr>' + ''.join(table) + '</table></section>')


def render(output, summary):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from performance.quick_perf_report import number
    reports = {}
    for backend in BACKENDS:
        path = output / backend / "summary.json"
        if path.exists():
            reports[backend] = json.loads(path.read_text())
        error_path = output / backend / "error.json"
        if error_path.exists() and summary["backends"][backend].get("status") != "PASS":
            error = json.loads(error_path.read_text())
            if error.get("error"):
                summary["backends"][backend].update(reason=str(error["error"]),
                    phase=error.get("phase") or ("preparation" if backend not in reports else "measurement"),
                    error_file=f"{backend}/error.json")
    comparison = compare(output, summary, reports)
    summary['comparison_status'] = comparison['status']
    summary['status'] = 'PASS' if comparison['status'] == 'PASS' else 'FAIL'
    write(output / 'summary.json', summary)
    write_comparison(output, comparison, reports)
    compared = {row['id']: row for row in comparison['cases']}
    ids = list(dict.fromkeys(row["id"] for report in reports.values() for row in report.get("cases", [])))
    fig, axes = plt.subplots(1, 2, figsize=(16, max(6, len(ids)*.44+2.6)), sharey=True)
    for ax, metric, label in zip(axes, ("warm_ms", "warm_tps"), ("Warm service time / ms", "Warm successful tx/s")):
        for index, backend in enumerate(BACKENDS):
            rows = {r["id"]: r for r in reports.get(backend, {}).get("cases", [])}
            values = [rows.get(key, {}).get(metric) if compared[key]['status'] == 'PASS' else None for key in ids]
            for pos, value in enumerate(values):
                y = pos + (index-.5)*.34
                if value is None:
                    ax.text(0, y, f"{backend}: N/A", fontsize=7, va="center")
                else:
                    ax.barh(y, value, height=.30, color=("#168a86", "#d39149")[index], label=backend if pos == 0 else None)
                    delta = compared[ids[pos]]['metrics'][metric]
                    annotation = f"{value:,.2f} TPS" if metric == 'warm_tps' else ''
                    if index == 1 and delta is not None:
                        change = f"{delta['change_percent']:+.1f}% vs S"
                        annotation += f" ({change})" if annotation else change
                    if annotation:
                        ax.text(value, y, f"  {annotation}", va="center", fontsize=7)
        ax.set_xlim(0, ax.get_xlim()[1] * (1.5 if metric == 'warm_tps' else 1.3))
        ax.set_title(label); ax.grid(axis="x", alpha=.2); ax.set_axisbelow(True)
        ax.set_xlabel("Lower is faster" if metric == "warm_ms" else "Higher is faster")
    axes[0].set_yticks(range(len(ids)), ids)
    axes[0].invert_yaxis()
    from matplotlib.patches import Patch
    axes[1].legend(handles=[Patch(color=color, label=b) for color,b in zip(("#168a86", "#d39149"), BACKENDS)])
    if not ids:
        axes[1].get_legend().remove()
        for ax, backend in zip(axes, BACKENDS):
            run = summary["backends"][backend]
            ax.set_axis_off()
            ax.set_title(backend + " / " + run.get("status", "UNKNOWN"))
            ax.text(.03, .82, "NO MEASUREMENT DATA / TPS unavailable", transform=ax.transAxes,
                    fontsize=12, weight="bold")
            note = ("Stopped during preparation; measurement was not started."
                    if run.get("phase") == "preparation" else "No measured scenarios were recorded.")
            ax.text(.03, .68, textwrap.fill(note, 58), transform=ax.transAxes, fontsize=10, va="top")
            ax.text(.03, .49, textwrap.fill(run.get("reason") or "Inspect the backend execution log.", 70),
                    transform=ax.transAxes, fontsize=10, va="top")
            ax.text(.03, .12, f"Evidence: {backend}.log", transform=ax.transAxes, fontsize=10)
    fig.suptitle("TxPlane / Software & Host MMU — see recorded loops", fontsize=17)
    fig.text(.5, .93, ' | '.join(
        f"{b}: {reports.get(b, {}).get('source_commit', 'N/A')[:8]} / CPU {reports.get(b, {}).get('cpu', 'N/A')} / "
        f"{reports.get(b, {}).get('repetitions', 'N/A')} repeats / CPU prime {reports.get(b, {}).get('cpu_conditioning', {}).get('milliseconds', 0)} ms / {reports.get(b, {}).get('created_at', 'N/A')}"
        for b in BACKENDS), ha='center', fontsize=8)
    fig.text(.03, .01, "Change = (H/S - 1) x 100%. Time: negative is faster; TPS: positive is faster. Serial survey; default loops differ.", fontsize=9)
    fig.tight_layout(rect=(0,.035,1,.90))
    fig.savefig(output/"overview.png", dpi=160)
    fig.savefig(output/"overview.svg")
    plt.close(fig)
    items, table = [], []
    for backend in BACKENDS:
        run = summary["backends"][backend]
        report = reports.get(backend, {})
        valid = sum(r["status"] == "PASS" for r in report.get("cases", []))
        links = " ".join(f'<a href="{backend}/{name}">{label}</a>' for name,label in
            (("analysis.html", "Analysis"), ("overview.png", "PNG"),
             ("business-analysis.md", "Business analysis"), ("business-overview.png", "Transaction chart"), (f"{backend}-report.zip", "Offline package"))
            if (output/backend/name).exists())
        items.append(f"<section><h2>{backend} · {escape(run['status'])}</h2><p>{valid}/{len(report.get('cases', []))} scenarios passed. "
                     f"Interpreter loop: {escape(report.get('interpreter_loop', 'unavailable'))}.</p>"
                     f"<p>Commit {escape(report.get('source_commit', 'N/A'))}; measured {escape(report.get('created_at', 'N/A'))}; "
                     f"CPU {report.get('cpu', 'N/A')}; {report.get('repetitions', 'N/A')} repeats.</p><p>{links} "
                     f'<a href="{backend}.log">Execution log</a></p><p>{escape(run.get("reason", ""))}</p></section>')
    for key in ids:
        row = compared[key]
        cells = [key, row['status']]
        for metric in ('warm_ms', 'warm_tps'):
            m = row['metrics'][metric]
            cells.extend(['N/A'] * 4 if m is None else [number(m['software']), number(m['host']),
                         f"{m['delta']:+.3f}", f"{m['change_percent']:+.2f}%"])
        cells.append('; '.join(row['errors']))
        table.append("<tr>"+"".join(f"<td>{escape(str(c))}</td>" for c in cells)+"</tr>")
    page = '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TxPlane dual-backend performance survey</title><style>body{font:16px/1.7 system-ui;background:#f3f6f9;color:#20364a;margin:0}
main{max-width:1400px;margin:auto;padding:28px}section{background:white;padding:22px;margin:20px 0;border-radius:12px;overflow:auto}
img{width:100%;height:auto}a{color:#087f83;margin-right:16px}table{border-collapse:collapse;width:100%;white-space:nowrap;font-size:13px}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left}</style><main>'''
    page += f"<h1>Software / Host MMU performance survey · {escape(summary['status'])}</h1>"
    if not ids:
        phase = ("Preparation failed before measurement began. " if all(
            summary["backends"][backend].get("phase") == "preparation" for backend in BACKENDS)
            else "No measurements are available. ")
        page += '<section role="alert"><h2>TPS unavailable</h2><p>' + phase + 'Missing data do not imply zero TPS. No delta can be calculated.</p>'
        page += ''.join(f'<p><strong>{backend}</strong>: {escape(summary["backends"][backend].get("reason", "See execution log"))}</p>'
                        for backend in BACKENDS) + '</section>'
    page += ("<p>The software and Host backends run sequentially. The panel includes 20 original scenarios, four native Coin workloads and two shared counters. Actual scope and repeats appear below. "
             "Software MMU defaults to reference-with-step-quiet and Host MMU to host-bounded-segment. A common loop can be selected explicitly. "
             "The comparison includes interpreter loop optimizations. It reports per-workload serial throughput and cannot isolate MMU effects or estimate network, consensus or concurrent throughput.</p>"
             '<p><a href="overview.png">Overview (PNG)</a><a href="overview.svg">SVG</a><a href="performance-report.zip">Full offline package</a>'
             '<a href="summary.json">Run record</a><a href="summary.md">Comparison report</a><a href="comparison.csv">Comparison CSV</a> <a href="comparison.json">Comparison JSON</a></p><p>Delta = H − S. Relative change = (H / S − 1) × 100%. Lower latency or higher TPS favors Host MMU. Deltas require matching outcomes, gas, instructions and inputs.</p>')
    if summary.get('provenance'):
        page += f"<p>Data source: {escape(summary['provenance'])}</p>"
    if comparison['errors']:
        page += '<p>Cannot compare: ' + escape('; '.join(comparison['errors'])) + '</p>'
    page += "".join(items) + '<section><img src="overview.png" alt="Warm latency and throughput by scenario for both backends"></section>'
    page += "<section><h2>Per-scenario comparison</h2><table><tr><th>Scenario</th><th>Comparison status</th><th>S warm ms</th><th>H warm ms</th><th>Latency delta H−S (ms)</th><th>Latency change</th><th>S TPS</th><th>H TPS</th><th>TPS delta H−S</th><th>TPS change</th><th>Reason unavailable</th></tr>" + "".join(table)+"</table></section>"
    page += business_comparison(output, comparison, reports) + '</main></html>'
    (output/"analysis.html").write_text(page)
    (output/"report.html").write_text(page)
    # Include the individual ZIPs (with raw, CSV and rebuild helpers), not a second copy of each raw tree.
    names = ["analysis.html", "report.html", "overview.png", "overview.svg", "summary.json", "summary.md", "comparison.csv", "comparison.json",
             "business-comparison.png", "business-comparison.svg"]
    for backend in BACKENDS:
        names += [f"{backend}.log"]
        names += [f"{backend}/{p.name}" for p in (output/backend).glob("*") if p.is_file()]
    with zipfile.ZipFile(output/"performance-report.zip.tmp", "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            if (output/name).is_file():
                archive.write(output/name, name)
    (output/"performance-report.zip.tmp").replace(output/"performance-report.zip")


def survey(output, repetitions, cpu=None, selected=(), no_build=False, *, rebuild=False, timeout=180, interpreter_loop=None, verbose=False, cpu_prime_ms=250, vm_pgo=True):
    summary = dict(schema="txplane.quick-perf-pair.v1", status="RUNNING", backends={}, repetitions=repetitions,
                   created_at=datetime.now(timezone.utc).isoformat(), performance_gate=False, cpu=cpu, selected=list(selected), cpu_prime_ms=cpu_prime_ms)
    for backend in BACKENDS:
        command = [sys.executable, "-B", str(ROOT/"scripts/quick-perf.py"), "--memory-backend", backend,
                   "--repetitions", str(repetitions), "--timeout", str(timeout), "--cpu-prime-ms", str(cpu_prime_ms), "--output", str(output/backend)]
        command += ["--vm-pgo" if vm_pgo else "--no-vm-pgo"]
        if cpu is not None:
            command += ["--cpu", str(cpu)]
        for case in selected:
            command += ["--case", case]
        if no_build:
            command += ["--no-build"]
        if rebuild:
            command += ["--rebuild"]
        if verbose:
            command += ["--verbose"]
        if interpreter_loop:
            command += ["--interpreter-loop", interpreter_loop]
        print(f"\n=== Quick performance: {backend} ===", flush=True)
        row = dict(status="RUNNING", command=command)
        summary["backends"][backend] = row
        write(output/"summary.json", summary)
        try:
            with (output/f"{backend}.log").open("w") as log:
                code = run_backend(command, log)
            row["exit_code"] = code
            child = json.loads((output/backend/"summary.json").read_text()) if (output/backend/"summary.json").exists() else {}
            error_path = output/backend/"error.json"
            child_error = json.loads(error_path.read_text()) if error_path.exists() else {}
            if code in (-signal.SIGINT, 130) or child_error.get("status") == "INTERRUPTED":
                raise KeyboardInterrupt
            # Reuse the CPU selected by the first child for the second backend.
            if cpu is None and type(child.get('cpu')) is int and child['cpu'] >= 0:
                cpu = child['cpu']
                summary['cpu'] = cpu
            if code == 0 and child.get("status") == "PASS" and child.get("memory_backend") == backend:
                row["status"] = "PASS"
            else:
                row.update(status="FAIL", phase=child_error.get("phase") or ("preparation" if not child else "measurement"),
                    reason=str(child_error.get("error") or f"survey exit={code}; report status={child.get('status', 'missing')}"))
                if error_path.exists():
                    row["error_file"] = f"{backend}/error.json"
        except KeyboardInterrupt:
            row.update(status="INTERRUPTED", reason="survey interrupted; retained backend log")
            summary["status"] = "INTERRUPTED"
            for remaining in BACKENDS:
                summary["backends"].setdefault(remaining, dict(status="NOT_RUN", reason="earlier backend interrupted"))
            write(output/"summary.json", summary)
            print(f"TXPLANE_QUICK_PERF status=INTERRUPTED summary={output/'summary.json'}", flush=True)
            return 130
        except (OSError, ValueError) as error:
            row.update(status="FAIL", phase="supervision", reason=str(error))
        if row["status"] == "FAIL":
            print(f"FAILED {backend} [{row.get('phase', 'unknown')}]: {row['reason']}", flush=True)
        write(output/"summary.json", summary)
    summary["status"] = "PASS" if all(r["status"] == "PASS" for r in summary["backends"].values()) else "FAIL"
    write(output/"summary.json", summary)
    render(output, summary)
    print(f"TXPLANE_QUICK_PERF status={summary['status']} analysis={output/'analysis.html'} png={output/'overview.png'} package={output/'performance-report.zip'}", flush=True)
    return 0 if summary["status"] == "PASS" else 1
