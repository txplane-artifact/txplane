"""Render quick-perf summaries as charts, workload analysis and an offline report.

Report run_next service time separately from end-to-end transaction time. Show fees and effects.
Per-transaction timings do not isolate VM or MMU stages. Diagnostic data cannot replace timed samples.
Usage: python3 -B scripts/quick-perf.py --report target/quick-perf/<existing-run>
Tests: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf_business_report
Redraw older reports using the metrics they recorded. Missing metrics appear as N/A.
"""
from html import escape
import json
import math
from pathlib import Path
import zipfile


COLORS = {"Baseline": "#516176", "Compute": "#7668c6", "Memory": "#367ead",
          "Objects": "#168a86", "Effects": "#b47929", "Calls": "#586aba",
          "Security": "#9d6488", "Host service": "#438463", "Application": "#c47452",
          "Business transaction": "#a06845"}


BUSINESS_CASES = {
    "business-coin-transfer-1": ("Whole Coin payment", "Coin / whole transfer",
        "Accounts 42 and 43 alternate ownership of one native Coin worth 1,200 base units. Each transaction uses its current owner and version and charges the payer's Gas account.",
        "This is a native Coin transfer with no split or change. Each payment counts as one transaction."),
    "business-coin-transfer-3": ("Three-Coin batch payment", "Coin / 3-coin batch",
        "One transaction transfers three native Coins worth 400 base units each (1,200 total). The accounts alternate as payer. One event records the total payment.",
        "This case measures multi-input authorization and amortization of fixed costs. All three Coins count as one transaction."),
    "business-coin-pay-change": ("Split payment with change", "Coin / split and pay",
        "Starting with 10,000 base units, account 42 splits off 120 to pay account 43 each time and retains the change for the next payment.",
        "Splitting creates, updates and transfers real Coins. Balances carry forward from committed state without replenishment or ledger resets."),
    "business-coin-merge-pay": ("Merge and pay", "Coin / merge and pay",
        "Start with a Coin worth 10,000 base units and eight Coins worth 40 each. Each transaction merges one Coin, pays account 43 by splitting off 120 units and retains the change.",
        "Covers merging, deletion of the consumed Coin, splitting and transfer. Business balances and Gas fees are checked separately."),
    "business-transfer-1": ("Legacy single-object transfer", "Legacy object / 1 asset",
        "The v1 workload transfers ownership of a custom object whose payload records a quantity. It predates native Coin payments.",
        "Historical results have no native Coin, split, fee or supply checks."),
    "business-transfer-3": ("Legacy three-object transfer", "Legacy object / 3 assets",
        "The v1 workload transfers three custom objects at once to measure amortized handling. The quantities in their payloads are application data.",
        "Each batch counts as one transaction. This legacy workload measures object transfers only."),
    "business-counter-write": ("Bound counter increment", "Bound counter / write",
        "Read the bound state, increment the counter and commit. Versions and fees advance across these small writes.",
        "Execution checks the binding permissions. Trusted administrator set/delete operations are outside this case."),
    "business-counter-read": ("Bound counter read", "Bound counter / read",
        "Read the business object and return its value using the same writable binding as the write case. Timing includes startup, authorization, execution and charging.",
        "This is a writable grant. Even a read may require write-directory setup. A read still incurs Gas fees, accounted separately from business effects."),
}
BUSINESS_METRICS = ("cold_transaction_ms", "warm_transaction_ms", "warm_transaction_tps",
                    "warm_prepare_ms", "warm_fee", "warm_effects", "warm_events")
COIN_METRICS = ("warm_business_effects", "warm_system_effects", "warm_coin_payment",
                "warm_coin_change", "warm_fee_pool_delta")
COIN_SCOPE = (
    "Amounts use native Coin base units (decimals=9): 1 TX = 10^9 base units, so 1,200 base units = 0.0000012 TX."
    " Coin count and value are separate: transferring a whole Coin transfers the entire object at its current balance. All four cases emit one business event per transaction; the batch event records the total for all three Coins."
    " The native-coin-v2 setup creates a funded native Coin and converts it to Gas via the top-up path."
    " Execution debits the payer's Gas balance and credits the native fee pool. Setup and top-up are outside business transaction TPS."
    " Production deployment is free (fee_settlement=None, Gas=0). Fees and pool changes cover the eight subsequent calls."
    " An independent model checks Coin balances and ownership, Gas balances, the fee pool and supply conservation. The registry mirrors the fee pool for accounting; counting it again would inflate supply."
    " Outside each transaction timer, the run reads fee_pool and registry.version. Their changes measure fee-pool growth and registry updates."
    " These observations are checked against fee receipts and initial/final balances. Continuous TPS includes the gaps for these reads. No full per-transaction snapshots are taken."
)
BUSINESS_SCOPE = (
    "The full transaction window covers request construction, version lookup, submit and run_next. Service time includes VM execution, cleanup, ledger commit and fee settlement."
    " The window excludes deployment, final JSON serialization, RPC, networking, consensus and disk writes."
    " Request preparation = service_start − transaction_start. Service time measures run_next."
    " Full transaction TPS uses the continuous window from transaction_start of call 4 to transaction_end of call 8, including gaps."
    " Service-window TPS is reported separately."
)
BUSINESS_LIMITS = (
    "Cold metrics use the first call in each run. Warm metrics use calls 4–8 in each run, then take the median across independent repeats. The chart shows their medians separately because they need not add up."
    " These windows cannot isolate time spent in Kernel initialization, material validation, HostLoop, MMU operations or cleanup."
    " Receipt effects count distinct changed, created or deleted objects, excluding Gas objects. Business Coin effects and system registry updates outside the receipt are listed separately."
    " Guest receipts therefore cover only a subset of ledger writes."
    " Native fees use Coin base units. Legacy object cases retain their original fee units."
    " If raw data are missing or a case fails, all its business metrics show N/A. Diagnostic measurements are excluded."
    " This serial benchmark does not estimate saturated concurrent throughput, tail latency or statistical significance."
)
PANEL_CHARACTERISTICS = {
    "minimal": "Returns immediately without logging to measure fixed transaction overhead. The contract package itself is not minimal.",
    "fib-10": "Runs the original fixed Fib(10) entry and emits its result event to measure startup and a short computation.",
    "compute-10000": "Long integer loop with branches, multiplication and division, emphasizing Guest instruction execution.",
    "shape-muldiv-1000": "Multiplication- and division-heavy loop measuring arithmetic interpretation.",
    "memory-4-sequential-read": "Sequential reads from 16 KiB of private memory, including Guest initialization.",
    "memory-4-permuted-increment": "Permuted reads and writes over 16 KiB of private memory, including Guest initialization.",
    "imported-4-sequential-read": "Reads a write-authorized object to exercise authorization and access.",
    "imported-4-same-store": "Stores the existing value; write evidence and dirty tracking may still be required.",
    "imported-16-sparse-increment": "Writes once per page in a 64 KiB object to exercise sparse writes and page maintenance.",
    "updates-4": "Updates an entire persistent 16 KiB object and advances its version on each transaction.",
    "create-8": "Creates and hands off eight objects per transaction. Ledger growth also contributes to cold/warm differences.",
    "events-4-128": "Commits four 128 B events and their effects. Network delivery is excluded.",
    "d1-separate-c8-b4": "Eight cross-domain calls and a read-only scan of a 4 B object, emphasizing domain switching.",
    "d2-partial-c8-b4": "Partial same-domain loading with comparable call work to examine loading and domain-switch costs.",
    "d2-full-c8-b4": "Full same-domain loading exercises a larger load set.",
    "d3-static-c8-b4": "Static calls within one member provide the call-mechanism control.",
    "security-call-enter-checked-allow": "Adds a real CALL_ENTER security module check to the same Fib entry.",
    "security-tx-effect-check-checked-allow": "Adds a real TX_EFFECT_CHECK effect check to the same Fib entry.",
    "function-known-pair": "Dynamic KCALL, FUNCTION module dispatch and Host SHA256.",
    "market-swap-series-8": "Successive swaps involving the wallet, pool and position, with version updates, fees and events.",
}


def number(value, digits=2):
    return "N/A" if value is None else f"{value:,.{digits}f}"


def business_rows(report):
    """Use timed summary metrics only. A missing required field makes the entire business row unavailable."""
    rows = []
    for case in report["cases"]:
        if case.get("batch") != "business" and case["id"] not in BUSINESS_CASES:
            continue
        info = BUSINESS_CASES.get(case["id"], (case.get("label", case["id"]), case["id"],
                                             case.get("description", "Unregistered workload"), "Check the frozen workload definition."))
        errors = list(case.get("errors", []))
        if case.get("status") != "PASS":
            errors.append("Scenario did not pass all checks")
        coin = case["id"].startswith("business-coin-")
        if coin and case.get("business_model") != "native-coin-v2":
            errors.append("Missing or incorrect native Coin model; expected native-coin-v2")
        fields = (*BUSINESS_METRICS, "warm_ms", "warm_tps", "warm_gas", *(COIN_METRICS if coin else ()))
        for key in fields:
            value = case.get(key)
            positive = key in ("cold_transaction_ms", "warm_transaction_ms", "warm_transaction_tps", "warm_ms", "warm_tps")
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or (value <= 0 if positive else value < 0)):
                errors.append(f"Missing or invalid timed metric {key}")
        available = not errors
        row = {"id": case["id"], "name": info[0], "plot_name": info[1], "principle": info[2],
               "limit": info[3], "status": "PASS" if available else "N/A", "errors": errors,
               "coin": coin,
               **{key: case.get(key) if available else None for key in fields}}
        for key in COIN_METRICS:
            row.setdefault(key, None)
        for key in ("cold_transaction_ms", "warm_transaction_ms", "warm_prepare_ms", "warm_transaction_tps"):
            for suffix in ("_min", "_max"):
                value = case.get(key + suffix)
                row[key + suffix] = (value if available and type(value) in (int, float)
                                    and math.isfinite(value) and value >= 0 else None)
        rows.append(row)
    return rows


def panel_characteristics_html(report):
    rows = [(row["id"], PANEL_CHARACTERISTICS[row["id"]]) for row in report["cases"]
            if row["id"] in PANEL_CHARACTERISTICS]
    if not rows:
        return ""
    return ("<section><h2>What each scenario measures</h2>"
            "<p>These scenarios all exercise the full run_next service path with different workloads."
            " Full transaction metrics appear only when collected. Cross-scenario timing differences cannot isolate a single mechanism.</p>"
            "<table><thead><tr><th>Scenario</th><th>Workload and interpretation</th></tr></thead><tbody>"
            + "".join(f"<tr><td>{escape(identity)}</td><td>{escape(text)}</td></tr>" for identity, text in rows)
            + "</tbody></table></section>")


def business_findings(rows):
    findings = []
    valid = {row["id"]: row for row in rows if row["status"] == "PASS"}
    for row in rows:
        if row["status"] != "PASS":
            findings.append(f"{row['name']}: N/A; {'; '.join(row['errors'])}.")
            continue
        findings.append(
            f"{row['name']}: warm full transaction {number(row['warm_transaction_ms'])} ms, "
            f"{number(row['warm_transaction_tps'])} TPS; service {number(row['warm_ms'])} ms, "
            f"request preparation {number(row['warm_prepare_ms'], 3)} ms. Warm full transaction range across repeats: "
            f"{number(row['warm_transaction_ms_min'])}–{number(row['warm_transaction_ms_max'])} ms; "
            f"fee per transaction {number(row['warm_fee'])}, receipt effect objects {number(row['warm_effects'])}, "
            f"events {number(row['warm_events'])}.")
        if row["coin"]:
            findings.append(
                f"{row['name']}: each transaction delivers {number(row['warm_coin_payment'])} Coin base units;"
                f" mean warm change balance after payment: {number(row['warm_coin_change'])} base units;"
                f" business effect objects {number(row['warm_business_effects'])}, system effect objects {number(row['warm_system_effects'])}."
                f" Scalar reads outside the timer show a fee pool delta of about {number(row['warm_fee_pool_delta'])} base units/transaction, checked independently against receipts and opening/closing balances."
                " Payment, change and fees measure different quantities. A whole-Coin transfer without a split has zero change.")
    for prefix, unit in (("business-coin-transfer-", "Coin"), ("business-transfer-", "asset")):
        one, three = (valid.get(prefix + str(count)) for count in (1, 3))
        if one and three:
            one_unit, three_unit = one["warm_transaction_ms"], three["warm_transaction_ms"] / 3
            findings.append(
                f"Batch amortization: the single-{unit} case takes about {number(one_unit)} ms/{unit}; the three-{unit} case takes about "
                f"{number(three_unit)} ms/{unit} (normalized by objects per transaction). This compares amortization across similar workloads."
                " It does not isolate individual stage savings or measure the TPS of three independent transactions.")
    split, merge = (valid.get(key) for key in ("business-coin-pay-change", "business-coin-merge-pay"))
    if split and merge:
        delta = merge["warm_transaction_ms"] - split["warm_transaction_ms"]
        findings.append(
            f"Split and merge both pay 120 base units per transaction. The warm full transaction difference (merge minus split) is {delta:+.3f} ms."
            " The merge case also processes an extra input, merge and deletion effects. This difference measures the whole workload rather than the exclusive cost of join.")
    return findings


def source_commit_label(report, length=None):
    """Use working-tree status captured during measurement, including on offline redraw."""
    commit = str(report.get("source_commit", "N/A"))
    if length is not None:
        commit = commit[:length]
    return commit + (" + working tree" if report.get("source_status") else "")


def render_business(output, report):
    """Render the business chart and analysis alongside the original service-window results."""
    rows = business_rows(report)
    if not rows:
        return ""
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    n = len(rows)
    has_coin = any(row["coin"] for row in rows)
    fig = plt.figure(figsize=(17, max(9, 5.8 + .65 * n) + (2.4 if has_coin else 0)), facecolor="#f5f7fa")
    heights = [max(3, .65 * n), 2.0] + ([1.8] if has_coin else [])
    grid = fig.add_gridspec(len(heights), 2, height_ratios=heights,
                           left=.21, right=.96, top=.80, bottom=.18, wspace=.30, hspace=.48)
    time_axis, tps_axis = fig.add_subplot(grid[0, 0]), fig.add_subplot(grid[0, 1])
    colors = ("#168a86", "#db9650", "#596cb1")
    fields = ("warm_ms", "warm_prepare_ms", "warm_transaction_ms")
    max_time = max([row[key] for row in rows for key in fields if row[key] is not None] or [1])
    max_tps = max([row["warm_transaction_tps"] for row in rows if row["warm_transaction_tps"] is not None] or [1])
    for axis, title in ((time_axis, "SERVICE / PREPARATION / FULL TRANSACTION"),
                        (tps_axis, "FULL TRANSACTION THROUGHPUT")):
        axis.set_title(title, fontsize=10, loc="left", pad=12, weight="bold")
        axis.set_ylim(n - .5, -.6)
        axis.set_axisbelow(True)
        axis.grid(axis="x", alpha=.18)
        for spine in axis.spines.values():
            spine.set_visible(False)
    time_axis.set_yticks(range(n), [row["plot_name"] for row in rows])
    tps_axis.set_yticks([])
    time_axis.set_xlim(0, max_time * 1.3)
    tps_axis.set_xlim(0, max_tps * 1.32)
    time_axis.set_xlabel("ms / transaction; lower is faster")
    tps_axis.set_xlabel("successful transactions / second; higher is faster")
    for index, row in enumerate(rows):
        if row["status"] != "PASS":
            for axis in (time_axis, tps_axis):
                axis.text(.02, index, "N/A - incomplete timing evidence", color="#ad4141",
                          transform=axis.get_yaxis_transform(), va="center", fontsize=9)
            continue
        for offset, key, color in zip((-.24, 0, .24), fields, colors):
            value = row[key]
            time_axis.barh(index + offset, value, height=.20, color=color)
            time_axis.text(value + max_time * .015, index + offset, number(value, 3), va="center", fontsize=8)
        value = row["warm_transaction_tps"]
        tps_axis.barh(index, value, height=.45, color=colors[2])
        tps_axis.text(value + max_tps * .02, index, f"{number(value)} TPS", va="center", fontsize=9)
    table_axis = fig.add_subplot(grid[1, :])
    table_axis.axis("off")
    table_axis.set_title("BUSINESS WORK / FEES PER TRANSACTION", loc="left", fontsize=10, pad=14, weight="bold")
    work_columns = ["warm_gas", "warm_fee", "warm_effects"]
    work_labels = ["Scenario", "Gas / tx", "Fee units / tx", "Receipt effects / tx"]
    widths = [.28, .16, .18, .22, .16]
    if has_coin:
        work_columns += ["warm_business_effects", "warm_system_effects"]
        work_labels += ["Coin effects / tx", "System effects / tx"]
        widths = [.24, .13, .14, .13, .13, .13, .10]
    work_columns += ["warm_events"]
    work_labels += ["Events / tx"]
    table = table_axis.table(cellText=[[row["plot_name"], *(number(row[key]) for key in work_columns)] for row in rows],
                            colLabels=work_labels, cellLoc="center", loc="center", colWidths=widths)
    table.auto_set_font_size(False)
    table.set_fontsize(9)
    table.scale(1, 1.65)
    for (r, _), cell in table.get_celld().items():
        cell.set_edgecolor("white")
        cell.set_facecolor("#dfeaf1" if r == 0 else "#f1f5f8" if r % 2 else "white")
    if has_coin:
        financial_axis = fig.add_subplot(grid[2, :])
        financial_axis.axis("off")
        financial_axis.set_title("NATIVE COIN ECONOMY / INDEPENDENT ENDPOINT CONSERVATION", loc="left", fontsize=10, pad=14, weight="bold")
        finance = financial_axis.table(cellText=[[row["plot_name"], number(row["warm_coin_payment"]),
                            number(row["warm_coin_change"]), number(row["warm_fee_pool_delta"])] for row in rows],
                            colLabels=["Scenario", "Payment base units / tx", "Change balance (base units)", "Fee-pool base units / tx"],
                            cellLoc="center", loc="center", colWidths=[.29, .22, .26, .23])
        finance.auto_set_font_size(False)
        finance.set_fontsize(9)
        finance.scale(1, 1.65)
        for (r, _), cell in finance.get_celld().items():
            cell.set_edgecolor("white")
            cell.set_facecolor("#dcefe8" if r == 0 else "#f1f5f8" if r % 2 else "white")
    fig.text(.035, .955, "TXPLANE / BUSINESS TRANSACTION SURVEY", fontsize=21, weight="bold", color="#142d40")
    fig.text(.035, .919,
             f"{package_backend(report)} | commit {source_commit_label(report, 12)} | CPU {report.get('cpu', 'N/A')} | "
             f"{report.get('repetitions', 'N/A')} repeats | {report.get('created_at', 'N/A')}", fontsize=10, color="#607486")
    fig.legend(handles=[Patch(color=color, label=label) for color, label in zip(colors,
               ("Service: run_next", "Preparation: construct / resolve / submit", "Full transaction"))],
               loc="upper left", bbox_to_anchor=(.03, .90), ncol=3, frameon=False, fontsize=10)
    fig.text(.035, .105,
             "Full transaction: construct / version lookup / submit / run_next (VM, cleanup, ledger, fee). "
             "Excludes deployment, final JSON, RPC, consensus and disk persistence.\n"
             "Bars are separate medians, not additive stages. These windows do not resolve Kernel / VM / MMU internals. "
             "Full-transaction TPS includes inter-call gaps.\n"
             "Effects = unique changed / created / deleted objects, excluding Gas objects. "
             "Coin business effects and system registry effects are separate; fees are not fiat currency.\n"
             + ("Native fee-pool / registry-version scalar reads are outside per-tx timers; continuous TPS includes those gaps. No per-step full snapshots."
                + "\nCoin amounts / fees use base units: 1 TX = 1e9 base units. A Coin object is not one TX. All four cases emit one event / tx."
                if has_coin else "Legacy object transfers are not native Coin payments. Diagnostic times never fill missing timing data."),
             color="#607486", fontsize=9, linespacing=1.7)
    fig.savefig(output / "business-overview.png", dpi=160, facecolor=fig.get_facecolor())
    fig.savefig(output / "business-overview.svg", facecolor=fig.get_facecolor())
    plt.close(fig)
    findings = business_findings(rows)
    provenance_note = ("The measured tree had uncommitted changes. The commit identifies its base. See source_status in summary.json and the build manifest for exact provenance."
                       if report.get("source_status") else "")
    lines = ["# End-to-end business transaction performance", "", f"Backend: {package_backend(report)}; commit: `{source_commit_label(report)}`; "
             f"Recorded: {report.get('created_at', 'N/A')}; CPU: {report.get('cpu', 'N/A')}; independent repeats: {report.get('repetitions', 'N/A')}.",
             "", *([provenance_note, ""] if provenance_note else []), BUSINESS_SCOPE, "", BUSINESS_LIMITS, "", *([COIN_SCOPE, ""] if has_coin else []),
             "| Scenario | Status | Cold full ms | Warm full ms | Full TPS | Service ms | Preparation ms | Fee/tx | Receipt effect objects/tx | Events/tx |",
             "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    columns = ("cold_transaction_ms", "warm_transaction_ms", "warm_transaction_tps", "warm_ms", "warm_prepare_ms",
               "warm_fee", "warm_effects", "warm_events")
    for row in rows:
        lines.append(f"| {row['id']} | {row['status']} | " + " | ".join(
            number(row[key], 3 if key == "warm_prepare_ms" else 2) for key in columns) + " |")
    financial_html = ""
    if has_coin:
        headings = ("Scenario", "Business Coin effects/tx", "System mirror updates/tx", "Payment (base units)/tx", "Change after payment (base units)", "Measured fee pool delta (base units)/tx")
        lines += ["", "## Native Coin accounting", "", "| " + " | ".join(headings) + " |",
                  "| --- | ---: | ---: | ---: | ---: | ---: |"]
        for row in rows:
            lines.append("| " + row["id"] + " | " + " | ".join(number(row[key]) for key in COIN_METRICS) + " |")
        financial_html = ("<h3>Native Coin accounting</h3><p>" + escape(COIN_SCOPE) + "</p><table><thead><tr>"
                          + "".join(f"<th>{escape(heading)}</th>" for heading in headings) + "</tr></thead><tbody>"
                          + "".join("<tr><td>" + escape(row["name"]) + "</td>"
                                    + "".join(f"<td>{number(row[key])}</td>" for key in COIN_METRICS) + "</tr>" for row in rows)
                          + "</tbody></table>")
    lines += ["", "## Workload definitions and limits", ""]
    lines += [f"- **{row['name']}** (`{row['id']}`): {row['principle']} {row['limit']}" for row in rows]
    lines += ["", "## Observations", "", *["- " + text for text in findings], ""]
    (output / "business-analysis.md").write_text("\n".join(lines), encoding="utf-8")
    table_html = "<table><thead><tr>" + "".join(f"<th>{name}</th>" for name in
        ("Scenario", "Status", "Cold full ms", "Warm full ms", "Full TPS", "Service ms", "Preparation ms", "Fee/tx", "Receipt effect objects/tx", "Events/tx"))
    table_html += "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in
        (row["name"], row["status"], *(number(row[key], 3 if key == "warm_prepare_ms" else 2) for key in columns))) + "</tr>" for row in rows) + "</tbody></table>"
    return ("<section><h2>End-to-end business transaction performance</h2>"
            + ("<p>" + escape(provenance_note) + "</p>" if provenance_note else "")
            + "<p>" + escape(BUSINESS_SCOPE) + "</p>"
            '<p><a href="business-overview.png">Business chart (PNG)</a> · <a href="business-overview.svg">Business chart (SVG)</a> · '
            '<a href="business-analysis.md">Business analysis (Markdown)</a></p>'
            '<img src="business-overview.png" alt="Business transaction service time, request preparation, full transaction latency, TPS, fees and effects">'
            + table_html + financial_html + "".join(f"<p><strong>{escape(row['name'])}</strong>: {escape(row['principle'])} {escape(row['limit'])}</p>" for row in rows)
            + "<h3>Observations</h3>" + "".join(f"<p>{escape(text)}</p>" for text in findings)
            + "<p>" + escape(BUSINESS_LIMITS) + "</p></section>")


def render(output, report):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator
    output = Path(output)
    rows = report["cases"]
    host_mmu = report.get("memory_backend") == "host-mmu"
    backend_label = "Host MMU" if host_mmu else "Software MMU"
    backend_display = "Host MMU (host mappings)" if host_mmu else "Software MMU"
    loop_label = report.get("interpreter_loop", "reference-with-step-quiet")
    timing_build = report.get("timing_build")
    host_builds = [timing_build] if timing_build else report.get("builds", {}).values()
    measurement_build = any("workload-measurement" in build.get("host_build", {}).get("features", [])
                            for build in host_builds)
    production_build = timing_build is not None and not measurement_build
    build_label = ("Production build · observers not compiled" if production_build else
                   "workload-measurement enabled" if measurement_build else "see build configuration")
    if "vm_pgo" in report:
        build_label += " · PGO " + ("on" if report["vm_pgo"]["enabled"] else "off")
    build_note = ("This build enables workload-measurement. Even with detailed diagnostics disabled, compiled observers and evidence handling add overhead."
                  " Its TPS cannot be compared directly with a standard riscv32-vm build or adjusted by one factor across workloads."
                  if measurement_build else
                  "The timing driver uses a standard build pinned to one memory backend. Chain, VM, Host cost and MMU observers are compiled out. Diagnostics run in a separate binary."
                  " Diagnostic timings are excluded from TPS and cold/warm latency. Each timed transaction is checked against its receipt, state, instruction count and Gas."
                  if production_build else "See the provenance and measurement configuration below. Compare build features before interpreting differences.")
    if "vm_pgo" in report:
        pgo = report["vm_pgo"]
        build_note += " PGO " + ("on (optimized with a training profile and no sampling instrumentation)." if pgo["enabled"] else "off (reference build).")
        if pgo.get("profile_sha256"):
            build_note += " profile SHA256: " + pgo["profile_sha256"] + "."
    prime_ms = report.get("cpu_conditioning", {}).get("milliseconds", 0)
    prime_scope = "round" if report.get("cpu_conditioning", {}).get("policy") == "fixed-host-cpu-time-per-round" else "driver"
    build_label += f" · CPU prime {prime_ms} ms/{prime_scope}"
    build_note += (f" Per {prime_scope} , CPU warm-up lasts {prime_ms} ms outside the Guest window."
                   " Cold refers to the first call after deployment in a new process. Compare runs with the same CPU warm-up policy.")
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                        "svg.fonttype": "none", "axes.unicode_minus": False})
    n = len(rows)
    height = max(7.0, 3.3 + n * 0.52)
    fig, (latency, throughput) = plt.subplots(1, 2, figsize=(16, height),
                                           gridspec_kw={"width_ratios": [1.17, 1]})
    fig.patch.set_facecolor("#f5f7fa")
    fig.subplots_adjust(left=.265, right=.955, top=1 - 2.05 / height, bottom=1.15 / height, wspace=.25)
    fig.text(.035, 1 - .47 / height, "TXPLANE  /  QUICK PERFORMANCE SURVEY", color="#142d40", fontsize=22, weight="bold")
    fig.text(.035, 1 - .86 / height,
        f"{backend_label}  ·  {build_label}  ·  commit {source_commit_label(report, 8)}  ·  CPU {report['cpu']}  ·  {report['repetitions']} repeats",
        color="#607486", fontsize=11)
    passed = sum(r["status"] == "PASS" for r in rows)
    fig.text(.035, 1 - 1.26 / height,
        f"{passed}/{n} scenarios valid   |   1 cold + 2 warmup + 5 warm calls / repeat   |   {loop_label}   |   Run {report.get('measurement_seconds', 0):.1f} s",
        color="#607486", fontsize=10)
    cold_color, warm_color = "#db9650", "#168a86"
    max_latency = max([r[k] for r in rows for k in ("cold_ms", "warm_ms") if r[k] is not None] or [1])
    max_tps = max([r["warm_tps"] for r in rows if r["warm_tps"] is not None] or [1])
    for axis, title in ((latency, "SERVICE TIME  ·  ms / transaction"), (throughput, "WARM THROUGHPUT  ·  successful tx/s")):
        axis.set_facecolor("white")
        axis.set_title(title, loc="left", fontsize=11, fontweight="bold", pad=20, color="#243c50")
        axis.set_ylim(n - .45, -.65)
        axis.set_axisbelow(True)
        axis.grid(axis="x", color="#e9edf1", linewidth=.7)
        axis.xaxis.set_major_locator(MaxNLocator(4))
        axis.tick_params(axis="both", length=0, colors="#718194", labelsize=9)
        for spine in axis.spines.values():
            spine.set_visible(False)
        for i in range(n):
            if i % 2 == 0:
                axis.axhspan(i - .49, i + .49, color="#f7f9fb", zorder=0)
    latency.set_yticks(range(n), [r.get("label", r["id"]) for r in rows])
    throughput.set_yticks([])
    latency.set_xlim(0, max_latency * 1.28)
    throughput.set_xlim(0, max_tps * 1.26)
    latency.set_xlabel("Lower is faster", labelpad=12, color="#607486")
    throughput.set_xlabel("Higher is faster", labelpad=12, color="#607486")
    for i, row in enumerate(rows):
        color = COLORS.get(row["group"], "#607486")
        latency.get_yticklabels()[i].set_color(color)
        if row["status"] != "PASS":
            for axis in (latency, throughput):
                axis.text(.025, i, "FAILED — see raw logs", transform=axis.get_yaxis_transform(),
                          color="#b54747", fontsize=9, va="center")
            continue
        for delta, key, bar_color, label in ((-.16, "cold_ms", cold_color, "First invocation"), (.16, "warm_ms", warm_color, "After warmup")):
            value = row[key]
            latency.barh(i + delta, value, height=.25, color=bar_color, alpha=.92,
                         label=label if i == 0 else None, zorder=3)
            latency.text(value + max_latency * .018, i + delta, number(value), va="center", fontsize=8, color="#334a5c")
        value = row["warm_tps"]
        throughput.barh(i, value, height=.45, color=color, alpha=.85, zorder=3)
        throughput.text(value + max_tps * .022, i, number(value, 1), va="center", fontsize=9, color="#243c50", weight="bold")
    from matplotlib.patches import Patch
    latency.legend(handles=[Patch(color=cold_color, label="Cold: first invocation"),
                            Patch(color=warm_color, label="Warm: calls 4–8")], loc="lower left",
                   bbox_to_anchor=(0, 1.005), ncol=2, frameon=False, fontsize=8)
    fig.text(.035, .36 / height,
        "Each value is the median across independent repeats. Cold excludes deployment; warm reuses the process / ledger / Factory.\n"
        "OS caches are not flushed. Warm does not imply a resident Kernel VM. No mixed-workload aggregate TPS or tail-latency claim.",
        color="#718194", fontsize=9, linespacing=1.6)
    fig.savefig(output / "overview.png", dpi=160, facecolor=fig.get_facecolor())
    fig.savefig(output / "overview.svg", facecolor=fig.get_facecolor())
    plt.close(fig)
    body = []
    for row in rows:
        error = "; ".join(row.get("errors", []))
        body.append("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in (
            row["group"], row.get("label", row["id"]), row["id"], row["status"], number(row["cold_ms"]),
            number(row["warm_ms"]), number(row["warm_tps"], 1),
            f"{number(row['cold_ms_min'])}–{number(row['cold_ms_max'])}",
            f"{number(row['warm_ms_min'])}–{number(row['warm_ms_max'])}", error)) + "</tr>")
    html = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TxPlane · Quick performance survey</title><style>
*{box-sizing:border-box} body {margin:0;background:#f3f6f9;color:#20364a;font:15px/1.7 system-ui,sans-serif}
main {max-width:1500px;margin:auto;padding:48px 32px} small,.muted {color:#6b7c8d} h1 {font-size:34px;letter-spacing:-1px;margin:8px 0}
.eyebrow {font-size:12px;letter-spacing:3px;color:#168a86;font-weight:700}.cards {display:flex;gap:18px;margin:28px 0}
.card {flex:1;background:#fff;padding:20px 24px;border:1px solid #e4eaf0;border-radius:14px}.card strong {display:block;font-size:25px}
section {background:white;border:1px solid #e4eaf0;border-radius:16px;margin:24px 0;padding:24px;overflow:auto}
img {display:block;width:100%;height:auto} a {color:#167c81;text-decoration:none} nav {display:flex;gap:22px;flex-wrap:wrap}
table {border-collapse:collapse;white-space:nowrap;width:100%;font-size:13px} th {text-align:left;background:#edf3f6;color:#526c80}
td,th {padding:11px 13px;border-bottom:1px solid #e8eef3} tbody tr:nth-child(even){background:#f8fafc} td:nth-child(n+5){font-variant-numeric:tabular-nums}
input {padding:10px 14px;border:1px solid #d6e1e9;border-radius:8px;width:330px;max-width:100%;margin-bottom:18px}
code {font-size:12px} details {margin:14px 0} pre {overflow:auto;background:#f7f9fb;padding:18px;font-size:12px}
@media(max-width:700px){main{padding:24px 12px}.cards{display:block}.card{margin:10px 0}h1{font-size:27px}}
</style><main><div class="eyebrow">TXPLANE / ENGINEERING SNAPSHOT</div><h1>Quick performance survey · BACKEND_PLACEHOLDER</h1>
<p class="muted">COMMIT_PLACEHOLDER · DATE_PLACEHOLDER · CPU CPU_PLACEHOLDER · REPEATS_PLACEHOLDER independent repeats</p>
<p class="muted">Interpreter loop: LOOP_PLACEHOLDER</p>
<p><strong>Build configuration:</strong> BUILD_NOTE_PLACEHOLDER</p>
<div class="cards"><div class="card"><small>Passing scenarios</small><strong>PASS_PLACEHOLDER</strong></div>
<div class="card"><small>Per scenario per repeat</small><strong>1 cold + 2 warm-up + 5 warm</strong></div>
<div class="card"><small>Sampling and correctness checks (excluding builds)</small><strong>TIME_PLACEHOLDER s</strong></div></div>
<nav><a href="summary.csv">Summary CSV</a><a href="transactions.csv">Raw transactions CSV</a><a href="sequences.csv">Per-repeat CSV</a>
<a href="summary.json">Configuration and provenance JSON</a><a href="overview.svg">Vector chart (SVG)</a><a href="overview.png">Chart (PNG)</a></nav>
<section><img src="overview.png" alt="Cold and warm service latency and warm throughput (TPS)"></section>
<section><h2>Measurement method</h2><p>Cold is the first invocation after deployment in a new process. Warm covers calls 4–8 in the same process, ledger and Factory.
OS file caches are retained. Warm calls do not imply a resident Kernel VM. Object versions and market balances advance, and create workloads accumulate objects.</p>
<p>Per-call latency measures <code>run_next</code> service time, including preparation, loading, VM execution and commit. It excludes compilation, deployment and result serialization.
TPS = five successful calls divided by elapsed time from service start of call 4 to service end of call 8, including gaps.
Compute each repeat separately, then take the median. Ranges show repeat minima and maxima. Each workload has its own TPS.</p>
<p>This survey does not estimate p95/p99, confidence intervals or automatic regression thresholds. Failed cases show N/A. Raw requests, receipts and logs are in raw/.</p></section>
<section><h2>Results by scenario</h2><input id="filter" placeholder="Filter by scenario, category or status"><table><thead><tr>
<th>Category</th><th>Scenario</th><th>Workload ID</th><th>Status</th><th>Cold ms</th><th>Warm ms</th><th>Warm TPS</th>
<th>Cold ms range</th><th>Warm ms range</th><th>Error</th></tr></thead><tbody>ROWS_PLACEHOLDER</tbody></table></section>
<details><summary>Provenance and measurement configuration</summary><pre>JSON_PLACEHOLDER</pre></details>
<small>Generated locally · Quick survey results are stored separately from formal experiment results</small></main>
<script>document.querySelector('#filter').addEventListener('input',e=>{let q=e.target.value.toLowerCase();
document.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q))});</script></html>"""
    replacements = {"COMMIT_PLACEHOLDER": escape(source_commit_label(report, 12)), "DATE_PLACEHOLDER": escape(report["created_at"]),
        "BACKEND_PLACEHOLDER": backend_display, "LOOP_PLACEHOLDER": escape(loop_label),
        "CPU_PLACEHOLDER": str(report["cpu"]), "REPEATS_PLACEHOLDER": str(report["repetitions"]),
        "PASS_PLACEHOLDER": f"{passed} / {n}", "TIME_PLACEHOLDER": number(report.get("measurement_seconds", 0), 1),
        "ROWS_PLACEHOLDER": "".join(body), "BUILD_NOTE_PLACEHOLDER": escape(build_note),
        "JSON_PLACEHOLDER": escape(json.dumps(report, ensure_ascii=False, indent=2))}
    for token, value in replacements.items():
        html = html.replace(token, value)
    html = html.replace('<nav>', '<nav><a href="analysis.html">Results analysis</a>'
                        f'<a href="{package_backend(report)}-report.zip">Offline report package</a>', 1)
    business = render_business(output, report)
    if business:
        html = html.replace("<section><img", business + "<section><img", 1)
    (output / "report.html").write_text(html)
    valid = [r for r in rows if r["status"] == "PASS"]
    findings = [f"This run: {passed}/{n} scenarios passed. Failed scenarios remain N/A without extrapolation from surviving samples."]
    for key, label in (("minimal", "Minimal return"), ("d1-separate-c8-b4", "Eight separate-domain calls"),
                       ("market-swap-series-8", "Market swap series")):
        row = next((r for r in valid if r["id"] == key), None)
        if row:
            findings.append(f"{label}: warm latency {number(row['warm_ms'])} ms, {number(row['warm_tps'], 1)} TPS; "
                            f"warm latency range across repeats: {number(row['warm_ms_min'])}–{number(row['warm_ms_max'])} ms.")
    if valid:
        slow = max(valid, key=lambda r: r["warm_ms"])
        findings.append(f"The highest warm latency in this panel was {slow.get('label', slow['id'])} ({number(slow['warm_ms'])} ms)."
                        " This is the total workload cost. Cross-scenario differences cannot isolate a single mechanism.")
    analysis = "<section><h2>Results analysis</h2>" + "".join(f"<p>{escape(f)}</p>" for f in findings)
    analysis += ("<p>Measurements cover serial transactions on one engine. Concurrent saturation, network and consensus throughput are outside scope."
                 " Cold and warm values come from per-repeat windows. They do not establish tail latency or statistical significance.</p></section>")
    analysis += panel_characteristics_html(report)
    (output / "analysis.html").write_text(html.replace("<section>", analysis + "<section>", 1))
    write_package(output, report)


def package_backend(report):
    # Historical observed surveys used this name; preserve their build labels.
    backend = report.get("memory_backend", "software-mmu")
    return "software-mmu" if backend == "software-guest-memory" else backend


def write_package(output, report):
    """Portable report plus raw; excludes build caches and previous ZIPs."""
    backend = package_backend(report)
    if backend not in ("software-mmu", "host-mmu"):
        raise ValueError("unknown report backend")
    (output / "quick_perf_report.py").write_bytes(Path(__file__).read_bytes())
    requirements = Path(__file__).with_name("quick-perf-requirements.txt")
    if requirements.exists():
        (output / requirements.name).write_bytes(requirements.read_bytes())
    (output / "rebuild-report.py").write_text(
        "import json\nfrom pathlib import Path\nfrom quick_perf_report import render\n"
        "root = Path(__file__).resolve().parent\nrender(root, json.loads((root/'summary.json').read_text()))\n")
    names = ("report.html", "analysis.html", "overview.png", "overview.svg", "summary.json", "summary.csv",
             "transactions.csv", "sequences.csv", "preparation.log", "quick_perf_report.py", "quick-perf-requirements.txt", "rebuild-report.py")
    if business_rows(report):
        names += ("business-overview.png", "business-overview.svg", "business-analysis.md")
    files = [output / name for name in names if (output / name).is_file()]
    files += [p for p in sorted((output / "raw").rglob("*")) if p.is_file()]
    target = output / f"{backend}-report.zip"
    temporary = target.with_suffix(".zip.tmp")
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.relative_to(output))
    temporary.replace(target)
