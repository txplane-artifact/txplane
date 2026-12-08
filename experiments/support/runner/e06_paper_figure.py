"""Render E06 source data in separate clock domains; never scale diagnostics to production."""

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from e06_edges import digest
from e06_publication import FIGURE

NAMES = {
    "minimal": "Minimal",
    "d1-eight": "D1 · 8 cross-domain calls",
    "g4-split-use-merge-8": "G4 · Coin ×8",
    "g5-n64": "G5 · N64",
    "g6-reuse": "G6 · cache reuse",
    "g6-bypass": "G6 · cache bypass",
    "g3-mixed-1m": "G3 · security, 1 MiB",
}
MACROS = dict(zip(NAMES, ["Minimal", "DOne", "Coin", "GFive", "Reuse", "Bypass", "Security"]))
PALETTE = {
    "Startup / ABI": "#587a9c",
    "Trap / frame": "#90b9cc",
    "Grants / settlement": "#e2a74e",
    "Parent restore": "#bd7d37",
    "Hooks / provider ABI": "#8074a6",
    "Module body": "#8e3d77",
    "Coin / context": "#378e80",
    "Objects / effects": "#70b5a1",
    "Unclassified": "#d4d7db",
}
GROUP = {
    "admission": "Startup / ABI",
    "abi": "Startup / ABI",
    "dispatch": "Trap / frame",
    "frame": "Trap / frame",
    "grant": "Grants / settlement",
    "settlement": "Grants / settlement",
    "restore": "Parent restore",
    "hook": "Hooks / provider ABI",
    "provider_abi": "Hooks / provider ABI",
    "coin": "Coin / context",
    "context": "Coin / context",
    "objects": "Objects / effects",
    "effects": "Objects / effects",
    "unclassified": "Unclassified",
}


def read_rows(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def save(fig, directory, stem):
    import matplotlib as mpl

    with mpl.rc_context({"svg.hashsalt": "txplane-e06"}):
        for ext, meta in (("png", {}), ("pdf", {"CreationDate": None}), ("svg", {"Date": None})):
            fig.savefig(directory / f"{stem}.{ext}", dpi=180, metadata=meta, bbox_inches="tight")


def draw(directory):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    d = Path(directory) / "derived"
    source = [
        "transactions.csv",
        "kernel-costs.csv",
        "requests.csv",
        "modules.csv",
        "comparisons.csv",
        "operations.csv",
        "coverage.json",
        "paper-numbers.csv",
        "production-blocks.csv",
    ]
    if (d / "unclassified-intervals.csv").is_file():
        source.append("unclassified-intervals.csv")
    txs = {r["case"]: r for r in read_rows(d / "transactions.csv") if r["selected"] == "True"}
    keys = {r["case"]: r for r in read_rows(d / "paper-numbers.csv")}
    gates = json.loads((d / "coverage.json").read_bytes())
    cases = list(FIGURE) + ["g3-mixed-1m", "g6-bypass"]
    costs = defaultdict(Counter)
    for r in read_rows(d / "kernel-costs.csv"):
        name = r["mechanism"]
        if r["level"] == "family" and r["ordinal"] == txs[r["case"]]["ordinal"]:
            group = "Module body" if name.startswith("module.") else GROUP[name]
            costs[r["case"]][group] += int(r["sparse_exclusive_ns"])
    fig, (a, b, c) = plt.subplots(
        1, 3, figsize=(13, 5.0), gridspec_kw={"width_ratios": [1.45, 1, 1.8]}, sharey=True
    )
    plt.subplots_adjust(left=0.175, right=0.985, top=0.78, bottom=0.28, wspace=0.17)
    fig.suptitle(
        "Where a TxPlane transaction spends time", x=0.035, y=0.98, ha="left", weight="bold", fontsize=17
    )
    qualifier = (
        "Five main workloads meet the residual target."
        if gates["all_five_below_threshold"]
        else "Coverage check open; diagnostic panels for engineering review."
    )
    fig.text(
        0.035,
        0.89,
        f"Production: {keys[cases[0]]['independent_blocks']} independent processes per workload.   Diagnostic: one matched replay per workload.   {qualifier}",
        fontsize=9,
    )
    vm_colors = {"Guest": "#396780", "Kernel": "#ad7e38", "Host gate": "#aebec5"}
    for y, case in enumerate(cases):
        row, tx = keys[case], txs[case]
        for key, offset, marker, color in (
            ("service_ns", -0.11, "o", "#24475a"),
            ("vm_ns", 0.11, "s", "#cc8e38"),
        ):
            center, lo, hi = (float(row[key + "_" + k]) / 1e6 for k in ("median", "lo95", "hi95"))
            a.errorbar(
                center,
                y + offset,
                xerr=[[center - lo], [hi - center]],
                fmt=marker,
                markersize=4,
                color=color,
                capsize=2,
                label=key[:-3] if y == 0 else None,
            )
            if key == "service_ns":
                a.annotate(
                    f"{center:.2f}",
                    (center, y + offset),
                    xytext=(5, 3),
                    textcoords="offset points",
                    fontsize=8,
                )

        def stack(ax, items, denom):
            left = 0
            for name, ns, color in items:
                width = 100 * ns / denom
                ax.barh(y, width, left=left, color=color, height=0.55)
                left += width

        stack(
            b,
            [
                (name, int(tx[key]), color)
                for (name, color), key in zip(
                    vm_colors.items(), ["sparse_guest_ns", "sparse_kernel_ns", "sparse_host_gate_ns"]
                )
            ],
            int(tx["sparse_vm_ns"]),
        )
        stack(
            c,
            [(name, costs[case][name], color) for name, color in PALETTE.items()],
            int(tx["sparse_kernel_ns"]),
        )
    for ax in (a, b, c):
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.axhline(4.5, color="#89939a", lw=0.7, ls="--")
    a.set_yticks(range(len(cases)), [NAMES[k] for k in cases])
    a.invert_yaxis()
    a.set_xscale("log")
    a.set_xlim(
        min(float(v["vm_ns_lo95"]) / 1e6 for v in keys.values()) * 0.78,
        max(float(v["service_ns_hi95"]) / 1e6 for v in keys.values()) * 2,
    )
    a.set_title("Production service and VM", loc="left", weight="bold", fontsize=11)
    a.legend(loc="upper center", bbox_to_anchor=(0.50, -0.24), ncol=2, fontsize=7, frameon=False)
    a.set_xlabel("ms · median and block-bootstrap 95% interval", fontsize=8)
    for ax, title in [(b, "Inside the VM run"), (c, "Inside Kernel execution")]:
        ax.set_xlim(0, 100)
        ax.set_xticks([0, 50, 100], ["0%", "50%", "100%"])
        ax.set_title(title, loc="left", weight="bold", fontsize=11)
    b.legend(
        handles=[Patch(color=v, label=k) for k, v in vm_colors.items()],
        loc="upper center",
        bbox_to_anchor=(0.47, -0.15),
        ncol=3,
        fontsize=7,
        frameon=False,
        handlelength=1,
        columnspacing=0.65,
    )
    fig.legend(
        handles=[Patch(color=v, label=k) for k, v in PALETTE.items()],
        ncol=5,
        frameon=False,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.005),
        fontsize=8,
    )
    stem = "fig10" if gates["all_five_below_threshold"] else "e06-engineering"
    save(fig, d, stem)
    plt.close(fig)
    macros = []
    for case in cases:
        name = MACROS[case]
        macros.extend(
            [
                rf"\newcommand{{\EvalESix{name}ServiceMs}}{{{float(keys[case]['service_ns_median'])/1e6:.3f}}}",
                rf"\newcommand{{\EvalESix{name}VmMs}}{{{float(keys[case]['vm_ns_median'])/1e6:.3f}}}",
                rf"\newcommand{{\EvalESix{name}DiagResidualPct}}{{{float(txs[case]['unclassified_pct']):.2f}\%}}",
            ]
        )
    for r in read_rows(d / "comparisons.csv"):
        if (
            r["case"] == "d1-eight"
            and r["ordinal"] == txs[r["case"]]["ordinal"]
            and r["sparse_diagnostic_ns"]
        ):
            ms = int(r["sparse_diagnostic_ns"]) / 1e6
            macros.append(rf"\newcommand{{\EvalESixDOneDiag{r['mechanism'].title()}Ms}}{{{ms:.3f}}}")
    for r in read_rows(d / "modules.csv"):
        if (
            r["case"] == "g3-mixed-1m"
            and r["ordinal"] == txs[r["case"]]["ordinal"]
            and r["module_role"] == "security"
            and r["frame"] == "0"
            and r["kcall"] == "1"
        ):
            ms = int(r["sparse_self_ns"]) / 1e6
            macros.append(rf"\newcommand{{\EvalESixSecurityDiagBodyMs}}{{{ms:.3f}}}")
            macros.append(rf"\newcommand{{\EvalESixSecurityEntries}}{{{r['exported_entries']}}}")
    for r in read_rows(d / "operations.csv"):
        if (
            r["case"] == "g4-split-use-merge-8"
            and r["ordinal"] == txs[r["case"]]["ordinal"]
            and r["operation"].startswith("Coin.")
        ):
            name = r["operation"].split(".")[1]
            ms = int(r["sparse_kernel_ns"]) / 1e6
            macros.append(rf"\newcommand{{\EvalESixCoin{name}Requests}}{{{r['requests']}}}")
            macros.append(rf"\newcommand{{\EvalESixCoin{name}DiagKernelMs}}{{{ms:.3f}}}")
    (d / "paper_numbers.tex").write_text(
        "% Production service medians; diagnostic residuals use sparse Kernel time.\n"
        + "\n".join(macros)
        + "\n"
    )
    products = [f"{stem}.{ext}" for ext in ("png", "pdf", "svg")] + ["paper_numbers.tex"]
    from e05_experiment import write

    write(
        d / "figures_manifest.json",
        dict(
            inputs={k: digest(d / k) for k in source},
            plan_sha256=digest(d.parent / "plan.json"),
            profiles={k: digest(d.parent / "cases" / k / "profiles/sources.json") for k in cases},
            outputs={k: digest(d / k) for k in products},
            coverage=gates["all_five_below_threshold"],
        ),
    )
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e06_paper
    export_e06_paper(d)


def draw_case(directory, case, ordinal=None, *, title=None):
    """Diagnostic service costs by actual KCALL; expose independently loaded image IDs."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from e06_accounting import family

    d = Path(directory) / "derived"
    tx = next(
        (
            r
            for r in read_rows(d / "transactions.csv")
            if r["case"] == case
            and (r["selected"] == "True" if ordinal is None else int(r["ordinal"]) == ordinal)
        ),
        None,
    )
    if tx is None:
        raise ValueError("unknown case or ordinal")

    def matches(r):
        return r["case"] == case and r["ordinal"] == tx["ordinal"]

    costs = defaultdict(Counter)
    counts = Counter()
    coin_details = (
        {
            "coin.read_request": "Coin request I/O",
            "coin.write_result": "Coin request I/O",
            "coin.buffer_copy": "Coin buffer copy / fill",
            "coin.buffer_fill": "Coin buffer copy / fill",
            "coin.append_result": "Coin result encoding",
            "coin.encode_record": "Coin result encoding",
            "coin.request": "Coin wrapper remainder",
        }
        if tx.get("sparse_coin_wrapper_split_ns")
        else {}
    )
    for op in filter(matches, read_rows(d / "operations.csv")):
        counts[op["operation"] or "Non-KCALL trap"] += int(op["requests"])
    for r in filter(matches, read_rows(d / "requests.csv")):
        op = r["operation"] or "Non-KCALL trap"
        if not r["mechanism"]:
            continue
        if r["clock_scope"] == "host_hcall":
            label = "Host HCALL"
        elif r["mechanism"].startswith("module."):
            _, role, ident = r["mechanism"].split(".")
            label = f"{role.upper()} #{ident}"
        elif r["mechanism"] in coin_details:
            label = coin_details[r["mechanism"]]
        else:
            label = GROUP[family(r["mechanism"])]
        costs[op][label] += int(r["sparse_ns"]) / 1e6
    labels = sorted({label for c in costs.values() for label in c})
    palette = {
        **PALETTE,
        "Host HCALL": "#303c45",
        "Coin request I/O": "#2573a0",
        "Coin buffer copy / fill": "#c48842",
        "Coin result encoding": "#728b48",
        "Coin wrapper remainder": "#ac9c8c",
    }
    image_colors = iter(plt.get_cmap("Dark2").colors)
    for label in labels:
        if label not in palette:
            palette[label] = next(image_colors, "#8e3d77")
    fig, ax = plt.subplots(figsize=(8.6, 2.35 + 0.44 * max(len(counts), 1)))
    for y, op in enumerate(sorted(counts, key=lambda op: sum(costs[op].values()), reverse=True)):
        left = 0
        for label in labels:
            value = costs[op][label]
            ax.barh(y, value, left=left, color=palette[label], height=0.6)
            left += value
        ax.text(left, y, f"  {left:.2f}", va="center", fontsize=8)
    order = sorted(counts, key=lambda op: sum(costs[op].values()), reverse=True)
    ax.set_yticks(range(len(order)), [f"{op}  ×{counts[op]}" for op in order])
    ax.invert_yaxis()
    ax.margins(x=0.16)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title(f"{title or NAMES.get(case,case)}   ·   transaction {tx['tx']}", loc="left", weight="bold")
    ax.set_xlabel("ms per transaction in selected requests · sparse diagnostic replay")
    ax.legend(
        handles=[Patch(color=palette[k], label=k) for k in labels],
        ncol=3,
        fontsize=7,
        frameon=False,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.20),
    )
    stem = f"operations-{case}-{tx['ordinal']}"
    save(fig, d, stem)
    plt.close(fig)
