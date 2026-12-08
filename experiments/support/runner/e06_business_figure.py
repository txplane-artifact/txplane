"""Production service, sparse VM partitions and diagnostic Host operations."""

import csv


def render(directory):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    import numpy as np
    import statistics

    def rows(path):
        with (directory / path).open() as source:
            return list(csv.DictReader(source))

    def pick(comparison, stage, label):
        return dict(
            label=label,
            service=[float(comparison[v + "_service_ns"]) / 1e6 for v in ("before", "after")],
            vm=[float(comparison[v + "_vm_ns"]) / 1e6 for v in ("before", "after")],
            stage=[
                statistics.mean(float(r[field] or 0) / 1e6 for r in stage)
                for field in ("kernel_ns", "guest_ns", "host_gate_ns")
            ],
        )

    e09 = rows("transactions.csv")
    names = {
        "purchase-and-royalty": "Kiosk purchase",
        "both-routes-best-two-hop": "Aggregator · Two-hop",
        "both-routes-best-direct": "Aggregator · Direct Exchange",
        "settle-first-lot": "Liquidation callback",
    }
    series = [
        pick(r, [s for s in e09 if s["version"] == "before" and s["step"] == r["step"]], names[r["step"]])
        for r in rows("comparison.csv")
    ]
    stages = rows("panel/stages.csv")
    labels = {
        "market-swap-series-8": "Market · Continuous Redemption",
        "imported-4-sequential-read": "16 KiB object · sequential read",
        "imported-4-same-store": "16 KiB object · same-value write",
    }
    series += [
        pick(
            r,
            [
                s
                for s in stages
                if s["case"] == r["case"] and s["version"] == "before" and 4 <= int(s["ordinal"]) <= 8
            ],
            labels[r["case"]],
        )
        for r in rows("panel/comparison.csv")
    ]
    families = {f.name for f in font_manager.fontManager.ttflist}
    font = next(
        (f for f in ("Noto Sans CJK SC", "Noto Sans CJK JP", "WenQuanYi Zen Hei") if f in families),
        "DejaVu Sans",
    )
    plt.rcParams.update(
        {
            "font.family": font,
            "axes.unicode_minus": False,
            "svg.fonttype": "none",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.labelcolor": "#222",
            "axes.axisbelow": True,
        }
    )
    fig, (prod, diag) = plt.subplots(
        1, 2, figsize=(11, 4.9), gridspec_kw={"width_ratios": [1, 1]}, sharey=True
    )
    pos = np.arange(len(series))
    for j, (color, label) in enumerate((("#5285aa", "baseline"), ("#c07439", "Page-level reading"))):
        prod.barh(
            pos + (j - 0.5) * 0.34, [r["service"][j] for r in series], height=0.31, color=color, label=label
        )
        prod.scatter(
            [r["vm"][j] for r in series],
            pos + (j - 0.5) * 0.34,
            marker="|",
            s=68,
            color="#202020",
            label="VM" if j == 0 else "_nolegend_",
            zorder=3,
        )
    prod.set_yticks(pos, labels=[r["label"] for r in series])
    prod.invert_yaxis()
    prod.set_xlabel("Every millisecond")
    prod.set_title("Production Silent Path · Service Time", loc="left")
    base = np.zeros(len(series))
    for i, (color, label) in enumerate(
        (("#526d82", "Kernel"), ("#67a99c", "User contract"), ("#be8b5d", "Host door call"))
    ):
        values = np.array([r["stage"][i] for r in series])
        diag.barh(pos, values, left=base, height=0.54, color=color, label=label)
        base += values
    diag.set_title("Independent Sparse Diagnosis · Baseline VM Cycle", loc="left")
    diag.set_xlabel("Milliseconds per diagnosis")
    for ax in (prod, diag):
        ax.grid(axis="x", alpha=0.21)
        ax.legend(loc="upper left", bbox_to_anchor=(0, -0.14), frameon=False, ncol=3, fontsize=9)
    fig.tight_layout()
    fig.savefig(directory / "stages.png", dpi=170, bbox_inches="tight")
    plt.close(fig)

    if (directory / "kiosk-sdk/comparison.csv").is_file():
        pairs = rows("kiosk-sdk/paired-blocks.csv")
        requests_path = directory / "kiosk-sdk/requests.csv.gz"
        import gzip

        with gzip.open(requests_path, "rt") as stream:
            calls = [
                r
                for r in csv.DictReader(stream)
                if r["step"] == "purchase-and-royalty"
                and r["operation"] in ("Context.Environment", "Context.Transaction")
            ]
        fig, (service, request) = plt.subplots(1, 2, figsize=(9.3, 3.8))
        for r in pairs:
            values = [float(r[v + "_encode_to_receipt_ns"]) / 1e6 for v in ("before", "after")]
            service.plot((0, 1), values, "o-", color="#5285aa", alpha=0.65, lw=1.1, ms=4)
        service.set(xticks=[0, 1], xticklabels=["Original SDK", "Merge reading"], xlim=(-0.18, 1.18), ylabel="millisecond")
        service.set_title("Receipt: The kiosk has been sold. Seven independent paired blocks have been acquired", loc="left")
        pos = np.arange(2)
        for j, (v, color, label) in enumerate(
            (("before", "#5285aa", "Original SDK"), ("after", "#c07439", "Merge reading"))
        ):
            groups = [
                [r for r in calls if r["operation"] == op and r["version"] == v]
                for op in ("Context.Environment", "Context.Transaction")
            ]
            times = [sum(int(r["kernel_ns"]) + int(r["host_hcall_ns"]) for r in g) / 1e6 for g in groups]
            bar = request.bar(pos + (j - 0.5) * 0.34, times, width=0.31, color=color, label=label)
            request.bar_label(bar, labels=[f"{len(g)} subsequent" for g in groups], padding=3, fontsize=9)
        request.set(xticks=pos, xticklabels=["Environment", "Transaction"], ylabel="millisecond")
        request.set_ylim(0, request.get_ylim()[1] * 1.18)
        request.set_title("Same independent diagnostic · context request", loc="left")
        request.legend(loc="upper right", frameon=False, fontsize=9)
        for ax in (service, request):
            ax.grid(axis="y", alpha=0.2)
        fig.tight_layout()
        fig.savefig(directory / "kiosk-context.png", dpi=170, bbox_inches="tight")
        plt.close(fig)
