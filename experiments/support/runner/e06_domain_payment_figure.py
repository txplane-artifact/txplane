"""Production service and disjoint diagnostic stages from the reviewed E06 tables."""

from statistics import median

from e06_domain_payment import COIN, D1


def render(directory, tables):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager

    families = {f.name for f in font_manager.fontManager.ttflist}
    font = next(
        (f for f in ("Noto Sans CJK SC", "Noto Sans CJK JP", "WenQuanYi Zen Hei") if f in families),
        "DejaVu Sans",
    )
    plt.rcParams.update(
        {
            "font.family": font,
            "axes.unicode_minus": False,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.axisbelow": True,
            "font.size": 10,
        }
    )
    fig, (prod, diag) = plt.subplots(1, 2, figsize=(11.5, 4), layout="constrained")
    comparison = tables["comparison"]
    svc = [r[v + "_service_ns"] / 1e6 for r in comparison for v in ("left", "right")]
    vm = [r[v + "_vm_ns"] / 1e6 for r in comparison for v in ("left", "right")]
    colors = ["#396786", "#6baab6", "#856032", "#c28a51"]
    bars = prod.barh(range(4), svc, height=0.55, color=colors)
    prod.scatter(vm, range(4), marker="|", s=140, color="#172323", label="VM time", zorder=3)
    prod.bar_label(bars, fmt="%.3f", padding=4)
    prod.set(
        yticks=range(4),
        yticklabels=["D1 cross-domain", "D2 in the same domain", "Payment · Original SDK", "Payment · Current SDK"],
        xlabel="Production service time (milliseconds per transaction))",
        xlim=(0, max(svc) * 1.18),
    )
    prod.set_title("Silent production path · Seven independent paired blocks", loc="left", fontweight="bold")
    prod.legend(loc="lower right", frameon=False)

    transactions = [r for r in tables["transactions"] if r["case"] == D1 and 4 <= r["ordinal"] <= 8]
    stages = [
        median(r[k + "_ns"] for r in transactions) / 1000 for k in ("authorization", "revocation", "restore")
    ]
    for arm in ("before", "after"):
        requests = [
            r
            for r in tables["requests"]
            if r["case"] == COIN and r["arm"] == arm and r.get("contract_site") == "context_with_valid_sender"
        ]
        stages.append(
            median(
                sum(r["kernel_ns"] + r["host_hcall_ns"] for r in requests if r["ordinal"] == i)
                for i in range(4, 9)
            )
            / 1000
        )
    bars = diag.barh(range(5), stages, height=0.55, color=[colors[0]] * 3 + colors[2:])
    diag.bar_label(bars, fmt="%.1f", padding=4)
    diag.set(
        yticks=range(5),
        yticklabels=["D1 authorization", "D1 cancellation", "D1 restoration", "Payment constructor · Original SDK", "Payment constructor · current SDK"],
        xlabel="Diagnostic interval (microseconds / stroke))",
        xlim=(0, max(stages) * 1.18),
    )
    diag.set_title("Independent Diagnosis · Median of the 4th to 8th artifact", loc="left", fontweight="bold")
    for ax in (prod, diag):
        ax.invert_yaxis()
        ax.grid(axis="x", alpha=0.2)
    fig.savefig(directory / "stages.png", dpi=180)
    plt.close(fig)
