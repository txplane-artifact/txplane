"""Camera-ready view of direct, calibrated and single-replay evidence."""

from pathlib import Path
import json
from collections import defaultdict


def plot(directory):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager as fm
    from matplotlib.ticker import MaxNLocator

    d = Path(directory)
    data = json.loads((d / "result.json").read_bytes())
    tx = json.loads((d / "transaction.json").read_bytes())
    spec = json.loads((d / "plan.json").read_bytes())
    req = json.loads((d / "request.json").read_bytes())
    fonts = {f.name for f in fm.fontManager.ttflist}
    family = next(
        (
            n
            for n in ("Noto Sans CJK SC", "Source Han Sans SC", "WenQuanYi Zen Hei", "Noto Sans CJK JP", "Droid Sans Fallback", "AR PL UMing CN")
            if n in fonts
        ),
        None,
    )
    if not family:
        raise ValueError("a CJK font is required for the E06 Chinese figure")
    plt.rcParams.update(
        {
            "font.family": ["DejaVu Sans", family],
            "axes.unicode_minus": False,
            "svg.fonttype": "none",
            "font.size": 10,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.spines.left": False,
            "axes.edgecolor": "#c9d3d7",
            "text.color": "#163449",
            "axes.labelcolor": "#425a65",
            "xtick.color": "#516976",
            "ytick.color": "#19394b",
        }
    )
    fig = plt.figure(figsize=(12, 7.9), facecolor="white", layout="constrained")
    grid = fig.add_gridspec(
        3, 2, height_ratios=[0.34, 1, 1.34], width_ratios=[1, 1.12], hspace=0.11, wspace=0.08
    )
    top = fig.add_subplot(grid[0, :])
    top.axis("off")
    title = req.get("cell_id") or req.get("sequence_id") or "Serial transactions"
    top.text(
        0, 0.79, "The work breakdown of a transaction’s Kernel", fontsize=20, fontweight="bold", transform=top.transAxes
    )
    top.text(
        0,
        0.18,
        f'{title}   ·   {req["execution"]["configuration"]["engine"]["memory_backend"]}   ·   CPU {spec["cpu"]}   ·   {data["blocks"]} An independent paired block',
        color="#4e6570",
        fontsize=11,
        transform=top.transAxes,
    )
    phase = {
        "authorization": "CALL Authorization and Projection",
        "revocation": "RETURN revokes the previous borrow",
        "restore": "RETURN to restore the parent frame",
    }
    colors = {"authorization": "#008779", "revocation": "#d97934", "restore": "#426eb1"}
    p = tx["production"]
    trace = tx["sparse"]
    ax = fig.add_subplot(grid[1, 0])
    ax.set_title("The official version directly measures time", loc="left", fontweight="bold", pad=13)
    ax.set_yticks([0, 1], ["Single transaction with the same serial number · Service", "Among them, the VM execution window"])
    ax.invert_yaxis()
    for i, v in enumerate([p["service_ns"], p["vm_ns"]]):
        if v is None:
            continue
        ax.barh(i, v / 1e6, color=["#254e65", "#5c8593"][i], height=0.46)
        ax.text(v / 1e6 + 0.08, i, f"{v/1e6:.3f}", va="center", fontsize=10)
    ax.set_xlim(0, p["service_ns"] / 1e6 * 1.17)
    ax.set_xlabel("millisecond")
    ax.tick_params(axis="y", length=0)
    ax = fig.add_subplot(grid[1, 1])
    ax.set_title("B    Estimation of the Kernel phase for hot transactions", loc="left", fontweight="bold", pad=13)
    labels = []
    maxv = max((v.get("ns", [0])[0] for v in data["phases"].values()), default=0) / 1e6
    for i, (key, name) in enumerate(phase.items()):
        v = data["phases"][key]
        labels.append(name)
        if "ns" not in v:
            ax.text(0, i, "No attributable intervals were found for this path", va="center")
            continue
        val, lo, hi = [n / 1e6 for n in v["ns"]]
        ok = v["status"] == "calibrated-estimate"
        ax.barh(
            i,
            val,
            height=0.48,
            color=colors[key] if ok else "white",
            edgecolor=colors[key],
            hatch=None if ok else "///",
        )
        ax.errorbar(val, i, xerr=[[max(0, val - lo)], [max(0, hi - val)]], color="#182d37", capsize=4)
        ax.text(
            max(hi, val) + 0.015 * maxv,
            i,
            f"{val:.3f}  " + ("Admission is granted" if ok else "Just diagnosis"),
            va="center",
            fontsize=9,
        )
    ax.set_yticks(range(3), labels)
    ax.invert_yaxis()
    ax.set_xlim(0, max(maxv * 1.55, 0.01))
    ax.set_xlabel("Milliseconds · The error line represents the 95% range of the re-sampling of the paired block")
    ax.tick_params(axis="y", length=0)
    ax = fig.add_subplot(grid[2, :])
    ax.set_title("C    Sparse replay of the same sequence · Expanded according to actual subframes", loc="left", fontweight="bold", pad=12)
    frames = []
    active = None
    by = defaultdict(lambda: defaultdict(int))
    # CALL authorization belongs to the invoking parent. Join each admitted CALL
    # to its actual destination; failed attempts never acquire an invented child.
    for c in trace["frames"]:
        if c["kcall"] == 1 and c["target"] not in (None, c["source"]) and c["target"] not in frames:
            frames.append(c["target"])
    for leaf in trace["leaves"]:
        key = leaf["comparison"]
        if not key:
            continue
        target = leaf["frame"]
        if key == "authorization":
            ctx = next((c for c in trace["frames"] if c["at_ns"] >= leaf["end_ns"]), None)
            if not ctx or ctx["kcall"] != 1 or ctx["source"] != target:
                continue
            target = ctx["target"]
        if target in frames:
            by[target][key] += leaf["end_ns"] - leaf["start_ns"]
    from numpy import arange, zeros, array

    xx = arange(len(frames))
    bottom = zeros(len(frames))
    for k, l in phase.items():
        vals = array([by[f][k] / 1e3 for f in frames])
        ax.bar(xx, vals, bottom=bottom, width=0.59, color=colors[k], label=l)
        bottom += vals
    if frames:
        ax.set_xticks(xx, [f"frame {f}" for f in frames])
        ax.set_ylim(0, max(bottom) * 1.22 if max(bottom) > 0 else 1)
    else:
        ax.text(0.5, 0.5, "This transaction did not enter the protected subframe", ha="center", transform=ax.transAxes)
    ax.set_ylabel("microseconds")
    ax.legend(frameon=False, loc="upper right", ncols=3, fontsize=9)
    ax.yaxis.set_major_locator(MaxNLocator(5))
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#e5eaed")
    ax.set_xlabel(
        "Each column contains only three Kernel operations. Nested host services are counted separately. C represents the actual observation record. The millisecond values of A, B, and C cannot be added together."
    )
    fig.savefig(d / "kernel-stages.png", dpi=165, bbox_inches="tight")
    fig.savefig(d / "kernel-stages.svg", bbox_inches="tight")
    plt.close(fig)
