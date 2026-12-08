"""Data-driven standalone OSDI figures & macros for E03, E07-G1, E07-G2, E07-G5, and E07-G6.

All y-limits include every observed value and full confidence interval, including
negative savings (slowdowns) and intervals crossing zero. Crossover points are
derived from observed sign changes rather than hardcoded assumptions.
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from paper_style import (
    C_BLUE,
    C_DARK,
    C_GRAY,
    C_GREEN,
    C_LIGHT,
    C_ORANGE,
    C_PURPLE,
    C_SKY,
    DOUBLE_COL_IN,
    SINGLE_COL_IN,
    apply_paper_style,
    padded_linear_limits,
    read_table,
    save_paper_figure,
)


def _find_zero_crossing(xs: Sequence[float], ys: Sequence[float]) -> Optional[float]:
    """Return the first linear zero-crossing x where y changes sign, or None."""
    for x1, y1, x2, y2 in zip(xs, ys, xs[1:], ys[1:]):
        if y1 == 0.0:
            return float(x1)
        if (y1 < 0.0 < y2) or (y2 < 0.0 < y1):
            return float(x1 + (0.0 - y1) / (y2 - y1) * (x2 - x1))
    return None


def _load_e03(metrics_tsv: Path, paired_wall_tsv: Path, macros: Dict[str, str]):
    e03_m = {
        r["case_id"]: float(r["estimate"])
        for r in read_table(metrics_tsv, "\t")
        if r["metric"] == "wall_ns" and r["quantile"] == "p50"
    }
    e03_pw = {r["candidate"]: r for r in read_table(paired_wall_tsv, "\t")}
    ratios = [0, 50, 100]
    gy, glo, ghi, sy, slo, shi, bounds = [], [], [], [], [], [], []
    for rt in ratios:
        gr = e03_pw[f"external-ratio-{rt}-group-no-callback-warm"]
        sr = e03_pw[f"external-ratio-{rt}-static-no-callback-warm"]
        gb, sb = e03_m[gr["baseline"]], e03_m[sr["baseline"]]
        ge, gl, gh = float(gr["delta_ns"]) / gb * 100.0, float(gr["ci95_low_ns"]) / gb * 100.0, float(gr["ci95_high_ns"]) / gb * 100.0
        se, sl, sh = float(sr["delta_ns"]) / sb * 100.0, float(sr["ci95_low_ns"]) / sb * 100.0, float(sr["ci95_high_ns"]) / sb * 100.0
        gy.append(ge); glo.append(max(0.0, ge - gl)); ghi.append(max(0.0, gh - ge))
        sy.append(se); slo.append(max(0.0, se - sl)); shi.append(max(0.0, sh - se))
        bounds.extend([ge, gl, gh, se, sl, sh])

    d4 = e03_pw["depth-4-group-no-callback-warm"]
    s3 = e03_pw["size-3-group-no-callback-warm"]
    cross_x = _find_zero_crossing(ratios, gy)
    macros["EvalEThreeZeroPct"] = f"{abs(gy[0]):.1f}\\%"
    macros["EvalEThreeFiftyPct"] = f"{abs(gy[1]):.1f}\\%"
    macros["EvalEThreeHundredPct"] = f"{gy[2]:+.1f}\\%"
    macros["EvalEThreeHundredOverPct"] = f"{abs(gy[2]):.1f}\\%"
    macros["EvalEThreeDepthFourPct"] = f"{abs(float(d4['delta_ns']) / e03_m[d4['baseline']] * 100):.1f}\\%"
    macros["EvalEThreeSizeThreePct"] = f"{abs(float(s3['delta_ns']) / e03_m[s3['baseline']] * 100):.1f}\\%"
    macros["EvalEThreeCrossPct"] = f"{cross_x:.0f}\\%" if cross_x is not None else "N/A"
    recovs: List[float] = []
    for prefix in ("external-ratio-0", "size-3", "depth-4"):
        gk = f"{prefix}-group-no-callback-warm"
        sk = f"{prefix}-static-no-callback-warm"
        if gk in e03_pw and sk in e03_pw:
            gr_c, sr_c = e03_pw[gk], e03_pw[sk]
            g_pct = -float(gr_c["delta_ns"]) / e03_m[gr_c["baseline"]] * 100.0
            s_pct = -float(sr_c["delta_ns"]) / e03_m[sr_c["baseline"]] * 100.0
            if g_pct > 0.0 and s_pct > 0.0:
                recovs.append(g_pct / s_pct * 100.0)
    if recovs:
        macros["EvalEThreeStaticRecovMinPct"] = f"{min(recovs):.0f}\\%"
        macros["EvalEThreeStaticRecovMaxPct"] = f"{max(recovs):.0f}\\%"
    return ratios, (gy, glo, ghi), (sy, slo, shi), cross_x, bounds


def _draw_e03_panel(ax, metrics_tsv: Path, paired_wall_tsv: Path, macros: Dict[str, str], title: str) -> List[Path]:
    ratios, (gy, glo, ghi), (sy, slo, shi), cross_x, _ = _load_e03(metrics_tsv, paired_wall_tsv, macros)
    # Express as Latency reduction (%) = -delta (%) so positive = speedup, matching panels (b)-(d) and Fig. 8
    g_red = [-v for v in gy]
    g_lo, g_hi = ghi, glo
    s_red = [-v for v in sy]
    s_lo, s_hi = shi, slo
    red_bounds = [
        *[v - l for v, l in zip(g_red, g_lo)],
        *[v + h for v, h in zip(g_red, g_hi)],
        *[v - l for v, l in zip(s_red, s_lo)],
        *[v + h for v, h in zip(s_red, s_hi)],
    ]
    ymin, ymax = padded_linear_limits(red_bounds, include_zero=True, bottom_frac=0.34, top_frac=0.22, min_span=10.0)
    ax.axhline(0.0, color=C_DARK, lw=0.85)
    if ymax > 0.0:
        ax.axhspan(0.0, ymax, color=C_GREEN, alpha=0.07)
    if ymin < 0.0:
        ax.axhspan(ymin, 0.0, color=C_ORANGE, alpha=0.07)
    ax.errorbar(ratios, g_red, yerr=[g_lo, g_hi], color=C_BLUE, marker="o", ls="-", capsize=2.8, label="Closed trust group")
    ax.errorbar(ratios, s_red, yerr=[s_lo, s_hi], color=C_PURPLE, marker="D", ls=":", capsize=2.8, label="Static linking (no isolation)")
    if cross_x is not None:
        ax.plot([cross_x], [0.0], marker="x", color=C_ORANGE, ms=6.5, mew=1.6, zorder=6)
        ax.annotate(
            f"≈{cross_x:.0f}% (linear interp.)", xy=(cross_x, 0.0),
            xytext=(0.08, 0.14), textcoords="axes fraction",
            fontsize=6.0, color=C_ORANGE, fontweight="bold",
            arrowprops=dict(arrowstyle="->", color=C_ORANGE, lw=0.8),
        )
    if len(g_red) >= 3 and g_red[2] < 0.0:
        ax.annotate(
            f"{abs(g_red[2]):.1f}% overhead", xy=(ratios[2], g_red[2]),
            xytext=(0.97, 0.05), textcoords="axes fraction", ha="right",
            fontsize=6.0, color=C_ORANGE, fontweight="bold",
            arrowprops=dict(arrowstyle="->", color=C_ORANGE, lw=0.75, shrinkB=4),
        )
    if ymax > 5.0:
        ax.text(0.03, 0.36 if ymin < 0 else 0.90, "Net speedup (+)", transform=ax.transAxes, fontsize=6.0, color=C_GREEN, fontweight="bold", va="bottom")
    ax.set_xticks(ratios)
    ax.set_xticklabels(["0% (intra-group)", "50%", "100% (external)"])
    ax.set_ylabel("Latency reduction (%)")
    ax.set_ylim(ymin, ymax)
    ax.set_xlim(-6, 108)
    ax.set_title(title)
    ax.legend(loc="upper right", frameon=True, framealpha=0.93, fontsize=6.1, borderpad=0.25)
    return [Path(metrics_tsv), Path(paired_wall_tsv)]


def _load_g2(paired_csv: Path, paired_all_tsv: Optional[Path], macros: Dict[str, str]):
    g2_map = {
        (int(r["size"]), int(r["calls"]), int(r["write_bytes"]), int(r["distinct_windows"]), r["baseline"], r["target"]): r
        for r in read_table(paired_csv)
    }
    g2_prim1 = g2_map[(1048576, 8, 16384, 1, "copy", "handoff")]
    g2_prim_cow = g2_map[(1048576, 8, 16384, 1, "cow", "handoff")]
    g2_1m8_copy = g2_map[(1048576, 8, 8192, 8, "copy", "handoff")]
    g2_1m8_cow = g2_map[(1048576, 8, 8192, 8, "cow", "handoff")]
    g2_1m16 = g2_map[(1048576, 16, 8192, 16, "copy", "handoff")]
    g2_1m16_cow = g2_map[(1048576, 16, 8192, 16, "cow", "handoff")]
    macros["EvalGTwoPrimCopyPct"] = f"{float(g2_prim1['saving_pct']):.1f}\\%"
    macros["EvalGTwoPrimCowPct"] = f"{float(g2_prim_cow['saving_pct']):.1f}\\%"
    macros["EvalGTwoEightCopyPct"] = f"{float(g2_1m8_copy['saving_pct']):.1f}\\%"
    macros["EvalGTwoEightCowPct"] = f"{float(g2_1m8_cow['saving_pct']):.1f}\\%"
    macros["EvalGTwoEightCopiedMib"] = str((2 * 1048576 * 8) // (1024 * 1024))
    macros["EvalGTwoSixteenCopyPct"] = f"{float(g2_1m16['saving_pct']):.1f}\\%"
    macros["EvalGTwoSixteenCowPct"] = f"{float(g2_1m16_cow['saving_pct']):.1f}\\%"
    macros["EvalGTwoSixteenCopiedMib"] = str((2 * 1048576 * 16) // (1024 * 1024))
    macros["EvalGTwoPeakCopyPct"] = f"{float(g2_1m16['saving_pct']):.1f}\\%"
    macros["EvalGTwoPeakSaveMs"] = f"{float(g2_1m16['saving_ms']):.2f}"

    other_copy = [
        float(row["saving_pct"])
        for (sz, cl, wb, dw, base, tgt), row in g2_map.items()
        if sz == 1048576 and cl == 8 and (wb, dw) != (8192, 8) and (base, tgt) == ("copy", "handoff")
    ]
    other_cow = [
        float(row["saving_pct"])
        for (sz, cl, wb, dw, base, tgt), row in g2_map.items()
        if sz == 1048576 and cl == 8 and (wb, dw) != (8192, 8) and (base, tgt) == ("cow", "handoff")
    ]
    if other_copy:
        macros["EvalGTwoOtherCopyLoPct"] = f"{min(other_copy):.1f}\\%"
        macros["EvalGTwoOtherCopyHiPct"] = f"{max(other_copy):.1f}\\%"
    if other_cow:
        macros["EvalGTwoOtherCowLoPct"] = f"{min(other_cow):.1f}\\%"
        macros["EvalGTwoOtherCowHiPct"] = f"{max(other_cow):.1f}\\%"

    inputs = [Path(paired_csv)]
    if paired_all_tsv is not None and Path(paired_all_tsv).is_file():
        inputs.append(Path(paired_all_tsv))
        if paired_all_tsv.suffix == ".json":
            native = json.loads(paired_all_tsv.read_text(encoding="utf-8"))
            rows = [dict(row, study="full-read", size_bytes=row["size"], saving_percent=row["saving_pct"]) for row in native]
        else:
            rows = read_table(paired_all_tsv, "\t")
        for row in rows:
            if row["study"] == "full-read" and int(row["size_bytes"]) == 1048576 and int(row["calls"]) == 8:
                if row["semantic"] == "ro" and row["target"] == "share":
                    macros["EvalGTwoFullRoPct"] = f"{float(row['saving_percent']):.2f}\\%"
                elif row["semantic"] == "rw" and row["baseline"] == "copy" and row["target"] == "handoff":
                    macros["EvalGTwoFullRwPct"] = f"{float(row['saving_percent']):.2f}\\%"
    return g2_map, inputs


def _draw_g2_panel(ax, paired_csv: Path, paired_all_tsv: Optional[Path], macros: Dict[str, str], title: str) -> List[Path]:
    import numpy as np

    g2_map, inputs = _load_g2(paired_csv, paired_all_tsv, macros)
    g2_pts = [
        ((65536, 8, 8192, 8), "64K / 8c"),
        ((262144, 8, 8192, 8), "256K / 8c"),
        ((1048576, 8, 8192, 8), "1M / 8c"),
        ((1048576, 16, 8192, 16), "1M / 16c"),
    ]
    x2, w2 = np.arange(len(g2_pts)), 0.255
    bounds: List[float] = []
    handoff_vals: List[float] = []
    for i, ((base, tgt), lbl, col, hatch) in enumerate(
        [
            (("copy", "handoff"), "Handoff vs. Copy", C_BLUE, ""),
            (("copy", "cow"), "CoW vs. Copy", C_SKY, "//"),
            (("cow", "handoff"), "Handoff vs. CoW", C_ORANGE, ".."),
        ]
    ):
        ys, lo, hi = [], [], []
        for key, _ in g2_pts:
            row = g2_map[(*key, base, tgt)]
            est, ci_lo, ci_hi = float(row["saving_pct"]), float(row["ci_low_pct"]), float(row["ci_high_pct"])
            ys.append(est)
            lo.append(max(0.0, est - ci_lo))
            hi.append(max(0.0, ci_hi - est))
            bounds.extend([est, ci_lo, ci_hi])
        if (base, tgt) == ("copy", "handoff"):
            handoff_vals = ys
        ax.bar(
            x2 + (i - 1) * w2, ys, width=w2, color=col, edgecolor=C_DARK, lw=0.45,
            hatch=hatch, label=lbl, alpha=0.90, yerr=[lo, hi],
            error_kw={"ecolor": C_DARK, "elinewidth": 0.65, "capsize": 1.6},
        )
    ymin, ymax = padded_linear_limits(bounds, include_zero=True, bottom_frac=0.14, top_frac=0.60, min_span=4.0)
    if ymin < 0.0:
        ax.axhline(0.0, color=C_DARK, lw=0.8)
    if len(handoff_vals) >= 4 and handoff_vals[2] > 0.0 and handoff_vals[3] > 0.0:
        mib_8c = (2 * g2_pts[2][0][0] * g2_pts[2][0][1]) // (1024 * 1024)
        mib_16c = (2 * g2_pts[3][0][0] * g2_pts[3][0][1]) // (1024 * 1024)
        ax.annotate(
            f"{mib_8c} MiB copied\n→ 0 B ({handoff_vals[2]:.1f}%)",
            xy=(2 - w2, handoff_vals[2] + 0.5),
            xytext=(0.54, 0.78), textcoords="axes fraction",
            fontsize=5.7, color=C_BLUE, fontweight="bold", ha="center",
            arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.75, connectionstyle="arc3,rad=0.10"),
        )
        ax.annotate(
            f"{mib_16c} MiB copied\n→ 0 B ({handoff_vals[3]:.1f}%)",
            xy=(3 - w2, handoff_vals[3] + 0.5),
            xytext=(0.84, 0.85), textcoords="axes fraction",
            fontsize=5.7, color=C_BLUE, fontweight="bold", ha="center",
            arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.75, connectionstyle="arc3,rad=-0.08"),
        )
    ax.set_xticks(x2)
    ax.set_xticklabels([lbl for _, lbl in g2_pts])
    ax.set_ylabel("Latency reduction (%)")
    ax.set_ylim(ymin, ymax)
    ax.set_title(title)
    ax.legend(loc="upper left", frameon=True, framealpha=0.94, fontsize=5.9, borderpad=0.22, labelspacing=0.18)
    return inputs


def _load_g5(paired_eff_tsv: Path, blocks_tsv: Optional[Path], macros: Dict[str, str]):
    g5_scenes = [
        ("N1-N1-D2", "Fan 1"), ("N8-N8-D2", "Fan 8"), ("N64-N64-D2", "Fan 64"),
        ("Depth2-N3-D2", "Dep 2"), ("Depth4-N3-D4", "Dep 4"),
    ]
    if paired_eff_tsv.suffix == ".json":
        comparisons = json.loads(paired_eff_tsv.read_text(encoding="utf-8"))["comparisons"]
        g5_eff = {}
        for comparison in comparisons:
            percent = comparison["percent"]
            low, high = percent.get("ci95") or (percent["estimate"], percent["estimate"])
            g5_eff[comparison["scene"]["slug"]] = dict(change_percent=percent["estimate"],
                                                       ci95_low_percent=low, ci95_high_percent=high)
    else:
        g5_eff = {r["scene"]: r for r in read_table(paired_eff_tsv, "\t")}
    inputs = [Path(paired_eff_tsv)]
    ret_ms, rec_ms = None, None
    if blocks_tsv is not None and Path(blocks_tsv).is_file():
        inputs.append(Path(blocks_tsv))
        if blocks_tsv.suffix == ".json":
            g5_blk = []
            for job in json.loads(blocks_tsv.read_text(encoding="utf-8"))["jobs"]:
                path = blocks_tsv.with_name(job["id"]) / "verification.json"
                receipt = json.loads(path.read_text(encoding="utf-8"))
                if receipt["job"] != job:
                    raise ValueError(f"G5 block receipt differs from the sampling plan: {path}")
                inputs.append(path)
                g5_blk.append(dict(scene=job["scene"]["slug"], policy=job["policy"], median_service_ns=receipt["median_ns"]))
        else:
            g5_blk = read_table(blocks_tsv, "\t")
        ret_ms = [statistics.median([float(r["median_service_ns"]) / 1e6 for r in g5_blk if r["scene"] == s and r["policy"] == "retain"]) for s, _ in g5_scenes]
        rec_ms = [statistics.median([float(r["median_service_ns"]) / 1e6 for r in g5_blk if r["scene"] == s and r["policy"] == "reclaim"]) for s, _ in g5_scenes]
        macros["EvalGFiveNSixFourRetainMs"] = f"{ret_ms[2]:.1f}"
        macros["EvalGFiveNSixFourReclaimMs"] = f"{rec_ms[2]:.1f}"
    macros["EvalGFiveNOnePct"] = f"{abs(float(g5_eff['N1-N1-D2']['change_percent'])):.1f}\\%"
    macros["EvalGFiveNEightPct"] = f"{abs(float(g5_eff['N8-N8-D2']['change_percent'])):.1f}\\%"
    macros["EvalGFiveNSixFourPct"] = f"{abs(float(g5_eff['N64-N64-D2']['change_percent'])):.1f}\\%"
    macros["EvalGFiveDepthTwoPct"] = f"{abs(float(g5_eff['Depth2-N3-D2']['change_percent'])):.1f}\\%"
    macros["EvalGFiveDepthFourPct"] = f"{abs(float(g5_eff['Depth4-N3-D4']['change_percent'])):.1f}\\%"
    return g5_scenes, g5_eff, ret_ms, rec_ms, inputs


def _draw_g5_reduction_bars(ax, g5_scenes, ests, lo_errs, hi_errs, bounds, title: str, fan64_ms_note: Optional[str] = None) -> None:
    import numpy as np

    x3 = np.arange(len(g5_scenes))
    colors = [C_BLUE if v >= 0 else C_ORANGE for v in ests]
    ax.bar(
        x3, ests, width=0.52, color=colors, edgecolor=C_DARK, lw=0.45, alpha=0.90,
        yerr=[lo_errs, hi_errs], error_kw={"ecolor": C_DARK, "elinewidth": 0.65, "capsize": 2.0},
    )
    ymin, ymax = padded_linear_limits(bounds, include_zero=True, bottom_frac=0.18, top_frac=0.30, min_span=5.0)
    if ymin < 0.0:
        ax.axhline(0.0, color=C_DARK, lw=0.8)
    for idx, val in enumerate(ests):
        offset = (ymax - ymin) * 0.025
        y_txt = (val + hi_errs[idx] + offset) if val >= 0 else (val - lo_errs[idx] - offset)
        va = "bottom" if val >= 0 else "top"
        ax.text(
            idx, y_txt, f"{val:+.1f}%" if val < 0 else f"{val:.1f}%", ha="center", va=va,
            fontsize=6.4, fontweight="bold" if abs(val) > 10 else "normal",
            color=C_BLUE if val > 10 else (C_ORANGE if val < 0 else C_DARK),
        )
    if fan64_ms_note is not None and len(ests) > 2 and ests[2] > 0:
        ax.annotate(
            fan64_ms_note, xy=(2.24, ests[2] * 0.72), xytext=(3.45, ests[2] * 0.72),
            ha="center", va="center", fontsize=6.0, color=C_DARK,
            bbox=dict(boxstyle="round,pad=0.22", facecolor="white", edgecolor=C_LIGHT, lw=0.7),
            arrowprops=dict(arrowstyle="->", color=C_GRAY, lw=0.75),
        )
    ax.set_xticks(x3)
    ax.set_xticklabels([lbl for _, lbl in g5_scenes])
    ax.set_xlabel("Call-graph topology")
    ax.set_ylabel("Latency reduction (%)")
    ax.set_ylim(ymin, ymax)
    ax.set_title(title)


def _draw_g5_panel(ax, paired_eff_tsv: Path, blocks_tsv: Optional[Path], macros: Dict[str, str], title: str) -> List[Path]:
    g5_scenes, g5_eff, ret_ms, rec_ms, inputs = _load_g5(paired_eff_tsv, blocks_tsv, macros)
    ests, lo_errs, hi_errs, bounds = [], [], [], []
    for s, _ in g5_scenes:
        row = g5_eff[s]
        est = -float(row["change_percent"])
        ci_lo = -float(row["ci95_high_percent"])
        ci_hi = -float(row["ci95_low_percent"])
        ests.append(est)
        lo_errs.append(max(0.0, est - ci_lo))
        hi_errs.append(max(0.0, ci_hi - est))
        bounds.extend([est, ci_lo, ci_hi])
    fan64_note = f"{ret_ms[2]:.1f} → {rec_ms[2]:.1f} ms" if (ret_ms is not None and rec_ms is not None) else None
    _draw_g5_reduction_bars(ax, g5_scenes, ests, lo_errs, hi_errs, bounds, title, fan64_ms_note=fan64_note)
    return inputs


def _load_g1(costs_tsv: Path, comparisons_tsv: Path, macros: Dict[str, str]):
    g1_costs = {
        (r["group"], r["path"], int(r["business_pages"]), r["variant"]): float(r["median_ns"])
        for r in read_table(costs_tsv, "\t")
    }
    g1_map = {
        (r["path"], int(r["business_pages"])): r
        for r in read_table(comparisons_tsv, "\t")
        if r["group"] == "ablation"
    }
    pages = sorted({p for _, p in g1_map})
    s1_base = g1_costs[("ablation", "store", 1, "full-off")]
    s1_row = g1_map[("store", 1)]
    macros["EvalGOneStoreOnePct"] = f"{-float(s1_row['delta_ns']) / s1_base * 100:.1f}\\%"
    macros["EvalGOneStoreOneRefMs"] = f"{s1_base / 1e6:.2f}"
    macros["EvalGOneStoreOneCmpMs"] = f"{(s1_base + float(s1_row['delta_ns'])) / 1e6:.2f}"
    macros["EvalGOneStoreZeroPct"] = f"{-float(g1_map[('store', 0)]['delta_ns']) / g1_costs[('ablation', 'store', 0, 'full-off')] * 100:.1f}\\%"
    macros["EvalGOneStoreMaxPct"] = f"{-float(g1_map[('store', max(pages))]['delta_ns']) / g1_costs[('ablation', 'store', max(pages), 'full-off')] * 100:.1f}\\%"
    macros["EvalGOneResZeroPct"] = f"{-float(g1_map[('resident', 0)]['delta_ns']) / g1_costs[('ablation', 'resident', 0, 'full-off')] * 100:.1f}\\%"
    macros["EvalGOneResMaxPct"] = f"{-float(g1_map[('resident', max(pages))]['delta_ns']) / g1_costs[('ablation', 'resident', max(pages), 'full-off')] * 100:.1f}\\%"
    return pages, g1_costs, g1_map


def _draw_g1_panel(ax, costs_tsv: Path, comparisons_tsv: Path, macros: Dict[str, str], title: str) -> List[Path]:
    import numpy as np

    pages, g1_costs, g1_map = _load_g1(costs_tsv, comparisons_tsv, macros)
    x4, w4 = np.arange(len(pages)), 0.34
    bounds: List[float] = []
    for i, (pk, lbl, col, hatch) in enumerate([("store", "Store path", C_GREEN, ""), ("resident", "Resident path", C_PURPLE, "//")]):
        ys, lo, hi = [], [], []
        for p in pages:
            base = g1_costs[("ablation", pk, p, "full-off")]
            row = g1_map[(pk, p)]
            est = -float(row["delta_ns"]) / base * 100.0
            ci_lo = -float(row["ci95_high_ns"]) / base * 100.0
            ci_hi = -float(row["ci95_low_ns"]) / base * 100.0
            ys.append(est); lo.append(max(0.0, est - ci_lo)); hi.append(max(0.0, ci_hi - est))
            bounds.extend([est, ci_lo, ci_hi])
        ax.bar(
            x4 + (i - 0.5) * w4, ys, width=w4, color=col, edgecolor=C_DARK, lw=0.45,
            hatch=hatch, label=lbl, alpha=0.90, yerr=[lo, hi],
            error_kw={"ecolor": C_DARK, "elinewidth": 0.65, "capsize": 1.6},
        )
    ymin, ymax = padded_linear_limits(bounds, include_zero=True, bottom_frac=0.16, top_frac=0.30, min_span=4.0)
    if ymin < 0.0:
        ax.axhline(0.0, color=C_DARK, lw=0.8)
    ax.set_xticks(x4)
    ax.set_xticklabels([f"{p} page" if p == 1 else f"{p} pages" for p in pages])
    ax.set_xlabel("Dirty application pages touched per tx")
    ax.set_ylabel("Latency reduction (%)")
    ax.set_ylim(ymin, ymax)
    ax.set_title(title)
    ax.legend(loc="upper right", frameon=True, framealpha=0.94, fontsize=6.4, borderpad=0.25)
    return [Path(costs_tsv), Path(comparisons_tsv)]


def export_g6_macros(source_path: Path, macros: Dict[str, str]) -> Tuple[Dict[str, float], List[Path]]:
    """Extract E07-G6 macros from paired-effect.tsv or native result/evidence JSON."""
    source_path = Path(source_path)
    if source_path.suffix == ".tsv":
        row = read_table(source_path, "\t")[0]
        red = float(row["latency_reduction_percent"])
        ci_lo = float(row["ci95_low_percent"])
        ci_hi = float(row["ci95_high_percent"])
    else:
        payload = json.loads(source_path.read_text(encoding="utf-8"))
        res = payload.get("result", payload)
        red = float(res["paired_latency_reduction_percent"])
        ci = res.get("paired_bootstrap_95_percent_ci")
        ci_lo = float(ci[0]) if ci else red
        ci_hi = float(ci[1]) if ci else red
    macros["EvalGSixSavePct"] = f"{red:.1f}\\%"
    macros["EvalGSixCiLow"] = f"{ci_lo:.1f}\\%"
    macros["EvalGSixCiHigh"] = f"{ci_hi:.1f}\\%"
    return {"reduction": red, "ci_lo": ci_lo, "ci_hi": ci_hi}, [source_path]


def render_g6_standalone(
    source_path: Path,
    out_dir: Path,
    macros: Dict[str, str],
    *,
    blocks_tsv: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G6 artifact-cache figure (eval-g6-artifact-cache)."""
    import numpy as np

    plt = apply_paper_style()
    stats, inputs = export_g6_macros(source_path, macros)
    fig, ax = plt.subplots(figsize=(SINGLE_COL_IN, 2.15))
    if blocks_tsv is not None and Path(blocks_tsv).is_file():
        inputs.append(Path(blocks_tsv))
        rows = [r for r in read_table(blocks_tsv, "\t") if r.get("clear") == "False"]
        byp = [float(r["steady_mean_ns"]) / 1e6 for r in rows if r["variant"] == "bypass-off"]
        reu = [float(r["steady_mean_ns"]) / 1e6 for r in rows if r["variant"] == "reuse-off"]
        med_b, med_r = statistics.median(byp), statistics.median(reu)
        x = np.array([0, 1])
        ax.bar(x, [med_b, med_r], width=0.48, color=[C_LIGHT, C_BLUE], edgecolor=C_DARK, lw=0.5, hatch=["//", ""])
        ymin, ymax = padded_linear_limits([*byp, *reu], include_zero=True, top_frac=0.30, min_span=0.3)
        ax.set_ylim(ymin, ymax)
        ax.set_xticks(x)
        ax.set_xticklabels(["Cache bypass", "Cache reuse"])
        ax.set_ylabel("Steady service latency (ms)")
        ax.text(
            0.5, 0.90, f"Paired reduction: {stats['reduction']:+.1f}% [{stats['ci_lo']:.1f}%, {stats['ci_hi']:.1f}%]",
            transform=ax.transAxes, ha="center", va="top", fontsize=6.4, fontweight="bold",
            color=C_BLUE if stats["reduction"] > 0 else C_ORANGE,
        )
    else:
        est, lo, hi = stats["reduction"], stats["ci_lo"], stats["ci_hi"]
        ax.bar([0], [est], width=0.45, color=C_BLUE, edgecolor=C_DARK, lw=0.5,
               yerr=[[max(0.0, est - lo)], [max(0.0, hi - est)]], error_kw={"ecolor": C_DARK, "elinewidth": 0.8, "capsize": 3.0})
        ymin, ymax = padded_linear_limits([est, lo, hi], include_zero=True, bottom_frac=0.20, top_frac=0.32, min_span=2.0)
        if ymin < 0.0:
            ax.axhline(0.0, color=C_DARK, lw=0.8)
        ax.set_ylim(ymin, ymax)
        ax.set_xticks([0])
        ax.set_xticklabels(["ReadonlyArtifactCache\n(reuse vs. bypass)"])
        ax.set_ylabel("Latency reduction (%)")
    ax.set_title("Cross-tx artifact cache ablation")
    fig.tight_layout()
    written = save_paper_figure(fig, out_dir, "eval-g6-artifact-cache", formats=formats)
    return written, inputs


def render_g5_from_statistics(
    statistics_json: Path,
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G5 latency-reduction figure directly from native statistics.json."""
    plt = apply_paper_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_IN * 1.15, 2.28))
    inputs = _draw_g5_panel(ax, statistics_json, None, macros, "Eager slot reclamation (reclaim vs. retain)")
    fig.tight_layout()
    written = save_paper_figure(fig, out_dir, "eval-g5-slot-reclaim", formats=formats)
    return written, inputs


def render_single_decoupling_panel(
    panel: str,
    paths: Sequence[Path],
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone single-experiment OSDI figure for E03, G2, G5, or G1."""
    plt = apply_paper_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_IN * 1.15, 2.28))
    if panel == "E03":
        inputs = _draw_e03_panel(ax, paths[0], paths[1], macros, "Closed trust-group external-call crossover")
        stem = "eval-e03-trust-groups"
    elif panel == "E07-G2":
        inputs = _draw_g2_panel(ax, paths[0], paths[1] if len(paths) > 1 else None, macros, "Zero-copy object handoff savings")
        stem = "eval-g2-zero-copy"
    elif panel == "E07-G5":
        blocks = paths[1] if len(paths) > 1 else None
        title = "Eager slot reclamation (reclaim vs. retain)" if paths[0].suffix == ".json" else "Eager slot reclamation"
        inputs = _draw_g5_panel(ax, paths[0], blocks, macros, title)
        stem = "eval-g5-slot-reclaim"
    elif panel == "E07-G1":
        inputs = _draw_g1_panel(ax, paths[0], paths[1], macros, "Dirty-page-only residency reset")
        stem = "eval-g1-dirty-pages"
    else:
        raise ValueError(f"unsupported decoupling panel: {panel}")
    fig.tight_layout()
    written = save_paper_figure(fig, out_dir, stem, formats=formats)
    return written, inputs


def extract_decoupling_macros(panel: str, paths: Sequence[Path], macros: Dict[str, str]) -> List[Path]:
    """Compute per-experiment decoupling macros without requiring matplotlib."""
    if panel == "E03":
        _load_e03(paths[0], paths[1], macros)
        return [Path(paths[0]), Path(paths[1])]
    if panel == "E07-G2":
        _, inputs = _load_g2(paths[0], paths[1] if len(paths) > 1 else None, macros)
        return inputs
    if panel == "E07-G5":
        _, _, _, _, inputs = _load_g5(paths[0], paths[1] if len(paths) > 1 else None, macros)
        return inputs
    if panel == "E07-G1":
        _load_g1(paths[0], paths[1], macros)
        return [Path(paths[0]), Path(paths[1])]
    if panel == "E07-G6":
        _, inputs = export_g6_macros(paths[0], macros)
        return inputs
    raise ValueError(f"unsupported panel: {panel}")


def render_decoupling_2x2_composite(
    e03_metrics_tsv: Path,
    e03_paired_tsv: Path,
    g2_paired_csv: Path,
    g2_all_tsv: Optional[Path],
    g5_paired_tsv: Path,
    g5_blocks_tsv: Optional[Path],
    g1_costs_tsv: Path,
    g1_comparisons_tsv: Path,
    g6_paired_tsv: Optional[Path],
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Optional paper composite (2x2) reusing the exact standalone panel renderers."""
    plt = apply_paper_style()
    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(DOUBLE_COL_IN, 4.10))
    inputs: List[Path] = []
    inputs.extend(_draw_e03_panel(ax1, e03_metrics_tsv, e03_paired_tsv, macros, "(a) Protection vs. provenance: closed trust groups"))
    inputs.extend(_draw_g2_panel(ax2, g2_paired_csv, g2_all_tsv, macros, "(b) Visibility vs. residency: zero-copy handoff"))
    inputs.extend(_draw_g5_panel(ax3, g5_paired_tsv, g5_blocks_tsv, macros, "(c) Slot memory vs. frame history: slot reclamation"))
    inputs.extend(_draw_g1_panel(ax4, g1_costs_tsv, g1_comparisons_tsv, macros, "(d) Cross-tx residency reset: dirty-page recovery"))
    if g6_paired_tsv is not None and Path(g6_paired_tsv).is_file():
        _, g6_in = export_g6_macros(g6_paired_tsv, macros)
        inputs.extend(g6_in)
    fig.tight_layout(w_pad=1.35, h_pad=1.15)
    written = save_paper_figure(fig, out_dir, "eval-decoupling-2x2", formats=formats)
    return written, inputs
