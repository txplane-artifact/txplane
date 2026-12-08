"""Data-driven standalone OSDI figures & macros for E07-G3 and E07-G4.

Design discipline:
  - Per-experiment first: E07-G3 emits eval-g3-placement + eval-g3-real and
    EvalGThree*/EvalGSixFour* macros independently; E07-G4 emits eval-g4-placement
    + eval-g4-coin and EvalGFour*/EvalCoinCross* macros independently.
  - Zero hardcoded crossover conclusions, capacity lines, or axis limits:
    R-axis crossovers are computed from observed data/paired intervals, capacity
    refusal markers are parsed from capacity records, and all axis limits derive
    from observed values.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from paper_style import (
    C_BLUE,
    C_DARK,
    C_GRAY,
    C_GREEN,
    C_ORANGE,
    C_PURPLE,
    DOUBLE_COL_IN,
    SINGLE_COL_IN,
    apply_paper_style,
    format_compact_int,
    padded_linear_limits,
    padded_log_limits,
    read_table,
    save_paper_figure,
)

PLACEMENT_STYLES = {
    "kernel-builtin": ("Kernel built-in", C_BLUE, "-", "o"),
    "kernel-module": ("Kernel module", C_ORANGE, "--", "s"),
    "host-reference": ("Host reference", C_GREEN, "-.", "^"),
    "contract-static": ("Contract-local (voluntary)", C_PURPLE, ":", "D"),
}
G3_PLACEMENTS = ("kernel-builtin", "kernel-module", "host-reference", "contract-static")
G4_PLACEMENTS = ("kernel-builtin", "kernel-module", "host-reference")


def _split_axes(rows, s_col: str, r_col: str, n_col: str, y_col: str, placements: Sequence[str]):
    d_s = {p: [] for p in placements}
    d_r = {p: [] for p in placements}
    d_n = {p: [] for p in placements}
    for row in rows:
        placement = row["placement"]
        if placement not in d_s:
            continue
        s_val, r_val, n_val = int(row[s_col]), int(row[r_col]), int(row[n_col])
        y_val = float(row[y_col])
        if r_val == 1 and n_val == 1:
            d_s[placement].append((s_val, y_val))
        if s_val == 1024 and n_val == 1:
            d_r[placement].append((r_val, y_val))
        if s_val == 1024 and r_val == 1:
            d_n[placement].append((n_val, y_val))
    for axis_dict in (d_s, d_r, d_n):
        for placement in axis_dict:
            pairs = sorted(axis_dict[placement])
            axis_dict[placement] = ([x for x, _ in pairs], [y for _, y in pairs])
    return d_s, d_r, d_n


def _read_g3_capacity_n(capacity_csv: Optional[Path]) -> Tuple[Optional[int], List[Path]]:
    if capacity_csv is None or not Path(capacity_csv).is_file():
        return None, []
    ns: List[int] = []
    for row in read_table(capacity_csv):
        if "CAPACITY_REJECTION" in (row.get("status") or ""):
            match = re.match(r"^MIX-\d+-\d+-(\d+)$", row.get("scenario", ""))
            if match:
                ns.append(int(match.group(1)))
    return (min(ns) if ns else None), [Path(capacity_csv)]


def _read_g4_capacity_n(sampling_csv: Path, capacity_csv: Optional[Path] = None) -> Tuple[Optional[int], List[Path]]:
    src = capacity_csv if (capacity_csv is not None and Path(capacity_csv).is_file()) else sampling_csv
    ns = [
        int(row["N"])
        for row in read_table(src)
        if row.get("family") != "coin" and row.get("classification") == "CAPACITY_REJECTION" and row.get("N")
    ]
    extra = [Path(capacity_csv)] if (capacity_csv is not None and Path(capacity_csv).is_file()) else []
    return (min(ns) if ns else None), extra


def _detect_r_crossover(
    d_r: Dict[str, Tuple[List[int], List[float]]],
    crossover_json: Optional[Path] = None,
    paired_csv: Optional[Path] = None,
) -> Tuple[Optional[Tuple[int, int]], str, List[Path]]:
    """Compute builtin-vs-host crossover bracket on R axis directly from measured data."""
    extra_inputs: List[Path] = []
    b_map = dict(zip(*d_r["kernel-builtin"]))
    h_map = dict(zip(*d_r["host-reference"]))
    xs = sorted(set(b_map) & set(h_map))

    if crossover_json is not None and Path(crossover_json).is_file():
        extra_inputs.append(Path(crossover_json))
        notes = json.loads(Path(crossover_json).read_text(encoding="utf-8"))
        for entry in notes:
            if entry.get("axis") == "R" and entry.get("comparison") == "kernel-builtin minus host-reference":
                brackets = entry.get("observed_sign_change_brackets") or []
                if brackets:
                    lo, hi = int(brackets[0][0]), int(brackets[0][1])
                    direction = "host_wins_above" if b_map[hi] > h_map[hi] else "builtin_wins_above"
                    return (lo, hi), direction, extra_inputs
                if all(h_map[x] < b_map[x] for x in xs):
                    return None, "host_always_faster", extra_inputs
                return None, "no_crossover", extra_inputs

    signs: List[Tuple[int, int]] = []
    if paired_csv is not None and Path(paired_csv).is_file():
        extra_inputs.append(Path(paired_csv))
        for row in read_table(paired_csv):
            if row.get("family") == "coin" or row.get("classification") not in (None, "", "Committed"):
                continue
            if row.get("comparison") != "kernel-builtin minus host-reference":
                continue
            if row.get("S_bytes") == "1024" and row.get("N") == "1" and row.get("ci95_low_ms") and row.get("ci95_high_ms"):
                lo_ci, hi_ci = float(row["ci95_low_ms"]), float(row["ci95_high_ms"])
                r_val = int(row["R_rounds"])
                if hi_ci < 0.0:
                    signs.append((r_val, -1))
                elif lo_ci > 0.0:
                    signs.append((r_val, 1))
        signs.sort()
    if not signs:
        for x in xs:
            diff = b_map[x] - h_map[x]
            if diff != 0.0:
                signs.append((x, 1 if diff > 0.0 else -1))

    for (x1, s1), (x2, s2) in zip(signs, signs[1:]):
        if s1 != s2:
            return (x1, x2), ("host_wins_above" if s2 > 0 else "builtin_wins_above"), extra_inputs
    if signs and all(s > 0 for _, s in signs):
        return None, "host_always_faster", extra_inputs
    return None, "no_crossover", extra_inputs


def _pick_ticks(xs: Sequence[int], max_count: int = 5) -> List[int]:
    vals = sorted(set(xs))
    if len(vals) <= max_count:
        return vals
    idxs = [round(i * (len(vals) - 1) / (max_count - 1)) for i in range(max_count)]
    return [vals[i] for i in dict.fromkeys(idxs)]


def _draw_placement_row(
    axes_row,
    row_lbl: str,
    pls: Sequence[str],
    d_s,
    d_r,
    d_n,
    *,
    cap_n: Optional[int],
    crossover: Optional[Tuple[int, int]],
    cross_dir: str,
    show_titles: bool = True,
    show_xlabels: bool = True,
) -> None:
    import matplotlib.ticker as mticker

    # Panel (a): State size S (log-log, data-driven ylim)
    ax = axes_row[0]
    s_all_y: List[float] = []
    for p in pls:
        lbl, col, ls, mk = PLACEMENT_STYLES[p]
        xs, ys = d_s[p]
        s_all_y.extend(ys)
        ax.plot([x / 1024.0 for x in xs], ys, color=col, ls=ls, marker=mk, markersize=3.2, label=lbl, markevery=max(1, len(xs) // 8))
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    s_ticks_b = _pick_ticks(d_s["kernel-builtin"][0], 5)
    ax.xaxis.set_major_locator(mticker.FixedLocator([x / 1024.0 for x in s_ticks_b]))
    ax.xaxis.set_major_formatter(mticker.FixedFormatter([f"{x}B" if x < 1024 else format_compact_int(x) for x in s_ticks_b]))
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_ylim(*padded_log_limits(s_all_y, bottom_mult=0.78, top_mult=1.75))
    ax.set_ylabel(f"{row_lbl}\nWarm latency (ms)")
    if show_titles:
        ax.set_title("(a) State size $S$")
    if show_xlabels:
        ax.set_xlabel("Inspected / processed state $S$")
    max_s_b = d_s["kernel-builtin"][0][-1]
    ratio_max_s = d_s["host-reference"][1][-1] / d_s["kernel-builtin"][1][-1]
    if ratio_max_s > 1.01:
        s_note = f"Host {ratio_max_s:.2f}x\nslower @ {format_compact_int(max_s_b)}"
        s_col = C_GREEN
    elif ratio_max_s < 0.99:
        s_note = f"Host {1.0 / ratio_max_s:.2f}x\nfaster @ {format_compact_int(max_s_b)}"
        s_col = C_ORANGE
    else:
        s_note = f"Parity @ {format_compact_int(max_s_b)}"
        s_col = C_GRAY
    ax.annotate(
        s_note, xy=(max_s_b / 1024.0, d_s["host-reference"][1][-1]),
        xytext=(0.06, 0.72), textcoords="axes fraction",
        fontsize=6.2, color=s_col, fontweight="bold",
        arrowprops=dict(arrowstyle="->", color=s_col, lw=0.8, connectionstyle="arc3,rad=-0.12"),
    )

    # Panel (b): Compute rounds R (log-X, data-driven linear Y + computed crossover bracket)
    ax = axes_row[1]
    r_all_y: List[float] = []
    for p in pls:
        lbl, col, ls, mk = PLACEMENT_STYLES[p]
        xs, ys = d_r[p]
        r_all_y.extend(ys)
        ax.plot(xs, ys, color=col, ls=ls, marker=mk, markersize=3.2, label=lbl, markevery=max(1, len(xs) // 8))
    r_xs = d_r["kernel-builtin"][0]
    ax.set_xscale("log", base=2)
    r_ticks = _pick_ticks(r_xs, 5)
    ax.xaxis.set_major_locator(mticker.FixedLocator(r_ticks))
    ax.xaxis.set_major_formatter(mticker.FixedFormatter([format_compact_int(x) for x in r_ticks]))
    ax.set_xlim(min(r_xs) * 0.72, max(r_xs) * 1.38)
    ax.set_ylim(*padded_linear_limits(r_all_y, include_zero=False, bottom_frac=0.14, top_frac=0.34, min_span=0.5))
    if crossover is not None and cross_dir == "host_wins_above":
        lo_x, hi_x = crossover
        ax.axvspan(lo_x, hi_x, color=C_GRAY, alpha=0.12)
        ax.axvspan(hi_x, max(r_xs) * 1.38, color=C_ORANGE, alpha=0.10)
        ax.axvline(lo_x, color=C_ORANGE, lw=0.7, ls=":")
        ax.axvline(hi_x, color=C_ORANGE, lw=0.7, ls="--")
        ax.text(
            0.05, 0.91, f"Crossover: {format_compact_int(lo_x)}–{format_compact_int(hi_x)}\nHost faster ≥ {format_compact_int(hi_x)}",
            transform=ax.transAxes, fontsize=6.0, color=C_ORANGE, fontweight="bold", va="top",
        )
    elif crossover is not None:
        lo_x, hi_x = crossover
        ax.axvspan(lo_x, hi_x, color=C_GRAY, alpha=0.12)
        ax.text(
            0.05, 0.91, f"Crossover: {format_compact_int(lo_x)}–{format_compact_int(hi_x)}",
            transform=ax.transAxes, fontsize=6.0, color=C_BLUE, fontweight="bold", va="top",
        )
    elif cross_dir == "host_always_faster":
        ax.text(0.05, 0.91, "Host faster across sweep", transform=ax.transAxes, fontsize=6.0, color=C_ORANGE, fontweight="bold", va="top")
    else:
        ax.text(0.05, 0.91, "No crossover observed", transform=ax.transAxes, fontsize=6.0, color=C_GRAY, va="top")
    if show_titles:
        ax.set_title("(b) Compute rounds $R$")
    if show_xlabels:
        ax.set_xlabel("Compute rounds $R$")

    # Panel (c): Steps / invocations N (normalized to built-in, data-driven capacity line & ylim)
    ax = axes_row[2]
    base_map = dict(zip(*d_n["kernel-builtin"]))
    n_ratios_all: List[float] = [1.0]
    for p in pls:
        lbl, col, ls, mk = PLACEMENT_STYLES[p]
        xs, ys = d_n[p]
        ratios = [y / base_map[x] for x, y in zip(xs, ys)]
        n_ratios_all.extend(ratios)
        ax.plot(xs, ratios, color=col, ls=ls, marker=mk, markersize=3.2, label=lbl)
    ax.axhline(1.0, color=C_GRAY, lw=0.7)
    ax.set_xscale("log", base=2)
    n_xs = list(d_n["kernel-builtin"][0])
    n_ticks = _pick_ticks(n_xs, 4)
    if cap_n is not None and cap_n not in n_ticks:
        n_ticks = sorted([*n_ticks[:-1], cap_n]) if len(n_ticks) >= 4 else sorted([*n_ticks, cap_n])
    ax.xaxis.set_major_locator(mticker.FixedLocator(n_ticks))
    ax.xaxis.set_major_formatter(mticker.FixedFormatter([str(x) for x in n_ticks]))
    max_n = max(max(n_xs), cap_n or max(n_xs))
    ax.set_xlim(min(n_xs) * 0.80, max_n * 1.30)
    ymin_n, ymax_n = padded_linear_limits(n_ratios_all, include_zero=False, bottom_frac=0.18, top_frac=0.38, min_span=0.05)
    ax.set_ylim(ymin_n, ymax_n)
    if cap_n is not None:
        ax.axvline(cap_n, color=C_GRAY, lw=0.9, ls="--")
        ax.text(
            cap_n * 1.06, 0.50, f"Cap. (N={cap_n})", transform=ax.get_xaxis_transform(),
            ha="left", va="center", rotation=90, fontsize=5.8, color=C_GRAY,
        )
    mod_deltas = [(m / b - 1.0) * 100.0 for b, m in zip(d_n["kernel-builtin"][1], d_n["kernel-module"][1])]
    ax.text(
        0.04, 0.93, f"Module: {min(mod_deltas):+.1f}% to {max(mod_deltas):+.1f}%",
        transform=ax.transAxes, fontsize=6.0, color=C_ORANGE, va="top",
    )
    if show_titles:
        ax.set_title("(c) Steps / calls $N$ (norm.)")
    if show_xlabels:
        ax.set_xlabel("Steps / calls per tx $N$")
    ax.set_ylabel("Ratio to built-in")


def extract_g3_data(
    g3_mixed_csv: Path,
    g3_real_csv: Optional[Path],
    macros: Dict[str, str],
    *,
    capacity_csv: Optional[Path] = None,
    crossover_json: Optional[Path] = None,
):
    g3_rows = read_table(g3_mixed_csv)
    g3_s, g3_r, g3_n = _split_axes(g3_rows, "S_bytes", "R_rounds", "N_calls", "median_block_latency_ms", G3_PLACEMENTS)
    cap_n, cap_in = _read_g3_capacity_n(capacity_csv)
    cross, cross_dir, cross_in = _detect_r_crossover(g3_r, crossover_json=crossover_json)

    macros["EvalGThreeOneMibBuiltinMs"] = f"{g3_s['kernel-builtin'][1][-1]:.1f}"
    macros["EvalGThreeOneMibModuleMs"] = f"{g3_s['kernel-module'][1][-1]:.1f}"
    macros["EvalGThreeOneMibHostMs"] = f"{g3_s['host-reference'][1][-1]:.1f}"
    macros["EvalGThreeOneMibRatio"] = f"{g3_s['host-reference'][1][-1] / g3_s['kernel-builtin'][1][-1]:.2f}\\times"
    g3_nr = [m / b for b, m in zip(g3_n["kernel-builtin"][1], g3_n["kernel-module"][1])]
    macros["EvalGThreeModTaxMin"] = f"{(min(g3_nr) - 1) * 100:.1f}\\%"
    macros["EvalGThreeModTaxMax"] = f"{(max(g3_nr) - 1) * 100:.1f}\\%"
    if g3_n.get("contract-static") and g3_n["contract-static"][1]:
        c_nr = [(1.0 - c / b) * 100.0 for b, c in zip(g3_n["kernel-builtin"][1], g3_n["contract-static"][1])]
        c_rr = [(1.0 - c / b) * 100.0 for b, c in zip(g3_r["kernel-builtin"][1], g3_r["contract-static"][1])]
        c_all = [*c_nr, *c_rr]
        macros["EvalGThreeContractNMinPct"] = f"{min(c_nr):.1f}\\%"
        macros["EvalGThreeContractNMaxPct"] = f"{max(c_nr):.1f}\\%"
        macros["EvalGThreeContractMinPct"] = f"{min(c_all):.1f}\\%"
        macros["EvalGThreeContractMaxPct"] = f"{max(c_all):.1f}\\%"
    if cap_n is not None:
        macros["EvalGThreeCapN"] = str(cap_n)
    if cross is not None:
        macros["EvalGThreeCrossLo"] = str(cross[0])
        macros["EvalGThreeCrossHi"] = str(cross[1])

    inputs = [Path(g3_mixed_csv), *cap_in, *cross_in]
    rmap = None
    if g3_real_csv is not None and Path(g3_real_csv).is_file():
        inputs.append(Path(g3_real_csv))
        rmap = {(r["scenario"], r["placement"]): float(r["median_block_latency_ms"]) for r in read_table(g3_real_csv)}
        macros["EvalGSixFourBuiltinMs"] = f"{rmap[('GS-64x1', 'kernel-builtin')]:.1f}"
        macros["EvalGSixFourModuleMs"] = f"{rmap[('GS-64x1', 'kernel-module')]:.1f}"
        macros["EvalGSixFourHostMs"] = f"{rmap[('GS-64x1', 'host-reference')]:.1f}"
        real_pts = ("NR-2-1", "NR-2-8", "NR-5-8", "GS-4x1", "GS-16x1", "GS-16x8", "GS-64x1")
        if all((p, pl) in rmap for p in real_pts for pl in ("kernel-builtin", "kernel-module", "host-reference")):
            mod_pcts = [(rmap[(p, "kernel-module")] / rmap[(p, "kernel-builtin")] - 1.0) * 100.0 for p in real_pts]
            nr_fast = [(1.0 - rmap[(p, "host-reference")] / rmap[(p, "kernel-builtin")]) * 100.0 for p in real_pts[:3]]
            gs_ratios = [rmap[(p, "host-reference")] / rmap[(p, "kernel-builtin")] for p in real_pts[3:]]
            gs_slow = [(r - 1.0) * 100.0 for r in gs_ratios]
            macros["EvalGThreeRealModMinPct"] = f"{min(mod_pcts):.1f}\\%"
            macros["EvalGThreeRealModMaxPct"] = f"{max(mod_pcts):.1f}\\%"
            nr_fmt = ".1f" if max(abs(v) for v in nr_fast) < 10.0 else ".0f"
            macros["EvalGThreeRealHostNrMinPct"] = f"{min(nr_fast):{nr_fmt}}\\%"
            macros["EvalGThreeRealHostNrMaxPct"] = f"{max(nr_fast):{nr_fmt}}\\%"
            macros["EvalGThreeRealHostGsMinX"] = f"{min(gs_ratios):.3f}\\times"
            macros["EvalGThreeRealHostGsMaxX"] = f"{max(gs_ratios):.3f}\\times"
            macros["EvalGThreeRealHostGsSlowMinPct"] = f"{min(gs_slow):.1f}\\%"
            macros["EvalGThreeRealHostGsSlowMaxPct"] = f"{max(gs_slow):.1f}\\%"
    return (g3_s, g3_r, g3_n, cap_n, cross, cross_dir, rmap), inputs


def extract_g4_data(
    g4_sampling_csv: Path,
    macros: Dict[str, str],
    *,
    capacity_csv: Optional[Path] = None,
    paired_csv: Optional[Path] = None,
):
    all_rows = read_table(g4_sampling_csv)
    syn_rows = [r for r in all_rows if r["family"] != "coin" and r["classification"] == "Committed"]
    coin_rows = [r for r in all_rows if r["family"] == "coin" and r["classification"] == "Committed"]
    g4_s, g4_r, g4_n = _split_axes(syn_rows, "S_bytes", "R_rounds", "N", "median_block_latency_ms", G4_PLACEMENTS)
    cap_n, cap_in = _read_g4_capacity_n(g4_sampling_csv, capacity_csv)
    cross, cross_dir, cross_in = _detect_r_crossover(g4_r, paired_csv=paired_csv)

    macros["EvalGFourOneMibBuiltinMs"] = f"{g4_s['kernel-builtin'][1][-1]:.1f}"
    macros["EvalGFourOneMibModuleMs"] = f"{g4_s['kernel-module'][1][-1]:.1f}"
    macros["EvalGFourOneMibHostMs"] = f"{g4_s['host-reference'][1][-1]:.1f}"
    macros["EvalGFourOneMibRatio"] = f"{g4_s['host-reference'][1][-1] / g4_s['kernel-builtin'][1][-1]:.2f}\\times"
    g4_nr = [m / b for b, m in zip(g4_n["kernel-builtin"][1], g4_n["kernel-module"][1])]
    macros["EvalGFourModTaxMin"] = f"{(min(g4_nr) - 1) * 100:.1f}\\%"
    macros["EvalGFourModTaxMax"] = f"{(max(g4_nr) - 1) * 100:.1f}\\%"
    if cap_n is not None:
        macros["EvalGFourCapN"] = str(cap_n)
    if cross is not None:
        macros["EvalGFourCrossLo"] = str(cross[0])
        macros["EvalGFourCrossHi"] = str(cross[1])

    cmap = {(r["point"], r["placement"]): float(r["median_block_latency_ms"]) for r in coin_rows}
    if ("COIN-reuse-local-8", "kernel-builtin") in cmap:
        macros["EvalCoinLocalBuiltinMs"] = f"{cmap[('COIN-reuse-local-8', 'kernel-builtin')]:.2f}"
        macros["EvalCoinLocalModuleMs"] = f"{cmap[('COIN-reuse-local-8', 'kernel-module')]:.2f}"
        macros["EvalCoinLocalHostMs"] = f"{cmap[('COIN-reuse-local-8', 'host-reference')]:.2f}"
        lpct = (cmap[("COIN-reuse-local-8", "host-reference")] / cmap[("COIN-reuse-local-8", "kernel-builtin")] - 1) * 100
        macros["EvalCoinLocalHostPct"] = f"{lpct:+.1f}\\%"
    if ("COIN-reuse-cross-domain-8", "kernel-builtin") in cmap:
        macros["EvalCoinCrossBuiltinMs"] = f"{cmap[('COIN-reuse-cross-domain-8', 'kernel-builtin')]:.1f}"
        macros["EvalCoinCrossModuleMs"] = f"{cmap[('COIN-reuse-cross-domain-8', 'kernel-module')]:.1f}"
        macros["EvalCoinCrossHostMs"] = f"{cmap[('COIN-reuse-cross-domain-8', 'host-reference')]:.1f}"
        pct = (cmap[("COIN-reuse-cross-domain-8", "host-reference")] / cmap[("COIN-reuse-cross-domain-8", "kernel-builtin")] - 1) * 100
        macros["EvalCoinCrossHostPct"] = f"{pct:+.1f}\\%"

    inputs = [Path(g4_sampling_csv), *cap_in, *cross_in]
    return (g4_s, g4_r, g4_n, cap_n, cross, cross_dir, cmap), inputs


def _draw_g3_real_bars(ax, rmap: Dict[Tuple[str, str], float], title: str = "Concrete security rules (ratio to built-in)") -> None:
    import numpy as np

    pts = [
        ("NR-2-1", "NR 2c×1"), ("NR-2-8", "NR 2c×8"), ("NR-5-8", "NR 5c×8"),
        ("GS-4x1", "GS 4×1"), ("GS-16x1", "GS 16×1"),
        ("GS-16x8", "GS 16×8"), ("GS-64x1", "GS 64×1"),
    ]
    y = np.arange(len(pts))
    mod_ratios = [rmap[(p, "kernel-module")] / rmap[(p, "kernel-builtin")] for p, _ in pts]
    host_ratios = [rmap[(p, "host-reference")] / rmap[(p, "kernel-builtin")] for p, _ in pts]
    base_ms = [rmap[(p, "kernel-builtin")] for p, _ in pts]

    xmin, xmax = padded_linear_limits([1.0, *mod_ratios, *host_ratios], include_zero=False, bottom_frac=0.42, top_frac=0.38, min_span=0.20)
    xmin = min(xmin, min(host_ratios) - 0.052)
    xmax = max(xmax, max(mod_ratios) + 0.058)
    ax.axvline(1.0, color=C_BLUE, lw=1.0, ls="--", zorder=2, label="Kernel built-in (1.0×)")
    ax.axhline(2.5, color=C_GRAY, lw=0.75, ls=":")

    for i in range(len(pts)):
        ax.plot([1.0, mod_ratios[i]], [i + 0.14, i + 0.14], color=C_ORANGE, lw=0.9, alpha=0.55, zorder=2)
        ax.plot([1.0, host_ratios[i]], [i - 0.14, i - 0.14], color=C_GREEN, lw=0.9, alpha=0.55, zorder=2)

    ax.scatter(mod_ratios, y + 0.14, color=C_ORANGE, marker="s", s=26, edgecolor=C_DARK, lw=0.45, zorder=4, label="Kernel module")
    ax.scatter(host_ratios, y - 0.14, color=C_GREEN, marker="^", s=30, edgecolor=C_DARK, lw=0.45, zorder=4, label="Host reference")

    ax.set_yticks(y)
    ax.set_yticklabels([f"{lbl} ({ms:.1f} ms)" for (_, lbl), ms in zip(pts, base_ms)], fontsize=6.6)
    ax.invert_yaxis()
    ax.set_xlim(xmin, xmax)
    ax.set_xlabel("Latency relative to Kernel built-in (×)")
    ax.set_title(title, pad=14)

    nr_host = host_ratios[:3]
    if all(r < 1.0 for r in nr_host):
        nr_lo = (1.0 - max(nr_host)) * 100.0
        nr_hi = (1.0 - min(nr_host)) * 100.0
        nr_fmt = ".1f" if nr_hi < 10.0 else ".0f"
        nr_txt = f"No-reentry:\nHost {nr_lo:{nr_fmt}}–{nr_hi:{nr_fmt}}%\nfaster"
    else:
        nr_txt = f"No-reentry:\nHost {min(nr_host):.2f}–{max(nr_host):.2f}×"
    gs_host = host_ratios[3:]
    mod_min = (min(mod_ratios) - 1.0) * 100.0
    mod_max = (max(mod_ratios) - 1.0) * 100.0
    mod_txt = (
        f"Module:\n+{mod_min:.1f}–{mod_max:.1f}%\nslower"
        if mod_min >= 0.0
        else f"Module:\n{mod_min:+.1f}% to {mod_max:+.1f}%"
    )
    left_x = xmin + (xmax - xmin) * 0.025
    if all(r > 1.0 for r in gs_host):
        gs_lo = (min(gs_host) - 1.0) * 100.0
        gs_hi = (max(gs_host) - 1.0) * 100.0
        gs_txt = f"Grant-shape:\nHost +{gs_lo:.1f}–{gs_hi:.1f}%"
    elif all(0.95 <= r <= 1.05 for r in gs_host):
        gs_txt = f"Grant-shape:\nHost ≈ parity\n({min(gs_host):.3f}–{max(gs_host):.3f}×)"
    else:
        gs_txt = f"Grant-shape:\nHost {min(gs_host):.3f}–\n{max(gs_host):.3f}×"
    ax.text(left_x, 1.05, nr_txt, fontsize=5.6, color=C_GREEN, fontweight="bold", ha="left", va="center")
    ax.text(left_x, 3.85, gs_txt, fontsize=5.6, color=C_GRAY, fontweight="bold", ha="left", va="center")
    ax.text(max(mod_ratios) + (xmax - xmin) * 0.02, 3.10, mod_txt, fontsize=5.6, color=C_ORANGE, fontweight="bold", ha="left", va="center")
    ax.legend(
        loc="lower center", bbox_to_anchor=(0.50, 0.995), ncol=3, frameon=False,
        fontsize=5.6, columnspacing=0.65, handlelength=1.15, handletextpad=0.28,
    )


def _draw_g4_coin_bars(ax, cmap: Dict[Tuple[str, str], float], title: str = "Coin service workloads across placements") -> None:
    import numpy as np

    pl_spec = [
        ("kernel-builtin", "Kernel built-in", C_BLUE, ""),
        ("kernel-module", "Kernel module", C_ORANGE, "//"),
        ("host-reference", "Host reference", C_GREEN, ".."),
    ]
    cpts = [
        ("COIN-transfer-8", "Transfer\n(8x)"), ("COIN-split-8", "Split\n(8x)"),
        ("COIN-merge-8", "Merge\n(8x)"), ("COIN-reuse-local-8", "Local\nreuse (8x)"),
        ("COIN-reuse-cross-domain-8", "Cross-dom.\nreuse (8x)"),
    ]
    x2, w = np.arange(len(cpts)), 0.25
    all_vals: List[float] = []
    for i, (pl, lbl, col, hatch) in enumerate(pl_spec):
        vals = [cmap[(p, pl)] for p, _ in cpts]
        all_vals.extend(vals)
        ax.bar(x2 + (i - 1) * w, vals, width=w, color=col, edgecolor=C_DARK, lw=0.45, hatch=hatch, label=lbl, alpha=0.90)
    ymin, ymax = padded_linear_limits(all_vals, include_zero=True, top_frac=0.30, min_span=5.0)
    ax.set_ylim(ymin, ymax)
    if ("COIN-reuse-local-8", "host-reference") in cmap and ("COIN-reuse-local-8", "kernel-builtin") in cmap:
        loc_h = cmap[("COIN-reuse-local-8", "host-reference")]
        loc_b = cmap[("COIN-reuse-local-8", "kernel-builtin")]
        loc_pct = (loc_h / loc_b - 1.0) * 100.0
        ax.annotate(
            f"Local:\nhost {loc_pct:+.0f}%",
            xy=(3 + w, loc_h + (ymax - ymin) * 0.01),
            xytext=(0.45, 0.48), textcoords="axes fraction",
            fontsize=6.1, color=C_GREEN if loc_pct >= 0 else C_ORANGE, fontweight="bold",
            arrowprops=dict(arrowstyle="->", color=C_GREEN if loc_pct >= 0 else C_ORANGE, lw=0.8),
        )
    host_v = cmap[("COIN-reuse-cross-domain-8", "host-reference")]
    built_v = cmap[("COIN-reuse-cross-domain-8", "kernel-builtin")]
    pct = (host_v / built_v - 1.0) * 100.0
    ax.annotate(
        f"Cross-dom.:\nhost {pct:+.0f}%",
        xy=(4 + w, host_v + (ymax - ymin) * 0.01),
        xytext=(0.50, 0.80), textcoords="axes fraction",
        fontsize=6.1, color=C_GREEN if pct >= 0 else C_ORANGE, fontweight="bold",
        arrowprops=dict(arrowstyle="->", color=C_GREEN if pct >= 0 else C_ORANGE, lw=0.8),
    )
    ax.set_xticks(x2)
    ax.set_xticklabels([lbl for _, lbl in cpts], fontsize=6.6)
    ax.set_ylabel("Warm latency (ms)")
    ax.set_title(title)
    ax.legend(loc="upper left", frameon=True, framealpha=0.93, fontsize=6.0, borderpad=0.25)


def render_g3_standalone(
    g3_mixed_csv: Path,
    g3_real_csv: Optional[Path],
    out_dir: Path,
    macros: Dict[str, str],
    *,
    capacity_csv: Optional[Path] = None,
    crossover_json: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G3 figures: eval-g3-placement (1x3) and eval-g3-real."""
    plt = apply_paper_style()
    (g3_s, g3_r, g3_n, cap_n, cross, cross_dir, rmap), inputs = extract_g3_data(
        g3_mixed_csv, g3_real_csv, macros, capacity_csv=capacity_csv, crossover_json=crossover_json,
    )
    written: List[Path] = []
    fig, axes = plt.subplots(1, 3, figsize=(DOUBLE_COL_IN, 2.30))
    _draw_placement_row(axes, "Security Policy", G3_PLACEMENTS, g3_s, g3_r, g3_n, cap_n=cap_n, crossover=cross, cross_dir=cross_dir)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.04), ncol=4, frameon=True, framealpha=0.95, columnspacing=1.1)
    fig.tight_layout(rect=[0, 0, 1, 0.90], w_pad=1.30)
    written.extend(save_paper_figure(fig, out_dir, "eval-g3-placement", formats=formats))

    if rmap is not None:
        fig2, ax2 = plt.subplots(figsize=(SINGLE_COL_IN * 1.18, 2.30))
        _draw_g3_real_bars(ax2, rmap)
        fig2.tight_layout()
        written.extend(save_paper_figure(fig2, out_dir, "eval-g3-real", formats=formats))
    return written, inputs


def render_g4_standalone(
    g4_sampling_csv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    *,
    capacity_csv: Optional[Path] = None,
    paired_csv: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G4 figures: eval-g4-placement (1x3) and eval-g4-coin."""
    plt = apply_paper_style()
    (g4_s, g4_r, g4_n, cap_n, cross, cross_dir, cmap), inputs = extract_g4_data(
        g4_sampling_csv, macros, capacity_csv=capacity_csv, paired_csv=paired_csv,
    )
    written: List[Path] = []
    fig, axes = plt.subplots(1, 3, figsize=(DOUBLE_COL_IN, 2.30))
    _draw_placement_row(axes, "Functional Service", G4_PLACEMENTS, g4_s, g4_r, g4_n, cap_n=cap_n, crossover=cross, cross_dir=cross_dir)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.04), ncol=3, frameon=True, framealpha=0.95, columnspacing=1.2)
    fig.tight_layout(rect=[0, 0, 1, 0.90], w_pad=1.30)
    written.extend(save_paper_figure(fig, out_dir, "eval-g4-placement", formats=formats))

    if ("COIN-reuse-cross-domain-8", "kernel-builtin") in cmap:
        fig2, ax2 = plt.subplots(figsize=(SINGLE_COL_IN * 1.18, 2.30))
        _draw_g4_coin_bars(ax2, cmap)
        fig2.tight_layout()
        written.extend(save_paper_figure(fig2, out_dir, "eval-g4-coin", formats=formats))
    return written, inputs


def render_placement_g3_g4_composite(
    g3_mixed_csv: Path,
    g4_sampling_csv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    *,
    g3_capacity_csv: Optional[Path] = None,
    g3_crossover_json: Optional[Path] = None,
    g4_capacity_csv: Optional[Path] = None,
    g4_paired_csv: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Optional paper composite (2x3) reusing the exact standalone G3 & G4 row renderers."""
    plt = apply_paper_style()
    (g3_s, g3_r, g3_n, g3_cap, g3_cr, g3_dir, _), in3 = extract_g3_data(
        g3_mixed_csv, None, macros, capacity_csv=g3_capacity_csv, crossover_json=g3_crossover_json,
    )
    (g4_s, g4_r, g4_n, g4_cap, g4_cr, g4_dir, _), in4 = extract_g4_data(
        g4_sampling_csv, macros, capacity_csv=g4_capacity_csv, paired_csv=g4_paired_csv,
    )
    fig, axes = plt.subplots(2, 3, figsize=(DOUBLE_COL_IN, 3.85))
    _draw_placement_row(axes[0], "Security Policy", G3_PLACEMENTS, g3_s, g3_r, g3_n, cap_n=g3_cap, crossover=g3_cr, cross_dir=g3_dir, show_titles=True, show_xlabels=False)
    _draw_placement_row(axes[1], "Functional Service", G4_PLACEMENTS, g4_s, g4_r, g4_n, cap_n=g4_cap, crossover=g4_cr, cross_dir=g4_dir, show_titles=False, show_xlabels=True)
    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.03), ncol=4, frameon=True, framealpha=0.95, columnspacing=1.0, fontsize=6.8)
    fig.tight_layout(rect=[0, 0, 1, 0.94], w_pad=1.35, h_pad=0.9)
    written = save_paper_figure(fig, out_dir, "eval-placement-g3-g4", formats=formats)
    return written, [*in3, *in4]


def render_g3_g4_real_composite(
    g3_real_csv: Path,
    g4_sampling_csv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Optional paper composite combining G3 concrete rules and G4 Coin workloads."""
    plt = apply_paper_style()
    rmap = {(r["scenario"], r["placement"]): float(r["median_block_latency_ms"]) for r in read_table(g3_real_csv)}
    coin_rows = [r for r in read_table(g4_sampling_csv) if r["family"] == "coin" and r["classification"] == "Committed"]
    cmap = {(r["point"], r["placement"]): float(r["median_block_latency_ms"]) for r in coin_rows}
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(DOUBLE_COL_IN, 2.52), gridspec_kw={"width_ratios": [1.14, 1.0]})
    _draw_g3_real_bars(ax1, rmap, "(a) Concrete security rules (ratio to built-in)")
    _draw_g4_coin_bars(ax2, cmap, "(b) Coin service workloads across placements")
    fig.tight_layout(w_pad=1.20)
    written = save_paper_figure(fig, out_dir, "eval-g3-g4-real", formats=formats)
    return written, [Path(g3_real_csv), Path(g4_sampling_csv)]
