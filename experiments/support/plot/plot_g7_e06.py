"""Data-driven OSDI figure & macro exporters for E07-G7 and E06."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from paper_style import (
    C_BLUE,
    C_DARK,
    C_GRAY,
    C_GREEN,
    C_LIGHT,
    C_ORANGE,
    C_PURPLE,
    C_SKY,
    C_YELLOW,
    DOUBLE_COL_IN,
    SINGLE_COL_IN,
    apply_paper_style,
    padded_linear_limits,
    read_table,
    save_paper_figure,
)
from paper_tables import export_e06_cost_model_table

G7_SCENES = [
    ("scale-1", "F1"), ("scale-8", "F8"), ("scale-64", "F64"),
    ("object-ro-256", "RO-256B"), ("object-ro-65536", "RO-64K"),
    ("object-rw-256", "RW-256B"), ("object-rw-4096", "RW-4K"),
    ("object-rw-65536", "RW-64K"), ("depth-2", "D2"), ("depth-4", "D4"),
]

E06_SEQS = [
    ("minimal", "Minimal tx"),
    ("d1-eight", "8-hop chain"),
    ("g4-split-use-merge-8", "Coin reuse (8×)"),
    ("g5-n64", "Fan-out 64"),
    ("g3-mixed-1m", "1 MiB guard scan"),
]

E06_BUCKET_MAP = {
    "admission": "admission", "frame": "frame", "restore": "frame",
    "dispatch": "dispatch", "abi": "dispatch", "provider_abi": "dispatch",
    "context": "dispatch", "grant": "grant_hook", "hook": "grant_hook",
    "module.security": "sec_module", "coin": "service", "objects": "service",
    "effects": "effects", "settlement": "effects", "unclassified": "residual",
}

E06_BUCKETS = [
    ("admission", "Admission & init", C_BLUE, ""),
    ("frame", "Frames & slots", C_ORANGE, "//"),
    ("dispatch", "Trap dispatch & ABI", C_GREEN, ".."),
    ("grant_hook", "Grants & hooks", C_PURPLE, "xx"),
    ("service", "Built-in services", C_SKY, "\\\\"),
    ("sec_module", "Security module body", "#8C564B", "++"),
    ("effects", "Effects & settle", C_YELLOW, "--"),
    ("residual", "Residual", C_LIGHT, ""),
]


def _load_g7_series(latency_tsv: Path, paired_diff_tsv: Path, macros: Dict[str, str]):
    g7_lat = read_table(latency_tsv, "\t")
    g7_diff = read_table(paired_diff_tsv, "\t")
    lat_map = {(r["scene"], r["mode"]): float(r["steady_block_median_ns"]) for r in g7_lat}
    diff_map = {(r["scene"], r["comparison"]): r for r in g7_diff}

    series = {}
    all_gains: List[float] = []
    bounds: List[float] = []
    for mode in ("F", "P", "H"):
        ys, lo, hi = [], [], []
        for scene, _ in G7_SCENES:
            ref = lat_map[(scene, mode)]
            row = diff_map[(scene, f"T-{mode}")]
            est = float(row["reference_minus_T_ns"]) / ref * 100.0
            ci_lo = float(row["ci95_low_ns"]) / ref * 100.0
            ci_hi = float(row["ci95_high_ns"]) / ref * 100.0
            ys.append(est)
            lo.append(max(0.0, est - ci_lo))
            hi.append(max(0.0, ci_hi - est))
            all_gains.append(est)
            bounds.extend([est, ci_lo, ci_hi])
        series[mode] = (ys, lo, hi)

    macros["EvalGSevenMinPct"] = f"{min(all_gains):.1f}\\%"
    macros["EvalGSevenMaxPct"] = f"{max(all_gains):.1f}\\%"
    macros["EvalGSevenScaleOneTms"] = f"{lat_map[('scale-1', 'T')] / 1e6:.2f}"
    macros["EvalGSevenScaleSixFourTms"] = f"{lat_map[('scale-64', 'T')] / 1e6:.2f}"
    macros["EvalGSevenScaleOneSaveMs"] = f"{float(diff_map[('scale-1', 'T-F')]['reference_minus_T_ns']) / 1e6:.2f}"
    macros["EvalGSevenScaleSixFourSaveMs"] = f"{float(diff_map[('scale-64', 'T-F')]['reference_minus_T_ns']) / 1e6:.2f}"
    return series, bounds


def _load_g7_from_statistics_json(stats_json: Path, macros: Dict[str, str]):
    import json

    chart = json.loads(Path(stats_json).read_text(encoding="utf-8"))
    lat_map = {(r["scene"], r["mode"]): float(r["block_median_ns"]) for r in chart["distributions"]}
    diff_map = {(r["scene"], r["comparison"]): r["reference_minus_T_ns"] for r in chart["comparisons"]}

    series = {}
    all_gains: List[float] = []
    bounds: List[float] = []
    for mode in ("F", "P", "H"):
        ys, lo, hi = [], [], []
        for scene, _ in G7_SCENES:
            ref = lat_map[(scene, mode)]
            entry = diff_map[(scene, f"T-{mode}")]
            est = float(entry["estimate"]) / ref * 100.0
            ci = entry.get("ci95") or [entry["estimate"], entry["estimate"]]
            ci_lo = float(ci[0]) / ref * 100.0
            ci_hi = float(ci[1]) / ref * 100.0
            ys.append(est)
            lo.append(max(0.0, est - ci_lo))
            hi.append(max(0.0, ci_hi - est))
            all_gains.append(est)
            bounds.extend([est, ci_lo, ci_hi])
        series[mode] = (ys, lo, hi)

    macros["EvalGSevenMinPct"] = f"{min(all_gains):.1f}\\%"
    macros["EvalGSevenMaxPct"] = f"{max(all_gains):.1f}\\%"
    macros["EvalGSevenScaleOneTms"] = f"{lat_map[('scale-1', 'T')] / 1e6:.2f}"
    macros["EvalGSevenScaleSixFourTms"] = f"{lat_map[('scale-64', 'T')] / 1e6:.2f}"
    macros["EvalGSevenScaleOneSaveMs"] = f"{float(diff_map[('scale-1', 'T-F')]['estimate']) / 1e6:.2f}"
    macros["EvalGSevenScaleSixFourSaveMs"] = f"{float(diff_map[('scale-64', 'T-F')]['estimate']) / 1e6:.2f}"
    return series, bounds


def extract_g7_macros(latency_tsv: Path, paired_diff_tsv: Path, macros: Dict[str, str]) -> List[Path]:
    """Compute E07-G7 macros without requiring matplotlib."""
    _load_g7_series(latency_tsv, paired_diff_tsv, macros)
    return [Path(latency_tsv), Path(paired_diff_tsv)]


def extract_g7_macros_from_stats(stats_json: Path, macros: Dict[str, str]) -> List[Path]:
    """Compute E07-G7 macros directly from native measurement/statistics.json."""
    _load_g7_from_statistics_json(stats_json, macros)
    return [Path(stats_json)]


def _draw_g7_figure(series, bounds, out_dir: Path, formats: Sequence[str]) -> List[Path]:
    import numpy as np

    plt = apply_paper_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_IN, 2.28))
    x = np.arange(len(G7_SCENES))
    w = 0.27
    for idx, (mode, label, color, hatch) in enumerate(
        [("F", "vs. Per-frame (F)", C_BLUE, ""), ("P", "vs. Per-process (P)", C_ORANGE, "//"), ("H", "vs. Hybrid (H)", C_GREEN, "..")]
    ):
        ys, lo, hi = series[mode]
        ax.bar(
            x + (idx - 1) * w, ys, width=w, color=color, edgecolor=C_DARK,
            lw=0.4, hatch=hatch, label=label, alpha=0.90,
            yerr=[lo, hi], error_kw={"ecolor": C_DARK, "elinewidth": 0.55, "capsize": 1.2},
        )
    ymin, ymax = padded_linear_limits(bounds, include_zero=True, bottom_frac=0.14, top_frac=0.38, min_span=2.0)
    if ymin < 0.0:
        ax.axhline(0.0, color=C_DARK, lw=0.75)
    ax.axvline(2.5, color=C_GRAY, lw=0.65, ls="--")
    ax.axvline(7.5, color=C_GRAY, lw=0.65, ls="--")
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in G7_SCENES], rotation=35, ha="right", fontsize=6.5)
    ax.set_ylabel("Latency reduction (%)", fontsize=7.3)
    ax.set_ylim(ymin, ymax)
    ax.legend(
        loc="upper center", ncol=3, frameon=True, framealpha=0.95,
        fontsize=5.3, columnspacing=0.40, handletextpad=0.22, borderpad=0.20,
    )
    trans = ax.get_xaxis_transform()
    ax.text(1.0, 0.78, "Fan-out", transform=trans, ha="center", fontsize=6.0, color=C_GRAY)
    ax.text(5.0, 0.78, "Object access", transform=trans, ha="center", fontsize=6.0, color=C_GRAY)
    ax.text(8.5, 0.78, "Depth", transform=trans, ha="center", fontsize=6.0, color=C_GRAY)
    fig.tight_layout()
    return save_paper_figure(fig, out_dir, "eval-g7-org", formats=formats)


def render_g7_org(
    latency_tsv: Path,
    paired_diff_tsv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G7 figure (eval-g7-org) from TSVs with data-driven limits."""
    series, bounds = _load_g7_series(latency_tsv, paired_diff_tsv, macros)
    return _draw_g7_figure(series, bounds, out_dir, formats), [Path(latency_tsv), Path(paired_diff_tsv)]


def render_g7_org_from_stats(
    stats_json: Path,
    out_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E07-G7 figure (eval-g7-org) directly from native statistics.json."""
    series, bounds = _load_g7_from_statistics_json(stats_json, macros)
    return _draw_g7_figure(series, bounds, out_dir, formats), [Path(stats_json)]


def _load_e06_data(kernel_costs_csv: Path, paper_numbers_csv: Path, operations_csv: Path, macros: Dict[str, str]):
    rows = read_table(kernel_costs_csv)
    present_cases = {r["case"] for r in rows if r["role"] in ("measure", "sample") and r["level"] == "family"}
    active_seqs = [(c, lbl) for c, lbl in E06_SEQS if c in present_cases]
    totals = {s: {b[0]: 0 for b in E06_BUCKETS} for s, _ in active_seqs}
    max_ord: Dict[str, int] = {}
    for row in rows:
        if row["role"] in ("measure", "sample") and row["level"] == "family" and row["case"] in totals:
            ord_v = int(row["ordinal"])
            if ord_v > max_ord.get(row["case"], -1):
                max_ord[row["case"]] = ord_v
    for row in rows:
        if row["role"] in ("measure", "sample") and row["level"] == "family" and row["case"] in totals:
            if int(row["ordinal"]) != max_ord[row["case"]]:
                continue
            totals[row["case"]][E06_BUCKET_MAP.get(row["mechanism"], "residual")] += int(row["sparse_exclusive_ns"])

    res_pcts = [totals[s]["residual"] / sum(totals[s].values()) * 100.0 for s, _ in active_seqs]
    max_res = max(res_pcts)
    macros["EvalESixResidualMaxPct"] = f"{max_res:.1f}\\%"
    macros["EvalESixMinAdmPct"] = f"{totals['minimal']['admission'] / sum(totals['minimal'].values()) * 100:.1f}\\%"
    macros["EvalESixFanFramePct"] = f"{totals['g5-n64']['frame'] / sum(totals['g5-n64'].values()) * 100:.1f}\\%"
    macros["EvalESixFanDispPct"] = f"{totals['g5-n64']['dispatch'] / sum(totals['g5-n64'].values()) * 100:.1f}\\%"
    macros["EvalESixCoinSvcPct"] = f"{totals['g4-split-use-merge-8']['service'] / sum(totals['g4-split-use-merge-8'].values()) * 100:.1f}\\%"
    if "g3-mixed-1m" in totals:
        macros["EvalESixGuardBodyPct"] = f"{totals['g3-mixed-1m']['sec_module'] / sum(totals['g3-mixed-1m'].values()) * 100:.1f}\\%"

    outer_rows = {r["case"]: r for r in read_table(paper_numbers_csv)}
    op_rows = read_table(operations_csv)
    min_outer = outer_rows["minimal"]
    prep_us = float(min_outer["prepare_ns_median"]) / 1e3
    vm_us = float(min_outer.get("vm_ns_median") or min_outer["execute_ns_median"]) / 1e3
    clean_us = float(min_outer["cleanup_ns_median"]) / 1e3
    val_us = float(min_outer.get("validate_ns_median") or 0.0) / 1e3
    commit_us = float(min_outer["commit_ns_median"]) / 1e3
    res_us = float(min_outer.get("outer_residual_ns_median") or 0.0) / 1e3
    stage_sum_ms = (prep_us + vm_us + clean_us + val_us + commit_us + res_us) / 1e3

    # Separate quiet-production outer medians from sparse-diagnostic guest-kernel exclusive time.
    macros["EvalESixFloorTotalMs"] = f"{float(min_outer['service_ns_median']) / 1e6:.2f}"
    macros["EvalESixFloorPrepUs"] = f"{prep_us:.0f}"
    macros["EvalESixQuietVmUs"] = f"{vm_us:.0f}"
    macros["EvalESixFloorCleanUs"] = f"{clean_us:.0f}"
    macros["EvalESixFloorValUs"] = f"{val_us:.0f}"
    macros["EvalESixFloorCommitUs"] = f"{commit_us:.0f}"
    macros["EvalESixFloorResUs"] = f"{res_us:.0f}"
    macros["EvalESixFloorStageSumMs"] = f"{stage_sum_ms:.3f}"
    macros["EvalESixDiagKernUs"] = f"{sum(totals['minimal'].values()) / 1e3:.0f}"

    op_max: Dict[str, int] = {}
    for row in op_rows:
        if row["role"] == "measure":
            op_max[row["case"]] = max(op_max.get(row["case"], -1), int(row["ordinal"]))
    op_map = {
        (r["case"], r["operation"]): (int(r["requests"]), int(r["sparse_kernel_ns"]) / 1e3, int(r["sparse_hcall_ns"]) / 1e3)
        for r in op_rows
        if r["role"] == "measure" and int(r["ordinal"]) == op_max.get(r["case"], -2)
    }
    root_ret_k = op_map[("minimal", "KCALL_RETURN")][1]

    def per_call(case_id: str) -> Tuple[float, float, int]:
        n_calls, call_k, call_h = op_map[(case_id, "KCALL_CALL")]
        _, ret_k, ret_h = op_map[(case_id, "KCALL_RETURN")]
        return (call_k + (ret_k - root_ret_k)) / float(n_calls), (call_h + ret_h) / float(n_calls), n_calls

    d1_call_k, d1_call_h, d1_n = per_call("d1-eight")
    g5_call_k, g5_call_h, g5_n = per_call("g5-n64")
    macros["EvalESixCallKernLoUs"] = f"{min(d1_call_k, g5_call_k):.0f}"
    macros["EvalESixCallKernHiUs"] = f"{max(d1_call_k, g5_call_k):.0f}"
    macros["EvalESixCallHostLoUs"] = f"{min(d1_call_h, g5_call_h):.0f}"
    macros["EvalESixCallHostHiUs"] = f"{max(d1_call_h, g5_call_h):.0f}"

    def per_op(op_name: str) -> float:
        req, k_us, _ = op_map[("g4-split-use-merge-8", op_name)]
        return k_us / float(req)

    q_vals = [per_op("Coin.Amount"), per_op("Coin.Bind")]
    m_vals = [per_op("Coin.Split"), per_op("Coin.Join")]
    macros["EvalESixCoinQueryLoUs"] = f"{min(q_vals):.0f}"
    macros["EvalESixCoinQueryHiUs"] = f"{max(q_vals):.0f}"
    macros["EvalESixCoinMutLoUs"] = f"{min(m_vals):.0f}"
    macros["EvalESixCoinMutHiUs"] = f"{max(m_vals):.0f}"

    raw_fam = {
        (r["case"], r["mechanism"]): int(r["sparse_exclusive_ns"]) / 1e3
        for r in rows
        if r["role"] in ("measure", "sample") and r["level"] == "family" and int(r["ordinal"]) == max_ord.get(r["case"], -2)
    }
    hk_d1, hk_g5 = raw_fam[("d1-eight", "hook")] / float(d1_n), raw_fam[("g5-n64", "hook")] / float(g5_n)
    macros["EvalESixHookLoUs"] = f"{min(hk_d1, hk_g5):.0f}"
    macros["EvalESixHookHiUs"] = f"{max(hk_d1, hk_g5):.0f}"
    eff_vals = [raw_fam[(c, "effects")] for c in ("minimal", "d1-eight", "g4-split-use-merge-8", "g5-n64")]
    macros["EvalESixEffLoUs"] = f"{min(eff_vals):.0f}"
    macros["EvalESixEffHiUs"] = f"{max(eff_vals):.0f}"
    return active_seqs, totals, max_res


def extract_e06_macros(
    kernel_costs_csv: Path,
    paper_numbers_csv: Path,
    operations_csv: Path,
    table_dir: Path,
    macros: Dict[str, str],
) -> Tuple[List[Path], List[Path]]:
    """Compute E06 macros and Table 7 without requiring matplotlib."""
    _load_e06_data(kernel_costs_csv, paper_numbers_csv, operations_csv, macros)
    inputs = [Path(kernel_costs_csv), Path(paper_numbers_csv), Path(operations_csv)]
    tbl = export_e06_cost_model_table(table_dir, inputs)
    return [tbl], inputs


def render_e06_breakdown(
    kernel_costs_csv: Path,
    paper_numbers_csv: Path,
    operations_csv: Path,
    out_dir: Path,
    table_dir: Path,
    macros: Dict[str, str],
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E06 figure (eval-e06-breakdown), Table 7, and EvalESix* macros."""
    import numpy as np

    plt = apply_paper_style()
    active_seqs, totals, max_res = _load_e06_data(kernel_costs_csv, paper_numbers_csv, operations_csv, macros)

    fig, ax = plt.subplots(figsize=(DOUBLE_COL_IN, 2.22))
    y = np.arange(len(active_seqs))
    left = np.zeros(len(active_seqs))
    for bkey, label, color, hatch in E06_BUCKETS:
        disp_lbl = f"Residual (max {max_res:.1f}%)" if bkey == "residual" else label
        pcts = np.array([totals[s][bkey] / sum(totals[s].values()) * 100.0 for s, _ in active_seqs])
        if np.max(pcts) <= 0.0 and bkey != "residual":
            continue
        ax.barh(y, pcts, left=left, height=0.60, color=color, edgecolor=C_DARK, lw=0.45, hatch=hatch, label=disp_lbl, alpha=0.90)
        for i, p in enumerate(pcts):
            if p >= 7.5:
                ax.text(
                    left[i] + p / 2.0, y[i], f"{p:.0f}%", ha="center", va="center",
                    fontsize=6.3, color="white" if color in (C_BLUE, C_GREEN, "#8C564B") else C_DARK,
                    fontweight="bold",
                    bbox=dict(boxstyle="round,pad=0.10", facecolor=color, edgecolor="none", alpha=0.92),
                )
        left += pcts

    ax.set_yticks(y)
    # Report pure within-workload mechanism shares; omit sparse-diagnostic absolute ms to avoid
    # visual comparison against quiet-production service latencies.
    ax.set_yticklabels([lbl for _, lbl in active_seqs], fontsize=7.3)
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("Share of exclusive guest-microkernel execution time (%)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.48, -0.32), ncol=4, frameon=True, framealpha=0.95, fontsize=6.5, columnspacing=0.85)
    fig.tight_layout()
    inputs = [Path(kernel_costs_csv), Path(paper_numbers_csv), Path(operations_csv)]
    written = save_paper_figure(fig, out_dir, "eval-e06-breakdown", formats=formats)
    written.append(export_e06_cost_model_table(table_dir, inputs))
    return written, inputs
