"""Data-driven standalone OSDI figures & macros for E08-BACKEND-CROSSOVER and E10."""

from __future__ import annotations

import json
import math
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
    apply_paper_style,
    padded_linear_limits,
    read_table,
    save_paper_figure,
)


def crossover_sampling_note(summary: dict) -> Optional[str]:
    field = {
        "txplane.e08.crossover-summary.v1": "paper_ready",
        "txplane.e08.crossover-summary.v2": "formal_sampling_eligible",
    }.get(summary.get("schema"))
    if field is None:
        return "Formal sampling eligibility unverified"
    if summary.get("profile") == "quick":
        return "Quick pilot"
    if summary.get("profile") == "paper" and summary.get("semantic_pass") is True and summary.get("complete") is True:
        eligible = summary.get(field)
        if eligible is True:
            return None
        if eligible is False:
            return "Scheduling control run"
    return "Formal sampling eligibility unverified"


def _crossover_rows_match(rows: list, points: list) -> bool:
    if not isinstance(points, list) or len(rows) != len(points):
        return False
    for row, point in zip(rows, points):
        if not isinstance(point, dict):
            return False
        interval = point.get("ratio_ci95")
        if not isinstance(interval, list) or len(interval) != 2:
            return False
        cells = dict(point, ci95_low=interval[0], ci95_high=interval[1])
        if "case_id" not in row or "blocks" not in row or any(str(cells.get(k)) != v for k, v in row.items()):
            return False
    return True


def _load_e08_crossover(
    summary_csv: Path,
    environment_json: Optional[Path],
    macros: Dict[str, str],
    *,
    run_profile: Optional[str] = None,
):
    csv_path = Path(summary_csv)
    if csv_path.suffix.lower() != ".csv":
        raise ValueError(f"E08 crossover requires a measured CSV: {csv_path}")
    rows = read_table(csv_path)
    inputs = [csv_path]
    axes_data: Dict[str, List[Dict[str, float]]] = {"M": [], "P": [], "V": []}
    for row in rows:
        axis = row["axis"]
        if axis not in axes_data:
            raise ValueError(f"unknown E08 crossover axis {axis!r} in {csv_path}")
        point = dict(x=float(row["x"]), soft=float(row["software_ms"]), host=float(row["host_ms"]),
                     ratio=float(row["ratio"]), lo=float(row["ci95_low"]), hi=float(row["ci95_high"]))
        if not all(math.isfinite(value) and value > 0 for value in point.values()) or point["lo"] > point["hi"]:
            raise ValueError(f"invalid E08 crossover observation in {csv_path}: {axis}, x={point['x']}")
        axes_data[axis].append(point)
    for axis, points in axes_data.items():
        if not points or len({p["x"] for p in points}) != len(points):
            raise ValueError(f"missing or duplicate E08 crossover points for axis {axis} in {csv_path}")
        points.sort(key=lambda point: point["x"])

    receipt_path = csv_path.with_name("summary.json")
    sampling_note = "Formal sampling eligibility unverified"
    matched_receipt = None
    if csv_path.name == "summary.csv" and receipt_path.is_file():
        inputs.append(receipt_path)
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            receipt = None
        if isinstance(receipt, dict) and _crossover_rows_match(rows, receipt.get("points", [])):
            matched_receipt = receipt
            sampling_note = crossover_sampling_note(receipt)
    env_path = environment_json or csv_path.with_name("environment.json")
    if run_profile is not None:
        if (matched_receipt is None or matched_receipt.get("profile") != run_profile
                or matched_receipt.get("complete") is not True or matched_receipt.get("semantic_pass") is not True
                or sampling_note == "Formal sampling eligibility unverified"):
            raise ValueError(f"E08 {run_profile} collection requires summary.json matching the measured CSV: {csv_path}")
        if not env_path.is_file():
            raise FileNotFoundError(f"E08 collection requires its environment receipt: {env_path}")
    cache_slots = None
    if env_path.is_file():
        inputs.append(env_path)
        env_data = json.loads(env_path.read_text(encoding="utf-8"))
        slots = env_data.get("software_data_cache", {}).get("slots_per_read_or_write")
        if type(slots) is int and slots > 0:
            cache_slots = slots

    m_pts, p_pts, v_pts = axes_data["M"], axes_data["P"], axes_data["V"]
    macros["EvalBackendMLowRatio"] = f"\\ensuremath{{{m_pts[0]['ratio']:.2f}\\times}}"
    macros["EvalBackendMHighRatio"] = f"\\ensuremath{{{m_pts[-1]['ratio']:.2f}\\times}}"
    macros["EvalBackendMHighSpeedup"] = f"\\ensuremath{{{1.0 / m_pts[-1]['ratio']:.2f}\\times}}"
    macros["EvalBackendPOneRatio"] = f"\\ensuremath{{{p_pts[0]['ratio']:.2f}\\times}}"
    macros["EvalBackendPMaxRatio"] = f"\\ensuremath{{{p_pts[-1]['ratio']:.2f}\\times}}"
    macros["EvalBackendPMaxSpeedup"] = f"\\ensuremath{{{1.0 / p_pts[-1]['ratio']:.2f}\\times}}"
    macros["EvalBackendPSoftGrowth"] = f"\\ensuremath{{{p_pts[-1]['soft'] / p_pts[0]['soft']:.2f}\\times}}"
    macros["EvalBackendPHostGrowthPct"] = f"{(p_pts[-1]['host'] / p_pts[0]['host'] - 1.0) * 100:+.1f}\\%"
    macros["EvalBackendVLowRatio"] = f"\\ensuremath{{{v_pts[0]['ratio']:.2f}\\times}}"
    macros["EvalBackendVHighRatio"] = f"\\ensuremath{{{v_pts[-1]['ratio']:.2f}\\times}}"
    v_soft_delta = v_pts[-1]["soft"] - v_pts[0]["soft"]
    v_host_delta = v_pts[-1]["host"] - v_pts[0]["host"]
    macros["EvalBackendVSoftDeltaMs"] = f"{v_soft_delta:.1f}"
    macros["EvalBackendVHostDeltaMs"] = f"{v_host_delta:.1f}"
    macros["EvalBackendVDeltaMultiple"] = (
        f"\\ensuremath{{{v_host_delta / v_soft_delta:.1f}\\times}}" if abs(v_soft_delta) > 1e-9 else "N/A"
    )
    return axes_data, sampling_note, cache_slots, v_soft_delta, v_host_delta, inputs


def extract_e08_crossover_macros(
    macros: Dict[str, str],
    *,
    summary_csv: Path,
    environment_json: Optional[Path] = None,
    run_profile: Optional[str] = None,
) -> List[Path]:
    _, _, _, _, _, inputs = _load_e08_crossover(summary_csv, environment_json, macros, run_profile=run_profile)
    return inputs


def render_e08_crossover(
    out_dir: Path,
    macros: Dict[str, str],
    summary_csv: Path,
    environment_json: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
    *,
    run_profile: Optional[str] = None,
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E08-BACKEND-CROSSOVER figure (eval-e08-crossover) with data-driven limits."""
    import matplotlib.ticker as mticker

    plt = apply_paper_style()
    axes_data, sampling_note, cache_slots, v_soft_delta, v_host_delta, inputs = _load_e08_crossover(
        summary_csv, environment_json, macros, run_profile=run_profile,
    )
    all_y = [1.0]
    for pts in axes_data.values():
        for d in pts:
            all_y.append(d["ratio"])
            all_y.extend((d["lo"], d["hi"]))
    ymin, ymax = padded_linear_limits(all_y, include_zero=False, bottom_frac=0.14, top_frac=0.28, min_span=0.5)
    ymin = max(0.05, ymin)

    p_pts = axes_data["P"]
    fig, axes = plt.subplots(1, 3, figsize=(DOUBLE_COL_IN, 2.42), sharey=True)
    panel_cfg = [
        ("M", "(a) Memory intensity $M$", "Explicit guest loads + stores ($M$)", 10,
         [1e4, 1e5, 1e6, 1e7], ["$10^4$", "$10^5$", "$10^6$", "$10^7$"], "Fixed: $P{=}16$, $V{=}1$"),
        ("P", "(b) Active working set $P$", "Active 4 KiB pages ($P$)", 2,
         [1, 4, 16, 64, 256], ["1", "4", "16", "64", "256"], "Fixed: $M{=}2{\\times}10^6$, 1M map"),
        ("V", "(c) Cross-domain calls $V$", "Sequential A→B calls ($V$)", 2,
         [1, 2, 4, 8, 16, 32], ["1", "2", "4", "8", "16", "32"], "Fixed: $M{=}2{\\times}10^6$, $P{=}16$"),
    ]
    for idx, (ak, title, xlabel, base, ticks, tlbls, subnote) in enumerate(panel_cfg):
        ax = axes[idx]
        pts = axes_data[ak]
        xs = [d["x"] for d in pts]
        ys = [d["ratio"] for d in pts]
        if ymin < 1.0:
            ax.axhspan(ymin, 1.0, color=C_GREEN, alpha=0.07)
        if ymax > 1.0:
            ax.axhspan(1.0, ymax, color=C_ORANGE, alpha=0.07)
        ax.axhline(1.0, color=C_DARK, lw=0.95, ls="--")
        ax.fill_between(xs, [d["lo"] for d in pts], [d["hi"] for d in pts], color=C_BLUE, alpha=0.22)
        ax.plot(
            xs, ys, color=C_BLUE, marker="o", ls="-", lw=1.5, ms=4.2,
            markeredgecolor=C_DARK, markeredgewidth=0.45,
        )
        ax.set_xscale("log", base=base)
        ax.xaxis.set_major_locator(mticker.FixedLocator(ticks))
        ax.xaxis.set_major_formatter(mticker.FixedFormatter(tlbls))
        ax.set_ylim(ymin, ymax)
        ax.set_xlabel(xlabel)
        ax.set_title(title)
        ax.text(
            0.97, 0.95, subnote, transform=ax.transAxes, ha="right", va="top", fontsize=5.9, color=C_DARK,
            bbox=dict(boxstyle="round,pad=0.20", facecolor="white", edgecolor=C_LIGHT, lw=0.6),
        )
        end_r = ys[-1]
        if ak == "M":
            ax.set_ylabel("Host / Software latency\n(<1 = Host faster)", fontsize=7.4)
            if ymax > 1.05:
                ax.text(0.32, 0.74, "Soft-MMU faster", transform=ax.transAxes, fontsize=5.9, color=C_ORANGE, fontweight="bold")
            if ymin < 0.95:
                ax.text(0.04, 0.06, "Host-MMU faster", transform=ax.transAxes, fontsize=5.9, color=C_GREEN, fontweight="bold")
            m_lbl = f"{end_r:.2f}×\n(Host {1/end_r:.2f}× faster)" if end_r < 1.0 else f"{end_r:.2f}×\n(Soft {end_r:.2f}× faster)"
            ax.annotate(
                m_lbl, xy=(xs[-1], end_r), xytext=(0.46, 0.56), textcoords="axes fraction",
                fontsize=5.8, color=C_BLUE, fontweight="bold", arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.8),
            )
        elif ak == "P":
            if cache_slots is not None:
                ax.axvline(cache_slots, color=C_GRAY, lw=0.9, ls=":")
                ax.text(cache_slots * 1.18, ymax - (ymax - ymin) * 0.21, f"Soft cache\n({cache_slots}R+{cache_slots}W slots)", fontsize=5.7, color=C_GRAY, va="top", fontweight="bold")
            soft_mult = p_pts[-1]["soft"] / p_pts[0]["soft"]
            p_lbl = (
                f"{end_r:.2f}× (Host {1/end_r:.2f}× faster;\nSoft {soft_mult:.2f}×)"
                if end_r < 1.0
                else f"{end_r:.2f}× (Soft {end_r:.2f}× faster;\nSoft {soft_mult:.2f}×)"
            )
            ax.annotate(
                p_lbl, xy=(xs[-1], end_r), xytext=(0.28, 0.52), textcoords="axes fraction",
                fontsize=5.6, color=C_BLUE, fontweight="bold",
                arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.8, connectionstyle="arc3,rad=0.14"),
            )
        elif ak == "V":
            mult_txt = f" ({v_host_delta / v_soft_delta:.1f}×)" if abs(v_soft_delta) > 1e-9 else ""
            ax.annotate(
                f"Latency growth:\n{v_host_delta:+.1f} vs. {v_soft_delta:+.1f} ms{mult_txt}\nRatio: {ys[0]:.2f}× → {ys[-1]:.2f}×",
                xy=(xs[-1], ys[-1]), xytext=(0.05, 0.62), textcoords="axes fraction",
                fontsize=5.6, color=C_ORANGE, fontweight="bold",
                arrowprops=dict(arrowstyle="->", color=C_ORANGE, lw=0.8),
            )

    if sampling_note:
        fig.text(
            0.5, 0.995, sampling_note,
            ha="center", va="top", fontsize=6.4, color=C_ORANGE, style="italic",
        )
        fig.tight_layout(rect=[0, 0, 1, 0.93], w_pad=0.85)
    else:
        fig.tight_layout(w_pad=0.85)
    written = save_paper_figure(fig, out_dir, "eval-e08-crossover", formats=formats)
    return written, inputs


def _resolve_e10_speedups(
    cells: List[Dict[str, str]],
    scaling_complete_tsv: Optional[Path],
    comparisons_csv: Optional[Path],
) -> Tuple[Dict[Tuple[str, str], float], List[Path]]:
    extra_inputs: List[Path] = []
    sc_max: Dict[Tuple[str, str], float] = {}
    if scaling_complete_tsv is not None and Path(scaling_complete_tsv).is_file():
        extra_inputs.append(Path(scaling_complete_tsv))
        rows = read_table(scaling_complete_tsv, "\t")
        max_core = max(int(r["physical_cores"]) for r in rows)
        for row in rows:
            if int(row["physical_cores"]) == max_core:
                sc_max[(row["workload"], row["backend"])] = float(row["speedup"])
        return sc_max, extra_inputs
    if comparisons_csv is not None and Path(comparisons_csv).is_file():
        extra_inputs.append(Path(comparisons_csv))
        cmp_rows = read_table(comparisons_csv)
        cell_meta = {r["cell"]: r for r in cells}
        max_core = max(int(r["cores"]) for r in cells if r["kind"] == "scaling")
        for row in cmp_rows:
            meta = cell_meta.get(row["cell"])
            ref = cell_meta.get(row["reference"])
            if (
                meta and ref and meta["kind"] == "scaling" and ref["kind"] == "scaling"
                and int(meta["cores"]) == max_core and int(ref["cores"]) == 1
                and meta["workload"] == ref["workload"] and meta["backend"] == ref["backend"]
                and "parallel" in row["reference"]
            ):
                sc_max[(meta["workload"], meta["backend"])] = float(row["speedup"])
    return sc_max, extra_inputs


def _contention_cores(cells):
    counts = {int(r['cores']) for r in cells if r['kind'] == 'contention'}
    if len(counts) != 1:
        raise ValueError('E10 requires a common core count for all contention cells')
    return counts.pop()


def _load_e10_worker_diag(
    cells: List[Dict[str, str]],
    comparisons_csv: Optional[Path],
    macros: Dict[str, str],
) -> Tuple[Dict[Tuple[str, str], Tuple[float, float, float]], Dict[str, Tuple[float, float, float]]]:
    """Extract object-update threads-vs-processes cells and paired-block estimands."""
    diagnostic = _contention_cores(cells)
    diag: Dict[Tuple[str, str], Tuple[float, float, float]] = {}
    for row in cells:
        if row["workload"] == "object-update" and int(row["cores"]) == diagnostic and row["kind"] in ("scaling", "model-diagnostic") and float(row["conflict_rate"]) == 0.0:
            tps_k = float(row["tps"]) / 1e3
            has_ci = row.get("ci95_low") not in (None, "", "None") and row.get("ci95_high") not in (None, "", "None")
            lo = max(0.0, (float(row["tps"]) - float(row["ci95_low"])) / 1e3) if has_ci else 0.0
            hi = max(0.0, (float(row["ci95_high"]) - float(row["tps"])) / 1e3) if has_ci else 0.0
            diag[(row["backend"], row["model"])] = (tps_k, lo, hi)

    paired: Dict[str, Tuple[float, float, float]] = {}
    if comparisons_csv is not None and Path(comparisons_csv).is_file():
        for row in read_table(comparisons_csv):
            cell, ref = row["cell"], row["reference"]
            sp = float(row["speedup"])
            ci_lo = float(row["ci95_low"]) if row.get("ci95_low") not in (None, "", "None") else sp
            ci_hi = float(row["ci95_high"]) if row.get("ci95_high") not in (None, "", "None") else sp
            if cell == f"object-update-host-mmu-parallel-threads-n{diagnostic:02}-p0" and ref == f"object-update-host-mmu-parallel-processes-n{diagnostic:02}-p0":
                paired["host_proc_over_thr"] = (1.0 / sp, 1.0 / ci_hi, 1.0 / ci_lo)
            elif cell == f"object-update-host-mmu-parallel-processes-n{diagnostic:02}-p0" and ref == f"object-update-host-mmu-parallel-threads-n{diagnostic:02}-p0":
                paired["host_proc_over_thr"] = (sp, ci_lo, ci_hi)
            elif cell == f"object-update-software-mmu-parallel-processes-n{diagnostic:02}-p0" and ref == f"object-update-software-mmu-parallel-threads-n{diagnostic:02}-p0":
                paired["soft_thr_over_proc"] = (1.0 / sp, 1.0 / ci_hi, 1.0 / ci_lo)
            elif cell == f"object-update-software-mmu-parallel-threads-n{diagnostic:02}-p0" and ref == f"object-update-software-mmu-parallel-processes-n{diagnostic:02}-p0":
                paired["soft_thr_over_proc"] = (sp, ci_lo, ci_hi)

    def _fmt_tps(tps_k: float) -> str:
        return f"{tps_k * 1000.0:,.1f}".replace(",", "{,}")

    if ("host-mmu", "processes") in diag and ("host-mmu", "threads") in diag:
        macros["EvalETenHostProcTps"] = _fmt_tps(diag[("host-mmu", "processes")][0])
        macros["EvalETenHostThrTps"] = _fmt_tps(diag[("host-mmu", "threads")][0])
        est, lo, hi = paired.get(
            "host_proc_over_thr",
            (diag[("host-mmu", "processes")][0] / diag[("host-mmu", "threads")][0],) * 3,
        )
        macros["EvalETenHostProcSpeedup"] = f"{est:.2f}\\times"
        macros["EvalETenHostProcSpeedupPrec"] = f"{est:.3f}\\times"
        macros["EvalETenHostProcCiLo"] = f"{lo:.2f}\\times"
        macros["EvalETenHostProcCiHi"] = f"{hi:.2f}\\times"
        macros["EvalETenHostProcCiLoPrec"] = f"{lo:.3f}\\times"
        macros["EvalETenHostProcCiHiPrec"] = f"{hi:.3f}\\times"

    if ("software-mmu", "threads") in diag and ("software-mmu", "processes") in diag:
        macros["EvalETenSoftThrTps"] = _fmt_tps(diag[("software-mmu", "threads")][0])
        macros["EvalETenSoftProcTps"] = _fmt_tps(diag[("software-mmu", "processes")][0])
        est, lo, hi = paired.get(
            "soft_thr_over_proc",
            (diag[("software-mmu", "threads")][0] / diag[("software-mmu", "processes")][0],) * 3,
        )
        macros["EvalETenSoftThrGainPct"] = f"{(est - 1.0) * 100.0:.1f}\\%"
        macros["EvalETenSoftThrCiLo"] = f"{(lo - 1.0) * 100.0:.1f}\\%"
        macros["EvalETenSoftThrCiHi"] = f"{(hi - 1.0) * 100.0:.1f}\\%"

    return diag, paired


def _load_e10(
    cells_csv: Path,
    scaling_complete_tsv: Optional[Path],
    comparisons_csv: Optional[Path],
    macros: Dict[str, str],
):
    e10_cells = read_table(cells_csv)
    inputs = [Path(cells_csv)]
    sc_max, extra = _resolve_e10_speedups(e10_cells, scaling_complete_tsv, comparisons_csv)
    inputs.extend(extra)

    series = {}
    peaks: Dict[Tuple[str, str], Tuple[float, float, float]] = {}
    all_cores = set()
    scale_bounds: List[float] = []
    for wl in ("minimal", "object-update"):
        for be in ("software-mmu", "host-mmu"):
            pts = sorted(
                [r for r in e10_cells if r["kind"] == "scaling" and r["workload"] == wl and r["backend"] == be],
                key=lambda r: int(r["cores"]),
            )
            cs = [int(r["cores"]) for r in pts]
            all_cores.update(cs)
            ys = [float(r["tps"]) / 1e3 for r in pts]
            has_ci = all(r.get("ci95_low") not in (None, "", "None") for r in pts)
            lo = [max(0.0, (float(r["tps"]) - float(r["ci95_low"])) / 1e3) for r in pts] if has_ci else None
            hi = [max(0.0, (float(r["ci95_high"]) - float(r["tps"])) / 1e3) for r in pts] if has_ci else None
            scale_bounds.extend(ys)
            if has_ci:
                scale_bounds.extend([float(r["ci95_high"]) / 1e3 for r in pts])
            sp = sc_max.get((wl, be), ys[-1] / ys[0])
            series[(wl, be)] = (cs, ys, lo, hi)
            peaks[(wl, be)] = (ys[0], ys[-1], sp)

    macros["EvalETenSoftMinOne"] = f"{peaks[('minimal', 'software-mmu')][0]:.2f}k"
    macros["EvalETenSoftMinPeak"] = f"{peaks[('minimal', 'software-mmu')][1]:.1f}k"
    macros["EvalETenSoftMinSpeedup"] = f"{peaks[('minimal', 'software-mmu')][2]:.1f}\\times"
    macros["EvalETenSoftObjPeak"] = f"{peaks[('object-update', 'software-mmu')][1]:.1f}k"
    macros["EvalETenSoftObjSpeedup"] = f"{peaks[('object-update', 'software-mmu')][2]:.1f}\\times"
    macros["EvalETenHostMinPeak"] = f"{peaks[('minimal', 'host-mmu')][1]:.1f}k"
    macros["EvalETenHostMinSpeedup"] = f"{peaks[('minimal', 'host-mmu')][2]:.1f}\\times"
    macros["EvalETenHostObjPeak"] = f"{peaks[('object-update', 'host-mmu')][1]:.1f}k"
    macros["EvalETenHostObjSpeedup"] = f"{peaks[('object-update', 'host-mmu')][2]:.1f}\\times"

    diagnostic = _contention_cores(e10_cells)
    cont = {}
    cont_bounds: List[float] = []
    for be in ("software-mmu", "host-mmu"):
        pts = sorted(
            [r for r in e10_cells if r["workload"] == "object-update" and r["backend"] == be and int(r["cores"]) == diagnostic and r["kind"] in ("scaling", "contention")],
            key=lambda r: float(r["conflict_rate"]),
        )
        xs = [float(r["conflict_rate"]) * 100.0 for r in pts]
        ys = [float(r["tps"]) / 1e3 for r in pts]
        has_ci = all(r.get("ci95_low") not in (None, "", "None") for r in pts)
        lo = [max(0.0, (float(r["tps"]) - float(r["ci95_low"])) / 1e3) for r in pts] if has_ci else None
        hi = [max(0.0, (float(r["ci95_high"]) - float(r["tps"])) / 1e3) for r in pts] if has_ci else None
        cont_bounds.extend(ys)
        if has_ci:
            cont_bounds.extend([float(r["ci95_high"]) / 1e3 for r in pts])
        cont[be] = (xs, ys, lo, hi)
        if be == "software-mmu" and ys:
            macros["EvalETenContZeroSoft"] = f"{ys[0]:.2f}k"
            macros["EvalETenContFullSoft"] = f"{ys[-1]:.2f}k"
            macros["EvalETenContFullSoftExact"] = f"{ys[-1] * 1000.0:,.1f}".replace(",", "{,}")
            macros["EvalETenContDropSoftPct"] = f"{(1.0 - ys[-1] / ys[0]) * 100:.1f}\\%"
            one_core_soft = peaks[("object-update", "software-mmu")][0]
            if one_core_soft > 0.0:
                macros["EvalETenSoftObjOneExact"] = f"{one_core_soft * 1000.0:,.1f}".replace(",", "{,}")
                macros["EvalETenContFullSoftVsOne"] = f"{ys[-1] / one_core_soft:.2f}\\times"
        elif be == "host-mmu" and ys:
            macros["EvalETenContFullHost"] = f"{ys[-1]:.2f}k"
            macros["EvalETenContFullHostExact"] = f"{ys[-1] * 1000.0:,.1f}".replace(",", "{,}")
            one_core_host = peaks[("object-update", "host-mmu")][0]
            if one_core_host > 0.0:
                macros["EvalETenHostObjOneExact"] = f"{one_core_host * 1000.0:,.1f}".replace(",", "{,}")
                macros["EvalETenContFullHostVsOne"] = f"{ys[-1] / one_core_host:.2f}\\times"

    diag, paired_diag = _load_e10_worker_diag(e10_cells, comparisons_csv, macros)
    return series, peaks, sorted(all_cores), scale_bounds, cont, cont_bounds, diag, paired_diag, diagnostic, inputs


def extract_e10_macros(
    cells_csv: Path,
    macros: Dict[str, str],
    *,
    scaling_complete_tsv: Optional[Path] = None,
    comparisons_csv: Optional[Path] = None,
) -> List[Path]:
    *_, inputs = _load_e10(cells_csv, scaling_complete_tsv, comparisons_csv, macros)
    return inputs


def render_e10_scaling(
    cells_csv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    scaling_complete_tsv: Optional[Path] = None,
    comparisons_csv: Optional[Path] = None,
    stem: str = "eval-e10-scaling",
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E10 figure (eval-e10-scaling) with 3-panel worker-model diagnostic when present."""
    import numpy as np

    plt = apply_paper_style()
    series, peaks, core_ticks, scale_bounds, cont, cont_bounds, diag, paired_diag, diagnostic, inputs = _load_e10(
        cells_csv, scaling_complete_tsv, comparisons_csv, macros,
    )
    max_cores = max(core_ticks)
    ideal_top = max_cores * peaks[("minimal", "software-mmu")][0]
    s_ymin, s_ymax = padded_linear_limits([*scale_bounds, ideal_top], include_zero=True, top_frac=0.14, min_span=2.0)

    has_diag = all(
        (be, md) in diag
        for be in ("software-mmu", "host-mmu")
        for md in ("threads", "processes")
    )
    if has_diag:
        fig, (ax2, ax_diag, ax3) = plt.subplots(
            1, 3, figsize=(DOUBLE_COL_IN, 2.48), gridspec_kw={"width_ratios": [1.46, 0.78, 0.96]}
        )
    else:
        fig, (ax2, ax3) = plt.subplots(
            1, 2, figsize=(DOUBLE_COL_IN, 2.42), gridspec_kw={"width_ratios": [1.32, 1.0]}
        )
        ax_diag = None

    spec = [
        ("minimal", "software-mmu", "Soft minimal (threads)", C_BLUE, "-", "o", True),
        ("object-update", "software-mmu", "Soft obj-upd (threads)", C_SKY, "--", "s", False),
        ("minimal", "host-mmu", "Host minimal (proc.)", C_ORANGE, "-.", "^", False),
        ("object-update", "host-mmu", "Host obj-upd (proc.)", C_PURPLE, ":", "D", False),
    ]
    for wl, be, lbl, col, ls, mk, _ in spec:
        cs, ys, lo, hi = series[(wl, be)]
        if lo is not None and hi is not None:
            ax2.errorbar(cs, ys, yerr=[lo, hi], color=col, ls=ls, marker=mk, markersize=3.4, capsize=2.0, label=lbl)
        else:
            ax2.plot(cs, ys, color=col, ls=ls, marker=mk, markersize=3.4, label=lbl)

    c_guide = np.array([min(core_ticks), max_cores])
    ax2.plot(c_guide, c_guide * peaks[("minimal", "software-mmu")][0], color=C_GRAY, ls=":", lw=0.95, label="Ideal linear (Soft)")

    # Collision-avoiding right-margin endpoint labels proportional to y-span
    min_gap = (s_ymax - s_ymin) * 0.095
    end_items = sorted(
        [(peaks[(wl, be)][1], f"{peaks[(wl, be)][1]:.1f}k ({peaks[(wl, be)][2]:.1f}×)", C_BLUE if wl == "object-update" and be == "software-mmu" else col, bold)
         for wl, be, _, col, _, _, bold in spec],
        key=lambda t: t[0],
    )
    placed_y: List[float] = []
    for raw_y, text, col, bold in end_items:
        y_pos = raw_y
        if placed_y and y_pos - placed_y[-1] < min_gap:
            y_pos = placed_y[-1] + min_gap
        placed_y.append(y_pos)
        ax2.text(max_cores * 1.03, y_pos, text, va="center", ha="left", fontsize=5.8 if has_diag else 6.1, color=col, fontweight="bold" if bold else "normal")

    ax2.set_xlabel("Isolated physical cores")
    ax2.set_ylabel("Throughput (k tx/s)")
    ax2.set_xticks(core_ticks)
    ax2.set_xlim(0, max_cores * (1.46 if has_diag else 1.40))
    ax2.set_ylim(s_ymin, max(s_ymax, (placed_y[-1] + min_gap) if placed_y else s_ymax))
    ax2.set_title(f"(a) Parallel scaling ({min(core_ticks)}–{max_cores} cores)")
    ax2.legend(loc="upper left", frameon=True, framealpha=0.94, fontsize=5.5 if has_diag else 6.1, handlelength=1.4, borderpad=0.22, labelspacing=0.18)

    if ax_diag is not None:
        s_thr, s_prc = diag[("software-mmu", "threads")], diag[("software-mmu", "processes")]
        h_thr, h_prc = diag[("host-mmu", "threads")], diag[("host-mmu", "processes")]
        soft_est = paired_diag.get("soft_thr_over_proc", (s_thr[0] / s_prc[0], 0.0, 0.0))[0]
        host_est = paired_diag.get("host_proc_over_thr", (h_prc[0] / h_thr[0], 0.0, 0.0))[0]
        xg = np.array([0.0, 1.0])
        w = 0.32
        thr_vals = [s_thr[0], h_thr[0]]
        thr_err = [[s_thr[1], h_thr[1]], [s_thr[2], h_thr[2]]]
        prc_vals = [s_prc[0], h_prc[0]]
        prc_err = [[s_prc[1], h_prc[1]], [s_prc[2], h_prc[2]]]
        ax_diag.bar(
            xg - w / 2, thr_vals, width=w, color=C_BLUE, edgecolor=C_DARK, lw=0.45,
            label="Threads", yerr=thr_err, error_kw={"ecolor": C_DARK, "elinewidth": 0.6, "capsize": 1.6},
        )
        ax_diag.bar(
            xg + w / 2, prc_vals, width=w, color=C_ORANGE, edgecolor=C_DARK, lw=0.45, hatch="//",
            label="Processes", yerr=prc_err, error_kw={"ecolor": C_DARK, "elinewidth": 0.6, "capsize": 1.6},
        )
        ymin_d, ymax_d = padded_linear_limits([*thr_vals, *prc_vals], include_zero=True, top_frac=0.38, min_span=2.0)
        ax_diag.set_ylim(ymin_d, ymax_d)
        soft_pct = (soft_est - 1.0) * 100.0
        ax_diag.text(0.0, max(s_thr[0], s_prc[0]) + (ymax_d - ymin_d) * 0.04, f"Threads\n{soft_pct:+.1f}%", ha="center", va="bottom", fontsize=5.9, fontweight="bold", color=C_BLUE)
        ax_diag.text(1.0, max(h_thr[0], h_prc[0]) + (ymax_d - ymin_d) * 0.04, f"Processes\n{host_est:.2f}×", ha="center", va="bottom", fontsize=6.0, fontweight="bold", color=C_ORANGE)
        ax_diag.set_xticks(xg)
        ax_diag.set_xticklabels(["Soft-MMU\n(obj-upd)", "Host-MMU\n(obj-upd)"], fontsize=6.5)
        ax_diag.set_ylabel(f"{diagnostic}-core throughput (k tx/s)")
        ax_diag.set_title(f"(b) {diagnostic}-core worker model")
        ax_diag.legend(loc="upper right", frameon=True, framealpha=0.94, fontsize=5.8, borderpad=0.22)

    c_ymin, c_ymax = padded_linear_limits(cont_bounds, include_zero=True, top_frac=0.30, min_span=1.0)
    c_ticks = sorted({x for xs, _, _, _ in cont.values() for x in xs})
    for be, lbl, col, ls, mk in [("software-mmu", "Soft-MMU (threads)", C_BLUE, "-", "o"), ("host-mmu", "Host-MMU (processes)", C_ORANGE, "-.", "^")]:
        xs, ys, lo, hi = cont[be]
        if lo is not None and hi is not None:
            ax3.errorbar(xs, ys, yerr=[lo, hi], color=col, ls=ls, marker=mk, markersize=3.6, capsize=2.2, label=lbl)
        else:
            ax3.plot(xs, ys, color=col, ls=ls, marker=mk, markersize=3.6, label=lbl)
    ax3.set_xlabel("Hot-object conflict rate (%)")
    ax3.set_ylabel(f"{diagnostic}-core throughput (k tx/s)")
    ax3.set_xticks(c_ticks)
    ax3.set_ylim(c_ymin, c_ymax)
    ax3.set_title(f"(c) {diagnostic}-core contention" if has_diag else f"(b) {diagnostic}-core contention scaling")
    ax3.legend(loc="upper right", frameon=True, framealpha=0.94, fontsize=6.0, borderpad=0.22)

    fig.tight_layout(w_pad=0.95 if has_diag else 1.35)
    written = save_paper_figure(fig, out_dir, stem, formats=formats)
    return written, inputs
