"""Per-experiment hooks binding OSDI figures, tables, and LaTeX macros to native runners.

Each hook:
  - Reads only its own experiment's verified derived outputs (zero cross-experiment
    dependency).
  - Always writes the experiment's technical LaTeX macros (and tables for E04/E06)
    even when matplotlib is not installed in the runner Python environment.
  - Emits standalone OSDI PDF/PNG figures whenever matplotlib + numpy are available.
  - Writes exclusively into an isolated paper/ directory so existing native flat-file
    lineage checks and unit regressions remain untouched.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, Optional, Sequence

PLOT_DIR = Path(__file__).resolve().parent
if str(PLOT_DIR) not in sys.path:
    sys.path.insert(0, str(PLOT_DIR))

from paper_style import (
    has_plotting_deps,
    read_table,
    renderer_metadata,
    repo_root,
    sha256_file,
    write_manifest,
    write_tex_macros,
)
from paper_tables import (
    export_e04_security_table,
    extract_e01_macros,
    extract_e02_macros,
    extract_e05_macros,
    extract_e08_consistency_macros,
)
from plot_decoupling import (
    export_g6_macros,
    extract_decoupling_macros,
    render_g5_from_statistics,
    render_g6_standalone,
    render_single_decoupling_panel,
)
from plot_e08_e10 import (
    extract_e08_crossover_macros,
    extract_e10_macros,
    render_e08_crossover,
    render_e10_scaling,
)
from plot_e09 import (
    extract_e09_apps_macros,
    extract_e09_pgo_macros,
    render_e09_apps,
    render_e09_pgo,
)
from plot_g7_e06 import (
    extract_e06_macros,
    extract_g7_macros,
    extract_g7_macros_from_stats,
    render_e06_breakdown,
    render_g7_org,
    render_g7_org_from_stats,
)
from plot_placement import extract_g3_data, extract_g4_data, render_g3_standalone, render_g4_standalone


def _write_bundle(
    experiment: str,
    paper_dir: Path,
    macros: Dict[str, str],
    macro_name: str,
    outputs: Sequence[Path],
    inputs: Sequence[Path],
    *,
    figures_rendered: bool,
) -> Path:
    root = repo_root()
    paper_dir = Path(paper_dir).resolve()
    macro_path = write_tex_macros(paper_dir / "derived" / macro_name, macros)

    def rel(path: Path, base: Path) -> str:
        try:
            return path.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            return path.resolve().as_posix()

    manifest = {
        "schema": "txplane.paper-figures-manifest.v1",
        "experiment": experiment,
        "figures_rendered": figures_rendered,
        "macro_count": len(macros),
        "renderer": renderer_metadata(sorted(PLOT_DIR.glob("*.py"))),
        "inputs_sha256": {rel(p, root): sha256_file(p) for p in sorted(set(inputs), key=lambda x: x.as_posix())},
        "outputs_sha256": {
            rel(p, paper_dir): sha256_file(p)
            for p in sorted(set([*outputs, macro_path]), key=lambda x: x.as_posix())
        },
    }
    return write_manifest(paper_dir / "figures_manifest.json", manifest)


def export_e01_paper(summary_json: Path, paper_dir: Optional[Path] = None, cases_tsv: Optional[Path] = None) -> Optional[Path]:
    summary_json = Path(summary_json)
    if not summary_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (summary_json.parent / "paper")
    macros: Dict[str, str] = {}
    try:
        inputs = extract_e01_macros(summary_json, macros, cases_tsv=cases_tsv)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E01", target_dir, macros, "eval_numbers_e01.tex", [], inputs, figures_rendered=False)


def export_e02_paper(summary_json: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    summary_json = Path(summary_json)
    if not summary_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (summary_json.parent / "paper")
    macros: Dict[str, str] = {}
    try:
        inputs = extract_e02_macros(summary_json, macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E02", target_dir, macros, "eval_numbers_e02.tex", [], inputs, figures_rendered=False)


def export_e05_paper(summary_json: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    summary_json = Path(summary_json)
    if not summary_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (summary_json.parent / "paper")
    macros: Dict[str, str] = {}
    try:
        inputs = extract_e05_macros(summary_json, macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E05", target_dir, macros, "eval_numbers_e05.tex", [], inputs, figures_rendered=False)


def export_e08_consistency_paper(summary_json: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    summary_json = Path(summary_json)
    if not summary_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (summary_json.parent / "paper")
    macros: Dict[str, str] = {}
    try:
        inputs = extract_e08_consistency_macros(summary_json, macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E08-CONSISTENCY", target_dir, macros, "eval_numbers_e08_consistency.tex", [], inputs, figures_rendered=False)


def export_e03_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    metrics, paired = report_dir / "metrics.tsv", report_dir / "paired-wall.tsv"
    if not (metrics.is_file() and paired.is_file()):
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir.parent / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_single_decoupling_panel("E03", [metrics, paired], target_dir / "figures", macros)
        else:
            outputs, inputs = [], extract_decoupling_macros("E03", [metrics, paired], macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E03", target_dir, macros, "eval_numbers_e03.tex", outputs, inputs, figures_rendered=can_plot)


def export_e04_paper(summary_json: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    summary_json = Path(summary_json)
    if not summary_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (summary_json.parent / "paper")
    macros: Dict[str, str] = {}
    try:
        tbl, inputs, _ = export_e04_security_table(summary_json, target_dir / "derived", macros)
    except (KeyError, ValueError) as exc:
        print(f"warning: E04 paper table export skipped for {summary_json}: {exc}", file=sys.stderr)
        return None
    return _write_bundle("E04", target_dir, macros, "eval_numbers_e04.tex", [tbl], inputs, figures_rendered=False)


def export_e06_paper(derived_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    derived_dir = Path(derived_dir)
    kc, pn, op = derived_dir / "kernel-costs.csv", derived_dir / "paper-numbers.csv", derived_dir / "operations.csv"
    if not (kc.is_file() and pn.is_file() and op.is_file()):
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (derived_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_e06_breakdown(kc, pn, op, target_dir / "figures", target_dir / "derived", macros)
        else:
            outputs, inputs = extract_e06_macros(kc, pn, op, target_dir / "derived", macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E06", target_dir, macros, "eval_numbers_e06.tex", outputs, inputs, figures_rendered=can_plot)


def export_g1_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    costs, cmps = report_dir / "costs.tsv", report_dir / "comparisons.tsv"
    if not (costs.is_file() and cmps.is_file()):
        return None
    if any(r.get("ci95_low_ns") in (None, "", "None") for r in read_table(cmps, "\t") if r.get("group") == "ablation"):
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_single_decoupling_panel("E07-G1", [costs, cmps], target_dir / "figures", macros)
        else:
            outputs, inputs = [], extract_decoupling_macros("E07-G1", [costs, cmps], macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E07-G1", target_dir, macros, "eval_numbers_e07_g1.tex", outputs, inputs, figures_rendered=can_plot)


def export_g2_paper(report_dir: Path, paper_dir: Optional[Path] = None, paired_all_tsv: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    paired = report_dir / "paired.csv"
    if not paired.is_file():
        paired = report_dir / "write-locality/paired.csv"
    if not paired.is_file():
        return None
    all_tsv = paired_all_tsv or (report_dir / "paired-effects-all.tsv")
    paths = [paired, all_tsv] if all_tsv.is_file() else [paired]
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir.parent / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_single_decoupling_panel("E07-G2", paths, target_dir / "figures", macros)
        else:
            outputs, inputs = [], extract_decoupling_macros("E07-G2", paths, macros)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E07-G2", target_dir, macros, "eval_numbers_e07_g2.tex", outputs, inputs, figures_rendered=can_plot)


def export_g3_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    mixed = report_dir / "mixed-36-points.csv"
    if not mixed.is_file():
        mixed = report_dir / "mixed-38-points.csv"
    if not mixed.is_file():
        return None
    real = report_dir / "real-seven-points.csv"
    cap = report_dir / "capacity-boundaries.csv"
    cross = report_dir / "crossover-observations.json"
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_g3_standalone(
                mixed, real if real.is_file() else None, target_dir / "figures", macros,
                capacity_csv=cap if cap.is_file() else None,
                crossover_json=cross if cross.is_file() else None,
            )
        else:
            _, inputs = extract_g3_data(
                mixed, real if real.is_file() else None, macros,
                capacity_csv=cap if cap.is_file() else None,
                crossover_json=cross if cross.is_file() else None,
            )
            outputs = []
    except (KeyError, IndexError, ValueError):
        return None
    return _write_bundle("E07-G3", target_dir, macros, "eval_numbers_e07_g3.tex", outputs, inputs, figures_rendered=can_plot)


def export_g4_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    sampling = report_dir / "sampling.csv"
    if not sampling.is_file():
        return None
    cap = report_dir / "capacity.csv"
    paired = report_dir / "paired-differences.csv"
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_g4_standalone(
                sampling, target_dir / "figures", macros,
                capacity_csv=cap if cap.is_file() else None,
                paired_csv=paired if paired.is_file() else None,
            )
        else:
            _, inputs = extract_g4_data(
                sampling, macros,
                capacity_csv=cap if cap.is_file() else None,
                paired_csv=paired if paired.is_file() else None,
            )
            outputs = []
    except (KeyError, IndexError, ValueError):
        return None
    return _write_bundle("E07-G4", target_dir, macros, "eval_numbers_e07_g4.tex", outputs, inputs, figures_rendered=can_plot)


def export_g5_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    import json as _json

    report_dir = Path(report_dir)
    eff, blk = report_dir / "paired-effects.tsv", report_dir / "blocks.tsv"
    stats_json = report_dir / "statistics.json"
    if not eff.is_file() and not stats_json.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot and eff.is_file() and blk.is_file():
            outputs, inputs = render_single_decoupling_panel("E07-G5", [eff, blk], target_dir / "figures", macros)
        elif stats_json.is_file() and (report_dir / "plan.json").is_file():
            paths = [stats_json, report_dir / "plan.json"]
            if can_plot:
                outputs, inputs = render_single_decoupling_panel("E07-G5", paths, target_dir / "figures", macros)
            else:
                outputs, inputs = [], extract_decoupling_macros("E07-G5", paths, macros)
        elif can_plot and stats_json.is_file():
            outputs, inputs = render_g5_from_statistics(stats_json, target_dir / "figures", macros)
        elif eff.is_file():
            outputs, inputs = [], extract_decoupling_macros("E07-G5", [eff, blk] if blk.is_file() else [eff], macros)
            can_plot = False
        else:
            data = _json.loads(stats_json.read_text(encoding="utf-8"))
            by_slug = {c["scene"]["slug"]: c for c in data.get("comparisons", [])}
            macros["EvalGFiveNOnePct"] = f"{abs(float(by_slug['N1-N1-D2']['percent']['estimate'])):.1f}\\%"
            macros["EvalGFiveNEightPct"] = f"{abs(float(by_slug['N8-N8-D2']['percent']['estimate'])):.1f}\\%"
            macros["EvalGFiveNSixFourPct"] = f"{abs(float(by_slug['N64-N64-D2']['percent']['estimate'])):.1f}\\%"
            macros["EvalGFiveDepthTwoPct"] = f"{abs(float(by_slug['Depth2-N3-D2']['percent']['estimate'])):.1f}\\%"
            macros["EvalGFiveDepthFourPct"] = f"{abs(float(by_slug['Depth4-N3-D4']['percent']['estimate'])):.1f}\\%"
            outputs, inputs = [], [stats_json]
            can_plot = False
    except (KeyError, ValueError):
        return None
    return _write_bundle("E07-G5", target_dir, macros, "eval_numbers_e07_g5.tex", outputs, inputs, figures_rendered=can_plot)


def export_g6_paper(source_path: Path, paper_dir: Optional[Path] = None, blocks_tsv: Optional[Path] = None) -> Optional[Path]:
    source_path = Path(source_path)
    if not source_path.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (source_path.parent / "paper")
    blk = blocks_tsv or (source_path.parent / "blocks.tsv")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_g6_standalone(source_path, target_dir / "figures", macros, blocks_tsv=blk if blk.is_file() else None)
        else:
            _, inputs = export_g6_macros(source_path, macros)
            outputs = []
    except (KeyError, ValueError):
        return None
    return _write_bundle("E07-G6", target_dir, macros, "eval_numbers_e07_g6.tex", outputs, inputs, figures_rendered=can_plot)


def export_g7_paper(output_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    output_dir = Path(output_dir)
    lat, diff = output_dir / "latency.tsv", output_dir / "paired-differences.tsv"
    stats_json = output_dir / "statistics.json"
    target_dir = Path(paper_dir) if paper_dir is not None else (output_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if lat.is_file() and diff.is_file():
            if any(r.get("ci95_low_ns") in (None, "", "None") for r in read_table(diff, "\t")):
                return None
            if can_plot:
                outputs, inputs = render_g7_org(lat, diff, target_dir / "figures", macros)
            else:
                outputs, inputs = [], extract_g7_macros(lat, diff, macros)
        elif stats_json.is_file():
            if can_plot:
                outputs, inputs = render_g7_org_from_stats(stats_json, target_dir / "figures", macros)
            else:
                outputs, inputs = [], extract_g7_macros_from_stats(stats_json, macros)
        else:
            return None
    except (KeyError, ValueError):
        return None
    return _write_bundle("E07-G7", target_dir, macros, "eval_numbers_e07_g7.tex", outputs, inputs, figures_rendered=can_plot)


def export_e08_crossover_paper(out_dir: Path, paper_dir: Optional[Path] = None, *, run_profile=None) -> Optional[Path]:
    out_dir = Path(out_dir)
    csv_path = out_dir / "summary.csv"
    if not csv_path.is_file():
        return None
    target_dir = Path(paper_dir) if paper_dir is not None else (out_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    inputs_args = dict(summary_csv=csv_path, environment_json=out_dir / "environment.json", run_profile=run_profile)
    try:
        if can_plot:
            outputs, inputs = render_e08_crossover(target_dir / "figures", macros, **inputs_args)
        else:
            outputs, inputs = [], extract_e08_crossover_macros(macros, **inputs_args)
    except (KeyError, TypeError, ValueError):
        if run_profile is not None:
            raise
        return None
    return _write_bundle("E08-BACKEND-CROSSOVER", target_dir, macros, "eval_numbers_e08.tex", outputs, inputs, figures_rendered=can_plot)


def export_e09_apps_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    svc = next((p for p in (report_dir / "e09-service.tsv", report_dir / "service.tsv", report_dir / "application-coverage.tsv") if p.is_file()), None)
    if svc is None:
        return None
    led = next((p for p in (report_dir / "e09-ledger.tsv", report_dir / "ledger.tsv") if p.is_file()), None)
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_e09_apps(svc, target_dir / "figures", macros, ledger_tsv=led)
        else:
            outputs, inputs = [], extract_e09_apps_macros(svc, macros, ledger_tsv=led)
    except (KeyError, ValueError):
        return None
    return _write_bundle("E09-APP-FIT", target_dir, macros, "eval_numbers_e09_apps.tex", outputs, inputs, figures_rendered=can_plot)


def export_e09_pgo_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    csv_p = next((p for p in (report_dir / "e09-holdout-speedups.csv", report_dir / "speedups.csv", report_dir / "holdout-speedups.csv") if p.is_file()), None)
    if csv_p is None:
        return None
    sum_p = next((p for p in (report_dir / "e09-holdout-summary.json", report_dir / "summary.json", report_dir / "holdout-summary.json") if p.is_file()), None)
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_e09_pgo(csv_p, target_dir / "figures", macros, holdout_summary_json=sum_p)
        else:
            outputs, inputs = [], extract_e09_pgo_macros(csv_p, macros, holdout_summary_json=sum_p)
    except (KeyError, ValueError, ZeroDivisionError):
        return None
    return _write_bundle("E09-PGO-HOLDOUT", target_dir, macros, "eval_numbers_e09_pgo.tex", outputs, inputs, figures_rendered=can_plot)


def export_e10_paper(report_dir: Path, paper_dir: Optional[Path] = None) -> Optional[Path]:
    report_dir = Path(report_dir)
    cells = report_dir / "cells.csv"
    if not cells.is_file():
        return None
    sc = report_dir / "scaling-complete.tsv"
    cmps = report_dir / "comparisons.csv"
    target_dir = Path(paper_dir) if paper_dir is not None else (report_dir / "paper")
    macros: Dict[str, str] = {}
    can_plot = has_plotting_deps()
    try:
        if can_plot:
            outputs, inputs = render_e10_scaling(
                cells, target_dir / "figures", macros,
                scaling_complete_tsv=sc if sc.is_file() else None,
                comparisons_csv=cmps if cmps.is_file() else None,
            )
        else:
            outputs, inputs = [], extract_e10_macros(
                cells, macros,
                scaling_complete_tsv=sc if sc.is_file() else None,
                comparisons_csv=cmps if cmps.is_file() else None,
            )
    except (KeyError, IndexError, ValueError):
        return None
    return _write_bundle("E10", target_dir, macros, "eval_numbers_e10.tex", outputs, inputs, figures_rendered=can_plot)
