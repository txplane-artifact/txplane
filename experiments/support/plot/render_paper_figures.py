#!/usr/bin/env python3
"""Per-experiment OSDI paper figure, table, LaTeX macro, and manifest renderer.

Per-experiment first architecture:
  - Every experiment (E03, E04, E06, E07-G1..G7, E08, E09-APPS, E09-PGO, E10)
    emits its own standalone figures/tables and its own derived/eval_numbers_<exp>.tex
    strictly from its own verified data, with zero cross-experiment coupling.
  - All per-experiment macro files are then merged into derived/eval_numbers.tex.
  - Optional cross-experiment paper composites (eval-placement-g3-g4,
    eval-g3-g4-real, eval-decoupling-2x2) are only generated when explicitly
    requested via --include-composites or target ``composites``.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence

PLOT_DIR = Path(__file__).resolve().parent
if str(PLOT_DIR) not in sys.path:
    sys.path.insert(0, str(PLOT_DIR))

from paper_style import (
    DEFAULT_DATASET_REL,
    merge_write_tex_macros,
    parse_tex_macros,
    renderer_metadata,
    repo_root,
    sha256_file,
    write_manifest,
    write_tex_macros,
)
from paper_tables import (
    export_decoupling_sweeps_table,
    export_e04_security_table,
    extract_e01_macros,
    extract_e02_macros,
    extract_e05_macros,
    extract_e08_consistency_macros,
)
from plot_decoupling import (
    render_decoupling_2x2_composite,
    render_g6_standalone,
    render_single_decoupling_panel,
)
from plot_e08_e10 import render_e08_crossover, render_e10_scaling
from plot_e09 import render_e09_apps, render_e09_pgo
from plot_g7_e06 import render_e06_breakdown, render_g7_org
from plot_placement import (
    render_g3_g4_real_composite,
    render_g3_standalone,
    render_g4_standalone,
    render_placement_g3_g4_composite,
)
from source_resolver import PaperSources, default_sources

PER_EXPERIMENT_TARGETS = (
    "E01", "E02", "E03", "E04", "E05", "E06", "E07-G1", "E07-G2", "E07-G3", "E07-G4",
    "E07-G5", "E07-G6", "E07-G7", "E08-CONSISTENCY", "E08", "E09-APPS", "E09-PGO", "E10",
)
VALID_TARGETS = ("all", "R13", "E09", "composites", *PER_EXPERIMENT_TARGETS)


def _rel(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def render_targets(
    sources: PaperSources,
    out_dir: Path,
    targets: Sequence[str] = ("all",),
    formats: Sequence[str] = ("pdf", "png"),
    include_composites: bool = False,
    macro_filename: str = "eval_numbers.tex",
) -> Dict[str, object]:
    """Render selected standalone experiment figures/tables, per-experiment macros, and manifest."""
    out_dir = Path(out_dir).resolve()
    fig_dir = out_dir / "figures"
    derived_dir = out_dir / "derived"
    fig_dir.mkdir(parents=True, exist_ok=True)
    derived_dir.mkdir(parents=True, exist_ok=True)

    merged_macros: Dict[str, str] = {}
    artifacts: Dict[str, Dict[str, object]] = {}
    all_inputs: Dict[str, str] = {}

    def record(key: str, outputs: Sequence[Path], inputs: Sequence[Path], exp_macros: Dict[str, str] | None = None, macro_stem: str | None = None) -> None:
        all_outs = list(outputs)
        entry: Dict[str, object] = {}
        if exp_macros is not None and macro_stem is not None:
            merged_macros.update(exp_macros)
            all_outs.append(write_tex_macros(derived_dir / f"eval_numbers_{macro_stem}.tex", exp_macros))
            entry["macro_keys"] = sorted(exp_macros.keys())
        in_map = {_rel(p, sources.root): sha256_file(p) for p in sorted(set(inputs), key=lambda p: p.as_posix())}
        out_map = {_rel(p, out_dir): sha256_file(p) for p in sorted(set(all_outs), key=lambda p: p.as_posix())}
        all_inputs.update(in_map)
        entry["inputs"] = in_map
        entry["outputs"] = out_map
        artifacts[key] = entry

    selected = set(targets)
    if "all" in selected:
        selected.discard("all")
        selected.update(PER_EXPERIMENT_TARGETS)
        if sources.r13_summary is not None:
            selected.add("R13")
    if "E09" in selected:
        selected.discard("E09")
        selected.update({"E09-APPS", "E09-PGO"})
    if include_composites:
        selected.add("composites")

    if "R13" in selected:
        values, inputs = sources.resolve_r13()
        standalone = write_tex_macros(derived_dir / "production-sloc.tex", values)
        record("r13", [standalone], inputs, values, "r13")
    if "E01" in selected:
        m: Dict[str, str] = {}
        e01_sum, e01_cases = sources.resolve_e01()
        ins = extract_e01_macros(e01_sum, m, cases_tsv=e01_cases)
        record("e01", [], ins, m, "e01")
    if "E02" in selected:
        m = {}
        ins = extract_e02_macros(sources.resolve_e02(), m)
        record("e02", [], ins, m, "e02")
    if "E04" in selected:
        m = {}
        tbl, ins, _ = export_e04_security_table(sources.resolve_e04_summary(), derived_dir, m)
        record("e04", [tbl], ins, m, "e04")
    if "E05" in selected:
        m = {}
        ins = extract_e05_macros(sources.resolve_e05(), m)
        record("e05", [], ins, m, "e05")
    if "E08-CONSISTENCY" in selected:
        m = {}
        ins = extract_e08_consistency_macros(sources.resolve_e08_consistency(), m)
        record("e08-consistency", [], ins, m, "e08_consistency")
    if "E07-G7" in selected:
        m = {}
        outs, ins = render_g7_org(*sources.resolve_g7(), fig_dir, m, formats=formats)
        record("e07-g7", outs, ins, m, "e07_g7")
    if "E07-G3" in selected:
        m = {}
        mixed, real, cap, cross = sources.resolve_g3()
        outs, ins = render_g3_standalone(mixed, real, fig_dir, m, capacity_csv=cap, crossover_json=cross, formats=formats)
        record("e07-g3", outs, ins, m, "e07_g3")
    if "E07-G4" in selected:
        m = {}
        sampling, cap, paired = sources.resolve_g4()
        outs, ins = render_g4_standalone(sampling, fig_dir, m, capacity_csv=cap, paired_csv=paired, formats=formats)
        record("e07-g4", outs, ins, m, "e07_g4")
    if "E06" in selected:
        m = {}
        outs, ins = render_e06_breakdown(*sources.resolve_e06(), fig_dir, derived_dir, m, formats=formats)
        record("e06", outs, ins, m, "e06")
    for panel_key, slug, resolver in (
        ("E03", "e03", sources.resolve_e03),
        ("E07-G1", "e07_g1", sources.resolve_g1),
        ("E07-G2", "e07_g2", sources.resolve_g2),
        ("E07-G5", "e07_g5", sources.resolve_g5),
    ):
        if panel_key in selected:
            m = {}
            paths = [p for p in resolver() if p is not None]
            outs, ins = render_single_decoupling_panel(panel_key, paths, fig_dir, m, formats=formats)
            record(panel_key.lower(), outs, ins, m, slug)
    if "E07-G6" in selected:
        m = {}
        eff, blk = sources.resolve_g6()
        outs, ins = render_g6_standalone(eff, fig_dir, m, blocks_tsv=blk, formats=formats)
        record("e07-g6", outs, ins, m, "e07_g6")
    if "E09-APPS" in selected:
        m = {}
        svc, led = sources.resolve_e09_apps()
        outs, ins = render_e09_apps(svc, fig_dir, m, ledger_tsv=led, formats=formats)
        record("e09-apps", outs, ins, m, "e09_apps")
    if "E09-PGO" in selected:
        m = {}
        hold, hold_sum = sources.resolve_e09_pgo()
        outs, ins = render_e09_pgo(hold, fig_dir, m, holdout_summary_json=hold_sum, formats=formats)
        record("e09-pgo", outs, ins, m, "e09_pgo")
    if "E08" in selected:
        m = {}
        outs, ins = render_e08_crossover(fig_dir, m, summary_csv=sources.resolve_e08_crossover(), formats=formats)
        record("e08-crossover", outs, ins, m, "e08")
    if "E10" in selected:
        m = {}
        cells, sc_tsv, cmps = sources.resolve_e10()
        outs, ins = render_e10_scaling(cells, fig_dir, m, scaling_complete_tsv=sc_tsv, comparisons_csv=cmps, formats=formats)
        record("e10", outs, ins, m, "e10")

    if "composites" in selected:
        m_c: Dict[str, str] = {}
        g3_mixed, g3_real, g3_cap, g3_cross = sources.resolve_g3()
        g4_samp, g4_cap, g4_paired = sources.resolve_g4()
        outs, ins = render_placement_g3_g4_composite(
            g3_mixed, g4_samp, fig_dir, m_c,
            g3_capacity_csv=g3_cap, g3_crossover_json=g3_cross,
            g4_capacity_csv=g4_cap, g4_paired_csv=g4_paired, formats=formats,
        )
        record("composite-placement-g3-g4", outs, ins)
        if g3_real is not None:
            outs, ins = render_g3_g4_real_composite(g3_real, g4_samp, fig_dir, m_c, formats=formats)
            record("composite-g3-g4-real", outs, ins)
        e03_m, e03_p = sources.resolve_e03()
        g2_p, g2_a = sources.resolve_g2()
        g5_e, g5_b = sources.resolve_g5()
        g1_c, g1_k = sources.resolve_g1()
        g6_e, _ = sources.resolve_g6()
        outs, ins = render_decoupling_2x2_composite(
            e03_m, e03_p, g2_p, g2_a, g5_e, g5_b, g1_c, g1_k, g6_e, fig_dir, m_c, formats=formats,
        )
        record("composite-decoupling-2x2", outs, ins)
        tbl_sweeps, tbl_ins = export_decoupling_sweeps_table(e03_m, e03_p, g2_p, g2_a, derived_dir)
        record("composite-decoupling-sweeps-table", [tbl_sweeps], tbl_ins)
        merged_macros.update(m_c)

    import json

    is_full_run = set(PER_EXPERIMENT_TARGETS).issubset(selected)
    merged_path = derived_dir / macro_filename
    updated_exp_keys = [k for k in artifacts if not k.startswith("composite-") and k != "eval-macros"]
    prev_manifest_path = out_dir / "figures_manifest.json"
    stale_keys: List[str] = []
    if prev_manifest_path.is_file() and not is_full_run:
        prev_art = json.loads(prev_manifest_path.read_text(encoding="utf-8")).get("artifacts", {})
        for exp_k in updated_exp_keys:
            stale_keys.extend(prev_art.get(exp_k, {}).get("macro_keys", []))

    if is_full_run:
        if "R13" not in selected:
            for name in ("production-sloc.tex", "eval_numbers_r13.tex"):
                (derived_dir / name).unlink(missing_ok=True)
        macro_path = write_tex_macros(merged_path, merged_macros)
        total_macro_count = len(merged_macros)
        artifacts["eval-macros"] = {
            "inputs": dict(sorted(all_inputs.items())),
            "outputs": {_rel(macro_path, out_dir): sha256_file(macro_path)},
            "macro_count": total_macro_count,
        }
    elif merged_path.is_file():
        macro_path = merge_write_tex_macros(
            merged_path,
            merged_macros,
            remove_keys=stale_keys,
            remove_experiments=updated_exp_keys,
        )
        total_macro_count = len(parse_tex_macros(macro_path))
        artifacts["eval-macros"] = {
            "inputs": dict(sorted(all_inputs.items())),
            "outputs": {_rel(macro_path, out_dir): sha256_file(macro_path)},
            "macro_count": total_macro_count,
            "merged_incrementally": True,
        }
    else:
        total_macro_count = len(merged_macros)

    manifest = {
        "schema": "txplane.paper-figures-manifest.v1",
        "dataset": _rel(sources.dataset, sources.root),
        "targets": sorted(selected),
        "is_full_run": is_full_run,
        "macro_count": total_macro_count,
        "renderer": renderer_metadata(sorted(PLOT_DIR.glob("*.py"))),
        "inputs_sha256": dict(sorted(all_inputs.items())),
        "artifacts": dict(sorted(artifacts.items())),
    }
    write_manifest(out_dir / "figures_manifest.json", manifest)
    return manifest


# Canonical paper-order filenames synced into <paper_dir>/figures/ (and optional
# sibling supplementary/figures/ when present).
PAPER_FIGURE_RENAMES: Dict[str, str] = {
    "eval-g7-org": "08-eval-tx-organization-g7",
    "eval-placement-g3-g4": "09-eval-semantic-placement-g3-g4",
    "eval-g3-g4-real": "10-eval-concrete-guards-coin-g3-g4",
    "eval-e06-breakdown": "11-eval-mediation-breakdown-e06",
    "eval-decoupling-2x2": "12-eval-boundary-decoupling",
    "eval-e09-apps": "13-eval-realistic-apps-e09",
    "eval-e09-pgo": "14-eval-pgo-speedup-e09",
    "eval-e08-crossover": "15-eval-mmu-crossover-e08",
    "eval-e10-scaling": "16-eval-multicore-scaling-e10",
    "eval-e09-e10": "16-eval-multicore-scaling-e10",
}

SUPP_FIGURE_RENAMES: Dict[str, str] = {
    "eval-g3-g4-real": "B2-eval-concrete-guards-coin-g3-g4",
    "eval-e06-breakdown": "B3-eval-mediation-breakdown-e06",
    "eval-e09-apps": "B4-eval-realistic-apps-e09",
    "eval-e09-pgo": "B5-eval-pgo-speedup-e09",
}


def sync_to_paper_dir(out_dir: Path, paper_dir: Path) -> List[Path]:
    """Incrementally sync rendered figures, tables, per-experiment macros, merged macros, and manifest.

    Replaces the complete set of macros owned by each synced experiment (removing
    any obsolete macros that disappeared in the new run) while preserving every
    other experiment's macros untouched.
    """
    import json

    out_dir = Path(out_dir).resolve()
    paper_dir = Path(paper_dir).resolve()
    dst_fig, dst_der = paper_dir / "figures", paper_dir / "derived"
    dst_fig.mkdir(parents=True, exist_ok=True)
    dst_der.mkdir(parents=True, exist_ok=True)
    supp_fig = paper_dir.parent / "supplementary" / "figures"
    copied: List[Path] = []
    src_manifest = json.loads((out_dir / "figures_manifest.json").read_text(encoding="utf-8"))
    # A partial redraw may reuse an output directory which still contains other batches' files.
    # Copy only the figures and per-unit macros owned by this render.
    products = {name for artifact in src_manifest["artifacts"].values() for name in artifact["outputs"]}
    updated_macros: Dict[str, str] = {}
    for name in sorted(products):
        src = out_dir / name
        if src.parent == out_dir/"figures":
            mapped_stem = PAPER_FIGURE_RENAMES.get(src.stem, src.stem)
            dst = dst_fig / f"{mapped_stem}{src.suffix}"
        elif src.parent == out_dir/"derived" and src.suffix == ".tex" and src.name != "eval_numbers.tex":
            dst = dst_der / src.name
        else:
            continue
        shutil.copy2(src, dst)
        copied.append(dst)
        if src.parent == out_dir/"figures" and src.suffix == ".pdf" and src.stem in SUPP_FIGURE_RENAMES and supp_fig.is_dir():
            supp_dst = supp_fig / f"{SUPP_FIGURE_RENAMES[src.stem]}{src.suffix}"
            shutil.copy2(src, supp_dst)
            copied.append(supp_dst)
        if src.name.startswith("eval_numbers_"):
            updated_macros.update(parse_tex_macros(src))
    if src_manifest["is_full_run"] and "r13" not in src_manifest["artifacts"]:
        for name in ("production-sloc.tex", "eval_numbers_r13.tex"):
            (dst_der / name).unlink(missing_ok=True)

    src_merged = out_dir / "derived/eval_numbers.tex"
    if not updated_macros and src_merged.is_file():
        updated_macros.update(parse_tex_macros(src_merged))

    dst_merged = dst_der / "eval_numbers.tex"
    manifest_dst = dst_der / "figures_manifest.json"
    synced_exp_keys = [
        k for k in src_manifest.get("artifacts", {})
        if not k.startswith("composite-") and k != "eval-macros"
    ]
    stale_keys: List[str] = []
    if manifest_dst.is_file() and not src_manifest.get("is_full_run"):
        prev_art = json.loads(manifest_dst.read_text(encoding="utf-8")).get("artifacts", {})
        for exp_k in synced_exp_keys:
            stale_keys.extend(prev_art.get(exp_k, {}).get("macro_keys", []))

    if src_manifest.get("is_full_run") and src_merged.is_file():
        shutil.copy2(src_merged, dst_merged)
    elif updated_macros or synced_exp_keys:
        merge_write_tex_macros(
            dst_merged,
            updated_macros,
            remove_keys=stale_keys,
            remove_experiments=synced_exp_keys,
        )
    if dst_merged.is_file():
        copied.append(dst_merged)

    if manifest_dst.is_file() and not src_manifest.get("is_full_run"):
        prev = json.loads(manifest_dst.read_text(encoding="utf-8"))
        prev_artifacts = dict(prev.get("artifacts", {}))
        prev_artifacts.update(src_manifest.get("artifacts", {}))
        if dst_merged.is_file():
            prev_artifacts["eval-macros"] = {
                "outputs": {"derived/eval_numbers.tex": sha256_file(dst_merged)},
                "macro_count": len(parse_tex_macros(dst_merged)),
            }
        prev_inputs = dict(prev.get("inputs_sha256", {}))
        prev_inputs.update(src_manifest.get("inputs_sha256", {}))
        prev_targets = sorted(set(prev.get("targets", [])) | set(src_manifest.get("targets", [])))
        merged_manifest = {
            **src_manifest,
            "targets": prev_targets,
            "macro_count": len(parse_tex_macros(dst_merged)) if dst_merged.is_file() else src_manifest["macro_count"],
            "inputs_sha256": dict(sorted(prev_inputs.items())),
            "artifacts": dict(sorted(prev_artifacts.items())),
        }
        write_manifest(manifest_dst, merged_manifest)
    else:
        shutil.copy2(out_dir / "figures_manifest.json", manifest_dst)
    copied.append(manifest_dst)
    return copied


def verify_reproducible(cli_args: Sequence[str]) -> None:
    """Render twice in isolated subprocesses with distinct PYTHONHASHSEED and compare bytes."""
    with tempfile.TemporaryDirectory(prefix="txplane-paper-repro-") as tmp:
        root = Path(tmp)
        runs: List[Dict[str, str]] = []
        for seed in ("1", "2"):
            dest = root / f"run-{seed}"
            mpl_cache = root / f"mpl-{seed}"
            mpl_cache.mkdir()
            cmd = [sys.executable, "-IB", str(Path(__file__).resolve()), *cli_args, "--output", str(dest)]
            env = dict(os.environ, PYTHONHASHSEED=seed, MPLCONFIGDIR=str(mpl_cache))
            subprocess.run(cmd, env=env, check=True)
            digests = {
                path.relative_to(dest).as_posix(): sha256_file(path)
                for path in sorted(dest.rglob("*"))
                if path.is_file() and path.name != "figures_manifest.json"
            }
            runs.append(digests)
        if runs[0] != runs[1]:
            diffs = [k for k in set(runs[0]) | set(runs[1]) if runs[0].get(k) != runs[1].get(k)]
            raise RuntimeError(f"non-deterministic paper figure outputs: {diffs}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="*", default=["all"], choices=VALID_TARGETS)
    parser.add_argument("--dataset", type=Path, default=None, help=f"publication bundle (default: {DEFAULT_DATASET_REL})")
    parser.add_argument("--output", type=Path, default=None, help="output root directory")
    parser.add_argument("--formats", default="pdf,png", help="comma-separated formats (pdf,png,svg)")
    parser.add_argument("--include-composites", action="store_true", help="also emit optional multi-experiment paper composite figures")
    parser.add_argument("--sync-paper-dir", type=Path, default=None, help="sync outputs into LaTeX workspace")
    parser.add_argument("--verify-reproducible", action="store_true", help="run two isolated seeds and assert byte equality")
    for flag in ("e01-summary", "e02-summary", "e04-summary", "e05-summary", "e08-summary", "g7-dir", "g3-dir", "g4-dir", "e06-dir", "e03-dir", "g2-dir", "g5-dir", "g1-dir", "g6-dir", "e09-dir", "crossover-csv", "e10-dir"):
        parser.add_argument(f"--{flag}", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = repo_root()
    out_dir = args.output or (root / "experiments/results/paper-artifacts/archived")
    overrides = {
        k: getattr(args, k)
        for k in ("e01_summary", "e02_summary", "e04_summary", "e05_summary", "e08_summary", "g7_dir", "g3_dir", "g4_dir", "e06_dir", "e03_dir", "g2_dir", "g5_dir", "g1_dir", "g6_dir", "e09_dir", "crossover_csv", "e10_dir")
    }
    sources = default_sources(dataset=args.dataset, **overrides)
    formats = tuple(f.strip() for f in args.formats.split(",") if f.strip())
    manifest = render_targets(sources, out_dir, targets=args.target, formats=formats, include_composites=args.include_composites)
    print(f"Rendered targets={manifest['targets']} ({manifest['macro_count']} macros) -> {out_dir}")

    if args.verify_reproducible:
        forward: List[str] = list(args.target)
        forward.extend(["--formats", args.formats])
        if args.dataset is not None:
            forward.extend(["--dataset", str(sources.dataset)])
        if args.include_composites:
            forward.append("--include-composites")
        for key, val in overrides.items():
            if val is not None:
                forward.extend([f"--{key.replace('_', '-')}", str(val)])
        verify_reproducible(forward)
        print("Reproducibility verified: byte-identical across PYTHONHASHSEED=1 and PYTHONHASHSEED=2")

    if args.sync_paper_dir is not None:
        copied = sync_to_paper_dir(out_dir, args.sync_paper_dir)
        print(f"Synced {len(copied)} artifacts -> {args.sync_paper_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
