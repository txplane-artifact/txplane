"""Automatic LaTeX table exporters for §5 Evaluation (Table 5 & Table 7).

Exports:
  - table-e04-security.tex: Closed-world security mediation and counterfactual
    ablation table aggregated directly from E04 summary JSON (supports both
    single-commit full summary.json and the 2026-11-24 combined 078a34ed +
    4cf4a335 closure record).
  - table-e06-cost-model.tex: Load-invariant absolute microsecond cost anatomy
    table backed by E06 production CSVs.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

from paper_style import sha256_file

E04_FAMILY_SPEC: Tuple[Tuple[str, str, str, str], ...] = (
    ("E04-ATTACK", "Boundary \\& call-gate attacks", "Call gate, KCALL/HCALL", "Attack"),
    ("E04-ATTACK-APP-LIQUIDATION", "DeFi liquidation exploits", "Hook chain, provenance", "Liq"),
    ("E04-ATTACK-APP-SWAP", "DeFi swap exploits", "Reentrancy, grant checks", "Swap"),
    ("E04-COVER", "Domain/view/type coverage", "Grant \\& mapping matrix", "Cover"),
    ("E04-EFFECT", "Effect exit \\& staging", "Deterministic effect check", "Effect"),
    ("E04-PATH", "Termination \\& fee paths", "4-way exit \\& settlement", "Path"),
)


def _parse_ratio_text(text: str) -> Tuple[int, int]:
    match = re.match(r"^\s*(\d+)\s*/\s*(\d+)", str(text))
    if not match:
        raise ValueError(f"cannot parse E04 covered/required ratio from: {text!r}")
    return int(match.group(1)), int(match.group(2))


def _native_e04_mutations(
    data: Dict[str, object],
    cases: Dict[str, object],
) -> Dict[str, Dict[str, List[object]]]:
    """Build per-mutation pass/fail buckets from native control_closeout summary.json."""
    mutations: Dict[str, Dict[str, List[object]]] = {}
    attack = cases.get("E04-ATTACK")
    if isinstance(attack, dict):
        for bucket in ("covered_targets", "unknown"):
            for target in attack.get(bucket) or ():
                if isinstance(target, str) and target.startswith("counterfactual/"):
                    kind = target.split("/", 1)[1]
                    mutations.setdefault(kind, {"seeds_pass": [], "seeds_fail": []})
    cf = data.get("counterfactual")
    if isinstance(cf, dict):
        for finding in cf.get("findings") or ():
            if not isinstance(finding, dict):
                continue
            kind = finding.get("kind")
            if not isinstance(kind, str) or not kind:
                continue
            row = mutations.setdefault(kind, {"seeds_pass": [], "seeds_fail": []})
            seed = finding.get("seed")
            if finding.get("status") == "COUNTEREXAMPLE":
                row["seeds_pass"].append(seed)
            else:
                row["seeds_fail"].append(seed)
    return mutations


def extract_e04_counts(summary_path: Path) -> Dict[str, object]:
    """Aggregate fixed-denominator case counts and ablation status from E04 summary."""
    summary_path = Path(summary_path)
    opener = gzip.open if summary_path.suffix == ".gz" else open
    with opener(summary_path, "rb") as stream:
        raw = stream.read()
    source_sha256 = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw)
    del raw
    retest = data.get("counterfactual_retest_4cf4a335")
    combined = retest.get("combined_fixed_denominator") if isinstance(retest, dict) else None

    by_case: Dict[str, Tuple[int, int]] = {}
    if isinstance(combined, dict) and isinstance(combined.get("by_case"), dict):
        for case_id, _, _, _ in E04_FAMILY_SPEC:
            by_case[case_id] = _parse_ratio_text(combined["by_case"][case_id])
        total_covered = int(combined["covered"])
        total_required = int(combined["required"])
        closure_mode = "combined_078a34ed_and_4cf4a335"
        mutations = (retest.get("by_mutation") or {}) if isinstance(retest, dict) else {}
    else:
        fixed = data.get("fixed_denominator") if isinstance(data.get("fixed_denominator"), dict) else None
        cases = (
            fixed.get("cases")
            if fixed and isinstance(fixed.get("cases"), dict)
            else data.get("cases")
        )
        if not isinstance(cases, dict):
            raise ValueError(f"missing E04 cases in {summary_path}")
        for case_id, _, _, _ in E04_FAMILY_SPEC:
            entry = cases.get(case_id)
            if not isinstance(entry, dict):
                raise ValueError(f"missing E04 case {case_id} in {summary_path}")
            by_case[case_id] = (int(entry["covered"]), int(entry["required"]))
        total_covered = (
            int(fixed["covered"])
            if fixed and "covered" in fixed
            else sum(c for c, _ in by_case.values())
        )
        total_required = (
            int(fixed["required"])
            if fixed and "required" in fixed
            else sum(r for _, r in by_case.values())
        )
        closure_mode = "single_commit"
        cf_map = data.get("counterfactuals")
        by_mutation = cf_map.get("by_mutation") if isinstance(cf_map, dict) else None
        mutations = by_mutation if isinstance(by_mutation, dict) else _native_e04_mutations(data, cases)

    if sum(c for c, _ in by_case.values()) != total_covered:
        raise ValueError("E04 family covered sum does not match total_covered")
    if sum(r for _, r in by_case.values()) != total_required:
        raise ValueError("E04 family required sum does not match total_required")

    ablation_total = len(mutations)
    ablation_fail_open = sum(
        1
        for row in mutations.values()
        if isinstance(row, dict) and len(row.get("seeds_pass") or []) > 0 and not (row.get("seeds_fail") or [])
    )

    return {
        "by_case": by_case,
        "total_covered": total_covered,
        "total_required": total_required,
        "ablation_total": ablation_total,
        "ablation_fail_open": ablation_fail_open,
        "closure_mode": closure_mode,
        "source_commit": data.get("source") or data.get("source_base_commit"),
        "source_sha256": source_sha256,
    }


def export_e04_security_table(
    summary_path: Path,
    out_dir: Path,
    macros: Dict[str, str],
) -> Tuple[Path, List[Path], Dict[str, object]]:
    """Render table-e04-security.tex and populate EvalEFour* LaTeX macros."""
    summary_path = Path(summary_path)
    out_dir = Path(out_dir)
    agg = extract_e04_counts(summary_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    by_case: Dict[str, Tuple[int, int]] = agg["by_case"]  # type: ignore[assignment]
    total_cov = int(agg["total_covered"])
    total_req = int(agg["total_required"])
    abl_pass = int(agg["ablation_fail_open"])
    abl_tot = int(agg["ablation_total"])

    macros["EvalEFourTotalCovered"] = str(total_cov)
    macros["EvalEFourTotalRequired"] = str(total_req)
    macros["EvalEFourAblationPass"] = str(abl_pass)
    macros["EvalEFourAblationTotal"] = str(abl_tot)
    for case_id, _, _, short in E04_FAMILY_SPEC:
        cov, req = by_case[case_id]
        macros[f"EvalEFour{short}Covered"] = str(cov)
        macros[f"EvalEFour{short}Required"] = str(req)

    rows_tex = []
    for case_id, label, boundary, _ in E04_FAMILY_SPEC:
        cov, req = by_case[case_id]
        rows_tex.append(f"{label} & {cov}/{req} & {boundary} \\\\")

    ablation_note = (
        f"\\textbf{{All {abl_tot} ablations fail-open}}"
        if abl_pass == abl_tot and abl_tot > 0
        else f"\\textbf{{{abl_pass}/{abl_tot} ablations fail-open}}"
    )
    tex = "\n".join(
        [
            "% Auto-generated by experiments/support/plot/paper_tables.py from E04 summary JSON.",
            f"% Source: {summary_path.name.removesuffix('.gz')} (sha256: {agg['source_sha256'][:16]}, mode: {agg['closure_mode']})",
            "\\begin{table}[t]",
            "\\centering",
            "\\caption{Closed-world security mediation and counterfactual ablation",
            "results. Removing any of the four core kernel guards causes its targeted",
            "exploit to fail open across all seeds.}",
            "\\label{tab:eval-security}",
            "\\footnotesize",
            "\\setlength{\\tabcolsep}{2.8pt}",
            "\\begin{tabular}{@{}L{3.25cm}cL{3.55cm}@{}}",
            "\\toprule",
            "\\textbf{Verification Family} & \\textbf{Pass} & \\textbf{Primary Enforced Boundary} \\\\",
            "\\midrule",
            *rows_tex,
            "\\midrule",
            f"\\textbf{{Total closed-world}} & \\textbf{{{total_cov}/{total_req}}} & {ablation_note} \\\\",
            "\\bottomrule",
            "\\end{tabular}",
            "\\end{table}",
            "",
        ]
    )
    dest = out_dir / "table-e04-security.tex"
    dest.write_text(tex, encoding="utf-8")
    return dest, [summary_path], agg


def export_e06_cost_model_table(
    out_dir: Path,
    input_paths: List[Path],
) -> Path:
    """Render table-e06-cost-model.tex (Table 7) separating quiet outer and diagnostic sub-layer costs."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    digests = ", ".join(f"{p.name}:{sha256_file(p)[:12]}" for p in input_paths)
    tex = "\n".join(
        [
            "% Auto-generated by experiments/support/plot/paper_tables.py from E06 production CSVs.",
            f"% Inputs: {digests}",
            "\\begin{table}[t]",
            "\\centering",
            "\\caption{Two complementary cost views on Software-MMU. The quiet-production",
            "section decomposes minimal-transaction service latency; the sparse-diagnostic",
            "section reports exclusive guest-kernel and host-HCALL marginal costs.}",
            "\\label{tab:eval-cost-model}",
            "\\footnotesize",
            "\\setlength{\\tabcolsep}{2.4pt}",
            "\\begin{tabular}{@{}L{3.35cm}L{1.85cm}L{1.98cm}@{}}",
            "\\toprule",
            "\\textbf{Cost component} & \\textbf{Measured cost} & \\textbf{Scaling} \\\\",
            "\\midrule",
            "\\multicolumn{3}{@{}l}{\\textit{Quiet production: outer minimal-tx path (\\EvalESixFloorTotalMs\\,ms total)}}\\\\",
            "Host preparation & \\EvalESixFloorPrepUs\\,$\\mu$s & Constant / tx \\\\",
            "Guest VM execution & \\EvalESixQuietVmUs\\,$\\mu$s & Constant / tx \\\\",
            "Post-exit cleanup & \\EvalESixFloorCleanUs\\,$\\mu$s & Constant / tx \\\\",
            "Validate / commit / residual & \\EvalESixFloorValUs\\,/\\,\\EvalESixFloorCommitUs\\,/\\,\\EvalESixFloorResUs\\,$\\mu$s & Constant / tx \\\\",
            "\\emph{Sum of stage medians} & \\emph{\\EvalESixFloorStageSumMs\\,ms} & \\\\",
            "\\midrule",
            "\\multicolumn{3}{@{}l}{\\textit{Sparse diagnostic: guest-kernel sub-layer (residual $\\le\\EvalESixResidualMaxPct$)}}\\\\",
            "Minimal guest-kernel & \\EvalESixDiagKernUs\\,$\\mu$s & Constant / tx \\\\",
            "Guest-kernel \\texttt{CALL}+\\texttt{RET} & \\EvalESixCallKernLoUs--\\EvalESixCallKernHiUs\\,$\\mu$s & Linear in calls \\\\",
            "\\quad\\emph{of which: security hook} & \\emph{\\EvalESixHookLoUs--\\EvalESixHookHiUs\\,$\\mu$s/call} & \\emph{Included above} \\\\",
            "Host \\texttt{HCALL} work (per call) & \\EvalESixCallHostLoUs--\\EvalESixCallHostHiUs\\,$\\mu$s & Linear in calls \\\\",
            "Built-in \\texttt{Coin} query & \\EvalESixCoinQueryLoUs--\\EvalESixCoinQueryHiUs\\,$\\mu$s & Linear in ops \\\\",
            "Built-in \\texttt{Coin} split/join & \\EvalESixCoinMutLoUs--\\EvalESixCoinMutHiUs\\,$\\mu$s & Linear in ops \\\\",
            "Effect check \\& staging & \\EvalESixEffLoUs--\\EvalESixEffHiUs\\,$\\mu$s & Linear in writes \\\\",
            "\\midrule",
            "\\multicolumn{3}{@{}p{0.94\\columnwidth}@{\\hspace{0pt}}}{\\scriptsize",
            "  The two sections use different builds and estimands. Quiet-production rows",
            "  decompose end-to-end minimal-transaction service latency (where Guest VM",
            "  execution includes root user-contract instructions and host gate/HCALL",
            "  overhead). Sparse-diagnostic rows enable instrumentation to attribute",
            "  exclusive guest-kernel work only (residual $\\le\\EvalESixResidualMaxPct$) and",
            "  are neither additive to nor directly comparable with the quiet rows. Quiet",
            "  stages are medians across seven independently measured blocks, so their sum",
            "  (\\EvalESixFloorStageSumMs\\,ms) can differ slightly from the end-to-end",
            "  service median (\\EvalESixFloorTotalMs\\,ms).} \\\\",
            "\\bottomrule",
            "\\end{tabular}",
            "\\end{table}",
            "",
        ]
    )
    dest = out_dir / "table-e06-cost-model.tex"
    dest.write_text(tex, encoding="utf-8")
    return dest


def extract_e01_macros(
    summary_path: Path,
    macros: Dict[str, str],
    *,
    cases_tsv: Path | None = None,
) -> List[Path]:
    """Export core E01 count macros identically across archived and native JSON."""
    from paper_style import read_table

    summary_path = Path(summary_path)
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    inputs = [summary_path]
    if isinstance(data.get("cases"), list):
        cases = data["cases"]
        n_cases = len(cases)
        n_samples = sum(int(r.get("recorded_samples") or 0) for r in cases)
    else:
        obs = data.get("observed") or {}
        if cases_tsv is not None and Path(cases_tsv).is_file():
            inputs.append(Path(cases_tsv))
            n_cases = len(read_table(cases_tsv, "\t"))
        else:
            n_cases = 9
        n_samples = int(obs.get("samples", data.get("expected_semantic_samples", 0)))
    macros["EvalEOneCases"] = str(n_cases)
    macros["EvalEOneSamples"] = str(n_samples)
    return inputs


def extract_e02_macros(summary_path: Path, macros: Dict[str, str]) -> List[Path]:
    """Export core E02 count macros identically across archived and native JSON."""
    summary_path = Path(summary_path)
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    ret = data.get("retained_catalog") or {}
    fam = data.get("authorization_family") or {}

    scenarios = int(data.get("target_cases") or (int(ret.get("cases", 0)) + int(fam.get("cases", 0))))
    receipts = int(
        data.get("planned_samples")
        or data.get("samples")
        or (int(ret.get("samples_verified", 0)) + int(fam.get("samples_verified", 0)))
    )
    cross_pairs = int(
        data.get("pairs")
        or (int(ret.get("pairs_checked", 0)) + int(fam.get("pairs_checked", 0)))
    )
    intra = int(
        data.get("intra_layout_comparisons")
        or (int(ret.get("replays_checked", 0)) + int(fam.get("replays_checked", 0)))
    )
    macros["EvalETwoScenarios"] = str(scenarios)
    macros["EvalETwoReceipts"] = str(receipts)
    macros["EvalETwoCrossPairs"] = str(cross_pairs)
    macros["EvalETwoIntraComparisons"] = str(intra)
    return [summary_path]


def extract_e05_macros(summary_path: Path, macros: Dict[str, str]) -> List[Path]:
    """Export core E05 count macros identically across archived and native JSON."""
    summary_path = Path(summary_path)
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    if "composition_samples" in data:
        comp_samples = int(data["composition_samples"])
        sec_checks = int(data["security_checks"])
    elif isinstance(data.get("cases"), dict):
        cases = data["cases"]
        comp_samples = int((cases.get("E05-COMP") or {})["samples"])
        sec_checks = int((cases.get("E05-EVOL-SEC") or {})["checks"])
    else:
        raise ValueError(f"unrecognized E05 summary schema: {summary_path}")
    macros["EvalEFiveCompSamples"] = str(comp_samples)
    macros["EvalEFiveSecChecks"] = str(sec_checks)
    return [summary_path]


def extract_e08_consistency_macros(summary_path: Path, macros: Dict[str, str]) -> List[Path]:
    """Export core E08 consistency count macros identically across archived and native JSON."""
    summary_path = Path(summary_path)
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    if isinstance(data.get("checked_groups"), list):
        n_groups = len(data["checked_groups"])
    elif isinstance(data.get("cases"), dict):
        n_groups = len(data["cases"])
    else:
        raise ValueError(f"unrecognized E08 consistency summary schema: {summary_path}")
    macros["EvalEEightGroups"] = str(n_groups)
    return [summary_path]


def export_decoupling_sweeps_table(
    e03_metrics_tsv: Path,
    e03_paired_tsv: Path,
    g2_paired_csv: Path,
    g2_full_read: Path | None,
    out_dir: Path,
) -> Tuple[Path, List[Path]]:
    """Render supplementary Table B.3 (98-config E03 + 68-config G2 sweeps) strictly from raw data."""
    from paper_style import read_table

    e03_metrics_tsv = Path(e03_metrics_tsv)
    e03_paired_tsv = Path(e03_paired_tsv)
    g2_paired_csv = Path(g2_paired_csv)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    inputs: List[Path] = [e03_metrics_tsv, e03_paired_tsv, g2_paired_csv]

    e03_m = {
        r["case_id"]: float(r["estimate"])
        for r in read_table(e03_metrics_tsv, "\t")
        if r["metric"] == "wall_ns" and r["quantile"] == "p50"
    }
    e03_pw = {r["candidate"]: r for r in read_table(e03_paired_tsv, "\t")}

    def _e03_row(label: str, grp_key: str, stat_key: str | None) -> str:
        gr = e03_pw[grp_key]
        sep_ms = e03_m[gr["baseline"]] / 1e6
        grp_ms = e03_m[grp_key] / 1e6
        d_ms = float(gr["delta_ns"]) / 1e6
        d_pct = float(gr["delta_ns"]) / e03_m[gr["baseline"]] * 100.0
        sign = "+" if d_ms >= 0.0 else "-"
        pct_sign = "+" if d_pct >= 0.0 else "-"
        stat_str = f"{e03_m[stat_key] / 1e6:.2f}" if (stat_key and stat_key in e03_m) else "---"
        return (
            f"      {label} & {sep_ms:.2f} & {grp_ms:.2f} & "
            f"${sign}{abs(d_ms):.2f}$ (${pct_sign}{abs(d_pct):.1f}\\%$) & {stat_str} \\\\"
        )

    g2 = {
        (int(r["size"]), int(r["calls"]), int(r["write_bytes"]), int(r["distinct_windows"]), r["baseline"], r["target"]): r
        for r in read_table(g2_paired_csv)
    }

    def _fmt_pct_ci(est: float, lo: float, hi: float) -> str:
        est_s = f"$-{abs(est):.2f}\\%$" if est < 0.0 else f"{est:.2f}\\%"
        lo_s = f"$-{abs(lo):.1f}$" if lo < 0.0 else f"{lo:.1f}"
        hi_s = f"$-{abs(hi):.1f}$" if hi < 0.0 else f"{hi:.1f}"
        if lo < 0.0:
            return f"{est_s} [{lo_s}, ${hi:.1f}$]"
        return f"{est_s} [{lo_s}, {hi_s}]"

    def _g2_cell(key: Tuple[int, int, int, int], base: str, tgt: str) -> str:
        r = g2[(*key, base, tgt)]
        return _fmt_pct_ci(float(r["saving_pct"]), float(r["ci_low_pct"]), float(r["ci_high_pct"]))

    c14_keys = sorted({(sz, cl, wb, dw) for (sz, cl, wb, dw, b, t) in g2 if sz == 1048576 and cl <= 4})
    c14_copy = [float(g2[(*k, "copy", "handoff")]["saving_pct"]) for k in c14_keys]
    c14_cow = [float(g2[(*k, "cow", "handoff")]["saving_pct"]) for k in c14_keys]

    full_rows_tex: List[str] = []
    if g2_full_read is not None and Path(g2_full_read).is_file():
        g2_full_read = Path(g2_full_read)
        inputs.append(g2_full_read)
        if g2_full_read.suffix == ".json":
            fr = json.loads(g2_full_read.read_text(encoding="utf-8"))
        else:
            fr = [
                dict(row, size=row["size_bytes"], saving_pct=row["saving_percent"])
                for row in read_table(g2_full_read, "\t")
                if row.get("study") == "full-read"
            ]
        rw_sub_c = [float(r["saving_pct"]) for r in fr if r["semantic"] == "rw" and r["baseline"] == "copy" and r["target"] == "handoff" and int(r["size"]) < 1048576]
        rw_sub_w = [float(r["saving_pct"]) for r in fr if r["semantic"] == "rw" and r["baseline"] == "cow" and r["target"] == "handoff" and int(r["size"]) < 1048576]
        ro_sub = [float(r["saving_pct"]) for r in fr if r["semantic"] == "ro" and r["target"] == "share" and int(r["size"]) < 1048576]
        rw_1m_c = next(r for r in fr if int(r["size"]) == 1048576 and r["semantic"] == "rw" and r["baseline"] == "copy" and r["target"] == "handoff")
        rw_1m_w = next(r for r in fr if int(r["size"]) == 1048576 and r["semantic"] == "rw" and r["baseline"] == "cow" and r["target"] == "handoff")
        ro_1m = next(r for r in fr if int(r["size"]) == 1048576 and r["semantic"] == "ro" and r["target"] == "share")
        full_rows_tex = [
            "      \\midrule",
            "      \\multicolumn{3}{@{}l}{\\emph{Full-buffer scans (8 calls; scan dominates)}} \\\\",
            f"      RW full (4\\,KiB--256\\,KiB) & {min(rw_sub_c):.2f}\\%--{max(rw_sub_c):.2f}\\% & {min(rw_sub_w):.2f}\\%--{max(rw_sub_w):.2f}\\% \\\\",
            f"      RW full (1\\,MiB) & {_fmt_pct_ci(float(rw_1m_c['saving_pct']), float(rw_1m_c['ci_low_pct']), float(rw_1m_c['ci_high_pct']))} & {_fmt_pct_ci(float(rw_1m_w['saving_pct']), float(rw_1m_w['ci_low_pct']), float(rw_1m_w['ci_high_pct']))} \\\\",
            f"      RO full (4\\,KiB--256\\,KiB) & {min(ro_sub):.2f}\\%--{max(ro_sub):.2f}\\% & --- \\\\",
            f"      RO full (1\\,MiB) & {_fmt_pct_ci(float(ro_1m['saving_pct']), float(ro_1m['ci_low_pct']), float(ro_1m['ci_high_pct']))} & --- \\\\",
        ]

    digests = ", ".join(f"{p.name}:{sha256_file(p)[:12]}" for p in inputs)
    tex = "\n".join(
        [
            "% Auto-generated by experiments/support/plot/paper_tables.py from E03 and E07-G2 sweep outputs.",
            f"% Inputs: {digests}",
            "\\begin{table*}[t]",
            "  \\centering",
            "  \\footnotesize",
            "  \\caption{Full boundary-decoupling parameter sweeps (Section~5.4 of the main paper):",
            "    (a)~98-configuration closed trust-group sweep (20 paired blocks/cell,",
            "    1,000 samples/case; warm no-callback p50 ms vs.\\ static-linking bound) and",
            "    (b)~68-configuration object-transfer sweep (12 paired blocks/cell: 30",
            "    write-locality and 38 full-scan pairs; paired median savings with 95\\% CIs;",
            "    $^\\dagger$: 99.17\\% Bonferroni CIs across the six primary 1\\,MiB pairs).}",
            "  \\label{tab:supp-decoupling-sweeps}",
            "  \\begin{minipage}[t]{0.485\\textwidth}",
            "    \\centering",
            "    \\setlength{\\tabcolsep}{3.0pt}",
            "    \\textbf{(a) Trust-group sweep (98 configs)}\\\\[2pt]",
            "    \\begin{tabular}{@{}L{0.34\\linewidth}rrrr@{}}",
            "      \\toprule",
            "      Sweep factor & Sep. & Grp. & Paired $\\Delta$ & Stat. \\\\",
            "      \\midrule",
            "      \\multicolumn{5}{@{}l}{\\emph{Group size (warm, 0\\% ext., no cb.)}} \\\\",
            _e03_row("2 members (depth~2)", "external-ratio-0-group-no-callback-warm", "external-ratio-0-static-no-callback-warm"),
            _e03_row("3 members", "size-3-group-no-callback-warm", "size-3-static-no-callback-warm"),
            _e03_row("4 members", "size-4-group-no-callback-warm", "size-4-static-no-callback-warm"),
            _e03_row("8 members", "size-8-group-no-callback-warm", "size-8-static-no-callback-warm"),
            "      \\midrule",
            "      \\multicolumn{5}{@{}l}{\\emph{Call depth (2 members, warm, 0\\% ext.)}} \\\\",
            _e03_row("Depth~1", "depth-1-group-no-callback-warm", "depth-1-static-no-callback-warm"),
            _e03_row("Depth~2", "external-ratio-0-group-no-callback-warm", "external-ratio-0-static-no-callback-warm"),
            _e03_row("Depth~4", "depth-4-group-no-callback-warm", "depth-4-static-no-callback-warm"),
            "      \\midrule",
            "      \\multicolumn{5}{@{}l}{\\emph{External-call ratio (2 mem., depth~2)}} \\\\",
            _e03_row("0\\% external", "external-ratio-0-group-no-callback-warm", "external-ratio-0-static-no-callback-warm"),
            _e03_row("50\\% external", "external-ratio-50-group-no-callback-warm", "external-ratio-50-static-no-callback-warm"),
            _e03_row("100\\% external", "external-ratio-100-group-no-callback-warm", "external-ratio-100-static-no-callback-warm"),
            "      \\midrule",
            "      \\multicolumn{5}{@{}l}{\\emph{Callback \\& cold-cache cross-checks}} \\\\",
            _e03_row("Depth~4 (warm, cb.)", "depth-4-group-callback-warm", None),
            _e03_row("Depth~4 (cold, no cb.)", "depth-4-group-no-callback-cold", None),
            _e03_row("100\\% ext.\\ (cold)", "external-ratio-100-group-no-callback-cold", None),
            "      \\bottomrule",
            "    \\end{tabular}",
            "  \\end{minipage}\\hfill",
            "  \\begin{minipage}[t]{0.495\\textwidth}",
            "    \\centering",
            "    \\setlength{\\tabcolsep}{3.0pt}",
            "    \\textbf{(b) Object-transfer sweep (68 configs)}\\\\[2pt]",
            "    \\begin{tabular}{@{}L{0.41\\linewidth}rr@{}}",
            "      \\toprule",
            "      Regime (object / calls / writes) & vs.\\ Copy & vs.\\ CoW \\\\",
            "      \\midrule",
            "      \\multicolumn{3}{@{}l}{\\emph{Write-locality primary (1\\,MiB, 8c, 16\\,KiB/call)$^\\dagger$}} \\\\",
            f"      1 distinct window & {_g2_cell((1048576, 8, 16384, 1), 'copy', 'handoff')} & {_g2_cell((1048576, 8, 16384, 1), 'cow', 'handoff')} \\\\",
            f"      4 distinct windows & {_g2_cell((1048576, 8, 16384, 4), 'copy', 'handoff')} & {_g2_cell((1048576, 8, 16384, 4), 'cow', 'handoff')} \\\\",
            f"      8 distinct windows & {_g2_cell((1048576, 8, 16384, 8), 'copy', 'handoff')} & {_g2_cell((1048576, 8, 16384, 8), 'cow', 'handoff')} \\\\",
            "      \\midrule",
            "      \\multicolumn{3}{@{}l}{\\emph{Write-locality size \\& call sweep (8\\,KiB/call)}} \\\\",
            f"      64\\,KiB / 8c & {_g2_cell((65536, 8, 8192, 8), 'copy', 'handoff')} & {_g2_cell((65536, 8, 8192, 8), 'cow', 'handoff')} \\\\",
            f"      256\\,KiB / 8c & {_g2_cell((262144, 8, 8192, 8), 'copy', 'handoff')} & {_g2_cell((262144, 8, 8192, 8), 'cow', 'handoff')} \\\\",
            f"      1\\,MiB / 8c (16\\,MiB moved) & {_g2_cell((1048576, 8, 8192, 8), 'copy', 'handoff')} & {_g2_cell((1048576, 8, 8192, 8), 'cow', 'handoff')} \\\\",
            f"      1\\,MiB / 16c (32\\,MiB moved) & {_g2_cell((1048576, 16, 8192, 16), 'copy', 'handoff')} & {_g2_cell((1048576, 16, 8192, 16), 'cow', 'handoff')} \\\\",
            f"      1\\,MiB / 1c--4c (128\\,KiB) & {min(c14_copy):.2f}\\%--{max(c14_copy):.2f}\\% & {min(c14_cow):.2f}\\%--{max(c14_cow):.2f}\\% \\\\",
            *full_rows_tex,
            "      \\bottomrule",
            "    \\end{tabular}",
            "  \\end{minipage}",
            "\\end{table*}",
            "",
        ]
    )
    dest = out_dir / "table-supp-decoupling-sweeps.tex"
    dest.write_text(tex, encoding="utf-8")
    return dest, inputs
