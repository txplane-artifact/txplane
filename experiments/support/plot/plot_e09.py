"""Data-driven standalone OSDI figures & macros for E09 (APP-FIT and PGO-HOLDOUT)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from paper_style import (
    C_BLUE,
    C_DARK,
    C_GRAY,
    C_LIGHT,
    C_ORANGE,
    DOUBLE_COL_IN,
    apply_paper_style,
    padded_linear_limits,
    padded_log_limits,
    read_table,
    save_paper_figure,
)

APP_CATALOG = [
    ("E09-COUNTER", "Counter"),
    ("E09-TRANSFER", "Transfer"),
    ("E09-PTB", "PTB"),
    ("E09-COIN", "Coin"),
    ("E09-CHAIN-GAME", "Chain Game"),
    ("E09-ELECTION", "Election"),
    ("E09-NAME-SERVICE", "Name Svc."),
    ("E09-GOVERNANCE", "Governance"),
    ("E09-KIOSK", "Kiosk"),
    ("E09-CLMM", "CLMM"),
    ("E09-LENDING", "Lending"),
    ("E09-ORDERBOOK", "Orderbook"),
    ("E09-PERPS", "Perps"),
    ("E09-SWAP-AGGREGATOR", "Swap Agg."),
    ("E09-FLASH-COMPOSE", "Flash Loan"),
    ("E09-PRICE-ORACLE", "Oracle"),
    ("E09-BRIDGE", "Bridge"),
    ("E09-SMART-WALLET", "Smart Wallet"),
]

PGO_LABELS = {
    "E09-PTB": "PTB", "E09-CLMM": "CLMM", "E09-KIOSK": "Kiosk",
    "E09-VAULT": "Vault", "E09-LIQUIDATION-CALLBACK": "Liq. Callback",
    "E09-CHAIN-GAME": "Chain Game", "E09-FLASH-COMPOSE": "Flash Loan",
    "E09-LENDING": "Lending", "E09-LIQUID-STAKING": "Liquid Staking",
    "E09-ORDERBOOK": "Orderbook", "E09-SWAP-AGGREGATOR": "Swap Agg.",
    "E09-NAME-SERVICE": "Name Service", "E09-ELECTION": "Election",
    "E09-PREDICTION-MARKET": "Pred. Market", "E09-VERSIONED-CONFIG": "Versioned Cfg.",
    "E09-GOVERNANCE": "Governance", "E09-PRICE-ORACLE": "Price Oracle",
    "E09-PERPS": "Perps", "E09-BRIDGE": "Bridge",
    "E09-BRIDGE-CALL": "Bridge Call", "E09-CDP-STABLECOIN": "CDP Stablecoin",
    "E09-SMART-WALLET": "Smart Wallet",
}


def _load_e09_service(service_tsv: Path, ledger_tsv: Optional[Path], macros: Dict[str, str]):
    rows = read_table(service_tsv, "\t")
    svc: Dict[Tuple[str, str], float] = {}
    if rows and "backend" in rows[0] and "median_service_ns" in rows[0]:
        for row in rows:
            svc[(row["case"], row["backend"])] = float(row["median_service_ns"]) / 1e6
    else:
        for row in rows:
            if row.get("software_service_ns") not in (None, "", "None"):
                svc[(row["case"], "software-mmu")] = float(row["software_service_ns"]) / 1e6
            if row.get("host_service_ns") not in (None, "", "None"):
                svc[(row["case"], "host-mmu")] = float(row["host_service_ns"]) / 1e6

    if ("E09-BRIDGE", "software-mmu") in svc and ("E09-BRIDGE", "host-mmu") in svc:
        b_soft = svc[("E09-BRIDGE", "software-mmu")]
        b_host = svc[("E09-BRIDGE", "host-mmu")]
        macros["EvalENineBridgeSoftMs"] = f"{b_soft:.1f}"
        macros["EvalENineBridgeHostMs"] = f"{b_host:.1f}"
        macros["EvalENineBridgeDiffPct"] = f"{abs(b_host - b_soft) / b_soft * 100.0:.1f}\\%"
    if ("E09-BRIDGE-CALL", "software-mmu") in svc and ("E09-BRIDGE-CALL", "host-mmu") in svc:
        macros["EvalENineBridgeCallSoftMs"] = f"{svc[('E09-BRIDGE-CALL', 'software-mmu')]:.1f}"
        macros["EvalENineBridgeCallHostMs"] = f"{svc[('E09-BRIDGE-CALL', 'host-mmu')]:.1f}"
    if ("E09-SMART-WALLET", "software-mmu") in svc and ("E09-SMART-WALLET", "host-mmu") in svc:
        macros["EvalENineWalletSoftMs"] = f"{svc[('E09-SMART-WALLET', 'software-mmu')]:.1f}"
        macros["EvalENineWalletHostMs"] = f"{svc[('E09-SMART-WALLET', 'host-mmu')]:.1f}"
        wallet_gain = (1.0 - svc[("E09-SMART-WALLET", "host-mmu")] / svc[("E09-SMART-WALLET", "software-mmu")]) * 100.0
        macros["EvalENineWalletHostGainPct"] = f"{wallet_gain:.1f}\\%"

    inputs = [Path(service_tsv)]
    if ledger_tsv is not None and Path(ledger_tsv).is_file():
        inputs.append(Path(ledger_tsv))
        lmap = {
            (r["case"] + (f"-x{r['rounds']}" if r.get("rounds") else "")): r
            for r in read_table(ledger_tsv, "\t")
        }
        macros["EvalENineCounterTPS"] = f"{float(lmap['E09-COUNTER']['success_tps']):.1f}"
        macros["EvalENineTransferTPS"] = f"{float(lmap['E09-TRANSFER']['success_tps']):.1f}"
        macros["EvalENineCoinOneTPS"] = f"{float(lmap['E09-COIN-SPLIT-MERGE-x1']['success_tps']):.1f}"
        macros["EvalENineCoinEightTPS"] = f"{float(lmap['E09-COIN-SPLIT-MERGE-x8']['success_tps']):.1f}"
    return svc, inputs


def extract_e09_apps_macros(service_tsv: Path, macros: Dict[str, str], ledger_tsv: Optional[Path] = None) -> List[Path]:
    _, inputs = _load_e09_service(service_tsv, ledger_tsv, macros)
    return inputs


def render_e09_apps(
    service_tsv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    ledger_tsv: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E09 APP-FIT figure (eval-e09-apps) with data-driven log limits."""
    import matplotlib.ticker as mticker
    import numpy as np

    plt = apply_paper_style()
    svc, inputs = _load_e09_service(service_tsv, ledger_tsv, macros)
    apps = [(k, lbl) for k, lbl in APP_CATALOG if (k, "software-mmu") in svc and (k, "host-mmu") in svc]
    if not apps:
        raise ValueError(f"no dual-backend E09 service latency rows in {service_tsv}")

    fig, ax = plt.subplots(figsize=(DOUBLE_COL_IN, 2.38))
    x = np.arange(len(apps))
    w = 0.38
    soft_v = [svc[(k, "software-mmu")] for k, _ in apps]
    host_v = [svc[(k, "host-mmu")] for k, _ in apps]
    ax.bar(x - w / 2, soft_v, width=w, color=C_BLUE, edgecolor=C_DARK, lw=0.42, label="Software-MMU")
    ax.bar(x + w / 2, host_v, width=w, color=C_ORANGE, edgecolor=C_DARK, lw=0.42, hatch="//", label="Host-MMU")
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_ylim(*padded_log_limits([*soft_v, *host_v], bottom_mult=0.65, top_mult=2.5))
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in apps], rotation=32, ha="right", fontsize=7.0)
    ax.set_ylabel("Median service latency\n(ms, log scale)")
    ax.set_xlim(-0.65, len(apps) - 0.35)
    if len(apps) == len(APP_CATALOG):
        ax.axvline(3.5, color=C_GRAY, lw=0.75, ls="--")
        ax.axvline(8.5, color=C_GRAY, lw=0.75, ls="--")
        trans = ax.get_xaxis_transform()
        ax.text(1.5, 0.94, "Core & assets", transform=trans, ha="center", va="top", fontsize=6.8, color=C_GRAY, fontweight="bold")
        ax.text(6.0, 0.94, "Governance, NFT & gaming", transform=trans, ha="center", va="top", fontsize=6.8, color=C_GRAY, fontweight="bold")
        ax.text(13.0, 0.94, "DeFi & compute-heavy", transform=trans, ha="center", va="top", fontsize=6.8, color=C_GRAY, fontweight="bold")
    ax.legend(loc="upper left", bbox_to_anchor=(0.01, 0.80), frameon=True, framealpha=0.95, borderpad=0.25)
    fig.tight_layout()
    written = save_paper_figure(fig, out_dir, "eval-e09-apps", formats=formats)
    return written, inputs


def _load_e09_pgo(holdout_csv: Path, holdout_summary_json: Optional[Path], macros: Dict[str, str]):
    hold = read_table(holdout_csv)
    h_soft = [r for r in hold if r["backend"] == "software-mmu"]
    h_host = [r for r in hold if r["backend"] == "host-mmu"]
    gm_soft = math.exp(sum(math.log(float(r["speedup_off_over_on"])) for r in h_soft) / len(h_soft))
    gm_host = math.exp(sum(math.log(float(r["speedup_off_over_on"])) for r in h_host) / len(h_host))
    gm_soft_ci = (gm_soft, gm_soft)
    gm_host_ci = (gm_host, gm_host)

    inputs = [Path(holdout_csv)]
    if holdout_summary_json is not None and Path(holdout_summary_json).is_file():
        inputs.append(Path(holdout_summary_json))
        summary = json.loads(Path(holdout_summary_json).read_text(encoding="utf-8"))
        for agg in summary.get("aggregate", []):
            if agg.get("backend") == "software-mmu":
                gm_soft = float(agg["geomean"])
                if agg.get("ci95"):
                    gm_soft_ci = (float(agg["ci95"][0]), float(agg["ci95"][1]))
            elif agg.get("backend") == "host-mmu":
                gm_host = float(agg["geomean"])
                if agg.get("ci95"):
                    gm_host_ci = (float(agg["ci95"][0]), float(agg["ci95"][1]))

    macros["EvalPgoSoftGeoMean"] = f"{gm_soft:.3f}\\times"
    macros["EvalPgoHostGeoMean"] = f"{gm_host:.3f}\\times"
    macros["EvalPgoSoftMin"] = f"{min(float(r['speedup_off_over_on']) for r in h_soft):.2f}\\times"
    macros["EvalPgoSoftMax"] = f"{max(float(r['speedup_off_over_on']) for r in h_soft):.2f}\\times"
    macros["EvalPgoHostMax"] = f"{max(float(r['speedup_off_over_on']) for r in h_host):.2f}\\times"
    return hold, h_soft, gm_soft, gm_soft_ci, gm_host, gm_host_ci, inputs


def extract_e09_pgo_macros(holdout_csv: Path, macros: Dict[str, str], holdout_summary_json: Optional[Path] = None) -> List[Path]:
    _, _, _, _, _, _, inputs = _load_e09_pgo(holdout_csv, holdout_summary_json, macros)
    return inputs


def render_e09_pgo(
    holdout_csv: Path,
    out_dir: Path,
    macros: Dict[str, str],
    holdout_summary_json: Optional[Path] = None,
    formats: Sequence[str] = ("pdf", "png"),
) -> Tuple[List[Path], List[Path]]:
    """Render standalone E09 PGO-HOLDOUT figure (eval-e09-pgo) with full CI x-limits."""
    import numpy as np

    plt = apply_paper_style()
    hold, h_soft, gm_soft, gm_soft_ci, gm_host, gm_host_ci, inputs = _load_e09_pgo(holdout_csv, holdout_summary_json, macros)
    ordered = [r["contract"] for r in sorted(h_soft, key=lambda r: float(r["speedup_off_over_on"]))]
    hmap = {(r["contract"], r["backend"]): r for r in hold}
    mid = (len(ordered) + 1) // 2
    left_c, right_c = ordered[:mid], ordered[mid:]

    x_bounds: List[float] = [1.0, gm_soft, gm_soft_ci[0], gm_soft_ci[1], gm_host, gm_host_ci[0], gm_host_ci[1]]
    for row in hold:
        x_bounds.append(float(row["speedup_off_over_on"]))
        if row.get("ci95_low") not in (None, "", "None"):
            x_bounds.append(float(row["ci95_low"]))
        if row.get("ci95_high") not in (None, "", "None"):
            x_bounds.append(float(row["ci95_high"]))
    xmin, xmax = padded_linear_limits(x_bounds, include_zero=False, bottom_frac=0.08, top_frac=0.22, min_span=0.15)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(DOUBLE_COL_IN, 2.78), sharex=True)
    for pi, (ax, c_list, is_right) in enumerate([(ax1, left_c, False), (ax2, right_c, True)]):
        ax.axvline(1.0, color=C_GRAY, lw=0.85, ls="--")
        for idx, cid in enumerate(c_list):
            for offset, be, col, mk in [(-0.16, "software-mmu", C_BLUE, "o"), (0.16, "host-mmu", C_ORANGE, "s")]:
                if (cid, be) not in hmap:
                    continue
                row = hmap[(cid, be)]
                est = float(row["speedup_off_over_on"])
                has_ci = row.get("ci95_low") not in (None, "", "None") and row.get("ci95_high") not in (None, "", "None")
                lo = max(0.0, est - float(row["ci95_low"])) if has_ci else 0.0
                hi = max(0.0, float(row["ci95_high"]) - est) if has_ci else 0.0
                ax.errorbar(
                    est, idx + offset, xerr=[[lo], [hi]] if has_ci else None, fmt=mk, color=col,
                    ms=3.2, elinewidth=0.9, capsize=1.7,
                    label=("Software-MMU" if be == "software-mmu" else "Host-MMU") if (pi == 0 and idx == 0) else None,
                )
        lbls = [PGO_LABELS.get(c, c.replace("E09-", "").title()) for c in c_list]
        if is_right:
            gm_y = len(c_list)
            ax.axhspan(gm_y - 0.48, gm_y + 0.52, color=C_LIGHT, alpha=0.45, zorder=0)
            ax.axhline(gm_y - 0.48, color=C_DARK, lw=0.85)
            ax.errorbar(
                gm_soft, gm_y - 0.16,
                xerr=[[max(0.0, gm_soft - gm_soft_ci[0])], [max(0.0, gm_soft_ci[1] - gm_soft)]],
                fmt="D", color=C_BLUE, ms=4.3, elinewidth=1.1, capsize=2.0,
            )
            ax.errorbar(
                gm_host, gm_y + 0.16,
                xerr=[[max(0.0, gm_host - gm_host_ci[0])], [max(0.0, gm_host_ci[1] - gm_host)]],
                fmt="D", color=C_ORANGE, ms=4.3, elinewidth=1.1, capsize=2.0,
            )
            ax.text(max(gm_soft_ci[1], gm_host_ci[1]) + (xmax - xmin) * 0.03, gm_y, f"{gm_soft:.3f}× / {gm_host:.3f}×", va="center", fontsize=6.4, fontweight="bold", color=C_DARK)
            lbls.append(f"Geomean (all {len(ordered)})")
            ax.set_yticks(np.arange(len(lbls)))
            ax.set_yticklabels(lbls, fontsize=6.9)
            ax.get_yticklabels()[-1].set_fontweight("bold")
            ax.set_ylim(-0.6, len(lbls) - 0.35)
        else:
            ax.set_yticks(np.arange(len(lbls)))
            ax.set_yticklabels(lbls, fontsize=6.9)
            ax.set_ylim(-0.6, len(lbls) + 0.65)
        ax.invert_yaxis()
        ax.set_xlim(xmin, xmax)
        ax.set_xlabel("Holdout PGO speedup (PGO-off / PGO-on)")
    ax1.legend(loc="lower right", frameon=True, framealpha=0.95, fontsize=6.6, borderpad=0.25)
    fig.tight_layout(w_pad=1.6)
    written = save_paper_figure(fig, out_dir, "eval-e09-pgo", formats=formats)
    return written, inputs
