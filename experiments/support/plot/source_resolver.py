"""Dataset and per-experiment artifact path resolution for OSDI paper figures."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))

from paper_style import DEFAULT_DATASET_REL, parse_tex_macros, repo_root, sha256_file


def _first_existing(*candidates: Optional[Path]) -> Optional[Path]:
    for path in candidates:
        if path is not None and path.is_file():
            return path
    return None


@dataclass(frozen=True)
class PaperSources:
    root: Path
    dataset: Path
    e01_summary: Optional[Path] = None
    e02_summary: Optional[Path] = None
    e04_summary: Optional[Path] = None
    e05_summary: Optional[Path] = None
    e08_summary: Optional[Path] = None
    g7_dir: Optional[Path] = None
    g3_dir: Optional[Path] = None
    g4_dir: Optional[Path] = None
    e06_dir: Optional[Path] = None
    e03_dir: Optional[Path] = None
    g2_dir: Optional[Path] = None
    g2_full_read: Optional[Path] = None
    g5_dir: Optional[Path] = None
    g1_dir: Optional[Path] = None
    g6_dir: Optional[Path] = None
    e09_dir: Optional[Path] = None
    e09_pgo_dir: Optional[Path] = None
    crossover_csv: Optional[Path] = None
    e10_dir: Optional[Path] = None

    r13_summary: Optional[Path] = None
    r13_index: Optional[Path] = None

    def resolve_r13(self):
        from r13_production import paper_macros
        summary = self.r13_summary
        if summary is None:
            raise FileNotFoundError(f"no R13 publication registered in {self.dataset}")
        index = self.r13_index or self.dataset / "paper-inputs.json"
        registered = json.loads(index.read_bytes())
        name = registered["inputs"].get("r13_summary")
        if not name or (index.parent/name).resolve() != summary or sha256_file(summary) != registered.get("r13_sha256"):
            raise ValueError("R13 paper input differs from the registered digest or path")
        values = paper_macros(self.root, json.loads(summary.read_bytes()))
        tex = summary.with_name("production-sloc.tex")
        if parse_tex_macros(tex) != values:
            raise ValueError("R13 paper macros differ from the production component counts")
        return values, [index, summary, tex]

    def resolve_e01(self) -> tuple[Path, Optional[Path]]:
        summary = _first_existing(self.e01_summary, self.dataset / "e01-summary.json", self.dataset / "design-verification.json")
        if summary is None:
            raise FileNotFoundError(f"missing E01 summary JSON under {self.dataset}")
        cases_tsv = _first_existing(summary.parent / "e01-cases.tsv", self.dataset / "e01-cases.tsv")
        return summary, cases_tsv

    def resolve_e02(self) -> Path:
        path = _first_existing(self.e02_summary, self.dataset / "e02-summary.json", self.dataset / "summary.json")
        if path is None:
            raise FileNotFoundError(f"missing E02 summary JSON under {self.dataset}")
        return path

    def resolve_e05(self) -> Path:
        path = _first_existing(self.e05_summary, self.dataset / "e05-summary.json", self.dataset / "summary.json")
        if path is None:
            raise FileNotFoundError(f"missing E05 summary JSON under {self.dataset}")
        return path

    def resolve_e08_consistency(self) -> Path:
        path = _first_existing(self.e08_summary, self.dataset / "e08-summary.json", self.dataset / "summary.json")
        if path is None:
            raise FileNotFoundError(f"missing E08 consistency summary JSON under {self.dataset}")
        return path

    def resolve_e04_summary(self) -> Path:
        if self.e04_summary is not None:
            if not self.e04_summary.is_file():
                raise FileNotFoundError(self.e04_summary)
            return self.e04_summary
        path = _first_existing(self.dataset / "e04-summary.json", self.dataset / "summary.json")
        if path is None:
            raise FileNotFoundError(f"missing E04 summary JSON under {self.dataset}")
        return path

    def resolve_g7(self) -> tuple[Path, Path]:
        base = self.g7_dir or (self.dataset / "g7")
        lat = _first_existing(base / "native-figures/latency.tsv", base / "latency.tsv")
        diff = _first_existing(base / "native-figures/paired-differences.tsv", base / "paired-differences.tsv")
        if lat is None or diff is None:
            raise FileNotFoundError(f"missing G7 TSV inputs under {base}")
        return lat, diff

    def resolve_g3(self) -> tuple[Path, Optional[Path], Optional[Path], Optional[Path]]:
        base = self.g3_dir or (self.dataset / "g3")
        mixed = _first_existing(base / "mixed-36-points.csv", base / "mixed-38-points.csv")
        real = _first_existing(base / "real-seven-points.csv")
        cap = _first_existing(base / "capacity-boundaries.csv")
        cross = _first_existing(base / "crossover-observations.json")
        if mixed is None:
            raise FileNotFoundError(f"missing G3 mixed CSV under {base}")
        return mixed, real, cap, cross

    def resolve_g4(self) -> tuple[Path, Optional[Path], Optional[Path]]:
        base = self.g4_dir or (self.dataset / "g4")
        sampling = _first_existing(base / "native-figures/sampling.csv", base / "sampling.csv")
        cap = _first_existing(base / "native-figures/capacity.csv", base / "capacity.csv")
        paired = _first_existing(base / "native-figures/paired-differences.csv", base / "paired-differences.csv")
        if sampling is None:
            raise FileNotFoundError(f"missing G4 sampling.csv under {base}")
        return sampling, cap, paired

    def resolve_e06(self) -> tuple[Path, Path, Path]:
        base = self.e06_dir or (self.dataset / "e06/production")
        kc = _first_existing(base / "kernel-costs.csv", base / "derived/kernel-costs.csv")
        pn = _first_existing(base / "paper-numbers.csv", base / "derived/paper-numbers.csv")
        op = _first_existing(base / "operations.csv", base / "derived/operations.csv")
        if kc is None or pn is None or op is None:
            raise FileNotFoundError(f"missing E06 CSV inputs under {base}")
        return kc, pn, op

    def resolve_e03(self) -> tuple[Path, Path]:
        base = self.e03_dir or (self.dataset / "e03")
        metrics = _first_existing(base / "derived/domain-report/metrics.tsv", base / "metrics.tsv")
        paired = _first_existing(base / "derived/domain-report/paired-wall.tsv", base / "paired-wall.tsv")
        if metrics is None or paired is None:
            raise FileNotFoundError(f"missing E03 TSV inputs under {base}")
        return metrics, paired

    def resolve_g2(self) -> tuple[Path, Optional[Path]]:
        base = self.g2_dir or (self.dataset / "g2")
        paired = _first_existing(base / "write-locality/paired.csv", base / "paired.csv")
        if self.g2_full_read is not None and not self.g2_full_read.is_file():
            raise FileNotFoundError(self.g2_full_read)
        all_tsv = self.g2_full_read or _first_existing(base / "paired-effects-all.tsv")
        if paired is None:
            raise FileNotFoundError(f"missing G2 paired.csv under {base}")
        return paired, all_tsv

    def resolve_g5(self) -> tuple[Path, Optional[Path]]:
        base = self.g5_dir or (self.dataset / "g5")
        eff = _first_existing(base / "paired-effects.tsv")
        blk = _first_existing(base / "blocks.tsv")
        if eff is not None and blk is not None:
            return eff, blk
        native = base / "statistics.json"
        if native.is_file():
            return native, _first_existing(base / "plan.json")
        raise FileNotFoundError(f"missing G5 paired effects and blocks or native statistics under {base}")

    def resolve_g1(self) -> tuple[Path, Path]:
        base = self.g1_dir or (self.dataset / "g1")
        costs = _first_existing(base / "native-figures/costs.tsv", base / "costs.tsv")
        cmps = _first_existing(base / "native-figures/comparisons.tsv", base / "comparisons.tsv")
        if costs is None or cmps is None:
            raise FileNotFoundError(f"missing G1 TSV inputs under {base}")
        return costs, cmps

    def resolve_g6(self) -> tuple[Path, Optional[Path]]:
        base = self.g6_dir or (self.dataset / "g6")
        eff = _first_existing(base / "paired-effect.tsv", base / "result.json", base / "native-statistics.json")
        blk = _first_existing(base / "blocks.tsv")
        if eff is None:
            raise FileNotFoundError(f"missing G6 paired-effect.tsv or result.json under {base}")
        return eff, blk

    def resolve_e09_apps(self) -> tuple[Path, Optional[Path]]:
        base = self.e09_dir or self.dataset
        service = _first_existing(base / "e09-service.tsv", base / "service.tsv", base / "application-coverage.tsv")
        ledger = _first_existing(base / "e09-ledger.tsv", base / "ledger.tsv")
        if service is None:
            raise FileNotFoundError(f"missing E09 service TSV under {base}")
        return service, ledger

    def resolve_e09_pgo(self) -> tuple[Path, Optional[Path]]:
        base = self.e09_pgo_dir or self.e09_dir or self.dataset
        holdout = _first_existing(base / "e09-holdout-speedups.csv", base / "speedups.csv", base / "holdout-speedups.csv")
        summary = _first_existing(base / "e09-holdout-summary.json", base / "summary.json", base / "holdout-summary.json")
        if holdout is None:
            raise FileNotFoundError(f"missing E09 holdout speedups CSV under {base}")
        return holdout, summary

    def resolve_e08_crossover(self) -> Path:
        path = self.crossover_csv or self.dataset / "e08-crossover/summary.csv"
        if not path.is_file():
            raise FileNotFoundError(f"E08 crossover requires this run's measured summary.csv: {path}. "
                                    "Supply it with --crossover-csv or collect a fresh E08 run.")
        return path

    def resolve_e10(self) -> tuple[Path, Optional[Path], Optional[Path]]:
        base = self.e10_dir or (self.dataset / "e10")
        cells = _first_existing(base / "cells.csv")
        scaling = _first_existing(base / "scaling-complete.tsv")
        cmps = _first_existing(base / "comparisons.csv")
        if cells is None:
            raise FileNotFoundError(f"missing E10 cells.csv under {base}")
        return cells, scaling, cmps


def default_sources(dataset: Optional[Path] = None, **overrides: Optional[Path]) -> PaperSources:
    root = repo_root()
    ds = Path(dataset).resolve() if dataset is not None else (root / DEFAULT_DATASET_REL).resolve()
    index = ds / "paper-inputs.json"
    paths = {}
    if index.is_file():
        registered = json.loads(index.read_text(encoding="utf-8"))
        if registered["schema"] != "txplane.paper-inputs.v1":
            raise ValueError(f"unsupported paper input index: {index}")
        for key, value in registered["inputs"].items():
            path = (ds / value).resolve()
            if Path(value).is_absolute() or not path.is_relative_to(ds):
                raise ValueError(f"paper input outside this batch: {value}")
            paths[key] = path
    if dataset is None and "r13_summary" not in paths:
        # Source-size macros describe the public checkout, independently of timing data.
        supplement = root / "experiments/support/production-sloc/publication"
        paths.update(r13_summary=supplement/"paper-input.json", r13_index=supplement/"paper-inputs.json")
    # A native report supplied on the command line owns both studies in that group.
    if overrides.get("g2_dir"):
        paths.pop("g2_full_read", None)
    if overrides.get("e09_dir"):
        paths.pop("e09_pgo_dir", None)
    paths.update({key: Path(value).resolve() for key, value in overrides.items() if value is not None})
    return PaperSources(root=root, dataset=ds, **paths)
