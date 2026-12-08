"""Frozen E06 matrix and tail-admission validation.

This module validates coverage and sampling declarations before execution. It
does not manufacture cells or promote a partial run to a formal result.
"""
from pathlib import Path

from t6_scan import encoded, read, require, sha

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "e06-cost-breakdown/config/formal-matrix.json"


def frozen():
    value = read(CONFIG)
    require(value.get("schema") == "txplane.e06-formal-matrix.v1"
            and value.get("status") == "FROZEN_NOT_RUN", "formal E06 matrix is not frozen")
    sampling = value.get("sampling", {})
    require(sampling.get("independent_process_sequences") >= 7
            and sampling.get("warmup_transactions", 0) > 0
            and sampling.get("chain_sequence_transaction_limit", 0) > 0
            and sampling.get("retain_failures") is True
            and sampling.get("resume_policy") == "restart_entire_sequence",
            "formal matrix sampling policy is incomplete")
    tail = value.get("tail_admission", {})
    require(tail.get("minimum_sequences") >= 7
            and tail["p95"]["minimum_samples"] >= 1000
            and tail["p95"]["minimum_samples_per_sequence"] >= 200
            and tail["p99"]["minimum_samples"] >= 10000
            and tail["p99"]["minimum_samples_per_sequence"] >= 2000
            and tail.get("insufficient_value") is None,
            "tail thresholds are not fail-closed")
    dimensions = value.get("dimensions")
    require(isinstance(dimensions, dict) and all(isinstance(levels, list) and levels for levels in dimensions.values()),
            "formal matrix dimensions are incomplete")
    return value


def validate_cells(cells, matrix=None):
    matrix = frozen() if matrix is None else matrix
    dimensions = matrix["dimensions"]
    require(isinstance(cells, list) and cells, "formal matrix has no cells")
    covered = {name: set() for name in dimensions}
    for cell in cells:
        require(isinstance(cell, dict), "invalid formal matrix cell")
        for name, levels in dimensions.items():
            require(name in cell and cell[name] in levels, f"cell has invalid {name}")
            covered[name].add(cell[name])
        require(cell.get("warmup_transactions", 0) >= matrix["sampling"]["warmup_transactions"],
                "cell warm-up is below frozen minimum")
    missing = {name: [level for level in levels if level not in covered[name]]
               for name, levels in dimensions.items() if set(levels) - covered[name]}
    require(not missing, f"formal matrix factor levels missing: {missing}")
    return {"schema": "txplane.e06-formal-coverage.v1", "status": "COVERAGE_DECLARED_NOT_RUN",
            "cells": len(cells), "covered": {name: sorted(values, key=str) for name, values in covered.items()},
            "missing": missing, "matrix_sha256": sha(encoded(matrix)), "science_pass": False}


def tail(values_by_sequence, percentile, matrix=None):
    """Return null unless total/per-sequence/stability gates all hold."""
    matrix = frozen() if matrix is None else matrix
    threshold = matrix["tail_admission"][f"p{percentile}"]
    sequences = [list(values) for values in values_by_sequence.values()]
    if len(sequences) < matrix["tail_admission"]["minimum_sequences"]:
        return {"value": None, "status": "INSUFFICIENT_INDEPENDENT_SEQUENCES"}
    if len([v for values in sequences for v in values]) < threshold["minimum_samples"]:
        return {"value": None, "status": "INSUFFICIENT_SAMPLES"}
    if any(len(values) < threshold["minimum_samples_per_sequence"] for values in sequences):
        return {"value": None, "status": "INSUFFICIENT_SAMPLES_PER_SEQUENCE"}
    from benchmark_stats import quantile
    per_sequence = [quantile(values, percentile / 100) for values in sequences]
    middle = quantile(per_sequence, 0.5)
    spread = (max(per_sequence) - min(per_sequence)) / middle if middle else 0
    if spread > matrix["tail_admission"]["max_sequence_quantile_spread"]:
        return {"value": None, "status": "UNSTABLE_SEQUENCE_QUANTILES", "relative_spread": spread}
    return {"value": quantile([v for values in sequences for v in values], percentile / 100),
            "status": "ENGINEERING_DIAGNOSTIC", "relative_spread": spread}
