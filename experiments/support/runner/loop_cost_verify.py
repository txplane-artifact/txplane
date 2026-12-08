"""Unified E06 independent judgment entry; descriptive statistics passing does not imply scientific claims or acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from loop_artifacts import require, verify_frozen
from loop_measure_oracle import read_json, verify_measurements
from loop_pair_verify import verify as verify_diagnostic


def verify(artifacts, workload, sample):
    result = read_json(sample, "result.json")
    for key, expected in {
        "schema_version": 1, "case_id": "E06-LOOP-COST", "run_kind": "partial-real",
        "fixture_kind": "real-guest", "seed": int(os.environ["TXPLANE_SEED"]),
        "iteration": int(os.environ["TXPLANE_ITERATION"]), "terminal_status": "recorded",
        "science_pass": False, "adoption_eligible": False, "error": None,
        "workload_sha256": hashlib.sha256(workload.read_bytes()).hexdigest(),
    }.items():
        require(type(result.get(key)) is type(expected) and result[key] == expected,
                f"E06 metadata does not match: {key}")
    require(result.get("artifacts") == verify_frozen(artifacts), "E06 artifact identity does not match")
    verify_diagnostic(artifacts, workload, sample / "diagnostic")
    return verify_measurements(sample / "measurement", artifacts, workload, sample / "diagnostic")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    args = parser.parse_args()
    try:
        details = verify(args.artifacts, args.workload, Path(os.environ["TXPLANE_SAMPLE_DIR"]))
        print(json.dumps({"schema_version": 1, "status": "pass", "reason": "The diagnosis and descriptive statistics are complete; there are no scientific or applicable qualifications", "details": details}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"schema_version": 1, "status": "semantic-fail", "reason": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
