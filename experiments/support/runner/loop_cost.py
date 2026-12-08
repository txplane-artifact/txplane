"""Unified E06: First conduct independent diagnosis, then collect descriptive statistical samples from probe descriptions without abstracts."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from loop_artifacts import require, verify_frozen
from loop_pair import run_pair
from loop_pair_verify import verify
from loop_measure import run_measurements


def run(artifacts, workload, sample):
    require(sample.is_dir() and all(p.name in ("stdout.log", "stderr.log")
            and not p.is_symlink() and p.is_file() and p.stat().st_size == 0
            for p in sample.iterdir()), "The sample directory contains old evidence")
    identity = verify_frozen(artifacts)
    terminal = "diagnostic-fail"
    error = None
    try:
        run_pair(artifacts, workload, sample / "diagnostic")
        verify(artifacts, workload, sample / "diagnostic")
        measured = run_measurements(artifacts, workload, sample / "measurement")
        terminal = measured["terminal_status"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        error = str(exc)
        terminal = "incomplete"
    result = {"schema_version": 1, "case_id": "E06-LOOP-COST", "run_kind": "partial-real",
              "fixture_kind": "real-guest", "seed": int(os.environ["TXPLANE_SEED"]),
              "iteration": int(os.environ["TXPLANE_ITERATION"]), "terminal_status": terminal,
              "workload_sha256": hashlib.sha256(workload.read_bytes()).hexdigest(),
              "artifacts": identity, "science_pass": False, "adoption_eligible": False,
              "error": error}
    with (sample / "result.json").open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.artifacts, args.workload, Path(os.environ["TXPLANE_SAMPLE_DIR"]))
    return 0 if result["terminal_status"] == "recorded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
