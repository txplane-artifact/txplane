"""The independent pairing determination entry for the unified runner, allowing the pass status of adapters that are not trusted."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from loop_artifacts import require, unique_object, verify_frozen
from loop_pair_oracle import verify_pair
from loop_pair import validate_security_input


def verify(artifacts, contract_path, sample):
    raw = contract_path.read_bytes()
    contract = json.loads(raw, object_pairs_hook=unique_object)
    result = json.loads((sample / "result.json").read_text(), object_pairs_hook=unique_object)
    expected = {"schema_version": 1, "case_id": "E08-LOOP-PAIR", "run_kind": "partial-real",
                "fixture_kind": "real-guest", "terminal_status": "recorded", "timing_valid": False,
                "seed": int(os.environ["TXPLANE_SEED"]), "iteration": int(os.environ["TXPLANE_ITERATION"]),
                "workload_sha256": hashlib.sha256(raw).hexdigest()}
    for key, value in expected.items():
        require(type(result.get(key)) is type(value) and result[key] == value, f"Mismatched paired metadata: {key}")
    identity = verify_frozen(artifacts)
    validate_security_input(contract, identity)
    require(result["artifacts"] == identity, "The identity of the running artifact does not match the admission requirements")
    attempts = result["attempts"]
    require(isinstance(attempts, list) and len(attempts) == 2, "The paired block record is missing")
    for variant, attempt in zip(("reference", "candidate"), attempts):
        require(attempt["variant"] == variant and attempt["outcome"] == "finished", "Paired execution is not completed")
        require(type(attempt["returncode"]) is int and str(attempt["returncode"]) == (sample / f"{variant}.exit").read_text().strip(), "The exit code records are inconsistent")
    return verify_pair(sample, contract)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--workload", type=Path, required=True)
    args = parser.parse_args()
    try:
        details = verify(args.artifacts, args.workload, Path(os.environ["TXPLANE_SAMPLE_DIR"]))
        print(json.dumps({"schema_version": 1, "status": "pass", "reason": "The frozen paired transaction summary is consistent with the resource; only some semantic verifications are performed", "details": details}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"schema_version": 1, "status": "semantic-fail", "reason": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
