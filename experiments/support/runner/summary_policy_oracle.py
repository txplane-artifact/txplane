#!/usr/bin/env python3
"""Check saved unittest output against the frozen inventory, independently.

This verifies the synthetic summary-policy gate only. It does not establish
transaction semantics, runtime ABI correctness, or any paper claim.
"""

import json
import os
from pathlib import Path
import re
import sys


def verify():
    sample = Path(os.environ["TXPLANE_SAMPLE_DIR"])
    inputs = Path(os.environ["TXPLANE_INPUT_DIR"])
    expected = json.loads((inputs / "experiments/e08-consistency/expected/summary-policy.json").read_text())
    result = json.loads((sample / "result.json").read_text())
    if not isinstance(expected, dict) or not isinstance(result, dict):
        raise ValueError("expected and result must be JSON objects")
    tests = expected["tests"]
    if (type(expected["schema_version"]) is not int or expected["schema_version"] != 1
            or expected["case_id"] != "E08-SUMMARY-POLICY"
            or not isinstance(tests, list) or not all(isinstance(test, str) for test in tests)
            or not tests or len(set(tests)) != len(tests)):
        raise ValueError("invalid frozen summary-policy inventory")
    required = {
        "schema_version": 1,
        "case_id": expected["case_id"],
        "run_kind": "fixture-only",
        "fixture_kind": "synthetic",
        "seed": int(os.environ["TXPLANE_SEED"]),
        "iteration": int(os.environ["TXPLANE_ITERATION"]),
        "terminal_status": "ok",
        "tests": tests,
        "skipped": [],
        "returncode": 0,
    }
    for key, value in required.items():
        if key not in result or type(result[key]) is not type(value) or result[key] != value:
            raise ValueError(f"result metadata mismatch: {key}")
    if (sample / "child.stdout.log").read_text().strip():
        raise ValueError("unexpected stdout from the unittest fixture")

    # Parse the raw child report itself; the adapter's tests/status are not an oracle.
    output = (sample / "child.stderr.log").read_text()
    rows = []
    for name in tests:
        class_name, method = name.split(".", 1)
        if class_name not in ("SummaryPolicyTests", "ExplicitKernelInventoryTests") or not re.fullmatch(r"test_\w+", method):
            raise ValueError("invalid test identity in frozen inventory")
        rows.append(
            re.escape(method) + r" \((?:__main__\.)?" + re.escape(class_name) + r"(?:\."
            + re.escape(method) + r")?\) \.\.\. ok\n"
        )
    report = (
        "".join(rows) + rf"\n-+\nRan {len(tests)} tests in [0-9]+(?:\.[0-9]+)?s\n\nOK\n?"
    )
    if not re.fullmatch(report, output):
        raise ValueError("raw report does not exactly match the frozen successful test inventory")
    return f"all {len(tests)} frozen synthetic summary-policy checks passed; no paper claims"


def main():
    try:
        reason = verify()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"schema_version": 1, "status": "semantic-fail", "reason": str(error)}))
        return 1
    print(json.dumps({"schema_version": 1, "status": "pass", "reason": reason}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
