"""Frozen, independently specified example transcript for the harness gate."""
import json
import os
from pathlib import Path

try:
    actual = json.loads((Path(os.environ["TXPLANE_SAMPLE_DIR"]) / "result.json").read_text())
    expected = json.loads((Path(os.environ["TXPLANE_INPUT_DIR"]) /
                           "experiments/e08-consistency/expected/harness.json").read_text())
    passed = all(actual.get(k) == v for k, v in expected.items())
    passed = passed and actual.get("terminal_status") == "ok"
    reason = "frozen synthetic transcript matches" if passed else "transcript differs from golden"
except (ValueError, OSError) as exc:
    passed, reason = False, str(exc)
print(json.dumps({"schema_version": 1, "status": "pass" if passed else "semantic-fail", "reason": reason}))
raise SystemExit(0 if passed else 1)
