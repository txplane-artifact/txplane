"""Synthetic harness input, not a TxPlane memory implementation or benchmark."""
import json
import os
from pathlib import Path

input_root = Path(os.environ["TXPLANE_INPUT_DIR"])
data = json.loads((input_root / "experiments/workloads/harness.json").read_text())
pages = sorted(set(data["values"]))
assert all(isinstance(p, int) and 0 <= p < data["page_count"] for p in pages)
result = {
    "schema_version": 1,
    "case_id": "E08-HARNESS",
    "run_kind": "fixture-only",
    "fixture_kind": "synthetic",
    "seed": int(os.environ["TXPLANE_SEED"]),
    "iteration": int(os.environ["TXPLANE_ITERATION"]),
    "terminal_status": "ok",
    "dirty_pages": pages,
    "restored_pages": pages,
    "remaining_dirty_pages": [],
}
target = Path(os.environ["TXPLANE_SAMPLE_DIR"]) / "result.json"
target.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
print("Synthetic transcript written; no guest, VM, or chain executed.")
