"""Versioned representative subset; reuse full perf plans and their repeats."""
from stage_experiment import select
from t6_scan import require

VERSION = "daily-representatives-v1"
CELLS = {
    "t6": ["d2-partial-c1-b4"],  # select() includes the matching D1 control
    "normal": ["foundation-ReadWriteOneStore", "foundation-A1_B1_A2",
               "security-call-enter-checked-allow", "security-kcall-request-checked-allow",
               "security-tx-effect-check-checked-allow", "function-known-pair"],
    "sensitive": ["compute-10000", "memory-4-permuted-increment", "updates-4",
                  "early-1-reject", "late-1-reject", "depth-4-oog"],
    "shape": ["shape-muldiv-1000", "imported-4-same-store", "mixed-objects-4"],
    "scale": ["return-bytes-16", "function-b256-c4", "security-bindings-4", "batch-objects-8"],
    # Fifteen short application cells retain the existing business verifier.
    "application": [],
}


def selected_plan(kind, full):
    require(kind in CELLS, "unknown daily batch")
    return select(full, CELLS[kind])
