"""Explicit E06 failure/retry/recovery sequence; old quick plans stay unchanged.

Warm-up exercises the same rejected operation, not a successful substitute.
Retries are fresh transactions with identical operation/input/budget and the
unchanged business prestate. They are NOT invisible execution attempts.
"""
from t6_scan import integer, require


def freeze_success_sequence(cell, sequence):
    """Repeat bounded work on one ledger; never discard successful effects."""
    require(cell["group"] != "failure-cost" and cell["family"] in
            ("minimal", "compute", "memory", "updates", "early", "events", "return", "depth", "ipc", "function-scale"),
            "success sequence requires bounded non-growing business state")
    warm, measured = (sequence[k] for k in ("warmup_transactions", "measured_transactions"))
    require(integer(warm) and warm <= 64 and integer(measured, 2)
            and 1 + warm + measured <= 4096, "invalid E06 success sequence capacity")
    cell.update(success_sequence={"warmup": warm, "measure": measured, "order": "warmup-then-measure"},
                transactions=warm + measured, warmup_transactions=warm,
                lifecycle="same-ledger-repeated-success")


def freeze_first_invoke_sequence(cell, sequence):
    """Repeat the same bounded call on independently rebuilt ledgers."""
    require(cell["id"] == "minimal" and cell["family"] == "minimal"
            and cell["group"] == "normal", "first-invoke requires minimal cell")
    warm, measured = (sequence[k] for k in ("warmup_transactions", "measured_transactions"))
    require(integer(warm) and warm <= 64 and integer(measured, 2)
            and 1 + warm + measured <= 4096, "invalid first-invoke sequence capacity")
    cell.update(first_invoke_sequence={"warmup": warm, "measure": measured,
                                       "order": "fresh-ledger-per-invoke"},
                transactions=warm + measured, warmup_transactions=warm,
                lifecycle="fresh-ledger-first-invoke")


def freeze_failure_sequence(cell, sequence):
    warm, measured = (sequence[k] for k in ("warmup_transactions", "measured_transactions"))
    require(integer(warm) and warm <= 64 and integer(measured, 2)
            and 1 + warm + 2 * measured <= 4096, "invalid E06 failure sequence capacity")
    cell.update(failure_sequence={"warmup": warm, "measure": measured, "recovery": measured,
                                  "order": "failure-recovery-pairs"},
                transactions=warm + 2 * measured, warmup_transactions=warm,
                lifecycle="same-ledger-identical-rejection-recovery-pairs")


def operation_index(cell, index):
    """None denotes minimal recovery; warm-up is still the real operation."""
    if cell.get("success_sequence"):
        return index
    schedule = cell.get("failure_sequence")
    if schedule:
        require(schedule["order"] == "failure-recovery-pairs", "unknown failure sequence order")
        warm = schedule["warmup"]
        return index if index < warm else warm + (index-warm)//2 if (index-warm) % 2 == 0 else None
    if cell["family"] in ("early", "late", "depth", "ipc") and index:
        return None
    return index


def rejected(cell, index):
    return cell["group"] == "failure-cost" and operation_index(cell, index) is not None
