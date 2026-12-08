"""Fail-closed oracle for the six E06 matching baselines.

The oracle compares recorded facts, never elapsed-time guesses. HOST-PATH is
deliberately operation/partial and therefore does not enter transaction/full
equivalence or Gas/ledger claims.
"""
from t6_scan import encoded, integer, require, sha

BASELINES = (
    "B-DIRECT-COPY", "B-IPC-COPY", "B-SAME-DOMAIN",
    "B-SEPARATE-DOMAIN", "B-HOST-PATH", "B-COLD",
)
FULL = {"B-DIRECT-COPY", "B-IPC-COPY", "B-COLD"}
PARTIAL = {"B-SAME-DOMAIN", "B-SEPARATE-DOMAIN", "B-HOST-PATH"}
TERMINALS = {"Committed", "Rejected", "OutOfGas", "RolledBack", "Retried"}


def _receipt(row):
    receipt = row.get("receipt")
    require(isinstance(receipt, dict), "missing baseline receipt")
    for key in ("status", "raw_status", "returned_hex", "events", "failure",
                "changed_objects", "created_objects", "deleted_objects",
                "gas_consumed", "canonical_receipt_hex", "trace"):
        require(key in receipt, f"receipt missing {key}")
    require(receipt["status"] in ("Committed", "Rejected")
            and isinstance(receipt["raw_status"], str), "invalid receipt status")
    require(receipt["raw_status"].split("(", 1)[0] in TERMINALS
            or receipt["raw_status"].startswith("Rejected"), "unknown terminal status")
    require(integer(receipt["gas_consumed"]) and receipt["gas_consumed"] >= 0,
            "invalid actual Gas")
    return receipt


def canonical(row, *, include_gas=True):
    """Return the semantic tuple used by paired evidence."""
    receipt = _receipt(row)
    value = {
        "input": row.get("payload_hex"),
        "module": row.get("module"),
        "function": row.get("function"),
        "pre_state": row.get("objects_before", row.get("state_before")),
        "post_state": row.get("objects_after", row.get("state_after")),
        "status": receipt["status"],
        "raw_status": receipt["raw_status"],
        "returned_hex": receipt["returned_hex"],
        "failure": receipt["failure"],
        "events": receipt["events"],
        "changed_objects": receipt["changed_objects"],
        "created_objects": receipt["created_objects"],
        "deleted_objects": receipt["deleted_objects"],
        "effect_digest": row.get("effect_digest", sha(encoded({
            "changed": receipt["changed_objects"],
            "created": receipt["created_objects"],
            "deleted": receipt["deleted_objects"],
        }))),
        "event_digest": row.get("event_digest", sha(encoded(receipt["events"]))),
        "receipt_digest": sha(bytes.fromhex(receipt["canonical_receipt_hex"])),
        "reset_digest": row.get("reset_digest"),
    }
    if include_gas:
        value["gas_policy"] = row.get("gas_policy")
        value["gas_consumed"] = receipt["gas_consumed"]
    return value


def validate_pair(left, right, baseline, *, host_path=False):
    require(baseline in BASELINES, "unknown E06 baseline")
    require(left.get("input_digest") == right.get("input_digest"), "baseline input differs")
    require(left.get("pre_state_digest") == right.get("pre_state_digest"), "baseline pre-state differs")
    if host_path or baseline == "B-HOST-PATH":
        require(baseline == "B-HOST-PATH", "HOST-PATH must be named explicitly")
        require(left.get("operation") == right.get("operation"), "HOST-PATH operation differs")
        require(left.get("output_digest") == right.get("output_digest"), "HOST-PATH output differs")
        return {"baseline": baseline, "equivalence_scope": "operation",
                "semantic_equivalence": "partial", "gas_checked": False,
                "atomicity_checked": False, "claim_eligible": False}
    lrows, rrows = left.get("transactions"), right.get("transactions")
    require(isinstance(lrows, list) and lrows and isinstance(rrows, list)
            and len(lrows) == len(rrows), "baseline transaction cardinality differs")
    results = []
    for lrow, rrow in zip(lrows, rrows):
        lc, rc = canonical(lrow), canonical(rrow)
        # Input, outcome, effect, event, failure and reset are always semantic.
        for key in ("input", "module", "function", "pre_state", "post_state", "status",
                    "raw_status", "returned_hex", "failure", "events", "changed_objects",
                    "created_objects", "deleted_objects", "effect_digest", "event_digest",
                    "reset_digest"):
            require(encoded(lc[key]) == encoded(rc[key]), f"baseline {key} differs")
        require(lc["gas_policy"] == rc["gas_policy"], "Gas policy differs")
        # Actual Gas is retained, not normalized. Equal Gas is a result, not an
        # assumption; callers can use this flag for an explicit admission rule.
        results.append({"status": lc["raw_status"], "gas_equal": lc["gas_consumed"] == rc["gas_consumed"],
                        "gas_left": lc["gas_consumed"], "gas_right": rc["gas_consumed"]})
    return {"baseline": baseline, "equivalence_scope": "transaction",
            "semantic_equivalence": "full", "gas_checked": True,
            "actual_gas_equal": all(r["gas_equal"] for r in results),
            "atomicity_checked": True, "claim_eligible": True, "transactions": results}


def validate_matrix(cases):
    """Require every B-* entry to be present; incomplete runs stay conditional."""
    require(isinstance(cases, dict), "baseline matrix must be an object")
    missing = [name for name in BASELINES if name not in cases]
    require(not missing, "missing E06 baselines: " + ", ".join(missing))
    rows = []
    for name in BASELINES:
        value = cases[name]
        require(isinstance(value, dict), f"invalid {name} evidence")
        if name == "B-HOST-PATH":
            rows.append(validate_pair(value["left"], value["right"], name, host_path=True))
        else:
            rows.append(validate_pair(value["left"], value["right"], name))
    return {"schema": "txplane.e06-baseline-matrix.v1", "status": "OBSERVED_NOT_ADMITTED",
            "baselines": rows, "science_pass": False,
            "limits": ["failure/OOG/retry rows are required in the transaction list",
                       "HOST-PATH is operation/partial and never a transaction baseline"]}
