"""Independent checks on the Stable V1 typed-projection acceptance records.

The Rust producer first reconciles real VM writes, Grant authority and ledger
state. These records summarize that checked evidence, not a source of authority
for the guest. Neither a green case label nor an exit code supplies missing facts.
"""


def verify_type_evidence(records):
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(len(records) == 2, "expected matching and mismatching type evidence")
    required = {"schema_version", "suite_id", "transaction_id", "matching_type", "frame_id",
                "expected_types", "rows", "committed", "failure_code", "failure_frame",
                "call_enter_reconciled", "target_published", "object_state_unchanged",
                "event_count", "object_effect_count", "host_abort", "host_commit"}
    by_match = {}
    for record in records:
        require(required <= record.keys(), "incomplete typed evidence")
        require(record["schema_version"] == 1 and record["suite_id"] == 7, "wrong typed evidence version")
        matched = record["matching_type"]
        require(type(matched) is bool and matched not in by_match, "duplicate/invalid type control")
        by_match[matched] = record
        require(record["frame_id"] == 2 and record["call_enter_reconciled"] is True, "missing A2 authority reconciliation")
        rows, expected = record["rows"], record["expected_types"]
        require(len(rows) == len(expected) == 2, "typed count changed")
        require([row["index"] for row in rows] == [0, 1], "typed slot order changed")
        require([row["rights"] for row in rows] == [3, 1], "typed rights changed")
        require(len({row["object_id"] for row in rows}) == 2, "duplicate candidate object")
        require(all(type(row["actual_type"]) is int and row["actual_type"] > 0 for row in rows), "missing actual type")
        mismatches = [i for i, row in enumerate(rows) if row["actual_type"] != expected[i]]
        require(mismatches == ([] if matched else [1]), "rejection is not isolated to settlement type")
        require(record["committed"] is matched and record["target_published"] is matched, "publication/commit differs from type decision")
        require(record["host_commit"] is matched and record["host_abort"] is (not matched), "invalid terminal host evidence")
        if matched:
            require(record["failure_code"] is None and record["failure_frame"] is None, "matching control failed")
        else:
            require(record["failure_code"] == 80 and record["failure_frame"] == 2, "expected type mismatch, not unavailable facts or another denial")
            require(record["object_state_unchanged"] is True and record["event_count"] == 0
                    and record["object_effect_count"] == 0, "partial effects survived denial")
    require(set(by_match) == {True, False}, "missing type control")
    require(by_match[True]["transaction_id"] != by_match[False]["transaction_id"], "duplicate transaction")
    # Frame-local GrantIDs may differ across independent transactions. Their
    # exact lineage is reconciled against each transaction's real V1 records;
    # compare stable shape/type facts here, not incidental allocation numbers.
    stable = lambda record: [{key: row[key] for key in ("index", "object_id", "actual_type", "rights", "source_kind")}
                             for row in record["rows"]]
    require(stable(by_match[True]) == stable(by_match[False]), "controls differ in candidate shape/type")
    return records


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path
    import sys

    parser = argparse.ArgumentParser(description="Recheck embedded Stable V1 N05c evidence; does not rerun the VM")
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if report.get("abi_suite_id") != 7 or report.get("candidate") is not True:
            raise ValueError("not a Stable V1 candidate report")
        verify_type_evidence(report["typed_projection_evidence"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"T9_TYPE_EVIDENCE_FAIL: {error}", file=sys.stderr)
        sys.exit(1)
    print(f"T9_TYPE_EVIDENCE_PASS report={args.report.resolve()} controls=2")
