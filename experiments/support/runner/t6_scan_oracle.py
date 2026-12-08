#!/usr/bin/env python3
"""Independent T6 v1 consumer-report checks, not a chain execution adapter."""
import argparse
from pathlib import Path

from measurement import scan_input_type
from t6_scan import check_snapshot, encoded, integer, read, require, sha, validate_selection, write_new


def verify(selected_plan, artifacts, manifest_digest, report, *, allow_test=False, full_plan=None):
    require(report.get("schema") == "txplane.t6-scan.measurements.v1", "wrong report schema")
    require(type(report.get("test_only")) is bool, "test_only must be explicit")
    require(not report["test_only"] or allow_test, "synthetic test report is not measurement evidence")
    require(isinstance(report.get("run_id"), str) and report["run_id"], "missing producer run ID")
    require(report.get("plan_sha256") == sha(encoded(selected_plan)), "wrong plan identity")
    if full_plan is not None:
        validate_selection(full_plan, selected_plan)
    require(sha(encoded(full_plan if full_plan is not None else selected_plan)) == artifacts["plan_sha256"],
            "wrong build plan identity")
    require(report.get("artifact_manifest_sha256") == manifest_digest, "wrong artifact manifest identity")
    require(report.get("abi_suite_id") == 7, "wrong Suite")
    sampling = selected_plan["sampling"]
    expected = {(cell["id"], seed, repetition): cell
                for cell in selected_plan["cells"] for seed in sampling["seeds"]
                for repetition in range(sampling["independent_repetitions"])}
    sequences = report.get("sequences")
    require(isinstance(sequences, list) and len(sequences) == len(expected), "missing/extra sequences")
    require([{k: row.get(k) for k in ("cell_id", "seed", "repetition")} for row in sequences]
            == selected_plan["schedule"], "sequence order differs from frozen interleaved schedule")
    seen, processes, receipts = set(), set(), set()
    roles = (["deploy"] + ["warmup"] * sampling["warmup_transactions"] +
             ["measure"] * sampling["measured_transactions"])
    for sequence in sequences:
        require(type(sequence.get("seed")) is int and integer(sequence.get("repetition")), "invalid sample identity")
        key = (sequence.get("cell_id"), sequence["seed"], sequence["repetition"])
        require(key in expected and key not in seen, "duplicate/unknown parameter cell")
        seen.add(key)
        cell = expected[key]
        process = sequence.get("process_instance_id")
        require(isinstance(process, str) and process and process not in processes, "independent sequence process reused")
        processes.add(process)
        require(sequence.get("backend") == "TxPlaneRv32" and
                type(sequence.get("fallback_count")) is int and sequence["fallback_count"] == 0,
                "wrong backend or fallback")
        require(sequence.get("kernel_sha256") == artifacts["files"]["kernel.elf"]["sha256"] and
                sequence.get("bpa_sha256") == artifacts["files"][f'artifacts/{cell["artifact"]}.bpa']["sha256"], "wrong execution artifact")
        require(set(sequence.get("capabilities", [])) >= set(selected_plan["workload"]["required_driver_capabilities"]), "missing driver capabilities")
        input_type = scan_input_type(sequence, cell)
        for field in ("object_before", "object_after"):
            value = sequence.get(field, {})
            require(type(value.get("version")) is int and value["version"] == 0 and
                    value.get("object_type_id") == input_type and value.get("sha256") == cell["object_sha256"] and
                    integer(value.get("object_id")) and integer(value.get("owner_account")), "wrong initial/final object state")
        require(sequence["object_before"] == sequence["object_after"], "read-only object identity/owner changed")
        transactions = sequence.get("transactions")
        require(isinstance(transactions, list) and [t.get("role") for t in transactions] == roles,
                "wrong deploy/warmup/measure roles or transaction count")
        start, end = sequence.get("measure_start_ns"), sequence.get("measure_end_ns")
        require(integer(start) and integer(end) and start < end, "invalid sequence timing window")
        previous_end = 0
        for tx in transactions:
            tx_start, tx_end = tx.get("service_start_ns"), tx.get("service_end_ns")
            require(integer(tx_start) and integer(tx_end) and previous_end <= tx_start < tx_end,
                    "overlapping/non-monotonic service windows")
            previous_end = tx_end
            if tx["role"] == "measure":
                require(start <= tx_start < tx_end <= end, "measured transaction outside sequence window")
            else:
                require(tx_end <= start, "deployment/warmup overlaps measurement window")
            receipt = tx.get("receipt", {})
            tx_id = receipt.get("transaction_id")
            require(integer(tx_id) and (process, tx_id) not in receipts, "duplicate/invalid receipt")
            receipts.add((process, tx_id))
            require(receipt.get("status") == "Committed", "unexpected rejection; normal sample is invalid")
            if tx["role"] == "deploy":
                require(receipt.get("instruction_verification") == "passed", "deployment not verified")
                continue
            require(tx.get("module") == cell["module"] and tx.get("function") == cell["function"] and
                    tx.get("payload_hex") == cell["payload_hex"], "wrong entry/arguments")
            require(receipt.get("returned_hex") == "07000000", "independent scan sum mismatch")
            require(integer(receipt.get("native_instructions"), 1), "missing real guest execution")
            for field in ("gas_consumed", "kcalls", "hcalls", "cross_domain_calls", "object_effect_count",
                          "package_member_count", "dependency_count"):
                require(integer(receipt.get(field)), f"invalid receipt {field}")
            require(receipt["cross_domain_calls"] == (cell["calls"] if cell["cross_domain_calls"] == "calls" else 0), "wrong cross-domain work")
            require(receipt.get("loaded_members") == cell["loaded_members"] and
                    all(type(member) is int for member in receipt["loaded_members"]) and
                    receipt["package_member_count"] == cell["member_count"] and
                    receipt["dependency_count"] == cell["dependency_count"], "wrong member load closure")
            require(receipt["object_effect_count"] == 0, "read-only workload wrote objects")
    return {"schema": "txplane.t6-scan.validation.v1",
            "status": "TEST_REPORT_MATCH" if report["test_only"] else "CONSUMER_REPORT_CONSISTENT",
            "run_id": report["run_id"], "report_sha256": sha(encoded(report)),
            "validated_sequences": len(seen),
            "measured_transactions": len(seen) * sampling["measured_transactions"],
            "performance_verdict": "NOT_EVALUATED", "science_pass": False,
            "limitations": ["report consistency is not Host authenticity",
                            "standalone report validation does not admit build provenance or statistics",
                            "use the recorded-build experiment adapter for performance admission"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--allow-test", action="store_true", help="unit fixtures only; never a perf result")
    args = parser.parse_args()
    try:
        require(not args.output.resolve().is_relative_to(args.handoff.resolve()),
                "output must be outside the frozen handoff directory")
        manifest = check_snapshot(args.handoff)
        result = verify(read(args.handoff / "plan.json"), manifest,
                        sha((args.handoff / "manifest.json").read_bytes()), read(args.report),
                        allow_test=args.allow_test)
        write_new(args.output, result)
        print(f'{result["status"]}; performance verdict NOT_EVALUATED')
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"T6 oracle error: {error}\n")


if __name__ == "__main__":
    main()
