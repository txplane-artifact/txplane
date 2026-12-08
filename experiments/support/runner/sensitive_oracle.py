#!/usr/bin/env python3
"""Independent business/work-shape checks, NOT timing or Host authentication."""
import argparse
from pathlib import Path

from sensitive_workloads import check_snapshot, security_spec, state_type
from t6_scan import encoded, integer, read, require, sha, write_new
from sensitive_schedule import operation_index, rejected

MASK = (1 << 32) - 1


def exact(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


def compute(n, seed):
    value = seed
    for index in range(n):
        value = (1664525 * value + 1013904223) % (1 << 32)
        if value % 2 == 0:
            value ^= value // (index % 32 + 1)
        else:
            value = ((value * 128) % (1 << 32) + value // (1 << 25)) ^ index
    return value


def memory(pages, mode, seed):
    words = pages * 1024
    indices = range(0, words, 1024) if mode == 4 else range(words)
    # The permuted modes visit each word once, so the independent checksum
    # uses logical order rather than reproducing guest address generation.
    result = sum((i ^ seed) + int(mode in (2, 4)) for i in indices) & MASK
    return result


def depth_result(depth):
    result = 0
    for member in range(1, depth + 1):
        value = member
        for _ in range(256):
            value = (1664525 * value + 1013904223) & MASK
        result = (result + value) & MASK
    return result


def expected_return(cell, tx_index=0):
    family, args = cell["family"], cell["args"]
    if rejected(cell, tx_index):
        return ""
    if operation_index(cell, tx_index) is None or family == "minimal":
        return ""
    if family == "compute":
        value = compute(*args)
    elif family == "memory":
        value = memory(*args)
    elif family in ("create", "late"):
        value = args[0]
    elif family in ("updates", "early"):
        value = (tx_index + 1) * cell["pages"] * 1024
    elif family == "events":
        value = args[0] * args[1]
    elif family == "return":
        length = cell["return_bytes"]
        if length == 0:
            return ""
        words = length // 4
        return b"".join(((args[0] + index) & MASK).to_bytes(4, "little")
                        for index in range(words)).hex()
    elif family == "depth":
        value = depth_result(cell["depth"])
    else:
        raise ValueError("unknown business result")
    return (value & MASK).to_bytes(4, "little").hex()


def event_payloads(cell, index):
    if cell["group"] == "failure-cost" or operation_index(cell, index) is None:
        return []
    if cell["family"] == "events":
        count, length = cell["args"]
        return [bytes((event + offset) % 256 for offset in range(length)).hex() for event in range(count)]
    if cell["family"] == "late":
        return [b"late-write-candidate".hex()]
    return []


def object_digest(value, length):
    return sha(value.to_bytes(4, "little") * (length // 4))


def verify_objects(cell, txs, type_id):
    family = cell["family"]
    initial = txs[0]["objects_before"]
    if family in ("updates", "early"):
        require(len(initial) == 1, "one imported object required")
        obj = initial[0]
        require(integer(obj.get("id"), 1), "missing real object identity")
        exact(obj, {"id": obj["id"], "version": 0, "owner": {"kind": "Account", "id": 42},
                    "type_id": type_id, "length": cell["pages"] * 4096,
                    "data_sha256": object_digest(0, cell["pages"] * 4096)}, "wrong frozen genesis")
    else:
        exact(initial, [], "unexpected business objects; fee objects are reported separately")
    prior = initial
    for index, tx in enumerate(txs):
        exact(tx["objects_before"], prior, "reset genesis/stale version/recreated object between transactions")
        after = prior
        if family == "updates" or (family == "early" and operation_index(cell, index) is not None
                                   and cell["variant"] == "control"):
            before = prior[0]
            after = [{**before, "version": before["version"] + 1,
                      "data_sha256": object_digest(index + 1, before["length"])}]
            exact(tx["imported_versions"], [{"id": before["id"], "version": before["version"], "access": "RW"}],
                  "driver did not import the latest RW version")
        elif family == "early" and operation_index(cell, index) is not None:
            exact(tx["imported_versions"], [{"id": prior[0]["id"], "version": 0, "access": "RW"}], "early input changed")
        else:
            exact(tx["imported_versions"], [], "unexpected imported objects")
        if index == 0 and (family == "create" or family == "late" and cell["variant"] == "control"):
            actual = tx["objects_after"]
            count = cell["args"][0]
            require(len(actual) == count and len({o["id"] for o in actual}) == count
                    and all(integer(o["id"], 1) for o in actual), "missing/duplicate created objects")
            size = 4096 // count if family == "create" else 4096
            # SDK transfer_to_account now emits canonical AddressV1, whereas
            # the imported genesis object still has an Account owner. Do not
            # erase that distinction by relabeling actual ledger readback.
            owner = {"kind": "Address", "hex": (bytes([42]) + bytes(31)).hex()} if family == "create" else tx["executing_owner"]
            require(family == "create" or owner["kind"] == "Contract" and integer(owner["id"], 1), "unknown owner mapping")
            after = [{"id": o["id"], "version": 0, "owner": owner, "type_id": type_id, "length": size,
                      "data_sha256": sha(bytes([0 if family == "create" else 0x5a]) * size)} for o in actual]
        exact(tx["objects_after"], after, "business state/owner/version/effects mismatch")
        expected_changed = [o["id"] for o in after] if after != prior else []
        exact(tx["changed_business_objects"], expected_changed, "unexpected committed business effects")
        prior = after


def verify_sequence(cell, rows, leaf_ranges=None, *, type_id):
    require(len(rows) == cell["transactions"], "missing primary/update/recovery transactions")
    process, ledger, factory, config = (rows[0].get(k) for k in ("process_id", "ledger_id", "factory_id", "active_config_hash"))
    require(all(isinstance(v, str) and v for v in (process, ledger, factory, config)), "missing sequence identities")
    previous_tx = -1
    for index, row in enumerate(rows):
        recovery = operation_index(cell, index) is None
        fail = rejected(cell, index)
        exact([row.get(k) for k in ("process_id", "ledger_id", "factory_id", "active_config_hash")],
              [process, ledger, factory, config], "recovery/update reset process/ledger/config")
        require(integer(row.get("transaction_id")) and row["transaction_id"] > previous_tx, "non-increasing transaction identity")
        previous_tx = row["transaction_id"]
        exact(row.get("backend"), "TxPlaneRv32", "not real RV32")
        exact(row.get("execution_path"), "production-deploy", "not a production deployment")
        exact(row.get("fallback_count"), 0, "fallback is not admitted")
        require(integer(row.get("native_instructions"), 1) and integer(row.get("gas_consumed")), "missing native execution/Gas")
        exact(row.get("resource_limit"), 5_000_000 if recovery else cell["resource_limit"], "budget changed after observing results")
        require(row["gas_consumed"] <= row["resource_limit"], "Gas exceeds budget")
        exact(row.get("target"), "bench::minimal" if recovery else f'{cell["module"]}::{cell["function"]}', "wrong sequence entry")
        exact(row.get("payload_hex"), "" if recovery else cell["payload_hex"], "wrong sequence arguments")
        exact(row.get("status"), "Rejected" if fail else "Committed", "wrong outcome classification")
        exact(row.get("returned_hex"), expected_return(cell, index), "work optimized out/wrong result")
        exact(row.get("events"), [{"type": 1, "topics_hex": "", "payload_hex": payload} for payload in event_payloads(cell, index)],
              "committed events are missing/extra; rejected candidate events are not committed")
        exact(row.get("security"), None if not cell["security"] else {
            **security_spec(cell["security"]), "dispatch": "kernel-typed",
            "decision": "DENY" if fail else "ALLOW", "error_code": 77 if fail else 0}, "wrong hook/config/decision")
        if fail:
            if cell["family"] == "depth":
                exact(row.get("failure_kind"), "OutOfGas", "not an OOG failure")
                exact(row["gas_consumed"], row["resource_limit"], "OOG did not exhaust the fixed budget")
                exact(row.get("failure_member"), f'depth{cell["depth"] - 1}', "OOG occurred before target leaf")
                region = (leaf_ranges or {}).get(row["failure_member"])
                require(region and integer(row.get("failure_pc_rva")) and
                        region["rva"] <= row["failure_pc_rva"] < region["rva"] + region["size"],
                        "OOG PC not inside the frozen ELF leaf burn")
            else:
                exact(row.get("failure_code"), 77, "unexpected deny code")
            if cell["family"] == "early":
                exact(row.get("user_entry_started"), False, "not an early entry rejection")
            if cell["family"] == "late":
                exact(row.get("candidate"), {"created_objects": cell["args"][0], "written_bytes": cell["args"][0] * 4096,
                      "event_payloads": [b"late-write-candidate".hex()]}, "late rejection did not finish writes/effects")
        elif row.get("failure_kind") is not None or row.get("failure_code") is not None:
            raise ValueError("normal transaction carries failure material")
        if cell["family"] == "depth" and not recovery:
            exact(row.get("frame_members"), [f"depth{i}" for i in range(cell["depth"])], "wrong call depth/path")
            exact(row.get("prefix_iterations_per_frame"), [256] * cell["depth"], "incomplete prefix work")
        if cell["family"] == "memory":
            pages, mode, _ = cell["args"]
            exact(row.get("memory_work"), {"initialization_stores": pages * 1024,
                  "target_reads": pages if mode == 4 else pages * 1024,
                  "target_stores": (pages if mode == 4 else pages * 1024) if mode >= 2 else 0,
                  "touched_pages": list(range(pages))}, "checksum alone does not prove same-value stores/page work")
    verify_objects(cell, rows, type_id)


def verify(selected, manifest, report, allow_test=False):
    require(report.get("schema") == "txplane.sensitive.observations.v1", "wrong observation schema")
    require(report.get("test_only") is False or allow_test and report.get("test_only") is True, "synthetic observations not admitted")
    exact(report.get("plan_sha256"), sha(encoded(selected)), "wrong workload plan")
    exact(report.get("bpa_sha256"), manifest["files"]["artifacts/sensitive.bpa"]["sha256"], "wrong BPA")
    exact(report.get("kernel_sha256"), manifest["files"]["kernel.elf"]["sha256"], "wrong Kernel")
    sequences = report["sequences"]
    require(len(sequences) == len(selected["cells"]) and len({s["cell_id"] for s in sequences}) == len(sequences), "missing/duplicate cells")
    lookup = {s["cell_id"]: s for s in sequences}
    for cell in selected["cells"]:
        sequence = lookup[cell["id"]]
        exact(sequence["entry_id"], manifest["entries"][cell["id"]]["entry_id"], "wrong derived EntryID")
        exact(sequence.get("security_txar_sha256"), None if not cell["security"] else
              manifest["files"][f'security/{cell["security"]}.txar']["sha256"], "wrong security artifact")
        type_id = None
        if cell["family"] in ("updates", "early", "create", "late"):
            if "bpa_sha256" in sequence:
                exact(sequence["bpa_sha256"], report["bpa_sha256"], "sequence BPA differs from report")
            type_id = state_type({**sequence, "bpa_sha256": report["bpa_sha256"]})
        verify_sequence(cell, sequence["transactions"], manifest["leaf_ranges"], type_id=type_id)
    return {"schema": "txplane.sensitive.oracle.v1", "status": "TEST_OBSERVATIONS_MATCH" if report["test_only"] else "BUSINESS_OBSERVATIONS_CONSISTENT",
            "checked_cells": len(sequences), "performance_verdict": "NOT_EVALUATED", "science_pass": False,
            "source_authentication": "NOT_ATTESTED", "timing_subspans": "NOT_COLLECTED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-test", action="store_true")
    args = parser.parse_args()
    try:
        require(not args.output.resolve().is_relative_to(args.handoff.resolve()) and args.output.resolve() != args.observations.resolve(), "report must not overwrite inputs")
        manifest = check_snapshot(args.handoff)
        report = read(args.observations)
        exact(report.get("manifest_sha256"), sha((args.handoff / "manifest.json").read_bytes()), "wrong artifact manifest")
        result = verify(read(args.handoff / "plan.json"), manifest, report, args.allow_test)
        write_new(args.output, result)
        print(result["status"] + "; performance NOT_EVALUATED")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"sensitive oracle error: {error}\n")


if __name__ == "__main__":
    main()
