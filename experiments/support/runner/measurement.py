"""Shared Host measurement envelope; guest wire and receipt ABI are unchanged."""
from t6_scan import SLOT, VARIANTS, encoded, integer, require
from execution_protocol import SCHEMA, require_defined_writer_binding, validate_common


def scan_input_type(value, request=None):
    local = SLOT["object_type_id"]
    deployed = 0x80000000  # All W-T6-SCAN fresh-ledger fixtures register local 1 first.
    require_defined_writer_binding(value, "input_type_binding")
    variant = VARIANTS.get(value["cell_id"].rsplit("-c", 1)[0])
    require(variant is not None, "unknown T6 type-binding variant")
    artifact, module = variant[:2]
    require(all(tx.get("module") == module for tx in value["transactions"][1:]), "T6 input member differs from cell")
    require(request is None or request.get("module") == module, "T6 input member differs from request")
    # Both packages place the sole defining member first. The grouped package
    # also publishes local type 7 immediately after the scan input.
    expected = {"defining_member": "entryprobe" if artifact == "separate" else "group_callee",
                "defining_artifact": 100, "deployed_type_id": deployed, "local_type_id": local,
                "create_set": [deployed] if artifact == "separate" else [deployed, deployed + 1]}
    require(encoded(value["input_type_binding"]) == encoded(expected), "T6 published input type binding differs")
    return deployed


def validate_sequence(value, *, roles, driver_sha256, entry_id, resource_limit=5_000_000, request=None):
    diagnostic = request.get("diagnostic", False) if request else False
    require(type(diagnostic) is bool, "invalid T6 diagnostic flag")
    observed = value.get("diagnostic", False)
    require(type(observed) is bool and observed == diagnostic, "T6 diagnostic mode differs from request")
    validate_common(value, request=request, diagnostic=diagnostic)
    require(value.get("schema") == SCHEMA and value.get("test_only") is False, "not a real measurement envelope")
    require(value.get("terminal_status") == "completed", "sequence incomplete or rejected")
    require(value.get("driver_sha256") == driver_sha256, "executed driver differs from frozen build")
    require(type(value.get("entry_id")) is int and value["entry_id"] == entry_id and
            type(value.get("resource_limit")) is int and value["resource_limit"] == resource_limit, "entry/budget mismatch")
    process = value.get("process_instance_id")
    require(isinstance(process, str) and process and value.get("ledger_instance_id") == f"{process}:ledger"
            and value.get("factory_instance_id") == f"{process}:factory", "missing process/ledger/factory identity")
    require(value.get("clock") == "process-relative std::time::Instant nanoseconds", "unknown timing clock")
    transactions = value.get("transactions")
    require(isinstance(transactions, list) and [t.get("role") for t in transactions] == roles, "missing/extra transaction roles")
    previous = 0
    for tx in transactions:
        receipt = tx.get("receipt", {})
        require("observation_error" not in receipt, "producer could not decode execution observations")
        transaction_id = receipt.get("transaction_id")
        require(integer(transaction_id, previous + 1), "transaction IDs did not advance")
        previous = transaction_id
        require(receipt.get("status") == "Committed", "unexpected business rejection")
        require(isinstance(receipt.get("trace"), list) and receipt.get("canonical_receipt_hex"), "missing original receipt")
        try:
            require(len(bytes.fromhex(receipt["canonical_receipt_hex"])) > 0, "empty original receipt")
        except (ValueError, TypeError):
            raise ValueError("invalid original receipt encoding") from None
        if tx["role"] != "deploy":
            require(integer(receipt.get("gas_consumed")) and receipt["gas_consumed"] <= resource_limit, "gas exceeds budget")
            expected_phase = "first-invoke" if transaction_id == 2 else "materials-reused-new-session"
            require(tx.get("lifecycle_phase") == expected_phase, "first/steady lifecycle mislabeled")
    state = value.get("measurement_start_state", {})
    require(state.get("object") == value.get("object_before") and integer(state.get("gas_version")),
            "missing/mismatched post-warmup starting state")
    input_type = scan_input_type(value, request)
    require(value["object_before"].get("owner_account") == 42
            and type(value["object_before"].get("object_type_id")) is int
            and value["object_before"]["object_type_id"] == input_type, "wrong declared genesis")
    require(isinstance(value.get("unavailable_metrics"), dict), "unavailable fields need reasons")


def sequence_metrics(sequence):
    """No subprocess time, deployment, warmup, or readback in the TPS numerator."""
    measured = [tx for tx in sequence["transactions"] if tx["role"] == "measure"]
    duration = sequence["measure_end_ns"] - sequence["measure_start_ns"]
    require(duration > 0, "invalid measurement window")
    committed = sum(tx["receipt"]["status"] == "Committed" for tx in measured)
    rejected = sum(tx["receipt"]["status"] == "Rejected" for tx in measured)
    latencies = [tx["service_end_ns"] - tx["service_start_ns"] for tx in measured]
    require(all(v > 0 for v in latencies), "invalid service latency")
    return {"service_ns": sum(latencies) / len(latencies) if latencies else None,
            "success_tps": committed * 1e9 / duration, "rejected_tps": rejected * 1e9 / duration,
            "sequence_ns": duration, "committed": committed, "rejected": rejected,
            "transactions": len(measured), "latencies_ns": latencies}
