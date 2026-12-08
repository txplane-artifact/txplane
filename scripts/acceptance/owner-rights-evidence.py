#!/usr/bin/env python3
"""K23 artifact preparation and consumer-report validation; does not run a chain.

The case oracles below are tests, not SDK authority defaults. A consuming harness
must register and freeze the specified type rows and provide actual receipts and
execution observations. Hashes/case declarations alone never satisfy verify.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "contract-examples/txplane_owner_rights"
PACKER = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
MEMBERS = ("owner_probe", "recipient_probe")
SCHEMA = "txplane.k23.handoff.v1"
PAYLOAD = 0x23232323


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_pairs)


def file_record(path):
    data = path.read_bytes()
    require(bool(data), f"empty evidence file: {path}")
    return {"path": str(path.resolve()), "sha256": digest(data), "size": len(data)}


def checked_file(record, base):
    require(isinstance(record, dict), "missing evidence file record")
    require(isinstance(record.get("path"), str) and record["path"], "missing evidence path")
    data = (base / record["path"]).read_bytes()
    require(type(record.get("size")) is int and len(data) == record["size"] > 0,
            "evidence size mismatch")
    require(record.get("sha256") == digest(data), "evidence digest mismatch")
    return data


def cases():
    """Each negative is a separate transaction; EPERM is terminal, not caught."""
    result = []
    local = [
        ("local-rights", 0, "rights", "owner:lookup"),
        ("local-second-write", 1, "write", "owner:first_write"),
        ("local-delete", 2, "zero", "owner:delete"),
        ("local-double-delete", 3, "deny", "owner:second_delete"),
        ("local-write-after-delete", 4, "fault", "owner:write_after_delete"),
        ("short-contract-recipient", 9, "deny", "owner:short_contract_recipient"),
        ("bad-recipient-form", 6, "deny", "owner:bad_recipient_form"),
        ("transfer-after-delete", 7, "deny", "owner:transfer_after_delete"),
        ("local-read", 8, "zero", "owner:read"),
        ("short-recipient", 5, "deny", "owner:short_recipient"),
    ]
    cross = [
        ("nonowner-repeated-calls", 0, "rights", "owner:lookup"),
        ("recipient-repeated-callbacks", 1, "rights", "recipient:lookup"),
        ("old-owner-delete", 2, "deny", "owner:old_owner_delete"),
        ("old-owner-write", 3, "fault", "owner:old_owner_write"),
        ("recipient-second-write", 4, "write", "recipient:first_write"),
        ("recipient-delete", 5, "zero", "recipient:delete"),
        ("recipient-double-delete", 6, "deny", "recipient:second_delete"),
        ("old-owner-transfer", 7, "deny", "owner:old_owner_transfer"),
    ]
    for label, type_id, rights in (("ordinary", 7, 3), ("restricted", 8, 1)):
        for function, rows in (("local", local), ("cross", cross)):
            for name, op, outcome, operation in rows:
                if outcome == "write":
                    outcome = "value" if rights == 3 else "fault"
                negative = outcome in ("deny", "fault")
                events = []
                if not negative:
                    events.append(rf"K23 role=owner op=created .* rights={rights} length=4")
                    if function == "cross":
                        events.append("K23 role=recipient op=callback_return rights=" +
                                      str(rights if op == 0 else 0))
                    if outcome == "value":
                        events.append(rf"op=second_write value={PAYLOAD}")
                    if "delete" in name:
                        events.append("op=delete status=0")
                    if name == "local-read":
                        events.append("op=read value=0")
                result.append({
                    "id": f"{label}-{name}", "type_id": type_id,
                    "function": function,
                    "arguments": [type_id, op] if function == "local" else
                                 [type_id, "$recipient_handle", op],
                    "expected": {
                        "transaction": "Rejected" if negative else "Committed",
                        "terminal_status": -1 if outcome == "deny" else -1005 if negative else None,
                        "return_u32": None if negative else rights if outcome == "rights" else
                                      PAYLOAD if outcome == "value" else 0,
                        "failure_operation": operation if negative else None,
                        "failure_stage": "kcall" if outcome == "deny" else
                                         "memory_access" if negative else None,
                        "event_patterns": events,
                    },
                })
    result.append({"id": "undeclared-create", "type_id": 9,
                   "function": "create_request", "arguments": [9, 4],
                   "expected": {"transaction": "Rejected", "terminal_status": -1,
                                "return_u32": None, "failure_operation": "owner:create_request",
                                "failure_stage": "kcall",
                                "event_patterns": []}})
    # A parser rejection must have the SDK's concrete panic code, not a deploy
    # failure or missing type. Raw payload bypasses the runner's argument count check.
    for name, payload in (("short", "07000000"), ("long", "070000000000000000000000")):
        result.append({"id": f"wrong-arguments-{name}", "type_id": 7,
                       "function": "local", "payload_hex": payload,
                       "expected": {"transaction": "Rejected", "terminal_status": None,
                                    "return_u32": None, "failure_operation": "entry:decode",
                                    "failure_code": 0xF00A, "failure_stage": "entry_decode",
                                    "event_patterns": []}})
    return result


def handoff():
    return {"schema": SCHEMA, "module": "owner_probe", "recipient": "recipient_probe",
            "recipient_encoding": "contract_handle",
            "object_types": [
                {"object_type_id": type_id, "owner_access_rights": rights,
                 "object_layout_ref": 9, "delete_policy": 1,
                 "logical_length": 4, "minimum_capacity_length": 4096}
                for type_id, rights in ((7, 3), (8, 1))],
            "cases": cases(), "pending_cases": []}


def run_packer(*args):
    result = subprocess.run(["sh", str(PACKER), *map(str, args)], cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    require(result.returncode == 0, "BPA validation failed: " + result.stdout[-4000:])


def validate_metadata(member, envelope):
    expected = {
        "owner_probe": [(0, "local", 2), (1, "cross", 3), (2, "observe", 2),
                        (3, "create_request", 2)],
        "recipient_probe": [(0, "operate", 2)],
    }[member]
    entries = envelope["entries"]
    require([(e["entry_id"], e["name"], e["parameters"], e["returns"]) for e in entries] ==
            [(i, n, ["u32"] * count, ["u32"]) for i, n, count in expected],
            f"{member}: EntryID/signature mismatch")
    require(envelope.get("creatable_object_types", []) == ([7, 8] if member == "owner_probe" else []),
            f"{member}: CREATE authority mismatch")
    imports = envelope["call_imports"]
    target, entry_id = ("recipient_probe", 0) if member == "owner_probe" else ("owner_probe", 2)
    require(len(imports) == 1 and imports[0]["import_id"] == 0 and
            imports[0]["target_contract"] == f"self::{target}" and
            imports[0]["target_entry_id"] == entry_id and
            imports[0]["parameters"] == ["u32", "u32"] and imports[0]["returns"] == ["u32"],
            f"{member}: callback CallImport mismatch")
    require(all(not e.get("object_slots") for e in entries + imports),
            "lookup-only cross calls must not implicitly delegate object slots")


def validate_lookup_abi(modules):
    module = next((m for m in modules if
                   m["identifiers"][m["module_handles"][m["self_module_handle_idx"]]["name"]] == "object"), None)
    require(module is not None, "missing SDK object ABI; run make runtime-abi")
    names = module["identifiers"]
    types = module["datatype_handles"]
    lookup_index = next((i for i, t in enumerate(types) if names[t["name"]] == "ObjectLookup"), None)
    handle_index = next((i for i, t in enumerate(types) if names[t["name"]] == "ObjectHandle"), None)
    require(lookup_index is not None and handle_index is not None,
            "missing SDK ObjectLookup/ObjectHandle ABI; run make runtime-abi")
    definition = next((e for e in module["enum_defs"] if e["enum_handle"] == lookup_index), None)
    require(definition is not None, "missing SDK ObjectLookup enum definition")
    variants = [(names[v["variant_name"]], [(names[f["name"]], f["signature"]) for f in v["fields"]])
                for v in definition["variants"]]
    require(variants == [("Found", [("view", {"Datatype": handle_index})]),
                         ("Missing", []), ("Failed", [("code", "U32")])],
            "ObjectLookup ABI lost its VIEW/error payload")
    functions = {names[f["name"]]: f for f in module["function_handles"]}
    require("transfer_to_object" not in functions,
            "SDK ABI still exposes unsupported transfer_to_object; run make runtime-abi")
    for name in ("find_by_object_id", "find_by_bound_state_key"):
        require(name in functions and
                module["signatures"][functions[name]["return_"]] == [{"Datatype": lookup_index}],
                "SDK lookup function missing or wrong return ABI")


def prepare(fixture):
    runtime_abi = ROOT / "sdk-and-tools/crates/abi-deps/0x1/package.abi"
    validate_lookup_abi(read_json(runtime_abi))
    plan = read_json(fixture / "handoff.json")
    require(json.dumps(plan, sort_keys=True) == json.dumps(handoff(), sort_keys=True),
            "handoff case oracle or prerequisites changed")
    bpa = fixture / "out/txplane_owner_rights.bpa"
    run_packer("verify", "-i", bpa)
    metadata, artifacts = {}, {}
    for member in MEMBERS:
        path = fixture / "modules" / member / "out/package.abi"
        modules = read_json(path)
        rows = [row for module in modules for row in module.get("metadata", [])
                if bytes(row["key"]) == b"txplane.contract-manifest.v1"]
        require(len(rows) == 1, f"{member}: expected one manifest")
        envelope = json.loads(bytes(rows[0]["value"]), object_pairs_hook=unique_pairs)["manifest"]
        validate_metadata(member, envelope)
        metadata[member] = envelope
        artifacts[member] = {"abi": file_record(path), "elf": file_record(path.with_name(member + ".so"))}
    require(metadata[MEMBERS[0]]["domain_id"] != metadata[MEMBERS[1]]["domain_id"],
            "K23 fixture requires distinct protection domains")
    # Use the production packer rather than a second Python BPA parser. This
    # proves the checked sidecars are exactly the inputs of this BPA, including ELF.
    with tempfile.TemporaryDirectory(prefix="txplane-k23-pack-") as temporary:
        repacked = Path(temporary) / "fixture.bpa"
        run_packer("pack", *[x for m in MEMBERS for x in
                   ("--module", fixture / "modules" / m)], "-o", repacked)
        require(bpa.read_bytes() == repacked.read_bytes(), "BPA differs from verified module artifacts")
    return {"schema": "txplane.k23.prepared.v1", "status": "ARTIFACTS_VALIDATED",
            "chain_execution": "NOT_RUN", "handoff_sha256": digest((fixture / "handoff.json").read_bytes()),
            "bpa": file_record(bpa), "runtime_abi": file_record(runtime_abi),
            "members": artifacts, "handoff": plan}


def verify(prepared, report, base, *, allow_test=False):
    require(isinstance(report, dict), "observation report must be an object")
    require(report.get("schema") == "txplane.k23.observations.v1", "unsupported observation schema")
    require(type(report.get("test_only")) is bool, "test_only must be explicit")
    require(allow_test or not report["test_only"], "test-only observations are not execution evidence")
    require(report.get("producer") == "chain-k23-harness", "missing chain consumer identity")
    require(isinstance(report.get("run_id"), str) and report["run_id"].strip(), "missing run_id")
    require(re.fullmatch(r"[0-9a-f]{40}", report.get("source_commit", "")), "invalid source commit")
    require(report.get("bpa_sha256") == prepared["bpa"]["sha256"], "BPA identity mismatch")
    require(report.get("handoff_sha256") == prepared["handoff_sha256"], "handoff identity mismatch")
    require(report.get("recipient_encoding") == "contract_handle", "recipient ABI mismatch")
    for field in ("kernel", "profile", "execution_log"):
        checked_file(report.get(field), base)
    # Actual frozen directory bytes supplied by the consumer, not SDK config.
    directory = checked_file(report.get("object_type_directory"), base)
    require(len(directory) % 32 == 0, "object type directory row length")
    rows = list(struct.iter_unpack("<8I", directory))
    require(len({r[0] for r in rows}) == len(rows), "duplicate frozen object type")
    for required in prepared["handoff"]["object_types"]:
        row = next((r for r in rows if r[0] == required["object_type_id"]), None)
        require(row is not None, "EVIDENCE_MISSING: required type not frozen")
        for key, index in (("owner_access_rights", 2), ("object_layout_ref", 1), ("delete_policy", 4)):
            require(row[index] == required[key], f"frozen {key} mismatch for type {row[0]}")
        require(row[6] >= required["logical_length"] and
                row[7] >= required["minimum_capacity_length"] and row[7] % 4096 == 0,
                "frozen object capacity cannot hold fixture payload")
    handles = report.get("contract_handles", {})
    # ContractHandle is a zero-based transaction-local index; only MAX is the
    # invalid sentinel. In the normal two-member run the owner has handle 0.
    require(isinstance(handles, dict) and set(handles) == set(MEMBERS) and
            all(type(n) is int and 0 <= n < 0xFFFFFFFF for n in handles.values()) and
            len(set(handles.values())) == 2, "missing/distorted actual contract handles")
    expected_cases = {case["id"]: case for case in prepared["handoff"]["cases"]}
    observed = report.get("cases", [])
    require(isinstance(observed, list) and len(observed) == len(expected_cases), "EVIDENCE_MISSING: case coverage")
    seen, transactions = set(), set()
    for row in observed:
        require(isinstance(row, dict), "invalid case observation")
        case_id = row.get("id")
        require(case_id in expected_cases and case_id not in seen, "duplicate/unplanned case")
        seen.add(case_id)
        case = expected_cases[case_id]
        expected = case["expected"]
        # A referenced observation is emitted by the real consumer. Raw receipt
        # and trace references anchor the normalization; this tool is not a VM.
        receipt = json.loads(checked_file(row.get("observation"), base), object_pairs_hook=unique_pairs)
        require(receipt.get("case_id") == case_id and receipt.get("run_id") == report["run_id"],
                "stale or unrelated observation")
        require(receipt.get("bpa_sha256") == report["bpa_sha256"], "observation BPA mismatch")
        for field in ("kernel", "profile", "object_type_directory"):
            require(receipt.get(field + "_sha256") == report[field]["sha256"],
                    "observation frozen context mismatch")
        for field in ("raw_receipt", "trace"):
            checked_file(receipt.get(field), base)
        tx = receipt.get("transaction_identity")
        require(isinstance(tx, str) and tx and tx not in transactions, "missing/reused transaction identity")
        transactions.add(tx)
        require(receipt.get("deploy") == "Committed" and receipt.get("phase") == "invoke",
                "deploy/loader rejection is not an object permission counterexample")
        require(receipt.get("module") == "owner_probe" and receipt.get("function") == case["function"],
                "wrong invoked entry")
        arguments = [handles["recipient_probe"] if v == "$recipient_handle" else v
                     for v in case.get("arguments", [])]
        require(isinstance(receipt.get("arguments"), list) and
                all(type(n) is int for n in receipt["arguments"]) and receipt["arguments"] == arguments and
                receipt.get("payload_hex") == case.get("payload_hex"), "wrong invoked arguments")
        for key in ("transaction", "terminal_status", "return_u32", "failure_operation",
                    "failure_code", "failure_stage"):
            require(key in receipt and type(receipt[key]) is type(expected.get(key)) and
                    receipt[key] == expected.get(key), f"{case_id}: {key} mismatch")
        events = receipt.get("committed_events")
        require(isinstance(events, list) and all(isinstance(e, str) for e in events), "missing committed events")
        if expected["transaction"] == "Rejected":
            require(receipt.get("state_unchanged") is True, "rejected transaction changed ledger state")
            require(events == [], "rejected transaction published events")
        else:
            require(all(any(re.search(pattern, event) for event in events)
                        for pattern in expected["event_patterns"]), f"{case_id}: result event missing")
            if case_id.endswith("nonowner-repeated-calls"):
                require(sum("role=recipient op=lookup" in e and "kind=NONE" in e for e in events) == 2,
                        "missing repeated nonowner lookups")
                require(sum("role=recipient op=callback_return" in e for e in events) == 2,
                        "missing repeated callbacks")
            if case_id.endswith("recipient-repeated-callbacks"):
                rights = expected["return_u32"]
                require(sum(re.search(rf"role=recipient op=lookup .* rights={rights} length=4", e)
                            is not None for e in events) == 2, "missing repeated recipient lookups")
                require(sum("role=callback op=lookup" in e and "kind=NONE" in e for e in events) == 2,
                        "callback revived ownership or did not execute")
    return {"schema": "txplane.k23.validation.v1", "status": "TEST_REPORT_MATCH" if report["test_only"]
            else "CONSUMER_REPORT_CONSISTENT", "acceptance": "NOT_EVALUATED",
            "run_id": report["run_id"], "validated_cases": len(seen),
            "pending_cases": prepared["handoff"]["pending_cases"],
            "bpa_sha256": report["bpa_sha256"]}


def reference_paths(document, base):
    if isinstance(document, dict):
        if isinstance(document.get("path"), str):
            yield (base / document["path"]).resolve()
        for value in document.values():
            yield from reference_paths(value, base)
    elif isinstance(document, list):
        for value in document:
            yield from reference_paths(value, base)


def safe_output(output, protected):
    require(output.suffix == ".json", "output must be a .json report")
    require(not output.is_symlink(), "output must not be a symlink")
    require(not output.exists() or output.is_file() and output.stat().st_nlink == 1,
            "output must be a regular file without hard links")
    require(output.resolve() not in {p.resolve() for p in protected}, "output would overwrite an input")


def write_report(output, result):
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=output.parent, delete=False) as stream:
        path = Path(stream.name)
        try:
            stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
            stream.close()
            os.replace(path, output)
        finally:
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "verify"))
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    parser.add_argument("--observations", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    fixture = args.fixture.resolve()
    protected = [fixture / "handoff.json", fixture / "out/txplane_owner_rights.bpa",
                 ROOT / "sdk-and-tools/crates/abi-deps/0x1/package.abi"]
    protected += [fixture / "modules" / member / "out" / name
                  for member in MEMBERS for name in ("package.abi", member + ".so",
                                                      member + "_struct_layouts.yaml")]
    try:
        if args.observations:
            protected.append(args.observations)
            # Walk observation references before writing, including raw receipt/trace.
            report = read_json(args.observations)
            protected.extend(reference_paths(report, args.observations.parent))
            for row in report.get("cases", []):
                observation = args.observations.parent / row["observation"]["path"]
                protected.extend(reference_paths(read_json(observation), args.observations.parent))
        safe_output(args.output, protected)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration) as error:
        parser.error(str(error))  # Unsafe or unresolved input: never touch the output.
    try:
        result = prepare(fixture)
        if args.command == "verify":
            require(args.observations is not None, "EVIDENCE_MISSING: --observations required")
            result = verify(result, report, args.observations.parent)
        code = 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration) as error:
        result = {"status": "FAIL", "chain_execution": "NOT_EVALUATED", "reason": str(error)}
        code = 1
    write_report(args.output, result)
    print(f'{args.command}: {result["status"]} ({args.output})')
    return code


if __name__ == "__main__":
    sys.exit(main())
