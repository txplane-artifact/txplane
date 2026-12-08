#!/usr/bin/env python3
"""Verify the fixed member artifacts and embedded contract manifest metadata."""

import json
import pathlib
import re
import sys

KEY = b"txplane.contract-manifest.v1"
EXPECTED = {
    "root_a": {
        "root_service_round_trip",
        "call_worker_ro",
        "call_worker_rw",
        "callback_read",
        "object_lifecycle",
        "object_lifecycle_delete",
        "write_owned",
    },
    "worker_b": {
        "borrow_ro",
        "borrow_rw",
        "receive_lookup_delete",
        "panic_after_round_trip",
        "cross_slot_jalr_after_round_trip",
        "privileged_hcall_after_round_trip",
        "receive_linear_delete",
    },
}
EXPECTED_MEMBER = {
    "root_a": {
        "member_index": 0,
        "domain_id": 1,
        "dependencies": ["worker_b"],
        "creatable_object_types": [0xF007],
    },
    "worker_b": {
        "member_index": 0,
        "domain_id": 2,
        "dependencies": [],
        "creatable_object_types": [],
        "object_type_imports": [
            {"local_type_id": 61447, "defining_contract": "self::root_a", "defining_type_id": 61447}
        ],
    },
}
def public_entries(module):
    names = set()
    for definition in module["function_defs"]:
        if definition["visibility"] != "Public" or not definition["is_entry"]:
            continue
        handle = module["function_handles"][definition["function"]]
        names.add(module["identifiers"][handle["name"]])
    return names


def metadata_payload(module):
    for item in module["metadata"]:
        if bytes(item["key"]) == KEY:
            return json.loads(bytes(item["value"]))
    raise ValueError(f"missing metadata key {KEY.decode()}")


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    bpa = root / "out" / "txplane_foundation_acceptance.bpa"
    policy_path = root / "deployment-profile-fixture.toml"
    required = [bpa, policy_path]
    all_policy_ids = set()
    all_sources = set()
    domain_bound_keys = set()
    for member, entries in EXPECTED.items():
        out = root / "modules" / member / "out"
        required.extend(
            [out / f"{member}.so", out / "package.abi", out / f"{member}_struct_layouts.yaml"]
        )
        modules = json.loads((out / "package.abi").read_text(encoding="utf-8"))
        if len(modules) != 1:
            raise ValueError(f"{member}: package.abi must contain one module")
        if public_entries(modules[0]) != entries:
            raise ValueError(f"{member}: public entry set mismatch")
        payload = metadata_payload(modules[0])
        manifest = payload["manifest"]
        if payload["schema"] != 1 or payload["package"] != member:
            raise ValueError(f"{member}: invalid metadata envelope")
        expected_member = EXPECTED_MEMBER[member]
        if manifest["member_index"] != expected_member["member_index"] or manifest["member"] != member:
            raise ValueError(f"{member}: invalid member identity/order")
        for field, expected in expected_member.items():
            if manifest[field] != expected:
                raise ValueError(f"{member}: {field}={manifest[field]!r}, expected {expected!r}")
        for field in ("heap_size", "stack_size", "instruction_budget"):
            if not isinstance(manifest[field], int) or manifest[field] <= 0:
                raise ValueError(f"{member}: {field} must be positive")
        declared = {entry["name"] for entry in manifest["entries"]}
        if declared != entries:
            raise ValueError(f"{member}: metadata entry set mismatch")
        ids = sorted(entry["entry_id"] for entry in manifest["entries"])
        if ids != list(range(len(entries))):
            raise ValueError(f"{member}: entry IDs are not dense from zero")
        for entry in manifest["entries"]:
            if entry["rva_symbol"] != "__txplane_domain_entry":
                raise ValueError(f"{member}: invalid RVA symbol for {entry['name']}")
            for slot in entry.get("object_slots", []):
                all_policy_ids.add(slot["policy_id"])
                all_sources.add(slot["source"])
                if slot["layout_ref"] <= 0:
                    raise ValueError(f"{member}: object slot has invalid layout_ref")
                if slot["source"] == "domain_bound":
                    domain_bound_keys.add(slot["bound_state_key"])

    expected_policy_ids = {1, 2, 3, 0xFFFF_FFFF}
    if all_policy_ids != expected_policy_ids:
        raise ValueError(
            f"object policies {sorted(all_policy_ids)!r}, "
            "expected [1, 2, 3, 4294967295]"
        )
    if all_sources != {"sender_provided", "domain_bound"}:
        raise ValueError(f"object sources {sorted(all_sources)!r} are incomplete")
    if domain_bound_keys != {1}:
        raise ValueError(f"domain-bound keys {sorted(domain_bound_keys)!r}, expected [1]")

    policy_source = policy_path.read_text(encoding="utf-8")
    isa = re.search(r'^isa_profile\s*=\s*"([^"]+)"', policy_source, re.MULTILINE)
    if isa is None or isa.group(1) != "rv32im":
        raise ValueError("deployment profile fixture must pin isa_profile=rv32im")
    missing = [str(path) for path in required if not path.is_file() or path.stat().st_size == 0]
    if missing:
        raise ValueError("missing/empty artifacts: " + ", ".join(missing))
    print("foundation artifacts ok: root_a, worker_b, metadata v1, 8 required files")


if __name__ == "__main__":
    main()
