#!/usr/bin/env python3
"""Validate the canonical contract/tooling boundary of the T7 EntryProbe.

The VM/Kernel owns EntryMetadataBundleV1 admission and runtime hook dispatch.
This checker intentionally stays on the artifact side: it verifies that the
contract ABI manifest and the five TXAR security artifacts describe the same,
deterministic fixture before either is handed to the chain.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path


EXPECTED_ENTRIES = {
    0: {
        "name": "public_noop",
        "visibility": "public",
        "caller_contracts": [],
        "security_bindings": [(0, 16, 1, [])],
        "parameters": [],
        "returns": ["u32"],
    },
    1: {
        "name": "root_only_noop",
        "visibility": "root_only",
        "caller_contracts": [],
        "security_bindings": [(0, 16, 1, [])],
        "parameters": [],
        "returns": ["u32"],
    },
    2: {
        "name": "caller_set_noop",
        "visibility": "caller_set",
        "caller_contracts": ["0x2::entryprobe_caller"],
        "security_bindings": [],
        "parameters": [],
        "returns": ["u32"],
    },
    3: {
        "name": "guarded_value",
        "visibility": "public",
        "caller_contracts": [],
        "security_bindings": [(0, 18, 1, [0, 0, 0, 0, 100, 0, 0, 0])],
        "parameters": ["u32"],
        "returns": ["u32"],
    },
    4: {
        "name": "effect_probe",
        "visibility": "public",
        "caller_contracts": [],
        "security_bindings": [(0, 19, 4, [1, 0, 0, 0])],
        "parameters": ["u32", "u32"],
        "returns": ["u32"],
    },
}

EXPECTED_ARTIFACTS = {
    "decision_guard_allow.txar": (16, 1),
    "decision_guard_deny.txar": (17, 1),
    "argument_constraint_guard.txar": (18, 1),
    "effect_commitment_guard.txar": (19, 4),
    "kcall_request_guard.txar": (20, 2),
}

TXAR_MAGIC = int.from_bytes(b"TXAR", "little")
TXAR_HEADER_WORDS = 10
TXAR_HEADER_LEN = TXAR_HEADER_WORDS * 4
# ModuleArtifactMetadataV2 in shared Stable V1 artifact records. The outer
# ArtifactFormatVersion remains 1; it is independent of metadata_version.
MODULE_METADATA_LEN = 136
STABLE_ABI_REQUIREMENT = {
    "txplane_abi": 0x0001_0007,
    "kcall_abi": 0x0001_0006,
    "hcall_abi": 0x0001_0002,
    "hook_abi": 0x0001_0008,
    "kernel_module_abi": 0x0001_0005,
}
ENTRY_RVA_SYMBOL = "__txplane_domain_entry"


class FixtureError(ValueError):
    """A user-facing fixture validation failure."""


def fail(message: str) -> None:
    raise FixtureError(message)


def load_contract_manifest(path: Path) -> dict:
    try:
        modules = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"read ABI {path}: {error}")
    if not isinstance(modules, list) or len(modules) != 1:
        fail(f"ABI must contain exactly one logical module, got {len(modules) if isinstance(modules, list) else 'non-array'}")

    metadata = modules[0].get("metadata")
    if not isinstance(metadata, list):
        fail("ABI module has no metadata array")
    entries = [item for item in metadata if item.get("key") == list(b"txplane.contract-manifest.v1")]
    if len(entries) != 1:
        fail(f"ABI must contain exactly one txplane contract manifest, got {len(entries)}")
    try:
        return json.loads(bytes(entries[0]["value"]).decode("utf-8"))
    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"decode contract manifest: {error}")


def validate_contract(path: Path) -> None:
    envelope = load_contract_manifest(path)
    if envelope.get("schema") != 1 or envelope.get("package") != "entryprobe":
        fail("contract manifest envelope must be schema=1/package=entryprobe")
    manifest = envelope.get("manifest")
    if not isinstance(manifest, dict):
        fail("contract manifest envelope has no manifest object")
    for key, expected in (("schema", 1), ("member", "entryprobe"), ("member_index", 0), ("domain_id", 1)):
        if manifest.get(key) != expected:
            fail(f"manifest {key} must be {expected!r}, got {manifest.get(key)!r}")

    entries = manifest.get("entries")
    if not isinstance(entries, list) or len(entries) != len(EXPECTED_ENTRIES):
        fail(f"manifest must contain {len(EXPECTED_ENTRIES)} entries")
    by_id = {entry.get("entry_id"): entry for entry in entries if isinstance(entry, dict)}
    if set(by_id) != set(EXPECTED_ENTRIES):
        fail(f"entry IDs must be exactly {sorted(EXPECTED_ENTRIES)}, got {sorted(by_id)}")

    for entry_id, expected in EXPECTED_ENTRIES.items():
        entry = by_id[entry_id]
        if entry.get("name") != expected["name"]:
            fail(f"entry {entry_id} name mismatch: {entry.get('name')!r}")
        if entry.get("rva_symbol") != ENTRY_RVA_SYMBOL:
            fail(
                f"entry {expected['name']} must use the shared "
                f"rva_symbol={ENTRY_RVA_SYMBOL!r}"
            )
        for key in ("visibility", "caller_contracts", "parameters", "returns"):
            if entry.get(key, [] if key != "visibility" else "public") != expected[key]:
                fail(f"entry {expected['name']} {key} mismatch")
        bindings = [
            (
                item.get("binding_id"),
                item.get("module_id"),
                item.get("hook_mask"),
                item.get("config", []),
            )
            for item in entry.get("security_bindings", [])
        ]
        if bindings != expected["security_bindings"]:
            fail(f"entry {expected['name']} security_bindings mismatch: {bindings!r}")


def load_txar(path: Path) -> dict:
    try:
        data = path.read_bytes()
    except OSError as error:
        fail(f"read TXAR {path}: {error}")
    if len(data) < TXAR_HEADER_LEN:
        fail(f"TXAR {path} is shorter than the {TXAR_HEADER_LEN}-byte header")
    words = struct.unpack_from("<10I", data)
    if words[0] != TXAR_MAGIC or words[1] != 1 or words[2] != 1 or words[3] != TXAR_HEADER_LEN or words[9] != 0:
        fail(f"TXAR {path} has an unsupported header")
    total, metadata_offset, metadata_length, payload_offset, payload_length = words[4:9]
    if total != len(data) or metadata_offset != TXAR_HEADER_LEN or metadata_length == 0:
        fail(f"TXAR {path} has an invalid total/metadata range")
    if payload_offset < metadata_offset + metadata_length or payload_offset % 4:
        fail(f"TXAR {path} has an invalid payload range")
    if metadata_offset + metadata_length > total or payload_offset + payload_length > total:
        fail(f"TXAR {path} has an out-of-bounds section")
    if metadata_length < MODULE_METADATA_LEN:
        fail(f"TXAR {path} metadata is shorter than ModuleArtifactMetadataV2")
    if any(data[metadata_offset + metadata_length : payload_offset]):
        fail(f"TXAR {path} has non-zero alignment padding")
    if any(data[payload_offset + payload_length : total]):
        fail(f"TXAR {path} has non-zero trailing padding")
    fields = struct.unpack_from("<34I", data, metadata_offset)
    table_fields = (("exports", 14), ("function_abis", 17), ("required_hcalls", 20),
                    ("error_codes", 23), ("config_table", 26), ("required_services", 31))
    tables = {}
    for name, index in table_fields:
        offset, count, stride = fields[index:index + 3]
        if count == 0:
            if (offset, stride) != (0, 0):
                fail(f"TXAR {path} empty {name} table is not canonical")
        else:
            table_end = offset + count * stride
            if (offset < metadata_offset + MODULE_METADATA_LEN or offset % 4
                    or stride == 0 or table_end > metadata_offset + metadata_length):
                fail(f"TXAR {path} {name} table is outside metadata")
        tables[name] = (offset, count, stride)
    if tables["error_codes"][1] and tables["error_codes"][2] != 4:
        fail(f"TXAR {path} error code table stride must be 4")
    config_offset, config_length = fields[29:31]
    if (config_offset == 0) != (config_length == 0):
        fail(f"TXAR {path} config span is not canonical")
    if config_length and (config_offset < metadata_offset + MODULE_METADATA_LEN
                          or config_offset + config_length > metadata_offset + metadata_length):
        fail(f"TXAR {path} config span is outside metadata")
    export_offset, export_count, export_stride = tables["exports"]
    if export_stride != 16:
        fail(f"TXAR {path} export table stride must be 16")
    exports = []
    for index in range(export_count):
        export_id, entry_offset, abi_ref, flags = struct.unpack_from(
            "<4I", data, export_offset + index * export_stride
        )
        exports.append(
            {
                "export_id": export_id,
                "entry_offset": entry_offset,
                "abi_ref": abi_ref,
                "flags": flags,
            }
        )
    metadata = {
        "metadata_version": fields[0],
        "module_id": fields[1],
        "module_kind": fields[2],
        "primary_export_id": fields[3],
        "abi_requirement": dict(
            zip(
                ("txplane_abi", "kcall_abi", "hcall_abi", "hook_abi", "kernel_module_abi"),
                fields[4:9],
            )
        ),
        "policy_id": fields[9],
        "security_hook_mask": fields[10],
        "stack_budget": fields[11],
        "trace_requirement": fields[12],
        "flags": fields[13],
        "exports": exports,
        "required_hcalls": tables["required_hcalls"],
        "required_services": tables["required_services"],
        "function_abis": tables["function_abis"],
        "error_codes": [
            struct.unpack_from("<I", data, tables["error_codes"][0] + index * 4)[0]
            for index in range(tables["error_codes"][1])
        ],
        "config_table": tables["config_table"],
        "config_bytes": (config_offset, config_length),
    }
    payload = data[payload_offset : payload_offset + payload_length]
    if (
        payload[:4] != b"\x7fELF"
        or len(payload) < 28
        or payload[4:6] != b"\x01\x01"
        or struct.unpack_from("<H", payload, 16)[0] != 3
        or struct.unpack_from("<H", payload, 18)[0] != 243
    ):
        fail(f"TXAR {path} payload is not little-endian ELF32")
    exports = metadata.get("exports")
    if not isinstance(exports, list) or len(exports) != 1 or exports[0].get("entry_offset") != struct.unpack_from("<I", payload, 24)[0]:
        fail(f"TXAR {path} primary export entry offset does not match ELF entry")
    return metadata


def validate_security_artifacts(directory: Path) -> None:
    for filename, (module_id, hook_mask) in EXPECTED_ARTIFACTS.items():
        metadata = load_txar(directory / filename)
        if metadata.get("metadata_version") != 2 or metadata.get("module_kind") != 2:
            fail(f"{filename} must be a SECURITY metadata v2 artifact")
        if metadata.get("module_id") != module_id or metadata.get("security_hook_mask") != hook_mask:
            fail(f"{filename} module/hook mismatch: {metadata.get('module_id')}/{metadata.get('security_hook_mask')}")
        if metadata.get("primary_export_id") != 0 or metadata.get("flags", 0) != 0:
            fail(f"{filename} must use primary_export_id=0 and flags=0")
        abi = metadata.get("abi_requirement")
        if abi != STABLE_ABI_REQUIREMENT:
            fail(
                f"{filename} must require the Stable V1 ABI versions: "
                f"{abi!r}"
            )
        exports = metadata.get("exports")
        if not isinstance(exports, list) or [item.get("export_id") for item in exports] != [0]:
            fail(f"{filename} must expose exactly export_id=0")
        expected_errors = [] if module_id == 16 else [77]
        if metadata["error_codes"] != expected_errors:
            fail(f"{filename} must declare exactly {expected_errors} for its typed decisions")
        empty_table = (0, 0, 0)
        if (
            metadata.get("required_hcalls") != empty_table
            or metadata.get("required_services") != empty_table
            or metadata.get("function_abis") != empty_table
            or metadata.get("config_table") != empty_table
            or metadata.get("config_bytes") != (0, 0)
        ):
            fail(f"{filename} must not carry HCALL/service/config data in this fixture")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--abi", type=Path, required=True, help="entryprobe package.abi")
    parser.add_argument("--bpa", type=Path, required=True, help="packed EntryProbe BPA")
    parser.add_argument("--security-dir", type=Path, required=True, help="directory containing canonical TXAR files")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        validate_contract(args.abi)
        if not args.bpa.is_file() or args.bpa.stat().st_size == 0:
            fail(f"BPA is missing or empty: {args.bpa}")
        validate_security_artifacts(args.security_dir)
    except FixtureError as error:
        print(f"T7 fixture verification failed: {error}", file=sys.stderr)
        return 1
    print("T7 EntryProbe fixture verified: 5 entries, 5 SECURITY TXAR artifacts, deterministic metadata")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
