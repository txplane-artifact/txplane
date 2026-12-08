"""Shared bound-counter performance cells, artifact admission and independent oracle.

Run through scripts/quick-perf.py --case shared-counter-increment or shared-counter-read.
Eight successful calls share one ledger; ordinary and diagnostic builds are verified separately.
"""
from copy import deepcopy
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha
from business_workloads import BUILD_FILES, member_files

SCHEMA = "txplane.counter.plan.v1"
MODEL = "shared-bound-counter-v2"
DEPLOYED_TYPE_ID = 0x80000000
CONTRACT = "contract-examples/txplane_perf_counter"
MODULES = ("shared_counter",)
SLOT = {"position": 0, "direction": "input", "policy_id": 4294967295,
        "source": "domain_bound", "bound_state_key": 1, "object_type_id": 7, "layout_ref": 9}


def plan(profile):
    from performance_stats import policy
    require(type(profile.get("warmup")) is int and profile["warmup"] == 0,
            "counter requires explicit eight-call sampling")
    require(integer(profile.get("repetitions"), 1) and isinstance(profile.get("seeds"), list)
            and profile["seeds"] and all(integer(s) for s in profile["seeds"])
            and len(set(profile["seeds"])) == len(profile["seeds"]), "invalid counter sampling")
    cells = [{"id": f"shared-counter-{operation}", "family": "shared-counter", "group": "counter",
              "workload": "counter", "module": "shared_counter", "function": operation,
              "parameters": ["u32"], "returns": ["u32"], "initial_value": initial,
              "transactions": 8, "resource_limit": 5_000_000, "expected": "Committed",
              "payload_hex": "00000000", "warmup_transactions": 0,
              "lifecycle": "same-ledger-two-callers-contract-bound-state"}
             for operation, initial in (("increment", 0), ("read", 7))]
    sampling = {key: deepcopy(profile[key]) for key in ("warmup", "repetitions", "seeds")}
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": repetition}
                for seed in sampling["seeds"] for repetition in range(sampling["repetitions"])
                for cell in cells[repetition % 2:] + cells[:repetition % 2]]
    return {"schema": SCHEMA, "sampling": sampling,
            "definition": {"id": "SHARED-BOUND-COUNTER-V1", "abi_suite_id": 7,
                "contract": CONTRACT, "modules": list(MODULES), "counter_model": MODEL,
                "object_id": 101, "contract_id": 100, "bound_state_key": 1, "admin": 42,
                "callers": [42, 43], "gas_objects": [90, 89], "gas_price": 1,
                "scope": "serial shared-state increment/read; no concurrency or administrator set/delete claim"},
            "cells": cells, "schedule": schedule, "report_policy": policy(cells, "counter"),
            "science_pass": False, "paper_candidate": False}


def entry_metadata(metadata, cell):
    from workload_protocol import exact
    exact(metadata.get("creatable_object_types"), [SLOT["object_type_id"]], "counter must declare its state type")
    entries = [entry for entry in metadata["entries"] if entry["name"] == cell["function"]]
    require(len(entries) == 1, "missing/duplicate counter entry")
    entry = entries[0]
    require(entry["parameters"] == ["u32"] and entry["returns"] == ["u32"]
            and entry["entry_id"] == (0 if cell["function"] == "increment" else 1)
            and entry.get("rva_symbol") == "__txplane_domain_entry", "wrong counter ABI")
    slots = entry.get("object_slots", [])
    require(len(slots) == 1 and all(slots[0].get(k) == v for k, v in SLOT.items()),
            "counter must import key 1 through domain-bound authority")
    exact(metadata.get("bound_objects"), [{"object_id": 101, "bound_state_key": 1, "access": "write_delete"}],
          "counter must bind the existing object on deployment")
    require(not entry.get("security_bindings"), "unexpected counter security hook")
    return entry


def freeze(output, selected, kernel, bpa_packer, module_packer=None, source_root=ROOT):
    """Freeze the counter BPA and all sidecars; no E09 artifact is modified."""
    require(selected == plan(selected["sampling"]), "counter build requires the current frozen plan")
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite counter handoff")
    data = kernel.read_bytes()
    require(data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in data,
            "expected Stable V1 Suite7 Kernel")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="counter-handoff-", dir=output.parent) as temporary:
        staged = Path(temporary) / "snapshot"
        staged.mkdir()
        files, entries = {}, {}

        def save(name, content):
            require(bool(content), f"empty counter artifact: {name}")
            path = inside(staged, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            files[name] = {"size": len(content), "sha256": sha(content)}
            return path

        save("plan.json", encoded(selected))
        save("kernel.elf", data)
        original = inside(source_root, CONTRACT)
        for name in BUILD_FILES:
            save(f"build/{name}", (original / name).read_bytes())
        for module in MODULES:
            origin = original / "modules" / module
            for name in member_files(module):
                save(f"members/{module}/{name}", (origin / name).read_bytes())
            copied = staged / "members" / module
            metadata = manifest_from_abi(copied / "out/package.abi")
            for cell in selected["cells"]:
                if cell["module"] == module:
                    entries[cell["id"]] = entry_metadata(metadata, cell)
            bpa = save(f"artifacts/{module}.bpa", (original / f"out/{module}.bpa").read_bytes())
            packer(bpa_packer, "verify", "-i", bpa)
            rebuilt = Path(temporary) / f"{module}.bpa"
            packer(bpa_packer, "pack", "--module", copied, "-o", rebuilt)
            require(bpa.read_bytes() == rebuilt.read_bytes(), "stale counter BPA/sidecar mismatch")
        manifest = {"schema": "txplane.counter.artifacts.v1", "status": "ARTIFACTS_VALIDATED",
                    "chain_execution": "NOT_RUN", "build_provenance": "NOT_ATTESTED", "driver": None,
                    "source_commit_at_freeze": subprocess.check_output(
                        ["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True).strip(),
                    "source_dirty_at_freeze": bool(experiment_status(source_root)),
                    "files": files, "entries": entries, "plan_sha256": files["plan.json"]["sha256"],
                    "tools_sha256": {"bpa": sha(bpa_packer.read_bytes())}}
        (staged / "manifest.json").write_bytes(encoded(manifest))
        shutil.copytree(staged, output)
    check_snapshot(output)
    return manifest


def check_snapshot(directory):
    manifest = read(directory / "manifest.json")
    require(manifest["schema"] == "txplane.counter.artifacts.v1"
            and manifest["status"] == "ARTIFACTS_VALIDATED", "wrong counter artifact schema")
    require(not any(p.is_symlink() for p in directory.rglob("*")), "counter handoff symlink")
    files = manifest["files"]
    required = {"kernel.elf", "plan.json"}
    required.update(f"build/{name}" for name in BUILD_FILES)
    required.update(f"artifacts/{m}.bpa" for m in MODULES)
    required.update(f"members/{m}/{name}" for m in MODULES for name in member_files(m))
    require(set(files) == required and {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
            == required | {"manifest.json"}, "missing/extra counter artifact")
    for name, record in files.items():
        data = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and sha(data) == record["sha256"],
                f"counter artifact checksum mismatch: {name}")
    selected = read(directory / "plan.json")
    require(selected == plan(selected["sampling"]), "counter frozen plan changed")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "counter plan digest mismatch")
    entries = {}
    for module in MODULES:
        metadata = manifest_from_abi(directory / f"members/{module}/out/package.abi")
        for cell in selected["cells"]:
            if cell["module"] == module:
                entries[cell["id"]] = entry_metadata(metadata, cell)
    require(encoded(manifest["entries"]) == encoded(entries), "counter entry derivation changed")
    return manifest


def object_record(value, version=0, owner="Contract"):
    data = struct.pack("<QQ", 42, value)
    return {"id": 101, "version": version, "type_id": DEPLOYED_TYPE_ID, "length": 16,
            "owner": {"kind": owner, "id": 100 if owner == "Contract" else 42},
            "data_hex": data.hex(), "data_sha256": sha(data)}


def initial_gas():
    return [{"id": 90 - index, "version": 0, "owner": 42 + index,
             "balance": 2**64 - 1, "type_id": 7} for index in range(2)]


def transaction_bytes(cell, index):
    """Independently encode TXPL v8 with no sender-provided counter object."""
    actor = index % 2
    args = b"shared_counter\0" + cell["function"].encode() + b"\0" + struct.pack("<I", index)
    return (b"TXPL" + struct.pack(">HQQQBQIQBQII", 8, index + 2, 42 + actor, cell["resource_limit"],
            1, 90 - actor, 1, index // 2, 1, 100, 0, len(args)) + args + struct.pack(">I", 0))


def verify(cell, sequence, manifest=None):
    """Reconstruct state, versions, authority, fees, returns and events independently."""
    from workload_protocol import exact
    exact(sequence.get("workload_id"), "counter", "wrong counter workload")
    exact(sequence.get("counter_model"), MODEL, f"counter receipt requires {MODEL}")
    exact(sequence.get("type_binding"), dict(defining_artifact=100, local_type_id=SLOT["object_type_id"],
          deployed_type_id=DEPLOYED_TYPE_ID, create_set=[DEPLOYED_TYPE_ID]), "counter type binding differs")
    exact(sequence.get("member_artifact_ids"), {"shared_counter": 100}, "counter member identity")
    diagnostic = sequence.get("diagnostic")
    require(type(diagnostic) is bool, "counter diagnostic identity missing")
    objects = [object_record(cell["initial_value"])]
    gas = initial_gas()
    bindings = [[100, 1, 101]]
    exact(sequence.get("objects_genesis"), [object_record(cell["initial_value"], owner="Account")], "counter genesis")
    exact(sequence.get("gas_accounts_genesis"), gas, "counter initial fees")
    exact(sequence.get("bindings_genesis"), [], "counter already bound before deploy")
    for key, expected in (("objects", objects), ("gas_accounts", gas), ("bindings", bindings)):
        exact(sequence.get(key + "_before"), expected, "counter deployment " + key)
    rows = sequence["transactions"]
    exact(len(rows), 9, "counter step count")
    deploy = rows[0]
    exact(deploy["role"], "deploy", "counter deployment role")
    exact(deploy["receipt"]["raw_status"], "Committed", "counter deployment failed")
    exact(deploy["fee_settlement"], None, "unexpected deployment fee")
    exact(deploy["caller"], 42, "counter deploying account")
    exact(deploy["gas_payer"], None, "counter deployment payer")
    for index, row in enumerate(rows[1:]):
        actor = index % 2
        for key, expected in (("objects", objects), ("gas_accounts", gas), ("bindings", bindings)):
            exact(row.get(key + "_before"), expected if diagnostic else None, "counter continuity " + key)
        exact([row["caller"], row["gas_payer"]], [42 + actor, 90 - actor], "counter caller/fee payer")
        exact(row["imports"], [], "counter cannot be a sender-provided input")
        exact(row["transaction_hex"], transaction_bytes(cell, index).hex(), "counter transaction bytes")
        exact([row["role"], row["module"], row["function"], row["entry_id"], row["payload_hex"], row["resource_limit"]],
              ["measure", "shared_counter", cell["function"], 0 if cell["function"] == "increment" else 1,
               struct.pack("<I", index).hex(), cell["resource_limit"]], "counter operation/round")
        receipt = row["receipt"]
        exact([receipt["status"], receipt["raw_status"], receipt["transaction_id"], receipt["failure"]],
              ["Committed", "Committed", index + 2, None], "counter successful receipt")
        increment = cell["function"] == "increment"
        value = index + 1 if increment else cell["initial_value"]
        objects = [object_record(value, index + 1 if increment else 0)]
        exact(receipt["changed_objects"], [101] if increment else [], "counter update effects")
        exact(receipt["created_objects"], [], "counter created unexpected object")
        exact(receipt["deleted_objects"], [], "counter deleted state")
        exact(receipt["returned_hex"], struct.pack("<I", value).hex(), "counter return value")
        exact(receipt["events"], [{"frame_id": 0, "contract_handle": 0, "event_type": 1 if increment else 2,
              "topics_hex": b"shared-counter-v1".hex(),
              "payload_hex": struct.pack("<IQ", index, value).hex()}], "counter result event")
        exact(receipt["cross_domain_calls"], 0, "unexpected counter cross-domain call")
        used = receipt["gas_consumed"]
        require(integer(used, 1) and used <= cell["resource_limit"] and integer(receipt["native_instructions"], 1),
                "counter execution/gas missing")
        exact(row["fee_settlement"], {"gas_object_id": 90 - actor, "gas_used": used, "fee_amount": used},
              "counter actual fee settlement")
        gas[actor]["balance"] -= used
        gas[actor]["version"] += 1
        for key, expected in (("objects", objects), ("gas_accounts", gas), ("bindings", bindings)):
            exact(row.get(key + "_after"), expected if diagnostic else None, "counter transition " + key)
    for key, expected in (("objects", objects), ("gas_accounts", gas), ("bindings", bindings)):
        exact(sequence.get(key + "_after"), expected, "counter final " + key)
    return []
