#!/usr/bin/env python3
"""Overall transaction business benchmark: Independent verification of the status of real TXCoin transfers, cashbacks, combined payments, and fees.

Purpose: Drawing inspiration from E09’s persistent ledger, native assets, real-world costs, and independent business models to complement the local micro-basis.
Usage: target/quick-perf-venv/bin/python -B experiments/support/runner/t6_build.py build --workload business \
  --directory target/business-build --memory-backend software-mmu
Then, execute it through the business case in scripts/quick-perf.py; the diagnosis and formal timing should be verified independently.
Test: target/quick-perf-venv/bin/python -B -m unittest discover -s experiments/support/runner/tests
  -p test_business_workloads.py
"""
from copy import deepcopy
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha

SCHEMA = "txplane.business.plan.v2"
MODEL = "native-coin-v2"
COIN_TYPE = 0x434F0001
TREASURY_TYPE = 0x434F0002
METADATA_TYPE = 0x434F0003
REGISTRY_TYPE = 0x434F0008
GAS_TYPE = 0x434F1000
GAS_BALANCE = 1_000_000_000
MODULES = ("business_coin",)
CONTRACT = "contract-examples/txplane_perf_business"
TRANSACTIONS = 8
BUILD_FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "makefile",
               "config_abi_v2.mk", "module_artifacts.mk", ".cargo/config.toml",
               ".platform/riscv32im-unknown-linux-musl.json", ".platform/txplane-domain.ld")


def member_files(module):
    return ("Cargo.toml", "build.rs", "makefile", "src/lib.rs", "out/package.abi", f"out/{module}.so",
            f"out/{module}.so.provenance.json", f"out/{module}_struct_layouts.yaml")


def plan(profile):
    from performance_stats import policy
    require(type(profile.get("warmup")) is int and profile["warmup"] == 0,
            "business uses an explicit first call and reused calls; outer warmup must be zero")
    require(integer(profile.get("repetitions"), 1) and isinstance(profile.get("seeds"), list)
            and profile["seeds"] and all(integer(s) for s in profile["seeds"])
            and len(set(profile["seeds"])) == len(profile["seeds"]), "invalid business sampling")
    cells = []
    for variant, function, assets, access in (
            ("transfer-1", "coin_transfer_1", 1, "WriteDelete"),
            ("transfer-3", "coin_transfer_3", 3, "WriteDelete"),
            ("pay-change", "coin_pay_change", 1, "Write"),
            ("merge-pay", "coin_merge_pay", 9, "WriteDelete")):
        cells.append({"id": f"business-coin-{variant}", "family": "business-coin", "variant": variant,
                      "module": "business_coin", "function": function, "assets": assets,
                      "access": access, "payload_hex": "00000000", "genesis": "business-coin",
                      "group": "business", "workload": "business", "parameters": ["u32"], "returns": ["u32"],
                      "transactions": TRANSACTIONS, "resource_limit": 5_000_000, "expected": "Committed",
                      "warmup_transactions": 0, "lifecycle": "same-ledger-native-coin-and-fees"})
    sampling = {k: deepcopy(profile[k]) for k in ("warmup", "repetitions", "seeds")}
    schedule = [{"cell_id": c["id"], "seed": seed, "repetition": r}
                for seed in sampling["seeds"] for r in range(sampling["repetitions"])
                for c in cells[r % len(cells):] + cells[:r % len(cells)]]
    return {"schema": SCHEMA, "sampling": sampling,
            "definition": {"id": "WHOLE-TRANSACTION-NATIVE-COIN-V2", "business_model": MODEL, "abi_suite_id": 7,
                "contract": CONTRACT, "modules": list(MODULES), "transactions": TRANSACTIONS,
                "caller_accounts": [42, 43], "fee_objects": [90090, 90089], "fee_price": 1,
                "fee_terms": 2, "fee_asset": COIN_TYPE, "gas_funding_each": GAS_BALANCE,
                "genesis": "native supply initialized once; two Coin-funded gas accounts; persistent business coins",
                "scope": "serial real Coin transfer/payment/change/merge plus native fees; not E09 full admission, consensus, network or open-loop TPS"},
            "cells": cells, "schedule": schedule, "report_policy": policy(cells, "business"),
            "science_pass": False, "paper_candidate": False}


def entry_metadata(metadata, cell):
    entries = [e for e in metadata["entries"] if e["name"] == cell["function"]]
    require(len(entries) == 1, "missing/duplicate business entry")
    entry = entries[0]
    require(entry["parameters"] == ["u32"] and entry["returns"] == ["u32"]
            and integer(entry["entry_id"]) and bool(entry.get("rva_symbol")),
            "wrong business entry ABI")
    require(not entry.get("object_slots") and not entry.get("security_bindings"),
            "Coin entry must use authentic transaction inputs, not ordinary object adapters")
    require(not metadata.get("bound_objects") and not metadata.get("bound_state_slots"),
            "Coin benchmark cannot acquire a hidden bound object")
    return entry


def freeze(output, selected, kernel, bpa_packer, module_packer=None, source_root=ROOT):
    """Freeze the Coin BPA and all sidecars; no E09 artifact is modified."""
    require(selected == plan(selected["sampling"]), "business plan is not the fixed v2 plan")
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite business handoff")
    data = kernel.read_bytes()
    require(data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in data,
            "expected Stable V1 Suite7 Kernel")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="business-handoff-", dir=output.parent) as temporary:
        staged = Path(temporary) / "snapshot"
        staged.mkdir()
        files, entries = {}, {}

        def save(name, content):
            require(bool(content), f"empty business artifact: {name}")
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
            require(bpa.read_bytes() == rebuilt.read_bytes(), "stale business BPA/sidecar mismatch")
        manifest = {"schema": "txplane.business.artifacts.v2", "status": "ARTIFACTS_VALIDATED",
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
    require(manifest["schema"] == "txplane.business.artifacts.v2"
            and manifest["status"] == "ARTIFACTS_VALIDATED", "wrong business artifact schema")
    require(not any(p.is_symlink() for p in directory.rglob("*")), "business handoff symlink")
    files = manifest["files"]
    required = {"kernel.elf", "plan.json"}
    required.update(f"build/{name}" for name in BUILD_FILES)
    required.update(f"artifacts/{m}.bpa" for m in MODULES)
    required.update(f"members/{m}/{name}" for m in MODULES for name in member_files(m))
    require(set(files) == required and {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
            == required | {"manifest.json"}, "missing/extra business artifact")
    for name, record in files.items():
        data = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and sha(data) == record["sha256"],
                f"business artifact checksum mismatch: {name}")
    selected = read(directory / "plan.json")
    require(selected == plan(selected["sampling"]), "business frozen plan changed")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "business plan digest mismatch")
    entries = {}
    for module in MODULES:
        metadata = manifest_from_abi(directory / f"members/{module}/out/package.abi")
        for cell in selected["cells"]:
            if cell["module"] == module:
                entries[cell["id"]] = entry_metadata(metadata, cell)
    require(encoded(manifest["entries"]) == encoded(entries), "business entry derivation changed")
    return manifest


def uid(transaction, ordinal):
    return b"TxPlane/TXUID/v1" + struct.pack("<QQ", transaction, ordinal)


def object_record(identity, kind, data, owner, version=0):
    return {"id": identity, "version": version, "type_id": kind, "length": len(data),
            "owner": owner, "data_hex": data.hex(), "data_sha256": sha(data)}


def initial_objects(cell):
    """Model the public native genesis, after two funded gas deposits."""
    amounts = ([1200 // cell["assets"]] * cell["assets"] if cell["variant"].startswith("transfer-")
               else [10000] + ([40] * 8 if cell["variant"] == "merge-pay" else []))
    supply = 2 * GAS_BALANCE + sum(amounts)
    metadata = bytes([9])
    for value in (b"Business TXCoin", b"TX", b"quick-perf native Coin"):
        require(len(value) < 128, "metadata needs a single-byte ULEB length")
        metadata += bytes([len(value)]) + value
    metadata = (metadata + b"\0").ljust(1024, b"\0")
    registry = bytearray(146)
    registry[:32], registry[32:64] = uid(0, 1), uid(0, 2)
    registry[129] = 1
    registry[138:146] = b"TXBANK01"
    values = [
        object_record(1, TREASURY_TYPE, uid(0, 1) + struct.pack("<Q", supply) + b"\x02", {"kind": "Account", "id": 0}),
        object_record(2, METADATA_TYPE, uid(0, 2) + metadata, {"kind": "Other", "raw": "Immutable"}),
        object_record(3, REGISTRY_TYPE, uid(0, 3) + registry, {"kind": "Account", "id": 0}),
    ]
    values.extend(object_record(6 + i, COIN_TYPE, uid(0, 6 + i) + struct.pack("<Q", amount),
                                {"kind": "Account", "id": 42}) for i, amount in enumerate(amounts))
    return values


def initial_gas():
    return [{"id": 90090 - i, "version": 1, "owner": 42 + i, "balance": GAS_BALANCE, "type_id": GAS_TYPE}
            for i in range(2)]


def initial_economy(cell):
    amount = 1200 if cell["variant"].startswith("transfer-") else 10320 if cell["variant"] == "merge-pay" else 10000
    return {"initial_supply": 2 * GAS_BALANCE + amount, "fee_pool": 0, "gas_objects": [90089, 90090],
            "storage_price_per_byte": 0, "storage_deposits": [], "stakes": [], "last_reward_epoch": 0,
            "system_transactions": [0, 2**64 - 2, 2**64 - 1]}


def payment_parties(cell, index):
    transfer = cell["variant"].startswith("transfer-")
    account = index % 2 if transfer else 0
    return 42 + account, 90090 - account, 43 - account


def inputs_for(cell, index):
    if cell["variant"].startswith("transfer-"):
        return [{"id": 6 + i, "version": index, "access": "WriteDelete"} for i in range(cell["assets"])]
    values = [{"id": 6, "version": index, "access": "Write"}]
    if cell["variant"] == "merge-pay":
        values.append({"id": 7 + index, "version": 0, "access": "WriteDelete"})
    return values


def transaction_bytes(cell, index):
    """Independent TXPL v8 encoding; gas version starts after Coin funding."""
    caller, payer, _ = payment_parties(cell, index)
    gas_version = 1 + (index // 2 if cell["variant"].startswith("transfer-") else index)
    args = cell["module"].encode() + b"\0" + cell["function"].encode() + b"\0" + struct.pack("<I", index)
    header = b"TXPL" + struct.pack(">HQQQBQIQBQII", 8, index + 2, caller, cell["resource_limit"],
                                  1, payer, 2, gas_version, 1, 100, 0, len(args))
    inputs = inputs_for(cell, index)
    wire_inputs = struct.pack(">I", len(inputs)) + b"".join(
        struct.pack(">QQB", item["id"], item["version"], {"Write": 2, "WriteDelete": 3}[item["access"]])
        for item in inputs)
    return header + args + wire_inputs


def verify_conservation(objects, gas, economy):
    """Check observed bytes, not a producer-supplied 'conservation passed' flag."""
    require(len({o["id"] for o in objects}) == len(objects), "Coin duplicate ledger identity")
    coins = [o for o in objects if o["type_id"] == COIN_TYPE]
    decoded = [bytes.fromhex(o["data_hex"]) for o in objects]
    require(len({data[:32] for data in decoded}) == len(decoded), "Coin duplicate UID")
    require(all(o["length"] == len(data) and o["data_sha256"] == sha(data)
                for o, data in zip(objects, decoded)), "Coin object byte identity")
    require(all(len(bytes.fromhex(o["data_hex"])) == 40 for o in coins), "not a concrete Coin record")
    treasuries = [o for o in objects if o["type_id"] == TREASURY_TYPE]
    registries = [o for o in objects if o["type_id"] == REGISTRY_TYPE]
    require(len(treasuries) == len(registries) == 1, "Coin system role cardinality")
    treasury, bank = bytes.fromhex(treasuries[0]["data_hex"]), bytes.fromhex(registries[0]["data_hex"])
    require(len(treasury) == 41 and treasury[40] == 2, "native non-mintable supply receipt")
    require(len(bank) == 178 and bank[170:] == b"TXBANK01", "native bank record")
    require(struct.unpack_from("<Q", bank, 162)[0] == economy["fee_pool"], "native fee-pool mirror")
    amount = sum(struct.unpack_from("<Q", bytes.fromhex(o["data_hex"]), 32)[0] for o in coins)
    require(all(integer(g["balance"]) for g in gas) and integer(economy["fee_pool"]), "negative native balance")
    require(amount + sum(g["balance"] for g in gas) + economy["fee_pool"]
            == struct.unpack_from("<Q", treasury, 32)[0] == economy["initial_supply"],
            "native Coin/fee/supply conservation")


def settle_fee(objects, gas, economy, row, payer, limit, *, deployment=False):
    from workload_protocol import exact
    receipt = row["receipt"]
    used = receipt["gas_consumed"]
    require(integer(used, 0 if deployment else 1) and used <= limit, "native charged gas range")
    exact(row["fee_settlement"], {"gas_object_id": payer, "gas_used": used, "fee_amount": used},
          "native fee is not actual gas times unit price")
    bank = next(o for o in objects if o["type_id"] == REGISTRY_TYPE)
    exact(row.get("fee_pool_before"), economy["fee_pool"], "native observed fee pool continuity")
    exact(row.get("registry_version_before"), bank["version"], "native observed registry version continuity")
    account = 90090 - payer
    gas[account]["version"] += 1
    gas[account]["balance"] -= used
    require(gas[account]["balance"] >= 0, "native fee balance exhausted")
    economy["fee_pool"] += used
    if used:
        data = bytearray.fromhex(bank["data_hex"])
        data[162:170] = struct.pack("<Q", economy["fee_pool"])
        bank.update(version=bank["version"] + 1, data_hex=data.hex(), data_sha256=sha(data))
    exact(row.get("fee_pool_after"), economy["fee_pool"], "native observed fee credit")
    exact(row.get("registry_version_after"), bank["version"], "native observed registry version update")
    exact(row.get("system_effect_ids"), [3] if used else [], "native observed system effect ids")


def business_transition(cell, index, objects):
    """Reconstruct successful Coin effects solely from the frozen operation."""
    caller, _, recipient = payment_parties(cell, index)
    transfer = cell["variant"].startswith("transfer-")
    events, created, deleted = [], [], []
    if transfer:
        amount, remaining = 1200, 0
        changed = [6 + i for i in range(cell["assets"])]
        for obj in objects:
            if obj["id"] in changed:
                obj["version"] += 1
                obj["owner"] = {"kind": "Address", "hex": recipient.to_bytes(32, "little").hex()}
    else:
        amount = 120
        merge = cell["variant"] == "merge-pay"
        remaining = 10000 - (index + 1) * (80 if merge else 120)
        base = next(o for o in objects if o["id"] == 6)
        data = uid(0, 6) + struct.pack("<Q", remaining)
        base.update(version=base["version"] + 1, data_hex=data.hex(), data_sha256=sha(data))
        if merge:
            deleted = [7 + index]
            objects[:] = [o for o in objects if o["id"] not in deleted]
        identity = 90091 + index
        created = [identity]
        objects.append(object_record(identity, COIN_TYPE, uid(index + 2, 1) + struct.pack("<Q", amount),
                                     {"kind": "Address", "hex": recipient.to_bytes(32, "little").hex()}))
        changed = sorted([6, identity] + deleted)
    operation = ("transfer-1", "transfer-3", "pay-change", "merge-pay").index(cell["variant"]) + 1
    events.append({"frame_id": 0, "contract_handle": 0, "event_type": operation,
                   "topics_hex": b"coin-business-v1".hex(),
                   "payload_hex": struct.pack("<IQQQQ", index, caller, recipient, amount, remaining).hex()})
    return {"changed_objects": changed, "created_objects": created, "deleted_objects": deleted,
            "events": events, "returned_hex": struct.pack("<I", amount).hex()}


def verify(cell, sequence, manifest=None):
    """Independently reconstruct native assets and fee pool in both run modes."""
    from workload_protocol import exact
    exact(sequence.get("workload_id"), "business", "not business execution")
    exact(sequence.get("business_model"), MODEL, "not native Coin v2 evidence")
    exact(sequence.get("business_fee_policy"), {
        "execution_default_fee_terms_id": 1, "actual_invoke_fee_terms_id": 2,
        "native_fee_asset_type_id": COIN_TYPE, "gas_price": 1, "deploy_charged": False},
        "Coin default/actual fee policy")
    diagnostic = sequence.get("diagnostic")
    require(type(diagnostic) is bool, "missing Coin diagnostic identity")
    exact(sequence.get("member_artifact_ids"), {"business_coin": 100}, "Coin package member identity")
    objects, gas, economy = initial_objects(cell), initial_gas(), initial_economy(cell)
    for field, expected in (("objects_genesis", objects), ("gas_accounts_genesis", gas), ("native_economy_genesis", economy)):
        exact(sequence.get(field), expected, f"native {field}")
    verify_conservation(sequence["objects_genesis"], sequence["gas_accounts_genesis"], sequence["native_economy_genesis"])
    rows = sequence["transactions"]
    require(len(rows) == TRANSACTIONS + 1 and rows[0]["role"] == "deploy", "native transaction count")
    deploy = rows[0]
    exact(deploy["receipt"]["raw_status"], "Committed", "native deployment rejected")
    exact(deploy["caller"], 42, "native deploy caller")
    exact(deploy["gas_payer"], None, "deployment has no native fee account")
    for field in ("changed_objects", "created_objects", "deleted_objects", "events"):
        exact(deploy["receipt"][field], [], f"deployment leaked {field}")
    # Current deployment publishes code without invoking the VM or fee path.
    # Preserve this product behavior instead of pretending deploy charges gas.
    exact(deploy["receipt"]["gas_consumed"], 0, "deployment charged unexpected gas")
    exact(deploy["fee_settlement"], None, "deployment charged unexpected fee")
    for field in ("fee_pool_before", "fee_pool_after", "registry_version_before", "registry_version_after"):
        exact(deploy.get(field), 0, f"deployment changed native accounting: {field}")
    exact(deploy.get("system_effect_ids"), [], "deployment changed native system objects")
    for field, expected in (("objects_before", objects), ("gas_accounts_before", gas), ("native_economy_before", economy)):
        exact(sequence.get(field), expected, f"native deployment {field}")
    exact(sequence.get("bindings_before"), [], "Coin hidden deployment binding")
    verify_conservation(sequence["objects_before"], sequence["gas_accounts_before"], sequence["native_economy_before"])
    last_end = deploy["service_end_ns"]
    for index, row in enumerate(rows[1:]):
        caller, payer, _ = payment_parties(cell, index)
        exact(row.get("caller"), caller, "Coin caller order")
        exact(row.get("gas_payer"), payer, "Coin payer order")
        exact(row["role"], "measure", "Coin row role")
        for key in ("module", "function", "resource_limit"):
            exact(row[key], cell[key], f"Coin step {key}")
        exact(row["payload_hex"], struct.pack("<I", index).hex(), "Coin requested round")
        exact(row.get("transaction_hex"), transaction_bytes(cell, index).hex(), "Coin trusted wire transaction")
        exact(row["imports"], inputs_for(cell, index), "Coin current input authority/version")
        start, end = row.get("transaction_start_ns"), row.get("transaction_end_ns")
        require(integer(start, last_end) and integer(end, start + 1)
                and start <= row["service_start_ns"] < row["service_end_ns"] <= end,
                "Coin whole-transaction timing boundary")
        last_end = end
        for field, expected in (("objects_before", objects), ("gas_accounts_before", gas), ("native_economy_before", economy)):
            exact(row.get(field), expected if diagnostic else None, f"Coin {field} continuity/probe exclusion")
        receipt = row["receipt"]
        for field, expected in (("raw_status", "Committed"), ("status", "Committed"),
                                ("transaction_id", index + 2), ("failure", None), ("cross_domain_calls", 0)):
            exact(receipt[field], expected, f"Coin receipt {field}")
        require(integer(receipt["native_instructions"], 1), "Coin missing Guest execution")
        expected_effects = business_transition(cell, index, objects)
        for field, expected in expected_effects.items():
            exact(receipt[field], expected, f"Coin complete {field}")
        exact(row.get("business_effect_ids"), sorted(set(expected_effects["changed_objects"])
              | set(expected_effects["created_objects"]) | set(expected_effects["deleted_objects"])),
              "Coin business effect inventory")
        event = bytes.fromhex(expected_effects["events"][0]["payload_hex"])
        exact(row.get("coin_payment"), struct.unpack_from("<Q", event, 20)[0], "Coin payment amount report")
        exact(row.get("coin_change"), struct.unpack_from("<Q", event, 28)[0], "Coin retained change report")
        settle_fee(objects, gas, economy, row, payer, cell["resource_limit"])
        verify_conservation(objects, gas, economy)
        for field, expected in (("objects_after", objects), ("gas_accounts_after", gas), ("native_economy_after", economy)):
            exact(row.get(field), expected if diagnostic else None, f"Coin {field} state/probe exclusion")
        if diagnostic:
            verify_conservation(row["objects_after"], row["gas_accounts_after"], row["native_economy_after"])
    for field, expected in (("objects_after", objects), ("gas_accounts_after", gas), ("native_economy_after", economy), ("bindings_after", [])):
        exact(sequence.get(field), expected, f"Coin final {field}")
    verify_conservation(sequence["objects_after"], sequence["gas_accounts_after"], sequence["native_economy_after"])
    return []
