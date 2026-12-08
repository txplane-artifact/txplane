"""Existing-balance market fixture and independent, integer-only business oracle."""
from copy import deepcopy
import struct
import subprocess

from t6_scan import encoded, inside, require, sha
from sensitive_workloads import SLOT, entry_metadata, manifest_from_abi, packer, state_type

BUILD_FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "makefile",
               "config_abi_v2.mk", "module_artifacts.mk", ".cargo/config.toml",
               ".platform/riscv32im-unknown-linux-musl.json", ".platform/txplane-domain.ld")
MEMBER_FILES = ("Cargo.toml", "build.rs", "makefile", "src/lib.rs", "out/package.abi",
                "out/market.so", "out/market.so.provenance.json", "out/market_struct_layouts.yaml")
BURN_FILES = tuple(name.replace("market.so", "market_burn.so").replace("market_struct", "market_burn_struct") for name in MEMBER_FILES)


def member_ids(bpa_sha256):
    """Independent chain member-ID derivation from frozen package bytes, not result IDs."""
    identity = b"txplane-suite2-bpa-member-v1\0" + bytes.fromhex(bpa_sha256) + struct.pack("<I", 1) + b"market_burn"
    value = 0xcbf29ce484222325
    for byte in identity:
        value = ((value ^ byte) * 0x100000001b3) & (2**64-1)
    return {"market": 100, "market_burn": value | (1 << 63)}


def cells():
    result = []
    for name, function, amount, genesis, expected, recovery in (
        ("swap-commit", "swap", 10, "market", "Committed", None),
        ("swap-rollback", "swap_then_abort", 10, "market", "Deny77", "swap"),
        ("swap-invalid", "swap", 0, "market", "Deny78", "swap"),
        ("liquidate-commit", "liquidate", 20, "market", "Committed", None),
        ("liquidate-rollback", "liquidate_then_abort", 20, "market", "Deny77", "liquidate"),
        ("liquidate-healthy", "liquidate", 20, "market-healthy", "Deny78", "swap"),
        ("liquidate-boundary", "liquidate", 20, "market-boundary", "Deny78", "swap"),
    ):
        result.append({"id": "market-"+name, "family": "liquidation" if name.startswith("liquidate") else "swap",
            "group": "application" if expected == "Committed" else "failure-cost",
            "module": "market", "function": function, "parameters": ["u32"], "returns": ["u32"],
            "assets": 3, "args": [amount], "payload_hex": struct.pack("<I", amount).hex(),
            "transactions": 1+bool(recovery), "recovery": int(bool(recovery)),
            "recovery_function": recovery, "recovery_payload_hex": struct.pack("<I", 20 if recovery == "liquidate" else 10).hex(),
            "genesis": genesis, "resource_limit": 5_000_000, "security": None,
            "access": "Write", "expected": expected, "warmup_transactions": 0,
            "lifecycle": "existing wallet/pool/position before clock; business operation; optional recovery",
            "object_slots": [{**SLOT, "position": 0, "policy_id": 2, "bound_state_key": 0}] +
                [{**SLOT, "position": i, "source": "domain_bound", "policy_id": 2**32-1,
                  "bound_state_key": i} for i in (1, 2)]})
    return result


def required_extra():
    return {"artifacts/market.bpa", "diagnostics/market.disassembly.txt"} | {
        f"market/build/{name}" for name in BUILD_FILES} | {
        f"market/member/{name}" for name in MEMBER_FILES} | {f"market/burn/{name}" for name in BURN_FILES}


def scale_cells():
    # Workload length, not a larger asset population or concurrent users.
    base = cells()[0]
    return [{**base, "id": f"market-swap-series-{count}", "transactions": count,
             "args": [1], "payload_hex": "01000000",
             "lifecycle": "same ledger; existing three assets; sequential swaps; no issuance"}
            for count in (8, 32)]


def metadata_entries(path, selected):
    meta = manifest_from_abi(path)
    require(meta.get("creatable_object_types") == [7], "market must declare its state type")
    require(meta["bound_objects"] == [
        {"object_id": 98, "bound_state_key": 1, "access": "write"},
        {"object_id": 99, "bound_state_key": 2, "access": "write"}], "market binding changed")
    return {c["id"]: entry_metadata(meta, c) for c in selected["cells"] if c["module"] == "market"}


def freeze_extra(save, source_root, selected, bpa_packer, objdump, temporary):
    source = inside(source_root, selected["definition"]["market_contract"])
    for name in BUILD_FILES:
        save("market/build/"+name, (source / name).read_bytes())
    copied = None
    for name in MEMBER_FILES:
        path = save("market/member/"+name, (source / "modules/market" / name).read_bytes())
        if name == "out/package.abi":
            copied = path.parent.parent
    burn = None
    for name in BURN_FILES:
        path = save("market/burn/"+name, (source / "modules/market_burn" / name).read_bytes())
        if name == "out/package.abi": burn = path.parent.parent
    bpa = save("artifacts/market.bpa", (source / "out/txplane_perf_market.bpa").read_bytes())
    packer(bpa_packer, "verify", "-i", bpa)
    candidate = temporary / "market.bpa"
    packer(bpa_packer, "pack", "--module", copied, "--module", burn, "-o", candidate)
    require(candidate.read_bytes() == bpa.read_bytes(), "market BPA/metadata stale")
    save("diagnostics/market.disassembly.txt",
         subprocess.check_output([str(objdump), "-d", str(copied / "out/market.so")]))
    return metadata_entries(copied / "out/package.abi", selected)


def check_extra(directory, selected, manifest):
    entries = metadata_entries(directory / "market/member/out/package.abi", selected)
    for key, value in entries.items():
        require(encoded(manifest["entries"][key]) == encoded(value), "market entry derivation changed")


def initial_objects(genesis, type_id):
    debt = 40 if genesis == "market-healthy" else 100
    collateral = 75 if genesis == "market-boundary" else 50
    result = []
    for index, values in enumerate(((100, 1200), (600, 2000), (debt, collateral, 2, 0))):
        data = struct.pack("<"+"Q"*len(values), *values)
        result.append({"id": 97+index, "version": 0, "type_id": type_id, "length": len(data),
            "owner": {"kind": "Account" if index == 0 else "Contract", "id": 42 if index == 0 else 100},
            "data_hex": data.hex(), "data_sha256": sha(data)})
    return result


def verify(cell, sequence, *, per_transaction_snapshots=True, manifest=None):
    from workload_protocol import exact
    prior = initial_objects(cell["genesis"], state_type(sequence, "market"))
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    exact(sequence["member_artifact_ids"], member_ids(sequence["bpa_sha256"]), "unexpected market identity")
    exact(sequence["objects_before"], prior, "market not funded before timing")
    exact(sequence["gas_before"], gas, "market fee genesis")
    rows = sequence["transactions"]
    exact(len(rows), cell["transactions"]+1, "market sequence truncated")
    exact(rows[0]["fee_settlement"], None, "deployment fee changed")
    for index, row in enumerate(rows[1:]):
        receipt = row["receipt"]
        rejected = index == 0 and cell["expected"] != "Committed"
        exact(receipt["raw_status"], "Rejected(InvalidEffect)" if rejected else "Committed", "market status")
        exact(row["objects_before"], prior if per_transaction_snapshots else None, "market state continuity")
        exact(row["imports"], [{"id": 97, "version": prior[0]["version"], "access": "Write"}],
              "only caller wallet may be a transaction input")
        exact(row["gas_before"], gas if per_transaction_snapshots else None, "market fee continuity")
        used = receipt["gas_consumed"]
        require(type(used) is int and 0 < used <= cell["resource_limit"], "invalid market gas")
        exact(row["fee_settlement"], {"gas_object_id": 90, "gas_used": used, "fee_amount": used}, "market gas fee")
        gas = {**gas, "version": gas["version"]+1, "balance": gas["balance"]-used}
        exact(row["gas_after"], gas if per_transaction_snapshots else None, "market gas debit")
        exact(receipt["created_objects"], [], "market issued an object")
        exact(receipt["deleted_objects"], [], "market destroyed an object")
        expected = deepcopy(prior)
        if rejected:
            exact(receipt["returned_hex"], "", "rejected market return leaked")
            exact(receipt["changed_objects"], [], "rejected market write leaked")
            exact(receipt["events"], [], "rejected market event leaked")
            message = (b"market writes rollback" if cell["expected"] == "Deny77" else
                       b"position is healthy" if cell["genesis"] != "market" else b"market request rejected")
            failure = receipt["failure"]
            exact([failure["kind"], failure["error_code"], failure["message_hex"]],
                  ["UserPanic", int(cell["expected"][4:]), message.hex()], "wrong market rejection site")
        else:
            recovery = bool(index and cell["recovery"])
            function = cell["recovery_function"] if recovery else cell["function"]
            amount = int.from_bytes(bytes.fromhex(cell["recovery_payload_hex"]), "little") if recovery else cell["args"][0]
            wallet, pool = [list(struct.unpack("<QQ", bytes.fromhex(o["data_hex"]))) for o in prior[:2]]
            debt, collateral, price, fees = struct.unpack("<QQQQ", bytes.fromhex(prior[2]["data_hex"]))
            liquidate = function == "liquidate"
            if liquidate:
                require(2*collateral*price < 3*debt and amount % 20 == 0 and amount <= debt,
                        "model forbids this liquidation")
                base, quote, fee = amount*11//(price*10), amount, 0
                debt, collateral = debt-amount, collateral-base
            else:
                base, quote, fee = amount, price*amount+1, 1
                require(base <= pool[0]-collateral, "swap consumed pledged collateral")
                fees += fee
            wallet = [wallet[0]+base, wallet[1]-quote]
            pool = [pool[0]-base, pool[1]+quote]
            require(min(wallet+pool+[debt, collateral]) >= 0, "negative market balance")
            exact([wallet[i]+pool[i] for i in range(2)], [700, 3200], "per-asset conservation")
            for obj, values in zip(expected, (wallet, pool, [debt, collateral, price, fees])):
                data = struct.pack("<"+"Q"*len(values), *values)
                obj.update(data_hex=data.hex(), data_sha256=sha(data), version=obj["version"]+1)
            exact(receipt["failure"], None, "successful market failure")
            exact(receipt["returned_hex"], struct.pack("<I", base).hex(), "market return")
            exact(sorted(receipt["changed_objects"]), [97, 98, 99], "market write set")
            exact(receipt["events"], [{"frame_id": 0, "contract_handle": 0, "event_type": 2,
                  "topics_hex": "", "payload_hex": struct.pack("<QQQQQ", liquidate, base, quote, fee, debt).hex()}],
                  "market event/fee/debt mismatch")
        exact(row["objects_after"], expected if per_transaction_snapshots else None, "market ownership/balance/position/rollback mismatch")
        prior = expected
    exact(sequence["objects_after"], prior, "market final ledger")
    exact(sequence["gas_after"], gas, "market final gas ledger")
    return []
