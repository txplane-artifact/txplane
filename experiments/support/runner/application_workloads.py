"""Existing assets, not issuance: independent phase-5 business model."""
from copy import deepcopy
import struct

import sensitive_workloads as artifacts
from t6_scan import read, require, sha

SCHEMA = "txplane.application.plan.v3"


def plan(profile):
    from performance_stats import policy
    from e06_execution_budget import plan_fields
    # Reuse the established sampling validation, not its issuance business.
    artifacts.plan(profile)
    cells = []
    for count, name in ((1, "one"), (2, "two"), (3, "three")):
        for reject in (False, True):
            cells.append({"id": f"existing-transfer-{count}-" + ("rollback" if reject else "commit"),
                "family": "existing-transfer", "group": "failure-cost" if reject else "application",
                "module": "state", "function": "transfer_" + name, "parameters": ["u32"], "returns": ["u32"],
                "assets": count, "args": [int(reject)], "payload_hex": struct.pack("<I", int(reject)).hex(),
                "transactions": 2 if reject else 1, "recovery": int(reject),
                "resource_limit": 5_000_000, "security": None, "access": "WriteDelete",
                "expected": "Deny77" if reject else "Committed", "warmup_transactions": 0,
                "lifecycle": "genesis-assets-before-clock; batch transfer; optional rollback then retry",
                "object_slots": [{**artifacts.SLOT, "position": i, "policy_id": 3, "bound_state_key": i+1} for i in range(count)]})
    from application_market import cells as market_cells, scale_cells
    cells.extend(market_cells() + scale_cells())
    schedule = [{"cell_id": c["id"], "seed": seed, "repetition": r}
                for seed in profile["seeds"] for r in range(profile["repetitions"])
                for c in cells[r % len(cells):] + cells[:r % len(cells)]]
    sampling = {k: deepcopy(profile[k]) for k in ("warmup", "repetitions", "seeds")}
    if profile.get("name") == "e06-formal":
        sampling.update({k: deepcopy(profile[k]) for k in ("name", "sequence")})
        if "e06_execution" in profile:
            sampling["e06_execution"] = deepcopy(profile["e06_execution"])
    return {"schema": SCHEMA, "definition": {
        "id": "OPT004-APPLICATION-V3", "abi_suite_id": 7,
        "contract": "contract-examples/txplane_perf_sensitive", "modules": artifacts.MODULES,
        "genesis": "IDs 97+i; quantity=1200/count, serial=i; account 42; version 0",
        "recipients": "address little-endian(1000+i), 32 bytes",
        "fees": "gas object 90, account 42, initial u64::MAX, gas_price=1; includes rejected transactions",
        "market_contract": "contract-examples/txplane_perf_market",
        "market_model": "existing BASE/QUOTE balances; fixed price=2, swap fee=1 QUOTE; liquidation below 150%, 10% bonus, lot=20 QUOTE",
        "scope": "existing-asset transfer, swap, liquidation and rejection/recovery; NOT open-loop load or external price discovery"},
        "sampling": sampling, **plan_fields(profile),
        "cells": cells, "schedule": schedule,
        "report_policy": policy(cells, "application"), "science_pass": False}


def freeze(*args):
    return artifacts.freeze(*args)


def check_snapshot(directory):
    p = read(directory / "plan.json")
    require(p == plan(p["sampling"]), "application frozen plan changed")
    return artifacts.check_snapshot(directory)


def initial_assets(count, type_id):
    result = []
    for i in range(count):
        data = struct.pack("<QQ", 1200 // count, i)
        result.append({"id": 97+i, "version": 0, "type_id": type_id, "length": 16,
            "owner": {"kind": "Account", "id": 42}, "data_hex": data.hex(), "data_sha256": sha(data)})
    return result


def event_handle(sequence, receipt, member):
    """Resolve the expected emitter, not its position in a particular build.

    A secondary BPA member may be the root entry. Its ContractHandle comes
    from the transaction's loaded manifest order, not always slot zero.
    Missing or ambiguous identity evidence must not accept arbitrary emitters.
    """
    members = sequence.get("member_artifact_ids")
    require(isinstance(members, dict) and member in members and
            all(type(value) is int and 0 < value < 2**64 for value in members.values()) and
            len(set(members.values())) == len(members), "missing/ambiguous application member identities")
    observation = receipt.get("workload_observation")
    require(isinstance(observation, dict), "missing application load observation")
    loaded = observation.get("contract_artifact_ids")
    require(isinstance(loaded, list) and loaded and
            all(type(value) is int and value in members.values() for value in loaded) and
            len(set(loaded)) == len(loaded) and members[member] in loaded,
            "missing/ambiguous application emitter mapping")
    return loaded.index(members[member])


def verify(cell, sequence, manifest=None):
    """Reconstruct expected state without trusting guest output or change lists."""
    if cell["module"] == "market":
        from application_market import verify as verify_market
        return verify_market(cell, sequence, manifest=manifest)
    from workload_protocol import exact
    count = cell["assets"]
    prior = initial_assets(count, artifacts.state_type(sequence))
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    exact(sequence["objects_before"], prior, "assets were not present before clock")
    exact(sequence["gas_before"], gas, "unexpected fee genesis")
    rows = sequence["transactions"]
    exact(len(rows), cell["transactions"]+1, "application step count")
    exact(rows[0]["fee_settlement"], None, "unexpected deployment fee")
    for index, row in enumerate(rows[1:]):
        receipt = row["receipt"]
        rejected = bool(cell["recovery"] and index == 0)
        exact(receipt["raw_status"], "Rejected(InvalidEffect)" if rejected else "Committed", "application status")
        exact(row["objects_before"], prior, "asset continuity")
        exact(row["imports"], [{"id": a["id"], "version": a["version"], "access": "WriteDelete"} for a in prior],
              "missing or changed asset inputs")
        exact(row["gas_before"], gas, "fee continuity")
        used = receipt["gas_consumed"]
        require(type(used) is int and 0 < used <= cell["resource_limit"], "invalid charged gas")
        exact(row["fee_settlement"], {"gas_object_id": 90, "gas_used": used, "fee_amount": used},
              "fee is not gas * frozen unit price")
        gas = {**gas, "version": gas["version"]+1, "balance": gas["balance"]-used}
        exact(row["gas_after"], gas, "gas ledger debit/version")
        exact(receipt["created_objects"], [], "issuance occurred inside application")
        exact(receipt["deleted_objects"], [], "asset destroyed")
        expected = deepcopy(prior)
        if rejected:
            exact(receipt["returned_hex"], "", "rejected return leaked")
            exact(receipt["changed_objects"], [], "rejected ownership leaked")
            exact(receipt["events"], [], "candidate events persisted after rollback")
            failure = receipt["failure"]
            exact([failure["kind"], failure["error_code"], failure["message_hex"]],
                  ["UserPanic", 77, b"existing asset batch rollback".hex()], "wrong failure site")
            require(receipt["kcalls"] >= count*2+1, "missing transfer/event calls before abort")
        else:
            exact(receipt["failure"], None, "committed failure")
            exact(receipt["returned_hex"], struct.pack("<I", 1200).hex(), "returned quantity")
            exact(sorted(receipt["changed_objects"]), [97+i for i in range(count)], "wrong transfer effects")
            handle = event_handle(sequence, receipt, cell["module"])
            expected_events = []
            for i, asset in enumerate(expected):
                asset["owner"] = {"kind": "Address", "hex": (1000+i).to_bytes(32, "little").hex()}
                asset["version"] += 1
                expected_events.append({"frame_id": 0, "contract_handle": handle, "event_type": 1,
                    "topics_hex": "", "payload_hex": struct.pack("<QQQ", i, 1200//count, 1000+i).hex()})
            exact(receipt["events"], expected_events, "missing/extra/reordered business events")
        exact(row["objects_after"], expected, "ownership, quantity, serial or rollback mismatch")
        exact(sum(struct.unpack("<QQ", bytes.fromhex(o["data_hex"]))[0] for o in expected), 1200,
              "asset conservation")
        prior = expected
    exact(sequence["objects_after"], prior, "final application ledger")
    exact(sequence["gas_after"], gas, "final fee ledger")
    return []
