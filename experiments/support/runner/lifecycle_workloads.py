"""Bounded same-ledger lifecycle pilots, deliberately not an hours-long stress claim."""
from copy import deepcopy
import struct

import sensitive_workloads as artifacts
from t6_scan import encoded, read, require, sha

SCHEMA = "txplane.lifecycle.plan.v1"


def plan(profile):
    from performance_stats import policy
    from e06_execution_budget import plan_fields
    base = {c["id"]: c for c in artifacts.plan(profile)["cells"]}
    cells = []
    def add(source, identity, **updates):
        cell = deepcopy(base[source])
        cell.update(id=identity, **updates)
        cells.append(cell)
    add("minimal", "minimal", transactions=32, lifecycle="same-process-fixed-work-pilot")
    for n in (32, 256):
        add("updates-1", f"persistent-updates-{n}", transactions=n,
            lifecycle="same-ledger-fixed-one-page-pilot")
    for source, name in (("early-1-reject", "early"), ("late-1-reject", "late"), ("depth-4-oog", "deep")):
        add(source, f"recovery-{name}", transactions=5, recovery=4,
            lifecycle="same-ledger-failure-plus-four-followups")
    for genesis in ("plain", "rw-zero"):
        add("minimal", f"recovery-control-{genesis}", transactions=5, recovery=4,
            genesis_kind=genesis, pages=1, group="failure-control",
            lifecycle="same-ledger-control-plus-four-followups")
    cells[-1]["security"] = "early-reject"
    add("minimal", "recovery-control-late", transactions=5, recovery=4,
        security="late-reject", group="failure-control", lifecycle="same-ledger-control-plus-four-followups")
    for count in (1, 4, 8):
        add("create-1", f"distribution-{count}", family="distribution", function="distribute",
            args=[count], payload_hex=struct.pack("<I", count).hex(), transactions=8,
            lifecycle="same-ledger-asset-growth-pilot", group="application")
    sampling = {k: deepcopy(profile[k]) for k in ("warmup", "repetitions", "seeds")}
    if profile.get("name") == "e06-formal":
        sampling.update({k: deepcopy(profile[k]) for k in ("name", "sequence")})
        if "e06_execution" in profile:
            sampling["e06_execution"] = deepcopy(profile["e06_execution"])
    schedule = [{"cell_id": c["id"], "seed": seed, "repetition": r}
                for seed in profile["seeds"] for r in range(profile["repetitions"])
                for c in cells[r % len(cells):] + cells[:r % len(cells)]]
    return {"schema": SCHEMA, "definition": {"id": "OPT004-LIFECYCLE-PILOT-V1", "abi_suite_id": 7,
            "contract": "contract-examples/txplane_perf_sensitive", "modules": artifacts.MODULES,
            "scope": "bounded pilots; retains receipts/IDs; no leak-free, eviction or swap claim"},
            "sampling": sampling, **plan_fields(profile),
            "cells": cells, "schedule": schedule,
            "report_policy": policy(cells, "lifecycle"), "science_pass": False}


def freeze(*args):
    return artifacts.freeze(*args)


def profile_from_snapshot(plan_snapshot):
    """Reconstruct profile inputs that affect a frozen lifecycle grid."""
    profile = dict(plan_snapshot["sampling"])
    sequence = next((cell.get("success_sequence") or cell.get("failure_sequence")
                     for cell in plan_snapshot["cells"]
                     if cell.get("success_sequence") or cell.get("failure_sequence")), None)
    if sequence:
        profile["name"] = "e06-formal"
        profile["sequence"] = {"warmup_transactions": sequence["warmup"],
                                "measured_transactions": sequence["measure"]}
        if "e06_execution" in plan_snapshot.get("sampling", {}):
            profile["e06_execution"] = plan_snapshot["sampling"]["e06_execution"]
    return profile


def check_snapshot(directory):
    p = read(directory / "plan.json")
    require(p == plan(profile_from_snapshot(p)), "lifecycle frozen grid changed")
    return artifacts.check_snapshot(directory)


def verify(cell, sequence, manifest):
    from workload_protocol import check_business, exact
    rows = sequence["transactions"][1:]
    require(len(rows) == cell["transactions"], "incomplete lifecycle")
    samples = sequence.get("resource_samples", [])
    require(samples and samples[0]["transaction_id"] == 1
            and samples[-1]["transaction_id"] == len(rows)+1, "missing lifecycle resource endpoints")
    expected_positions = [1] + [i+2 for i,r in enumerate(rows)
                               if i % 16 == 0 or i+1 == len(rows) or r["role"] == "recovery"]
    exact([s["transaction_id"] for s in samples], expected_positions, "resource positions omitted/duplicated")
    for row in sequence["transactions"]:
        require(row.get("host_cost", {}).get("schema") == "txplane.host-cost.v1", "missing real Host cost observations")
        require(row["host_cost"]["rows"], "empty Host cost observations")
    for sample in samples:
        n = sample["transaction_id"]
        exact(sample["runner_history_counts"], [n, n], "history accounting differs")
        exact(sample["driver_buffered_receipts"], n, "buffer accounting differs")
    if cell["family"] == "distribution":
        prior = []
        for row in rows:
            exact(row["objects_before"], prior, "distribution reset state")
            receipt = row["receipt"]
            exact(receipt["returned_hex"], struct.pack("<I", 1024).hex(), "supply mismatch")
            exact([receipt["events"], receipt["deleted_objects"], row["imports"]], [[], [], []], "unexpected effects")
            ids = receipt["created_objects"]
            require(len(ids) == cell["args"][0] and len(set(ids)) == len(ids), "bad batch population")
            require(not set(ids) & {o["id"] for o in prior}, "reused object identity")
            added = [o for o in row["objects_after"] if o["id"] in ids]
            exact(sorted(receipt["changed_objects"]), sorted(ids), "wrong ownership effects")
            exact([o for o in row["objects_after"] if o["id"] not in ids], prior, "older distribution mutated")
            expected = sorted(struct.pack("<QQ", 1024 // len(ids), 42+i).hex() for i in range(len(ids)))
            exact(sorted(o["data_hex"] for o in added), expected, "asset value/recipient mismatch")
            for o in added:
                quantity, owner = struct.unpack("<QQ", bytes.fromhex(o["data_hex"]))
                exact([o["type_id"], o["version"], o["length"], o["owner"], o["data_sha256"]],
                      [7, 0, 16, {"kind": "Address", "hex": owner.to_bytes(32, "little").hex()},
                       sha(bytes.fromhex(o["data_hex"]))], "asset ledger mismatch")
            prior = row["objects_after"]
        exact(sequence["objects_after"], prior, "final distribution differs")
        return []
    if cell["id"].startswith("recovery-control-"):
        # Control keeps exactly the same logical state as early DENY, without
        # importing/writing it; never erase the zero genesis to fit an oracle.
        before = sequence["objects_before"]
        if cell.get("genesis_kind") == "rw-zero":
            require(len(before) == 1 and before[0]["data_hex"] == bytes(4096).hex(), "control genesis")
        else:
            exact(before, [], "plain control genesis")
        for row in rows:
            exact(row["objects_before"], before, "control state before")
            exact(row["objects_after"], before, "control state after")
            exact([row["receipt"][k] for k in ("returned_hex", "events", "changed_objects", "created_objects", "deleted_objects")],
                  ["", [], [], [], []], "control effects")
            observed = row["receipt"]["workload_observation"]["security_invocations"]
            require(observed and observed["error"] is None, "missing control SECURITY observer")
            if cell["security"]:
                spec = artifacts.security_spec(cell["security"])
                require(len(observed["calls"]) == 1, "control hook not actually called")
                call = observed["calls"][0]
                exact([call["module_id"], call["config_hex"], call["abi_status"], call["output_hex"]],
                      [spec["module_id"], spec["config_hex"], 0, "0100000000000000"], "wrong control ALLOW")
                require(len(call["config_byte_reads"]) == 4 and all(n > 0 for n in call["config_byte_reads"]),
                        "control config unconsumed")
            else:
                exact(observed["calls"], [], "unexpected control SECURITY")
        exact(sequence["objects_after"], before, "control endpoint")
        return []
    return check_business({"schema": "txplane.sensitive.plan.v1"}, cell, sequence, manifest)
