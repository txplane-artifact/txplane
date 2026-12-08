"""Versioned phase-3 instruction/object work shapes; reuse the production driver.

The v1 sensitive plan is unchanged. This plan adds entries to the same source
workspace, but freezes a new BPA hash and explicit workload identity.
"""
from copy import deepcopy
import struct

import sensitive_workloads as artifacts
from sensitive_evidence import decode, member_view
from t6_scan import encoded, require, sha

DEFINITION = {"id": "OPT004-SHAPES-V1", "version": 1, "abi_suite_id": 7,
    "contract": "contract-examples/txplane_perf_sensitive", "modules": artifacts.MODULES,
    "compute_iterations": [1000, 10000], "compute_modes": ["integer", "muldiv", "branch", "expanded"],
    "pages": [1, 4, 16, 64], "memory_modes": ["sequential-read", "permuted-read", "permuted-increment", "same-store", "sparse-increment"],
    "objects": [1, 4, 8], "seed": 7, "scope": "bounded instruction and imported RW object shapes; no runtime eviction or application claim"}


def plan(profile):
    from performance_stats import policy
    require(profile["warmup"] == 0 and type(profile["repetitions"]) is int and profile["repetitions"] > 0
            and profile["seeds"] and len(set(profile["seeds"])) == len(profile["seeds"]), "invalid shapes sampling")
    cells = []
    def add(identity, family, module, function, args, **extra):
        cells.append({"id": identity, "family": family, "group": "normal", "module": module,
            "function": function, "args": args, "parameters": ["u32"] * len(args), "returns": ["u32"],
            "payload_hex": b"".join(a.to_bytes(4, "little") for a in args).hex(), "resource_limit": 20_000_000,
            "transactions": 1, "warmup_transactions": 0, "lifecycle": "fresh-ledger-first-invoke", "security": None, **extra})
    for mode, name in enumerate(DEFINITION["compute_modes"]):
        for n in DEFINITION["compute_iterations"]:
            add(f"shape-{name}-{n}", "compute-shape", "bench", "compute_shape", [n, mode, 7], variant=name)
    for pages in DEFINITION["pages"]:
        for mode, name in enumerate(DEFINITION["memory_modes"]):
            add(f"imported-{pages}-{name}", "imported-memory", "state", "scan", [mode], pages=pages, objects=1,
                modes=[mode], variant=name, initialization="genesis outside service window", memory_kind="imported RW object")
    for count in DEFINITION["objects"]:
        add(f"mixed-objects-{count}", "multi-object", "state", "scan", [2], pages=1, objects=count,
            modes=[2, 0, 3, 4, 1, 2, 0, 3], transactions=8,
            lifecycle="same-ledger-eight-transactions-current-object-versions", variant="rotating-rw")
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": rep}
        for seed in profile["seeds"] for rep in range(profile["repetitions"])
        for cell in cells[rep % len(cells):] + cells[:rep % len(cells)]]
    return {"schema": "txplane.shape.plan.v1", "definition": deepcopy(DEFINITION), "definition_sha256": sha(encoded(DEFINITION)),
        "cells": cells, "schedule": schedule, "report_policy": policy(cells, "shape"), "science_pass": False}


def freeze(*args):
    return artifacts.freeze(*args)


def check_snapshot(directory):
    result = artifacts.check_snapshot(directory)
    from t6_scan import read
    selected = read(directory / "plan.json")
    require(selected["definition"] == DEFINITION and selected["schema"] == "txplane.shape.plan.v1", "shape identity changed")
    words = artifacts.function_words((directory / "members/bench/out/bench.so").read_bytes(), "perf_compute_shape")
    # Inspect only the exact file-backed RX function, not following functions
    # accidentally included by textual objdump splitting.
    require(all(any(word & mask == value for word in words) for mask, value in (
        (0xfe00707f, 0x02000033), (0xfe00707f, 0x02005033),
        (0xfe00707f, 0x00004033), (0x7f, 0x63))), "shape mix missing from RV32 function")
    return result


def compute(n, mode, value):
    mask = (1 << 32) - 1
    def step(v):
        v ^= (v << 13) & mask
        v ^= v >> 17
        return v ^ ((v << 5) & mask)
    for i in range(n):
        if mode == 1:
            value = (value * 1664525 + i) & mask
            value ^= value // (i % 32 + 1)
        else:
            for _ in range(8 if mode == 3 else 1): value = step(value)
            if mode == 2:
                value = ((value + i) & mask) if value % 2 == 0 else (((value << 7) & mask) | (value >> 25)) ^ i
    return value


def access_plan(pages, mode, before):
    """Full logical state plus an independent ordered access oracle."""
    words = pages * 1024
    data = list(struct.unpack(f"<{words}I", before))
    index, total, rows = 7 & (words - 1), 0, []
    for i in range(pages if mode == 4 else words):
        index = i if mode == 0 else i*1024 if mode == 4 else (index*1664525+1013904223) % words
        value = data[index]
        rows.append((index*4, 4, 0, value))
        if mode >= 2:
            value = (value + int(mode in (2, 4))) & 0xffffffff
            rows.append((index*4, 4, 1, value))
            data[index] = value
        total = (total + value) & 0xffffffff
    return total, struct.pack(f"<{words}I", *data), rows


def updated_object(before, data, mode):
    # ledger_bridge::untouched_updates queries the VM's object watch. Pure RW
    # reads are filtered; same-value stores are writes, not byte-diff no-ops.
    return {**before, "version": before["version"] + int(mode >= 2),
            "data_hex": data.hex(), "data_sha256": sha(data)}


def verify(cell, sequence, manifest):
    from workload_protocol import exact
    rows = sequence["transactions"][1:]
    require(len(rows) == cell["transactions"], "wrong shapes transaction count")
    prior = sequence["objects_before"]
    if cell["family"] == "compute-shape":
        exact(prior, [], "compute must not import state")
    else:
        from sensitive_workloads import state_type
        type_id = state_type(sequence)
        require(len(prior) == cell["objects"] and len({o["id"] for o in prior}) == cell["objects"], "wrong object count")
        for o in prior:
            exact(o, {"id": o["id"], "version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": type_id,
                "length": cell["pages"] * 4096, "data_hex": bytes(cell["pages"]*4096).hex(),
                "data_sha256": sha(bytes(cell["pages"]*4096))}, "wrong bounded genesis")
    for i, row in enumerate(rows):
        r = row["receipt"]
        exact(row["objects_before"], prior, "object history reset")
        exact(r["events"], [], "unexpected events")
        exact([r["created_objects"], r["deleted_objects"], r["cross_domain_calls"]], [[], [], 0], "unexpected business effects/calls")
        if cell["family"] == "compute-shape":
            value = compute(*cell["args"])
            exact(row["imports"], [], "unexpected compute import")
            exact(r["changed_objects"], [], "compute changed objects")
            after = []
        else:
            index, mode = i % cell["objects"], cell["modes"][i]
            o = prior[index]
            value, data, expected = access_plan(cell["pages"], mode, bytes.fromhex(o["data_hex"]))
            exact(row["imports"], [{"id": o["id"], "version": o["version"], "access": "Write"}], "wrong object/version/access")
            exact(row["payload_hex"], mode.to_bytes(4, "little").hex(), "wrong scan mode")
            evidence = r["workload_observation"]["user_execution"]
            trace = decode(evidence)
            view, base = member_view(evidence, sequence, "state")
            region = manifest["shape_ranges"]["object_scan"]
            leaf = [(pc-base-region["rva"], a, w, s, x) for v, pc, a, w, s, x, physical in trace
                if v == view and base+region["rva"] <= pc < base+region["rva"]+region["size"]]
            words = manifest["shape_ranges"]["object_scan_words"]
            stack_pcs = {i*4 for i, word in enumerate(words) if word & 127 in (3, 35) and (word >> 15) & 31 == 2}
            stack = [r for r in leaf if r[0] in stack_pcs]
            require(len(stack) == len(stack_pcs) and {r[0] for r in stack} == stack_pcs,
                    "missing/repeated compiler stack accesses")
            require(sorted(r[1:3]+r[4:] for r in stack if r[3]) == sorted(r[1:3]+r[4:] for r in stack if not r[3]),
                    "compiler spills not restored")
            actual = [r[1:] for r in leaf if r[0] not in stack_pcs]
            require(actual, "no retired object scan")
            # Exclude only proven SP-relative spill instructions from this ELF,
            # checking their paired restores, never an address-selected subset.
            address = actual[0][0] - expected[0][0]
            require(address >= 0 and address % 4096 == 0, "unaligned object projection")
            require(all(not (address <= r[1] < address+cell["pages"]*4096) for r in stack), "stack aliases object projection")
            exact(actual, [(address+a, w, s, x) for a, w, s, x in expected], "retired scan order/values/stores differ")
            after = deepcopy(prior)
            after[index] = updated_object(o, data, mode)
            exact(r["changed_objects"], [o["id"]] if mode >= 2 else [], "wrong write attribution")
        exact(r["returned_hex"], value.to_bytes(4, "little").hex(), "wrong shapes result")
        exact(row["objects_after"], after, "wrong shapes state")
        prior = after
    exact(sequence["objects_after"], prior, "wrong final state")
    return []
