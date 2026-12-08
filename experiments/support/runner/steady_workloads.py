"""Versioned financial analytics over stable private snapshots; ordinary RV32 contracts.

Initialization is measured. No backend-specific guest branch, host computation,
mapping shortcut, persistent update or performance admission is implied.
"""
from copy import deepcopy
from itertools import zip_longest
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha
from business_workloads import BUILD_FILES, member_files
from sensitive_workloads import symbol_range, function_range

SCHEMA = "txplane.steady.plan.v1"
CONTRACT = "contract-examples/txplane_perf_steady"
MODULES = ("bench",)
CASES = (("steady-portfolio-risk", "portfolio_risk", 16),
         ("steady-orderbook-quote", "orderbook_quote", 64),
         ("steady-portfolio-risk-4", "portfolio_risk", 4),
         ("steady-portfolio-risk-8", "portfolio_risk", 8),
         ("steady-orderbook-quote-16", "orderbook_quote", 16),
         ("steady-orderbook-quote-32", "orderbook_quote", 32))


SWEEP_ASSETS = (1, 2, 4, 8, 16, 32)
SWEEP_REUSES = (1, 2, 4, 8, 16)
# Predetermined grid plus a longer 16-asset run and the remaining equal-read
# controls. Every point is reported, including Software wins and overlaps.
SWEEP_POINTS = tuple((a, n) for a in SWEEP_ASSETS for n in SWEEP_REUSES) + ((1, 128), (2, 64), (4, 32), (16, 32))
SWEEP_CASES = tuple((f"steady-risk-a{a:02d}-r{n:03d}", a, n) for a, n in SWEEP_POINTS)


# Predeclared candidate-growth curves. Keep the existing grids and defaults.
# The bound also keeps complete retired-access evidence within its fixed cap.
REBALANCE_ASSETS = (4, 8, 16, 32)
REBALANCE_REUSES = (1, 2, 3, 4, 6, 8, 12, 16, 24, 32)
REBALANCE_POINTS = tuple((a, n) for a in REBALANCE_ASSETS for n in REBALANCE_REUSES if a*n <= 256)
REBALANCE_CASES = tuple((f"steady-rebalance-a{a:02d}-r{n:03d}", a, n) for a, n in REBALANCE_POINTS)


def rebalance_weights(assets, candidates):
    """Caller fixture: distinct fully invested allocations, same 10,000 bp budget."""
    result, random = [], 0x51a7
    while len(result) < candidates:
        raw = []
        for _ in range(assets):
            random = (random * 1664525 + 1013904223) & 0xffffffff
            raw.append(1 + (random >> 16) % 1000)
        total = sum(raw)
        row = [1 + x * (10000-assets) // total for x in raw]
        row[0] += 10000 - sum(row)
        if row not in result:
            result.append(row)
    return result


def rebalance_payload(assets, candidates, limit=1500):
    data = bytearray(8192)
    struct.pack_into('<4I', data, 0, 1, assets, candidates, limit)
    for index, row in enumerate(rebalance_weights(assets, candidates)):
        struct.pack_into('<'+'I'*assets, data, 16+index*128, *row)
    return bytes(data)


def rebalance_prices():
    """Independent scalar model of the deterministic simulated feed fixture."""
    matrix = []
    for asset in range(32):
        state, price, row = (7 ^ (((asset+1)*2654435761) & 0xffffffff)), 10000, [10000]
        for timestamp in range(1, 1024):
            state = (state*1664525+1013904223) & 0xffffffff
            change = ((state >> 16) % 81)-40 + (-10 if timestamp % 128 < 16 else 2) + asset % 5 - 2
            price = min(15000, max(5000, price+change))
            row.append(price)
        matrix.append(row)
    return matrix


def rebalance_answer(payload):
    version, assets, count, limit = struct.unpack_from('<4I', payload)
    require(version == 1 and assets in (2,4,8,16,32) and 0 < count <= 32
            and assets*count <= 256 and limit <= 10000 and len(payload)==8192, 'rebalance parameters')
    prices = rebalance_prices()
    risks = []
    for candidate in range(count):
        weights = struct.unpack_from('<32I', payload, 16+candidate*128)
        require(sum(weights)==10000 and all(0<w<=10000 for w in weights[:assets])
                and not any(weights[assets:]), 'rebalance budget/weights')
        values = [sum(weights[a]*prices[a][t] for a in range(assets))//10000 for t in range(1024)]
        from itertools import accumulate
        risks.append(max((p-v)*10000//p for p,v in zip(accumulate(values,max), values)))
    eligible = [(risk,index) for index,risk in enumerate(risks) if risk<=limit]
    if not eligible:
        return 0xffffffff
    risk,index = min(eligible)
    return (index<<16)|risk


def plan(profile):
    from performance_stats import policy
    require(type(profile.get("warmup")) is int and profile["warmup"] == 0,
            "steady v1 requires explicit eight-call sampling")
    require(integer(profile.get("repetitions"), 1) and isinstance(profile.get("seeds"), list)
            and profile["seeds"] and all(integer(s) for s in profile["seeds"])
            and len(set(profile["seeds"])) == len(profile["seeds"]), "invalid steady sampling")
    cells = [{"id": identity, "family": "steady-memory", "group": "normal",
              "module": "bench", "function": function, "args": [count, 7],
              "parameters": ["u32", "u32"], "returns": ["u32"],
              "payload_hex": struct.pack("<II", count, 7).hex(), "resource_limit": 20000000,
              "transactions": 8, "warmup_transactions": 0, "security": None,
              "lifecycle": "new-session-private-snapshot-initialized-inside-entry"}
             for identity, function, count in CASES]
    for identity, assets, scenarios in SWEEP_CASES:
        args = [assets, scenarios, 7]
        cells.append({"id": identity, "family": "steady-memory", "group": "normal",
                      "module": "bench", "function": "portfolio_risk_sweep", "args": args,
                      "parameters": ["u32", "u32", "u32"], "returns": ["u32"],
                      "payload_hex": struct.pack("<III", *args).hex(), "resource_limit": 20000000,
                      "transactions": 8, "warmup_transactions": 0, "security": None,
                      "sweep": {"assets": assets, "reuse_count": scenarios,
                                "active_read_pages": assets, "snapshot_pages": 32,
                                "snapshot_writes": 32768, "valuation_reads": assets * scenarios * 1024},
                      "lifecycle": "new-session-private-snapshot-initialized-inside-entry"})
    for identity, assets, candidates in REBALANCE_CASES:
        cells.append({"id": identity, "family": "steady-memory", "group": "normal", "module": "bench",
                      "function": "rebalance_batch", "args": [assets, candidates, 1500],
                      "parameters": ["fixed_bytes:8192"], "returns": ["u32"],
                      "payload_hex": rebalance_payload(assets, candidates).hex(), "resource_limit": 20000000,
                      "transactions": 8, "warmup_transactions": 0, "security": None,
                      "sweep": {"assets": assets, "reuse_count": candidates,
                                "active_read_pages": assets, "snapshot_pages": 32,
                                "snapshot_writes": 32768, "valuation_reads": assets*candidates*1024},
                      "lifecycle": "new-session-private-simulated-feed-and-distinct-caller-allocations"})
    sampling = {key: deepcopy(profile[key]) for key in ("warmup", "repetitions", "seeds")}
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": rep}
                for seed in sampling["seeds"] for rep in range(sampling["repetitions"])
                for cell in cells[rep % len(cells):] + cells[:rep % len(cells)]]
    return {"schema": SCHEMA, "sampling": sampling,
            "definition": {"id": "STEADY-SNAPSHOT-V1", "abi_suite_id": 7,
                "contract": CONTRACT, "modules": list(MODULES), "snapshot_bytes": 65536,
                "portfolio": {"assets": 16, "timestamps": 1024, "scenarios": [4, 8, 16]},
                "orderbook": {"nodes": 4096, "node_bytes": 16, "queries": [16, 32, 64],
                              "allocation_stride": 2053},
                "risk_sweep": {"assets": list(SWEEP_ASSETS), "reuses": list(SWEEP_REUSES),
                               "points": [list(p) for p in SWEEP_POINTS], "snapshot_bytes": 131072,
                               "fixed_read_control": 131072, "initialization": "all-32-assets-every-transaction"},
                "rebalance": {"points": [list(p) for p in REBALANCE_POINTS], "input_bytes": 8192,
                              "scenario": "vault pre-trade candidate allocation risk screening",
                              "price_source": "deterministic simulated normalized price paths",
                              "weights": "distinct caller-supplied allocations; each sums to 10000 bp",
                              "result": "lowest percentage drawdown under limit; index and drawdown bp"},
                "scope": "synthetic portfolio drawdown and read-only orderbook quotation; not matching settlement"},
            "cells": cells, "schedule": schedule, "report_policy": policy(cells, "steady"),
            "science_pass": False, "paper_candidate": False}


def entry_metadata(metadata, cell):
    entries = [e for e in metadata["entries"] if e["name"] == cell["function"]]
    require(len(entries) == 1, "missing/duplicate steady entry")
    entry = entries[0]
    require(entry["parameters"] == cell["parameters"] and entry["returns"] == ["u32"]
            and entry["entry_id"] == {"portfolio_risk": 0, "orderbook_quote": 1, "portfolio_risk_sweep": 2, "rebalance_batch": 3}[cell["function"]]
            and entry.get("rva_symbol") == "__txplane_domain_entry", "wrong steady ABI")
    require(not entry.get("object_slots") and not entry.get("security_bindings")
            and not metadata.get("bound_objects") and not metadata.get("bound_state_slots"),
            "private snapshot cannot acquire hidden authority")
    return entry


def memory_layout(directory):
    elf = (directory / "members/bench/out/bench.so").read_bytes()
    buffer = symbol_range(elf, "STEADY_MEMORY", 1)
    require(buffer["size"] == 65536 and buffer["rva"] % 4096 == 0,
            "steady snapshot must be exactly 16 aligned private pages")
    sweep = symbol_range(elf, "RISK_SWEEP_MEMORY", 1)
    require(sweep["size"] == 131072 and sweep["rva"] % 4096 == 0,
            "risk sweep snapshot must be exactly 32 aligned private pages")
    return {"buffer": buffer, "sweep_buffer": sweep,
            "functions": {fn: function_range(elf, "perf_" + fn)
                          for fn in {c[1] for c in CASES} | {"portfolio_risk_sweep", "rebalance_batch"}}}


def freeze(output, selected, kernel, bpa_packer, module_packer=None, source_root=ROOT):
    """Freeze the analytics BPA, build inputs, ABI and memory layout."""
    require(selected == plan(selected["sampling"]), "steady plan is not the fixed v1 plan")
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite steady handoff")
    data = kernel.read_bytes()
    require(data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in data,
            "expected Stable V1 Suite7 Kernel")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="steady-handoff-", dir=output.parent) as temporary:
        staged = Path(temporary) / "snapshot"
        staged.mkdir()
        files, entries = {}, {}

        def save(name, content):
            require(bool(content), f"empty steady artifact: {name}")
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
            require(bpa.read_bytes() == rebuilt.read_bytes(), "stale steady BPA/sidecar mismatch")
        manifest = {"schema": "txplane.steady.artifacts.v1", "status": "ARTIFACTS_VALIDATED",
                    "chain_execution": "NOT_RUN", "build_provenance": "NOT_ATTESTED", "driver": None,
                    "source_commit_at_freeze": subprocess.check_output(
                        ["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True).strip(),
                    "source_dirty_at_freeze": bool(experiment_status(source_root)),
                    "files": files, "entries": entries, "plan_sha256": files["plan.json"]["sha256"],
                    "memory_layout": memory_layout(staged), "tools_sha256": {"bpa": sha(bpa_packer.read_bytes())}}
        (staged / "manifest.json").write_bytes(encoded(manifest))
        shutil.copytree(staged, output)
    check_snapshot(output)
    return manifest


def check_snapshot(directory):
    manifest = read(directory / "manifest.json")
    require(manifest["schema"] == "txplane.steady.artifacts.v1"
            and manifest["status"] == "ARTIFACTS_VALIDATED", "wrong steady artifact schema")
    require(not any(p.is_symlink() for p in directory.rglob("*")), "steady handoff symlink")
    files = manifest["files"]
    required = {"kernel.elf", "plan.json"}
    required.update(f"build/{name}" for name in BUILD_FILES)
    required.update(f"artifacts/{m}.bpa" for m in MODULES)
    required.update(f"members/{m}/{name}" for m in MODULES for name in member_files(m))
    require(set(files) == required and {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
            == required | {"manifest.json"}, "missing/extra steady artifact")
    for name, record in files.items():
        data = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and sha(data) == record["sha256"],
                f"steady artifact checksum mismatch: {name}")
    selected = read(directory / "plan.json")
    require(selected == plan(selected["sampling"]), "steady frozen plan changed")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "steady plan digest mismatch")
    entries = {}
    for module in MODULES:
        metadata = manifest_from_abi(directory / f"members/{module}/out/package.abi")
        for cell in selected["cells"]:
            if cell["module"] == module:
                entries[cell["id"]] = entry_metadata(metadata, cell)
    require(encoded(manifest["entries"]) == encoded(entries), "steady entry derivation changed")
    require(manifest["memory_layout"] == memory_layout(directory), "steady memory layout changed")
    return manifest



def expected_value(function, *args):
    """Business model independent of pool layout and guest load order."""
    if function == "rebalance_batch":
        return rebalance_answer(rebalance_payload(*args))
    if function in ("portfolio_risk", "portfolio_risk_sweep"):
        assets, count, seed = (16, *args) if function == "portfolio_risk" else args
        prices = [[100 + ((seed ^ (asset * 1024 + time)) % 1000)
                   for asset in range(assets)] for time in range(1024)]
        result = 0
        for scenario in range(count):
            values = [sum(price * (1 + (scenario + asset) % 16)
                          for asset, price in enumerate(row)) for row in prices]
            running_peak, worst = 0, 0
            for value in values:
                running_peak = max(running_peak, value)
                worst = max(worst, running_peak - value)
            result += worst
        return result
    require(function == "orderbook_quote", "unknown steady business function")
    count, seed = args
    # Logical sorted book, with no physical addresses or next-link traversal.
    cumulative, notionals = [0], [0]
    for rank in range(4096):
        quantity = 1 + rank % 32
        cumulative.append(cumulative[-1] + quantity)
        notionals.append(notionals[-1] + (10000 + rank) * quantity)
    from bisect import bisect_left
    result = 0
    for query in range(count):
        demand = 32768 + query * 257
        level = bisect_left(cumulative, demand) - 1
        quoted = notionals[level] + (demand - cumulative[level]) * (10000 + level)
        result = (((result << 5) | (result >> 27)) & 0xffffffff) ^ quoted
    return result


def expected_accesses(function, *args):
    if function in ("portfolio_risk", "portfolio_risk_sweep"):
        assets, count, seed = (16, *args) if function == "portfolio_risk" else args
        words = 16384 if function == "portfolio_risk" else 32768
        for index in range(words):
            yield (index * 4, 4, 1, 100 + ((seed ^ index) % 1000))
        for position in range(count * assets * 1024):
            index = position % assets * 1024 + (position // assets) % 1024
            yield (index * 4, 4, 0, 100 + ((seed ^ index) % 1000))
        return
    require(function == "orderbook_quote", "unknown steady access function")
    count, seed = args
    for rank in range(4096):
        offset = ((rank * 2053 + seed) % 4096) * 16
        fields = (((rank + 1) * 2053 + seed) % 4096 if rank < 4095 else 0xffffffff,
                  10000 + rank, 1 + rank % 32, 0)
        for field, value in enumerate(fields):
            yield (offset + field * 4, 4, 1, value)
    for query in range(count):
        demand, cumulative = 32768 + query * 257, 0
        for rank in range(4096):
            offset = ((rank * 2053 + seed) % 4096) * 16
            fields = (((rank + 1) * 2053 + seed) % 4096, 10000 + rank, 1 + rank % 32)
            for field, value in enumerate(fields):
                yield (offset + field * 4, 4, 0, value)
            cumulative += 1 + rank % 32
            if cumulative >= demand:
                break


def verify_accesses(cell, evidence, sequence, manifest):
    from sensitive_evidence import decode, member_view
    view, base = member_view(evidence, sequence, "bench")
    buffer = manifest["memory_layout"]["sweep_buffer" if cell["function"] in ("portfolio_risk_sweep", "rebalance_batch") else "buffer"]
    start = base + buffer["rva"]
    actual = ((address-start, width, store, value)
              for v, pc, address, width, store, value, physical in decode(evidence)
              if v == view and address < start+buffer["size"] and address+width > start)
    if cell["function"] == "rebalance_batch":
        # Ordinary loads may be reordered by LLVM. Check every retired value and
        # complete per-word multiplicity instead of constraining instruction order.
        from collections import Counter
        prices = rebalance_prices()
        assets, candidates, _ = cell["args"]
        expected = Counter({(4*(a*1024+t),4,1,prices[a][t]):1 for a in range(32) for t in range(1024)})
        expected.update({(4*(a*1024+t),4,0,prices[a][t]):candidates for a in range(assets) for t in range(1024)})
        require(Counter(actual) == expected, "rebalance retired accesses differ in count/address/width/value")
        require(evidence.get("oog") is None, "successful analytics reported OOG")
        return
    expected = expected_accesses(cell["function"], *cell["args"])
    require(all(a == b for a, b in zip_longest(actual, expected)),
            "steady retired accesses differ in count/order/address/width/value")
    require(evidence.get("oog") is None, "successful analytics reported OOG")


def verify(cell, sequence, manifest):
    from workload_protocol import exact
    rows = sequence["transactions"][1:]
    exact(len(rows), cell["transactions"], "wrong analytics transaction count")
    exact(sequence["objects_before"], [], "unexpected input objects")
    exact(sequence["objects_after"], [], "unexpected output objects")
    value = (rebalance_answer(bytes.fromhex(cell["payload_hex"])) if cell["function"] == "rebalance_batch"
             else expected_value(cell["function"], *cell["args"]))
    result = value.to_bytes(4, "little").hex()
    for row in rows:
        r = row["receipt"]
        exact(row["payload_hex"], cell["payload_hex"], "analytics input changed")
        exact(r["status"], "Committed", "analytics rejected")
        exact(r["returned_hex"], result, "wrong analytics business result")
        exact([row["objects_before"], row["objects_after"], row["imports"]], [[], [], []],
              "analytics acquired or mutated objects")
        exact([r["events"], r["created_objects"], r["changed_objects"], r["deleted_objects"]],
              [[], [], [], []], "unexpected analytics effects")
        exact(r["cross_domain_calls"], 0, "unexpected cross-domain call")
        verify_accesses(cell, r["workload_observation"]["user_execution"], sequence, manifest)
    return []
