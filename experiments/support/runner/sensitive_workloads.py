#!/usr/bin/env python3
"""OPT-004 batch 3: bounded workload plans and immutable artifact handoff."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha, write_new
from execution_protocol import DEFINED_WRITER as TYPE_PROTOCOL
from execution_protocol import require_defined_writer_binding

DEFINITION = ROOT / "experiments/workloads/sensitive/v1"
MODULES = ["bench", "state", "depth0", "depth1", "depth2", "depth3"]
SLOT = {"position": 0, "direction": "input", "policy_id": 2, "source": "sender_provided",
        "bound_state_key": 0, "object_type_id": 7, "layout_ref": 9}
IPC_SLOT = {**SLOT, "object_type_id": 1, "layout_ref": 1}


def state_type(sequence, member="state"):
    """Resolve a business type from the independently frozen deployment plan."""
    from domain_oracle import fresh_type_bindings
    require_defined_writer_binding(sequence, "deployed_type_bindings")
    if member == "market":
        return fresh_type_bindings(sequence, ("market", "market_burn"), {"market": [7]})["market", 7]
    types = fresh_type_bindings(sequence, MODULES, {"state": [7], "depth3": [1]})
    return types[member, 1 if member == "depth3" else 7]


def check_type_declarations(member, metadata):
    definitions = {"state": [7], "depth3": [1]}
    require(metadata.get("creatable_object_types", []) == definitions.get(member, []),
            "sensitive type belongs to a different defining member")
    imports = [dict(local_type_id=1, defining_contract="self::depth3", defining_type_id=1)] if member == "state" else []
    require(metadata.get("object_type_imports", []) == imports, "sensitive imported type differs")
    if member == "depth3":
        receive, = (e for e in metadata["entries"] if e["name"] == "ipc_receive")
        require(receive["object_slots"] == [IPC_SLOT], "receiver must accept its own IPC type")
    if member == "state":
        forward, = (e for e in metadata["entries"] if e["name"] == "ipc_forward")
        call, = (c for c in metadata["call_imports"] if c["import_id"] == 0)
        require(forward["object_slots"] == call["object_slots"] == [IPC_SLOT] and
                (call["target_contract"], call["target_entry_id"]) == ("self::depth3", 1),
                "IPC sender must forward the receiver-defined type")


def definition(directory=DEFINITION):
    value = read(directory / "workload.json")
    expected = {"schema_version": 1, "id": "OPT004-SENSITIVE-V1", "version": 1, "abi_suite_id": 7,
                "modules": MODULES, "compute_iterations": [1000, 10000, 100000], "seed": 7,
                "page_bytes": 4096, "pages": [1, 4, 16, 64], "object_counts": [1, 4, 8],
                "event_counts": [1, 4, 8], "event_lengths": [0, 16, 64, 128],
                "return_lengths": [0, 4, 8, 16], "depths": [1, 2, 4],
                "memory_modes": ["sequential-read", "permuted-read", "permuted-increment",
                                 "permuted-same-store", "sparse-increment"],
                "limits": {"events": 8, "event_bytes": 128, "event_arena_bytes": 512,
                           "created_objects": 8, "created_object_bytes": 4096, "frames": 5},
                "object_directory": {"type_id": 7, "layout_ref": 9, "owner_account": 42, "rw_policy_id": 2},
                "sequence": {"updates": 8, "recovery_requests": 1}}
    require(encoded({key: value.get(key) for key in expected}) == encoded(expected),
            "sensitive v1 grid/protocol changed; version the workload explicitly")
    return value


def plan(profile, directory=DEFINITION):
    from e06_execution_budget import plan_fields
    from performance_stats import policy
    d = definition(directory)
    require(type(profile["warmup"]) is int and profile["warmup"] == 0, "outer warmup is not inner warmup")
    require(integer(profile["repetitions"], 1) and profile["seeds"] and
            all(integer(seed) for seed in profile["seeds"]) and len(set(profile["seeds"])) == len(profile["seeds"]),
            "invalid independent repeats/seeds")
    cells = []

    def add(identity, family, module, function, args, **kwargs):
        cells.append({"id": identity, "family": family, "group": "normal", "module": module,
                      "function": function, "args": args, "parameters": ["u32"] * len(args),
                      "returns": [] if function == "minimal" else ["u32"],
                      "payload_hex": b"".join(a.to_bytes(4, "little") for a in args).hex(),
                      "resource_limit": 20_000_000, "transactions": 1, "warmup_transactions": 0,
                      "lifecycle": "fresh-ledger-first-invoke", "security": None, **kwargs})

    add("minimal", "minimal", "bench", "minimal", [])
    for n in d["compute_iterations"]:
        add(f"compute-{n}", "compute", "bench", "compute", [n, d["seed"]])
    for pages in d["pages"]:
        for mode, name in enumerate(d["memory_modes"]):
            add(f"memory-{pages}-{name}", "memory", "bench", "memory", [pages, mode, d["seed"]],
                initialization="inside-guest-entry", address_generation="inside-guest-entry",
                memory_kind="slot-private-not-imported-object")
        add(f"updates-{pages}", "updates", "state", "update", [1], pages=pages,
            transactions=d["sequence"]["updates"], lifecycle="same-ledger-continuous-versions",
            genesis="account 42, state-defined template 7/layout 9, zero-filled version 0 before timing")
        for variant in ("control", "reject"):
            add(f"early-{pages}-{variant}", "early", "state", "update", [1], pages=pages,
                group="failure-cost" if variant == "reject" else "failure-control", transactions=2,
                lifecycle="same-ledger-primary-then-minimal", variant=variant,
                security=f"early-{variant}")
    for count in d["object_counts"]:
        add(f"create-{count}", "create", "state", "create", [count], total_object_bytes=4096)
        for variant in ("control", "reject"):
            add(f"late-{count}-{variant}", "late", "state", "late_write", [count],
                group="failure-cost" if variant == "reject" else "failure-control", transactions=2,
                lifecycle="same-ledger-primary-then-minimal", variant=variant,
                security=f"late-{variant}")
    for count in d["event_counts"]:
        for size in d["event_lengths"]:
            if count * size <= d["limits"]["event_arena_bytes"]:
                add(f"events-{count}-{size}", "events", "bench", "events", [count, size])
    # Return length is an ABI/output-shape factor, not an event payload
    # shortcut. The bench fixture exposes the bounded scalar tuple forms
    # supported by the Stable V1 entry ABI (0/4/8/16 bytes).
    return_entries = {
        0: ("minimal", []),
        4: ("return_one", [7]),
        8: ("return_two", [7]),
        16: ("return_four", [7]),
    }
    for length in d["return_lengths"]:
        function, args = return_entries[length]
        add(f"returns-{length}", "return", "bench", function, args,
            returns=[] if length == 0 else ["u32"] * (length // 4),
            return_bytes=length, lifecycle="fresh-ledger-first-invoke")
    for depth in d["depths"]:
        for variant in ("control", "oog"):
            add(f"depth-{depth}-{variant}", "depth", "depth0", "walk", [depth - 1, int(variant == "oog")],
                group="failure-cost" if variant == "oog" else "failure-control", transactions=2,
                lifecycle="same-ledger-primary-then-minimal", variant=variant, depth=depth,
                resource_limit=2_000_000, failure_symbol="perf_leaf_burn" if variant == "oog" else None,
                admission="reject sample unless full prefix/depth and leaf USER OOG PC are observed")
    require(len(cells) == 66 and len({c["id"] for c in cells}) == 66, "duplicate/missing sensitive cell")
    if profile.get("name") in ("e06-formal", "e06-ipc-quick"):
        for mode, outcome in enumerate(("commit", "read-reject", "write-reject", "oog")):
            add(f"ipc-{outcome}", "ipc", "state", "ipc_forward", [mode], pages=1, depth=2,
                group="normal" if mode == 0 else "failure-cost", transactions=2, variant=outcome,
                resource_limit=2_000_000, object_slots=[IPC_SLOT],
                lifecycle="same-ledger-primary-then-minimal",
                rejection_scope="receiver-business-after-read; NOT CALL_ENTER" if mode == 1 else None)
        add("ipc-entry-reject", "ipc", "state", "ipc_forward", [0], pages=1, depth=2,
            group="failure-cost", transactions=2, variant="entry-reject",
            resource_limit=2_000_000, object_slots=[IPC_SLOT], security="early-reject",
            lifecycle="same-ledger-primary-then-minimal",
            rejection_scope="CALL_ENTER depth3::ipc_receive; before receiver publication/consumption")
    if profile.get("name") == "e06-formal":
        from sensitive_schedule import (freeze_failure_sequence, freeze_first_invoke_sequence,
                                        freeze_success_sequence)
        for cell in cells:
            if cell["id"] == "minimal":
                freeze_first_invoke_sequence(cell, profile["sequence"])
            elif cell["group"] == "failure-cost":
                freeze_failure_sequence(cell, profile["sequence"])
            elif cell["family"] not in ("create", "late"):
                freeze_success_sequence(cell, profile["sequence"])
            else:
                cell["sampling_blocker"] = "growing object population requires a separately frozen lifecycle/resource plan"
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": rep}
                for seed in profile["seeds"] for rep in range(profile["repetitions"])
                for cell in cells[rep % len(cells):] + cells[:rep % len(cells)]]
    return {"schema": "txplane.sensitive.plan.v1", **plan_fields(profile), "definition": d, "cells": cells, "schedule": schedule,
            "report_policy": policy(cells, "sensitive"),
            "definition_sha256": sha(encoded(d)), "coverage": {"cells": len(cells),
                "normal": sum(c["group"] == "normal" for c in cells),
                "failure_controls": sum(c["group"] == "failure-control" for c in cells),
                "expected_failures": sum(c["group"] == "failure-cost" for c in cells),
                "independent_sequences": len(schedule),
                "planned_transactions": sum(c["transactions"] for c in cells) * len(profile["seeds"]) * profile["repetitions"]},
            "execution": {"status": "NOT_RUN", "adapter_status": "RECORDED_BUILD_REQUIRED",
                "capacity_admission": "REQUIRED_PER_CELL; static bounds are not a chain loading plan",
                "required": ["continuous ledger and object versions", "frozen budget OOG leaf diagnostic",
                             "candidate writes/events and typed hook observations", "same config/factory recovery",
                             "per-tx timing with synchronous termination; unobserved subspans remain null"]},
            "science_pass": False, "paper_candidate": False}


def security_spec(name):
    kind, variant = name.split("-")
    require(kind in ("early", "late") and variant in ("control", "reject"), "unknown security variant")
    value = (1 if variant == "reject" else 0xffffffff) if kind == "early" else (0 if variant == "reject" else 1)
    return {"module_id": 48 if kind == "early" else 49, "hook_mask": 1 if kind == "early" else 4,
            "hook": "call-enter" if kind == "early" else "tx-effect-check", "config_hex": value.to_bytes(4, "little").hex()}


def entry_metadata(manifest, cell):
    candidates = [e for e in manifest["entries"] if e["name"] == cell["function"]]
    require(len(candidates) == 1, "missing/duplicate sensitive entry")
    entry = candidates[0]
    require(entry["parameters"] == cell["parameters"] and entry["returns"] == cell["returns"] and
            integer(entry["entry_id"]) and isinstance(entry["rva_symbol"], str)
            and bool(entry["rva_symbol"]) and not entry.get("security_bindings"),
            "entry signature/symbol/hidden security mismatch")
    require(encoded(entry.get("object_slots", [])) == encoded(cell.get("object_slots", [SLOT] if cell["function"] in ("update", "scan") else [])),
            "unexpected object slot/rights")
    if cell["function"] == "update":
        require(entry["entry_id"] == 1, "early guard config must match generated update EntryID")
    return entry


def symbol_range(elf, symbol, kind=2):
    """Read a function or writable data range from the frozen ELF32 dynsym."""
    require(elf[:7] == b"\x7fELF\x01\x01\x01", "expected little-endian ELF32")
    offset = struct.unpack_from("<I", elf, 32)[0]
    stride, count = struct.unpack_from("<HH", elf, 46)
    require(stride == 40 and offset + stride * count <= len(elf), "bad ELF section table")
    sections = [struct.unpack_from("<10I", elf, offset + i * stride) for i in range(count)]
    found = []
    for section in sections:
        if section[1] != 11:
            continue
        require(section[6] < count and section[9] == 16, "bad dynsym")
        strings = sections[section[6]]
        names = elf[strings[4]:strings[4] + strings[5]]
        for position in range(section[4], section[4] + section[5], 16):
            name, value, size, info, _, index = struct.unpack_from("<IIIBBH", elf, position)
            if names[name:].split(b"\0", 1)[0] == symbol.encode() and info & 15 == kind and index:
                if kind == 2:
                    require(index < count and sections[index][2] & 4 and size > 0, "symbol not executable")
                else:
                    # Runtime permissions come from PT_LOAD. The artifact's
                    # section-strip step may renumber non-code sections without
                    # updating dynsym shndx; do not use that index as a data VA.
                    phoff = struct.unpack_from("<I", elf, 28)[0]
                    phsize, phcount = struct.unpack_from("<HH", elf, 42)
                    require(phsize == 32 and phoff+phsize*phcount <= len(elf), "bad ELF program table")
                    segments = [struct.unpack_from("<8I", elf, phoff+i*phsize) for i in range(phcount)]
                    require(size > 0 and value+size <= 1 << 32 and any(p[0] == 1 and p[6] & 7 == 6 and
                            p[2] <= value and value+size <= p[2]+p[5] for p in segments), "symbol not writable/non-executable")
                found.append({"rva": value, "size": size})
    require(len(found) == 1, f"missing/duplicate observation symbol: {symbol}")
    return found[0]


def function_range(elf, symbol):
    return symbol_range(elf, symbol)


def function_words(elf, symbol):
    region = function_range(elf, symbol)
    phoff = struct.unpack_from("<I", elf, 28)[0]
    size, count = struct.unpack_from("<HH", elf, 42)
    require(size == 32 and phoff + count * size <= len(elf), "bad ELF program table")
    for i in range(count):
        segment = struct.unpack_from("<8I", elf, phoff + i*size)
        if segment[0] == 1 and segment[6] & 1 and segment[2] <= region["rva"] and region["rva"]+region["size"] <= segment[2]+segment[4]:
            offset = segment[1]+region["rva"]-segment[2]
            require(region["size"] % 4 == 0 and offset+region["size"] <= len(elf), "not RV32IM function bytes")
            return list(struct.unpack_from(f'<{region["size"]//4}I', elf, offset))
    raise ValueError("function is not file-backed RX")


def freeze(output, selected, kernel, bpa_packer, module_packer, objdump, source_root=ROOT):
    from e06_measurement_plan import artifact_cells
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite handoff")
    original = inside(source_root, selected["definition"]["contract"])
    kernel_data = kernel.read_bytes()
    require(kernel_data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in kernel_data, "expected Stable V1 Suite7 Kernel")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sensitive-handoff-", dir=output.parent) as tmp:
        root = Path(tmp) / "snapshot"
        root.mkdir()
        records, entries, arguments, leaf_ranges, domains = {}, {}, [], {}, set()
        prefix_ranges, memory_buffer = {}, None

        def save(name, content):
            require(bool(content), f"empty artifact: {name}")
            path = inside(root, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content)
            records[name] = {"size": len(content), "sha256": sha(content)}
            return path

        save("kernel.elf", kernel_data)
        save("plan.json", encoded(selected))
        for filename in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
                         ".platform/riscv32im-unknown-linux-musl.json", ".platform/txplane-domain.ld",
                         ".platform/txplane-security.ld", "security-modules/Cargo.lock",
                         "security-modules/.cargo/config.toml", "security-modules/.platform/riscv32im-unknown-linux-musl.json",
                         "security-modules/cost_guard/src/lib.rs"):
            save(f"build/{filename}", (original / filename).read_bytes())
        for member in MODULES:
            directory = original / "modules" / member
            for filename in ("Cargo.toml", "src/lib.rs", "out/package.abi", f"out/{member}.so", f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml"):
                save(f"members/{member}/{filename}", (directory / filename).read_bytes())
            copied = root / "members" / member
            if member.startswith("depth"):
                leaf_ranges[member] = function_range((copied / f"out/{member}.so").read_bytes(), "perf_leaf_burn")
                prefix_ranges[member] = function_range((copied / f"out/{member}.so").read_bytes(), "perf_prefix")
            if member == "bench":
                memory_buffer = symbol_range((copied / "out/bench.so").read_bytes(), "PERF_MEMORY", 1)
            manifest = manifest_from_abi(copied / "out/package.abi")
            check_type_declarations(member, manifest)
            require(manifest["domain_id"] not in domains, "fixture members must use separate domains")
            domains.add(manifest["domain_id"])
            if member.startswith("depth"):
                depth = int(member[-1])
                imports = manifest.get("call_imports", [])
                require(len(imports) == (2 if depth < 2 else 0 if depth == 3 else 1), "wrong depth import count")
                if imports:
                    expected = {"import_id": 0, "target_contract": f"self::depth{depth + 1}",
                                "target_entry_id": 0, "parameters": ["u32", "u32"], "returns": ["u32"]}
                    require(encoded({key: imports[0][key] for key in expected}) == encoded(expected), "wrong depth CALL topology")
                if depth < 2:
                    expected = {"import_id": 1, "target_contract": f"self::depth{1-depth}",
                                "target_entry_id": 1 if depth == 0 else 2, "parameters": ["u32"], "returns": ["u32"]}
                    require(encoded({key: imports[1][key] for key in expected}) == encoded(expected), "wrong callback topology")
            for cell in artifact_cells(selected):
                if cell["module"] == member:
                    entries[cell["id"]] = entry_metadata(manifest, cell)
            arguments += ["--module", copied]
            # Retain actual RV32 disassembly for diagnostic inspection; source
            # loop counts alone do not attest executed instructions or stores.
            disassembly = subprocess.check_output([str(objdump), "-d", str(copied / f"out/{member}.so")])
            if member == "bench":
                section = disassembly.decode().split("<perf_compute>:", 1)[-1].split("\n\n", 1)[0]
                require(all(re.search(pattern, section) for pattern in (r"\bmul\b", r"\bdivu\b", r"\bb(?:eq|ne)")),
                        "compute loop lacks RV32 M/branch instructions; inspect target features/codegen")
            save(f"diagnostics/{member}.disassembly.txt", disassembly)
        bpa = save("artifacts/sensitive.bpa", (original / "out/txplane_perf_sensitive.bpa").read_bytes())
        packer(bpa_packer, "verify", "-i", bpa)
        candidate = Path(tmp) / "sensitive.bpa"
        packer(bpa_packer, "pack", *arguments, "-o", candidate)
        require(candidate.read_bytes() == bpa.read_bytes(), "BPA/sidecars are stale")
        elf = save("security/cost_guard.elf", (original / "security-modules/out/cost_guard.elf").read_bytes())
        for name in ("early-control", "early-reject", "late-control", "late-reject"):
            spec = security_spec(name)
            candidate = Path(tmp) / f"{name}.txar"
            packer(module_packer, "pack", "--input", elf, "--output", candidate,
                   "--module-id", spec["module_id"], "--hook-mask", spec["hook_mask"], "--stack-budget", 1024,
                   "--error-code", 77, "--config-hex", spec["config_hex"], "--target-profile", "stable-v1")
            packer(module_packer, "verify", candidate, "--target-profile", "stable-v1")
            save(f"security/{name}.txar", candidate.read_bytes())
        if selected["schema"] == "txplane.scale.plan.v1":
            from scale_workloads import freeze_extra
            freeze_extra(save, original, module_packer, Path(tmp))
        if selected["schema"] == "txplane.application.plan.v3":
            from application_market import freeze_extra
            entries.update(freeze_extra(save, source_root, selected, bpa_packer, objdump, Path(tmp)))
        manifest = {"schema": "txplane.sensitive.artifacts.v1", "status": "ARTIFACTS_VALIDATED", "type_protocol": TYPE_PROTOCOL,
                    "build_provenance": "NOT_ATTESTED", "chain_execution": "NOT_RUN", "driver": None,
                    "source_commit_at_freeze": subprocess.check_output(["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True).strip(),
                    "source_dirty_at_freeze": bool(experiment_status(source_root)),
                    "plan_sha256": records["plan.json"]["sha256"], "entries": entries, "files": records, "leaf_ranges": leaf_ranges,
                    "prefix_ranges": prefix_ranges, "memory_buffer": memory_buffer,
                    "tools_sha256": {"bpa": sha(bpa_packer.read_bytes()), "module": sha(module_packer.read_bytes()),
                                     "objdump": sha(objdump.read_bytes())}}
        if any(cell["family"] == "ipc" for cell in selected["cells"]):
            manifest["ipc_ranges"] = {key: function_range((root / "members/depth3/out/depth3.so").read_bytes(), symbol)
                                      for key, symbol in (("receive", "perf_ipc_receive"), ("burn", "perf_leaf_burn"))}
        if selected["schema"] == "txplane.shape.plan.v1":
            manifest["shape_ranges"] = {"object_scan": function_range((root / "members/state/out/state.so").read_bytes(), "perf_object_scan"),
                "object_scan_words": function_words((root / "members/state/out/state.so").read_bytes(), "perf_object_scan"),
                "compute": function_range((root / "members/bench/out/bench.so").read_bytes(), "perf_compute_shape")}
        if selected["schema"] == "txplane.scale.plan.v1":
            manifest["scale_ranges"] = {"batch": function_range((root / "members/state/out/state.so").read_bytes(), "perf_batch_access")}
        (root / "manifest.json").write_bytes(encoded(manifest))
        shutil.copytree(root, output)
    return manifest


def check_snapshot(directory):
    from e06_measurement_plan import artifact_cells
    manifest = read(directory / "manifest.json")
    require(manifest["schema"] == "txplane.sensitive.artifacts.v1", "wrong artifact schema")
    require(manifest.get("type_protocol") == TYPE_PROTOCOL, "missing defined-writer artifact protocol")
    files = manifest["files"]
    required = {"plan.json", "kernel.elf", "artifacts/sensitive.bpa", "security/cost_guard.elf"}
    required.update(f"security/{name}.txar" for name in ("early-control", "early-reject", "late-control", "late-reject"))
    required.update(f"members/{member}/{name}" for member in MODULES for name in ("Cargo.toml", "src/lib.rs", "out/package.abi", f"out/{member}.so", f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml"))
    required.update(f"diagnostics/{member}.disassembly.txt" for member in MODULES)
    selected = read(directory / "plan.json")
    if any(cell["family"] == "ipc" for cell in selected["cells"]):
        require(manifest.get("ipc_ranges") == {key: function_range((directory / "members/depth3/out/depth3.so").read_bytes(), symbol)
                for key, symbol in (("receive", "perf_ipc_receive"), ("burn", "perf_leaf_burn"))}, "IPC ranges differ from ELF")
    if selected["schema"] == "txplane.application.plan.v3":
        from application_market import required_extra
        required.update(required_extra())
    if selected["schema"] == "txplane.scale.plan.v1":
        from scale_workloads import required_extra
        required.update(required_extra())
    required.update(f"build/{name}" for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
                    ".platform/riscv32im-unknown-linux-musl.json", ".platform/txplane-domain.ld", ".platform/txplane-security.ld",
                    "security-modules/.cargo/config.toml", "security-modules/.platform/riscv32im-unknown-linux-musl.json",
                    "security-modules/Cargo.lock", "security-modules/cost_guard/src/lib.rs"))
    require(set(files) == required, "missing/extra artifact roles")
    require({str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()} == required | {"manifest.json"}, "unexpected snapshot files")
    for name, record in files.items():
        content = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(content) == record["size"] and sha(content) == record["sha256"], f"checksum mismatch: {name}")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "wrong plan identity")
    selected = read(directory / "plan.json")
    if selected["schema"] == "txplane.shape.plan.v1":
        require(manifest["shape_ranges"] == {"object_scan": function_range((directory / "members/state/out/state.so").read_bytes(), "perf_object_scan"),
            "object_scan_words": function_words((directory / "members/state/out/state.so").read_bytes(), "perf_object_scan"),
            "compute": function_range((directory / "members/bench/out/bench.so").read_bytes(), "perf_compute_shape")}, "shape ranges changed")
    if selected["schema"] == "txplane.scale.plan.v1":
        require(manifest["scale_ranges"] == {"batch": function_range((directory / "members/state/out/state.so").read_bytes(), "perf_batch_access")},
                "batch access range differs from ELF")
    for member in MODULES:
        copied = directory / "members" / member
        metadata = manifest_from_abi(copied / "out/package.abi")
        check_type_declarations(member, metadata)
        for cell in artifact_cells(selected):
            if cell["module"] == member:
                require(encoded(manifest["entries"][cell["id"]]) == encoded(entry_metadata(metadata, cell)), "entry derivation changed")
        if member.startswith("depth"):
            require(manifest["leaf_ranges"][member] == function_range((copied / f"out/{member}.so").read_bytes(), "perf_leaf_burn"),
                    "leaf range differs from the ELF")
            require(manifest["prefix_ranges"][member] == function_range((copied / f"out/{member}.so").read_bytes(), "perf_prefix"),
                    "prefix range differs from the ELF")
        if member == "bench":
            require(manifest["memory_buffer"] == symbol_range((copied / "out/bench.so").read_bytes(), "PERF_MEMORY", 1),
                    "memory buffer differs from the ELF")
    if selected["schema"] == "txplane.application.plan.v3":
        from application_market import check_extra
        check_extra(directory, selected, manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "freeze", "check"))
    profile_argument = parser.add_argument("--profile", choices=("quick", "perf"), default=None)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--kernel", type=Path, default=ROOT / "kernel/kernel.elf")
    parser.add_argument("--bpa-packer", type=Path, default=ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/target/debug/rust_bpa_pack")
    parser.add_argument("--module-packer", type=Path, default=ROOT / "sdk-and-tools/target/debug/txplane-security-pack")
    parser.add_argument("--objdump", type=Path, default=Path(os.environ.get("RISCV_TOOLCHAIN", "/opt/riscv32g-musl-new")) / "bin/riscv32-linux-musl-objdump")
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    try:
        from main import profile_config
        if args.command == "plan":
            value = plan(profile_config(args.profile))
            if args.output:
                write_new(args.output, value)
            else:
                print(encoded(value).decode(), end="")
        else:
            require(args.directory is not None and args.output is None, "use --directory")
            if args.command == "freeze":
                freeze(args.directory, plan(profile_config(args.profile)), args.kernel, args.bpa_packer, args.module_packer, args.objdump)
            else:
                check_snapshot(args.directory)
            print("Sensitive artifacts: PASS; chain execution NOT_RUN; performance NOT_EVALUATED")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"sensitive handoff error: {error}\n")


if __name__ == "__main__":
    main()
