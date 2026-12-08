#!/usr/bin/env python3
"""OPT-004 T6 input/artifact handoff; never executes or times a transaction.

The consumer-report oracle checks consistency, not authenticity of a Host report.
Recorded builds and real execution are provided by t6_build/t6_experiment.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from workspace_paths import experiment_status, require_root
ROOT = require_root(__file__)
DEFINITION = ROOT / "experiments/workloads/t6-scan/v1"
VARIANTS = {
    "d1-separate": ("separate", "call_router", "call_capability", 2, [0, 1], 1, "calls"),
    "d2-partial": ("group", "group_caller", "performance", 3, [0, 1], 1, "zero"),
    "d2-full": ("group", "group_isolated", "performance_full", 3, [0, 1, 2], 2, "zero"),
    "d3-static": ("group", "group_callee", "performance_static", 3, [0], 0, "zero"),
}
SLOT = {"position": 0, "direction": "input", "policy_id": 1,
        "source": "sender_provided", "bound_state_key": 0, "object_type_id": 1, "layout_ref": 1}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read(path):
    def invalid_constant(value):
        raise ValueError(f"non-finite JSON number: {value}")
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique, parse_constant=invalid_constant)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def integer(value, minimum=0):
    return type(value) is int and minimum <= value


def inside(base, name):
    require(isinstance(name, str) and name and not Path(name).is_absolute(), "relative path required")
    path = (base / name).resolve()
    require(path.is_relative_to(base.resolve()), f"path escapes input root: {name}")
    return path


def object_bytes(length):
    require(type(length) is int and length in (4, 4096), "unsupported T6 v1 object length")
    return bytes(length - 1) + b"\x07"


def definition(directory=DEFINITION):
    workload = read(directory / "workload.json")
    matrix = read(inside(directory, workload["matrix"]))
    expected = read(inside(directory, workload["expected"]))
    require(all(type(v.get("schema_version")) is int and v["schema_version"] == 1
                for v in (workload, matrix, expected)), "unsupported definition schema")
    require(workload["id"] == "W-T6-SCAN" and type(workload["version"]) is int and workload["version"] == 1 and
            workload["abi_suite_id"] == 7, "wrong workload version/Suite")
    require(encoded(matrix["calls"]) == encoded([1, 8]) and
            encoded(matrix["object_bytes"]) == encoded([4, 4096]), "T6 v1 grid changed")
    rows = matrix["variants"]
    require(len(rows) == 4 and {v["id"] for v in rows} == set(VARIANTS), "missing/duplicate variant")
    keys = ("artifact", "module", "function", "member_count", "loaded_members", "dependency_count", "cross_domain_calls")
    for row in rows:
        require(encoded([row[k] for k in keys]) == encoded(VARIANTS[row["id"]]), "T6 v1 topology changed")
    # Expected output is independent of the contract's output and the consumer.
    require(expected["returned_u32"] == sum(object_bytes(4)) == 7 and
            expected["returned_le_hex"] == "07000000" and expected["status"] == "Committed" and
            expected["object_slot"] == SLOT and expected["parameters"] == ["u32"] and
            expected["returns"] == ["u32"] and expected["fallback_count"] == 0 and
            expected["object_version_after"] == 0, "T6 v1 oracle changed")
    return workload, matrix, expected


def plan(profile, directory=DEFINITION):
    from performance_stats import policy
    from e06_execution_budget import plan_fields
    workload, matrix, expected = definition(directory)
    require(type(profile["warmup"]) is int and profile["warmup"] == 0,
            "T6 prewarming belongs inside the sequence, not an outer process")
    sequence = profile.get("sequence", {"warmup_transactions": 0, "measured_transactions": 2})
    require(integer(sequence["warmup_transactions"]) and integer(sequence["measured_transactions"], 1), "invalid sequence length")
    require(sequence["warmup_transactions"] <= 64 and
            1 + sequence["warmup_transactions"] + sequence["measured_transactions"] <= 4096,
            "sequence exceeds bounded receipt-buffer capacity")
    require(integer(profile["repetitions"], 1) and profile["seeds"] and
            all(type(s) is int for s in profile["seeds"]) and
            len(set(profile["seeds"])) == len(profile["seeds"]), "invalid sampling plan")
    cells = []
    for variant in matrix["variants"]:
        for calls in matrix["calls"]:
            for length in matrix["object_bytes"]:
                cells.append({**variant, "id": f'{variant["id"]}-c{calls}-b{length}',
                              "variant": variant["id"], "calls": calls, "object_bytes": length,
                              "payload_hex": calls.to_bytes(4, "little").hex(),
                              "object_sha256": sha(object_bytes(length)),
                              "logical_bytes_scanned": calls * length})
    schedule = []
    variants = matrix["variants"]
    for seed in profile["seeds"]:
        for repetition in range(profile["repetitions"]):
            offset = repetition % len(variants)
            for calls in matrix["calls"]:
                for length in matrix["object_bytes"]:
                    # Interleave variants at each parameter point, rotating the
                    # first variant to avoid running all baseline processes first.
                    for variant in variants[offset:] + variants[:offset]:
                        schedule.append({"cell_id": f'{variant["id"]}-c{calls}-b{length}',
                                         "seed": seed, "repetition": repetition})
    return {"schema": "txplane.t6-scan.plan.v1", **plan_fields(profile), "workload": workload, "expected": expected,
            "report_policy": policy(cells, "t6"),
            "definition_sha256": sha(encoded([workload, matrix, expected])), "cells": cells,
            "schedule": schedule,
            "coverage": {"cells": len(cells),
                         "independent_sequences": len(cells) * len(profile["seeds"]) * profile["repetitions"],
                         "measured_transactions": len(cells) * len(profile["seeds"]) * profile["repetitions"] * sequence["measured_transactions"]},
            "artifacts": matrix["artifacts"], "sampling": {**sequence,
                "seeds": profile["seeds"], "independent_repetitions": profile["repetitions"],
                "seed_semantics": "process identity only; T6 v1 bytes are fixed, not randomized"},
            "execution": {"status": "NOT_RUN", "adapter_status": "REQUIRES_RECORDED_BUILD",
                "adapter": "t6-sequence-v2", "required_capabilities": workload["required_driver_capabilities"]},
            "science_pass": False, "paper_candidate": False}


def select_plan(full_plan, candidate_id=None):
    """Freeze a candidate and its matched D1 before execution, never filter results."""
    from copy import deepcopy
    require("selection" not in full_plan and len(full_plan["cells"]) == 16,
            "selection requires the full 16-cell build plan")
    selected = deepcopy(full_plan)
    if candidate_id is None:
        return selected
    candidates = [c for c in full_plan["cells"] if c["id"] == candidate_id]
    require(len(candidates) == 1, f"unknown T6 candidate cell: {candidate_id}")
    candidate = candidates[0]
    require(candidate["variant"] != "d1-separate", "candidate must differ from the D1 baseline")
    baseline = f'd1-separate-c{candidate["calls"]}-b{candidate["object_bytes"]}'
    ids = {baseline, candidate_id}
    selected["cells"] = [c for c in selected["cells"] if c["id"] in ids]
    selected["report_policy"]["cells"] = {k: v for k, v in selected["report_policy"]["cells"].items() if k in ids}
    require(len(selected["cells"]) == 2, "missing matched D1 baseline")
    selected["schedule"] = [s for s in selected["schedule"] if s["cell_id"] in ids]
    sequences = len(selected["schedule"])
    selected["coverage"] = {"cells": 2, "independent_sequences": sequences,
                            "measured_transactions": sequences * selected["sampling"]["measured_transactions"]}
    selected["selection"] = {"kind": "paired-cell", "candidate_cell": candidate_id,
                             "baseline_cell": baseline, "parent_plan_sha256": sha(encoded(full_plan))}
    return selected


def validate_selection(full_plan, selected):
    selection = selected.get("selection", {})
    require(isinstance(selection, dict), "invalid T6 selection")
    expected = select_plan(full_plan, selection.get("candidate_cell"))
    require(encoded(selected) == encoded(expected),
            "selected plan is not an exact projection of the full build plan")


def manifest_from_abi(path):
    modules = read(path)
    rows = [item for module in modules for item in module.get("metadata", [])
            if bytes(item["key"]) == b"txplane.contract-manifest.v1"]
    require(len(rows) == 1, f"expected one ContractManifest: {path}")
    return json.loads(bytes(rows[0]["value"]), object_pairs_hook=unique)["manifest"]


def check_entry(manifest, name):
    entries = [e for e in manifest["entries"] if e["name"] == name]
    require(len(entries) == 1, f"missing/duplicate entry {name}")
    entry = entries[0]
    require(entry["parameters"] == ["u32"] and entry["returns"] == ["u32"], f"wrong signature: {name}")
    require(len(entry.get("object_slots", [])) == 1 and
            all(entry["object_slots"][0].get(k) == v for k, v in SLOT.items()), f"wrong object slot: {name}")
    require(integer(entry["entry_id"]) and entry["rva_symbol"], f"missing entry identity: {name}")
    return {k: entry[k] for k in ("entry_id", "rva_symbol", "parameters", "returns", "object_slots")}


def packer(binary, *args):
    result = subprocess.run([str(binary), *map(str, args)], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require(result.returncode == 0, "production BPA packer rejected artifacts: " + result.stdout[-3000:])


def freeze(output, selected_plan, kernel, packer_binary, source_root=ROOT, bpa_overrides=None,
           toolchains_report=None):
    """Validate sidecars with the production packer, then publish a new snapshot.

    This does not attest when/how old out/ files were compiled. Repacking proves
    sidecar/BPA consistency, NOT current-source build provenance or deployment.
    """
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite handoff directory")
    require(packer_binary.is_file() and os.access(packer_binary, os.X_OK), "build rust_bpa_pack first")
    kernel_data = kernel.read_bytes()
    require(kernel_data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in kernel_data and
            not any(f"TXPLANE_ABI_SUITE_{s}".encode() in kernel_data for s in (4, 5, 6)), "expected Stable V1 Suite7 Kernel ELF")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="t6-handoff-", dir=output.parent) as temp:
        staged = Path(temp) / "snapshot"
        staged.mkdir()
        records, entries, origins = {}, {}, {}

        def save(name, data):
            require(bool(data), f"empty artifact: {name}")
            destination = inside(staged, name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            records[name] = {"size": len(data), "sha256": sha(data)}

        save("kernel.elf", kernel_data)
        if toolchains_report is not None:
            report = read(toolchains_report)
            require(report.get("status") == "PASS", "toolchains report did not pass")
            save("toolchains.json", toolchains_report.read_bytes())
        for role, artifact in selected_plan["artifacts"].items():
            roots, metadata = [], {}
            for module in artifact["modules"]:
                original = inside(source_root, module)
                member = original.name
                copied = staged / "members" / role / member
                names = ("Cargo.toml", "out/package.abi", f"out/{member}.so", f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml")
                for name in names:
                    save(f"members/{role}/{member}/{name}", inside(original, name).read_bytes())
                metadata[member] = manifest_from_abi(copied / "out/package.abi")
                roots.extend(("--module", str(copied)))
            bpa = (bpa_overrides or {}).get(role) or inside(source_root, artifact["bpa"])
            origins[role] = str(bpa.resolve())
            save(f"artifacts/{role}.bpa", bpa.read_bytes())
            packer(packer_binary, "verify", "-i", staged / f"artifacts/{role}.bpa")
            repacked = Path(temp) / f"{role}.bpa"
            packer(packer_binary, "pack", *roots, "-o", repacked)
            require(repacked.read_bytes() == (staged / f"artifacts/{role}.bpa").read_bytes(), f"stale BPA/sidecar mismatch: {role}")
            domains = {m["domain_id"] for m in metadata.values()}
            require(len(domains) == (2 if role == "separate" else 1), f"wrong domain topology: {role}")
            for cell in selected_plan["cells"]:
                if cell["artifact"] == role:
                    entries[cell["variant"]] = check_entry(metadata[cell["module"]], cell["function"])
        save("plan.json", encoded(selected_plan))
        provenance = subprocess.check_output(["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True).strip()
        dirty = experiment_status(source_root)
        handoff = {"schema": "txplane.t6-scan.artifacts.v1", "status": "ARTIFACTS_VALIDATED",
                   "chain_execution": "NOT_RUN", "plan_sha256": records["plan.json"]["sha256"],
                   "source_at_freeze": {"commit": provenance, "dirty": bool(dirty)},
                   "build_provenance": "NOT_ATTESTED", "driver": None,
                   "source_bpa_paths": origins,
                   "toolchains_report": "toolchains.json" if toolchains_report else None,
                   "packer_sha256": sha(packer_binary.read_bytes()), "entries": entries, "files": records}
        (staged / "manifest.json").write_bytes(encoded(handoff))
        # copytree refuses any existing destination; never overwrites old evidence.
        shutil.copytree(staged, output)
    return handoff


def check_snapshot(directory):
    manifest = read(directory / "manifest.json")
    require(manifest["schema"] == "txplane.t6-scan.artifacts.v1" and
            manifest["status"] == "ARTIFACTS_VALIDATED", "wrong artifact manifest")
    files = manifest["files"]
    require({"kernel.elf", "artifacts/separate.bpa", "artifacts/group.bpa", "plan.json"} <= set(files),
            "snapshot is missing required artifact roles")
    actual = {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
    require(actual == set(files) | {"manifest.json"}, "snapshot has missing/extra files")
    for name, record in files.items():
        path = inside(directory, name)
        data = path.read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and
                sha(data) == record["sha256"], f"artifact digest mismatch: {name}")
    require(files["plan.json"]["sha256"] == manifest["plan_sha256"], "plan identity mismatch")
    return manifest


def write_new(path, value):
    # New files only: protects source, inputs, symlinks and previous reports.
    require(path.suffix == ".json", "output must be a new .json file")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(encoded(value))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "freeze", "check"))
    profile_argument = parser.add_argument("--profile", choices=("quick", "perf", "e06-formal"), default=None)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--kernel", type=Path, default=ROOT / "kernel/kernel.elf")
    parser.add_argument("--packer", type=Path, default=ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/target/debug/rust_bpa_pack")
    parser.add_argument("--group-bpa", type=Path, help="explicit alternate BPA; still must match module sidecars")
    parser.add_argument("--separate-bpa", type=Path, help="explicit alternate BPA; still must match module sidecars")
    parser.add_argument("--toolchains-report", type=Path, help="current environment snapshot, not build attestation")
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    try:
        # Use the existing profile parser (including Python <3.11 TOML fallback).
        from main import profile_config
        selected = plan(profile_config(args.profile))
        if args.command == "plan":
            if args.output:
                write_new(args.output, selected)
            else:
                print(encoded(selected).decode(), end="")
        elif args.command == "freeze":
            require(args.directory is not None and args.output is None, "freeze requires --directory, not --output")
            freeze(args.directory, selected, args.kernel, args.packer,
                   bpa_overrides={"group": args.group_bpa, "separate": args.separate_bpa},
                   toolchains_report=args.toolchains_report)
            print(f"T6 artifacts validated: {args.directory}; build provenance NOT_ATTESTED; chain execution NOT_RUN")
        else:
            require(args.directory is not None and args.output is None, "check requires --directory, not --output")
            check_snapshot(args.directory)
            print("T6 snapshot checksums: PASS; chain execution NOT_RUN")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"T6 handoff error: {error}\n")


if __name__ == "__main__":
    main()
