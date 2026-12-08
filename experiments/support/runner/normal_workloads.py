#!/usr/bin/env python3
"""OPT-004 batch 2 artifact handoff; workload_experiment owns execution/timing."""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha, write_new

DEFINITION = ROOT / "experiments/workloads/normal/v1"
ROLES = ("foundation", "security", "function")


def definitions(directory=DEFINITION):
    data = {role: read(directory / f"{role}.json") for role in ROLES}
    for role, item in data.items():
        require(type(item["schema_version"]) is int and item["schema_version"] == 1
                and type(item["version"]) is int and item["version"] == (2 if role == "foundation" else 1), "wrong workload version")
        require(item["benchmark_group"] == "normal", "failure workloads must not enter normal set")
    foundation = data["foundation"]
    require(encoded([r["selector"] for r in foundation["cases"]]) == encoded(list(range(1, 8))),
            "Foundation workload must contain exactly seven normal selectors")
    require(encoded(foundation["sequence"]) == encoded({"warmup_transactions": 0, "measured_transactions": 1}),
            "Foundation fixed-state workload cannot be repeated or warmed in place")
    security = data["security"]
    require(type(security["argument"]) is int and security["argument"] == 5
            and security["variants"] == ["unbound", "fixed-allow", "checked-allow"], "security grid changed")
    require(encoded([(h["id"], h["mask"], h["module_id"], h["config_u32"], h["kcall_id"], h["error_code"])
                     for h in security["hooks"]]) == encoded([
                         ("call-enter", 1, 40, [0x34434553, 1, 4, 256, 1], None, 0x8401),
                         ("kcall-request", 2, 20, [4, 256], 4, 77),
                         ("tx-effect-check", 4, 19, [1], None, 77)]), "security hook/config changed")
    service = data["function"]["service"]
    pair = bytes.fromhex(service["pair_hex"])
    require(pair == bytes(64) and sha(pair) == service["root_hex"] and service["result_hex"] == "01",
            "known-pair must match independent SHA256(64 zero bytes)")
    require(encoded([service[k] for k in ("module_id", "export_id", "abi_ref", "kcall_id", "hcall_id",
                                         "request_bytes", "result_bytes", "business_sha256_calls", "business_sha256_bytes")])
            == encoded([32, 0, 1, 0x830, 0x83000001, 96, 1, 1, 64]), "FUNCTION v1 parameters changed")
    return data


def plan(profile, directory=DEFINITION):
    from performance_stats import policy
    data = definitions(directory)
    require(type(profile["warmup"]) is int and profile["warmup"] == 0, "outer warmup is not sequence prewarming")
    require(integer(profile["repetitions"], 1) and profile["seeds"] and
            all(type(seed) is int for seed in profile["seeds"]) and
            len(set(profile["seeds"])) == len(profile["seeds"]), "invalid repetition plan")
    repeated = profile.get("sequence", {"warmup_transactions": 0, "measured_transactions": 2})
    require(integer(repeated["warmup_transactions"]) and integer(repeated["measured_transactions"], 1),
            "invalid transaction counts")
    cells = []
    for row in data["foundation"]["cases"]:
        cells.append({**row, "id": f'foundation-{row["id"]}', "workload": "foundation", "module": "root_a",
                      "payload_hex": row["selector"].to_bytes(4, "little").hex(), "parameters": ["u32"],
                      "returns": [], "sequence": data["foundation"]["sequence"],
                      "lifecycle": data["foundation"]["lifecycle"]})
    for hook in data["security"]["hooks"]:
        config = b"".join(v.to_bytes(4, "little") for v in hook["config_u32"]).hex()
        for variant in data["security"]["variants"]:
            cells.append({"id": f'security-{hook["id"]}-{variant}', "workload": "security",
                          "module": "fib", "function": "fib_boot_with_argument", "parameters": ["u32"],
                          "returns": [], "payload_hex": "05000000", "hook": hook, "variant": variant,
                          "config_hex": config if variant != "unbound" else "",
                          "security_txar": None if variant == "unbound" else f'security/{hook["id"]}-{variant}.txar',
                          "cost": hook["cost"], "sequence": repeated, "lifecycle": "same-process-sequence"})
    cells.append({"id": "function-known-pair", "workload": "function", "module": "function_caller",
                  "function": "verify_known_pair", "parameters": [], "returns": [], "payload_hex": "",
                  "sequence": repeated, "lifecycle": "same-process-sequence", "cost": data["function"]["cost"]})
    require(len({c["id"] for c in cells}) == 17, "duplicate/missing cells")
    schedule = [{"cell_id": cell["id"], "seed": seed, "repetition": repetition}
                for seed in profile["seeds"] for repetition in range(profile["repetitions"])
                for cell in cells[repetition % len(cells):] + cells[:repetition % len(cells)]]
    repeats = len(profile["seeds"]) * profile["repetitions"]
    return {"schema": "txplane.normal.plan.v1", "definitions": data, "cells": cells, "schedule": schedule,
            "report_policy": policy(cells, "normal"),
            "abi_suite_id": 7, "definition_sha256": sha(encoded(data)),
            "coverage": {"foundation": 7, "security": 9, "function": 1, "cells": 17,
                         "independent_sequences": len(schedule),
                         "measured_transactions": repeats * sum(c["sequence"]["measured_transactions"] for c in cells)},
            "execution": {"status": "NOT_RUN", "adapter_status": "RECORDED_BUILD_REQUIRED",
                          "required_capabilities": ["real-deploy-and-active-config", "same-process-factory-and-ledger",
                                                    "per-transaction-monotonic-timing", "receipt-and-object-state",
                                                    "kernel-hook-and-function-observation"]},
            "science_pass": False, "paper_candidate": False}


def entry_metadata(manifest, cell):
    entries = [e for e in manifest["entries"] if e["name"] == cell["function"]]
    require(len(entries) == 1, f'missing/duplicate entry: {cell["id"]}')
    entry = entries[0]
    require(entry["parameters"] == cell["parameters"] and entry["returns"] == cell["returns"]
            and integer(entry["entry_id"]) and isinstance(entry["rva_symbol"], str) and entry["rva_symbol"],
            f'entry signature/identity mismatch: {cell["id"]}')
    if cell["workload"] != "foundation":
        require(not entry.get("object_slots") and not entry.get("security_bindings"),
                "normal baseline must have no implicit objects/security bindings")
    return entry


def security_args(cell, input_path, output_path, kernel):
    hook = cell["hook"]
    # Same metadata/config in fixed and checked variants: only the ELF differs.
    return ["pack", "--input", input_path, "--output", output_path,
            "--module-id", hook["module_id"], "--hook-mask", hook["mask"], "--stack-budget", 1024,
            "--error-code", hook["error_code"], "--config-hex", cell["config_hex"],
            "--target-profile", "stable-v1", "--kernel", kernel]


def freeze(output, selected, kernel, bpa_packer, module_packer, source_root=ROOT, overrides=None):
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite handoff directory")
    kernel_bytes = kernel.read_bytes()
    require(kernel_bytes.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in kernel_bytes
            and not any(f"TXPLANE_ABI_SUITE_{s}".encode() in kernel_bytes for s in (4, 5, 6)), "expected Stable V1 Suite7 Kernel ELF")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="normal-handoff-", dir=output.parent) as temporary:
        staged = Path(temporary) / "snapshot"
        staged.mkdir()
        records, entries = {}, {}

        def save(name, value):
            path = inside(staged, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            require(bool(value), f"empty input: {name}")
            with path.open("xb") as stream:
                stream.write(value)
            records[name] = {"size": len(value), "sha256": sha(value)}
            return path

        save("kernel.elf", kernel_bytes)
        save("plan.json", encoded(selected))
        for role in ROLES:
            artifact = selected["definitions"][role]["artifact"]
            roots, manifests = [], {}
            for relative in artifact["modules"]:
                original = inside(source_root, relative)
                member = original.name
                for name in ("Cargo.toml", "out/package.abi", f"out/{member}.so", f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml"):
                    save(f"members/{role}/{member}/{name}", inside(original, name).read_bytes())
                copied = staged / f"members/{role}/{member}"
                roots.extend(("--module", copied))
                manifests[member] = manifest_from_abi(copied / "out/package.abi")
            source = (overrides or {}).get(role) or inside(source_root, artifact["bpa"])
            packed = save(f"artifacts/{role}.bpa", source.read_bytes())
            packer(bpa_packer, "verify", "-i", packed)
            candidate = Path(temporary) / f"{role}.bpa"
            packer(bpa_packer, "pack", *roots, "-o", candidate)
            require(candidate.read_bytes() == packed.read_bytes(), f"stale BPA/sidecar mismatch: {role}")
            for cell in selected["cells"]:
                if cell["workload"] == role:
                    entries[cell["id"]] = entry_metadata(manifests[cell["module"]], cell)
        # Package existing typed Rust ELFs with explicit event/config metadata.
        for cell in selected["cells"]:
            if cell["workload"] != "security" or cell["variant"] == "unbound":
                continue
            source = (selected["definitions"]["security"]["fixed_allow_elf"]
                      if cell["variant"] == "fixed-allow" else cell["hook"]["checked_elf"])
            elf_name = cell["security_txar"].replace(".txar", ".elf")
            elf = save(elf_name, inside(source_root, source).read_bytes())
            candidate = Path(temporary) / (cell["id"] + ".txar")
            packer(module_packer, *security_args(cell, elf, candidate, staged / "kernel.elf"))
            packer(module_packer, "verify", candidate, "--target-profile", "stable-v1",
                   "--kernel", staged / "kernel.elf")
            save(cell["security_txar"], candidate.read_bytes())
        service = selected["definitions"]["function"]["service"]
        function_elf = save("function/merkle_verify.elf", inside(source_root, service["elf"]).read_bytes())
        function_txar = save("function/merkle_verify.txar", inside(source_root, service["txar"]).read_bytes())
        packer(module_packer, "verify-function", function_txar, "--target-profile", "stable-v1")
        candidate = Path(temporary) / "function.txar"
        packer(module_packer, "pack-function", "--input", function_elf, "--output", candidate,
               "--module-id", 32, "--max-request-bytes", 96, "--max-result-bytes", 1,
               "--error-code", "0x8301", "--error-code", "0x8302", "--hcall-id", "0x83000001")
        require(candidate.read_bytes() == function_txar.read_bytes(), "stale FUNCTION TXAR/ELF mismatch")
        manifest = {"schema": "txplane.normal.artifacts.v1", "status": "ARTIFACTS_VALIDATED",
                    "chain_execution": "NOT_RUN", "build_provenance": "NOT_ATTESTED", "driver": None,
                    "source_at_freeze": {"commit": subprocess.check_output(["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True).strip(),
                                         "dirty": bool(experiment_status(source_root))},
                    "plan_sha256": records["plan.json"]["sha256"], "entries": entries, "files": records,
                    "packer_sha256": {"bpa": sha(bpa_packer.read_bytes()), "module": sha(module_packer.read_bytes())}}
        (staged / "manifest.json").write_bytes(encoded(manifest))
        shutil.copytree(staged, output)
    return manifest


def check_snapshot(directory):
    manifest = read(directory / "manifest.json")
    require(manifest["schema"] == "txplane.normal.artifacts.v1" and manifest["status"] == "ARTIFACTS_VALIDATED", "wrong snapshot schema")
    files = manifest["files"]
    required = {"plan.json", "kernel.elf", "function/merkle_verify.txar", "function/merkle_verify.elf"}
    required.update(f"artifacts/{role}.bpa" for role in ROLES)
    required.update(f"security/{hook}-{variant}.{suffix}" for hook in ("call-enter", "kcall-request", "tx-effect-check")
                    for variant in ("fixed-allow", "checked-allow") for suffix in ("elf", "txar"))
    require(required <= files.keys(), "missing required artifact roles")
    require({str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
            == set(files) | {"manifest.json"}, "missing/extra snapshot files")
    for name, record in files.items():
        data = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and sha(data) == record["sha256"],
                f"artifact checksum mismatch: {name}")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "plan identity mismatch")
    require(read(directory / "plan.json")["definitions"]["foundation"]["version"] == 2, "unsupported Foundation workload")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "freeze", "check"))
    profile_argument = parser.add_argument("--profile", choices=("quick", "perf"), default=None)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--kernel", type=Path, default=ROOT / "kernel/kernel.elf")
    parser.add_argument("--bpa-packer", type=Path, default=ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/target/debug/rust_bpa_pack")
    parser.add_argument("--module-packer", type=Path, default=ROOT / "sdk-and-tools/target/debug/txplane-security-pack")
    parser.add_argument("--bpa", action="append", default=[], metavar="ROLE=PATH")
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    try:
        from main import profile_config
        if args.command == "plan":
            selected = plan(profile_config(args.profile))
            if args.output:
                write_new(args.output, selected)
            else:
                print(encoded(selected).decode(), end="")
        else:
            require(args.directory is not None and args.output is None, "use --directory, not --output")
            if args.command == "freeze":
                overrides = {}
                for item in args.bpa:
                    role, path = item.split("=", 1)
                    require(role in ROLES and role not in overrides and path, "invalid/duplicate BPA override")
                    overrides[role] = Path(path)
                freeze(args.directory, plan(profile_config(args.profile)), args.kernel,
                       args.bpa_packer, args.module_packer, overrides=overrides)
            else:
                check_snapshot(args.directory)
            print("Normal workload artifact checks: PASS; build provenance NOT_ATTESTED; chain execution NOT_RUN")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"normal handoff error: {error}\n")


if __name__ == "__main__":
    main()
