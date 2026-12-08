"""Prepare the four normal workloads used by quick-perf. Skip unused Foundation, governance, Policy, upgrade Kernel and security modules. Verify BPA repack consistency, entry metadata, Kernel binding and TXAR. Full normal experiments and T1–T10 use their own acceptance paths.
Tests: python3 -B scripts/tests/test_quick_perf_normal.py.
"""
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import tempfile

import normal_workloads as normal
from performance_stats import policy
from workspace_paths import experiment_status
from t6_scan import ROOT, encoded, inside, integer, manifest_from_abi, packer, read, require, sha

CELL_IDS = ("security-call-enter-unbound", "security-call-enter-checked-allow",
            "security-tx-effect-check-checked-allow", "function-known-pair")
ROLES = ("security", "function")
SCOPE = "quick-perf-normal-four-v1"
SCHEMA = "txplane.quick-perf.normal.artifacts.v1"


def plan(profile, root=ROOT):
    """Narrow preparation to these scenarios while preserving their bytes and parameters."""
    selected = normal.plan(profile, root / "experiments/workloads/normal/v1")
    selected["cells"] = [cell for cell in selected["cells"] if cell["id"] in CELL_IDS]
    require(tuple(cell["id"] for cell in selected["cells"]) == CELL_IDS, "quick-perf normal cells changed")
    selected["schedule"] = [row for row in selected["schedule"] if row["cell_id"] in CELL_IDS]
    repeats = len(profile["seeds"]) * profile["repetitions"]
    selected["coverage"] = {"foundation": 0, "security": 3, "function": 1, "cells": 4,
        "independent_sequences": len(selected["schedule"]),
        "measured_transactions": repeats * sum(c["sequence"]["measured_transactions"] for c in selected["cells"])}
    selected["report_policy"] = policy(selected["cells"], "normal")
    # The full matrix's fixed-allow references are not present in this scope.
    for item in selected["report_policy"]["cells"].values():
        if item["baseline_cell"] not in CELL_IDS:
            item.update(baseline_cell=None, relation="absolute-only; reference outside quick-perf scope")
    selected["quick_perf_scope"] = SCOPE
    selected["source_profile"] = deepcopy(profile)
    return selected


def member_files(member):
    return ("Cargo.toml", "out/package.abi", f"out/{member}.so",
            f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml")


def expected_files(selected):
    names = {"kernel.elf", "plan.json", "function/merkle_verify.elf", "function/merkle_verify.txar"}
    for role in ROLES:
        names.add(f"artifacts/{role}.bpa")
        for relative in selected["definitions"][role]["artifact"]["modules"]:
            member = Path(relative).name
            names.update(f"members/{role}/{member}/{name}" for name in member_files(member))
    for cell in selected["cells"]:
        if cell.get("security_txar"):
            names.update((cell["security_txar"], cell["security_txar"].replace(".txar", ".elf")))
    return names


def prepare_handoff(output, profile, kernel, bpa_packer, module_packer, run, root=ROOT):
    """The caller records run(argv) evidence and freezes the source and tool identities."""
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite handoff directory")
    selected = plan(profile, root)
    meta = root / "sdk-and-tools/tools/source/gen_contract_meta/target/perf-tool/gen_contract_meta"
    for contract in ("txplane_fib_entry1", "txplane_t8_function_kcall"):
        run(["make", "-C", str(root / "contract-examples" / contract),
             f"RUST_BPA_PACK={bpa_packer}", f"GEN_CONTRACT_META={meta}",
             f"GEN_CONTRACT_META_SHARED_TARGET_DIR={root / 'target/quick-perf-meta'}",
             "GEN_CONTRACT_META_PREFER_MEMBER_CACHE=1",
             f"PACK={module_packer}", f"KERNEL_ELF={kernel}", "all"])
    run(["make", "-C", str(root / "contract-examples/txplane_t7_entryprobe_v2/security-modules"),
         "out/effect_commitment_guard.elf"])
    run(["make", "-C", str(root / "contract-examples/txplane_t8_security_kernel_upgrade"),
         "out/security_upgrade_guard.elf"])
    return freeze(output, selected, kernel, bpa_packer, module_packer, root)


def freeze(output, selected, kernel, bpa_packer, module_packer, root=ROOT):
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite handoff directory")
    require(encoded(selected) == encoded(plan(selected["source_profile"], root)), "wrong quick-perf normal plan")
    kernel_bytes = kernel.read_bytes()
    check_kernel(kernel_bytes)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="quick-normal-handoff-", dir=output.parent) as temporary:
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
                original = inside(root, relative)
                member = original.name
                for name in member_files(member):
                    save(f"members/{role}/{member}/{name}", inside(original, name).read_bytes())
                copied = staged / f"members/{role}/{member}"
                roots.extend(("--module", copied))
                manifests[member] = manifest_from_abi(copied / "out/package.abi")
            packed = save(f"artifacts/{role}.bpa", inside(root, artifact["bpa"]).read_bytes())
            packer(bpa_packer, "verify", "-i", packed)
            candidate = Path(temporary) / f"{role}.bpa"
            packer(bpa_packer, "pack", *roots, "-o", candidate)
            require(candidate.read_bytes() == packed.read_bytes(), f"stale BPA/sidecar mismatch: {role}")
            for cell in selected["cells"]:
                if cell["workload"] == role:
                    entries[cell["id"]] = normal.entry_metadata(manifests[cell["module"]], cell)
        for cell in selected["cells"]:
            if not cell.get("security_txar"):
                continue
            elf = save(cell["security_txar"].replace(".txar", ".elf"),
                       inside(root, cell["hook"]["checked_elf"]).read_bytes())
            candidate = Path(temporary) / (cell["id"] + ".txar")
            packer(module_packer, *normal.security_args(cell, elf, candidate, staged / "kernel.elf"))
            packer(module_packer, "verify", candidate, "--target-profile", "stable-v1",
                   "--kernel", staged / "kernel.elf")
            save(cell["security_txar"], candidate.read_bytes())
        service = selected["definitions"]["function"]["service"]
        function_elf = save("function/merkle_verify.elf", inside(root, service["elf"]).read_bytes())
        function_txar = save("function/merkle_verify.txar", inside(root, service["txar"]).read_bytes())
        packer(module_packer, "verify-function", function_txar, "--target-profile", "stable-v1")
        candidate = Path(temporary) / "function.txar"
        packer(module_packer, "pack-function", "--input", function_elf, "--output", candidate,
               "--module-id", 32, "--max-request-bytes", 96, "--max-result-bytes", 1,
               "--error-code", "0x8301", "--error-code", "0x8302", "--hcall-id", "0x83000001")
        require(candidate.read_bytes() == function_txar.read_bytes(), "stale FUNCTION TXAR/ELF mismatch")
        manifest = {"schema": SCHEMA, "status": "ARTIFACTS_VALIDATED", "quick_perf_scope": SCOPE,
            "chain_execution": "NOT_RUN", "build_provenance": "NOT_ATTESTED", "driver": None,
            "source_at_freeze": {"commit": subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
                "dirty": bool(experiment_status(root))},
            "plan_sha256": records["plan.json"]["sha256"], "entries": entries, "files": records,
            "packer_sha256": {"bpa": sha(bpa_packer.read_bytes()), "module": sha(module_packer.read_bytes())}}
        (staged / "manifest.json").write_bytes(encoded(manifest))
        check_snapshot(staged, root)
        shutil.copytree(staged, output)
    return manifest


def check_kernel(data):
    require(data.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in data
            and not any(f"TXPLANE_ABI_SUITE_{s}".encode() in data for s in (4, 5, 6)),
            "expected Stable V1 Suite7 Kernel ELF")


def check_snapshot(directory, root=ROOT):
    require(not directory.is_symlink() and not any(p.is_symlink() for p in directory.rglob("*")),
            "quick-perf normal snapshot must not contain symlinks")
    manifest = read(directory / "manifest.json")
    require(manifest.get("schema") == SCHEMA and manifest.get("status") == "ARTIFACTS_VALIDATED"
            and manifest.get("quick_perf_scope") == SCOPE, "wrong quick-perf normal snapshot scope")
    selected = read(directory / "plan.json")
    require(selected.get("quick_perf_scope") == SCOPE, "wrong quick-perf normal plan scope")
    require(encoded(selected) == encoded(plan(selected["source_profile"], root)), "quick-perf normal plan changed")
    files = manifest["files"]
    require(set(files) == expected_files(selected), "missing/extra quick-perf normal artifact roles")
    require({p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
            == set(files) | {"manifest.json"}, "missing/extra snapshot files")
    for name, record in files.items():
        data = inside(directory, name).read_bytes()
        require(integer(record["size"], 1) and len(data) == record["size"] and sha(data) == record["sha256"],
                f"artifact checksum mismatch: {name}")
    require(manifest["plan_sha256"] == files["plan.json"]["sha256"], "plan identity mismatch")
    check_kernel((directory / "kernel.elf").read_bytes())
    entries = {}
    for cell in selected["cells"]:
        abi = directory / f'members/{cell["workload"]}/{cell["module"]}/out/package.abi'
        entries[cell["id"]] = normal.entry_metadata(manifest_from_abi(abi), cell)
    require(encoded(entries) == encoded(manifest["entries"]), "quick-perf normal entry metadata changed")
    return manifest
