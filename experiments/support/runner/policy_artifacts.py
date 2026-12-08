#!/usr/bin/env python3
"""Package source-built internal POLICY probes using the production BPA packer.

Reuses chain/programs/policy, not a new user-facing assembly contract or wire ABI.
POLICY modules are wrapped into TXAR by the SDK encoder in the bounded driver.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

from t6_scan import ROOT, require


def manifest(name, index, root_policy, child_policy, cross):
    def slots(policy):
        return [{"position": 0, "direction": "input", "policy_id": policy,
                 "source": "sender_provided", "bound_state_key": 0,
                 "object_type_id": 7, "layout_ref": 1}]
    result = {"schema": 1, "member": name, "member_index": 0, "domain_id": index+1,
              "creatable_object_types": [7] if index == 0 else [],
              "heap_size": 4096, "stack_size": 4096, "instruction_budget": 8000000,
              "entries": [{"name": "root", "entry_id": 0, "rva_symbol": "_start",
                           "parameters": [], "returns": [],
                           "object_slots": slots(root_policy if index == 0 else child_policy)}]}
    if index == 0 and cross:
        result.update(dependencies=["policy_child"], call_imports=[
            {"import_id": 0, "target_contract": "self::policy_child", "target_entry_id": 0,
             "parameters": [], "returns": [], "object_slots": slots(child_policy)}])
    return result


def pack(elf, output, packer):
    require(not output.exists() and not output.is_symlink(), "new POLICY package directory required")
    output.mkdir(parents=True)
    for route in ("root", "child"):
        for binding in ("builtin", "custom"):
            cross = route == "child"
            custom = 1 if binding == "builtin" else 16
            argv = [str(packer), "pack"]
            for index, name in enumerate(("policy_root", "policy_child") if cross else ("policy_root",)):
                module = output/f"{route}-{binding}"/name
                (module/"out").mkdir(parents=True)
                (module/"Cargo.toml").write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\n')
                shutil.copyfile(elf/f"root-{int(cross and index == 0)}.elf", module/f"out/{name}.so")
                (module/f"out/{name}_struct_layouts.yaml").write_text("{}\n")
                envelope = {"schema": 1, "package": name,
                            "manifest": manifest(name, index, 1 if cross else custom, custom, cross)}
                abi = [{"self_module_handle_idx": 0, "module_handles": [{"address": 0, "name": 0}],
                        "address_identifiers": ["0"*64], "identifiers": [name], "metadata": [{
                            "key": list(b"txplane.contract-manifest.v1"),
                            "value": list(json.dumps(envelope, separators=(",", ":")).encode())}]}]
                (module/"out/package.abi").write_text(json.dumps(abi))
                # These modules are generated here from the source-built POLICY
                # ELF and ABI. Record their real bytes for the new packer gate.
                subprocess.run([sys.executable, "-B", str(ROOT / "scripts/build_tools/txplane-compile-id.py"),
                                "stamp", str(module / f"out/{name}.so"),
                                "--related", str(module / "out/package.abi"),
                                "--related", str(module / f"out/{name}_struct_layouts.yaml")], check=True)
                argv += ["--module", str(module)]
            subprocess.run(argv+["-o", str(output/f"{route}-{binding}.bpa")], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--packer", type=Path, required=True)
    args = parser.parse_args()
    pack(args.elf.resolve(), args.output.resolve(), args.packer.resolve())
