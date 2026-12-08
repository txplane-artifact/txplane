#!/usr/bin/env python3
"""Generate counted fixture workspaces, then use the official SDK/metadata/BPA build.

All generated inputs and outputs stay beneath the explicit build directory.
The common Rust source and count list are committed inputs, not test-written
manifests that bypass deployment. Each BPA goes through normal chain deployment.
"""
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess

source = Path(__file__).resolve().parent
root = source.parents[1]
sys.path.insert(0, str(root / "scripts"))
from txplane_config.integration import build_environment, project

parser = argparse.ArgumentParser()
parser.add_argument("--output", required=True)
parser.add_argument("--counts", type=int, nargs="+", default=[0, 1, 2, 8, 9, 20])
parser.add_argument("--assembly-only", action="store_true",
                    help="rebuild SECURITY assembly fixtures while reusing existing counted BPAs")
parser.add_argument("--counts-only", action="store_true",
                    help="build only disjoint counted BPAs; assembly is a separate joined task")
parser.add_argument("--negative-controls", action="store_true",
                    help="also build deliberately wrong length/bitmap expectations for oracle checks")
parser.add_argument("--jobs", type=int)
args = parser.parse_args()
if args.assembly_only and args.counts_only:
    parser.error('assembly-only and counts-only are mutually exclusive')
build_jobs = project(root)["effective"]["build"]["parallelism"]["build_jobs"]
if args.jobs is None:
    args.jobs = build_jobs
if args.jobs < 1 or len(set(args.counts)) != len(args.counts):
    parser.error("jobs must be positive and counts must be unique")
output = Path(args.output).resolve()
output.mkdir(parents=True, exist_ok=True)
sdk = root / "sdk-and-tools"
if len(set(args.counts)) != len(args.counts) or any(count not in (0, 1, 2, 8, 9, 20) for count in args.counts):
    raise ValueError("duplicate or unsupported acceptance count")


def build_count(count):
    workspace = output / f"observe-{count}"
    workspace.mkdir(exist_ok=False)
    for name in (".platform", ".cargo"):
        shutil.copytree(source / name, workspace / name)
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copyfile(source / name, workspace / name)
    module = workspace / "modules/cache_probe"
    (module / "src").mkdir(parents=True)
    shutil.copyfile(source / "observe.rs", module / "src/lib.rs")
    shutil.copyfile(source / "modules/cache_probe/build.rs", module / "build.rs")
    manifest = f'''[package]
name = "cache_probe"
version = "0.1.0"
edition = "2021"
[lib]
crate-type = ["rlib", "cdylib"]
[dependencies]
txplane-runtime = {{ path = {json.dumps(str(sdk / 'crates/txplane-runtime'))} }}
[build-dependencies]
txplane-build = {{ path = {json.dumps(str(sdk / 'crates/txplane-build'))} }}
[package.metadata.txplane]
collect = true
[package.metadata.txplane.dependencies]
txplane-runtime = "0x1"
[package.metadata.txplane.contract_manifest]
domain_id = 10
creatable_object_types = [1]
'''
    for index in range(count):
        manifest += f'''[[package.metadata.txplane.contract_manifest.bound_objects]]
object_id = {1000 + index}
bound_state_key = {index + 1}
access = "write"
'''
    for entry in range(7):
        name = "observe_work" if entry == 0 else f"slots_{entry}"
        manifest += f'''[[package.metadata.txplane.contract_manifest.entries]]
name = "{name}"
entry_id = {entry}
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = ["u32"]
'''
        for index in range(entry * 3, min(count, entry * 3 + 3)):
            manifest += f'''[[package.metadata.txplane.contract_manifest.entries.object_slots]]
position = {index % 3}
direction = "input"
policy_id = 4294967295
source = "domain_bound"
bound_state_key = {index + 1}
object_type_id = 1
layout_ref = 1
'''
    (module / "Cargo.toml").write_text(manifest)
    (module / "makefile").write_text("PROJECT_NAME = cache_probe\ninclude " +
        str(root / "contract-examples/txplane_fib_entry/module_artifacts.mk") + "\n")
    packer = sdk / "tools/source/rust_bpa_pack/run-in-tree.sh"
    bpa = workspace / "out/observe.bpa"
    bpa.parent.mkdir(exist_ok=True)
    # Each count owns its source, Cargo target and out/. Only compiler outputs
    # for the native tools are shared. Never concurrently build one workspace.
    with (workspace / "build.log").open("w") as log:
        def run(command):
            subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT,
                           env=os.environ | {"CARGO_BUILD_JOBS": str(build_jobs)})
        run(["make", "-C", str(module), "artifacts", f"SDK_ROOT={sdk}"])
        run(["sh", str(packer), "pack", "--module", str(module), "-o", str(bpa)])
        run(["sh", str(packer), "verify", "-i", str(bpa)])
    print(f"OBSERVE_BUILD count={count} status=PASS log={workspace / 'build.log'}", flush=True)


# The context joins even failing builds. No assembly/manifest publication or
# real execution may start while a background compiler is still writing.
# Workspaces have separate Cargo targets and module metadata directories.
# Shared SDK tool builds use Cargo locks; do not parallelize Make recipe steps.
if not args.assembly_only:
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(build_count, args.counts))

if args.counts_only:
    sys.exit(0)

layout_command = [
    "cargo", "run", "--locked", "--offline", "--quiet", "-p", "txplane-kernel-module",
    "--example", "observe-fixture-layout"]
# The native layout generator has its own feature recipe. Prepare that recipe
# even when the surrounding acceptance runner uses a Host diagnostic build.
layout = subprocess.check_output(layout_command, cwd=root, text=True,
    env=build_environment(layout_command, prepare=True, script_recipe=True, root=root))
(output / "observe-layout.inc").write_text(layout)

# Same assembler/linker as the existing real POLICY source fixtures.
subprocess.run(["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32", "-I", str(output), "-o",
    str(output / "observe.o"), str(source / "observe.S")], check=True)
sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=root, text=True).strip()
host = next(line.split(": ")[1] for line in subprocess.check_output(
    ["rustc", "-vV"], cwd=root, text=True).splitlines() if line.startswith("host: "))
subprocess.run([str(Path(sysroot) / f"lib/rustlib/{host}/bin/rust-lld"), "-flavor", "gnu",
    "-m", "elf32lriscv", "-shared", "-Bsymbolic", "--no-relax", "--entry=observe_entry",
    "-T", str(root / "chain/txplane-chain/programs/policy/module.ld"),
    "-o", str(output / "observe.elf"), str(output / "observe.o")], check=True)

subprocess.run(["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32", "-o",
    str(output / "direct.o"), str(source / "direct.S")], check=True)
subprocess.run([str(Path(sysroot) / f"lib/rustlib/{host}/bin/rust-lld"), "-flavor", "gnu",
    "-m", "elf32lriscv", "-shared", "-Bsymbolic", "--no-relax", "--entry=direct_entry",
    "-T", str(root / "chain/txplane-chain/programs/policy/module.ld"),
    "-o", str(output / "direct.elf"), str(output / "direct.o")], check=True)

subprocess.run(["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32",
    "-I", str(output), "--defsym", "OBSERVE_CAPACITY=0", "--defsym", "EXPECT_ERROR=1", "-o",
    str(output / "observe-error.o"), str(source / "observe.S")], check=True)
subprocess.run([str(Path(sysroot) / f"lib/rustlib/{host}/bin/rust-lld"), "-flavor", "gnu",
    "-m", "elf32lriscv", "-shared", "-Bsymbolic", "--no-relax", "--entry=observe_entry",
    "-T", str(root / "chain/txplane-chain/programs/policy/module.ld"),
    "-o", str(output / "observe-error.elf"), str(output / "observe-error.o")], check=True)

subprocess.run(["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32",
    "-I", str(output), "--defsym", "EXPECT_NO_WRITES=1", "-o",
    str(output / "observe-no-write.o"), str(source / "observe.S")], check=True)
subprocess.run([str(Path(sysroot) / f"lib/rustlib/{host}/bin/rust-lld"), "-flavor", "gnu",
    "-m", "elf32lriscv", "-shared", "-Bsymbolic", "--no-relax", "--entry=observe_entry",
    "-T", str(root / "chain/txplane-chain/programs/policy/module.ld"),
    "-o", str(output / "observe-no-write.elf"), str(output / "observe-no-write.o")], check=True)

if args.negative_controls:
    # Same source, real call and assertions; only the independently derived
    # expected value is intentionally wrong. Normal acceptance stays unchanged.
    for suffix, symbol in (("wrong-length", "EXPECT_LENGTH_XOR"),
                           ("wrong-bitmap", "EXPECT_BITMAP_XOR")):
        name = f"observe-{suffix}"
        subprocess.run(["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32",
            "-I", str(output), "--defsym", f"{symbol}=1", "-o",
            str(output / f"{name}.o"), str(source / "observe.S")], check=True)
        subprocess.run([str(Path(sysroot) / f"lib/rustlib/{host}/bin/rust-lld"),
            "-flavor", "gnu", "-m", "elf32lriscv", "-shared", "-Bsymbolic",
            "--no-relax", "--entry=observe_entry", "-T",
            str(root / "chain/txplane-chain/programs/policy/module.ld"),
            "-o", str(output / f"{name}.elf"), str(output / f"{name}.o")], check=True)
