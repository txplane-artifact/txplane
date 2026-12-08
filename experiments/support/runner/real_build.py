"""E01 builds live sources into isolated outputs; reuse artifacts, never verdicts."""
from configured_build import check_linker_selection, environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_storage import (artifact_cache, cache_key, record_source, source_identity, source_layout,
                           tool_identity, verify_provenance)
from build_workspace import prepare_guest
from real_evidence import check_artifacts, file_digest, require
from r01_protocol import identity as protocol_identity
from e05_comp import symbol_tool

RECIPE = "e01-out-of-tree-v1"
OPTIONS = dict(suite=7, profile="release", guest_flags="--offline --locked", kernel_features="")
PRODUCTS = {"driver", "kernel.elf", "workload.bpa", "kernel-symbols.txt"}


def sha(path):
    return file_digest(path)


identity = source_identity


def legacy_compilation_inputs(files):
    """Historical key replay only; current builders use compilation_inputs."""
    files = compilation_files(files)
    return {n: h for n, h in files.items() if not n.startswith("experiments/") or
            n.startswith(("experiments/workloads/w-transaction-v2/", "experiments/support/transaction-driver/")) or
            n in ("experiments/support/runner/real_build.py", "experiments/support/runner/build_storage.py",
                  "experiments/support/runner/build_workspace.py")}


def compilation_inputs(files, *, root=None, included=()):
    from compile_policy import select
    return select(legacy_compilation_inputs(files), root=root, inventory=files, included=included)


def check_cache(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    require(manifest.get("recipe") == RECIPE and recipe_matches(manifest.get("options"), OPTIONS), "wrong E01 cache recipe")
    require(PRODUCTS <= manifest["files"].keys() and manifest.get("commands"), "incomplete E01 cache")
    require(all(row.get("exit_code") == 0 and row.get("outcome") == "finished" for row in manifest["commands"]), "incomplete E01 build commands")
    actual = {p.relative_to(directory).as_posix(): sha(p) for p in directory.rglob("*")
              if p.is_file() and p != directory / "manifest.json"}
    require(not any(p.is_symlink() for p in directory.rglob("*")) and actual == manifest["files"], "E01 artifact cache corrupted")
    require(os.access(directory / "driver", os.X_OK), "E01 cached driver is not executable")
    require(manifest["key"] == cache_key(RECIPE, manifest["inputs"], manifest["tools"], manifest["options"], manifest.get("layout")), "E01 cache key changed")
    verify_origin(directory, manifest)
    return manifest


def design(root, destination=None, *, experiment="E01"):
    from public_protocol import freeze
    path = {"E01": "experiments/manifests/design-source.json",
            "E02": "experiments/e02-authorization/design-source.json"}[experiment]
    lock = json.loads((root / path).read_text())
    require(lock["contract_id"] == experiment + "-public-protocol", "unexpected protocol for " + experiment)
    freeze(root, lock, destination)
    if destination is not None:
        shutil.copyfile(root / path, destination / "source.json")
    return lock


def build(root, output, invoke):
    from performance_host import exclusive
    with exclusive():
        return _build(Path(root).resolve(), Path(output).resolve(), invoke)


def _build(root, output, invoke):
    check_linker_selection()
    for name in ("CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "MAKEFLAGS",
                 "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "SDK_ROOT", "GEN_CONTRACT_META",
                 "SHARED_ABI_ROOT", "PROFILE", "OUT_DIR", "ABI_DEPS_0X1", "RUNTIME_OUT", "META_TOOLCHAIN", "META_TARGET", "RUST_BPA_PACK",
                 "TARGET_JSON", "WORKSPACE_ROOT", "APP_NAME", "MAKEFILES"):
        require(not os.environ.get(name), f"unregistered build override: {name}")
    require(not any(k.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "TXPLANE_RUSTC_")) or (k.startswith("CARGO_BUILD_") and k != "CARGO_BUILD_JOBS") for k in os.environ), "unregistered Cargo profile/target override")
    provenance = design(root, output / "design")
    files = identity(root)
    source = record_source(root, output, files)
    tmp = output / "tmp"
    tmp.mkdir()
    env = dict(os.environ, TMPDIR=str(tmp), CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0", GEN_CONTRACT_META_NO_INSTALL="1", GEN_CONTRACT_META_LOCKED="1",
               RISCV_TOOLCHAIN_MODE="check", PYTHONDONTWRITEBYTECODE="1", TXPLANE_STRICT_SOURCE="1")
    commands = []

    def command(argv, cwd=root, overrides=None):
        argv = list(map(str, argv))
        number = len(commands)
        print("BUILD", *argv, flush=True)
        selected=configured_environment(root, argv, env | (overrides or {}), cwd=cwd)
        logs=[output/f"build-{number}.log",output/f"build-{number}.stderr"]
        from compiler_command import run as reuse_command
        code,_,state=reuse_command(root,argv,cwd,selected,logs,
            lambda actual:invoke(actual,selected,logs[0],logs[1],1800,cwd=cwd))
        commands.append(dict(argv=argv, cwd=str(cwd), environment=overrides or {}, exit_code=code, outcome=state))
        require(state == "finished" and code == 0, f"build failed ({state}/{code}); see build-{number}.log")
        return number

    command([sys.executable, "-B", root / "scripts/build_tools/check-build-toolchains.py", "--output", output / "toolchains.json"])
    tools = json.loads((output / "toolchains.json").read_text())
    require(tools["status"] == "PASS", "toolchain preflight failed")
    tools["linker"]["e01-llvm-nm"] = symbol_tool(tools)
    (output / "toolchains.json").write_text(json.dumps(tools, indent=2, sort_keys=True) + "\n")
    inputs, toolchain = compilation_inputs(files, root=root), tool_identity(tools)
    policy = input_metadata(inputs, legacy_compilation_inputs(files))
    layout = {name:source["layout"][name] for name in inputs}
    options = configured_options(root, OPTIONS)
    key = cache_key(RECIPE, inputs, toolchain, options, layout)
    cache = root / "experiments/results/build-cache" / RECIPE / key
    compiler = root / "experiments/results/compiler-cache" / RECIPE / cache_key(RECIPE, {}, toolchain, options)
    metadata = tools["toolchains"]["metadata"]
    env.update(GEN_CONTRACT_META_RUSTC=metadata["rustc"]["path"], GEN_CONTRACT_META_CARGO=metadata["cargo"]["path"],
               GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler / "metadata-tool"), RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler / "packer"))
    reuse = importer(cache, check_cache, inputs, layout, toolchain, options, policy)
    with artifact_cache(cache, check_cache, reuse=reuse) as (products, hit):
        if not hit:
            require(shutil.disk_usage(output).free >= 8 * 1024**3, "E01 build requires 8 GiB free")
            with tempfile.TemporaryDirectory(prefix="e01-build-", dir=tmp) as temporary:
                guest = prepare_guest(root, root / "experiments/workloads/w-transaction-v2", Path(temporary) / "guest")
                template = root / "contract-examples/txplane_foundation_acceptance"
                for member in ("exp_root", "exp_worker"):
                    module = guest / "modules" / member
                    command(["make", "-f", template / "module_artifacts.mk", f"PROJECT_NAME={member}",
                             f"SDK_ROOT={root / 'sdk-and-tools'}", f"MAKEFILE_DIR={module}/", "CARGO_FLAGS=--offline --locked", "artifacts"], module)
                pack = root / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
                command(["sh", pack, "pack", "--module", guest / "modules/exp_root", "--module", guest / "modules/exp_worker", "-o", products / "workload.bpa"])
                command(["sh", pack, "verify", "-i", products / "workload.bpa"])
                kernel_target = compiler / "kernel"
                command(["make", "-C", root / "kernel", "ABI_SUITE=7", "FEATURES=", f"CARGO_TARGET_DIR={kernel_target}", f"KERNEL_ELF={products / 'kernel.elf'}", "all"])
                index = command([tools["linker"]["e01-llvm-nm"]["path"], "-S", "-C", products / "kernel.elf.symbols.elf"])
                shutil.copyfile(output / f"build-{index}.log", products / "kernel-symbols.txt")
                command(["cargo", "build", "--release", "--locked", "--offline", "--manifest-path", root / "experiments/support/transaction-driver/Cargo.toml"],
                        overrides={"CARGO_TARGET_DIR": str(compiler / "host")})
                shutil.copy2(compiler / "host/release/txplane-experiment-driver", products / "driver")
            require(identity(root) == files and source_layout(root, files) == source["layout"], "source changed during build")
            for log in output.glob("build-*"):
                shutil.copy2(log, products / log.name)
            value = dict(recipe=RECIPE, key=key, inputs=inputs, layout=layout, tools=toolchain, options=options, commands=commands,
                         compiler_input_policy=policy,
                         files={p.name: sha(p) for p in products.iterdir() if p.is_file()})
            (products / "manifest.json").write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        origin = check_cache(products)
        require(origin["key"] == key and origin["inputs"] == inputs and origin.get("layout") == layout and origin["tools"] == toolchain, "E01 cache identity mismatch")
        for name in PRODUCTS:
            shutil.copy2(products / name, output / name)
        shutil.copy2(products / "manifest.json", output / "build-origin.json")
        # Retain original successful build logs locally, independent of cache/old batches.
        (output / "origin-logs").mkdir()
        for name in origin["files"]:
            if name.startswith(("build-", "compiler-origin-")):
                shutil.copy2(products / name, output / "origin-logs" / name)
    require(identity(root) == files and source_layout(root, files) == source["layout"], "source changed while binding artifacts")
    paths = PRODUCTS | {"toolchains.json", "source.json", "source.patch", "build-origin.json"}
    paths |= {str(p.relative_to(output)) for p in (output / "design").iterdir()}
    paths |= {str(p.relative_to(output)) for p in (output / "origin-logs").iterdir()}
    workload_source = "experiments/workloads/w-transaction-v2/guest.rs"
    manifest = dict(schema_version=3, contract="design-20260921", suite_id=7, design=provenance,
                    protocol_adapter=protocol_identity(options),
                    workload={"id":"W-SMOKE/2", "source":workload_source,
                              "source_sha256":files[workload_source], "artifact_sha256":sha(output / "workload.bpa")},
                    source_files=files, compilation_inputs=inputs, compiler_input_policy=policy, source_commit=source["base_commit"],
                    source_mode="live-read-only", cache_hit=hit, cache_key=key, recipe=RECIPE, options=options,
                    build_origin={"path":"build-origin.json", "sha256":sha(output / "build-origin.json")}, commands=origin["commands"],
                    artifacts={n:sha(output / n) for n in sorted(paths)}, build_logs={p.name:sha(p) for p in output.glob("build-*")})
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    check_artifacts({"real":{"artifacts":str(output), "artifact_manifest_sha256":sha(output / "manifest.json")}})
    print("BUILD CACHE " + ("HIT" if hit else "PUBLISHED") + ": " + key, flush=True)
    return manifest
