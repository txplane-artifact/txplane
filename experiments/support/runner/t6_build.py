#!/usr/bin/env python3
"""Record a local workload build, freeze outputs, and reject unrelated old out/ files.

This is reproducible local provenance, not a signed remote build attestation.
Cargo/Make own incremental freshness. Source bytes are checked before and after.
"""
import argparse
import os
from pathlib import Path
from collections.abc import Mapping
import shutil
import subprocess
import sys
import tarfile
import time

from workspace_paths import RELEASE_MAINTENANCE, experiment_status
from t6_scan import ROOT, check_snapshot, encoded, freeze, plan, read, require, sha, write_new
from execution_protocol import probe_capabilities, validate_capabilities, build_backend

SCOPE = ("chain/", "common/", "kernel/", "vm/", "sdk-and-tools/", "contract-examples/", ".cargo/", "scripts/", "experiments/")
ROOT_INPUTS = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "txplane.toml"}
ARCHIVE_LIMIT = 16 * 1024 * 1024


class SourceInventory(Mapping):
    """One inventory pass; hash selected files on demand, never across passes."""
    def __init__(self, paths):
        self.paths = paths
        self.digests = {}

    def __iter__(self):
        return iter(self.paths)

    def __len__(self):
        return len(self.paths)

    def __contains__(self, name):
        return name in self.paths

    def __getitem__(self, name):
        if name not in self.digests:
            self.digests[name] = sha(self.paths[name].read_bytes())
        return self.digests[name]


def source_files(root=ROOT, *, lazy=False):
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"])
    result = {}
    resolved_root = root.resolve()
    for raw in sorted(set(names.split(b"\0")) - {b""}):
        name = os.fsdecode(raw)
        path = root / name
        if name in RELEASE_MAINTENANCE:
            continue
        if not (name in ROOT_INPUTS or name.startswith(SCOPE)) or not path.is_file():
            continue
        if any(part in ("target", "target-gen-meta", ".make", "__pycache__", ".git") for part in path.relative_to(root).parts):
            continue
        if name.startswith("contract-examples/") and any(p in ("out", "deps") for p in path.relative_to(root).parts):
            continue
        if path.parent == root / "kernel" and path.suffix == ".elf":
            continue
        require(path.resolve().is_relative_to(resolved_root), f"external source symlink: {name}")
        result[name] = path
    require(result and "Cargo.lock" in result, "missing source inventory")
    inventory = SourceInventory(result)
    return inventory if lazy else dict(inventory)


def inventory(root):
    require(not any(p.is_symlink() for p in root.rglob("*")), "bundle may not contain symlinks")
    return {str(p.relative_to(root)): sha(p.read_bytes()) for p in sorted(root.rglob("*")) if p.is_file() and p != root / "build.json"}


def check_build(root):
    record = read(root / "build.json")
    if record.get("schema") == "txplane.domain-tradeoff.build.v1":
        from domain_build import check_build as check_domain_build
        return check_domain_build(root)
    require(record.get("schema") == "txplane.local-build.v1" and record.get("status") == "LOCAL_BUILD_RECORDED",
            "a recorded local build is required; old artifact snapshots are not build provenance")
    require(record.get("files") == inventory(root), "build bundle checksum/file inventory mismatch")
    require(record.get("recipe") in ("t6-stable-v1-release-v3", "workload-stable-v1-release-v3") and record.get("commands") and
            all(c.get("exit_code") == 0 for c in record["commands"]), "incomplete build recipe")
    require(read(root / "toolchains.json").get("status") == "PASS", "toolchain preflight failed")
    require(record.get("source_files_sha256") == sha(encoded(read(root / "source-files.json"))), "source inventory changed")
    script_digest = read(root / "source-files.json").get("experiments/support/runner/t6_build.py")
    require(script_digest and record.get("build_script_sha256") == script_digest, "build script provenance is missing or changed")
    workload = record.get("workload", "t6")
    require(workload in ("t6", "normal", "sensitive", "shape", "scale", "lifecycle", "application", "business", "counter", "steady"), "unknown recorded workload")
    if workload == "t6":
        manifest = check_snapshot(root / "handoff")
    else:
        from importlib import import_module
        manifest = import_module(workload + "_workloads").check_snapshot(root / "handoff")
    require(manifest["files"]["kernel.elf"]["sha256"] == record["kernel_sha256"], "built Kernel changed")
    require(record["driver_sha256"] == record["files"]["driver"], "built driver changed")
    require(record["plan_sha256"] == manifest["plan_sha256"], "built plan changed")
    from e06_measurement_plan import check as check_measurement
    check_measurement(root, record, read(root / "source-files.json"))
    require((root / "capabilities.json").is_file(), "host protocol v2 requires a new recorded build with capabilities.json")
    validate_capabilities(read(root / "capabilities.json"), "t6" if workload == "t6" else "workload",
                          memory_backend=build_backend(record))
    return record


def validate_recorded_build_environment():
    """Reject build overrides before acquiring the shared performance lock."""
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                 "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_TARGET_DIR", "SDK_ROOT", "GEN_CONTRACT_META", "MAKEFLAGS",
                 "RISCV32_AS", "RISCV32_LD"):
        require(not os.environ.get(name), f"unset {name} for the recorded recipe")
    require(not any(k.startswith("CARGO_PROFILE_") for k in os.environ), "unset CARGO_PROFILE_* overrides for the recorded recipe")
    require(not any(k.startswith("CARGO_TARGET_") or
                    (k.startswith("CARGO_BUILD_") and k != "CARGO_BUILD_JOBS") for k in os.environ),
            "unset Cargo target/build overrides (except CARGO_BUILD_JOBS) for the recorded recipe")


def build(output, profile, workload="t6", memory_backend="software-mmu", *, component_reuse=False,
          e06_measurement=None, e06_cells=()):
    from e06_measurement_plan import prepare as prepare_measurement
    prepare_measurement(workload, profile, e06_measurement, e06_cells)
    if workload == "domain":
        require(memory_backend == "software-mmu", "domain recipe supports only software-mmu")
        from domain_build import build as build_domain
        return build_domain(output, profile)
    # Validate caller-controlled build inputs before touching shared state. This
    # keeps provenance failures deterministic when the cache root is unavailable.
    validate_recorded_build_environment()
    from performance_host import exclusive
    with exclusive():
        return build_serial(output, profile, workload, memory_backend, component_reuse=component_reuse,
                            e06_measurement=e06_measurement, e06_cells=e06_cells)


def build_serial(output, profile, workload="t6", memory_backend="software-mmu", *, component_reuse=False,
                 e06_measurement=None, e06_cells=()):
    from e06_measurement_plan import prepare as prepare_measurement, bind_artifact, record as measurement_record
    measurement = prepare_measurement(workload, profile, e06_measurement, e06_cells)
    require(memory_backend in ("software-mmu", "host-mmu"), "unknown memory backend")
    features = [memory_backend + "-only", "workload-measurement"]
    if memory_backend == "software-mmu":
        features.append("e06-transport")
    require(workload in ("t6", "normal", "sensitive", "shape", "scale", "lifecycle", "application", "business", "counter", "steady"), "unknown workload")
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite build bundle")
    output.mkdir(parents=True)
    commands = []
    # Keep the guard here for direct build_serial callers as well as build().
    validate_recorded_build_environment()
    environment = os.environ.copy()
    environment["TXPLANE_STRICT_SOURCE"] = "1"  # hash bytes; never use the development stat cache
    host_environment = environment | {"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}

    def execute(argv, *, host=False):
        number = len(commands)
        print(f'build {number + 1}: {" ".join(map(str, argv))}', flush=True)
        start = time.monotonic_ns()
        with (output / f"build-{number:02}.log").open("xb") as log:
            from txplane_config.integration import build_environment
            result = subprocess.run(list(map(str, argv)), cwd=ROOT, env=build_environment(argv, host_environment if host else environment, prepare=True),
                                    stdout=log, stderr=subprocess.STDOUT)
        commands.append({"argv": list(map(str, argv)), "cwd": str(ROOT), "exit_code": result.returncode,
                         "elapsed_ns": time.monotonic_ns() - start, "host_release_override": host})
        require(result.returncode == 0, f"build failed; see {output / f'build-{number:02}.log'}")

    components = None
    if component_reuse:
        sys.path.insert(0, str(ROOT / "scripts"))
        from txplane_build_cache.components import Components, preflight, validate_environment
        validate_environment()
        report = preflight(ROOT)
        from build_storage import tool_identity
        environment["TXPLANE_BUILD_TOOL_ID"] = sha(encoded(tool_identity(report)))
        components = Components(ROOT, report)
        write_new(output / "toolchains.json", report)

    def run(argv, *, host=False):
        if components is None:
            return execute(argv, host=host)
        strings = list(map(str, argv))
        if "scripts/build_tools/check-build-toolchains.py" in strings:
            commands.append({"argv": strings, "exit_code": 0, "preflight": "verified"})
            return
        kind, manifests, outputs, extra = None, [], {}, []
        if strings[:2] == ["cargo", "build"]:
            if "--manifest-path" in strings:
                manifest = strings[strings.index("--manifest-path") + 1]
                manifests = [manifest]
                if manifest == "sdk-and-tools/Cargo.toml":
                    manifests = ["sdk-and-tools/crates/txplane-kernel-module/Cargo.toml"]
                    outputs = {"tool": ROOT / "sdk-and-tools/target/debug/txplane-security-pack"}
                    kind = "tool-security-pack"
                else:
                    package = Path(manifest).parent
                    binary = package.name
                    outputs = {"tool": ROOT / package / "target" / ("release" if "--release" in strings else "debug") / binary}
                    kind = "tool-" + binary
            else:
                kind, manifests = "chain-diagnostic", ["chain/txplane-chain/Cargo.toml"]
                outputs = {"driver": ROOT / "target/release/txplane-contract-runner"}
        elif strings[:3] == ["make", "-C", "kernel"]:
            kind, manifests = "kernel", ["kernel/Cargo.toml"]
            target = Path(next(x.split("=", 1)[1] for x in strings if x.startswith("KERNEL_ELF=")))
            outputs = {"kernel.elf": target,
                       "symbols.elf": ROOT / "kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel"}
            extra = ["kernel/Makefile", "kernel/scripts"]
            strings = [x for x in strings if not x.startswith("KERNEL_ELF=")]
        if kind is None:
            return execute(argv, host=host)
        options = {"argv": strings, "lto": host, "codegen_units": 1 if host else None}
        components.acquire(kind, manifests, options, outputs, lambda: execute(argv, host=host), extra)
        if components.records[-1]["hit"]:
            commands.append({"argv": list(map(str, argv)), "exit_code": 0,
                             "component_cache": components.records[-1]})

    before = source_files()
    write_new(output / "source-files.json", before)
    # Prebuilt SDK/toolchain archives are already content-addressed inputs. Do
    # not copy gigabytes of compressed distribution files into every run.
    external_inputs = {}
    with tarfile.open(output / "source.tar.gz", "w:gz", compresslevel=1) as archive:
        for name in before:
            source = ROOT / name
            if source.stat().st_size > ARCHIVE_LIMIT:
                external_inputs[name] = {"sha256": before[name], "bytes": source.stat().st_size,
                                         "archived": False, "reason": "large prebuilt input; retain by content hash"}
            else:
                archive.add(source, arcname=name, recursive=False)
    write_new(output / "external-inputs.json", external_inputs)
    run([sys.executable, "-B", "scripts/build_tools/check-build-toolchains.py", "--output", output / "toolchains.json"])
    run(["cargo", "build", "--locked", "--release", "-p", "txplane-chain", "--no-default-features", "--features", ",".join(features),
         "--bin", "txplane-contract-runner"], host=True)
    run(["cargo", "build", "--locked", "--release", "--manifest-path", "sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"], host=True)
    run(["cargo", "build", "--locked", "--manifest-path", "sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml"])
    kernel = output / "built-kernel.elf"
    # Legacy sensitive early/late and IPC rejection oracles require SEV1.
    # Keep one diagnostic Kernel for every arm of that recorded experiment;
    # this is not the strict probe-off recipe used by quick-perf or G3.
    # The actual make argv also enters the component-cache options above.
    kernel_features = "security-evidence" if workload == "sensitive" else ""
    run(["make", "-C", "kernel", "ABI_SUITE=7", "FEATURES=" + kernel_features, f"KERNEL_ELF={kernel}", "all"])
    # Keep the exact same build's symbol image. It is not loaded as a second
    # Kernel; diagnostic VM setup checks all PT_LOAD bytes and geometry against
    # the stripped execution image before using any symbol ranges.
    symbol_image = subprocess.check_output(["make", "-s", "-C", str(ROOT / "kernel"),
        "--eval=print-e06-symbol-image: ; @echo $(BIN)", "print-e06-symbol-image"],
        cwd=ROOT, env=environment, text=True).strip()
    require(Path(symbol_image).is_file(), "same-build Kernel symbol image missing")
    shutil.copy2(symbol_image, output / "kernel-symbols.elf")
    packer = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/target/release/rust_bpa_pack"
    meta = ROOT / "sdk-and-tools/tools/source/gen_contract_meta/target/debug/gen_contract_meta"
    # Contract make targets invoke this verifier themselves. Build it before
    # those targets so an old local binary cannot admit artifacts that the
    # freshly rebuilt freezer rejects later in the same recipe.
    if workload != "t6":
        run(["cargo", "build", "--locked", "--manifest-path", "sdk-and-tools/Cargo.toml",
             "-p", "txplane-kernel-module", "--bin", "txplane-security-pack"])
    contracts = {"t6": ("txplane_t7_call_router", "txplane_trust_group"),
                 "normal": ("txplane_foundation_acceptance", "txplane_fib_entry1", "txplane_t8_function_kcall", "txplane_t8_governance"),
                 "sensitive": ("txplane_perf_sensitive",), "shape": ("txplane_perf_sensitive",),
                 "scale": ("txplane_perf_sensitive",), "application": ("txplane_perf_sensitive", "txplane_perf_market"),
                 "lifecycle": ("txplane_perf_sensitive", "txplane_t8_governance"),
                 "business": ("txplane_perf_business",), "counter": ("txplane_perf_counter",), "steady": ("txplane_perf_steady",)}[workload]
    for contract in contracts:
        run(["make", "-C", f"contract-examples/{contract}", f"RUST_BPA_PACK={packer}",
             f"GEN_CONTRACT_META={meta}", f"KERNEL_ELF={kernel}", "all"])
    if workload == "normal":
        run(["riscv64-unknown-elf-as", "--version"])
        run(["bash", "chain/txplane-chain/scripts/build-policy-fixtures.sh", output / "policy-elf"])
        run([sys.executable, "-B", "experiments/support/runner/policy_artifacts.py",
             "--elf", output / "policy-elf", "--output", output / "policy-packages", "--packer", packer])
        run(["make", "-C", "contract-examples/txplane_t7_entryprobe_v2/security-modules", "all", "check-stable"])
        run(["make", "-C", "contract-examples/txplane_t8_security_kernel_upgrade", "all"])
        run(["make", "-C", "kernel", "ABI_SUITE=7", "FEATURES=kernel-release-v2",
             f"KERNEL_ELF={output / 'upgrade-kernel.elf'}", "all"])
        require(kernel.read_bytes() != (output / "upgrade-kernel.elf").read_bytes(), "upgrade Kernel must differ")
        shutil.copy2(ROOT / "contract-examples/txplane_t8_governance/out/txplane_t8_governance.bpa", output / "governance.bpa")
        shutil.copy2(ROOT / "contract-examples/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny_stable.txar",
                     output / "governance-security.txar")
    require(before == source_files(), "source/lock files changed during build; inspect changes and rebuild")
    if workload == "t6":
        selected = plan(profile)
    else:
        from importlib import import_module
        handoff = import_module(workload + "_workloads")
        selected = handoff.plan(profile)
    if measurement is not None:
        selected = bind_artifact(measurement,
            ROOT / "contract-examples/txplane_perf_sensitive/out/txplane_perf_sensitive.bpa")
    shutil.copy2(ROOT / "target/release/txplane-contract-runner", output / "driver")
    if workload == "lifecycle":
        shutil.copy2(ROOT / "contract-examples/txplane_t8_governance/out/txplane_t8_governance.bpa", output / "governance.bpa")
    write_new(output / "capabilities.json", probe_capabilities(output / "driver", "t6" if workload == "t6" else "workload",
                                                              memory_backend=memory_backend))
    if workload == "t6":
        freeze(output / "handoff", selected, kernel, packer, toolchains_report=output / "toolchains.json")
    else:
        args = [output / "handoff", selected, kernel, packer, ROOT / "sdk-and-tools/target/debug/txplane-security-pack"]
        if workload in ("sensitive", "shape", "scale", "lifecycle", "application"):
            objdump = read(output / "toolchains.json")["linker"]["objdump"]["path"]
            require(Path(objdump).is_file(), "RISC-V objdump is required for frozen leaf disassembly")
            args.append(Path(objdump))
        handoff.freeze(*args)
    require(before == source_files(), "source changed before artifact publication")
    write_new(output / "build.json", {"schema": "txplane.local-build.v1", "status": "LOCAL_BUILD_RECORDED",
        "recipe": "t6-stable-v1-release-v3" if workload == "t6" else "workload-stable-v1-release-v3", "workload": workload, "commands": commands,
        "build_script_sha256": before["experiments/support/runner/t6_build.py"],
        "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_dirty": bool(experiment_status(ROOT)),
        "source_files_sha256": sha(encoded(before)), "driver_sha256": sha((output / "driver").read_bytes()),
        "kernel_sha256": sha(kernel.read_bytes()), "plan_sha256": sha(encoded(selected)),
        "memory_backend": memory_backend,
        **({"e06_measurement": measurement_record(selected, before)} if measurement is not None else {}),
        "component_artifacts": components.records if components else [],
        "host_build": {"features": features, "default_features": False, "profile": "release", "lto": True, "codegen_units": 1},
        "environment": {k: environment.get(k) for k in ("PATH", "CARGO_NET_OFFLINE", "CARGO_BUILD_JOBS", "CC", "CXX", "AR")},
        "trust": "local source/commands/output provenance; not a cryptographic Host attestation",
        "freshness": "Cargo/Make dependency checks; source bytes unchanged across build",
        "files": inventory(output)})
    check_build(output)
    print(f"LOCAL_BUILD_RECORDED: {output}")


def main():
    from experiment_profile import protocol_profile, public_profile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "check"))
    parser.add_argument("--directory", type=Path, required=True)
    profile_argument = parser.add_argument("--profile", type=public_profile, choices=("quick", "debug", "perf", "full", "e06-formal", "e06-ipc-quick"), default=None)
    parser.add_argument("--memory-backend", choices=("software-mmu", "host-mmu"), default="software-mmu")
    parser.add_argument("--workload", choices=("t6", "normal", "sensitive", "shape", "scale", "lifecycle", "application", "business", "counter", "steady", "domain"), default="t6")
    parser.add_argument("--component-reuse", action="store_true")
    parser.add_argument("--e06-measurement", choices=("observed-paths-v1",),
                        help="freeze explicit bounded continuous E06 proof selectors before building")
    parser.add_argument("--e06-cell", action="append", default=[],
                        help="explicit supported measurement cell (repeatable); requires --e06-measurement")
    args = parser.parse_args()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    args.profile = protocol_profile(args.profile)
    try:
        if args.action == "check":
            require(args.e06_measurement is None and not args.e06_cell,
                    "measurement options apply only to a new recorded build")
            check_build(args.directory.resolve())
            print("local build checksums: PASS")
        else:
            from main import profile_config
            build(args.directory.resolve(), profile_config(args.profile), args.workload, args.memory_backend,
                  component_reuse=args.component_reuse, e06_measurement=args.e06_measurement, e06_cells=args.e06_cell)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"workload build error: {error}\n")


if __name__ == "__main__":
    main()
