#!/usr/bin/env python3
"""Verify the host build environment without installing tools or substituting Cargo from PATH."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
BASELINE = ROOT / "scripts/build-toolchains.json"
# These variables can bypass rust-toolchain.toml or inject a different compiler.
OVERRIDES = (
    "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_BUILD_RUSTC", "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
    "RUST_TOOLCHAIN_CHANNEL", "CARGO_NIGHTLY", "ABI_RUSTDOC_TOOLCHAIN",
    "META_TOOLCHAIN", "GEN_CONTRACT_META", "KERNEL_TOOLCHAIN",
    "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTFLAGS", "RUSTDOC", "CARGO_BUILD_RUSTDOC",
    "COMPILER_PATH", "GCC_EXEC_PREFIX", "LIBRARY_PATH", "LD_LIBRARY_PATH",
)


# Shared development hash memoization; strict mode always hashes file bytes.
import importlib.util
_digest_spec = importlib.util.spec_from_file_location('build_file_digests', Path(__file__).with_name('build-file-digests.py'))
_digests = importlib.util.module_from_spec(_digest_spec)
_digest_spec.loader.exec_module(_digests)
sha256 = _digests.sha256


def stable_build_inputs(root):
    # Lazy load: host-only discovery does not require the Stable inventory.
    spec = importlib.util.spec_from_file_location("stable_lockfiles", root / "scripts/acceptance/check-stable-lockfiles.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.required_inputs(root) | {root / "scripts/acceptance/check-stable-lockfiles.py"}


def tree_identity(root):
    """Path + NUL + file SHA256 + LF, sorted; includes rustc_driver and sysroot."""
    digest = hashlib.sha256()
    count = 0
    for folder in ("bin", "lib"):
        if not (root / folder).is_dir():
            raise ValueError(f"incomplete metadata toolchain: missing {root / folder}")
        for path in sorted((root / folder).rglob("*")):
            if path.is_symlink() and path.is_dir():
                raise ValueError(f"cannot fingerprint a symlinked directory: {path}")
            if path.is_file():
                digest.update(path.relative_to(root).as_posix().encode() + b"\0")
                digest.update(sha256(path).encode() + b"\n")
                count += 1
    if not count:
        raise ValueError("empty metadata toolchain")
    return {"sha256": digest.hexdigest(), "files": count}


def run(args, cwd=ROOT):
    result = subprocess.run(
        [str(arg) for arg in args], cwd=cwd,
        env=os.environ | {"RUSTUP_AUTO_INSTALL": "0"},
        text=True, capture_output=True, timeout=60, check=False,
    )
    if result.returncode:
        raise ValueError(f"{' '.join(map(str, args))}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def version(args, *, allow_omitted_commit=False):
    output = run([*args, "-vV"])
    fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    if allow_omitted_commit:
        fields.setdefault("commit-hash", "unknown")
    for required in ("commit-hash", "host", "release"):
        if required not in fields:
            raise ValueError(f"missing {required} in version output: {output}")
    return fields | {"verbose": output}


def require_equal(actual, expected, label):
    if actual != expected:
        raise ValueError(f"{label}: expected {expected!r}, actual {actual!r}")


def binary_identity(path):
    """Include optional tools in cache identities without installing them.

    Some consumers only build host code. Record absence instead of adding a
    dependency to their preflight; the consumer that needs the tool checks it.
    sha256 reads actual bytes in strict mode, including symlink destinations.
    """
    if path is None:
        return {"present": False}
    path = Path(path)
    if not path.is_file():
        return {"path": str(path), "present": False}
    path = path.resolve(strict=True)
    return {"path": str(path), "present": True, "sha256": sha256(path)}


def guest_link_inputs(linker_root):
    """Fingerprint the fixed RV32 link inputs, without compiling or scanning /opt.

    Guest configs use -nostartfiles/-nodefaultlibs and explicitly link these
    static archives. Runtime build.rs also reads libc.a directly. No C sources
    or C headers are compiled by this Rust guest link path.
    """
    gcc = linker_root / "bin/riscv32-linux-musl-gcc"
    sysroot = linker_root / "riscv32-linux-musl"
    args = [gcc, "-march=rv32im", "-mabi=ilp32", f"--sysroot={sysroot}"]
    result = {"runtime-libc.a": binary_identity(sysroot / "lib/libc.a")}
    for kind, names in (("file", ("libc.a", "libatomic.a", "specs")),
                        ("prog", ("collect2", "ld", "lto-wrapper"))):
        for name in names:
            selected = run([*args, f"-print-{kind}-name={name}"])
            # GCC echoes an unresolved file name; it is not relative to cwd.
            path = Path(selected) if Path(selected).is_absolute() else None
            if kind == "prog" and path is None:
                path = shutil.which(selected)
            result[name] = {"selected": selected} | binary_identity(path)
    # collect2 passes this sibling plugin to ld even for a non-LTO Rust link;
    # GCC -print-file-name does not find it in this installed toolchain.
    collect2 = result["collect2"].get("path")
    result["liblto_plugin.so"] = binary_identity(Path(collect2).with_name("liblto_plugin.so") if collect2 else None)
    result["specs_sha256"] = hashlib.sha256(run([*args, "-dumpspecs"]).encode()).hexdigest()
    return result


def rust_sysroot_identity(record, identities):
    """Hash each actual installation once per check (kernel and SDK share one)."""
    sysroot = Path(run([record["rustc"]["path"], "--print", "sysroot"])).resolve(strict=True)
    if sysroot not in identities:
        identities[sysroot] = tree_identity(sysroot)
    record["sysroot"] = str(sysroot)
    record["tree"] = identities[sysroot]


def channel(config):
    # The installer can validate a staged metadata tree with stdlib-only Python.
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    value = tomllib.loads(config.read_text())["toolchain"]["channel"]
    if not re.fullmatch(r"(?:\d+\.\d+\.\d+|nightly-\d{4}-\d{2}-\d{2})", value):
        raise ValueError(f"unpinned toolchain in {config}: {value}")
    return value


def contract_toolchain_configs(root, sdk_channel):
    # Discover projects, not lock files: otherwise a missing lock silently
    # inherits the host compiler and escapes the acceptance preflight.
    configs = []
    for manifest in sorted((root / "contract-examples").glob("*/Cargo.toml")):
        config = manifest.with_name("rust-toolchain.toml")
        if not config.is_file():
            raise ValueError(f"missing contract toolchain lock: {config.relative_to(root)}")
        require_equal(channel(config), sdk_channel, str(config.relative_to(root)))
        configs.append(config)
    return configs


def inspect_toolchain(name, expected):
    record = {"toolchain": name}
    for binary in ("rustc", "cargo"):
        # `which` does not install a missing toolchain or select another channel.
        path = Path(run(["rustup", "which", "--toolchain", name, binary])).resolve(strict=True)
        info = version([path], allow_omitted_commit=expected[f"{binary}_commit"] == "unknown")
        require_equal(info["commit-hash"], expected[f"{binary}_commit"], f"{name} {binary} commit")
        record[binary] = info | {"path": str(path), "sha256": sha256(path)}
    require_equal(record["rustc"]["host"], record["cargo"]["host"], f"{name} host")
    sysroot = Path(run([record["rustc"]["path"], "--print", "sysroot"])).resolve(strict=True)
    record["rust-lld"] = binary_identity(sysroot / "lib/rustlib" / record["rustc"]["host"] / "bin/rust-lld")
    return record


def validate_metadata_record(record, expected, identities):
    """One identity contract for integration checks and pre-install admission."""
    for binary in ("rustc", "cargo"):
        require_equal(record[binary]["commit-hash"], expected[f"{binary}_commit"], f"metadata {binary} commit")
        if expected[f"{binary}_commit"] == "unknown" or f"{binary}_release" in expected:
            require_equal(record[binary]["release"], expected[f"{binary}_release"], f"metadata {binary} release")
        require_equal(record[binary]["host"], expected["host"], f"metadata {binary} host platform")
    require_equal(record["cargo"]["sha256"], expected["cargo_sha256"], "metadata Cargo bytes")
    rust_sysroot_identity(record, identities)
    require_equal(record["tree"]["sha256"], expected["tree_sha256"], "metadata bin/lib tree")


def inspect_metadata_root(root, manifest):
    """Read a selected installation without rustup, downloads or other toolchains."""
    root = root.resolve(strict=True)
    baseline = json.loads(manifest.read_text())
    require_equal(baseline["schema"], 1, "baseline schema")
    expected = baseline["metadata"]
    identity = tree_identity(root)
    require_equal(identity["sha256"], expected["tree_sha256"], "metadata bin/lib tree")
    record = {"toolchain": expected["toolchain"]}
    for binary in ("rustc", "cargo"):
        path = (root / "bin" / binary).resolve(strict=True)
        info = version([path], allow_omitted_commit=expected[f"{binary}_commit"] == "unknown")
        record[binary] = info | {"path": str(path), "sha256": sha256(path)}
    # Do not validate another sysroot reported by a wrapper in the selected tree.
    sysroot = Path(run([root / "bin/rustc", "--print", "sysroot"])).resolve(strict=True)
    require_equal(sysroot, root, "metadata selected sysroot")
    validate_metadata_record(record, expected, {root: identity})
    return record


def check(output, host_only=False):
    from txplane_config.integration import project
    resolved = project(ROOT)
    selected_manifest = ROOT / resolved["projections"]["sdk"]["toolchain_identity"]["manifest"]
    baseline = json.loads(selected_manifest.read_text())
    require_equal(baseline["schema"], 1, "baseline schema")
    output["baseline"] = {"path": str(selected_manifest), "sha256": sha256(selected_manifest), "status": baseline["status"]}
    for key in OVERRIDES:
        if os.environ.get(key):
            raise ValueError(f"unexpected build override {key}; unset it before acceptance")
    identities = {}
    for role in (("host",) if host_only else ("host", "kernel", "sdk")):
        expected = baseline[role]
        config = ROOT / expected["config"]
        name = channel(config)
        record = inspect_toolchain(name, expected)
        rust_sysroot_identity(record, identities)
        record["config"] = {"path": str(config), "sha256": sha256(config)}
        # Check the actual directory-selected compiler, not only an installed one.
        for binary in ("rustc", "cargo"):
            actual = run([binary, "-vV"], cwd=config.parent)
            require_equal(actual, record[binary]["verbose"], f"{role} active {binary}")
        output["toolchains"][role] = record
    if host_only:
        return
    sdk_channel = output["toolchains"]["sdk"]["toolchain"]
    configs = contract_toolchain_configs(ROOT, sdk_channel)
    configs.append(ROOT / "sdk-and-tools/reference-build/rust-toolchain.toml")
    for config in configs:
        require_equal(channel(config), sdk_channel, str(config.relative_to(ROOT)))
        active_words = run(["rustup", "show", "active-toolchain"], cwd=config.parent).split()
        active = active_words[0] if active_words else ""
        require_equal(active, sdk_channel + "-" + output["toolchains"]["sdk"]["rustc"]["host"], f"{config.parent} active toolchain")
    make_config = ROOT / "sdk-and-tools/crates/toolchain.mk"
    make_channel = re.search(r"^RUST_TOOLCHAIN_CHANNEL\s*\?=\s*(\S+)", make_config.read_text(), re.M)
    require_equal(make_channel.group(1) if make_channel else None, sdk_channel, "SDK make toolchain")
    expected = baseline["metadata"]
    record = inspect_toolchain(expected["toolchain"], expected)
    for binary in ("rustc", "cargo"):
        override = os.environ.get(f"GEN_CONTRACT_META_{binary.upper()}")
        if override:
            require_equal(str(Path(override).resolve(strict=True)), record[binary]["path"], f"metadata {binary} override")
    validate_metadata_record(record, expected, identities)
    output["toolchains"]["metadata"] = record
    # Catch missing native linker before any make `ensure` target can install it.
    linker = ROOT / "sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh"
    output["linker_check"] = run(["sh", linker, "check"])
    linker_root = Path(os.environ.get("RISCV_TOOLCHAIN", "/opt/riscv32g-musl-new")).resolve(strict=True)
    output["linker"] = {}
    for tool in ("gcc", "ld", "strip", "objcopy"):
        path = linker_root / "bin" / f"riscv32-linux-musl-{tool}"
        output["linker"][tool] = {"path": str(path), "sha256": sha256(path), "version": run([path, "--version"])}
    for tool in ("nm", "objdump", "readelf"):
        output["linker"][tool] = binary_identity(linker_root / "bin" / f"riscv32-linux-musl-{tool}")
    for tool in ("llvm-nm", "llvm-strip", "riscv32-unknown-elf-strip", "riscv64-unknown-elf-as"):
        output["linker"][tool] = binary_identity(shutil.which(tool))
    output["linker"]["guest_inputs"] = guest_link_inputs(linker_root)
    # Keep the existing configs authoritative, but make the run reproducible and
    # detect changes between preflight and completion (including lock updates).
    directories = [ROOT, ROOT / "kernel", ROOT / "sdk-and-tools/crates"]
    directories += [ROOT / "sdk-and-tools/tools/source" / name for name in ("gen_contract_meta", "rust_bpa_pack")]
    directories += [config.parent for config in configs]
    inputs = {make_config, ROOT / "kernel/scripts/prepare-shared-abi.py"}
    inputs.update(stable_build_inputs(ROOT))
    for directory in directories:
        for name in ("Cargo.lock", "Cargo.toml", "makefile", "Makefile", ".cargo/config.toml",
                     "config_abi_v2.mk", "module_artifacts.mk"):
            path = directory / name
            if path.is_file():
                inputs.add(path)
    output["build_inputs"] = {str(path.relative_to(ROOT)): sha256(path) for path in sorted(inputs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-only", action="store_true", help="Check only the host build toolchain used for manifest discovery")
    parser.add_argument("--metadata-root", type=Path, help="Verify only this custom toolchain tree, including a staged installation")
    parser.add_argument("--metadata-manifest", type=Path, default=BASELINE, help="Lock manifest for verifying the installation tree")
    parser.add_argument("--output", type=Path, help="Write JSON evidence for this run, replacing previous evidence even on failure")
    args = parser.parse_args()
    if args.host_only and args.metadata_root:
        parser.error("--host-only and --metadata-root are mutually exclusive")
    report = {"schema": 1, "scope": "metadata-install" if args.metadata_root else "host-only" if args.host_only else "integration-build",
              "status": "FAIL", "toolchains": {}, "errors": []}
    try:
        if args.metadata_root:
            report["toolchains"]["metadata"] = inspect_metadata_root(args.metadata_root, args.metadata_manifest)
        else:
            check(report, args.host_only)
        report["status"] = "PASS"
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        report["errors"].append(str(error))
    encoded = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end="")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
