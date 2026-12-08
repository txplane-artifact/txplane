#!/usr/bin/env python3
"""Local ABI/SDK input identity and finished-artifact provenance."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SKIP_DIRS = {"target", "target-gen-meta", "out", "deps", "generated", "__pycache__", ".git"}
SOURCE_SUFFIXES = {".rs", ".py", ".sh", ".S", ".c", ".h", ".toml", ".lock", ".mk", ".json", ".yaml", ".yml", ".ld", ".inc"}
SOURCE_NAMES = {"Makefile", "makefile", "Cargo.lock"}


def source_files(directory):
    if not directory.exists():
        raise FileNotFoundError(directory)
    for base, dirs, files in os.walk(directory):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        for name in sorted(files):
            # A stamp records this identity; hashing it as source makes each
            # build invalidate itself. Bundle validation binds member stamps
            # explicitly in bundle_input(), independently of this source walk.
            if name.endswith(".provenance.json"):
                continue
            path = Path(base) / name
            if name in SOURCE_NAMES or path.suffix in SOURCE_SUFFIXES:
                yield path


def digest(paths, labels=()):
    h = hashlib.sha256()
    for label in labels:
        h.update(b"label\0" + label.encode() + b"\0")
    for path in sorted(set(paths), key=lambda p: p.as_posix()):
        if not path.is_file():
            raise FileNotFoundError(path)
        try:
            name = path.relative_to(ROOT).as_posix()
        except ValueError:
            name = path.resolve().as_posix()
        h.update(b"file\0" + name.encode() + b"\0")
        h.update(path.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def compile_files():
    # Cache inspection may load this script by filename alongside another SDK.
    definition = Path(__file__).resolve().parents[1] / "txplane_config/compiler_sources.py"
    spec = importlib.util.spec_from_file_location("txplane_compiler_sources", definition)
    sources = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sources)
    files = list(source_files(ROOT / "common/txplane_abi/src"))
    files.extend(source_files(ROOT / "kernel/gkostd/src/shared"))
    for directory in ("sdk-and-tools/crates", "sdk-and-tools/tools/source", "sdk-and-tools/tools/scripts"):
        files.extend(source_files(ROOT / directory))
    files.extend(ROOT / name for name in (
        "common/txplane_abi/Cargo.toml", "kernel/gkostd/Cargo.toml", "kernel/gkostd/build.rs",
        "kernel/gkostd/src/lib.rs", "kernel/Cargo.toml", "sdk-and-tools/Cargo.toml",
        "sdk-and-tools/Cargo.lock", "sdk-and-tools/.cargo/config.toml",
        "scripts/build_tools/txplane-compile-id.py", "scripts/build_tools/write-txplane-provenance.sh",
        "scripts/txplane-module-reuse.mk", "scripts/build_tools/native_build_policy.py",
    ) if (ROOT / name).is_file())
    files.extend([ROOT / "common/txplane_abi/build.rs", *sources.generator_files(ROOT)])
    return sorted(set(files))


def compile_id():
    from txplane_config.integration import component_inputs
    configuration = json.dumps(component_inputs(ROOT, "sdk"), sort_keys=True, separators=(",", ":"))
    return digest(compile_files(), ("txplane-depend-compile-v1", configuration))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provenance_path(artifact):
    return Path(str(artifact) + ".provenance.json")


def reusable_with_selected_tools(artifact):
    # Explicit metadata compilers may be rebuilt in place. The module's Make
    # input digest includes TXPLANE_BUILD_TOOL_ID when a verified ID is supplied.
    return (artifact.suffix != ".so" or bool(os.environ.get("TXPLANE_BUILD_TOOL_ID"))
            or not any(key in os.environ for key in ("GEN_CONTRACT_META_RUSTC", "GEN_CONTRACT_META_CARGO")))


def valid(artifact, expected_id, input_digest=None, related=()):
    if input_digest is not None and not reusable_with_selected_tools(artifact):
        return False
    try:
        data = json.loads(provenance_path(artifact).read_text())
        return (artifact.is_file() and data.get("schema") == 2
                and data.get("depend_compile_id") == expected_id
                and data.get("artifact_sha256") == sha256(artifact)
                and (input_digest is None or data.get("input_digest") == input_digest)
                and all(data.get("related_sha256", {}).get(p.name) == sha256(p) for p in related))
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def stamp(artifact, expected_id, input_digest=None, related=()):
    if not artifact.is_file():
        raise FileNotFoundError(artifact)
    data = {"schema": 2, "depend_compile_id": expected_id,
            "artifact_sha256": sha256(artifact)}
    if input_digest is not None and reusable_with_selected_tools(artifact):
        data["input_digest"] = input_digest
    if related:
        data["related_sha256"] = {path.name: sha256(path) for path in related}
    sidecar = provenance_path(artifact)
    temporary = sidecar.with_name(sidecar.name + f".tmp.{os.getpid()}")
    temporary.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")
    os.replace(temporary, sidecar)


def module_input(module, expected_id, options, abi_input=None, runtime_input=None, target_json=None):
    workspace = module.parents[1]
    files = list(source_files(module))
    for name in ("Cargo.toml", "Cargo.lock", "makefile", "module_artifacts.mk",
                 "config_abi_v2.mk", ".platform/riscv32im-unknown-linux-musl.json"):
        path = workspace / name
        if path.is_file():
            files.append(path)
    if target_json is not None and target_json.is_file():
        files.append(target_json)
    # The selected materialized ABI is an actual input to metadata collection.
    for directory in (abi_input or ROOT / "sdk-and-tools/crates/abi-deps/0x1",
                      runtime_input or ROOT / "sdk-and-tools/crates/txplane-runtime/out"):
        if directory.exists():
            files.extend(p for p in directory.rglob("*") if p.is_file())
    return digest(files, ("txplane-module-input-v1", expected_id, *options))


def bundle_input(members, expected_id, options):
    files = []
    workspace = members[0].parents[1]
    for name in ("makefile", "config_abi_v2.mk", "module_artifacts.mk"):
        path = workspace / name
        if path.is_file():
            files.append(path)
    for member in members:
        out = member / "out"
        name = member.name
        files.extend((out / f"{name}.so", provenance_path(out / f"{name}.so"),
                      out / "package.abi", out / f"{name}_struct_layouts.yaml"))
    return digest(files, ("txplane-bundle-input-v1", expected_id, *options))


def write_cargo_config(path, target_json, expected_id):
    if not target_json.is_file():
        raise FileNotFoundError(target_json)
    target = target_json.stem
    flag = f'--cfg=txplane_depend_compile_id="{expected_id}"'
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = [flag]
    tool_id = os.environ.get("TXPLANE_BUILD_TOOL_ID")
    if tool_id:
        if len(tool_id) != 64 or any(c not in "0123456789abcdef" for c in tool_id):
            raise ValueError("TXPLANE_BUILD_TOOL_ID must be a SHA-256 digest")
        flags.append(f'--cfg=txplane_build_tool_id="{tool_id}"')
    body = f'[target.{json.dumps(target)}]\nrustflags = {json.dumps(flags)}\n'
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    temporary.write_text(body)
    os.replace(temporary, path)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("id")
    sub.add_parser("files")
    for command in ("check", "stamp"):
        p = sub.add_parser(command)
        p.add_argument("artifact", type=Path)
        p.add_argument("--input-digest")
        p.add_argument("--related", action="append", type=Path, default=[])
    p = sub.add_parser("module-input")
    p.add_argument("module", type=Path)
    p.add_argument("--option", action="append", default=[])
    p.add_argument("--abi-input", type=Path)
    p.add_argument("--runtime-input", type=Path)
    p.add_argument("--target-json", type=Path)
    p = sub.add_parser("bundle-input")
    p.add_argument("members", nargs="+", type=Path)
    p.add_argument("--option", action="append", default=[])
    p = sub.add_parser("cargo-config")
    p.add_argument("output", type=Path)
    p.add_argument("--target-json", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "files":
        for path in compile_files():
            print(path)
        return 0
    identity = compile_id()
    if args.command == "id":
        print(identity)
    elif args.command == "module-input":
        print(module_input(args.module.resolve(), identity, args.option,
                           args.abi_input, args.runtime_input, args.target_json))
    elif args.command == "bundle-input":
        print(bundle_input([p.resolve() for p in args.members], identity, args.option))
    elif args.command == "cargo-config":
        write_cargo_config(args.output, args.target_json, identity)
    elif args.command == "check":
        return 0 if valid(args.artifact, identity, args.input_digest, args.related) else 1
    else:
        stamp(args.artifact, identity, args.input_digest, args.related)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"compile identity: {exc}", file=sys.stderr)
        sys.exit(2)
