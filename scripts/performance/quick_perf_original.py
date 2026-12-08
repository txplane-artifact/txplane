"""Cache the original Fib(10) BPA, entry ABI and module material by Guest dependencies and tool identity, independently of Host changes.
Tests: python3 -B scripts/tests/test_quick_perf_original.py.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import time

from build_storage import artifact_cache, cache_key, source_layout, tool_identity
from performance_host import exclusive
from t6_scan import encoded, integer, manifest_from_abi, read, require, sha
from txplane_build_cache.components import validate_environment
from configured_build import environment as configured_environment

SCHEMA = "txplane.quick-perf.original-fib.v1"
SOURCE = "contract-examples/txplane_fib_entry"
FUNCTION = "fib_boot_v1"
MEMBER_FILES = ("Cargo.toml", "out/package.abi", "out/fib.so", "out/fib.so.provenance.json",
                "out/fib_struct_layouts.yaml")
PAYLOAD_FILES = {"fib.bpa", "package.abi", "inputs.json", "build.json", "build.log"} | {
    "members/fib/" + name for name in MEMBER_FILES}


def guest_inputs(root):
    from performance.quick_perf_guest_cache import guest_sources
    return guest_sources(root, "original-fib")


def entry(path):
    metadata = manifest_from_abi(path)
    entries = [row for row in metadata["entries"] if row["name"] == FUNCTION]
    require(len(entries) == 1, "original Fib entry missing or duplicated")
    value = entries[0]
    require(value["parameters"] == [] and value["returns"] == [] and integer(value["entry_id"])
            and isinstance(value.get("rva_symbol"), str) and bool(value["rva_symbol"]),
            "original Fib entry signature or identity changed")
    require(not value.get("object_slots") and not value.get("security_bindings"),
            "original Fib must not acquire implicit objects/security bindings")
    return value


def legacy(base):
    """Read legacy records only from the current source bundle."""
    folder = base / "original-fib"
    path = folder / "build.json"
    if not path.is_file():
        return None
    require(not folder.is_symlink() and not any(p.is_symlink() for p in folder.rglob("*")),
            "original Fib legacy cache contains a symlink")
    record = read(path)
    bpa = folder / "fib.bpa"
    require(Path(record["bpa"]).resolve() == bpa.resolve() and sha(bpa.read_bytes()) == record["bpa_sha256"],
            "original Fib cache changed")
    require(record.get("source") == SOURCE and record.get("function") == FUNCTION
            and record.get("entry_id") == entry(folder / "package.abi")["entry_id"]
            and record.get("commands"), "original Fib legacy metadata changed")
    return {**record, "component_cache": {"hit": True, "policy": "current-bundle-legacy", "path": str(folder)}}


def acquire_tools(context, *, no_build, rebuild):
    """Use the quick preparation recipe and honor no_build on a cache miss."""
    root = Path(context.root)
    tools = {}
    previous = context.no_build, context.rebuild
    context.no_build, context.rebuild = no_build, rebuild
    try:
        for name, release in (("rust_bpa_pack", True), ("gen_contract_meta", False)):
            manifest = f"sdk-and-tools/tools/source/{name}/Cargo.toml"
            path = root / f"sdk-and-tools/tools/source/{name}/target/{'release' if release else 'perf-tool'}/{name}"
            command = ["cargo", "build", "--locked", *(["--release"] if release else ["--profile", "perf-tool"]), "--manifest-path", manifest]
            options = {"argv": command, "lto": release, "codegen_units": 1 if release else None}

            def produce():
                folder = context.store.parent.parent / "build/original-fib-tools" / (name + "-" + str(time.time_ns()))
                folder.mkdir(parents=True)
                environment = os.environ | {"TXPLANE_STRICT_SOURCE": "1"}
                if release:
                    environment.update(CARGO_PROFILE_RELEASE_LTO="true", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1")
                environment = configured_environment(root, command, environment)
                print(f"Build original Fib dependency {name}; log: {folder / 'build.log'}", flush=True)
                with (folder / "build.log").open("x") as stream:
                    result = subprocess.run(command, cwd=root, env=environment, stdout=stream, stderr=subprocess.STDOUT)
                require(result.returncode == 0, f"original Fib tool build failed: {folder / 'build.log'}")

            context.acquire("tool-" + name, [manifest], options, {"tool": path}, produce)
            tools[name] = {"path": path, "sha256": sha(path.read_bytes()), "component": dict(context.records[-1])}
    finally:
        context.no_build, context.rebuild = previous
    return tools


def identity(context, tools):
    root = Path(context.root)
    files = guest_inputs(root)
    make = shutil.which("make")
    require(make is not None, "make is required for original Fib preparation")
    options = {"function": FUNCTION, "target_profile": "stable-v1", "checkout": str(root.resolve()),
               "recipe_sha256": sha(Path(__file__).read_bytes()),
               "tool_binaries": {name: sha(value["path"].read_bytes()) for name, value in tools.items()},
               "programs": {name: {"path": str(path.resolve()), "sha256": sha(path.read_bytes())}
                            for name, path in (("make", Path(make)), ("python", Path(sys.executable)))}}
    toolchain = tool_identity(context.report)
    layout = source_layout(root, files)
    inputs = {"files": files, "toolchain": toolchain, "options": options, "layout": layout}
    return cache_key("quick-perf-original-fib-v1", files, toolchain, options, layout), inputs


def inventory(folder):
    require(not folder.is_symlink() and not any(p.is_symlink() for p in folder.rglob("*")),
            "original Fib cache contains a symlink")
    return {p.relative_to(folder).as_posix(): sha(p.read_bytes()) for p in folder.rglob("*")
            if p.is_file() and p != folder / "files.json"}


def check(folder, inputs, key, destination):
    files = read(folder / "files.json")
    require(isinstance(files, dict), "original Fib cache inventory must be a file/hash mapping")
    actual = inventory(folder)
    missing = sorted(PAYLOAD_FILES - actual.keys())
    extra = sorted(actual.keys() - PAYLOAD_FILES)
    manifest_missing = sorted(actual.keys() - files.keys())
    manifest_extra = sorted(files.keys() - actual.keys())
    mismatched = sorted(name for name in files.keys() & actual.keys() if files[name] != actual[name])
    require(not (missing or extra or manifest_missing or manifest_extra or mismatched),
            "original Fib cache inventory changed: "
            f"missing={missing}; extra={extra}; mismatched={mismatched}; "
            f"manifest_missing={manifest_missing}; manifest_extra={manifest_extra}")
    require(read(folder / "inputs.json") == inputs, "original Fib cache dependency identity changed")
    record = read(folder / "build.json")
    require(record.get("schema") == SCHEMA and record.get("build_key") == key
            and record.get("source") == SOURCE and record.get("function") == FUNCTION
            and record.get("bpa") == str(destination / "fib.bpa") and record.get("commands"),
            "original Fib cache record changed")
    require(record["bpa_sha256"] == files["fib.bpa"], "original Fib cached BPA changed")
    require((folder / "package.abi").read_bytes() == (folder / "members/fib/out/package.abi").read_bytes(),
            "original Fib cached ABI differs from member")
    value = entry(folder / "package.abi")
    require(record.get("entry_id") == value["entry_id"] and record.get("entry") == value,
            "original Fib cached entry changed")
    return record


def prepare_original(context, base, *, no_build=False, rebuild=False):
    validate_environment()
    require(not (no_build and rebuild), "--no-build and --rebuild cannot be combined")
    require(context.report.get("status") == "PASS", "original Fib requires verified toolchains")
    base, root = Path(base).resolve(), Path(context.root)
    if not rebuild:
        existing = legacy(base)
        if existing is not None:
            return existing
    with exclusive():
        tools = acquire_tools(context, no_build=no_build, rebuild=rebuild)
        key, inputs = identity(context, tools)
        destination = context.store / "original-fib" / key
        if rebuild:
            destination = context.store.parent.parent / "build/original-fib" / (key + "-" + str(time.time_ns()))
        validate = lambda folder: check(folder, inputs, key, destination)
        with artifact_cache(destination, validate, recover_corrupt=False) as (folder, hit):
            if not hit:
                require(not no_build, "original Fib component missing; rerun without --no-build")
                print("Prepare original Fib(10): Guest dependency cache missing (outside timing)…", flush=True)
                packer, meta = tools["rust_bpa_pack"]["path"], tools["gen_contract_meta"]["path"]
                command = ["make", "-C", SOURCE, f"RUST_BPA_PACK={packer}", f"GEN_CONTRACT_META={meta}",
                           f"GEN_CONTRACT_META_SHARED_TARGET_DIR={root / 'target/quick-perf-meta'}",
                           "GEN_CONTRACT_META_PREFER_MEMBER_CACHE=1",
                           "TXPLANE_TARGET_PROFILE=stable-v1", "all", "verify-bpa"]
                commands = []
                environment = os.environ | {"TXPLANE_STRICT_SOURCE": "1",
                    "TXPLANE_BUILD_TOOL_ID": sha(encoded(tool_identity(context.report)))}

                def run(argv):
                    argv = list(map(str, argv))
                    with (folder / "build.log").open("a") as stream:
                        result = subprocess.run(argv, cwd=root, env=configured_environment(root, argv, environment), stdout=stream, stderr=subprocess.STDOUT)
                    require(result.returncode == 0, f"original Fib preparation failed: {folder / 'build.log'}")
                    commands.append(argv)

                run(command)
                contract = root / SOURCE
                for name in MEMBER_FILES:
                    target = folder / "members/fib" / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(contract / "modules/fib" / name, target)
                shutil.copy2(contract / "out/txplane_fib_entry.bpa", folder / "fib.bpa")
                shutil.copy2(folder / "members/fib/out/package.abi", folder / "package.abi")
                value = entry(folder / "package.abi")
                run([packer, "verify", "--target-profile", "stable-v1", "-i", folder / "fib.bpa"])
                # The real packer also emits .bpa.provenance.json. Keep all
                # validation outputs outside the immutable cache payload;
                # TemporaryDirectory removes known and future side products.
                with tempfile.TemporaryDirectory(prefix="original-fib-repack-", dir=folder.parent) as temporary:
                    repacked = Path(temporary) / "repacked.bpa"
                    run([packer, "pack", "--target-profile", "stable-v1", "--module", folder / "members/fib",
                         "-o", repacked])
                    require(repacked.read_bytes() == (folder / "fib.bpa").read_bytes(),
                            "original Fib BPA/sidecar mismatch")
                require(identity(context, tools) == (key, inputs), "original Fib dependencies changed during preparation")
                record = {"schema": SCHEMA, "build_key": key, "bpa": str(destination / "fib.bpa"),
                    "bpa_sha256": sha((folder / "fib.bpa").read_bytes()), "entry_id": value["entry_id"],
                    "entry": value, "source": SOURCE, "function": FUNCTION, "commands": commands,
                    "tool_components": {name: value["component"] for name, value in tools.items()}}
                (folder / "inputs.json").write_bytes(encoded(inputs))
                (folder / "build.json").write_bytes(encoded(record))
                (folder / "files.json").write_bytes(encoded(inventory(folder)))
            record = validate(folder)
        require(identity(context, tools) == (key, inputs), "original Fib dependencies changed while checking cache")
        return {**record, "component_cache": {"build_key": key, "hit": hit,
                "policy": "source" if rebuild else "guest-dependencies", "path": str(destination)}}
