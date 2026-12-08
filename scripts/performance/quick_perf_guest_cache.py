"""Cache Guest images across backends using contract and dependency sources, the Kernel, tools, plan and preparation recipe. Build each backend's runner separately. Cache artifacts only.
prepare_bundle calls acquire_guest(..., produce); produce(dest) builds and freezes a miss. The caller verifies tool provenance and holds the shared build lock.
Tests: python3 -B scripts/tests/test_quick_perf_guest_cache.py.
"""
from importlib import import_module
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

from build_storage import artifact_cache, cache_key, source_layout, tool_identity
from t6_build import source_files
from t6_scan import encoded, read, require, sha
from txplane_build_cache.components import compile_inputs, crate_inputs, validate_environment

SCHEMA = "txplane.quick-perf.guest-cache.v1"
CONTRACTS = {
    "normal": ("txplane_fib_entry1", "txplane_t8_function_kcall", "txplane_t7_entryprobe_v2", "txplane_t8_security_kernel_upgrade"),
    "sensitive": ("txplane_perf_sensitive",), "shape": ("txplane_perf_sensitive",),
    "application": ("txplane_perf_sensitive", "txplane_perf_market"),
    "business": ("txplane_perf_business",), "counter": ("txplane_perf_counter",), "steady": ("txplane_perf_steady",),
    # call_router's Makefile consumes this sibling outside its Cargo workspace.
    "t6": ("txplane_t7_call_router", "txplane_t7_entryprobe", "txplane_trust_group"),
    "original-fib": ("txplane_fib_entry",),
}
RECIPES = ("scripts/performance/quick_perf_guest_cache.py", "scripts/performance/quick_perf_preparation.py",
           "scripts/performance/quick_perf_normal.py", "scripts/performance/quick_perf_shape.py")
# Only these batches read the on-disk workload definitions. Keep the runner and
# compile-input closures conservative: they include shared/dynamic imports and
# the SDK compile identity embedded in the actual packaging tools.
WORKLOADS = {"normal": "normal", "sensitive": "sensitive", "shape": "sensitive",
             "application": "sensitive", "t6": "t6-scan"}
SKIP_PARTS = {"target", "out", "deps", "tests", "benches", "docs", "__pycache__"}


def batch_recipes(batch):
    require(batch in CONTRACTS, "unknown Guest cache batch")
    return RECIPES[:2] + ((RECIPES[2],) if batch == "normal" else
                         (RECIPES[3],) if batch in ("shape", "application") else ())


def guest_sources(root, batch):
    """Production source closure; do not hash unrelated Host/Chain runtime files."""
    require(batch in CONTRACTS, "unknown Guest cache batch")
    root = Path(root).resolve()
    inventory = source_files(root, lazy=True)
    files = {}
    for contract in CONTRACTS[batch]:
        prefix = "contract-examples/" + contract + "/"
        selected = [name for name in inventory if name.startswith(prefix)
                    and not SKIP_PARTS.intersection(Path(name[len(prefix):]).parts)
                    and not name.endswith(".md")]
        require(selected, f"missing Guest contract inputs: {contract}")
        manifests = [name for name in selected if Path(name).name == "Cargo.toml"]
        require(manifests, f"missing Guest Cargo manifests: {contract}")
        files.update({name: inventory[name] for name in selected})
        for manifest in manifests:
            # Include real local dependencies even when they live under vm/ or
            # chain/. Only unrelated runtime source is excluded from the key.
            files.update(crate_inputs(root, manifest, inventory))
    files.update(compile_inputs(root))
    prefixes = ("experiments/support/runner/", "experiments/profiles/",
                "sdk-and-tools/tools/scripts/", "sdk-and-tools/crates/abi-deps/0x1/",
                "scripts/txplane_build_cache/", "kernel/scripts/")
    if batch in WORKLOADS:
        prefixes += ("experiments/workloads/" + WORKLOADS[batch] + "/",)
    names = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "kernel/Makefile",
             "scripts/performance/quick_perf_build.py", "scripts/build-toolchains.json", "scripts/build_tools/check-build-toolchains.py",
             "scripts/build_tools/build-file-digests.py", "scripts/build_tools/write-txplane-provenance.sh"}
    for name in inventory:
        path = Path(name)
        if path.suffix == ".md" or path.name.startswith("test_") or SKIP_PARTS.intersection(path.parts):
            continue
        if (name in names or name.startswith(prefixes) or name.startswith("scripts/txplane-")
                or name.startswith(".cargo/")
                or name.startswith("sdk-and-tools/prebuilt-tools/") and path.suffix in (".sh", ".py", ".toml", ".json")):
            files[name] = inventory[name]
    for name in batch_recipes(batch):
        require((root / name).is_file(), f"missing Guest preparation recipe: {name}")
        files[name] = sha((root / name).read_bytes())
    return dict(sorted(files.items()))


def check_handoff(batch, path):
    require(batch in CONTRACTS and batch != "original-fib", "unknown Guest handoff batch")
    module = "performance.quick_perf_normal" if batch == "normal" else "t6_scan" if batch == "t6" else batch + "_workloads"
    return import_module(module).check_snapshot(Path(path))


def _file_identity(path):
    if path is None:
        return None
    path = Path(path)
    require(path.is_file(), f"missing Guest build input: {path}")
    return {"sha256": sha(path.read_bytes()), "size": path.stat().st_size,
            "mode": stat.S_IMODE(path.stat().st_mode)}


def guest_identity(context, batch, profile, kernel, packer, metadata, security, *, dependencies=None):
    require(batch in CONTRACTS and batch != "original-fib", "unknown Guest handoff batch")
    require(isinstance(dependencies, dict) or dependencies is None, "Guest dependencies must be a dictionary")
    require(context.report.get("status") == "PASS", "Guest cache requires verified toolchains")
    require(kernel is not None, "Guest Kernel input is required")
    if batch == "shape" and dependencies:
        pass  # Derivation consumes the checked producer, not these native tools.
    else:
        require(packer is not None and metadata is not None and (security is not None or batch == "t6"),
                "Guest build tools missing")
    root = Path(context.root).resolve()
    files = guest_sources(root, batch)
    binaries = {name: _file_identity(value) for name, value in
                (("kernel", kernel), ("packer", packer), ("metadata", metadata), ("security", security))}
    # Capture helpers used outside Cargo as well as the preflighted compilers.
    programs = {"python": Path(sys.executable)}
    if not (batch == "shape" and dependencies and packer is None and metadata is None and security is None):
        programs["make"] = Path(shutil.which("make") or "/missing/make")
    if batch in ("sensitive", "application") or batch == "shape" and packer is not None:
        programs["objdump"] = Path(context.report["linker"]["objdump"]["path"])
    tools = {"toolchains": tool_identity(context.report), "binaries": binaries,
             "programs": {name: _file_identity(path) for name, path in programs.items()}}
    from txplane_config.integration import component_inputs
    options = {"configuration": component_inputs(root, "guest"), "checkout": str(root), "batch": batch, "profile": profile, "dependencies": dependencies or {}}
    # JSON round-trip detaches caller-owned dictionaries before a producer runs.
    import json
    inputs = json.loads(encoded({"files": files, "layout": source_layout(root, files), "tools": tools, "options": options}))
    key = cache_key(SCHEMA, inputs["files"], inputs["tools"], inputs["options"], inputs["layout"])
    return key, inputs


def _inventory(folder):
    require(not folder.is_symlink() and not any(path.is_symlink() for path in folder.rglob("*")),
            "CACHE_INVALID: Guest symlink")
    return {path.relative_to(folder).as_posix(): _file_identity(path)
            for path in sorted(folder.rglob("*")) if path.is_file() and path != folder / "manifest.json"}


def _expected_plan(root, batch, profile):
    if batch == "normal":
        return import_module("performance.quick_perf_normal").plan(profile, Path(root))
    return import_module("t6_scan" if batch == "t6" else batch + "_workloads").plan(profile)


def acquire_guest(context, batch, profile, kernel, packer, metadata, security, produce, *,
                  rebuild=False, no_build=False, dependencies=None):
    """Return an immutable checked handoff; never cache test results or verdicts."""
    validate_environment()
    require(not (rebuild and no_build), "--rebuild and --no-build cannot be combined")
    started = time.perf_counter()
    arguments = (context, batch, profile, kernel, packer, metadata, security)
    key, inputs = guest_identity(*arguments, dependencies=dependencies)
    identity_seconds = time.perf_counter() - started
    producer_seconds = 0.0
    destination = Path(context.store) / "guest-handoff" / key
    if rebuild:
        destination = Path(context.store).parent.parent / "build/guest-handoff" / (key + "-" + str(time.time_ns()))
    validated = None

    def validate(folder):
        nonlocal validated
        require((folder / "manifest.json").is_file() and (folder / "inputs.json").is_file(),
                "CACHE_INVALID: incomplete Guest cache")
        record = read(folder / "manifest.json")
        require(record.get("schema") == SCHEMA and record.get("build_key") == key and record.get("batch") == batch
                and read(folder / "inputs.json") == inputs, "CACHE_INVALID: Guest identity")
        require(record.get("source_digest") == sha(encoded(inputs["files"]))
                and record.get("kernel_sha256") == inputs["tools"]["binaries"]["kernel"]["sha256"]
                and isinstance(record.get("producer_commit"), str) and record["producer_commit"],
                "CACHE_INVALID: Guest source provenance")
        require(record.get("files") == _inventory(folder), "CACHE_INVALID: Guest inventory")
        manifest = check_handoff(batch, folder / "handoff")
        require(manifest["files"]["kernel.elf"]["sha256"] == inputs["tools"]["binaries"]["kernel"]["sha256"],
                "CACHE_INVALID: Guest Kernel differs")
        require(read(folder / "handoff/plan.json") == _expected_plan(context.root, batch, profile),
                "CACHE_INVALID: Guest plan/profile differs")
        validated = record

    print(f"Check Guest cache: {batch} (shared by S/H)…", flush=True)
    with artifact_cache(destination, validate, recover_corrupt=not no_build) as (stage, hit):
        if not hit:
            require(not no_build, f"Guest cache missing: {batch}; rerun without --no-build")
            print(f"Prepare Guest cache: {batch}", flush=True)
            producer_started = time.perf_counter()
            produce(stage / "handoff")
            producer_seconds = time.perf_counter() - producer_started
            require(guest_identity(*arguments, dependencies=dependencies) == (key, inputs),
                    "Guest sources/tools changed while preparing artifacts")
            (stage / "inputs.json").write_bytes(encoded(inputs))
            record = {"schema": SCHEMA, "batch": batch, "build_key": key,
                "source_digest": sha(encoded(inputs["files"])), "kernel_sha256": inputs["tools"]["binaries"]["kernel"]["sha256"],
                "producer_commit": subprocess.check_output(["git", "-C", str(context.root), "rev-parse", "HEAD"], text=True).strip(),
                "files": _inventory(stage)}
            (stage / "manifest.json").write_bytes(encoded(record))
        else:
            require(guest_identity(*arguments, dependencies=dependencies) == (key, inputs),
                    "Guest sources/tools changed during cache validation")
    # artifact_cache validates a newly produced entry before publishing it.
    require(validated is not None, "Guest cache was not validated")
    result = {**validated, "path": str(destination / "handoff"), "hit": hit,
              "policy": "source" if rebuild else "reuse", "dependencies": inputs["options"]["dependencies"],
              "invocation": {"elapsed_seconds": time.perf_counter() - started,
                             "identity_seconds": identity_seconds, "producer_seconds": producer_seconds,
                             "source_files": len(inputs["files"]),
                             "reason": "validated-hit" if hit else "explicit-rebuild" if rebuild else "key-not-present"}}
    print(f"Guest cache {batch}: {'hit' if hit else 'prepared'} {key[:12]}", flush=True)
    return destination / "handoff", result
