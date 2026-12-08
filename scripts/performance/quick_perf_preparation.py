"""Prepare quick-perf artifacts with a separate Guest cache and select the runner for the actual backend. Avoid duplicate builds, packaging and validation while verifying source, toolchain and artifact integrity.
Tests: python3 -B scripts/tests/test_quick_perf_preparation.py.
"""
from pathlib import Path
import os
import shutil
import subprocess
import time

from build_storage import tool_identity
from configured_build import environment as configured_environment
from execution_protocol import validate_capabilities
from performance_host import exclusive
from performance.quick_perf_build import build_sources
from performance.quick_perf_diagnostic import prepare_diagnostic, diagnostic_recipe
from t6_scan import encoded, read, require, sha, write_new

SCHEMA = "txplane.quick-perf.prepared-build.v1"
BATCHES = ("normal", "sensitive", "shape", "application", "business", "counter", "steady", "t6")


def recipe_files(batch):
    require(batch in BATCHES, "unsupported quick preparation")
    helpers = ["quick_perf_guest_cache.py"]
    if batch == "normal":
        helpers.append("quick_perf_normal.py")
    elif batch in ("shape", "application"):
        helpers.append("quick_perf_shape.py")
    return [Path(__file__), *(Path(__file__).with_name(name) for name in helpers)]


def recipe_identity(batch):
    return sha(encoded({p.name: sha(p.read_bytes()) for p in recipe_files(batch)}))


def current_recipe(bundle):
    """A full legacy bundle may be reused; a trimmed bundle must match the current preparation recipe."""
    record = read(bundle / "build.json")
    return record.get("schema") != SCHEMA or record.get("recipe_sha256") == recipe_identity(record["workload"])


def check_build(bundle):
    from t6_build import check_build as legacy_check
    record = read(bundle / "build.json")
    if record.get("schema") != SCHEMA:
        return legacy_check(bundle)
    return _check_prepared(bundle, record)


def _check_prepared(bundle, record):
    from t6_build import inventory
    require(record.get("status") == "LOCAL_BUILD_RECORDED", "incomplete quick preparation")
    batch = record.get("workload")
    require(batch in BATCHES, "unknown quick preparation scope")
    require(record.get("files") == inventory(bundle), "quick preparation inventory mismatch")
    recipes = {p.name: sha((bundle / "recipe" / p.name).read_bytes()) for p in recipe_files(batch)}
    require(sha(encoded(recipes)) == record.get("recipe_sha256"), "quick preparation recipe changed")
    require(record.get("source_files_sha256") == sha(encoded(read(bundle / "source-files.json"))),
            "quick preparation source inventory changed")
    require(read(bundle / "toolchains.json").get("status") == "PASS", "quick preparation toolchain failed")
    require(record.get("commands") and all(c.get("exit_code") == 0 for c in record["commands"]),
            "quick preparation commands incomplete")
    require(sha((bundle / "driver").read_bytes()) == record.get("driver_sha256"), "quick diagnostic changed")
    backend = record.get("memory_backend")
    require(backend in ("software-mmu", "host-mmu"), "wrong quick backend")
    require(record["diagnostic_provenance"]["memory_backend"] == backend and
            record["diagnostic_provenance"]["driver_sha256"] == record["driver_sha256"],
            "quick diagnostic provenance mismatch")
    command, host_build, _ = diagnostic_recipe(backend)
    require(record.get("host_build") == host_build and record["diagnostic_provenance"].get("host_build") == host_build
            and record["diagnostic_provenance"].get("command") == command, "quick diagnostic feature recipe differs")
    mode = "t6" if batch == "t6" else "workload"
    validate_capabilities(read(bundle / "capabilities.json"), mode, memory_backend=backend)
    require(read(bundle / "capabilities.json") == record["diagnostic_provenance"]["capabilities"][mode],
            "quick diagnostic capability provenance differs")
    if batch == "normal":
        from performance.quick_perf_normal import check_snapshot
    elif batch == "shape":
        from shape_workloads import check_snapshot
    elif batch == "application":
        from application_workloads import check_snapshot
    else:
        from importlib import import_module
        check_snapshot = import_module("t6_scan" if batch == "t6" else batch + "_workloads").check_snapshot
    manifest = check_snapshot(bundle / "handoff")
    origin = record.get("derived_from")
    if batch not in ("shape", "application"):
        require(origin is None and "quick_perf_derivation" not in manifest,
                "independent preparation must not claim a derived producer")
    else:
        derivation = manifest.get("quick_perf_derivation")
        require(isinstance(origin, dict) and all(isinstance(origin.get(key), str) and origin[key]
                for key in ("path", "build_sha256", "handoff_sha256", "source_commit", "source_files_sha256")),
                "derived preparation producer provenance missing")
        require(isinstance(derivation, dict)
                and derivation.get("schema") == "txplane.quick-perf.shape-derivation.v1"
                and derivation.get("source_manifest_sha256") == origin["handoff_sha256"]
                and derivation.get("target_plan_schema") == read(bundle / "handoff/plan.json").get("schema"),
                "derived preparation producer provenance differs from handoff")
    require(record.get("kernel_sha256") == manifest["files"]["kernel.elf"]["sha256"], "quick Kernel changed")
    require(record.get("plan_sha256") == manifest["plan_sha256"], "quick plan changed")
    return record


def prepare_bundle(context, output, batch, backend, profile, *, source_bundle=None, rebuild=False):
    """Generate an independent quick-perf bundle with recipe evidence and preserve existing experiment bundles."""
    root, output = Path(context.root), Path(output)
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite quick preparation")
    inputs = build_sources(root)
    session_inputs = getattr(context, "_quick_preparation_sources", inputs)
    require(session_inputs == inputs, "source changed between preparation batches")
    context._quick_preparation_sources = inputs
    recipe = recipe_identity(batch)
    producer = None
    if batch in ("shape", "application"):
        require(source_bundle is not None, "derived preparation needs a checked producer")
        source_bundle = Path(source_bundle)
        producer = check_build(source_bundle)
        require(producer.get("workload") == "sensitive", "derive only from a complete sensitive bundle")
        old = read(source_bundle / "source-files.json")
        require({k: old.get(k) for k in inputs} == inputs, "derived Guest source identity differs")
        require(tool_identity(read(source_bundle / "toolchains.json")) == tool_identity(context.report),
                "derived Guest toolchain differs")
    output.mkdir(parents=True)
    write_new(output / "source-files.json", inputs)
    write_new(output / "toolchains.json", context.report)
    (output / "recipe").mkdir()
    for path in recipe_files(batch):
        shutil.copy2(path, output / "recipe" / path.name)
    commands, components_start = [], len(context.records)
    # A batch changes Guest inputs, not the native feature recipe. A source rebuild
    # likewise rebuilds each native flavor once within this preparation session.
    drivers = getattr(context, "_quick_diagnostics", {})
    driver_key = (backend, rebuild)
    if driver_key not in drivers:
        drivers[driver_key] = prepare_diagnostic(context, backend, rebuild=rebuild)
        context._quick_diagnostics = drivers
    driver = drivers[driver_key]
    require(sha(Path(driver["path"]).read_bytes()) == driver["driver_sha256"], "session diagnostic changed")
    shutil.copy2(driver["path"], output / "driver")
    write_new(output / "capabilities.json", driver["capabilities"]["t6" if batch == "t6" else "workload"])
    commands.append({"argv": driver["command"], "exit_code": 0, "component_cache": driver["component_cache"]})
    environment = os.environ | {"TXPLANE_STRICT_SOURCE": "1",
        "TXPLANE_BUILD_TOOL_ID": sha(encoded(tool_identity(context.report)))}

    def run(argv, *, host=False):
        argv = list(map(str, argv))
        started = time.monotonic()
        log = output / f"build-{len(commands):02}.log"
        print(f"  [{batch}] prepare: {' '.join(argv)}", flush=True)
        env = environment | ({"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"} if host else {})
        env = configured_environment(root, argv, env)
        with log.open("x") as stream:
            result = subprocess.run(argv, cwd=root, env=env, stdout=stream, stderr=subprocess.STDOUT)
        commands.append({"argv": argv, "exit_code": result.returncode, "elapsed_seconds": time.monotonic() - started})
        require(result.returncode == 0, f"quick preparation failed: {log}")

    def acquire(kind, manifests, argv, outputs, *, host=False, extra=()):
        key_argv = [x for x in argv if not str(x).startswith("KERNEL_ELF=")]
        options = {"argv": list(map(str, key_argv)), "lto": host, "codegen_units": 1 if host else None}
        memo = getattr(context, "_quick_prerequisites", {})
        memo_key = sha(encoded([kind, manifests, options, list(extra), rebuild]))
        if memo_key in memo:
            for name, destination in outputs.items():
                origin, digest = memo[memo_key][name]
                require(sha(origin.read_bytes()) == digest, "session prerequisite changed: " + kind)
                if origin != destination:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(origin, destination)
            commands.append({"argv": list(map(str, argv)), "exit_code": 0, "session_reuse": kind})
            return
        context.acquire(kind, manifests, options, outputs, lambda: run(argv, host=host), extra)
        if context.records[-1]["hit"]:
            commands.append({"argv": list(map(str, argv)), "exit_code": 0, "component_cache": context.records[-1]})
        memo[memo_key] = {name: (path, sha(path.read_bytes())) for name, path in outputs.items()}
        context._quick_prerequisites = memo

    with exclusive():
        previous = context.rebuild
        context.rebuild = rebuild
        try:
            kernel = output / "built-kernel.elf"
            packer = root / "sdk-and-tools/tools/source/rust_bpa_pack/target/release/rust_bpa_pack"
            metadata = root / "sdk-and-tools/tools/source/gen_contract_meta/target/perf-tool/gen_contract_meta"
            security = root / "sdk-and-tools/target/perf-tool/txplane-security-pack"
            if batch != "shape":
                for name, executable, release in (("rust_bpa_pack", packer, True), ("gen_contract_meta", metadata, False)):
                    manifest = f"sdk-and-tools/tools/source/{name}/Cargo.toml"
                    argv = ["cargo", "build", "--locked", *(["--release"] if release else ["--profile", "perf-tool"]), "--manifest-path", manifest]
                    acquire("tool-" + name, [manifest], argv, {"tool": executable}, host=release)
                if batch != "t6":
                    argv = ["cargo", "build", "--locked", "--profile", "perf-tool", "--manifest-path", "sdk-and-tools/Cargo.toml", "-p", "txplane-kernel-module", "--bin", "txplane-security-pack"]
                    acquire("tool-security-pack", ["sdk-and-tools/crates/txplane-kernel-module/Cargo.toml"], argv, {"tool": security})
            if producer is None:
                argv = ["make", "-C", "kernel", "ABI_SUITE=7", "FEATURES=", f"KERNEL_ELF={kernel}", "all"]
                acquire("kernel", ["kernel/Cargo.toml"], argv,
                        {"kernel.elf": kernel, "symbols.elf": root / "kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel"},
                        extra=("kernel/Makefile", "kernel/scripts"))
            else:
                shutil.copy2(source_bundle / "handoff/kernel.elf", kernel)

            def produce(destination):
                from importlib import import_module
                if batch in ("sensitive", "application"):
                    objdump = Path(context.report["linker"]["objdump"]["path"])
                if batch == "normal":
                    from performance.quick_perf_normal import prepare_handoff
                    prepare_handoff(destination, profile, kernel, packer, security, run, root=root)
                    return
                if batch == "shape":
                    from performance.quick_perf_shape import derive_handoff
                    print("  [shape] reuse checked sensitive artifacts; derive plan and entries (no Make/pack)", flush=True)
                    derive_handoff(source_bundle / "handoff", destination, profile)
                    return
                contracts = {"application": ("txplane_perf_market",), "sensitive": ("txplane_perf_sensitive",),
                    "business": ("txplane_perf_business",), "counter": ("txplane_perf_counter",), "steady": ("txplane_perf_steady",),
                    "t6": ("txplane_t7_call_router", "txplane_trust_group")}[batch]
                for contract in contracts:
                    run(["make", "-C", "contract-examples/" + contract, f"RUST_BPA_PACK={packer}",
                         f"GEN_CONTRACT_META={metadata}",
                         f"GEN_CONTRACT_META_SHARED_TARGET_DIR={root / 'target/quick-perf-meta'}",
                         "GEN_CONTRACT_META_PREFER_MEMBER_CACHE=1",
                         *([f"PACK={security}"] if batch == "sensitive" else []),
                         f"KERNEL_ELF={kernel}", "all"])
                if batch == "application":
                    from performance.quick_perf_shape import derive_application_handoff
                    derive_application_handoff(source_bundle / "handoff", destination, profile, packer, objdump, root)
                elif batch == "t6":
                    from t6_scan import freeze, plan
                    freeze(destination, plan(profile), kernel, packer, source_root=root,
                           toolchains_report=output / "toolchains.json")
                else:
                    workload = import_module(batch + "_workloads")
                    arguments = [destination, workload.plan(profile), kernel, packer, security]
                    if batch == "sensitive":
                        arguments.append(objdump)
                    workload.freeze(*arguments, source_root=root)

            from performance.quick_perf_guest_cache import acquire_guest
            cached, guest_cache = acquire_guest(context, batch, profile, kernel,
                None if batch == "shape" else packer, None if batch == "shape" else metadata,
                None if batch in ("shape", "t6") else security, produce, rebuild=rebuild,
                dependencies={} if producer is None else {"source_manifest_sha256": sha((source_bundle / "handoff/manifest.json").read_bytes())})
            shutil.copytree(cached, output / "handoff")
            commands.append({"argv": ["prepare-checked-guest", batch], "exit_code": 0, "guest_cache": guest_cache})
        finally:
            context.rebuild = previous
    require(inputs == build_sources(root) and recipe == recipe_identity(batch), "quick preparation inputs changed")
    handoff = read(output / "handoff/manifest.json")
    from t6_build import inventory
    record = {"schema": SCHEMA, "status": "LOCAL_BUILD_RECORDED", "workload": batch,
        "recipe_sha256": recipe, "source_files_sha256": sha(encoded(inputs)),
        "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "memory_backend": backend, "host_build": driver["host_build"], "diagnostic_provenance": driver,
        "driver_sha256": sha((output / "driver").read_bytes()), "kernel_sha256": handoff["files"]["kernel.elf"]["sha256"],
        "plan_sha256": handoff["plan_sha256"], "commands": commands,
        "component_artifacts": context.records[components_start:], "guest_cache": guest_cache,
        "derived_from": None if producer is None else {"path": str(source_bundle),
            "build_sha256": sha((source_bundle / "build.json").read_bytes()),
            "handoff_sha256": sha((source_bundle / "handoff/manifest.json").read_bytes()),
            "source_commit": producer["source_commit"], "source_files_sha256": producer["source_files_sha256"]},
        "files": inventory(output)}
    _check_prepared(output, record)
    pending = output / "build.json.pending"
    pending.write_bytes(encoded(record))
    os.replace(pending, output / "build.json")
    return record
