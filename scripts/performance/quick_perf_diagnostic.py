"""Prepare independent quick-perf diagnostic binaries while S/H share verified Guest images. Reuse the t6_build component cache when source, features and toolchain match. Timing uses a separate uninstrumented executable.
Called by quick-perf.py via prepare_diagnostic(context, "host-mmu"). Tests: python3 -B scripts/tests/test_quick_perf_diagnostic.py.
"""
import os
from pathlib import Path
import shutil
import subprocess
import time

from execution_protocol import probe_capabilities
from performance_host import exclusive
from t6_scan import encoded, read, require, sha
from txplane_build_cache.components import validate_environment


def diagnostic_recipe(backend):
    """Keep these arguments identical to t6_build's chain-diagnostic component."""
    require(backend in ("software-mmu", "host-mmu"), "unsupported memory backend")
    features = [backend + "-only", "workload-measurement"]
    if backend == "software-mmu":
        features.append("e06-transport")
    command = ["cargo", "build", "--locked", "--release", "-p", "txplane-chain",
               "--no-default-features", "--features", ",".join(features),
               "--bin", "txplane-contract-runner"]
    build = {"features": features, "default_features": False, "profile": "release",
             "lto": True, "codegen_units": 1}
    return command, build, {"argv": command, "lto": True, "codegen_units": 1}


def prepare_diagnostic(context, backend, *, no_build=False, rebuild=False):
    """Acquire the existing diagnostic component without building Guest artifacts."""
    validate_environment()
    require(not (no_build and rebuild), "--no-build and --rebuild cannot be combined")
    command, build, options = diagnostic_recipe(backend)
    root = Path(context.root)
    output = root / "target/release/txplane-contract-runner"
    started = time.monotonic()
    produced = None

    def produce():
        nonlocal produced
        produced = context.store.parent.parent / "build/chain-diagnostic" / (
            backend + "-" + str(time.time_ns()))
        produced.mkdir(parents=True)
        log = produced / "build.log"
        print(f"Build {backend} diagnostic driver; log: {log}", flush=True)
        from txplane_config.integration import build_environment
        environment = build_environment(command, prepare=True) | {"TXPLANE_STRICT_SOURCE": "1",
            "CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}
        with log.open("x") as stream:
            result = subprocess.run(command, cwd=root, env=environment,
                                    stdout=stream, stderr=subprocess.STDOUT)
        require(result.returncode == 0, f"diagnostic build failed: {log}")

    print(f"Check {backend} diagnostic component cache…", flush=True)
    # Cargo's public executable can point to another feature flavor between
    # builds. Keep delivery/build/copy/probing protected by the established lease.
    with exclusive():
        previous = context.no_build, context.rebuild
        try:
            context.no_build, context.rebuild = no_build, rebuild
            context.acquire("chain-diagnostic", ["chain/txplane-chain/Cargo.toml"],
                            options, {"driver": output}, produce)
        finally:
            context.no_build, context.rebuild = previous
        component = context.records[-1]
        key = component["build_key"]
        if rebuild:
            require(produced is not None, "diagnostic source build was not executed")
            path = produced / "driver"
            shutil.copy2(output, path)
            _, inputs = context.identity("chain-diagnostic", ["chain/txplane-chain/Cargo.toml"], options)
            producer_commit = None
        else:
            folder = context.store / "chain-diagnostic" / key
            path = folder / "driver"
            inputs = read(folder / "inputs.json")
            producer_commit = component["producer_commit"]
        require(inputs["options"] == options, "diagnostic component feature recipe differs")
        digest = sha(path.read_bytes())
        if not rebuild:
            require(component["artifacts"]["driver"]["sha256"] == digest,
                    "diagnostic component binary changed")
        actual = {mode: probe_capabilities(path, mode, instrumented=True, memory_backend=backend)
                  for mode in ("t6", "workload")}
        require(sha(path.read_bytes()) == digest, "diagnostic binary changed while checking capabilities")
        record = {"schema": "txplane.quick-perf.diagnostic.v1", "path": str(path),
            "source_identity": sha(encoded(inputs["files"])),
            "source_commit": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
            "producer_commit": producer_commit, "host_build": build, "memory_backend": backend,
            "driver_sha256": digest, "command": command, "capabilities": actual,
            "component_cache": component, "prepare_seconds": time.monotonic() - started,
            "build_log": str(produced / "build.log") if produced else None}
        if produced:
            (produced / "build.json").write_bytes(encoded(record))
        return record
