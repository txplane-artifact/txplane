"""Build and admit a production timing driver, independently of diagnostics."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from execution_protocol import probe_capabilities
from performance_host import exclusive
from build_tools.native_build_policy import native_policy
from build_tools.native_link_layout import build_evidence, validate_record
from t6_scan import ROOT, encoded, read, require, sha

OBSERVER_BUILD = {"chain": False, "vm": False, "host_cost": False}


def check_quiet_timing_output(sample):
    """Retain contaminated evidence, but never admit it as production timing."""
    for name in ("stdout.log", "stderr.log"):
        require((sample / name).stat().st_size == 0,
                f"production timing emitted output; measurement rejected: {sample / name}")


def host_build(memory_backend):
    require(memory_backend in ("software-mmu", "host-mmu"), "unsupported memory backend")
    return {"features": [memory_backend + "-only"], "default_features": False,
            "profile": "release", "lto": True, "codegen_units": 1}


def check_features(features, *, memory_backend="software-mmu"):
    host_build(memory_backend)
    require(set(features) == {"txplane_chain", "riscv32_vm", "txplane_abi"},
            "missing resolved Chain/VM/ABI feature evidence")
    expected = {memory_backend, memory_backend + "-only"}
    require(set(features["txplane_chain"]) == expected | {"riscv32-vm"}, "timing Chain has unexpected features")
    require(set(features["riscv32_vm"]) == expected, "timing VM contains unexpected backend/observation features")
    require("host-cost-observation" not in features["txplane_abi"], "timing ABI contains Host cost probes")


def check_diagnostic_features(features, memory_backend="software-mmu"):
    """Diagnostic probes must preserve the production backend-only code path."""
    expected = {memory_backend, memory_backend + "-only", "workload-measurement"}
    host_build(memory_backend)
    require(set(features) == {"txplane_chain", "riscv32_vm", "txplane_abi"},
            "missing diagnostic feature evidence")
    require(set(features["txplane_chain"]) == expected | {"riscv32-vm"},
            "diagnostic Chain differs from production backend graph")
    require(set(features["riscv32_vm"]) == expected,
            "diagnostic VM differs from production backend graph")
    require("host-cost-observation" in features["txplane_abi"],
            "diagnostic ABI lacks declared probes")


def check_unobserved_sequence(value):
    config = value["configuration"]
    require(config.get("probe_policy") == "production-no-observers"
            and encoded(config.get("observer_build")) == encoded(OBSERVER_BUILD),
            "timing driver was compiled with observers or lacks build evidence")
    require("host_stages" not in value, "Host stage probes in timing output")
    for row in value["transactions"]:
        receipt = row["receipt"]
        require(row.get("host_cost") is None and "workload_observation" not in receipt,
                "observations in timing receipt")
        require(receipt.get("loaded_members") is None and receipt.get("loaded_members_source") == "not-compiled",
                "timing driver must not collect or invent the observed load set")
        require(not any(line.startswith(("txplane-workload-observation-v1;", "txplane-loaded-artifacts-v1;"))
                        for line in receipt["trace"]), "observation trace in timing output")


def check_diagnostic_loop(value, expected):
    prefix = "txplane-workload-observation-v1;"
    for row in value["transactions"]:
        if row["role"] == "deploy":
            continue
        observations = [json.loads(line[len(prefix):]) for line in row["receipt"]["trace"] if line.startswith(prefix)]
        require(len(observations) == 1 and observations[0].get("formal_loop") == expected,
                "diagnostic loop evidence differs from selected loop")


def prepare_driver(base, source_identity, *, no_build, memory_backend="software-mmu"):
    # Keep Cargo's shared target executable protected until copied and checked.
    with exclusive():
        return _prepare_driver(base, source_identity, no_build=no_build, memory_backend=memory_backend)


def _prepare_driver(base, source_identity, *, no_build, memory_backend):
    build = host_build(memory_backend)
    folder = base / "production-driver"
    manifest = folder / "build.json"
    if not manifest.exists():
        # Keep a failed build's logs intact and try a fresh directory on a later run.
        if folder.exists():
            folder = base / f"production-driver-{time.time_ns()}"
            manifest = folder / "build.json"
        candidates = sorted(base.glob("production-driver-*/build.json"), reverse=True)
        if candidates:
            manifest = candidates[0]
            folder = manifest.parent
    if manifest.exists():
        record = read(manifest)
        require(record.get("schema") == "txplane.quick-perf.driver.v1"
                and record.get("source_identity") == source_identity
                and record.get("host_build") == build
                and record.get("memory_backend") == memory_backend, "timing build provenance differs")
        require(record["driver_sha256"] == sha((folder / "driver").read_bytes()), "timing binary changed")
        require(record["cargo_messages_sha256"] == sha((folder / "cargo-messages.jsonl").read_bytes()),
                "Cargo build evidence changed")
        check_features(record["resolved_features"], memory_backend=memory_backend)
        validate_record(folder / "driver", record)
    else:
        require(not no_build, "production timing driver missing; rerun without --no-build")
        for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                    "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_TARGET_DIR"):
            require(not os.environ.get(key), f"unset {key} for the recorded timing build")
        require(not any(k.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) or
                        (k.startswith("CARGO_BUILD_") and k != "CARGO_BUILD_JOBS") for k in os.environ),
                "unset Cargo profile/target/build overrides for the timing build")
        folder.mkdir(parents=True)
        command = ["cargo", "build", "--locked", "--release", "-p", "txplane-chain", "--no-default-features",
                   "--features", ",".join(build["features"]), "--bin", "txplane-contract-runner", "--message-format=json-render-diagnostics"]
        from txplane_config.integration import build_environment
        environment = build_environment(command, prepare=True) | {"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}
        require(environment.get("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS")
                == " ".join(native_policy()["rustflags"])
                and not environment.get("RUSTFLAGS") and not environment.get("CARGO_ENCODED_RUSTFLAGS"),
                "timing build environment differs from the declared native policy")
        print(f"Build {memory_backend}-only timing driver (no observation features)…", flush=True)
        started = time.monotonic()
        with (folder / "cargo-messages.jsonl").open("w") as messages, (folder / "build.log").open("w") as log:
            result = subprocess.run(command, cwd=ROOT, env=environment, stdout=messages, stderr=log)
        require(result.returncode == 0, f"production timing build failed: {folder / 'build.log'}")
        features, executable = {}, None
        for line in (folder / "cargo-messages.jsonl").read_text().splitlines():
            item = json.loads(line)
            if item.get("reason") != "compiler-artifact":
                continue
            target = item["target"]["name"]
            if target in ("txplane_chain", "riscv32_vm", "txplane_abi"):
                features[target] = item["features"]
            if target == "txplane-contract-runner" and item.get("executable"):
                executable = Path(item["executable"])
        check_features(features, memory_backend=memory_backend)
        require(executable is not None, "Cargo did not identify the timing executable")
        shutil.copy2(executable, folder / "driver")
        record = {"schema": "txplane.quick-perf.driver.v1", "source_identity": source_identity,
                  "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                  "source_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
                  "host_build": build, "memory_backend": memory_backend, "resolved_features": features, "command": command,
                  "driver_sha256": sha((folder / "driver").read_bytes()),
                  "cargo_messages_sha256": sha((folder / "cargo-messages.jsonl").read_bytes()),
                  "build_seconds": time.monotonic() - started,
                  "native_build_policy": native_policy(),
                  "native_link_layout": build_evidence(folder / "driver", native_policy())}
    # Independently query the executable's compiled profile; never trust just a CLI flag or cache label.
    actual = {mode: probe_capabilities(folder / "driver", mode, instrumented=False, memory_backend=memory_backend)
              for mode in ("t6", "workload")}
    if manifest.exists():
        require(record["capabilities"] == actual, "timing capabilities changed")
    else:
        record["capabilities"] = actual
        manifest.write_bytes(encoded(record))
    return {**record, "path": str(folder / "driver")}
