"""G5 P0 real guest capacity admission. Diagnostic only, no retain or timing claims."""
import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess

from execution_protocol import execution_request
from performance_host import exclusive

ROOT = Path(__file__).resolve().parents[3]
PROJECT = ROOT / "contract-examples/txplane_frame_reuse"
CASES = [("n1", 1, 1, 2), ("n8", 8, 8, 2), ("n64", 64, 64, 2),
         ("depth2", 3, 3, 2), ("depth4", 4, 3, 4)]
GAS_LIMIT = 20_000_000
BUDGET = ROOT / "experiments/e07-conditional-sharing/cases/lifetime-decoupling/common-budget.json"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def command(output, name, args, cwd=ROOT):
    with (output / f"{name}.log").open("w") as log:
        result = subprocess.run([str(a) for a in args], cwd=cwd, stdout=log,
                                stderr=subprocess.STDOUT, env={**os.environ, "CARGO_NET_OFFLINE": "true"})
    write(output / f"{name}.command.json", dict(command=list(map(str, args)), cwd=str(cwd),
                                               exit_code=result.returncode))
    result.check_returncode()


def prepare(output):
    output.mkdir(parents=True, exist_ok=False)
    command(output, "driver-build", ["cargo", "build", "-p", "txplane-chain", "--bin",
            "txplane-contract-runner", "--features", "software-mmu-only,workload-measurement",
            "--offline", "--locked"])
    command(output, "kernel-build", ["make", "-C", ROOT / "kernel",
            f"KERNEL_ELF={output / 'kernel.elf'}", "all"])
    for name in ("frame_b", "frame_c", "root_a"):
        module = PROJECT / "modules" / name
        command(output, name + "-build", ["make", "-f", ROOT /
            "contract-examples/txplane_foundation_acceptance/module_artifacts.mk",
            f"PROJECT_NAME={name}", f"SDK_ROOT={ROOT / 'sdk-and-tools'}",
            f"MAKEFILE_DIR={module}/", "RISCV_TOOLCHAIN_MODE=check",
            "CARGO_FLAGS=--offline --locked", "artifacts"], module)
    args = ["sh", ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh", "pack"]
    for name in ("frame_b", "frame_c", "root_a"):
        args += ["--module", PROJECT / "modules" / name]
    command(output, "pack", args + ["-o", output / "frame-reuse.bpa"])
    guard = ROOT / "contract-examples/txplane_perf_sensitive/security-modules"
    command(output, "guard-build", ["cargo", "build", "--release", "--offline", "--locked",
            "-p", "cost_guard", "--target", ".platform/riscv32im-unknown-linux-musl.json"], guard)
    command(output, "guard-pack", [ROOT / "sdk-and-tools/target/debug/txplane-security-pack",
            "pack", "--input", guard / "target/riscv32im-unknown-linux-musl/release/libcost_guard.so",
            "--output", output / "final-allow.txar", "--module-id", "49", "--hook-mask", "4",
            "--stack-budget", "1024", "--error-code", "77", "--config-hex", "01000000",
            "--target-profile", "stable-v1", "--kernel", output / "kernel.elf"])
    artifacts = {name: dict(path=str(path), sha256=sha(path)) for name, path in {
        "driver": ROOT / "target/debug/txplane-contract-runner", "kernel": output / "kernel.elf",
        "bpa": output / "frame-reuse.bpa", "guard": output / "final-allow.txar"}.items()}
    write(output / "artifacts.json", artifacts)
    freeze_elf_ranges(output)


def freeze_elf_ranges(output):
    from e07_g5_oracle import ranges
    metadata = ranges(PROJECT)
    for name in ("frame_b", "frame_c"):
        destination = output / (name + ".so")
        shutil.copyfile(PROJECT / "modules" / name / "out" / (name + ".so"), destination)
        metadata[name]["elf_sha256"] = sha(destination)
    write(output / "data-ranges.json", metadata)


def request(artifacts, identity, steps, diagnostic=True):
    return dict(schema="txplane.workload-sequence.request.v2", sequence_id=identity,
        cell_id=identity, seed=0, repetition=0, workload="normal", diagnostic=diagnostic,
        execution=execution_request(identity, diagnostic=diagnostic),
        bpa=artifacts["bpa"]["path"], bpa_sha256=artifacts["bpa"]["sha256"],
        kernel=artifacts["kernel"]["path"], kernel_sha256=artifacts["kernel"]["sha256"],
        genesis="plain", object_bytes=0,
        module_input={**artifacts["guard"], "kind": "security", "event": 3, "kcall_id": None},
        steps=[dict(module="root_a", function="run", entry_id=0,
                    payload_hex=argument.to_bytes(4, "little").hex(), role=role,
                    resource_limit=limit, access=None, expected=expected)
               for argument, limit, role, expected in steps])


def run(output, build, identity, steps):
    output.mkdir(parents=True, exist_ok=False)
    artifacts = json.loads((build / "artifacts.json").read_text())
    for artifact in artifacts.values():
        if sha(artifact["path"]) != artifact["sha256"]:
            raise ValueError("artifact changed after prepare: " + artifact["path"])
    value = request(artifacts, identity, steps)
    budget = json.loads(BUDGET.read_text())
    if budget["gas_limit"] != GAS_LIMIT or sha(build / "artifacts.json") != budget["artifact_input_sha256"]:
        raise ValueError("budget or artifact inputs differ from the frozen admission")
    elf_ranges = json.loads((build / "data-ranges.json").read_text())
    for name, row in elf_ranges.items():
        if sha(build / (name + ".so")) != row["elf_sha256"]:
            raise ValueError("frozen ELF changed")
    write(output / "budget.json", budget)
    write(output / "data-ranges.json", elf_ranges)
    write(output / "plan.json", dict(schema="txplane.e07.g5.p0-run.v1",
          budget_sha256=sha(BUDGET), request=value, retain_implemented=False,
          timing_claim=False, scope="P0 real guest capacity admission only"))
    write(output / "request.json", value)
    command(output, "execute", [artifacts["driver"]["path"], "--workload-sequence",
            output / "request.json", output / "output.json"])
    verify_run(output)


def verify_run(output):
    from e07_g5_oracle import verify
    value = json.loads((output / "output.json").read_text())
    req = json.loads((output / "request.json").read_text())
    budget = json.loads((output / "budget.json").read_text())
    plan = json.loads((output / "plan.json").read_text())
    if sha(output / "budget.json") != plan["budget_sha256"] or req != plan["request"]:
        raise ValueError("run budget/request changed after freezing")
    if value["request_sha256"] != sha(output / "request.json"):
        raise ValueError("producer executed a different request")
    if value["kernel_sha256"] != req["kernel_sha256"] or value["bpa_sha256"] != req["bpa_sha256"]:
        raise ValueError("producer executed different guest/kernel artifacts")
    result = verify(value, req, json.loads((output / "data-ranges.json").read_text()), budget)
    write(output / "verification.json", dict(status="PASS", results=result,
          output_sha256=sha(output / "output.json"), science_pass=False))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run", "verify"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--recovery", action="store_true")
    args = parser.parse_args()
    if args.action == "verify":
        verify_run(args.output.resolve())
        return
    with exclusive():
        if args.action == "prepare":
            prepare(args.output.resolve())
        else:
            if args.build is None:
                parser.error("run requires --build")
            steps = ([(64, 3_500_000, "measure", "OutOfGas"), (64, GAS_LIMIT, "recovery", "Committed")]
                     if args.recovery else [(arg, GAS_LIMIT, "measure", "Committed")
                         for _, arg, _, _ in CASES] + [(64, GAS_LIMIT, "measure", "Committed")])
            run(args.output.resolve(), args.build.resolve(), args.output.name, steps)


if __name__ == "__main__":
    main()
