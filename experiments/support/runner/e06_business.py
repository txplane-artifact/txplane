"""Matched E06 process blocks on the original E09 application ledgers."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from e06_edges import build_map, digest
from execution_protocol import execution_environment
from performance_host import check_snapshot, exclusive, snapshot, topology
from workspace_paths import repository_root

ROOT = repository_root(__file__)
SPECS = ROOT / "experiments/e09-application/expected"
# Freeze the selectors before either version is profiled.
SELECT = {
    "KIOSK": ["purchase-and-royalty"],
    "SWAP-AGGREGATOR": ["both-routes-best-two-hop", "both-routes-best-direct"],
    "LIQUIDATION-CALLBACK": ["settle-first-lot"],
}
ROLES = {
    "production": "e06-clock-export",
    "sparse": "e06-sparse",
    "fine": "e06-fine",
    "oracle": "diagnostics,txplane-chain/foundation-e2e,txplane-chain/workload-measurement",
}
SEED = 61019


def get(path):
    return json.loads(Path(path).read_bytes())


def put(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def exact(actual, expected, where):
    if actual != expected:
        raise ValueError(f"{where} differs")


def prepare(out, inputs, symbols, cpu, blocks):
    if blocks < 7 or cpu not in os.sched_getaffinity(0):
        raise ValueError("E06 requires at least seven independent blocks and an available CPU")
    out.mkdir(parents=True, exist_ok=False)
    catalog = {}
    for case, selected in SELECT.items():
        origin = inputs / ("E09-" + case)
        manifest = get(origin / "manifest.json")["artifacts"]
        dest = out / "inputs" / case
        dest.mkdir(parents=True)
        for name in ("kernel.elf", "smoke.bpa"):
            exact(digest(origin / name), manifest[name], f"{case} {name}")
            shutil.copy2(origin / name, dest / name)
        spec = SPECS / (case.lower().replace("-", "_") + "-v1.json")
        shutil.copy2(spec, dest / "spec.json")
        names = [s["name"] for s in get(spec)["steps"]]
        if not set(selected) <= set(names):
            raise ValueError("representative absent from frozen sequence")
        catalog[case] = dict(
            origin=str(origin.resolve()),
            manifest=digest(origin / "manifest.json"),
            spec=digest(spec),
            kernel=manifest["kernel.elf"],
            bpa=manifest["smoke.bpa"],
            steps=names,
            selected=selected,
        )
    if len({c["kernel"] for c in catalog.values()}) != 1:
        raise ValueError("cases use different kernel images")
    shutil.copy2(symbols, out / "inputs/kernel.symbols")
    put(out / "edges.json", build_map(dest / "kernel.elf", out / "inputs/kernel.symbols"))
    cases = list(SELECT)
    schedule = []
    for block in range(blocks):
        for j in range(len(cases)):
            case = cases[(block + j) % len(cases)]
            versions = ["before", "after"]
            if (block + cases.index(case)) % 2:
                versions.reverse()
            schedule.extend([block, case, version] for version in versions)
    put(
        out / "plan.json",
        dict(
            schema="txplane.e06.business.v1",
            created_ns=time.time_ns(),
            base=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            cpu=cpu,
            host=os.uname().nodename,
            topology=topology(cpu),
            blocks=blocks,
            schedule=schedule,
            seed=SEED,
            resamples=12000,
            statistic="paired median, percentile bootstrap on process blocks",
            tps="committed representative: 1e9 / encode_to_receipt_ns",
            pgo="off",
            backend="software-mmu",
            cases=catalog,
            symbols=digest(out / "inputs/kernel.symbols"),
            edges=digest(out / "edges.json"),
        ),
    )


def build(out, version, cache, roles):
    """Copy immutable executables before switching Cargo feature sets or source versions."""
    with exclusive():
        for role in roles:
            dest = out / "build" / version / role
            dest.mkdir(parents=True, exist_ok=False)
            features = "software-mmu-only," + ROLES[role]
            argv = [
                sys.executable,
                "-B",
                str(ROOT / "scripts/txplane-build.py"),
                "run",
                "cargo",
                "build",
                "--release",
                "--offline",
                "--locked",
                "--manifest-path",
                str(ROOT / "experiments/e09-application/adapter/Cargo.toml"),
                "--no-default-features",
                "--features",
                features,
                "--message-format=json-render-diagnostics",
                "--config",
                "profile.release.opt-level=3",
                "--config",
                "profile.release.lto=true",
                "--config",
                "profile.release.codegen-units=1",
            ]
            env = execution_environment()
            env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
            for key in list(env):
                if key.startswith(
                    (
                        "CARGO_PROFILE_",
                        "CARGO_TARGET_",
                        "RUSTFLAGS",
                        "CARGO_ENCODED_RUSTFLAGS",
                        "RUSTC_WRAPPER",
                        "RUSTC_WORKSPACE_WRAPPER",
                    )
                ):
                    del env[key]
            env.update(CARGO_TARGET_DIR=str(cache), CARGO_BUILD_JOBS="4")
            start = time.time_ns()
            with (dest / "cargo.jsonl").open("w") as log, (dest / "stderr").open("w") as err:
                subprocess.run(argv, cwd=ROOT, env=env, stdout=log, stderr=err, check=True)
            rows = [
                json.loads(line)
                for line in (dest / "cargo.jsonl").read_text().splitlines()
                if line.startswith("{")
            ]
            artifacts = [r for r in rows if r.get("reason") == "compiler-artifact"]
            (exe,) = [
                r["executable"]
                for r in artifacts
                if r.get("executable") and r["target"]["name"] == "txplane-e09"
            ]
            shutil.copy2(exe, dest / "driver")
            resolved = {
                r["target"]["name"]: sorted(r["features"])
                for r in artifacts
                if r["target"]["name"] in ("txplane_chain", "riscv32_vm", "txplane_abi", "txplane-e09")
            }
            if role == "production":
                from performance.quick_perf_driver import check_features

                production = {
                    name: list(resolved[name]) for name in ("txplane_chain", "riscv32_vm", "txplane_abi")
                }
                production["txplane_chain"].remove("e06-clock-export")
                check_features(production, memory_backend="software-mmu")
            put(
                dest / "build.json",
                dict(
                    version=version,
                    role=role,
                    features=resolved,
                    command=argv,
                    cache=str(cache),
                    jobs=4,
                    start_ns=start,
                    seconds=(time.time_ns() - start) / 1e9,
                    rustc=subprocess.check_output(["rustc", "-Vv"], text=True),
                    binary=digest(dest / "driver"),
                ),
            )


def capture(out, plan, case, version, role, dest, *, inputs=None):
    dest.mkdir(parents=True, exist_ok=False)
    data = inputs or out / "inputs" / case
    cfg = plan["cases"][case]
    driver = out / "build" / version / role / "driver"
    for file, expected in (
        (data / "spec.json", cfg["spec"]),
        (data / "kernel.elf", cfg["kernel"]),
        (data / "smoke.bpa", cfg["bpa"]),
        (driver, get(driver.parent / "build.json")["binary"]),
    ):
        exact(digest(file), expected, str(file))
    env = execution_environment()
    # The factory's node configuration reader launches python3 as a child.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    env.update(TXPLANE_REPORT_MEMORY_BACKEND="0", TXPLANE_SEED=str(plan["seed"]), TXPLANE_ITERATION="0")
    if role != "oracle":
        env["TXPLANE_E06_CLOCKS"] = str(dest / "clocks.json")
    if role == "sparse":
        exact(digest(out / "edges.json"), plan["edges"], "sparse map")
        env.update(
            TXPLANE_E06_MAP=str(out / "edges.json"), TXPLANE_E06_GROUP="all", TXPLANE_E06_HOST_SPANS="1"
        )
    if role == "fine":
        exact(digest(out / "inputs/kernel.symbols"), plan["symbols"], "fine symbols")
        env.update(
            TXPLANE_E06_FINE=str(dest / "fine.jsonl"), TXPLANE_E06_SYMBOLS=str(out / "inputs/kernel.symbols")
        )
    cpu = plan["cpu"]
    argv = list(
        map(
            str,
            [
                "taskset",
                "-c",
                cpu,
                driver,
                data / "kernel.elf",
                data / "smoke.bpa",
                data / "spec.json",
                dest / "ledger.json",
            ],
        )
    )
    before = snapshot(cpu)
    check_snapshot(plan["topology"], before)
    start = time.time_ns()
    with (dest / "stdout").open("w") as stdout, (dest / "stderr").open("w") as stderr:
        proc = subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr)
    end = time.time_ns()
    after = snapshot(cpu)
    put(
        dest / "process.json",
        dict(
            argv=argv,
            version=version,
            role=role,
            binary=digest(driver),
            cpu=cpu,
            started_ns=start,
            ended_ns=end,
            exit=proc.returncode,
            before=before,
            after=after,
            env={k: v for k, v in env.items() if k.startswith("TXPLANE_")},
        ),
    )
    check_snapshot(plan["topology"], after)
    if proc.returncode or (
        role == "production" and any((dest / f).stat().st_size for f in ("stdout", "stderr"))
    ):
        raise ValueError(f"{case} {role}: see {dest}/stderr")


def execute(args):
    out = args.output.resolve()
    plan = get(out / "plan.json")
    if args.action == "review":
        from e06_business_review import review

        return review(out, args.publication.resolve())
    with exclusive():
        if args.action == "baseline":
            for case in SELECT:
                capture(out, plan, case, "before", "production", out / "baseline" / case)
        elif args.action == "diagnose":
            if not args.version:
                raise ValueError("diagnose requires --version")
            for case in SELECT:
                for role in args.role or ["sparse", "fine", "oracle"]:
                    capture(
                        out, plan, case, args.version, role, out / "diagnosis" / args.version / case / role
                    )
        elif args.action == "compare":
            for block, case, version in plan["schedule"]:
                capture(
                    out, plan, case, version, "production", out / "blocks" / f"{block:02d}" / case / version
                )
