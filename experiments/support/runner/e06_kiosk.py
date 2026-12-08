"""Controlled guest-only SDK treatment of E09 Kiosk with one frozen host and Kernel."""

import json
import os
import re
import hashlib
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time
from collections import defaultdict

from build_workspace import prepare_guest
from configured_build import environment
from e06_business import ROOT, capture, exact, get, put
from e06_business_review import diagnostics, process, projection, save_csv, verified_rows
from e06_edges import digest
from performance_host import exclusive


def prepare(out):
    common = get(out.parent / "plan.json")
    cfg = dict(
        common,
        cases={"KIOSK": common["cases"]["KIOSK"]},
        treatment="only TxContext construction in guest BPA",
        version_binding="one fixed before Host executable per role",
        created_ns=time.time_ns(),
        schedule=[
            [b, "KIOSK", v]
            for b in range(common["blocks"])
            for v in (("before", "after") if b % 2 == 0 else ("after", "before"))
        ],
    )
    out.mkdir(exist_ok=False)
    put(out / "plan.json", cfg)
    (out / "build").mkdir()
    for ver in ("before", "after"):
        (out / "build" / ver).symlink_to("../../build/before", target_is_directory=True)
    (out / "edges.json").symlink_to("../edges.json")
    inputs = out / "inputs"
    inputs.mkdir()
    (inputs / "kernel.symbols").symlink_to("../../inputs/kernel.symbols")
    for ver in ("before", "after"):
        dest = inputs / ver
        dest.mkdir()
        for n in ("kernel.elf", "spec.json"):
            (dest / n).symlink_to(Path("../../../inputs/KIOSK") / n)


def guest(out, version, cache):
    plan = get(out / "plan.json")
    dest = out / "inputs" / version
    origin = Path(plan["cases"]["KIOSK"]["origin"])
    tool = get(origin / "toolchains.json")["toolchains"]["metadata"]
    workspace = out / "guest"
    if not workspace.exists():
        prepare_guest(ROOT, ROOT / "experiments/e09-application/contracts", workspace)
    # Metadata derives the domain ID from the member's position in Cargo.toml.
    # Preserve the complete ordered prefix through Kiosk on both builds.
    manifest = workspace / "Cargo.toml"
    original = (ROOT / "experiments/e09-application/contracts/Cargo.toml").read_text()
    members = json.loads(re.search(r"(?m)^members = (\[.*\])$", original)[1])
    prefix = members[: members.index("modules/app_kiosk") + 1]
    manifest.write_text(
        re.sub(r"(?m)^members = \[.*\]$", "members = " + json.dumps(prefix), manifest.read_text())
    )
    shutil.copyfile(ROOT / "experiments/e09-application/contracts/Cargo.lock", workspace / "Cargo.lock")
    module = workspace / "modules/app_kiosk"
    cmds, seconds = compile_guest(workspace, module, dest, cache, tool)
    sdk_files = [
        "sdk-and-tools/crates/txplane-runtime/src/tx_context.rs",
        "sdk-and-tools/crates/txplane-runtime/src/call/coin_service.rs",
    ]
    put(
        dest / "build.json",
        dict(
            bpa=digest(dest / "smoke.bpa"),
            abi=digest(module / "out/package.abi"),
            commands=[[str(x) for x in cmd] for _, cmd in cmds],
            sdk={n: digest(ROOT / n) for n in sdk_files},
            seconds=seconds,
        ),
    )
    exact(
        (module / "out/package.abi").read_bytes(),
        (origin / "app_kiosk/package.abi").read_bytes(),
        "KIOSK published ABI",
    )
    if version == "after" and digest(dest / "smoke.bpa") == get(out / "inputs/before/build.json")["bpa"]:
        raise ValueError("SDK treatment reused the baseline guest binary")


def compile_guest(workspace, module, dest, cache, tool):
    env = os.environ.copy()
    env.update(
        CARGO_NET_OFFLINE="true",
        RUSTUP_AUTO_INSTALL="0",
        GEN_CONTRACT_META_NO_INSTALL="1",
        GEN_CONTRACT_META_LOCKED="1",
        RISCV_TOOLCHAIN_MODE="check",
        PYTHONDONTWRITEBYTECODE="1",
        TXPLANE_STRICT_SOURCE="1",
        GEN_CONTRACT_META_RUSTC=tool["rustc"]["path"],
        GEN_CONTRACT_META_CARGO=tool["cargo"]["path"],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache / "metadata-tool"),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache / "packer"),
    )
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    make = ROOT / "contract-examples/txplane_foundation_acceptance/module_artifacts.mk"
    pack = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
    cmds = [
        (workspace, ["cargo", "metadata", "--format-version", "1", "--offline"]),
        (
            module,
            [
                "make",
                "-f",
                make,
                f"PROJECT_NAME={module.name}",
                f"SDK_ROOT={ROOT / 'sdk-and-tools'}",
                f"MAKEFILE_DIR={module}/",
                "CARGO_FLAGS=--offline --locked",
                "artifacts",
            ],
        ),
        (ROOT, ["sh", pack, "pack", "--module", module, "-o", dest / "smoke.bpa"]),
        (ROOT, ["sh", pack, "verify", "-i", dest / "smoke.bpa"]),
    ]
    start = time.monotonic()
    for i, (cwd, argv) in enumerate(cmds):
        argv = list(map(str, argv))
        with (dest / f"build-{i}.log").open("x") as log:
            subprocess.run(
                argv,
                cwd=cwd,
                env=environment(ROOT, argv, env, cwd=cwd),
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
            )
    return cmds, time.monotonic() - start


def replay(out, cfg, version, role, dest):
    data = out / "inputs" / version
    chosen = cfg | {"cases": {"KIOSK": cfg["cases"]["KIOSK"] | {"bpa": get(data / "build.json")["bpa"]}}}
    capture(out, chosen, "KIOSK", version, role, dest, inputs=data)


def execute(args):
    out = args.output.resolve()
    if args.action == "plan":
        return prepare(out)
    if args.action == "review":
        return review(out, args.publication.resolve())
    with exclusive():
        if args.action == "build":
            return guest(out, args.version, args.cache.resolve())
        cfg = get(out / "plan.json")
        if args.action == "baseline":
            replay(out, cfg, "before", "production", out / "baseline/KIOSK")
        elif args.action == "diagnose":
            for role in ("sparse", "fine", "oracle"):
                replay(out, cfg, args.version, role, out / "diagnosis" / args.version / "KIOSK" / role)
        elif args.action == "compare":
            for b, case, v in cfg["schedule"]:
                replay(out, cfg, v, "production", out / "blocks" / f"{b:02d}" / case / v)


def review(out, pub):
    import runpy
    import numpy as np
    from e06_calibration import interval
    from e06_phase_replay import direct
    from e09_scenarios import verify_scenario

    started = time.monotonic()
    cfg = get(out / "plan.json")
    checked = runpy.run_path(str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))["checked"]
    tables = defaultdict(list)
    targets, inputs, signatures, app_states = {}, {}, {}, {}
    for v in ("before", "after"):
        inp = out / "inputs" / v
        build = get(inp / "build.json")
        exact(build["bpa"], digest(inp / "smoke.bpa"), "guest SHA")
        exact(digest(inp / "kernel.elf"), cfg["cases"]["KIOSK"]["kernel"], "Kernel")
        exact(digest(inp / "spec.json"), cfg["cases"]["KIOSK"]["spec"], "spec")
        oracle = process(out, out / "diagnosis" / v / "KIOSK/oracle", cfg, "KIOSK", v, "oracle")
        sig = verify_scenario(
            oracle,
            get(inp / "spec.json"),
            {"artifacts": {"smoke.bpa": build["bpa"], "kernel.elf": digest(inp / "kernel.elf")}},
        )
        signatures[v] = sig["semantic_sha256"]
        quiet = oracle["variants"][0]
        targets[v] = projection(quiet)
        inputs[v] = [r["transaction_bytes"] for r in quiet["transactions"]]
        app_states[v] = [
            (
                r["before"]["objects"],
                r["after"]["objects"],
                r["after"]["bindings"],
                {
                    k: r["receipt"][k]
                    for k in (
                        "status",
                        "transaction",
                        "failure",
                        "events",
                        "created",
                        "deleted",
                        "changed",
                        "cross_domain_calls",
                    )
                },
                [l for l in r["receipt"]["trace"] if l.startswith("txplane-suite4-result-v1;")],
            )
            for r in quiet["transactions"]
        ]
        if v == "before":
            verified_rows(out, out / "baseline/KIOSK", cfg, "KIOSK", v, "production", targets[v])
        diagnostics(out, cfg, "KIOSK", v, oracle, targets[v], get(out / "edges.json"), checked, tables)
    exact(inputs["before"], inputs["after"], "all encoded user transactions")
    exact(
        app_states["before"],
        app_states["after"],
        "all business states, ownership, events, failures and returned bytes",
    )
    exact(
        get(out / "inputs/before/build.json")["abi"], get(out / "inputs/after/build.json")["abi"], "guest ABI"
    )
    last = 0
    group = {}
    for b, case, v in cfg["schedule"]:
        dest = out / "blocks" / f"{b:02d}" / case / v
        record = get(dest / "process.json")
        if record["started_ns"] < last:
            raise ValueError("SDK block order")
        last = record["ended_ns"]
        rows, clocks = verified_rows(out, dest, cfg, case, v, "production", targets[v])
        for r, clk in zip(rows, clocks):
            d = direct(clk)
            e2e = r.get("encode_to_receipt_ns")
            if e2e is not None and not 0 < d["service_ns"] <= r["elapsed_ns"] <= e2e:
                raise ValueError("SDK service window")
            data = dict(
                block=b,
                version=v,
                case=case,
                step=r["name"],
                gas=r["receipt"]["gas"],
                status=r["receipt"]["status"],
                fee=(r["receipt"]["fee"] or {}).get("amount"),
                encode_to_receipt_ns=e2e,
                **d,
            )
            tables["blocks"].append(data)
            if r["name"] == "purchase-and-royalty":
                group[b, v] = data
    delta = []
    for b in range(cfg["blocks"]):
        a, z = (group[b, v] for v in ("before", "after"))
        delta.append((a["encode_to_receipt_ns"] / z["encode_to_receipt_ns"] - 1) * 100)
        tables["paired-blocks"].append(
            dict(
                block=b,
                tps_change_pct=delta[-1],
                **{
                    v + "_" + k: r[k]
                    for v, r in (("before", a), ("after", z))
                    for k in ("encode_to_receipt_ns", "service_ns", "vm_ns", "gas", "fee")
                },
            )
        )
    mid, lo, hi = interval(delta, np.random.default_rng(cfg["seed"]), stat=statistics.median)
    summary = dict(tps_change_pct=mid, ci95_low_pct=lo, ci95_high_pct=hi, pairs=len(delta))
    for v in ("before", "after"):
        rows = [group[b, v] for b in range(cfg["blocks"])]
        req = [
            r
            for r in tables["requests"]
            if r["version"] == v
            and r["step"] == "purchase-and-royalty"
            and r["operation"] in ("Context.Environment", "Context.Transaction")
        ]
        summary[v + "_context_calls"] = len(req)
        summary[v + "_context_self_ns"] = sum(r["kernel_ns"] + r["host_hcall_ns"] for r in req)
        for k in ("encode_to_receipt_ns", "service_ns", "vm_ns", "gas", "fee"):
            summary[v + "_" + k] = statistics.median(r[k] for r in rows)
        summary[v + "_tps"] = statistics.median(1e9 / r["encode_to_receipt_ns"] for r in rows)
    tables["comparison"] = [summary]
    pub.mkdir(parents=True, exist_ok=True)
    for n, rows in tables.items():
        save_csv(pub / (n + (".csv.gz" if n in ("functions", "requests", "host-calls") else ".csv")), rows)
    timings = {
        phase: sum(
            (r["ended_ns"] - r["started_ns"]) / 1e9
            for f in (out / phase).rglob("process.json")
            for r in [get(f)]
        )
        for phase in ("baseline", "diagnosis", "blocks")
    }
    timings["guest_build"] = sum(
        get(out / "inputs" / v / "build.json")["seconds"] for v in ("before", "after")
    )
    timings["review"] = time.monotonic() - started
    put(
        pub / "verification.json",
        dict(
            status="PASS",
            blocks=cfg["blocks"],
            comparison=summary,
            timing_seconds=timings,
            signature=signatures,
            wire_sha256=[hashlib.sha256(bytes(i)).hexdigest() for i in inputs["before"]],
            checks=[
                "all 8 invocation bytes identical; one deployed guest per arm",
                "KIOSK E09 oracle off/count/trace in each arm incl Gas and fees",
                "all account and contract objects, event payloads, returned bytes, failure and recovery matched",
                "same host for each role, same Kernel and ABI",
                "paired end-to-end and separate diagnostic clocks",
            ],
        ),
    )
