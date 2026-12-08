"""Matched domain paths and a guest-only SDK A/B, on their native panel protocols."""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from e06_business import ROOT, SEED, exact, get, put
from e06_edges import build_map, digest
from e06_panel import capture, panel
from e06_r07_profile import MODES
from e07_build import HOST_PROFILE_ARGS
from execution_protocol import execution_environment
from performance_host import check_snapshot, exclusive, snapshot, topology

D1, D2, COIN = "d1-separate-c8-b4", "d2-partial-c8-b4", "business-coin-pay-change"
ARMS = ((D1, "native"), (D2, "native"), (COIN, "before"), (COIN, "after"))
PAIRS = {"domain": ARMS[:2], "payment": ARMS[2:]}


def order(blocks):
    schedule = []
    for block in range(blocks):
        names = ("domain", "payment") if block % 2 == 0 else ("payment", "domain")
        for name in names:
            pair = PAIRS[name]
            if (block + (name == "payment")) % 2:
                pair = pair[::-1]
            schedule.extend([block, case, arm] for case, arm in pair)
    return schedule


def prepare(out, args):
    if args.blocks < 7 or args.cpu not in os.sched_getaffinity(0):
        raise ValueError("at least seven independent pairs and an available CPU are required")
    out.mkdir(parents=True, exist_ok=False)
    inputs = out / "inputs"
    inputs.mkdir()
    for name, path in (("kernel.elf", args.kernel), ("kernel.symbols", args.symbols)):
        shutil.copy2(path, inputs / name)
    kernel = inputs / "kernel.elf"
    edges = build_map(kernel, inputs / "kernel.symbols")
    put(out / "edges.json", edges)
    put(out / "user-edges.json", edges | {"record_user_calls": True})
    tools = out / "build"
    for role in MODES:
        src = args.sparse_host if role == "sparse" and args.sparse_host else args.hosts / role
        info = get(src / "build.json")
        exact(info["binary"], digest(src / "driver"), "reused driver")
        exact(info["profile"], list(HOST_PROFILE_ARGS), "host profile")
        if (
            "software-mmu-only" not in info["vm"]
            or ("e06-sparse" in info["vm"]) != (role == "sparse")
            or ("workload-measurement" in info["vm"]) != (role == "fine")
        ):
            raise ValueError(f"incorrect {role} driver features")
        dest = tools / "native" / role
        dest.mkdir(parents=True)
        for file in ("driver", "build.json"):
            shutil.copy2(src / file, dest / file)
    for arm in ("before", "after"):
        (tools / arm).symlink_to("native", target_is_directory=True)
    catalog = {}
    for case in (c for c in panel()["cases"]() if c["id"] in (D1, D2, COIN)):
        name = case["id"]
        bundle = (args.business if name == COIN else args.t6).resolve()
        source = get(bundle / "build.json")
        exact(digest(kernel), source["kernel_sha256"], "original panel Kernel")
        inp = inputs / name
        inp.mkdir()
        shutil.copy2(bundle / "handoff/manifest.json", inp / "manifest.json")
        arms = ["before", "after"] if name == COIN else ["native"]
        for arm in arms:
            dest = inp / arm
            dest.mkdir()
            for diag in (False, True):
                req, selected, cell = panel()["make_request"](
                    case, bundle, source, 0, "E06-domain-payment", diag
                )
                exact(digest(Path(req["bpa"])), req["bpa_sha256"], "original BPA")
                if not diag:
                    if name == COIN:
                        guest = args.coin_guests / arm
                        build = get(guest / "build.json")
                        exact(build["bpa"], digest(guest / "smoke.bpa"), "built payment BPA")
                        exact(
                            build["abi"],
                            digest(bundle / "handoff/members/business_coin/out/package.abi"),
                            "trusted Coin ABI",
                        )
                        shutil.copy2(guest / "build.json", dest / "build.json")
                        src = guest / "smoke.bpa"
                    else:
                        src = Path(req["bpa"])
                    shutil.copy2(src, dest / "guest.bpa")
                req.update(
                    kernel=str(kernel),
                    kernel_sha256=digest(kernel),
                    bpa=str(dest / "guest.bpa"),
                    bpa_sha256=digest(dest / "guest.bpa"),
                )
                put(dest / ("oracle.json" if diag else "request.json"), req)
            put(inp / "selected.json", selected)
        if name == D2:
            elf = bundle / "handoff/members/group/group_callee/out/group_callee.so"
            if elf.read_bytes() not in (inp / "native/guest.bpa").read_bytes():
                raise ValueError("group callee ELF not found in executed BPA")
            syms = subprocess.check_output(["nm", "-D", "--defined-only", elf], text=True).splitlines()
            (rva,) = [
                int(line.split()[0], 16)
                for line in syms
                if line.split()[-1] == "group_group_callee_performance"
            ]
            put(
                inp / "group-export.json",
                {"symbol": "group_group_callee_performance", "rva": rva, "elf_sha256": digest(elf)},
            )
        catalog[name] = {
            "batch": case["batch"],
            "arms": arms,
            "protocol": "--workload-sequence" if name == COIN else "--t6-sequence",
            "entry": cell["function"],
            "source_bundle": str(bundle),
            "source_commit": source["source_commit"],
            "files": {str(f.relative_to(inp)): digest(f) for f in sorted(inp.rglob("*")) if f.is_file()},
        }
    ga, gb = [get(inputs / COIN / v / "build.json") for v in ("before", "after")]
    for key in ("contract", "lock", "abi"):
        exact(ga[key], gb[key], "shared payment " + key)
    if ga["bpa"] == gb["bpa"]:
        raise ValueError("identical SDK payment executables")
    put(
        out / "plan.json",
        {
            "schema": "txplane.e06.domain-payment.v1",
            "base": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "created_ns": time.time_ns(),
            "cases": catalog,
            "host": os.uname().nodename,
            "cpu": args.cpu,
            "topology": topology(args.cpu),
            "backend": "software-mmu",
            "pgo": "off",
            "drivers": {m: digest(tools / "native" / m / "driver") for m in MODES},
            "kernel": digest(kernel),
            "symbols": digest(inputs / "kernel.symbols"),
            "edges": digest(out / "edges.json"),
            "user_edges": digest(out / "user-edges.json"),
            "blocks": args.blocks,
            "seed": SEED,
            "warm_invocations": list(range(4, 9)),
            "schedule": order(args.blocks),
            "resamples": 12000,
            "domain": "D2 vs D1, five-transaction service throughput, distinct native domain semantics",
            "payment": "new vs old guest SDK, five-transaction whole-payment throughput; retain positive paired 95% lower bound as evidence for this case",
        },
    )


def original_payment_input(out):
    inputs = out / "inputs" / COIN
    request = get(inputs / "before/oracle.json")
    original = "artifacts/business_coin.bpa"
    identity = get(inputs / "manifest.json")["files"][original]
    recorded = Path(request["kernel"]).parent.parent / "reference/guest.bpa"
    request.update(bpa=str(recorded), bpa_sha256=identity["sha256"])
    selected = get(inputs / "selected.json")
    return original, selected, request


def capture_original_payment(out, cfg):
    name, _, request = original_payment_input(out)
    dest = out / "reference"
    dest.mkdir()
    source = Path(cfg["cases"][COIN]["source_bundle"]) / "handoff" / name
    shutil.copy2(source, dest / "guest.bpa")
    exact(digest(dest / "guest.bpa"), request["bpa_sha256"], "original panel payment BPA")
    capture(out, cfg, COIN, "before", "oracle", dest / "oracle", request=request)


def recovery(out, cfg, bundle, host):
    """Existing Coin negative/recovery sequence, with the panel's exact Kernel."""
    if not bundle or not host:
        raise ValueError("recovery needs --recovery-bundle and --oracle-host")
    bundle, host = bundle.resolve(), host.resolve()
    dest = out / "recovery"
    dest.mkdir()
    source = get(bundle / "manifest.json")
    driver = host / "driver"
    exact(digest(driver), get(host / "build.json")["binary"], "recovery driver")
    exact(digest(bundle / "smoke.bpa"), source["artifacts"]["smoke.bpa"], "original recovery BPA")
    for path, name in (
        (bundle / "smoke.bpa", "smoke.bpa"),
        (driver, "driver"),
        (ROOT / "experiments/e09-application/expected/coin-split-merge-v1.json", "spec.json"),
        (ROOT / "experiments/e01-functional/expected/w-smoke-v1.json", "prices.json"),
    ):
        shutil.copy2(path, dest / name)
    kernel = out / "inputs/kernel.elf"
    exact(digest(kernel), cfg["kernel"], "recovery Kernel")
    argv = list(
        map(
            str,
            [
                "taskset",
                "-c",
                cfg["cpu"],
                dest / "driver",
                kernel,
                dest / "smoke.bpa",
                dest / "spec.json",
                dest / "raw.json",
            ],
        )
    )
    env = execution_environment()
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    env.update(TXPLANE_SEED=str(cfg["seed"]), TXPLANE_ITERATION="0", TXPLANE_REPORT_MEMORY_BACKEND="0")
    before = snapshot(cfg["cpu"])
    check_snapshot(cfg["topology"], before)
    start = time.time_ns()
    with (dest / "stdout").open("w") as stdout, (dest / "stderr").open("w") as stderr:
        result = subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr, check=False)
    end = time.time_ns()
    after = snapshot(cfg["cpu"])
    check_snapshot(cfg["topology"], after)
    put(
        dest / "process.json",
        {
            "argv": argv,
            "exit": result.returncode,
            "started_ns": start,
            "ended_ns": end,
            "before": before,
            "after": after,
            "source": str(bundle),
            "driver_source": str(host),
            "original_bpa": source["artifacts"]["smoke.bpa"],
            "files": {n: digest(dest / n) for n in ("driver", "smoke.bpa", "spec.json", "prices.json")},
        },
    )
    result.check_returncode()
    capture_original_payment(out, cfg)


def execute(out, args):
    if args.action == "guests":
        from e06_payment_guest import build

        if not (args.business and args.cache and args.sdk_base):
            raise ValueError("guests needs --business, --cache and --sdk-base")
        return build(out, args.business.resolve(), args.cache.resolve(), args.sdk_base)
    if args.action == "plan":
        if any(
            getattr(args, k) is None
            for k in ("kernel", "symbols", "t6", "business", "hosts", "coin_guests", "cpu")
        ):
            raise ValueError(
                "plan requires --kernel, --symbols, --t6, --business, --hosts, --coin-guests and --cpu"
            )
        return prepare(out, args)
    cfg = get(out / "plan.json")
    if args.action == "review":
        from e06_domain_payment_review import review

        return review(out, cfg, args.publication.resolve())
    if args.action == "show":
        case = args.case
        if case not in cfg["cases"] or not 0 <= args.block < cfg["blocks"] or not 0 <= args.ordinal <= 8:
            raise ValueError("choose a recorded case, block and ordinal")
        arm = (args.version or "after") if case == COIN else "native"
        from e06_domain_payment_review import show

        return show(out, cfg, case, arm, args.block, args.ordinal)
    with exclusive():
        if args.action == "baseline":
            for case, arm in ARMS:
                capture(out, cfg, case, arm, "production", out / "baseline" / case / arm)
        elif args.action == "diagnose":
            for case, arm in ARMS:
                for mode in ("sparse", "fine", "oracle", "user"):
                    capture(out, cfg, case, arm, mode, out / "diagnosis" / case / arm / mode)
        elif args.action == "compare":
            for b, case, arm in cfg["schedule"]:
                capture(out, cfg, case, arm, "production", out / "blocks" / f"{b:02d}" / case / arm)
        elif args.action == "recovery":
            recovery(out, cfg, args.recovery_bundle, args.oracle_host)
        else:
            raise ValueError(
                "domain-payment supports guests, plan, baseline, diagnose, compare, recovery, review and show"
            )
