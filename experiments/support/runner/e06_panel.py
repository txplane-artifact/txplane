"""E06 sampling of the actual eight-invocation quick-perf market and shape cases."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from functools import lru_cache

from e06_accounting import account
from e06_business import ROOT, SEED, exact, get, put
from e06_business_review import frame_intervals, function_table, ordered_host_calls, save_csv
from e06_calibration import interval
from e06_edges import build_map, digest
from e06_phase_replay import direct, explain
from e06_r07_profile import MODES, canonical, for_mode, host_build
from execution_protocol import execution_environment
from performance_host import check_snapshot, exclusive, snapshot, topology
from performance.quick_perf_driver import check_unobserved_sequence
from workload_protocol import validate_sequence

CASES = ("market-swap-series-8", "imported-4-sequential-read", "imported-4-same-store")
PROTO = "--workload-sequence"


@lru_cache(maxsize=1)
def panel():
    return runpy.run_path(str(ROOT / "scripts/quick-perf.py"))


def plan(out, args):
    if args.blocks < 7 or args.cpu not in os.sched_getaffinity(0):
        raise ValueError("need seven or more independent blocks and an available CPU")
    cfgs = {}
    inputs = out / "inputs"
    inputs.mkdir(parents=True, exist_ok=False)
    symbols = inputs / "kernel.symbols"
    shutil.copy2(args.symbols, symbols)
    kernel = inputs / "kernel.elf"
    shutil.copy2(args.kernel, kernel)
    put(out / "edges.json", build_map(kernel, symbols))
    cases = [c for c in panel()["cases"]() if c["id"] in CASES]
    for case in cases:
        bundle = (args.application if case["batch"] == "application" else args.shape).resolve()
        name = case["id"]
        dest = inputs / name
        dest.mkdir()
        build = get(bundle / "build.json")
        manifest = get(bundle / "handoff/manifest.json")
        put(dest / "manifest.json", manifest)
        for diagnostic in (False, True):
            req, selected, cell = panel()["make_request"](case, bundle, build, 0, "E06-panel", diagnostic)
            src = Path(req["bpa"])
            exact(digest(src), req["bpa_sha256"], "panel BPA")
            if not diagnostic:
                shutil.copy2(src, dest / "guest.bpa")
            req.update(kernel=str(kernel), kernel_sha256=digest(kernel), bpa=str(dest / "guest.bpa"))
            put(dest / ("oracle.json" if diagnostic else "request.json"), req)
        put(dest / "selected.json", selected)
        files = {f.name: digest(f) for f in dest.iterdir()}
        cfgs[name] = dict(
            batch=case["batch"],
            files=files,
            source_bundle=str(bundle),
            source_commit=build["source_commit"],
            entry=cell["function"],
            args=cell.get("args"),
            genesis=req["genesis"],
        )
    schedule = []
    for block in range(args.blocks):
        for i in range(len(CASES)):
            index = (block + i) % len(CASES)
            versions = ["before", "after"] if (block + index) % 2 == 0 else ["after", "before"]
            schedule.extend([block, CASES[index], version] for version in versions)
    put(
        out / "plan.json",
        dict(
            schema="txplane.e06.panel.v1",
            created_ns=time.time_ns(),
            cases=cfgs,
            base=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            cpu=args.cpu,
            topology=topology(args.cpu),
            host=os.uname().nodename,
            blocks=args.blocks,
            seed=SEED,
            warm_invocations=list(range(4, 9)),
            statistic="panel warm five / elapsed window; paired block median; 12000 bootstrap",
            backend="software-mmu",
            pgo="off",
            schedule=schedule,
            kernel=digest(kernel),
            symbols=digest(symbols),
            edges=digest(out / "edges.json"),
        ),
    )


def frozen(out, plan, case):
    inp = out / "inputs" / case
    for name, sha in plan["cases"][case]["files"].items():
        exact(digest(inp / name), sha, name)
    for path, key in (
        ("inputs/kernel.elf", "kernel"),
        ("inputs/kernel.symbols", "symbols"),
        ("edges.json", "edges"),
    ):
        exact(digest(out / path), plan[key], path)
    return inp


def case_protocol(plan, case):
    return plan["cases"][case].get("protocol", PROTO)


def case_request(inputs, config, version, mode):
    directory = inputs / version if "arms" in config else inputs
    return get(directory / ("oracle.json" if mode == "oracle" else "request.json"))


def driver_role(mode):
    return {"oracle": "fine", "user": "sparse"}.get(mode, mode)


def capture(out, plan, case, version, mode, dest, *, request=None):
    dest.mkdir(parents=True, exist_ok=False)
    inp = frozen(out, plan, case)
    proto = case_protocol(plan, case)
    req = request or case_request(inp, plan["cases"][case], version, mode)
    driver_mode = driver_role(mode)
    build = out / "build" / version / driver_mode
    driver = build / "driver"
    exact(digest(driver), get(build / "build.json")["binary"], "executable")
    env = execution_environment()
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    if mode != "oracle":
        req = for_mode(req, proto, driver_mode)
        env["TXPLANE_E06_CLOCKS"] = str(dest / "clocks.json")
    if driver_mode == "sparse":
        edge_file = out / ("user-edges.json" if mode == "user" else "edges.json")
        if mode == "user":
            exact(digest(edge_file), plan["user_edges"], "user-edge map")
        env.update(
            TXPLANE_E06_MAP=str(edge_file), TXPLANE_E06_GROUP="all", TXPLANE_E06_HOST_SPANS="1"
        )
    if mode == "fine":
        env.update(
            TXPLANE_E06_FINE=str(dest / "fine.jsonl"), TXPLANE_E06_SYMBOLS=str(out / "inputs/kernel.symbols")
        )
    put(dest / "request.json", req)
    cpu = plan["cpu"]
    argv = list(map(str, ["taskset", "-c", cpu, driver, proto, dest / "request.json", dest / "raw.json"]))
    start_cpu = snapshot(cpu)
    check_snapshot(plan["topology"], start_cpu)
    start = time.time_ns()
    with (dest / "stdout").open("w") as stdout, (dest / "stderr").open("w") as stderr:
        p = subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr)
    end = time.time_ns()
    end_cpu = snapshot(cpu)
    put(
        dest / "process.json",
        dict(
            argv=argv,
            binary=digest(driver),
            mode=mode,
            version=version,
            before=start_cpu,
            after=end_cpu,
            started_ns=start,
            ended_ns=end,
            exit=p.returncode,
        ),
    )
    check_snapshot(plan["topology"], end_cpu)
    if p.returncode or (
        mode == "production" and any((dest / n).stat().st_size for n in ("stdout", "stderr"))
    ):
        raise ValueError(f"failed or noisy panel process: {dest}")


def execute(args):
    out = args.output.resolve()
    if args.suite == "domain-payment" or (
        args.action not in ("plan", "guests")
        and get(out / "plan.json")["schema"] == "txplane.e06.domain-payment.v1"
    ):
        from e06_domain_payment import execute as domain_payment

        return domain_payment(out, args)
    if args.action == "guests":
        raise ValueError("panel guests requires --suite domain-payment")
    if args.action in ("build", "diagnose", "recovery") and args.version is None:
        raise ValueError(args.action + " requires --version before or after for market-shape")
    if args.action == "plan":
        if any(getattr(args, k) is None for k in ("kernel", "symbols", "application", "shape", "cpu")):
            raise ValueError("panel plan requires --kernel, --symbols, --application, --shape and --cpu")
        return plan(out, args)
    if args.action == "review":
        return review(out, args.publication.resolve())
    cfg = get(out / "plan.json")
    if args.action == "show":
        if args.case not in CASES or not 0 <= args.ordinal <= 8 or not 0 <= args.block < cfg["blocks"]:
            raise ValueError("panel show requires --case, an ordinal in 0..8 and a recorded block")
        version = args.version or "after"
        case, i = args.case, args.ordinal
        raw, prod = inspect_process(
            out, cfg, case, version, "production", out / "blocks" / f"{args.block:02d}" / case / version
        )
        directory = out / "diagnosis" / version / case
        sparse_raw, sparse = inspect_process(out, cfg, case, version, "sparse", directory / "sparse")
        exact(
            canonical(raw, PROTO), canonical(sparse_raw, PROTO), "displayed production and diagnostic replay"
        )
        trace = explain(sparse[i], get(out / "edges.json"), function_calls=True)
        print(
            json.dumps(
                dict(
                    case=case,
                    ordinal=i,
                    block=args.block,
                    version=version,
                    production=direct(prod[i]),
                    sparse_vm_ns=trace["vm_ns"],
                    sparse_partition_ns=trace["buckets_ns"],
                    sparse_functions=function_table({}, trace["function_calls"], "kernel-rv32"),
                ),
                indent=2,
            )
        )
        return
    with exclusive():
        if args.action == "build":
            for mode in MODES:
                host_build(out / "build" / args.version / mode, "ordinary", mode)
        elif args.action == "baseline":
            for case in CASES:
                capture(out, cfg, case, "before", "production", out / "baseline" / case)
        elif args.action == "diagnose":
            for case in CASES:
                for mode in ("sparse", "fine", "oracle"):
                    capture(
                        out, cfg, case, args.version, mode, out / "diagnosis" / args.version / case / mode
                    )
        elif args.action == "compare":
            for block, case, version in cfg["schedule"]:
                capture(
                    out, cfg, case, version, "production", out / "blocks" / f"{block:02d}" / case / version
                )
        elif args.action == "recovery":
            for cell, selected, request in recovery_requests(out, cfg):
                capture(
                    out,
                    cfg,
                    CASES[0],
                    args.version,
                    "oracle",
                    out / "recovery" / args.version / cell["id"],
                    request=request,
                )


def recovery_requests(out, cfg):
    from application_market import cells
    from t6_experiment import sequence_request

    case = CASES[0]
    inp = frozen(out, cfg, case)
    bundle = Path(cfg["cases"][case]["source_bundle"])
    exact(get(bundle / "handoff/manifest.json"), get(inp / "manifest.json"), "market source manifest")
    for cell in cells():
        if cell["id"] not in ("market-swap-rollback", "market-swap-invalid"):
            continue
        selected = get(inp / "selected.json") | {"cells": [cell]}
        identity = dict(cell_id=cell["id"], diagnostic=True, seed=0, repetition=0)
        req = sequence_request(
            bundle, get(bundle / "build.json"), selected, identity, "E06-recovery", cell["id"], 1
        )
        ref = get(inp / "oracle.json")
        exact(req["bpa_sha256"], ref["bpa_sha256"], "recovery guest")
        req.update(kernel=ref["kernel"], kernel_sha256=ref["kernel_sha256"], bpa=ref["bpa"])
        req["execution"]["configuration"] = ref["execution"]["configuration"]
        yield cell, selected, req


def inspect_process(out, cfg, case, version, mode, dest, *, recovery=None):
    inp = frozen(out, cfg, case)
    proto = case_protocol(cfg, case)
    frozen_req = recovery[2] if recovery else case_request(inp, cfg["cases"][case], version, mode)
    # A restored archive keeps the original invocation, including its absolute
    # paths. Verify that invocation against the frozen request, and hash the
    # actual files in the copy being reviewed.
    recorded_root = Path(frozen_req["kernel"]).parent.parent
    original_dest = recorded_root / dest.relative_to(out)
    record = get(dest / "process.json")
    build = out / "build" / version / driver_role(mode)
    exe = digest(build / "driver")
    exact(exe, get(build / "build.json")["binary"], "panel build")
    exact(
        (record["mode"], record["version"], record["exit"], record["binary"]),
        (mode, version, 0, exe),
        "panel process",
    )
    exact(
        record["argv"],
        list(
            map(
                str,
                [
                    "taskset",
                    "-c",
                    cfg["cpu"],
                    recorded_root / build.relative_to(out) / "driver",
                    proto,
                    original_dest / "request.json",
                    original_dest / "raw.json",
                ],
            )
        ),
        "panel driver/affinity",
    )
    for mark in ("before", "after"):
        check_snapshot(cfg["topology"], record[mark])
    req = get(dest / "request.json")
    exact(
        req,
        frozen_req if mode == "oracle" else for_mode(frozen_req, proto, driver_role(mode)),
        "frozen request",
    )
    raw = get(dest / "raw.json")
    selected = recovery[1] if recovery else get(inp / "selected.json")
    cell = selected["cells"][0]
    if proto == "--t6-sequence":
        from measurement import validate_sequence as validate_t6

        validate_t6(
            raw, roles=["deploy"] + ["measure"] * 8, driver_sha256=exe, entry_id=req["entry_id"], request=req
        )
        panel()["verify_t6"](cell, raw, selected["expected"], observed=mode in ("fine", "oracle"))
    else:
        validate_sequence(raw, req, exe)
        if cfg["cases"][case]["batch"] == "business":
            from business_workloads import verify

            verify(cell, raw, get(inp / "manifest.json"))
    if mode == "production":
        if any((dest / n).stat().st_size for n in ("stdout", "stderr")):
            raise ValueError("production driver emitted output")
        check_unobserved_sequence(raw)
    if mode == "oracle":
        if proto != "--t6-sequence":
            panel()["verify_diagnostic"](cfg["cases"][case], selected, cell, raw, get(inp / "manifest.json"))
        return raw, []
    clocks = get(dest / "clocks.json")
    exact(
        [r["tx"] for r in clocks],
        [r["receipt"]["transaction_id"] for r in raw["transactions"]],
        "run_next sequence",
    )
    for r in clocks:
        exact("sparse" in r, driver_role(mode) == "sparse", "clock feature")
    return raw, clocks


def receipt_projection(raw):
    # Financial outcomes shared by observed and unobserved sequences. Only
    # the functional observer publishes the per-step object byte snapshots.
    fields = (
        "raw_status",
        "returned_hex",
        "gas_consumed",
        "changed_objects",
        "created_objects",
        "deleted_objects",
        "events",
        "failure",
        "native_instructions",
        "transaction_id",
    )
    rows = [
        (
            r["role"],
            r.get("payload_hex"),
            r.get("imports"),
            r.get("fee_settlement"),
            {key: r["receipt"][key] for key in fields},
        )
        for r in raw["transactions"]
    ]
    return [raw["objects_before"], raw["objects_after"], raw.get("gas_before"), raw.get("gas_after"), rows]


def scan_counts(raw, receipt, manifest):
    from sensitive_evidence import decode, member_view

    evidence = receipt["workload_observation"]["user_execution"]
    view, base = member_view(evidence, raw, "state")
    region = manifest["shape_ranges"]["object_scan"]
    start = base + region["rva"]
    words = manifest["shape_ranges"]["object_scan_words"]
    counts = defaultdict(lambda: [0, 0])
    for v, pc, addr, width, store, value, physical in decode(evidence):
        if v != view or not start <= pc < start + region["size"]:
            continue
        insn = words[(pc - start) // 4]
        if insn & 127 in (3, 35) and (insn >> 15) & 31 == 2:
            continue
        counts[addr // 4096][int(store)] += 1
    return counts


def review(out, pub):
    import numpy as np

    start = time.monotonic()
    cfg = get(out / "plan.json")
    exact(set(cfg["cases"]), set(CASES), "panel cases")
    checked = runpy.run_path(str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))["checked"]
    catalog = get(out / "edges.json")
    tables = defaultdict(list)
    refs, signatures = {}, {}
    for version in ("before", "after"):
        for item in recovery_requests(out, cfg):
            cell, _, _ = item
            raw, _ = inspect_process(
                out, cfg, CASES[0], version, "oracle", out / "recovery" / version / cell["id"], recovery=item
            )
            for i, r in enumerate(raw["transactions"]):
                tables["recovery"].append(
                    dict(
                        case=cell["id"],
                        version=version,
                        ordinal=i,
                        role=r["role"],
                        status=r["receipt"]["raw_status"],
                        gas=r["receipt"]["gas_consumed"],
                        changed=r["receipt"]["changed_objects"],
                        events=len(r["receipt"]["events"]),
                    )
                )
        for case in CASES:
            base = out / "diagnosis" / version / case
            observer, _ = inspect_process(out, cfg, case, version, "oracle", base / "oracle")
            obs = receipt_projection(observer)
            signatures[case + "/" + version] = hashlib.sha256(
                json.dumps(obs, sort_keys=True).encode()
            ).hexdigest()
            sparse_raw, sparse = inspect_process(out, cfg, case, version, "sparse", base / "sparse")
            dense_raw, _ = inspect_process(out, cfg, case, version, "fine", base / "fine")
            ref = canonical(sparse_raw, PROTO)
            exact(canonical(dense_raw, PROTO), ref, "sparse and fine panel receipts")
            exact(receipt_projection(sparse_raw), obs, "panel oracle receipts and end states")
            if version == "before":
                pilot, _ = inspect_process(out, cfg, case, version, "production", out / "baseline" / case)
                exact(canonical(pilot, PROTO), ref, "production pilot equality")
                refs[case] = ref
            else:
                exact(refs[case], ref, "cross version full panel receipts, Gas and state")
            header, *dense = [json.loads(s) for s in (base / "fine/fine.jsonl").read_text().splitlines()]
            exact(
                (header["detail"], header["symbols_sha256"], header["driver_sha256"]),
                ("symbols", cfg["symbols"], get(out / "build" / version / "fine/build.json")["binary"]),
                "panel fine identity",
            )
            exact([r["id"] for r in dense], [r["tx"] for r in sparse], "panel PC coverage")
            for i, (r, pc, row) in enumerate(zip(sparse, dense, observer["transactions"])):
                common = dict(case=case, version=version, ordinal=i, tx=r["tx"])
                _, history, _ = checked(header, pc)
                exact(
                    (pc["gas"], pc["instructions"]),
                    (row["receipt"]["gas_consumed"], row["receipt"]["native_instructions"]),
                    "PC work",
                )
                trace = explain(r, catalog, function_calls=True)
                led = account(trace, pc)
                exact(
                    [f["target"] for f in trace["frames"]],
                    [w["frame"] for w in pc["vm"]["windows"] if w["kind"] == "guest.execute"],
                    "panel frame sequence",
                )
                frames, gap = frame_intervals(r["sparse"]["events"], history, trace["vm_ns"])
                tables["frames"].extend(common | f for f in frames)
                host = ordered_host_calls(r["sparse"]["host_calls"], trace["leaves"])
                tables["functions"].extend(function_table(common, trace["function_calls"], "kernel-rv32"))
                tables["functions"].extend(function_table(common, host, "host-rust"))
                for req in led["requests"]:
                    tables["requests"].append(
                        common
                        | {k: req[k] for k in ("index", "frame", "function", "operation", "kcall")}
                        | dict(
                            kernel_ns=sum(req["phases_ns"].values()),
                            host_hcall_ns=sum(req["hcalls_ns"].values()),
                        )
                    )
                seg = [s for s in host if s["function"] == "GuestMemory segment read"]
                vm = direct(r)["vm_ns"]
                tables["stages"].append(
                    common
                    | dict(
                        role=row["role"],
                        gas=pc["gas"],
                        kernel_ns=trace["buckets_ns"].get("kernel"),
                        guest_ns=trace["buckets_ns"].get("guest"),
                        host_gate_ns=trace["buckets_ns"].get("host"),
                        sparse_loop_ns=trace["vm_ns"] if vm else None,
                        vm_outside_loop_ns=vm - trace["vm_ns"] if vm else None,
                        kernel_unclassified_ns=led["residual_ns"] if vm else None,
                        outside_frames_ns=gap if vm else None,
                        segments=len(seg),
                        backing_lookups=sum(s["operations"] for s in seg),
                        segment_self_ns=sum(s["exclusive_ns"] for s in seg),
                    )
                )
                if i:
                    if case.startswith("imported-"):
                        manifest = get(out / "inputs" / case / "manifest.json")
                        pages = scan_counts(observer, row["receipt"], manifest)
                        for page, (reads, writes) in sorted(pages.items()):
                            tables["object-access"].append(
                                common
                                | dict(
                                    page_va=page * 4096,
                                    reads=reads,
                                    stores=writes,
                                    post_version=row["objects_after"][0]["version"],
                                )
                            )
                    for before, after in zip(row["objects_before"], row["objects_after"]):
                        exact(before["id"], after["id"], "panel object identity")
                        tables["objects"].append(
                            common
                            | dict(
                                object=before["id"],
                                before_version=before["version"],
                                after_version=after["version"],
                                bytes_equal=before["data_sha256"] == after["data_sha256"],
                                published=after["id"] in row["receipt"]["changed_objects"],
                                owner=after["owner"],
                                gas=pc["gas"],
                                fee=row["fee_settlement"]["fee_amount"] if row["fee_settlement"] else None,
                            )
                        )
    warm, last = {}, 0
    for block, case, version in cfg["schedule"]:
        dest = out / "blocks" / f"{block:02d}" / case / version
        record = get(dest / "process.json")
        if record["started_ns"] < last:
            raise ValueError("panel process order")
        last = record["ended_ns"]
        raw, clocks = inspect_process(out, cfg, case, version, "production", dest)
        exact(canonical(raw, PROTO), refs[case], "timed block semantics")
        stat = panel()["sequence_statistics"](raw)
        selected = cfg["warm_invocations"]
        means = {k: statistics.mean(direct(clocks[i])[k] for i in selected) for k in ("service_ns", "vm_ns")}
        warm[block, case, version] = dict(
            tps=stat["warm_tps"], warm_ms=stat["warm_ms"], window_ms=stat["warm_window_ms"], **means
        )
        for i, (clock, row) in enumerate(zip(clocks, raw["transactions"])):
            tables["blocks"].append(
                dict(
                    case=case,
                    block=block,
                    version=version,
                    ordinal=i,
                    role=row["role"],
                    **direct(clock),
                    measured_window=i in selected,
                    panel_start_ns=row["service_start_ns"],
                    panel_end_ns=row["service_end_ns"],
                    gas=row["receipt"]["gas_consumed"],
                )
            )
    rng = np.random.default_rng(cfg["seed"])
    for case in CASES:
        pct = []
        for b in range(cfg["blocks"]):
            a, z = (warm[b, case, v] for v in ("before", "after"))
            pct.append((z["tps"] / a["tps"] - 1) * 100)
            tables["paired-blocks"].append(
                dict(
                    case=case,
                    block=b,
                    tps_change_pct=pct[-1],
                    **{v + "_" + k: x[k] for v, x in (("before", a), ("after", z)) for k in x},
                )
            )
        mid, lo, hi = interval(pct, rng, stat=statistics.median)
        tables["comparison"].append(
            dict(
                case=case,
                pairs=len(pct),
                tps_change_pct=mid,
                ci95_low_pct=lo,
                ci95_high_pct=hi,
                **{
                    v + "_" + k: statistics.median(warm[b, case, v][k] for b in range(cfg["blocks"]))
                    for v in ("before", "after")
                    for k in a
                },
            )
        )
    pub.mkdir(parents=True, exist_ok=True)
    for k, rows in tables.items():
        save_csv(pub / (k + (".csv.gz" if k in ("functions", "requests") else ".csv")), rows)
    seconds = {
        phase: sum(
            (r["ended_ns"] - r["started_ns"]) / 1e9
            for f in (out / phase).rglob("process.json")
            for r in [get(f)]
        )
        for phase in ("baseline", "diagnosis", "blocks", "recovery")
    }
    seconds["build"] = sum(
        get(out / "build" / version / mode / "compile.command.json")["seconds"]
        for version in ("before", "after")
        for mode in MODES
    )
    seconds["review"] = time.monotonic() - start
    put(
        pub / "verification.json",
        dict(
            status="PASS",
            blocks=cfg["blocks"],
            timing_seconds=seconds,
            functional_signatures=signatures,
            production_receipts=len(tables["blocks"]),
            checks=[
                "panel sequence oracle, access order and values, writes and versions",
                "full receipts between versions and profiles",
                "market business and native fees",
                "nested frames, sparse and per-PC identity",
                "paired independent warm windows",
            ],
        ),
    )
