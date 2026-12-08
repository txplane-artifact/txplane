"""Offline oracle, interval accounting and paired statistics for E06 business replays."""

import csv
import gzip
import hashlib
import io
import json
import runpy
import statistics
import time
from bisect import bisect_right
from collections import Counter, defaultdict

from e06_accounting import account
from e06_business import ROOT, SELECT, ROLES, exact, get, put
from e06_calibration import interval
from e06_edges import digest, loads
from e06_phase_replay import direct, explain
from e09_scenarios import verify_scenario
from performance_host import check_snapshot


def save_csv(path, rows):
    fields = list(dict.fromkeys(k for row in rows for k in row))
    text = io.StringIO()
    writer = csv.DictWriter(text, fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    data = text.getvalue().encode()
    path.write_bytes(gzip.compress(data, mtime=0) if path.suffix == ".gz" else data)


def ordered_host_calls(calls, leaves):
    """Deduct only direct children inside this Rust call, even for repeated names."""
    starts = [leaf["start_ns"] for leaf in leaves]
    stack = []
    ordered = sorted(calls, key=lambda s: (s["start_ns"], -s["end_ns"]))
    for call in ordered:
        start, end = call["start_ns"], call["end_ns"]
        while stack and start >= stack[-1]["end_ns"]:
            stack.pop()
        if end < start or (stack and end > stack[-1]["end_ns"]):
            raise ValueError("crossing Host intervals")
        duration = end - start
        call.update(inclusive_ns=duration, exclusive_ns=duration)
        if stack:
            stack[-1]["exclusive_ns"] -= duration
            call["parent_function"] = stack[-1]["function"]
        i = bisect_right(starts, start) - 1
        if i >= 0 and start < leaves[i]["end_ns"]:
            call.update(frame=leaves[i]["frame"], request=leaves[i]["request"], owner=leaves[i]["phase"])
        stack.append(call)
    if any(call["exclusive_ns"] < 0 for call in ordered):
        raise ValueError("overlapping Host children")
    return ordered


def frame_intervals(events, history, total):
    """Installed USER frame until parent resumption or terminal unwind; startup is separate."""
    result, stack = [], []
    pending = None
    seen = set()

    def finish(now, reason):
        row = stack.pop()
        row.update(end_ns=now, inclusive_ns=now - row["start_ns"], closed_by=reason)
        row["exclusive_ns"] = row["inclusive_ns"] - row.pop("children_ns")
        if row["exclusive_ns"] < 0:
            raise ValueError("frame children overlap")
        if stack:
            stack[-1]["children_ns"] += row["inclusive_ns"]

    for now, kind, a, b, c, d in events:
        if kind == 5:
            pending = a
        elif kind == 3 and a and pending is not None:
            frame, pending = pending, None
            if frame == 0xFFFFFFFF:
                raise ValueError("missing live frame ID")
            if stack and stack[-1]["frame"] == frame:
                continue
            if frame in seen:
                if frame not in [s["frame"] for s in stack]:
                    raise ValueError("resumed retired frame")
                while stack[-1]["frame"] != frame:
                    finish(now, "parent-resume")
            else:
                parent = stack[-1]["frame"] if stack else None
                desc = history.get(frame, {})
                if desc:
                    exact(desc["parent"], parent, "installed versus published parent")
                row = dict(
                    frame=frame,
                    parent=parent,
                    module=desc.get("module"),
                    function=desc.get("function"),
                    start_ns=now,
                    children_ns=0,
                    calls=1,
                )
                seen.add(frame)
                stack.append(row)
                result.append(row)
        elif kind == 1:
            while stack:
                finish(now, "loop-end")
    gap = total - sum(r["exclusive_ns"] for r in result)
    if stack or gap < 0:
        raise ValueError("invalid frame clock partition")
    return result, gap


def process(out, side, plan, case, version, role):
    record = get(side / "process.json")
    build = out / "build" / version / role
    exact(record["binary"], get(build / "build.json")["binary"], "recorded driver")
    exact(record["argv"][:3], ["taskset", "-c", str(plan["cpu"])], "CPU")
    exact((record["role"], record["version"], record["exit"]), (role, version, 0), "process")
    for when in ("before", "after"):
        check_snapshot(plan["topology"], record[when])
    if role == "production" and any((side / f).stat().st_size for f in ("stdout", "stderr")):
        raise ValueError("production emitted output")
    raw = get(side / "ledger.json")
    cfg = raw["configuration"]
    exact(
        (
            cfg["memory_backend"],
            cfg["formal_loop"],
            cfg["progress_logging"],
            cfg["backend_only"],
            cfg["diagnostics_compiled"],
        ),
        ("software-mmu", "reference-with-step-quiet", False, True, role == "oracle"),
        "runner configuration",
    )
    exact((raw["case_id"], raw["seed"], raw["iteration"]), ("E09-" + case, plan["seed"], 0), "sequence")
    return raw


def projection(variant):
    def receipt(rc):
        traces = []
        for line in rc["trace"]:
            if line.startswith(("txplane-workload-observation-v1;", "txplane-loaded-artifacts-v1;")):
                continue
            if line.startswith("txplane-suite4-cache-v1;"):
                # These two wall clocks measure this particular execution.
                line = ";".join(v for v in line.split(";") if not v.startswith(("parse_ns=", "prelink_ns=")))
            traces.append(line)
        return rc | {"trace": traces}

    deploy = variant["deployment"]
    rows = [deploy | {"receipt": receipt(deploy["receipt"])}, variant["initial"], variant["final"]]
    for row in variant["transactions"]:
        rows.append(
            {k: row[k] for k in ("name", "before", "after", "transaction_bytes", "clock") if k in row}
            | {"receipt": receipt(row["receipt"])}
        )
    return rows


def verified_rows(out, side, plan, case, version, role, expected):
    raw = process(out, side, plan, case, version, role)
    (variant,) = raw["variants"]
    exact(
        (variant["probe"], variant["observer_attached"], variant["controller_attached"]),
        ("off", False, False),
        role,
    )
    exact(projection(variant), expected, f"{case} {version} {role} receipt, wire and ledger")
    clocks = get(side / "clocks.json")
    rows = [dict(name="deployment", **variant["deployment"])] + variant["transactions"]
    exact([c["tx"] for c in clocks], [r["receipt"]["transaction"] for r in rows], "clock sequence")
    for clock in clocks:
        exact("sparse" in clock, role == "sparse", "clock features")
        direct(clock)
    return rows, clocks


def function_table(meta, calls, layer):
    groups = defaultdict(Counter)
    for c in calls:
        site = f"0x{c['from_pc']:08x} → 0x{c['to_pc']:08x}" if "from_pc" in c else f"{c['file']}:{c['line']}"
        key = (c.get("frame"), c["function"], site, c.get("closed_by", "Rust return"))
        v = groups[key]
        v.update(calls=1, inclusive_ns=c["inclusive_ns"], exclusive_ns=c["exclusive_ns"])
        if c.get("operations") is not None:
            v.update(operations=c["operations"])
    return [
        dict(**meta, layer=layer, frame=frame, function=fn, site=site, boundary=boundary, **v)
        for (frame, fn, site, boundary), v in groups.items()
    ]


def object_evidence(meta, row, observer):
    inputs = observer["input"]["objects"]
    before, after = ({obj["id"]: obj for obj in row[mark]["objects"]} for mark in ("before", "after"))
    effects = [obj for effect in observer["effects"] for obj in effect["objects"]]
    result = []
    for binding in observer["input"]["bound"]:
        slot = binding["object"]
        obj = inputs[slot]
        prior, post = before[obj["id"]], after.get(obj["id"])
        writes = [w for effect in effects if effect["id"] == slot for w in effect["writes"]]
        result.append(
            meta
            | dict(
                object=obj["id"],
                handle=slot,
                member=binding["contract"],
                key=binding["key"],
                rights=binding["rights"],
                version_before=obj["version"],
                version_after=post["version"] if post else None,
                owner_before=prior["owner"],
                owner_after=post["owner"] if post else None,
                bytes_equal=post["bytes"] == prior["bytes"] if post else None,
                write_epochs=json.dumps(writes, separators=(",", ":")),
            )
        )
    return result


def diagnostics(out, plan, case, version, oracle, expected, catalog, checked, tables):
    directory = out / "diagnosis" / version / case
    rows, sparse = verified_rows(out, directory / "sparse", plan, case, version, "sparse", expected)
    verified_rows(out, directory / "fine", plan, case, version, "fine", expected)
    header, *dense = [json.loads(s) for s in (directory / "fine/fine.jsonl").read_text().splitlines()]
    exact(
        (header["detail"], header["symbols_sha256"], header["driver_sha256"]),
        ("symbols", plan["symbols"], get(out / "build" / version / "fine/build.json")["binary"]),
        "PC capture identity",
    )
    exact([t["id"] for t in dense], [t["tx"] for t in sparse], "PC sequence")
    observed = [None] + [r["observation"] for r in oracle["variants"][-1]["transactions"]]
    for row, clock, pc, observer in zip(rows, sparse, dense, observed):
        meta = dict(case=case, version=version, tx=clock["tx"], step=row["name"])
        rc = row["receipt"]
        if observer and row["name"] in SELECT[case]:
            tables["objects"].extend(object_evidence(meta, row, observer))
        exact((pc["receipt"], pc["gas"]), (rc["status"], rc["gas"]), "PC receipt")
        if "transaction_bytes" in row:
            exact(
                pc["input_sha256"],
                hashlib.sha256(bytes(row["transaction_bytes"])).hexdigest(),
                "executed input",
            )
        _, history, _ = checked(header, pc)
        trace = explain(clock, catalog, function_calls=True)
        ledger = account(trace, pc)
        exact(
            [w["frame"] for w in pc["vm"]["windows"] if w["kind"] == "guest.execute"],
            [f["target"] for f in trace["frames"]],
            "sparse / PC frame transitions",
        )
        events = clock["sparse"]["events"]
        frames, gap = frame_intervals(events, history, trace["vm_ns"])
        tables["frames"].extend([meta | f for f in frames])
        host = ordered_host_calls(clock["sparse"]["host_calls"], trace["leaves"])
        tables["host-calls"].extend([meta | h for h in host])
        tables["functions"].extend(function_table(meta, trace["function_calls"], "kernel-rv32"))
        tables["functions"].extend(function_table(meta, host, "host-rust"))
        for call in trace["function_calls"]:
            if call["exclusive_ns"] > call["inclusive_ns"]:
                raise ValueError("function clock does not nest")
            if call["parent"] is not None:
                parent = trace["function_calls"][call["parent"]]
                if not parent["start_ns"] <= call["start_ns"] <= call["end_ns"] <= parent["end_ns"]:
                    raise ValueError("function outside parent")
        traps = [e for e in (observer or {}).get("vm", []) if e["kind"] == "UserToKernel"]
        exact([e["call"] for e in traps], [r["kcall"] for r in ledger["requests"]], "oracle trap sequence")
        entries = [
            e for e in (observer or {}).get("vm", []) if e["kind"] == "EcallEnter" and e["mode"] == "User"
        ]
        exact([e["call"] for e in entries], [t["call"] for t in traps], "user instruction versus trap entry")
        for req, entry, trap in zip(ledger["requests"], entries, traps):
            tables["requests"].append(
                meta
                | {k: req[k] for k in ("index", "frame", "parent_frame", "function", "operation", "kcall")}
                | dict(
                    guest_pc=entry["pc"],
                    kernel_entry_pc=trap["pc"],
                    view=entry["view"],
                    map_generation=trap["generation"],
                    observed_object_words=json.dumps(trap["object_words"], separators=(",", ":")),
                    selector=trap["request_selector"],
                    value=trap["request_value"],
                    kernel_ns=sum(req["phases_ns"].values()),
                    host_hcall_ns=sum(req["hcalls_ns"].values()),
                )
            )
        for f in frames:
            entry = f["frame"]
            for stage in ("guest.execute", "kernel", "host"):
                leaves = [
                    s
                    for s in trace["leaves"]
                    if s["frame"] == entry
                    and (
                        "host"
                        if s["phase"].startswith("host.")
                        else "guest.execute"
                        if s["phase"] == "guest.execute"
                        else "kernel"
                    )
                    == stage
                ]
                tables["frame-stages"].append(
                    meta | dict(frame=entry, stage=stage, ns=sum(s["end_ns"] - s["start_ns"] for s in leaves))
                )
        vm = direct(clock)["vm_ns"]
        tables["transactions"].append(
            meta
            | dict(
                status=rc["status"],
                gas=rc["gas"],
                native_instructions=pc["instructions"],
                sparse_vm_ns=vm,
                sparse_loop_ns=trace["vm_ns"] if vm is not None else None,
                sparse_vm_outside_loop_ns=vm - trace["vm_ns"] if vm is not None else None,
                kernel_ns=trace["buckets_ns"].get("kernel"),
                guest_ns=trace["buckets_ns"].get("guest"),
                host_gate_ns=trace["buckets_ns"].get("host"),
                kernel_unclassified_ns=ledger["residual_ns"] if vm else None,
                outside_installed_frames_ns=gap if vm else None,
                context_installs=len(trace["frames"]),
                frames=len(frames),
            )
        )


def business_stats(plan, samples):
    import numpy as np

    rng = np.random.default_rng(plan["seed"])
    summaries, pairs = [], []
    for case, selected in SELECT.items():
        for name in selected:
            group = [s for s in samples if s["case"] == case and s["step"] == name]
            keyed = {(r["block"], r["version"]): r for r in group}
            deltas = []
            for b in range(plan["blocks"]):
                a, z = (keyed[b, v] for v in ("before", "after"))
                exact((a["status"], z["status"]), ("Committed", "Committed"), "TPS denominator")
                delta = (a["encode_to_receipt_ns"] / z["encode_to_receipt_ns"] - 1) * 100
                deltas.append(delta)
                pairs.append(
                    dict(
                        case=case,
                        step=name,
                        block=b,
                        before_service_ns=a["service_ns"],
                        after_service_ns=z["service_ns"],
                        before_vm_ns=a["vm_ns"],
                        after_vm_ns=z["vm_ns"],
                        before_encode_to_receipt_ns=a["encode_to_receipt_ns"],
                        after_encode_to_receipt_ns=z["encode_to_receipt_ns"],
                        tps_change_pct=delta,
                    )
                )
            mid, lo, hi = interval(deltas, rng, stat=statistics.median)
            summary = dict(
                case=case,
                step=name,
                tx=group[0]["tx"],
                pairs=len(deltas),
                tps_change_pct=mid,
                ci95_low_pct=lo,
                ci95_high_pct=hi,
                faster_blocks=sum(d > 0 for d in deltas),
            )
            for v in ("before", "after"):
                rows = [keyed[b, v] for b in range(plan["blocks"])]
                for field in ("service_ns", "vm_ns", "encode_to_receipt_ns"):
                    summary[v + "_" + field] = statistics.median(r[field] for r in rows)
                summary[v + "_tps"] = statistics.median(1e9 / r["encode_to_receipt_ns"] for r in rows)
            summaries.append(summary)
    return summaries, pairs


def matched_segments(host):
    sequences = defaultdict(lambda: defaultdict(list))
    for row in host:
        if row["function"] == "GuestMemory segment read":
            sequences[row["case"], row["tx"], row["step"]][row["version"]].append(row)
    result = []
    for (case, tx, step), versions in sequences.items():
        before, after = versions["before"], versions["after"]
        exact(len(before), len(after), "translated segment count")
        for ordinal, (a, z) in enumerate(zip(before, after)):
            keys = ("argument", "bytes", "revision", "frame", "request")
            exact([a.get(k) for k in keys], [z.get(k) for k in keys], "segment identity and authority")
            result.append(
                dict(
                    case=case,
                    tx=tx,
                    step=step,
                    ordinal=ordinal,
                    frame=a.get("frame"),
                    request=a.get("request"),
                    physical=a["argument"],
                    bytes=a["bytes"],
                    access_revision=a["revision"],
                    before_site=f"{a['file']}:{a['line']}",
                    after_site=f"{z['file']}:{z['line']}",
                    before_lookups=a["operations"],
                    after_lookups=z["operations"],
                    before_self_ns=a["exclusive_ns"],
                    after_self_ns=z["exclusive_ns"],
                    saved_self_ns=a["exclusive_ns"] - z["exclusive_ns"],
                )
            )
    return result


def review(out, pub):
    started = time.monotonic()
    plan = get(out / "plan.json")
    exact(plan["cases"].keys(), SELECT.keys(), "case catalog")
    catalog = get(out / "edges.json")
    exact(digest(out / "edges.json"), plan["edges"], "edge map")
    exact(digest(out / "inputs/kernel.symbols"), plan["symbols"], "symbols")
    checked = runpy.run_path(str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))["checked"]
    tables = defaultdict(list)
    signatures, operations, refs, phase_seconds = {}, {}, {}, Counter()
    for version in ("before", "after"):
        for role in ROLES:
            binary = out / "build" / version / role
            item = get(binary / "build.json")
            exact(digest(binary / "driver"), item["binary"], "binary")
            phase_seconds["build_" + version] += item["seconds"]
        for case in SELECT:
            cfg = plan["cases"][case]
            inp = out / "inputs" / case
            for name, field in (("spec.json", "spec"), ("kernel.elf", "kernel"), ("smoke.bpa", "bpa")):
                exact(digest(inp / name), cfg[field], name)
            exact(loads(inp / "kernel.elf"), loads(out / "inputs/kernel.symbols"), "Kernel PT_LOAD and entry")
            manifest = {"artifacts": {"smoke.bpa": cfg["bpa"], "kernel.elf": cfg["kernel"]}}
            ora = out / "diagnosis" / version / case / "oracle"
            oracle = process(out, ora, plan, case, version, "oracle")
            result = verify_scenario(oracle, get(inp / "spec.json"), manifest)
            key = f"{version}/{case}"
            signatures[key] = result["semantic_sha256"]
            operations[key] = len(result["operations"])
            expected = projection(oracle["variants"][0])
            if version == "before":
                refs[case] = expected
                verified_rows(out, out / "baseline" / case, plan, case, version, "production", expected)
            else:
                exact(expected, refs[case], "cross-version receipt, objects, fees and wire")
            diagnostics(out, plan, case, version, oracle, expected, catalog, checked, tables)
    prev_end = 0
    for block, case, version in plan["schedule"]:
        p = out / "blocks" / f"{block:02d}" / case / version
        proc = get(p / "process.json")
        if proc["started_ns"] < prev_end:
            raise ValueError("process blocks out of preregistered order")
        prev_end = proc["ended_ns"]
        rows, clocks = verified_rows(out, p, plan, case, version, "production", refs[case])
        for row, clock in zip(rows, clocks):
            service = direct(clock)
            end_to_end = row.get("encode_to_receipt_ns")
            if end_to_end is not None and not 0 < service["service_ns"] <= row["elapsed_ns"] <= end_to_end:
                raise ValueError("service outside encode-to-receipt window")
            tables["blocks"].append(
                dict(
                    block=block,
                    case=case,
                    version=version,
                    step=row["name"],
                    status=row["receipt"]["status"],
                    gas=row["receipt"]["gas"],
                    **service,
                    encode_to_receipt_ns=end_to_end,
                )
            )
    tables["comparison"], tables["paired-blocks"] = business_stats(plan, tables["blocks"])
    tables["segment-pairs"] = matched_segments(tables["host-calls"])
    for pair in tables["comparison"]:
        for version in ("before", "after"):
            hosts = [
                r
                for r in tables["host-calls"]
                if r["case"] == pair["case"]
                and r["step"] == pair["step"]
                and r["version"] == version
                and r["function"] == "GuestMemory segment read"
            ]
            pair[version + "_segments"] = len(hosts)
            pair[version + "_backing_lookups"] = sum(r["operations"] for r in hosts)
            pair[version + "_segment_self_ns"] = sum(r["exclusive_ns"] for r in hosts)
        common = {k: pair[k] for k in ("case", "step", "tx")}
        tables["hypotheses"].append(
            common
            | dict(
                work="physical page lookup within a translated segment",
                evidence="segment-pairs.csv.gz",
                classification="eliminated inside each immutable read",
                calls_before=pair["before_backing_lookups"],
                calls_after=pair["after_backing_lookups"],
                diagnostic_budget_ns=pair["before_segment_self_ns"] - pair["after_segment_self_ns"],
                budget_basis="measured before-minus-after exclusive time, one independent diagnostic replay each",
            )
        )
        seen = {}
        upper = 0
        gates = [
            r
            for r in tables["host-calls"]
            if r["case"] == pair["case"]
            and r["step"] == pair["step"]
            and r["version"] == "before"
            and r["function"] == "CallGateConfig::validate_kernel_services"
        ]
        for n, g in enumerate(gates):
            key = (g["argument"], g["revision"])
            earlier = seen.get(key)
            if earlier is not None:
                prev = gates[earlier]
                upper += g["exclusive_ns"]
                tables["repeated-gate-checks"].append(
                    common
                    | dict(
                        previous=earlier,
                        check=n,
                        view=key[0],
                        revision=key[1],
                        before_frame=prev.get("frame"),
                        frame=g.get("frame"),
                        previous_request=prev.get("request"),
                        request=g.get("request"),
                        site=f"{g['file']}:{g['line']}",
                        exclusive_ns=g["exclusive_ns"],
                    )
                )
            seen[key] = n
        tables["hypotheses"].append(
            common
            | dict(
                work="validate Kernel services for previously seen view and revision",
                evidence="repeated-gate-checks.csv",
                classification="unimplemented; lifetime of complete validation inputs unproved",
                calls_before=len(gates),
                calls_after=len(
                    [
                        r
                        for r in tables["host-calls"]
                        if r["case"] == pair["case"]
                        and r["step"] == pair["step"]
                        and r["version"] == "after"
                        and r["function"] == "CallGateConfig::validate_kernel_services"
                    ]
                ),
                distinct_view_revision=len(seen),
                diagnostic_budget_ns=upper,
                budget_basis="upper bound: sum of repeated checks in baseline",
            )
        )
    tables["hypotheses"].sort(key=lambda row: -row["diagnostic_budget_ns"])
    pub.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        suffix = ".csv.gz" if name in {"functions", "host-calls", "requests", "segment-pairs"} else ".csv"
        save_csv(pub / (name + suffix), rows)
    for phase, subdir in (
        ("pilot_production", "baseline"),
        ("diagnostic", "diagnosis"),
        ("paired_production", "blocks"),
    ):
        processes = [get(p) for p in (out / subdir).rglob("process.json")]
        phase_seconds[phase] = sum(p["ended_ns"] - p["started_ns"] for p in processes) / 1e9
    checks = dict(
        status="PASS",
        blocks=plan["blocks"],
        case_count=len(SELECT),
        host=plan["host"],
        production_processes=len(plan["schedule"]),
        production_receipts=len(tables["blocks"]),
        diagnostic_transactions=len(tables["transactions"]),
        e09_oracle_operations=operations,
        semantic_sha256=signatures,
        timing_seconds=dict(phase_seconds),
        raw=str(out),
        comparisons=tables["comparison"],
        checks=[
            "wire, full receipt, gas, fee, objects, events, ledger, E09 negative and recovery",
            "exact Kernel, BPA, symbols, binary hashes",
            "fixed CPU and AB/BA schedule, quiet stdout/stderr",
            "PC trace partition and frame ancestry",
            "sparse KCALL and per-frame transitions against functional observer and PC",
            "monotone nested intervals, unclassified Kernel and pre-frame time, actual block bootstrap",
        ],
    )
    checks["timing_seconds"]["offline_review"] = time.monotonic() - started
    put(pub / "verification.json", checks)
    return checks
