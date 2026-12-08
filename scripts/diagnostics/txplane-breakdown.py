#!/usr/bin/env python3
"""Inspect a txplane-explain JSONL capture. Only the optional figure needs Matplotlib."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import sys


def read_capture(path, tx, ordinal):
    index, selected = [], None
    with path.open() as source:
        header = json.loads(next(source, "null"))
        if not header or header.get("schema") != "txplane.transaction-breakdown.v1":
            raise ValueError("expected a txplane-explain v1 capture")
        for line in source:
            row = json.loads(line)
            if row.get("record") != "transaction":
                raise ValueError("unexpected record")
            index.append((row["ordinal"], row["id"], row["kind"], row["receipt"]))
            if (ordinal is None or row["ordinal"] == ordinal) and (tx is None or row["id"] == tx):
                if selected is not None and tx is not None:
                    raise ValueError("transaction ID occurs more than once; select --ordinal")
                selected = row
    return header, index, selected


def duration(w):
    return w["end_ns"] - w["start_ns"]


def checked(header, row):
    vm = row["vm"]
    if vm["error"]:
        raise ValueError(vm["error"])
    windows = vm["windows"]
    cursor = 0
    registry = {s["id"]: s["name"] for s in header["symbols"]}
    for start, end in vm["runs_ns"]:
        at = start
        if not 0 <= start <= end <= row["service_ns"]:
            raise ValueError("run outside service boundary")
        while cursor < len(windows) and (at < end or windows[cursor]["end_ns"] == end):
            w = windows[cursor]
            if w["start_ns"] != at or duration(w) < 0 or w["end_ns"] > end:
                raise ValueError("overlapping or missing execution interval")
            at = w["end_ns"]
            cursor += 1
            if header["detail"] == "symbols" and not w["kind"].startswith("host."):
                if sum(v["ns"] for v in w["costs"]) != duration(w):
                    raise ValueError("fine costs do not sum to their execution interval")
            if any(v["symbol"] is not None and v["symbol"] not in registry for v in w["costs"]):
                raise ValueError("unbound function in trace")
        if at != end:
            raise ValueError("execution intervals do not cover the run")
    if cursor != len(windows):
        raise ValueError("interval outside execution")
    terminal = row["terminal"] or {}
    frames = {f["id"]: f for f in terminal.get("frames") or []}
    for f in frames.values():
        if not (f["id"] == 0 and f["parent"] is None) and (
            f["parent"] not in frames or f["parent"] >= f["id"]
        ):
            raise ValueError("invalid published frame ancestry")
    if terminal.get("frames") is not None and any(
        w["frame"] is not None and w["frame"] not in frames for w in vm["windows"]
    ):
        raise ValueError("live binding disagrees with published frame history")
    spans = row["host_spans"]
    exclusive = [duration(s) for s in spans]
    for i, s in enumerate(spans):
        parent = s["parent"]
        if not 0 <= s["start_ns"] <= s["end_ns"] <= row["service_ns"]:
            raise ValueError("host span outside service")
        if parent is not None:
            if not 0 <= parent < i or not spans[parent]["start_ns"] <= s["start_ns"] <= s["end_ns"] <= spans[parent]["end_ns"]:
                raise ValueError("invalid nested host span")
            exclusive[parent] -= duration(s)
    if min(exclusive, default=0) < 0:
        raise ValueError("overlapping host children")
    host = Counter()
    for s, ns in zip(spans, exclusive):
        host[s["name"]] += ns
    return registry, frames, host


def op(w):
    if w["operation"] is not None:
        return w["operation_name"] or f"0x{w['operation']:08x}"
    return f"trap {w['trap_cause']}" if w["trap_cause"] is not None else ""


def label(w):
    return " ".join(filter(None, (w["kind"], op(w))))


def ms(ns):
    return f"{ns / 1e6:8.3f} ms"


def ranked(title, rows, top):
    if rows:
        print(title)
        for name, ns in rows.most_common(top):
            print(f"  {ms(ns)}  {name}")


def describe(windows, registry):
    intervals, functions, mechanisms = Counter(), Counter(), Counter()
    for w in windows:
        intervals[label(w)] += duration(w)
        for cost in w["costs"]:
            family, symbol = cost["family"], cost["symbol"]
            if cost["module"] is not None:
                family = f"{family} #{cost['module']}"
            mechanisms[family] += cost["ns"]
            if symbol is not None:
                functions[registry[symbol]] += cost["ns"]
    return intervals, functions, mechanisms


def frame_name(f):
    if f["module"] is not None:
        return f"{f['module']}.{f['function']}"
    return f"contract {f['handle']} / entry {f['entry']}"


def call_latencies(windows, frames):
    """Only pair a real parent CALL trap, a new published child, and parent resumption."""
    pending, active, seen, calls = {}, {}, set(), []
    for w in windows:
        fid = w["frame"]
        if fid is None or fid not in frames:
            continue
        if w["kind"] == "host.user_ecall" and op(w) == "KCALL_CALL":
            pending[fid] = (w["start_ns"], False)
        elif w["kind"] == "kernel.service" and op(w) == "KCALL_CALL" and fid in pending:
            pending[fid] = (pending[fid][0], True)
        elif w["kind"] == "guest.execute":
            pending.pop(fid, None)
            if fid in active:
                calls[active.pop(fid)]["end_ns"] = w["start_ns"]
            if fid not in seen:
                seen.add(fid)
                parent = frames[fid]["parent"]
                request = pending.pop(parent, None)
                if request and request[1]:
                    active[parent] = len(calls)
                    calls.append(dict(parent=parent, child=fid, start_ns=request[0], end_ns=None))
    return calls


def show(header, row, registry, frames, host, windows, top):
    vm = row["vm"]
    run_ns = sum(b-a for a,b in vm["runs_ns"])
    print(f"Tx {row['id']} ({row['kind']})  {row['receipt']}  |  {header['detail']}  |  diagnostic wall")
    print(f"Service {ms(row['service_ns'])}    VM run {ms(run_ns)}    outside run {ms(row['service_ns']-run_ns)}")
    if vm["runs_ns"]:
        print(f"Execution backend {vm['backend']}    loop {vm['formal_loop']}")
    top_stages = "  ".join(f"{name} {row['host_stages_ns'][name + '_ns']/1e6:.3f}"
                           for name in ("prepare", "execute", "cleanup", "validate", "commit"))
    print(f"Executor stages (ms)  {top_stages}")
    term = row["terminal"]
    if term is None:
        print("No RV32 terminal observation in this transaction.")
    else:
        print(f"VM exit {term['exit']}  |  gas {row['gas']}  |  retired {row['instructions']}")
        cache = term["artifact_cache"]
        print(f"Artifact cache  {cache['hits']} hits ({cache['identity_hits']} verified identity), "
              f"{cache['misses']} misses, parse {ms(cache['parse_ns'])}")
        if term["history_error"]:
            print(f"Frame history unavailable: {term['history_error']}")
    costs, activations = Counter(), Counter()
    for w in vm["windows"]:
        costs[w["frame"]] += duration(w)
        if w["kind"] == "guest.execute":
            activations[w["frame"]] += 1
    if frames:
        print("Protected call tree    self = VM work charged while this frame owns the interval")
        depths = {}
        for fid, f in frames.items():
            depths[fid] = 0 if f["parent"] is None else depths[f["parent"]] + 1
            state = {0:"unfinished", 1:"returned", 2:"failed"}.get(f["state"],str(f["state"]))
            own = ms(costs[fid]) if fid in costs else "unattributed"
            print(f"  {'  '*depths[fid]}#{fid} {frame_name(f)}  [domain {f['domain']}; {state}]  {own}  "
                  f"({activations[fid]} user intervals)")
        print(f"  Unbound / startup {ms(costs[None])}")
        calls = call_latencies(vm["windows"], frames)
        if calls:
            print("Protected CALL to parent resumption (inclusive, nested intervals overlap)")
            for call in calls[:top]:
                elapsed = "no observed resumption" if call["end_ns"] is None else ms(duration(call))
                print(f"  #{call['parent']} -> #{call['child']}  {elapsed}")
    intervals, functions, mechanisms = describe(windows, registry)
    ranked("VM intervals (exclusive)", intervals, top)
    ranked("Within interpreted intervals, by mechanism", mechanisms, top)
    # A helper can have several semantic owners. Its observed lifecycle stage
    # and KCALL are still known, even when the ELF has no symbol for that PC.
    residual_stages, residual_functions = Counter(), Counter()
    unmapped = 0
    for w in windows:
        for cost in w["costs"]:
            if cost["family"] == "kernel.unclassified":
                residual_stages[label(w)] += cost["ns"]
                if cost["symbol"] is None:
                    unmapped += cost["ns"]
                else:
                    residual_functions[registry[cost["symbol"]]] += cost["ns"]
    if residual_stages:
        named = sum(residual_functions.values())
        covered = sum(duration(w) for w in windows)
        share = 100 * (named + unmapped) / covered if covered else 0
        print(f"  Mechanism unassigned ({share:.1f}% of selected VM time): "
              f"named Kernel functions {ms(named)}, unmapped PC {ms(unmapped)}")
        ranked("  Observed stages of this residual", residual_stages, top)
        ranked("  Largest named functions in this residual", residual_functions, min(top, 3))
    ranked("Kernel functions, exclusive PC time", functions, top)
    ranked("Host spans across the whole transaction, child time deducted", host, top)
    return functions


def perfetto(path, row, windows, frames):
    events = []
    def span(track, name, start, end, args):
        events.append(dict(pid=1, tid=track, name=name, ph="X", ts=start/1000,
                           dur=(end-start)/1000, args=args))
    for s in row["host_spans"]:
        span("Executor", s["name"], s["start_ns"],s["end_ns"],{})
    for w in windows:
        fid = w["frame"]
        span("VM", label(w), w["start_ns"], w["end_ns"],
             dict(frame=fid, slot=w["slot"], view=w["view"], pc=w["pc"],
                  entry=frame_name(frames[fid]) if fid in frames else None))
    for call in call_latencies(row["vm"]["windows"], frames):
        if call["end_ns"] is not None:
            label_text = f"#{call['parent']} -> #{call['child']}  {frame_name(frames[call['child']])}"
            span("Protected CALLs", label_text, call["start_ns"], call["end_ns"], {})
    path.write_text(json.dumps({"traceEvents":events,"displayTimeUnit":"ms"})+"\n")


def export_csv(path, row, windows, registry):
    totals = Counter()
    for w in windows:
        site = (w["frame"], w["kind"], op(w))
        if w["costs"]:
            for cost in w["costs"]:
                key = (*site, cost["family"], cost["module"], registry.get(cost["symbol"]))
                totals[key] += cost["ns"]
        else:
            totals[(*site, w["kind"], None, None)] += duration(w)
    with path.open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("transaction_id", "frame_id", "stage", "operation", "family",
                         "module_id", "kernel_function", "exclusive_ns"))
        for site, ns in totals.most_common():
            writer.writerow((row["id"], *site, ns))


def figure(path, row, windows, functions, frames):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.collections import LineCollection
    from matplotlib.patches import Patch

    if not windows:
        raise ValueError("selected transaction or frame has no VM intervals to plot")

    def compact(name, width):
        if len(name) <= width:
            return name
        # The raw capture and CSV retain full demangled paths. Prefer readable
        # type/method pairs to chopping through a long Rust trait path.
        if name.startswith("<") and ">::" in name:
            owner, _, method = name.rpartition(">::")
            name = owner.rsplit("::", 1)[-1].lstrip("<") + "::" + method
        if len(name) <= width:
            return name
        return "…" + name[-(width - 1):]

    roles = {"Kernel": "#356d93", "Contract": "#32846e", "Host gate": "#d08443"}
    labels = {}
    for w in windows:
        fid = w["frame"]
        if fid is None:
            labels[fid] = "Startup / unbound"
        elif fid in frames:
            labels[fid] = f"#{fid}  {frame_name(frames[fid])}"
        else:
            labels[fid] = f"#{fid}"
    lanes = {fid: i for i, fid in enumerate(labels)}
    timeline_height = max(1.6, .21 * len(lanes))
    heights = [timeline_height, 1.65] + ([1.65] if functions else [])
    fig, axes = plt.subplots(len(heights), 1, figsize=(11, sum(heights) + 2.45),
                             gridspec_kw={"height_ratios": heights})
    fig.subplots_adjust(left=.32, right=.965, top=.86, bottom=.08, hspace=.8)
    root = frame_name(frames[0]) if 0 in frames else row["kind"]
    total = sum(b - a for a, b in row["vm"]["runs_ns"])
    fig.suptitle(f"Transaction {row['id']}   /   {root}", x=.045, y=.983,
                 ha="left", weight="bold", size=17)
    fig.text(.045, .937, f"Diagnostic wall time    |    {row['vm']['backend']}    |    "
             f"service {row['service_ns']/1e6:.2f} ms    |    VM {total/1e6:.2f} ms    |    "
             f"{len(frames)} published frames", color="#405562")
    ax = axes[0]
    origin = row["vm"]["runs_ns"][0][0]
    segments, inks = [], []
    stages = Counter()
    for w in windows:
        if w["kind"].startswith("host."):
            role = "Host gate"
        elif w["kind"] == "guest.execute":
            role = "Contract"
        else:
            role = "Kernel"
            stages[label(w)] += duration(w)
        lo, hi = (w["start_ns"]-origin)/1e6, (w["end_ns"]-origin)/1e6
        lane = lanes[w["frame"]]
        segments.append([(lo, lane), (hi, lane)])
        inks.append(roles[role])
    ax.add_collection(LineCollection(segments, colors=inks, linewidths=6))
    ax.autoscale_view()
    ax.set_ylim(len(labels)-.45, -.55)
    ax.set_yticks(list(lanes.values()), [compact(s, 40) for s in labels.values()], fontsize=8)
    ax.set_xlabel("Elapsed since VM entry (ms)")
    ax.set_title("Execution timeline", loc="left", weight="bold", fontsize=11)
    ax.legend(handles=[Patch(color=c, label=r) for r,c in roles.items()], loc="lower right",
              bbox_to_anchor=(1, 1.01), ncols=3, frameon=False, fontsize=8)

    def histogram(axis, rows, title, color):
        rows = rows.most_common(6)[::-1]
        values = [ns/1e6 for _, ns in rows]
        axis.barh(range(len(rows)), values, color=color, height=.57)
        names = [compact(k.removeprefix("minikernel::"), 43) for k,_ in rows]
        axis.set_yticks(range(len(rows)), names, fontsize=8)
        axis.set_xlabel("Exclusive diagnostic time (ms)")
        axis.set_title(title, loc="left", weight="bold", fontsize=11)
        maximum = max(values, default=0) or 1
        axis.set_xlim(0, maximum*1.14)
        for i, value in enumerate(values):
            axis.text(value+maximum*.015, i, f"{value:.2f}", va="center", fontsize=8)

    histogram(axes[1], stages, "Kernel intervals by elapsed time", roles["Kernel"])
    if functions:
        histogram(axes[2], functions, "Kernel functions by exclusive PC time", "#6892aa")
    for axis in axes:
        axis.spines[["right", "top", "left"]].set_visible(False)
        axis.grid(axis="x", alpha=.18)
        axis.set_axisbelow(True)
    fig.savefig(path, dpi=160, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture",type=Path)
    sel=p.add_mutually_exclusive_group()
    sel.add_argument("--tx",type=int)
    sel.add_argument("--ordinal",type=int)
    p.add_argument("--list",action="store_true")
    p.add_argument("--frame",type=int,help="scope interval/function costs to one actual FrameID")
    p.add_argument("--stage", help="select an observed VM interval kind, e.g. kernel.service")
    p.add_argument("--operation", help="select a recorded KCALL/HCALL name or its numeric ID")
    p.add_argument("--top",type=int,default=8)
    p.add_argument("--figure",type=Path,metavar="PNG_OR_PDF")
    p.add_argument("--perfetto",type=Path,metavar="TRACE_JSON")
    p.add_argument("--csv", type=Path, help="export additive frame/stage/function costs in ns")
    args=p.parse_args()
    if args.top<1:
        p.error("--top must be positive")
    header,index,row=read_capture(args.capture,args.tx,args.ordinal)
    if args.list or (args.tx is None and args.ordinal is None and len(index)>1):
        if not args.list and any((args.figure, args.perfetto, args.csv, args.frame is not None,
                                  args.operation, args.stage)):
            p.error("multiple transactions in capture; select --tx or --ordinal")
        print("Ordinal  Tx ID  Kind     Receipt")
        for i,tx,k,status in index:
            print(f"{i:7}  {tx:5}  {k:7}  {status}")
        if not args.list:
            print("Select --tx ID or --ordinal N for the breakdown.")
        return
    if row is None:
        raise ValueError("no matching transaction in capture")
    registry,frames,host=checked(header,row)
    windows=row["vm"]["windows"]
    if args.frame is not None:
        windows=[w for w in windows if w["frame"]==args.frame]
        if not windows:
            raise ValueError("no timed intervals for that frame; live frame attribution needs bound Kernel symbols")
        print(f"VM detail scope: frame #{args.frame}; service and host spans cover the whole transaction.")
    if args.stage:
        windows = [w for w in windows if w["kind"] == args.stage]
    if args.operation:
        try:
            number = int(args.operation, 0)
        except ValueError:
            number = None
        windows = [w for w in windows if w["operation"] is not None and
                   (w["operation"] == number or w["operation_name"] == args.operation)]
    if (args.stage or args.operation) and not windows:
        raise ValueError("no intervals match the selected stage and operation")
    if args.stage or args.operation:
        print("VM detail selection", args.stage or "all stages", args.operation or "all operations")
    functions=show(header,row,registry,frames,host,windows,args.top)
    if args.csv:
        export_csv(args.csv, row, windows, registry)
    if args.perfetto:
        perfetto(args.perfetto,row,windows,frames)
    if args.figure:
        figure(args.figure,row,windows,functions,frames)


if __name__=="__main__":
    try:
        main()
    except (ValueError, OSError, ImportError, KeyError) as exc:
        sys.exit(f"txplane-breakdown: {exc}")
