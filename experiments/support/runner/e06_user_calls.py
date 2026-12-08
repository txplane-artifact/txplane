"""Additional diagnostic replay of executed user link-register calls, per frame."""

import json
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from e06_business import ROOT, SELECT, build, exact, get, put
from e06_business_review import projection, save_csv
from e06_edges import digest
from e06_panel import CASES, PROTO
from e06_phase_replay import explain
from e06_r07_profile import canonical, host_build
from execution_protocol import execution_environment
from performance_host import exclusive, check_snapshot, snapshot


def calls(events):
    """Keep a separate stack and active-user clock for every installed frame."""
    stacks = defaultdict(list)
    user_ns = Counter()
    residual = Counter()
    all_calls = []
    frame = view = pending = last = None
    user = active = False

    def close(now, why):
        c = stacks[frame].pop()
        c.update(inclusive_ns=user_ns[frame] - c.pop("start_user_ns"), end_ns=now, boundary=why)

    for now, kind, a, b, c, d in events:
        if last is not None:
            delta = now - last
            if delta < 0:
                raise ValueError("nonmonotonic guest edges")
            if active and user:
                user_ns[frame] += delta
                if stacks[frame]:
                    stacks[frame][-1]["exclusive_ns"] += delta
                else:
                    residual[frame] += delta
        last = now
        if kind == 0:
            active = True
            user = False
        elif kind == 1:
            # A guest may call a terminal return or abort that never returns to
            # its Rust caller. Charge only executed USER intervals to that frame.
            for frame in stacks:
                while stacks[frame]:
                    close(now, "terminal-unwind")
            active = user = False
        elif kind == 2:
            user = False
        elif kind == 3:
            user = bool(a)
            if user and pending:
                frame, view = pending
                pending = None
        elif kind == 5:
            pending = (a, c)
        elif kind == 8:
            if not (active and user and frame is not None):
                raise ValueError("guest control edge outside an installed user context")
            if d == 1:
                call = dict(
                    frame=frame,
                    view=view,
                    source_pc=a,
                    function_pc=b,
                    return_pc=c,
                    start_ns=now,
                    parent_pc=stacks[frame][-1]["function_pc"] if stacks[frame] else None,
                    start_user_ns=user_ns[frame],
                    exclusive_ns=0,
                )
                stacks[frame].append(call)
                all_calls.append(call)
            elif d == 0:
                index = next(
                    (i for i in range(len(stacks[frame]) - 1, -1, -1) if stacks[frame][i]["return_pc"] == b),
                    None,
                )
                if index is not None:
                    while len(stacks[frame]) - 1 > index:
                        close(now, "unwind")
                    close(now, "return")
    attributed = Counter()
    for row in all_calls:
        if row["inclusive_ns"] < row["exclusive_ns"]:
            raise ValueError("user call shorter than exclusive work")
        attributed[row["frame"]] += row["exclusive_ns"]
    exact(dict(user_ns), {f: attributed[f] + residual[f] for f in user_ns}, "guest time partition")
    return all_calls, user_ns, residual


def cases(out):
    for c in SELECT:
        yield "business", c, out / "diagnosis/before" / c / "sparse", "before"
    for c in CASES:
        yield "panel", c, out / "panel/diagnosis/before" / c / "sparse", "before"
    for v in ("before", "after"):
        yield "kiosk-sdk", "KIOSK", out / "kiosk-sdk/diagnosis" / v / "KIOSK/sparse", v


def execute(args):
    out = args.output.resolve()
    detail = out / "user-functions"
    cfg = get(out / "plan.json")
    if args.action == "build":
        plan = get(out / "edges.json") | {"record_user_calls": True}
        detail.mkdir(exist_ok=False)
        put(detail / "edges.json", plan)
        build(detail, "guest", args.cache.resolve(), ["sparse"])
        with exclusive():
            host_build(detail / "build/panel/sparse", "ordinary", "sparse")
        return
    if args.action == "run":
        with exclusive():
            for family, case, old, v in cases(out):
                dest = detail / family / case / v
                dest.mkdir(parents=True, exist_ok=False)
                tool = detail / "build" / ("panel" if family == "panel" else "guest") / "sparse/driver"
                record = get(old / "process.json")
                argv = record["argv"].copy()
                argv[3] = str(tool)
                argv[-1] = str(dest / Path(argv[-1]).name)
                env = execution_environment()
                env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
                if family != "panel":
                    env.update(
                        TXPLANE_REPORT_MEMORY_BACKEND="0",
                        TXPLANE_SEED=str(cfg["seed"]),
                        TXPLANE_ITERATION="0",
                    )
                env.update(
                    TXPLANE_E06_MAP=str(detail / "edges.json"),
                    TXPLANE_E06_GROUP="all",
                    TXPLANE_E06_CLOCKS=str(dest / "clocks.json"),
                )
                before = snapshot(cfg["cpu"])
                check_snapshot(cfg["topology"], before)
                start = time.time_ns()
                with (dest / "stdout").open("w") as log, (dest / "stderr").open("w") as err:
                    subprocess.run(argv, cwd=ROOT, env=env, stdout=log, stderr=err, check=True)
                end = time.time_ns()
                after = snapshot(cfg["cpu"])
                check_snapshot(cfg["topology"], after)
                put(
                    dest / "process.json",
                    dict(
                        argv=argv,
                        binary=digest(tool),
                        cpu=cfg["cpu"],
                        before=before,
                        after=after,
                        started_ns=start,
                        ended_ns=end,
                        map_sha256=digest(detail / "edges.json"),
                    ),
                )
        return
    started = time.monotonic()
    pub = args.publication.resolve()
    output = []
    coverage = []
    checks = {}
    catalog = get(detail / "edges.json")
    exact(catalog, get(out / "edges.json") | {"record_user_calls": True}, "guest map")
    for family, case, old, v in cases(out):
        dest = detail / family / case / v
        tool = detail / "build" / ("panel" if family == "panel" else "guest") / "sparse/driver"
        run = get(dest / "process.json")
        exact(run["binary"], digest(tool), "guest driver")
        exact(run["binary"], get(tool.parent / "build.json")["binary"], "guest build")
        exact(run["map_sha256"], digest(detail / "edges.json"), "guest map binding")
        for mark in ("before", "after"):
            check_snapshot(cfg["topology"], run[mark])
        original = get(old / "process.json")["argv"]
        expect = original.copy()
        expect[3] = str(tool)
        expect[-1] = str(dest / Path(original[-1]).name)
        exact(run["argv"], expect, "same guest input command")
        result = get(dest / Path(expect[-1]).name)
        reference = get(Path(original[-1]))
        if family == "panel":
            exact(canonical(result, PROTO), canonical(reference, PROTO), "guest replay panel semantics")
            roles = [r["role"] for r in result["transactions"]]
        else:
            exact(
                projection(result["variants"][0]),
                projection(reference["variants"][0]),
                "guest replay E09 semantics",
            )
            roles = ["deployment"] + [r["name"] for r in result["variants"][0]["transactions"]]
        traces = get(dest / "clocks.json")
        prev = get(old / "clocks.json")
        fine = [json.loads(s) for s in (old.parent / "fine/fine.jsonl").read_text().splitlines()][1:]
        exact([r["tx"] for r in traces], [r["tx"] for r in prev], "guest receipt order")
        exact([r["tx"] for r in traces], [r["id"] for r in fine], "guest per-PC receipt order")
        exact(len(traces), len(roles), "guest transaction count")
        for index, (clock, p, f) in enumerate(zip(traces, prev, fine)):
            trace = explain(clock, catalog)
            exact(clock["sparse"]["user_calls"], True, "guest call recorder")
            exact(
                [(x["source"], x["target"]) for x in trace["frames"]],
                [(x["source"], x["target"]) for x in explain(p, get(out / "edges.json"))["frames"]],
                "user trace frames",
            )
            rows, times, missing = calls(clock["sparse"]["events"])
            exact(sum(times.values()), trace["buckets_ns"].get("guest", 0), "guest-only sparse clock")
            info = {f["id"]: f for f in (f["terminal"] or {}).get("frames") or []}
            meta = dict(family=family, case=case, version=v, tx=clock["tx"], step=roles[index])
            grouped = defaultdict(Counter)
            for row in rows:
                key = (
                    row["frame"],
                    row["view"],
                    row["source_pc"],
                    row["function_pc"],
                    row["parent_pc"],
                    row["boundary"],
                )
                grouped[key].update(
                    calls=1, inclusive_ns=row["inclusive_ns"], exclusive_ns=row["exclusive_ns"]
                )
            for (frame, view, src, target, parent, bound), cost in grouped.items():
                entry = info.get(frame, {})
                output.append(
                    meta
                    | dict(
                        frame=frame,
                        view=view,
                        contract=entry.get("module"),
                        entry=entry.get("function"),
                        source_pc=hex(src),
                        function_pc=hex(target),
                        parent_pc=hex(parent) if parent is not None else None,
                        boundary=bound,
                        **cost,
                    )
                )
            for frame, total in times.items():
                coverage.append(
                    meta
                    | dict(
                        frame=frame,
                        guest_ns=total,
                        attributed_ns=total - missing[frame],
                        outside_observed_calls_ns=missing[frame],
                    )
                )
        checks[f"{family}/{case}/{v}"] = len(traces)
    pub.mkdir(parents=True, exist_ok=True)
    save_csv(pub / "user-functions.csv.gz", output)
    save_csv(pub / "user-call-coverage.csv", coverage)
    timings = dict(
        build=get(detail / "build/guest/sparse/build.json")["seconds"]
        + get(detail / "build/panel/sparse/compile.command.json")["seconds"],
        diagnostic=sum(
            (r["ended_ns"] - r["started_ns"]) / 1e9 for f in detail.rglob("process.json") for r in [get(f)]
        ),
        review=time.monotonic() - started,
    )
    put(
        pub / "user-call-verification.json",
        dict(
            status="PASS",
            sequences=checks,
            buckets=len(output),
            timing_seconds=timings,
            boundary="retired user x1 calls, matched return PCs per installed frame; guest execution clock excludes Kernel, Host and suspended children",
        ),
    )
