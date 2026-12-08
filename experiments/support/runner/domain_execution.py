"""CPU-isolated E03 lanes; no retries, sampling changes, or VM shortcuts.

The caller owns the measurement lock and persists each attempt inside callback.
Callbacks run in forked processes and must bound external drivers with
process_budget.run. Parent cancellation also reaps nested driver sessions.
"""
import json
import math
import multiprocessing
from multiprocessing.connection import wait
import os
from pathlib import Path
import signal
import sys
import threading
import time

from process_budget import terminate_group
import process_budget

MAX_WORKERS = 8
CONTROL_FIELDS = ("flavor", "size", "declared", "command", "temperature", "access", "kind")
_LANE_CANCELLED = False

ADDRESS_CONTROL = dict(schema="txplane.domain-process-layout.v1", launcher=["setarch", "x86_64", "-R"],
    scope="every native sequence, including correctness, references, calibration and performance",
    observation="child personality and executable mappings before waiting; no host-wide policy change")


def native_command(cpu, bundle, sample, control=None):
    if control is not None and control != ADDRESS_CONTROL:
        raise ValueError("unknown E03 process address control")
    return (["taskset", "-c", str(cpu)] + (ADDRESS_CONTROL["launcher"] if control else [])
            + [str(Path(bundle) / "driver"), "--domain-sequence",
               str(Path(sample) / "request.json"), str(Path(sample) / "sequence.json")])


class ExecutableMappingsPending(ValueError):
    """The kernel has not exposed an executable segment for this image yet."""


def executable_bias(maps, driver):
    rows = [line.split(maxsplit=5) for line in maps.splitlines()]
    rows = [row for row in rows if len(row) == 6 and row[5] == str(driver)]
    if not rows or not any("x" in row[1] for row in rows):
        raise ExecutableMappingsPending("native executable mappings missing")
    starts = []
    for row in rows:
        start, end = (int(value, 16) for value in row[0].split("-"))
        offset = int(row[2], 16)
        if not 0 < start < end or offset < 0 or start < offset:
            raise ValueError("invalid native executable mapping")
        starts.append(start - offset)
    return min(starts)


def capture_startup(process, driver, sample):
    """Record the actual exec, not the taskset/setarch wrapper, under supervision."""
    driver, sample = Path(driver).resolve(), Path(sample)
    proc = Path(f"/proc/{process.pid}")
    deadline = time.monotonic() + 3
    while process.poll() is None and time.monotonic() < deadline:
        try:
            if (proc / "exe").resolve(strict=True) == driver:
                maps = (proc / "maps").read_text()
                bias = executable_bias(maps, driver)
                personality = int((proc / "personality").read_text().strip(), 16)
                if not personality & 0x40000:
                    raise ValueError("native child ASLR remains enabled")
                start_ticks = int((proc / "stat").read_text().rsplit(") ", 1)[1].split()[19])
                record = dict(schema=ADDRESS_CONTROL["schema"], pid=process.pid, driver=str(driver),
                              start_ticks=start_ticks, personality=personality, load_bias=bias)
                with (sample / "process.maps").open("x") as stream:
                    stream.write(maps)
                with (sample / "startup.json").open("x") as stream:
                    json.dump(record, stream, sort_keys=True, indent=2)
                    stream.write("\n")
                return record
        except (FileNotFoundError, ProcessLookupError, ExecutableMappingsPending):
            pass
        time.sleep(.001)
    raise ValueError("native startup evidence unavailable; retain failed attempt")


def verify_startup(sample, driver, process_identity):
    """Replay raw evidence without consulting /proc or the original checkout."""
    sample = Path(sample)
    record = json.loads((sample / "startup.json").read_bytes())
    if (record.get("schema") != ADDRESS_CONTROL["schema"] or record.get("driver") != str(driver)
            or type(record.get("pid")) is not int or record["pid"] <= 0
            or not process_identity.startswith(str(record["pid"]) + "-")
            or type(record.get("start_ticks")) is not int or record["start_ticks"] <= 0
            or type(record.get("personality")) is not int or not record["personality"] & 0x40000
            or type(record.get("load_bias")) is not int
            or record["load_bias"] != executable_bias((sample / "process.maps").read_text(), driver)):
        raise ValueError("native startup identity or fixed address evidence differs")
    return record["load_bias"]


def _cpu_list(text):
    result = set()
    for part in text.strip().split(","):
        bounds = part.split("-")
        if len(bounds) not in (1, 2):
            raise ValueError("invalid CPU list")
        lo, hi = int(bounds[0]), int(bounds[-1])
        if lo < 0 or hi < lo:
            raise ValueError("invalid CPU range")
        result.update(range(lo, hi + 1))
    return result


def discover_topology(workers=None, *, sysfs=Path("/sys/devices/system/cpu"), affinity=None, anchor=None):
    """Choose one allowed CPU per physical core and disjoint last-level cache.

    Missing or inconsistent topology falls back to one CPU, never guessed LLC
    isolation. The topology evidence belongs in the frozen run configuration.
    """
    if workers is not None and (type(workers) is not int or not 1 <= workers <= MAX_WORKERS):
        raise ValueError("workers must be 1..8 or None (automatic)")
    allowed = sorted(os.sched_getaffinity(0) if affinity is None else affinity)
    if not allowed or any(type(cpu) is not int or cpu < 0 for cpu in allowed):
        raise ValueError("nonempty Linux CPU affinity required")
    if anchor is not None and anchor not in allowed:
        raise ValueError("timing anchor outside allowed CPUs")
    rows, reason = [], None
    try:
        for cpu in allowed:
            base = Path(sysfs) / f"cpu{cpu}"
            topology = base / "topology"
            package = int((topology / "physical_package_id").read_text())
            core = int((topology / "core_id").read_text())
            siblings = _cpu_list((topology / "thread_siblings_list").read_text())
            caches = []
            for cache in (base / "cache").glob("index*"):
                level = int((cache / "level").read_text())
                if level >= 3 and (cache / "type").read_text().strip() in ("Unified", "Data"):
                    caches.append((level, _cpu_list((cache / "shared_cpu_list").read_text())))
            if not caches or cpu not in siblings or package < 0 or core < 0:
                raise ValueError(f"CPU {cpu} lacks physical-core/LLC evidence")
            level, shared = max(caches, key=lambda item: item[0])
            if cpu not in shared:
                raise ValueError(f"CPU {cpu} is absent from its LLC mask")
            rows.append(dict(cpu=cpu, package=package, core=core,
                             thread_siblings=sorted(siblings), llc_level=level, llc_cpus=sorted(shared)))
        by_cpu = {row["cpu"]: row for row in rows}
        for row in rows:
            for cpu in set(row["llc_cpus"]) & set(allowed):
                if (by_cpu[cpu]["llc_cpus"], by_cpu[cpu]["llc_level"]) != (row["llc_cpus"], row["llc_level"]):
                    raise ValueError("inconsistent LLC sharing masks")
    except (OSError, ValueError) as exc:
        reason = str(exc)
    selected, cores, siblings, caches = [], set(), set(), set()
    if reason is None:
        for row in sorted(rows, key=lambda r: r["cpu"] != anchor):
            core = row["package"], row["core"]
            if core in cores or siblings.intersection(row["thread_siblings"]) or caches.intersection(row["llc_cpus"]):
                continue
            selected.append(row["cpu"])
            cores.add(core)
            siblings.update(row["thread_siblings"])
            caches.update(row["llc_cpus"])
            if len(selected) == (workers or MAX_WORKERS):
                break
    else:
        selected = [allowed[0] if anchor is None else anchor]
    record = dict(schema="txplane.domain-cpu-lanes.v1", cpus=selected, workers=len(selected),
                  requested_workers=workers, affinity=allowed, topology=rows,
                  fallback_reason=reason, policy="one CPU per physical core and disjoint LLC; at most eight")
    validate_topology(record)
    return record


def validate_topology(record):
    """Validate frozen evidence without consulting the replay machine's CPUs."""
    cpus, affinity = record["cpus"], record["affinity"]
    if (record["schema"] != "txplane.domain-cpu-lanes.v1"
            or not 1 <= len(cpus) <= MAX_WORKERS or len(set(cpus)) != len(cpus)
            or record["workers"] != len(cpus) or not set(cpus) <= set(affinity)
            or len(set(affinity)) != len(affinity)
            or any(type(cpu) is not int or cpu < 0 for cpu in (*affinity, *cpus))
            or (record["requested_workers"] is not None and
                (type(record["requested_workers"]) is not int or not 1 <= record["requested_workers"] <= MAX_WORKERS))
            or len(cpus) > (record["requested_workers"] or MAX_WORKERS)):
        raise ValueError("invalid frozen CPU selection")
    if record["fallback_reason"] is not None:
        if len(cpus) != 1 or not isinstance(record["fallback_reason"], str) or not record["fallback_reason"]:
            raise ValueError("missing topology permits a single CPU only")
        return True
    rows = {row["cpu"]: row for row in record["topology"]}
    if len(rows) != len(record["topology"]) or set(rows) != set(affinity):
        raise ValueError("CPU topology does not cover frozen affinity")
    cores, siblings, caches = set(), set(), set()
    for cpu in cpus:
        row = rows[cpu]
        core = row["package"], row["core"]
        threads, shared = set(row["thread_siblings"]), set(row["llc_cpus"])
        if (any(type(n) is not int or n < 0 for n in (*core, *threads, *shared))
                or cpu not in threads or cpu not in shared
                or type(row["llc_level"]) is not int or row["llc_level"] < 3
                or core in cores or siblings & threads or caches & shared):
            raise ValueError("measurement CPUs share a core/SMT/LLC or lack topology")
        for peer in shared & set(affinity):
            if rows[peer]["llc_cpus"] != row["llc_cpus"] or rows[peer]["llc_level"] != row["llc_level"]:
                raise ValueError("inconsistent frozen LLC sharing masks")
        cores.add(core)
        siblings.update(threads)
        caches.update(shared)
    return True


def assign_cpus(timeline, cases, cpus):
    """Balance frozen sample counts by control group, then rotate each block.

    Use the complete timeline, including serial reference rows. Only declared
    performance/pilot samples and warmups weight the deterministic list
    scheduling; timings, observed benefits and deployment identity never do.
    """
    if not cpus or len(set(cpus)) != len(cpus) or any(type(cpu) is not int or cpu < 0 for cpu in cpus):
        raise ValueError("distinct nonnegative measurement CPUs required")
    cells = cases if isinstance(cases, dict) else {case["id"]: case for case in cases}
    keys, weights = [], {}
    for item in timeline:
        block = item["block"]
        if type(block) is not int or block < 0:
            raise ValueError("nonnegative block required")
        case = cells[item["case_id"]]
        key = json.dumps([case[field] for field in CONTROL_FIELDS], separators=(",", ":"), ensure_ascii=False)
        keys.append(key)
        weights.setdefault(key, 0)
        if item.get("phase") in ("performance", "warmup-pilot"):
            samples, warmup = item["samples"], item["warmup"]
            if type(samples) is not int or samples < 1 or type(warmup) is not int or warmup < 0:
                raise ValueError("positive samples and nonnegative warmup required for lane weights")
            weights[key] += samples + warmup
    loads, lanes = [0] * len(cpus), {}
    for key in sorted(weights, key=lambda key: (-weights[key], key)):
        lane = min(range(len(cpus)), key=lambda index: (loads[index], index))
        lanes[key] = lane
        loads[lane] += weights[key]
    return [cpus[(lanes[key] + item["block"]) % len(cpus)] for item, key in zip(timeline, keys)]


def _interrupted(signum, frame):
    global _LANE_CANCELLED
    _LANE_CANCELLED = True
    raise KeyboardInterrupt(f"lane interrupted by signal {signum}")


def _lane(connection, work, cpu, callback):
    global _LANE_CANCELLED
    _LANE_CANCELLED = False
    try:
        os.setsid()
        signal.signal(signal.SIGINT, _interrupted)
        signal.signal(signal.SIGTERM, _interrupted)
        os.sched_setaffinity(0, {cpu})
        connection.send(("ready", None))
        if connection.recv() != "start":
            return
        def tasks():
            if work is not None:
                yield from work
            else:
                while True:
                    task = connection.recv()
                    if task is None:
                        return
                    yield task
        for index, item in tasks():
            if _LANE_CANCELLED:
                return
            connection.send(("started", index))
            generation = process_budget.interruption_count()
            try:
                value = callback(index, item, cpu)
                connection.send(("result", dict(index=index, cpu=cpu, value=value)))
            except KeyboardInterrupt:
                connection.send(("failure", dict(index=index, cpu=cpu, error="interrupted")))
                return
            except Exception as exc:
                connection.send(("failure", dict(index=index, cpu=cpu,
                                                  error=f"{type(exc).__name__}: {exc}")))
            if _LANE_CANCELLED or process_budget.interruption_count() != generation:
                connection.send(("cancelled", index))
                return
    except (KeyboardInterrupt, EOFError, BrokenPipeError):
        pass
    except Exception as exc:
        connection.send(("failure", dict(index=None, cpu=cpu, error=f"lane setup: {type(exc).__name__}: {exc}")))
    finally:
        connection.close()


class _ProcessGroup:
    """The small Popen interface required by process_budget.terminate_group."""
    def __init__(self, process):
        self.process = process
        self.pid = process.pid

    def poll(self):
        self.process.join(0)
        return self.process.exitcode

    def wait(self):
        self.process.join()
        return self.process.exitcode


def run_lanes(timeline, cpus_by_index, callback, *, timeout=None, grace=2, dynamic=False, on_failure=None):
    """Run each CPU's ordered lane in its own main-thread process.

    Dynamic dispatch is for non-timing work only; fixed timing lanes stay ordered.
    Results are small callback return values, not transaction evidence. Exceptions,
    abnormal worker exits, cancelled and unstarted indices remain explicit. No
    attempt is rerun. SIGINT/SIGTERM and an optional whole-run deadline clean all
    descendant process groups before returning; callbacks own per-driver budgets.
    """
    if threading.current_thread() is not threading.main_thread():
        raise ValueError("lane supervision requires the main thread for signal handling")
    if len(timeline) != len(cpus_by_index):
        raise ValueError("one CPU assignment per sequence required")
    if timeout is not None and (not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("finite positive lane timeout required")
    if not isinstance(grace, (int, float)) or not math.isfinite(grace) or grace < 0:
        raise ValueError("finite nonnegative cleanup grace required")
    cpus = sorted(set(cpus_by_index))
    if len(cpus) > MAX_WORKERS or any(type(cpu) is not int or cpu < 0 for cpu in cpus) or not set(cpus) <= os.sched_getaffinity(0):
        raise ValueError("lane CPUs must be allowed CPUs, at most eight")
    from collections import deque
    pending = deque(enumerate(timeline))
    lanes = {cpu: [] for cpu in cpus}
    for index, (item, cpu) in enumerate(zip(timeline, cpus_by_index)):
        lanes[cpu].append((index, item))
    ctx = multiprocessing.get_context("fork")
    children, connections, ready, starts = {}, {}, set(), {}
    results, failures = [], []
    reported_exits = set()
    def record_failure(row):
        failures.append(row)
        if on_failure is None:
            print(f"Lane failure: {row}", file=sys.stderr, flush=True)
        else:
            on_failure(row)

    def record_exit(cpu):
        code = children[cpu].exitcode
        if code not in (None, 0) and cpu not in reported_exits:
            reported_exits.add(cpu)
            record_failure(dict(index=starts.get(cpu), cpu=cpu, error=f"worker exit {code}"))

    cancellation = []
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    def cancel(signum, frame):
        cancellation.append(f"signal:{signum}")
    deadline = None if timeout is None else time.monotonic() + timeout
    outcome = "finished"
    def dispatch(connection):
        if dynamic and outcome == "finished" and not cancellation:
            connection.send(pending.popleft() if pending else None)

    def receive(connection):
        cpu = connections[connection]
        try:
            kind, value = connection.recv()
        except EOFError:
            del connections[connection]
            connection.close()
            return
        if kind == "ready":
            ready.add(cpu)
        elif kind == "started":
            starts[cpu] = value
        elif kind == "result":
            results.append(value)
            starts.pop(cpu, None)
            dispatch(connection)
        elif kind == "failure":
            record_failure(value)
            starts.pop(cpu, None)
            if value["error"] == "interrupted":
                cancellation.append(f"lane:{cpu}")
            else:
                dispatch(connection)
        elif kind == "cancelled":
            cancellation.append(f"lane:{cpu}")
        else:
            raise ValueError(f"unknown lane message: {kind}")
    try:
        for sig in previous:
            signal.signal(sig, cancel)
        for cpu, work in lanes.items():
            parent, child = ctx.Pipe()
            process = ctx.Process(target=_lane, args=(child, None if dynamic else work, cpu, callback), name=f"E03-cpu{cpu}")
            process.start()
            child.close()
            children[cpu] = process
            connections[parent] = cpu
        # No callback begins until every fork has completed and set its affinity.
        while connections and len(ready) < len(children):
            for connection in wait(list(connections), timeout=.05):
                receive(connection)
            if cancellation or (deadline is not None and time.monotonic() >= deadline):
                break
            if any(not process.is_alive() and cpu not in ready for cpu, process in children.items()):
                outcome = "worker-failure"
                break
        if cancellation:
            outcome = "interrupted"
        elif deadline is not None and time.monotonic() >= deadline:
            outcome = "timeout"
        if len(ready) == len(children) and outcome == "finished":
            for connection in connections:
                connection.send("start")
                dispatch(connection)
        while connections and outcome == "finished":
            if cancellation:
                outcome = "interrupted"
                break
            if deadline is not None and time.monotonic() >= deadline:
                outcome = "timeout"
                break
            for connection in wait(list(connections), timeout=.05):
                receive(connection)
            for cpu in children.keys() - set(connections.values()):
                record_exit(cpu)
    except Exception as exc:
        outcome = "supervisor-failure"
        record_failure(dict(index=None, cpu=None, error=f"{type(exc).__name__}: {exc}"))
    finally:
        # A signalled parent must keep supervising rather than abort cleanup on a
        # second signal. Drivers use setsid too, so killing only workers is wrong.
        for cpu, process in children.items():
            if process.is_alive():
                if cpu not in ready:
                    # No callback/driver can precede the ready/start handshake.
                    process.kill()
                    process.join()
                elif outcome != "finished" or cancellation:
                    terminate_group(_ProcessGroup(process), grace=grace)
                else:
                    process.join()
            else:
                process.join()
        for connection in list(connections):
            while connection in connections and connection.poll():
                receive(connection)
            if connection in connections:
                del connections[connection]
                connection.close()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if cancellation:
        outcome = "interrupted"
    for cpu in children:
        record_exit(cpu)
    completed = {row["index"] for row in results}
    failed = {row["index"] for row in failures}
    missing = sorted(set(range(len(timeline))) - completed - failed)
    if failures and outcome == "finished":
        outcome = "worker-failure"
    if missing and outcome == "finished":
        outcome = "worker-failure"
    return dict(results=sorted(results, key=lambda row: row["index"]), failures=failures,
                uncompleted_indices=missing, cancelled=outcome in ("interrupted", "timeout"),
                outcome=outcome)
