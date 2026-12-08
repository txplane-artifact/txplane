"""Bind diagnostic intervals to direct calls in the executed RV32 image."""

from bisect import bisect_right
from collections import Counter
import struct

from e06_accounting import COIN, CONTEXT


COIN_HELPERS = {
    "coin.read_request": "gkostd::mm::guest::copy_in",
    "coin.write_result": "gkostd::mm::guest::copy_out",
    "coin.buffer_copy": "memcpy",
    "coin.buffer_fill": "memset",
    "coin.encode_record": "<txplane_coin::Output>::record",
    "coin.append_result": "<txplane_coin::Output>::append",
    "coin.delete_by_grant": "minikernel::grant::delete_object_by_grant_in_kcall",
}
COIN_DETAIL = {*COIN_HELPERS, "coin.prepare_request_read", "coin.finish_result"}
# Stable-v1 KCALL numbers from records/kcall/rows.rs.
BUILTIN_HANDLERS = {
    "trap.call_request": 1,
    "trap.return_request": 2,
    "trap.panic_request": 3,
    "trap.event_request": 4,
    "trap.lookup_request": 8,
}


def check_sparse_driver(edge_map, sparse):
    if "boundary_calls" in edge_map and sparse["events"] and not sparse.get("scoped_calls"):
        raise ValueError(
            "this E06 map needs a sparse driver with call-site filtering; rebuild the sparse driver"
        )


def direct_calls(code, base):
    """(link instruction PC, target) for RV32IM JAL ra / AUIPC + JALR ra.

    Ignore indirect calls, tail jumps and other ISA encodings. At replay the
    actual source, destination and link must agree with this static candidate.
    """
    previous = 0
    for i, (word,) in enumerate(struct.iter_unpack("<I", code)):
        pc = base + 4 * i
        if word & 0xFFF == 0xEF:
            imm = (
                ((word >> 31) << 20)
                | (word & 0xFF000)
                | ((word >> 20 & 1) << 11)
                | (word >> 21 & 1023) << 1
            )
            yield pc, (pc + (imm ^ 0x100000) - 0x100000) & 0xFFFFFFFF
        elif (
            word & 0x7FFF == 0xE7
            and previous & 127 == 0x17
            and (previous >> 7 & 31) == (word >> 15 & 31) != 0
        ):
            lo = ((word >> 20) ^ 2048) - 2048
            yield pc, ((pc - 4 + (previous & 0xFFFFF000) + lo) & 0xFFFFFFFF) & ~1
        previous = word


def bind_calls(loads, unique, points):
    """Select actual call sites and conventional RET instructions, independently per image."""

    def function(name):
        hit = unique(name)
        if not hit or hit[2].lower() != "t":
            return None
        pc, size, _ = hit
        for start, _, flags, data in loads:
            if (
                size > 0
                and size % 4 == 0
                and flags & 1
                and start <= pc
                and pc + size <= start + len(data)
            ):
                code = data[pc - start : pc + size - start]
                if all(b & 3 == 3 for b in code[::4]):
                    return pc, code
        return None

    by_phase = {p["name"]: p for p in points}
    roles = {
        "minikernel::softtrap::unified::handle_unified_trap": (
            "trap.capture",
            "trap.profile_admission",
            "trap.resolve_caller",
            "coin.request",
            "context.request",
            "provider.function_gate",
            *BUILTIN_HANDLERS,
        ),
        "guest_soft_trap_rust_impl": ("trap.resume_kcall",),
    }
    # These functions can serve other parts of the Kernel. Only direct calls
    # from the Coin request closure qualify, including calls to libc helpers.
    if "coin.request" in by_phase:
        roles[by_phase["coin.request"]["symbol"]] = tuple(COIN_HELPERS)
    calls = {}
    # LTO can fold symbols together. A single target address must identify one
    # selected function before assigning it a new time interval.
    owners = Counter(p["pc"] for p in points)
    for name in COIN_HELPERS.values():
        hit = unique(name)
        if hit and hit[2].lower() == "t":
            owners[hit[0]] += 1
    for caller, phases in roles.items():
        body = function(caller)
        if not body:
            continue
        candidates = list(direct_calls(body[1], body[0]))
        direct_sites = {source for source, _ in candidates}
        # A table call has no static destination. Admit it only when the trace
        # actually jumps from this link instruction to a known handler entry.
        indirect_sites = [
            body[0] + 4 * i
            for i, (word,) in enumerate(struct.iter_unpack("<I", body[1]))
            if word & 0x7FFF == 0xE7 and (word >> 15) & 31 and body[0] + 4 * i not in direct_sites
        ]
        for phase in phases:
            symbol = COIN_HELPERS.get(phase) or by_phase.get(phase, {}).get("symbol")
            target = function(symbol)
            if not target:
                continue
            pc, code = target
            sites = [source for source, destination in candidates if destination == pc]
            table_sites = indirect_sites if phase in BUILTIN_HANDLERS else []
            if not (sites or table_sites) or owners[pc] != 1:
                continue
            if phase in COIN_HELPERS:
                points.append(
                    dict(
                        group="providers",
                        name=phase,
                        pc=pc,
                        end=pc + len(code),
                        symbol=symbol,
                        kind="function",
                        call_sites=sites,
                        enclosing="coin.request",
                    )
                )
            returns = [
                pc + 4 * i for i, (word,) in enumerate(struct.iter_unpack("<I", code)) if word == 0x8067
            ]
            calls[phase] = dict(
                caller=caller,
                entry=pc,
                sites=sites,
                returns=returns,
                **({"indirect_sites": table_sites} if table_sites else {}),
            )
    return calls


def refine(leaves, events, requests, calls):
    """Partition only elapsed gaps enclosed by matched endpoints of the same actual request.

    Intermediate raw jumps may be incidental return-address hits. Never bridge
    another trap, gate, context, module or VM transition, even of zero duration.
    """
    starts, returns = {}, {}
    for phase, c in calls.items():
        for site in (*c["sites"], *c.get("indirect_sites", ())):
            starts[site, c["entry"]] = phase
            for ret in c["returns"]:
                returns[ret, site + 4] = phase

    def edge(event):
        _, kind, source, target, link, rd = event
        if kind == 6:
            if rd == 1 and link == source + 4:
                return starts.get((source, target)), "call"
            if rd == 0:
                return returns.get((source, target)), "return"
        return None, None

    by_time = {}
    transitions = []
    for index, event in enumerate(events):
        stamp = event[0]
        by_time[stamp] = None if stamp in by_time else index
        if event[1] != 6:
            transitions.append(stamp)

    matched = Counter()
    for leaf in leaves:
        prev = leaf["phase"]
        if (leaf["recognized"] and prev != "coin.request") or leaf["request"] is None:
            continue
        request = requests[leaf["request"]]
        op = leaf["kcall"]
        if (
            op is None
            or request["trap_cause"] != 1
            or request["kcall"] != op
            or leaf["frame"] is None
            or request["frame"] != leaf["frame"]
        ):
            continue
        t0, t1 = leaf["start_ns"], leaf["end_ns"]
        left, right = by_time[t0], by_time[t1]
        next_transition = bisect_right(transitions, t0)
        if (
            left is None
            or right is None
            or (next_transition < len(transitions) and transitions[next_transition] < t1)
        ):
            continue
        first, last = events[left], events[right]
        before, after = edge(first), edge(last)
        name = None
        if prev == "coin.request":
            if (
                op in COIN
                and before == ("coin.request", "call")
                and after == ("coin.read_request", "call")
            ):
                name = "coin.prepare_request_read"
            elif (
                op in COIN
                and before == ("coin.write_result", "return")
                and after == ("coin.request", "return")
            ):
                name = "coin.finish_result"
        elif (
            first[1] == 3
            and first[2] == 0
            and first[3] == op
            and left > 0
            and events[left - 1][1] == 4
            and events[left - 1][0] == request["at_ns"]
            and after == ("trap.capture", "call")
        ):
            name = "trap.entry_to_capture"
        elif before == ("trap.capture", "return") and after == ("trap.profile_admission", "call"):
            name = "trap.route_to_admission"
        elif (
            before == ("trap.profile_admission", "return")
            and after[1] == "call"
            and BUILTIN_HANDLERS.get(after[0]) == op
        ):
            name = "trap.dispatch_builtin"
        elif (
            before[1] == "return"
            and BUILTIN_HANDLERS.get(before[0]) == op
            and after == ("trap.resume_kcall", "call")
        ):
            name = "trap.builtin_status_to_resume"
        elif before in (
            ("trap.profile_admission", "return"),
            ("trap.resolve_caller", "return"),
        ) and after == ("provider.function_gate", "call"):
            name = "provider.dispatch_preparation"
        elif before == ("provider.function_gate", "return") and after == ("trap.resume_kcall", "call"):
            name = "provider.status_to_resume"
        elif op in COIN or op in CONTEXT:
            service = "coin" if op in COIN else "context"
            handler = (service + ".request", "call")
            if before == ("trap.profile_admission", "return") and (
                after == handler or (op in COIN and after == ("trap.resolve_caller", "call"))
            ):
                name = service + ".dispatch_preparation"
            elif op in COIN and before == ("trap.resolve_caller", "return") and after == handler:
                name = "coin.dispatch_preparation"
            elif before == (service + ".request", "return") and after == ("trap.resume_kcall", "call"):
                name = service + ".status_to_resume"
        elif before == ("trap.profile_admission", "return") and after == ("trap.resolve_caller", "call"):
            name = "trap.prepare_caller_resolution"
        if name is not None:
            matched[name] += t1 - t0
            leaf.update(phase=name, recognized=True, parent=prev if prev == "coin.request" else "kernel")

    def endpoint(stamp):
        index = by_time[stamp]
        if index is None:
            return "coincident events"
        _, kind, a, b, _, rd = events[index]
        if kind == 6:
            return f"jump 0x{a:08x} -> 0x{b:08x} (rd={rd})"
        return f"{('VM begin','VM end','gate enter','gate exit','trap','context','jump','module')[kind]} ({a}, {b})"

    gaps = [
        dict(
            start_ns=x["start_ns"],
            end_ns=x["end_ns"],
            frame=x["frame"],
            kcall=x["kcall"],
            request=x["request"],
            previous=leaves[i - 1]["phase"] if i and leaves[i - 1]["end_ns"] == x["start_ns"] else None,
            following=(
                leaves[i + 1]["phase"]
                if i + 1 < len(leaves) and leaves[i + 1]["start_ns"] == x["end_ns"]
                else None
            ),
            start_edge=endpoint(x["start_ns"]),
            end_edge=endpoint(x["end_ns"]),
        )
        for i, x in enumerate(leaves)
        if not x["recognized"]
    ]
    return dict(matched), gaps
