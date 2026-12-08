"""Turn sparse executed edges into disjoint intervals, scoped by real frame and KCALL."""

from collections import Counter
from e06_boundaries import check_sparse_driver, refine

MISSING_FRAME = 0xFFFFFFFF
THREE = ("authorization", "revocation", "restore")
MODULE_ROLES = {1: "policy", 2: "security", 3: "function"}


def explain(row, edge_map, *, function_calls=False):
    sparse = row["sparse"]
    events = sparse["events"]
    if sparse["truncated"] or (events and not sparse["bound"]):
        raise ValueError("incomplete E06 buffer or mismatched executed Kernel")
    points = {p["pc"]: p for p in edge_map["points"]}
    detailed = edge_map.get("module_boundaries", False)
    if detailed and ("module_directory" not in sparse or (events and not sparse["module_directory"])):
        raise ValueError("missing E06 loaded-module directory for the executed VM")
    check_sparse_driver(edge_map, sparse)
    frame = op = last = gate = pending = None
    owner = request = None
    requests = []
    module_entries = []
    user = False
    active = False
    stack = []
    frames = []
    leaves = []
    entries = []
    open_count = 0
    restored_contexts = 0
    totals = Counter()
    parents = Counter()
    groups = Counter()
    routes = Counter()
    invocations = []

    def close(index, now, boundary):
        if function_calls:
            for scope in reversed(stack[index:]):
                call = invocations[scope["call"]]
                call.update(end_ns=now, inclusive_ns=now - call["start_ns"], closed_by=boundary)
        del stack[index:]

    def settle(now):
        if not active or last is None or now == last:
            return
        if now < last:
            raise ValueError("nonmonotone E06 clock")
        ns = now - last
        scope = (
            ("other-trap" if request is not None else "root-start")
            if op is None
            else (
                "call"
                if op == 1
                else (
                    ("child-return" if frame not in (0, None) else "root-return")
                    if op == 2
                    else "other-kcall"
                )
            )
        )
        bucket = "host" if gate is not None else "guest" if user else "kernel"
        names = [v["name"] for v in stack]
        if gate is not None:
            leaf = f'host.{"kcall" if gate[0] else "hcall"}.{gate[1]}'
        elif user:
            leaf = "guest.execute"
        elif owner:
            leaf = f"module.{owner[0]}.{owner[1]}"
        elif names:
            leaf = names[-1]
            if function_calls:
                invocations[stack[-1]["call"]]["exclusive_ns"] += ns
        else:
            leaf = (
                "kernel.trap_orchestration"
                if op is not None or request is not None
                else "kernel.startup_other"
            )
        recognized = leaf not in ("kernel.trap_orchestration", "kernel.startup_other")
        phase = None
        if bucket == "kernel":
            parents[scope] += ns
            if scope == "call" and any(x.startswith("grant.") for x in names):
                phase = "authorization"
            elif scope == "child-return" and "restore.activate" in names:
                phase = "restore"
            elif (
                scope == "child-return"
                and "return.settle" in names
                and "return.commit_refs" not in names
            ):
                phase = "revocation"
            if phase:
                groups[phase] += ns
        totals[bucket] += ns
        parent = names[-1] if owner and names else names[-2] if len(names) > 1 else bucket
        key = (frame, op, leaf, phase)
        if (
            leaves
            and leaves[-1]["end_ns"] == last
            and tuple(leaves[-1][k] for k in ("frame", "kcall", "phase", "comparison")) == key
            and (not detailed or (leaves[-1]["request"] == request and leaves[-1]["parent"] == parent))
        ):
            leaves[-1]["end_ns"] = now
        else:
            leaves.append(
                dict(
                    start_ns=last,
                    end_ns=now,
                    frame=frame,
                    kcall=op,
                    phase=leaf,
                    comparison=phase,
                    parent=parent,
                    recognized=recognized,
                    **({"request": request} if detailed else {}),
                )
            )

    for now, kind, a, b, c, d in events:
        settle(now)
        last = now
        if kind == 0:
            if active:
                raise ValueError("nested VM interval")
            active = True
            user = False
            frame = op = gate = None
            owner = request = None
            stack = []
        elif kind == 1:
            if not active or gate is not None:
                raise ValueError("invalid VM end")
            open_count += len(stack)
            close(0, now, "loop-end")
            active = False
        elif kind == 2:
            if gate is not None:
                raise ValueError("nested CallGate")
            gate = (bool(a), b)
        elif kind == 3:
            if gate is None or gate[1] != b:
                raise ValueError("unmatched CallGate")
            gate = None
            user = bool(a)
            if user and pending is not None:
                frame = pending[0]
                pending = None
                close(0, now, "handoff")
        elif kind == 4:
            op = None if b == MISSING_FRAME else b
            owner = None
            request = len(requests) if detailed else None
            if detailed:
                requests.append(dict(index=request, at_ns=now, frame=frame, kcall=op, trap_cause=a))
            user = False
            close(0, now, "trap")
        elif kind == 5:
            dest = None if a == MISSING_FRAME else a
            if (
                op == 2
                and dest is not None
                and dest != frame
                and any(s["name"] == "restore.activate" for s in stack)
            ):
                restored_contexts += 1
            frames.append(dict(at_ns=now, source=frame, target=dest, kcall=op, slot=b, view=c))
            # Observed at no-fail context installation. Switch after the host gate closes.
            pending = (dest,)
            owner = None
            close(0, now, "context")
        elif kind == 6 and not user and gate is None:
            # Match the actual return edge, including a tail callee sharing the return PC.
            # Synthetic until-context scopes deliberately have no ordinary return.
            if d == 0 and a:
                index = next((i for i in range(len(stack) - 1, -1, -1) if stack[i]["ra"] == b), None)
                if index is not None:
                    while index and stack[index - 1]["ra"] == b:
                        index -= 1
                    close(index, now, "return-edge")
            p = points.get(b)
            if p is None:
                continue
            if "caller" in p and not (p["caller"][0] <= a < p["caller"][1]):
                continue
            if "call_sites" in p and not (
                d == 1
                and c == a + 4
                and a in p["call_sites"]
                and stack
                and stack[-1]["name"] == p["enclosing"]
            ):
                continue
            if p["kind"] == "cut":
                if not any(s["name"] == "return.settle" for s in stack):
                    continue
                if any(s["name"] == "return.commit_refs" for s in stack):
                    continue
                ra = next(s["ra"] for s in reversed(stack) if s["name"] == "return.settle")
            else:
                ra = None if p["kind"] == "until-context" else c
            if p["name"] == "return.settle" and frame in (None, 0):
                continue
            scope = dict(name=p["name"], ra=ra)
            if function_calls:
                scope["call"] = len(invocations)
                invocations.append(dict(function=p.get("symbol", p["name"]), phase=p["name"],
                    frame=frame, request=request, from_pc=a, to_pc=b, start_ns=now,
                    exclusive_ns=0, parent=stack[-1]["call"] if stack else None))
            stack.append(scope)
            entries.append(dict(at_ns=now, frame=frame, kcall=op, phase=p["name"], from_pc=a, to_pc=b))
            if op == 2 and frame not in (0, None) and p["name"] in ("restore.fast", "restore.slow"):
                routes[p["name"]] += 1
        elif kind == 7:
            if not detailed or not active or user or gate is not None:
                raise ValueError("module crossing outside the executed Kernel")
            owner = (MODULE_ROLES.get(a, f"kind-{a}"), b) if a else None
            if owner and c:
                module_entries.append(
                    dict(
                        request=request,
                        frame=frame,
                        kcall=op,
                        role=owner[0],
                        module_id=b,
                        entry_pc=d,
                        at_ns=now,
                    )
                )
        elif kind == 8:
            if not user or gate is not None or not sparse.get("user_calls"):
                raise ValueError("USER jump outside its recorded execution window")
        elif kind != 6:
            raise ValueError(f"unknown E06 edge {kind}")
    if active or gate is not None:
        raise ValueError("incomplete VM trace")
    if sum(totals.values()) != sum(x["end_ns"] - x["start_ns"] for x in leaves):
        raise ValueError("nonconserving VM trace")
    counts = Counter(e["phase"] for e in entries)
    # Fail closed when the optimizer changed the inlined retirement/publication split.
    complete_revoke = (
        "return.commit_refs" not in edge_map["unavailable"]
        and counts["return.settle"] == counts["return.commit_refs"]
    )
    if not complete_revoke:
        groups.pop("revocation", None)
    boundary_info = {}
    if "boundary_calls" in edge_map:
        unmatched = sum(x["end_ns"] - x["start_ns"] for x in leaves if not x["recognized"])
        intervals, gaps = refine(leaves, events, requests, edge_map["boundary_calls"])
        boundary_info = dict(
            unclassified_before_boundaries_ns=unmatched,
            boundary_intervals_ns=intervals,
            unclassified_intervals=gaps,
        )
    return dict(
        tx=row["tx"],
        vm_ns=sum(totals.values()),
        buckets_ns=dict(totals),
        kernel_parents_ns=dict(parents),
        comparison_ns=dict(groups),
        frames=frames,
        entries=entries,
        leaves=leaves,
        counts=dict(counts),
        restore_routes=dict(routes),
        restore_resolved=counts["restore.activate"] == restored_contexts,
        revocation_resolved=complete_revoke,
        open_at_terminal=open_count,
        residual_kernel_ns=sum(x["end_ns"] - x["start_ns"] for x in leaves if not x["recognized"]),
        **boundary_info,
        **({"function_calls": invocations} if function_calls else {}),
        **(dict(requests=requests, module_entries=module_entries) if detailed else {}),
    )


def direct(row):
    costs = row["costs"]
    ns = row["service_ns"]
    vm = row["vm_interval_ns"]
    extra = ns - sum(costs.values())
    if extra < 0 or (vm and not 0 <= vm[0] <= vm[1] <= ns):
        raise ValueError("invalid production clock enclosure")
    return dict(
        tx=row["tx"],
        service_ns=ns,
        **costs,
        outer_residual_ns=extra,
        vm_ns=None if not vm else vm[1] - vm[0],
    )
