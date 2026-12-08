"""Disjoint sparse Kernel work and an independent PC check of semantic module residency."""

from collections import Counter, defaultdict

# Stable, public base Coin and transaction-context KCALLs. Other images can
# publish other services; preserve the actual ID if the decoder has no name.
COIN = dict(
    enumerate(
        (
            "Bind",
            "Register",
            "Mint",
            "Split",
            "Join",
            "Burn",
            "Transfer",
            "DestroyZero",
            "Zero",
            "Amount",
        ),
        0x434F0101,
    )
)
CONTEXT = dict(enumerate(("Environment", "Transaction", "FreshUID", "FrameworkObject"), 0x54580101))
RESIDUAL = {"kernel.startup_other", "kernel.trap_orchestration"}
# The symbol identifies the provider or route but LTO can inline several distinct
# jobs in it. Report its exclusive remainder even when the owner is known.
WRAPPERS = {
    "coin.request",
    "security.rule",
    "security.invoke_entry",
    "provider.module_gate",
    "provider.function_gate",
    "control.route_call",
    "control.prepare_frame",
}


def family(leaf):
    prefix = leaf.split(".")[0]
    if leaf in RESIDUAL:
        return "unclassified"
    if leaf.startswith("module."):
        return leaf.rsplit(".", 1)[0]
    return {
        "startup": "admission",
        "abi": "abi",
        "trap": "dispatch",
        "control": "frame",
        "frame": "frame",
        "slot": "frame",
        "grant": "grant",
        "projection": "grant",
        "return": "settlement",
        "revoke": "settlement",
        "restore": "restore",
        "security": "hook",
        "policy": "hook",
        "provider": "provider_abi",
        "coin": "coin",
        "context": "context",
        "object": "objects",
        "effects": "effects",
    }[prefix]


def name_for(op, names):
    if op is None:
        return None
    if op in COIN:
        return "Coin." + COIN[op]
    if op in CONTEXT:
        return "Context." + CONTEXT[op]
    return names.get(op) or f"0x{op:08x}"


def account(trace, dense):
    """Two clocks, one verified business replay. Times never cross clock domains."""
    if trace["tx"] != dense["id"]:
        raise ValueError("sparse and PC traces identify different transactions")
    frames = {f["id"]: f for f in (dense["terminal"] or {}).get("frames") or []}
    names = {}
    pc_ns = Counter()
    pc_windows = Counter()
    for w in dense["vm"]["windows"]:
        if w["operation_name"]:
            names[w["operation"]] = w["operation_name"]
        seen = set()
        for cost in w["costs"]:
            if cost["module"] is None:
                continue
            key = (w["frame"], w["operation"], cost["family"].removeprefix("module."), cost["module"])
            pc_ns[key] += cost["ns"]
            seen.add(key)
        pc_windows.update(seen)

    def endpoint(frame):
        f = frames.get(frame, {})
        return dict(
            frame=frame,
            parent_frame=f.get("parent"),
            contract=f.get("module"),
            function=f.get("function"),
            handle=f.get("handle"),
            entry=f.get("entry"),
        )

    kernel, details, opaque = Counter(), Counter(), Counter()
    modules, entries = Counter(), Counter()
    calls = [
        {
            "index": r["index"],
            **endpoint(r["frame"]),
            "kcall": r["kcall"],
            "operation": name_for(r["kcall"], names),
            "trap_cause": r["trap_cause"],
            "phases_ns": Counter(),
            "hcalls_ns": Counter(),
        }
        for r in trace["requests"]
    ]
    boot = Counter()
    for leaf in trace["leaves"]:
        phase = leaf["phase"]
        ns = leaf["end_ns"] - leaf["start_ns"]
        index = leaf["request"]
        call = None if index is None else calls[index]
        if phase.startswith("host.hcall.") and call is not None:
            call["hcalls_ns"][name_for(int(phase.split(".")[-1]), names)] += ns
        if phase.startswith(("host.", "guest.")):
            continue
        bucket = family(phase)
        kernel[bucket] += ns
        details[phase] += ns
        if phase in WRAPPERS:
            opaque[phase] += ns
        (boot if call is None else call["phases_ns"])[phase] += ns
        if phase.startswith("module."):
            _, role, ident = phase.split(".")
            modules[leaf["frame"], leaf["kcall"], role, int(ident)] += ns
    for e in trace["module_entries"]:
        entries[e["frame"], e["kcall"], e["role"], e["module_id"]] += 1

    total = trace["buckets_ns"].get("kernel", 0)
    if (
        sum(kernel.values()) != total
        or sum(boot.values()) + sum(sum(c["phases_ns"].values()) for c in calls) != total
    ):
        raise ValueError("Kernel mechanism/request accounting does not conserve the sparse clock")
    # Check which image actually ran in each requesting frame/operation. The PC
    # sampler has no invocation counter; windows can be split by nested HCALLs.
    if set(modules) != set(pc_ns):
        raise ValueError(f"loaded module execution differs across probes: {set(modules) ^ set(pc_ns)}")
    module_rows = []
    for key in modules:
        frame, op, role, ident = key
        module_rows.append(
            dict(
                **endpoint(frame),
                kcall=op,
                operation=name_for(op, names),
                role=role,
                module_id=ident,
                exported_entries=entries[key],
                sparse_self_ns=modules[key],
                fine_pc_ns=pc_ns[key],
                fine_windows=pc_windows[key],
            )
        )
    return dict(
        kernel_ns=total,
        families_ns=dict(kernel),
        leaves_ns=dict(details),
        residual_ns=kernel["unclassified"],
        wrapper_remainder_ns=dict(opaque),
        before_first_trap_ns=dict(boot),
        requests=calls,
        modules=module_rows,
        module_evidence="executed relocated image; HCALL and external Kernel helpers excluded",
    )
