"""Offline review of the native T6 pair and the guest-only Coin comparison."""

import hashlib
import itertools
import json
import runpy
import statistics
import struct
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from domain_oracle import canonical_receipt, observation
from e06_accounting import account
from e06_boundaries import direct_calls
from e06_business import ROOT, exact, get, put
from e06_business_review import frame_intervals, function_table, ordered_host_calls, save_csv
from e06_calibration import interval
from e06_domain import outcome
from e06_domain_payment import ARMS, COIN, D1, D2, PAIRS, order, original_payment_input
from e06_edges import digest, loads
from e06_panel import case_protocol, inspect_process, panel, receipt_projection
from e06_phase_replay import THREE, direct, explain
from e06_r07_profile import canonical
from e06_user_calls import calls as guest_calls
from e07_g5_wire import CURRENT, grant_snapshot
from performance_host import check_snapshot


def group_export(inputs):
    """Recover the exact member from the frozen BPA and bind its exported ELF function."""
    info = get(inputs / "group-export.json")
    bpa = (inputs / "native/guest.bpa").read_bytes()
    offset = bpa.find(b"\x7fELF")
    while offset >= 0:
        if bpa[offset : offset + 6] == b"\x7fELF\x01\x01" and offset + 52 <= len(bpa):
            header = struct.unpack_from("<16sHHIIIIIHHHHHH", bpa, offset)
            size = header[6] + header[11] * header[12]
            elf = bpa[offset : offset + size]
            if hashlib.sha256(elf).hexdigest() == info["elf_sha256"]:
                break
        offset = bpa.find(b"\x7fELF", offset + 1)
    else:
        raise ValueError("frozen group callee ELF absent from BPA")
    with tempfile.TemporaryDirectory() as tmp:
        name = Path(tmp) / "member.so"
        name.write_bytes(elf)
        symbols = subprocess.check_output(["nm", "-D", "-S", "--defined-only", name], text=True).splitlines()
        (symbol,) = [s.split() for s in symbols if s.split()[-1] == info["symbol"]]
        rva, length = (int(s, 16) for s in symbol[:2])
        exact(rva, info["rva"], "group export RVA")
        (_, segments) = loads(name)
    (code,) = [
        data[rva - va : rva - va + length]
        for va, _, flags, data in segments
        if flags & 1 and va <= rva and rva + length <= va + len(data)
    ]
    edges = list(direct_calls(code, rva))
    if not edges:
        raise ValueError("no independent relocation anchors in the exported function")
    return rva, edges


def group_targets(calls, rva, anchors):
    """Match a unique page-aligned relocation AND the member's executed direct callees."""
    candidates = {r["function_pc"] for r in calls if (r["function_pc"] - rva) % 4096 == 0}
    matches = []
    for target in candidates:
        bias = target - rva
        children = Counter(
            (r["source_pc"] - bias, r["function_pc"] - bias) for r in calls if r["parent_pc"] == target
        )
        group = [r for r in calls if r["function_pc"] == target]
        if all(children[edge] == len(group) for edge in anchors):
            matches.append(group)
    if len(matches) != 1:
        raise ValueError("group export relocation is missing or ambiguous")
    return matches[0]


def payment_outcome(raw):
    """Cross-SDK invariants. The fee pool and gas accounts settle each arm's actual Gas."""
    result = []
    for row in raw["transactions"][1:]:
        rc = canonical_receipt(row["receipt"])
        system = set(row["system_effect_ids"])
        item = {
            k: row[k]
            for k in (
                "transaction_hex",
                "imports",
                "business_effect_ids",
                "system_effect_ids",
                "coin_payment",
                "coin_change",
                "caller",
                "gas_payer",
            )
        }
        for name in ("objects_before", "objects_after"):
            item[name] = [o for o in row[name] if o["id"] not in system]
        item.update(
            {
                k: rc[k]
                for k in (
                    "transaction_id",
                    "status",
                    "changed_objects",
                    "created_objects",
                    "deleted_objects",
                    "events",
                    "event_artifact_ids",
                    "failure",
                )
            }
        )
        item["returned_hex"] = row["receipt"]["returned_hex"]
        result.append(item)
    return result


def record_payment(meta, row, tables):
    rc = canonical_receipt(row["receipt"])
    (child,) = rc["created_objects"]
    before = {o["id"]: o for o in row["objects_before"]}
    after = {o["id"]: o for o in row["objects_after"]}
    wallet = row["imports"][0]["id"]

    def balance(obj):
        return int.from_bytes(bytes.fromhex(obj["data_hex"])[32:40], "little")

    wallet_before, wallet_after, payment = before[wallet], after[wallet], after[child]
    exact(balance(wallet_before), balance(wallet_after) + balance(payment), "wallet/child conservation")
    tables["coin-ledger"].append(
        meta
        | {
            "wallet": wallet,
            "wallet_owner": wallet_after["owner"]["id"],
            "version_before": wallet_before["version"],
            "version_after": wallet_after["version"],
            "balance_before": balance(wallet_before),
            "change": balance(wallet_after),
            "child": child,
            "child_uid": payment["data_hex"][:64],
            "child_owner_kind": payment["owner"]["kind"],
            "child_owner_hex": payment["owner"]["hex"],
            "payment": balance(payment),
            "returned_hex": row["receipt"]["returned_hex"],
            "events": len(rc["events"]),
            "event_payload": rc["events"][0]["payload_hex"],
            "gas": rc["gas_consumed"],
            "fee": rc["fee"]["amount"],
            "transaction_sha256": hashlib.sha256(bytes.fromhex(row["transaction_hex"])).hexdigest(),
        }
    )


def domain_calls(meta, trace, observed, user, export, obj, tables):
    separate = meta["case"] == D1
    n = 8 if separate else 0
    grants = grant_snapshot(
        bytes.fromhex(observed["authority_diagnostics"]["grant_authority_hex"]),
        {"schema": CURRENT, "grant_snapshot_version": 4},
        n + 1,
    )
    exact(grants[0], (0xFFFFFFFF, 0, 2, 0, 0, 4, 1, 1), "active root read grant")
    for frame, grant in enumerate(grants[1:], 1):
        exact(grant, (0, 0, 2, frame, 0, 4, 1, 3), "consumed child read grant")
    switches = trace["frames"]
    exact(
        [r["target"] for r in switches],
        [0] + [f for j in range(1, n + 1) for f in (j, 0)],
        "actual parent and child installs",
    )
    exact(
        [(r["frame"], r["kcall"]) for r in trace["requests"]],
        [s for j in range(1, n + 1) for s in ((0, 1), (j, 2))] + [(0, 2)],
        "CALL / RETURN sequence",
    )
    exact(trace["restore_routes"], {"restore.fast": n} if n else {}, "verified restore route")
    exact(
        (trace["revocation_resolved"], trace["restore_resolved"]), (True, True), "resolved return boundaries"
    )
    costs = defaultdict(Counter)
    for leaf in trace["leaves"]:
        if leaf["comparison"]:
            costs[leaf["request"]][leaf["comparison"]] += leaf["end_ns"] - leaf["start_ns"]
    exact(
        {k: sum(c[k] for c in costs.values()) for k in THREE},
        {k: trace["comparison_ns"].get(k, 0) for k in THREE},
        "per-call disjoint time",
    )
    root = switches[0]
    seen_views = {root["view"]}
    if separate:
        entries = [r for r in trace["entries"] if r["phase"] == "restore.fast"]
        for j in range(n):
            enter, back = switches[2 * j + 1 : 2 * j + 3]
            exact(
                (enter["source"], back["source"], back["view"], entries[j]["frame"]),
                (0, j + 1, root["view"], j + 1),
                "return to original parent",
            )
            if enter["view"] in seen_views:
                raise ValueError("child reused a retired read view")
            seen_views.add(enter["view"])
            row = meta | {
                "call": j + 1,
                "object": obj["object_id"],
                "version": obj["version"],
                "size": obj["length"],
                "root_frame": 0,
                "root_view": root["view"],
                "child_frame": j + 1,
                "child_view": enter["view"],
                "child_grant": j + 1,
                "child_grant_status": "Consumed",
                "return_view": back["view"],
                "restore_route": "verified-parent",
                "call_request": 2 * j,
                "return_request": 2 * j + 1,
                "restore_call_site": hex(entries[j]["from_pc"]),
            }
            exact(set(costs[2 * j]), {"authorization"}, "CALL owns authorization")
            exact(
                set(costs[2 * j + 1]), {"revocation", "restore"}, "child RETURN owns revocation/restoration"
            )
            tables["calls"].append(row | {k + "_ns": costs[2 * j][k] + costs[2 * j + 1][k] for k in THREE})
    else:
        group = group_targets(user, *export)
        exact(len(group), 8, "executed group calls")
        for j, call in enumerate(group, 1):
            exact(
                (call["frame"], call["view"], call["boundary"]),
                (0, root["view"], "return"),
                "group call in root frame",
            )
            tables["calls"].append(
                meta
                | {
                    "call": j,
                    "object": obj["object_id"],
                    "version": obj["version"],
                    "size": obj["length"],
                    "root_frame": 0,
                    "root_view": root["view"],
                    "guest_source_pc": hex(call["source_pc"]),
                    "guest_target_pc": hex(call["function_pc"]),
                    "guest_inclusive_ns": call["inclusive_ns"],
                    "guest_exclusive_ns": call["exclusive_ns"],
                    "authorization_ns": 0,
                    "revocation_ns": 0,
                    "restore_ns": 0,
                }
            )


def host_duplicates(meta, calls, frames, tables):
    previous = {}
    instants = [f["at_ns"] for f in frames]
    for row in calls:
        if row["function"] != "CallGateConfig::validate_kernel_services":
            continue
        key = (row["argument"], row["revision"])
        old = previous.get(key)
        if old:
            tables["repeated-view-checks"].append(
                meta
                | {
                    "view": key[0],
                    "access_revision": key[1],
                    "previous_site": old["line"],
                    "site": row["line"],
                    "previous_frame": old.get("frame"),
                    "frame": row.get("frame"),
                    "previous_end_ns": old["end_ns"],
                    "start_ns": row["start_ns"],
                    "inclusive_ns": row["inclusive_ns"],
                    "exclusive_ns": row["exclusive_ns"],
                    "context_installs_between": sum(old["end_ns"] <= t <= row["start_ns"] for t in instants),
                }
            )
        previous[key] = row


def trap_sites(pc, trace, sparse):
    """Fine trap records hold source_pc. Bind the view revision in the matching sparse USER gate."""
    windows = pc["vm"]["windows"]
    starts = [e for e in sparse["events"] if e[1] == 2 and e[2]]
    transitions = [w for prev, w in itertools.pairwise(windows) if prev["kind"] == "host.user_ecall"]
    exact(len(starts), len(trace["requests"]), "USER gate count")
    exact(len(transitions), len(starts), "fine trap count")
    checks = [h for h in sparse["host_calls"] if h["function"] == "CallGateConfig::validate_kernel_services"]
    for start, r, w in zip(starts, trace["requests"], transitions):
        exact(
            (w["kind"], w["frame"], w["operation"], w["trap_cause"], start[3]),
            ("kernel.service", r["frame"], r["kcall"], r["trap_cause"], r["kcall"]),
            "retired USER trap site",
        )
        match = [h for h in checks if start[0] <= h["start_ns"] <= h["end_ns"] <= r["at_ns"]]
        exact(len(match), 1, "one revision check inside this USER gate")
        exact(match[0]["argument"], w["view"], "validated and executing USER view")
        yield {"guest_ecall_pc": hex(w["pc"]), "view": w["view"], "access_revision": match[0]["revision"]}


def diagnose(out, cfg, case, arm, catalog, export, checked, tables):
    base = out / "diagnosis" / case / arm
    proto = case_protocol(cfg, case)
    oracle, _ = inspect_process(out, cfg, case, arm, "oracle", base / "oracle")
    sparse_raw, sparse = inspect_process(out, cfg, case, arm, "sparse", base / "sparse")
    fine_raw, _ = inspect_process(out, cfg, case, arm, "fine", base / "fine")
    user_raw, user = inspect_process(out, cfg, case, arm, "user", base / "user")
    pilot, production = inspect_process(out, cfg, case, arm, "production", out / "baseline" / case / arm)
    ref = canonical(pilot, proto)
    for replay in (sparse_raw, fine_raw, user_raw):
        exact(canonical(replay, proto), ref, "production and diagnostic full receipts and endpoints")
    oracle_ref = canonical(oracle, proto)
    exact([r[1] for r in oracle_ref[0]], [r[1] for r in ref[0]], "independent canonical receipts")
    if case == COIN:
        exact(receipt_projection(oracle), receipt_projection(pilot), "independent payment states and fees")
        endpoints = payment_outcome(oracle)
        controls = ("gas_accounts_genesis", "objects_genesis")
    else:
        exact(oracle_ref, ref, "independent T6 state")
        endpoints = outcome(oracle, get(out / "inputs" / case / "selected.json")["cells"][0])
        controls = ("measurement_start_state", "resource_limit")
    shared = (endpoints, {k: oracle[k] for k in ("configuration", "backend", "kernel_sha256", *controls)})
    header, *pcs = map(json.loads, (base / "fine/fine.jsonl").read_text().splitlines())
    exact(
        (header["detail"], header["symbols_sha256"], header["driver_sha256"]),
        ("symbols", cfg["symbols"], cfg["drivers"]["fine"]),
        "fine identities",
    )
    exact([p["id"] for p in pcs], [c["tx"] for c in sparse], "independent fine transactions")
    for i, (p, c, u, pc, row) in enumerate(zip(production, sparse, user, pcs, oracle["transactions"])):
        meta = {"case": case, "arm": arm, "ordinal": i, "tx": c["tx"]}
        rc = row["receipt"]
        exact(
            (pc["gas"], pc["instructions"], pc["receipt"], u["tx"], p["tx"]),
            (rc["gas_consumed"], rc["native_instructions"], rc["raw_status"], pc["id"], pc["id"]),
            "meter and transaction",
        )
        if row.get("transaction_hex"):
            exact(
                pc["input_sha256"],
                hashlib.sha256(bytes.fromhex(row["transaction_hex"])).hexdigest(),
                "exact payment input",
            )
        _, history, _ = checked(header, pc)
        t = explain(c, catalog, function_calls=True)
        ledger = account(t, pc)
        windows = [w for w in pc["vm"]["windows"] if w["kind"] == "guest.execute"]
        exact(
            [(w["frame"], w["slot"], w["view"]) for w in windows],
            [(f["target"], f["slot"], f["view"]) for f in t["frames"]],
            "sparse and fine installations",
        )
        frames, gap = frame_intervals(c["sparse"]["events"], history, t["vm_ns"])
        tables["frames"].extend(meta | f for f in frames)
        host = ordered_host_calls(c["sparse"]["host_calls"], t["leaves"])
        host_duplicates(meta, host, t["frames"], tables)
        tables["host-calls"].extend(meta | h for h in host)
        for fn in t["function_calls"]:
            if not 0 <= fn["exclusive_ns"] <= fn["inclusive_ns"]:
                raise ValueError("non-nested kernel function")
            if fn["parent"] is not None:
                parent = t["function_calls"][fn["parent"]]
                if not parent["start_ns"] <= fn["start_ns"] <= fn["end_ns"] <= parent["end_ns"]:
                    raise ValueError("crossing kernel call")
        tables["functions"].extend(function_table(meta, t["function_calls"], "kernel-rv32"))
        tables["functions"].extend(function_table(meta, host, "host-rust"))
        exact(u["sparse"]["user_calls"], True, "USER tracing")
        ut = explain(u, catalog)
        exact(
            [(f["source"], f["target"], f["view"]) for f in ut["frames"]],
            [(f["source"], f["target"], f["view"]) for f in t["frames"]],
            "USER trace switches",
        )
        guest, times, unseen = guest_calls(u["sparse"]["events"])
        exact(sum(times.values()), ut["buckets_ns"].get("guest", 0), "USER partition")
        exact(
            [(r["frame"], r["kcall"]) for r in ut["requests"]],
            [(r["frame"], r["kcall"]) for r in ledger["requests"]],
            "requests across diagnostic clocks",
        )
        sites = (
            payment_sites(row, ledger["requests"]) if case == COIN and i else ({} for _ in ledger["requests"])
        )
        evidence = list(trap_sites(pc, t, c["sparse"]))
        for req, trap, site, mapping in zip(ledger["requests"], ut["requests"], sites, evidence):
            fields = {k: req[k] for k in ("index", "frame", "parent_frame", "operation", "kcall", "function")}
            stack = [
                g
                for g in guest
                if g["frame"] == trap["frame"] and g["start_ns"] <= trap["at_ns"] < g["end_ns"]
            ]
            path = " / ".join(f"{g['source_pc']:#x}>{g['function_pc']:#x}" for g in stack)
            tables["requests"].append(
                meta
                | fields
                | site
                | mapping
                | {
                    "guest_call_path": path,
                    "kernel_ns": sum(req["phases_ns"].values()),
                    "host_hcall_ns": sum(req["hcalls_ns"].values()),
                }
            )
        tables["functions"].extend(
            function_table(
                meta,
                [
                    {
                        "frame": g["frame"],
                        "function": hex(g["function_pc"]),
                        "from_pc": g["source_pc"],
                        "to_pc": g["function_pc"],
                        "closed_by": g["boundary"],
                        "inclusive_ns": g["inclusive_ns"],
                        "exclusive_ns": g["exclusive_ns"],
                    }
                    for g in guest
                ],
                "guest-rv32-active",
            )
        )
        for frame, ns in times.items():
            tables["guest-coverage"].append(
                meta | {"frame": frame, "active_user_ns": ns, "unattributed_ns": unseen[frame]}
            )
        for (phase, group), ns in stage_costs(t).items():
            tables["stages"].append(meta | {"phase": phase, "comparison": group, "exclusive_ns": ns})
        if i:
            if case == COIN:
                record_payment(meta, row, tables)
            else:
                domain_calls(meta, t, observation(rc), guest, export, oracle["object_before"], tables)
        outer = direct(c)["vm_ns"]
        fee = canonical_receipt(rc)["fee"]
        tables["transactions"].append(
            meta
            | dict(
                role=row["role"],
                status=rc["raw_status"],
                input_sha256=pc["input_sha256"],
                gas=pc["gas"],
                fee=fee["amount"] if fee else None,
                instructions=pc["instructions"],
                pilot_service_ns=direct(p)["service_ns"],
                pilot_vm_ns=direct(p)["vm_ns"],
                sparse_vm_ns=outer,
                sparse_loop_ns=t["vm_ns"],
                sparse_vm_outside_loop_ns=outer - t["vm_ns"] if outer is not None else None,
                kernel_ns=ledger["kernel_ns"],
                guest_ns=t["buckets_ns"].get("guest", 0),
                host_gate_ns=t["buckets_ns"].get("host", 0),
                kernel_unclassified_ns=ledger["residual_ns"],
                outside_installed_frames_ns=gap,
                frames=len(frames),
                installs=len(t["frames"]),
                requests=len(ledger["requests"]),
                **{k + "_ns": t["comparison_ns"].get(k, 0) for k in THREE},
            )
        )
    return ref, shared


def stage_costs(trace):
    result = Counter()
    for leaf in trace["leaves"]:
        result[leaf["phase"], leaf["comparison"]] += leaf["end_ns"] - leaf["start_ns"]
    exact(sum(result.values()), trace["vm_ns"], "disjoint leaf partition")
    return result


def payment_sites(row, requests):
    """Join the contract's observed order to its independently verified wallet and child."""
    ops = [r["operation"] for r in requests]
    exact(
        [op for op in ops if not op.startswith("Context.")],
        [
            "Coin.Bind",
            "Coin.Amount",
            "Coin.Split",
            "Coin.Amount",
            "Coin.Amount",
            "Coin.Transfer",
            "KCALL_EVENT",
            "KCALL_RETURN",
        ],
        "coin_pay_change operation order",
    )
    wallet = row["imports"][0]["id"]
    (child,) = row["receipt"]["created_objects"]
    amount_sites = iter(
        [
            ("wallet.value before split", wallet),
            ("payment.value", child),
            ("wallet.value after split", wallet),
        ]
    )
    fixed = {
        "Coin.Bind": ("Coin::load", wallet),
        "Coin.Split": ("wallet.split", wallet),
        "Coin.Transfer": ("public_transfer", child),
        "KCALL_EVENT": ("event", None),
        "KCALL_RETURN": ("coin_pay_change return", None),
    }
    first_bind = ops.index("Coin.Bind")
    for i, op in enumerate(ops):
        if op == "Coin.Amount":
            site, obj = next(amount_sites)
        elif op.startswith("Context."):
            site, obj = (
                ("caller sender authentication" if i < first_bind else "context_with_valid_sender"),
                None,
            )
        else:
            site, obj = fixed[op]
        yield {"contract_site": site, "ledger_object": obj}


def warm_metrics(raw, clocks, warm):
    stat = panel()["sequence_statistics"](raw)
    whole = raw["workload_id"] == "business"
    rows = raw["transactions"]
    start = "transaction_start_ns" if whole else "service_start_ns"
    end = "transaction_end_ns" if whole else "service_end_ns"
    window = rows[warm[-1]][end] - rows[warm[0]][start]
    rate = len(warm) * 1e9 / window
    exact(rate, stat["warm_transaction_tps" if whole else "warm_tps"], "original panel throughput window")
    clocks = [direct(clocks[j]) for j in warm]
    return {
        "tps": rate,
        "window_ns": window,
        "service_ns": statistics.mean(c["service_ns"] for c in clocks),
        "vm_ns": statistics.mean(c["vm_ns"] for c in clocks),
        "panel_service_ns": stat["warm_ms"] * 1e6,
        "end_to_end_ns": statistics.mean(rows[j][end] - rows[j][start] for j in warm),
        "cold_ns": rows[1][end] - rows[1][start],
        "gas": stat["warm_gas"],
        "instructions": stat["warm_instructions"],
    }


def compare(out, cfg, refs, tables):
    import numpy as np

    warm = {}
    for b, case, arm in cfg["schedule"]:
        raw, clocks = inspect_process(
            out, cfg, case, arm, "production", out / "blocks" / f"{b:02d}" / case / arm
        )
        exact(canonical(raw, case_protocol(cfg, case)), refs[case, arm], "formal receipts and ledger")
        warm[b, case, arm] = warm_metrics(raw, clocks, cfg["warm_invocations"])
        for i, (c, row) in enumerate(zip(clocks, raw["transactions"])):
            r = canonical_receipt(row["receipt"])
            tables["blocks"].append(
                dict(
                    block=b,
                    case=case,
                    arm=arm,
                    process=raw["process_instance_id"],
                    ordinal=i,
                    warm=i in cfg["warm_invocations"],
                    role=row["role"],
                    **direct(c),
                    service_start_ns=row["service_start_ns"],
                    service_end_ns=row["service_end_ns"],
                    transaction_start_ns=row.get("transaction_start_ns"),
                    transaction_end_ns=row.get("transaction_end_ns"),
                    instructions=r["native_instructions"],
                    gas=r["gas_consumed"],
                    fee=r["fee"]["amount"] if r["fee"] else None,
                )
            )
    for cohort, (left, right) in PAIRS.items():
        changes = []
        for b in range(cfg["blocks"]):
            a, z = warm[(b, *left)], warm[(b, *right)]
            pct = (z["tps"] / a["tps"] - 1) * 100
            changes.append(pct)
            tables["paired-blocks"].append(
                dict(
                    cohort=cohort,
                    block=b,
                    left_first=cfg["schedule"].index([b, *left]) < cfg["schedule"].index([b, *right]),
                    tps_change_pct=pct,
                    **{
                        prefix + "_" + k: v
                        for prefix, arm in (("left", a), ("right", z))
                        for k, v in arm.items()
                    },
                )
            )
        mid, lo, hi = interval(changes, np.random.default_rng(cfg["seed"]), stat=statistics.median)
        tables["comparison"].append(
            dict(
                cohort=cohort,
                left="/".join(left),
                right="/".join(right),
                pairs=len(changes),
                tps_change_pct=mid,
                ci95_low_pct=lo,
                ci95_high_pct=hi,
                **{
                    prefix + "_" + k: statistics.median(warm[(b, *arm)][k] for b in range(cfg["blocks"]))
                    for prefix, arm in (("left", left), ("right", right))
                    for k in warm[(0, *arm)]
                },
            )
        )


def check_records(out, cfg):
    schedule = order(cfg["blocks"])
    exact(cfg["schedule"], schedule, "frozen paired order")
    exact((cfg["warm_invocations"], cfg["resamples"]), (list(range(4, 9)), 12000), "registered statistics")
    exact(digest(out / "user-edges.json"), cfg["user_edges"], "USER edge map")
    exact(
        get(out / "user-edges.json"),
        get(out / "edges.json") | {"record_user_calls": True},
        "same Kernel boundaries",
    )
    for mode, sha in cfg["drivers"].items():
        exact(digest(out / "build/native" / mode / "driver"), sha, "frozen " + mode + " binary")
    last = cfg["created_ns"]
    seconds = Counter()
    processes = set()
    stages = [("baseline", out / "baseline" / c / a) for c, a in ARMS]
    stages += [
        ("diagnosis", out / "diagnosis" / c / a / m)
        for c, a in ARMS
        for m in ("sparse", "fine", "oracle", "user")
    ]
    stages += [("blocks", out / "blocks" / f"{b:02d}" / c / a) for b, c, a in schedule]
    for phase, d in stages:
        proc = get(d / "process.json")
        identity = get(d / "raw.json")["process_instance_id"]
        if identity in processes or not last <= proc["started_ns"] < proc["ended_ns"]:
            raise ValueError("duplicate, overlapping or out-of-order process")
        processes.add(identity)
        last = proc["ended_ns"]
        seconds[phase] += (last - proc["started_ns"]) / 1e9
    return seconds


def check_recovery(out, cfg, tables):
    from e09_coin_oracle import verify_data

    d = out / "recovery"
    rec = get(d / "process.json")
    recorded_root = Path(get(out / "inputs" / COIN / "after/request.json")["kernel"]).parent.parent
    original = recorded_root / "recovery"
    exact(rec["exit"], 0, "recovery process")
    check_snapshot(cfg["topology"], rec["before"])
    check_snapshot(cfg["topology"], rec["after"])
    exact(
        rec["argv"],
        list(
            map(
                str,
                [
                    "taskset",
                    "-c",
                    cfg["cpu"],
                    original / "driver",
                    recorded_root / "inputs/kernel.elf",
                    original / "smoke.bpa",
                    original / "spec.json",
                    original / "raw.json",
                ],
            )
        ),
        "recovery command",
    )
    for name, sha in rec["files"].items():
        exact(digest(d / name), sha, "recovery " + name)
    exact(digest(d / "smoke.bpa"), rec["original_bpa"], "original recovery guest")
    raw, spec = get(d / "raw.json"), get(d / "spec.json")
    exact((raw["seed"], raw["iteration"]), (cfg["seed"], 0), "recovery seed")
    result = verify_data(
        raw,
        spec,
        get(d / "prices.json"),
        {"artifacts": {"kernel.elf": cfg["kernel"], "smoke.bpa": rec["original_bpa"]}},
    )
    for scale in raw["scales"]:
        for row in scale["variants"][0]["transactions"]:
            rc = row["receipt"]
            tables["recovery"].append(
                {
                    "rounds": scale["rounds"],
                    "step": row["name"],
                    "tx": rc["transaction"],
                    "status": rc["status"],
                    "changed": rc["changed"],
                    "created": rc["created"],
                    "deleted": rc["deleted"],
                    "events": len(rc["events"]),
                    "gas": rc["gas"],
                    "fee": (rc["fee"] or {}).get("amount"),
                    "objects_equal": row["before"]["objects"] == row["after"]["objects"],
                }
            )
    return result["semantic_sha256"], (rec["ended_ns"] - rec["started_ns"]) / 1e9


def check_original_payment(out, cfg, expected):
    _, selected, req = original_payment_input(out)
    exact(digest(out / "reference/guest.bpa"), req["bpa_sha256"], "archived panel Coin")
    directory = out / "reference/oracle"
    raw, _ = inspect_process(
        out, cfg, COIN, "before", "oracle", directory, recovery=(selected["cells"][0], selected, req)
    )
    exact(payment_outcome(raw), expected, "original panel and rebuilt SDK guest business outcome")
    base = get(out / "diagnosis" / COIN / "before/oracle/raw.json")
    for a, b in zip(raw["transactions"][1:], base["transactions"][1:]):
        first, second = canonical_receipt(a["receipt"]), canonical_receipt(b["receipt"])
        for field in ("gas_consumed", "fee", "native_instructions", "kcalls", "hcalls", "copied_bytes"):
            exact(first[field], second[field], "original payment " + field)
    proc = get(directory / "process.json")
    return (proc["ended_ns"] - proc["started_ns"]) / 1e9


def show(out, cfg, case, arm, block, ordinal):
    checked = runpy.run_path(str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))["checked"]
    tables = defaultdict(list)
    export = group_export(out / "inputs" / D2) if case == D2 else None
    ref, _ = diagnose(out, cfg, case, arm, get(out / "edges.json"), export, checked, tables)
    raw, clocks = inspect_process(
        out, cfg, case, arm, "production", out / "blocks" / f"{block:02d}" / case / arm
    )
    exact(canonical(raw, case_protocol(cfg, case)), ref, "displayed production and diagnostic receipts")
    print(
        json.dumps(
            dict(
                case=case,
                arm=arm,
                block=block,
                ordinal=ordinal,
                production=direct(clocks[ordinal]),
                **{
                    name: [r for r in tables[name] if r["ordinal"] == ordinal]
                    for name in ("transactions", "calls", "coin-ledger", "requests", "frames", "functions")
                },
            ),
            indent=2,
        )
    )


def review(out, cfg, pub):
    from e06_domain_payment_figure import render

    start = time.monotonic()
    tables = defaultdict(list)
    seconds = check_records(out, cfg)
    checked = runpy.run_path(str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))["checked"]
    catalog = get(out / "edges.json")
    export = group_export(out / "inputs" / D2)
    shared, refs = {}, {}
    for c, a in ARMS:
        refs[c, a], shared[c, a] = diagnose(out, cfg, c, a, catalog, export, checked, tables)
    exact(shared[D1, "native"], shared[D2, "native"], "paired native read-only outcome")
    exact(
        shared[COIN, "before"],
        shared[COIN, "after"],
        "cross-SDK wire inputs, business effects, events and balances",
    )
    compare(out, cfg, refs, tables)
    seconds["original_payment_reference"] = check_original_payment(out, cfg, shared[COIN, "before"][0])
    recovery, seconds["recovery"] = check_recovery(out, cfg, tables)
    pub.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        suffix = ".csv.gz" if name in ("functions", "host-calls", "requests", "stages") else ".csv"
        save_csv(pub / (name + suffix), rows)
    render(pub, tables)
    seconds["review"] = time.monotonic() - start
    seconds["payment_guest_builds"] = sum(
        get(out / "inputs" / COIN / v / "build.json")["seconds"] for v in ("before", "after")
    )
    put(
        pub / "verification.json",
        {
            "status": "PASS",
            "plan_sha256": digest(out / "plan.json"),
            "kernel": cfg["kernel"],
            "drivers": cfg["drivers"],
            "timing_seconds": seconds,
            "production_blocks": cfg["blocks"],
            "formal_receipts": len(tables["blocks"]),
            "diagnostic_receipts": 4 * len(tables["transactions"]),
            "recovery_semantic_sha256": recovery,
            "paired_read_only_outcome": True,
            "paired_payment_wire_and_business_outcome": True,
            "original_payment_receipts": 9,
            "independent_payment_fee_oracle": True,
            "disjoint_kernel_guest_host_and_frame_residuals": True,
            "d2_export_rva": hex(export[0]),
            "d2_direct_elf_calls": [[hex(a), hex(b)] for a, b in export[1]],
            "rows": {k: len(v) for k, v in tables.items()},
        },
    )
