"""Paper source tables from verified E06 transactions. Each time column has one clock."""

import csv
from collections import Counter, defaultdict
from pathlib import Path

from e05_experiment import write
from e06_accounting import COIN
from e06_boundaries import COIN_DETAIL

FIGURE = ("minimal", "d1-eight", "g4-split-use-merge-8", "g5-n64", "g6-reuse")


def table(path, fields, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def representative(rows):
    # G3 calls its identical invocations 'sample'; skip its first (cold) sample.
    warm = [r for r in rows if r["role"] == "measure"]
    if not warm:
        warm = [r for r in rows if r["role"] == "sample"][1:]
    if not warm:
        raise ValueError("no predeclared warm invocation")
    return warm[-1]["ordinal"]


def check_placement(case, row):
    """Guard the two placement examples even if all three modes agree on a wrong route."""
    a = row["accounting"]
    if case == "g3-mixed-1m":
        matching = [
            m for m in a["modules"] if m["role"] == "security" and m["kcall"] == 1 and m["frame"] == 0
        ]
        if len(matching) != 1 or matching[0]["exported_entries"] != 8:
            raise ValueError("G3 requires eight CALLs through its independent SECURITY module")
    elif case == "g4-split-use-merge-8":
        operations = Counter(r["operation"] for r in a["requests"])
        entries = Counter(
            COIN.get(e["kcall"]) for e in row["sparse"]["entries"] if e["phase"] == "coin.request"
        )
        if any(operations["Coin." + op] != 8 or entries[op] != 8 for op in ("Split", "Join")):
            raise ValueError("G4 A requires eight Coin Split/Join pairs through the core provider")
        if any(m["role"] == "function" and m["kcall"] in (0x434F0104, 0x434F0105) for m in a["modules"]):
            raise ValueError("G4 A unexpectedly executed an independent FUNCTION for Split/Join")


def export(directory, profiles, *, ordinals=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    transactions, costs, requests, modules, operations, comparisons = [], [], [], [], [], []
    gaps = []
    for case, rows in profiles.items():
        ix = representative(rows) if ordinals is None else ordinals[case]
        if ordinals is None:
            check_placement(case, rows[ix])
        for row in rows:
            prod, a, trace = row["production"], row["accounting"], row["sparse"]
            key = dict(case=case, ordinal=row["ordinal"], tx=prod["tx"], role=row["role"])
            kernel = a["kernel_ns"]
            cache = (row.get("pc_run") or {}).get("artifact_cache") or {}
            transactions.append(
                dict(
                    **key,
                    selected=row["ordinal"] == ix,
                    production_service_ns=prod["service_ns"],
                    production_vm_ns=prod["vm_ns"],
                    sparse_vm_ns=trace["vm_ns"],
                    sparse_kernel_ns=kernel,
                    sparse_guest_ns=trace["buckets_ns"].get("guest", 0),
                    sparse_host_gate_ns=trace["buckets_ns"].get("host", 0),
                    sparse_unclassified_ns=a["residual_ns"],
                    unclassified_pct=100 * a["residual_ns"] / kernel if kernel else None,
                    sparse_wrapper_remainder_ns=sum(a["wrapper_remainder_ns"].values()),
                    exported_module_entries=len(trace["module_entries"]),
                    fine_cache_hits=cache.get("hits"),
                    fine_cache_identity_hits=cache.get("identity_hits"),
                    fine_cache_misses=cache.get("misses"),
                    fine_parse_ns=cache.get("parse_ns"),
                    fine_prelink_ns=cache.get("prelink_ns"),
                    retired=(row.get("pc_run") or {}).get("retired"),
                    gas=(row.get("pc_run") or {}).get("gas"),
                )
            )
            if "unclassified_intervals" in trace:
                coin_detail = sum(a["leaves_ns"].get(name, 0) for name in COIN_DETAIL)
                transactions[-1].update(
                    sparse_unclassified_before_boundaries_ns=trace["unclassified_before_boundaries_ns"],
                    sparse_coin_wrapper_split_ns=coin_detail,
                    sparse_coin_wrapper_remaining_ns=a["leaves_ns"].get("coin.request", 0),
                )
                gaps.extend(dict(**key, **gap) for gap in trace["unclassified_intervals"])
            for phase in ("authorization", "revocation", "restore"):
                resolved = trace.get(
                    {"revocation": "revocation_resolved", "restore": "restore_resolved"}.get(phase), True
                )
                comparisons.append(
                    dict(
                        **key,
                        mechanism=phase,
                        resolved=resolved,
                        sparse_diagnostic_ns=trace["comparison_ns"].get(phase) if resolved else None,
                    )
                )
            for level, values in (("family", a["families_ns"]), ("leaf", a["leaves_ns"])):
                for name, ns in values.items():
                    costs.append(dict(**key, level=level, mechanism=name, sparse_exclusive_ns=ns))
            by_op = defaultdict(Counter)
            for r in a["requests"]:
                op = by_op[r["kcall"], r["operation"], r["trap_cause"]]
                op.update(
                    requests=1,
                    sparse_kernel_ns=sum(r["phases_ns"].values()),
                    sparse_hcall_ns=sum(r["hcalls_ns"].values()),
                    sparse_module_body_ns=sum(
                        v for k, v in r["phases_ns"].items() if k.startswith("module.")
                    ),
                )
                for kind, values in (("kernel", r["phases_ns"]), ("host_hcall", r["hcalls_ns"])):
                    # Retain even a trap with no attributed Kernel interval.
                    for name, ns in values.items() or ([("", 0)] if kind == "kernel" else []):
                        requests.append(
                            dict(
                                **key,
                                request=r["index"],
                                frame=r["frame"],
                                parent_frame=r["parent_frame"],
                                contract=r["contract"],
                                function=r["function"],
                                kcall=r["kcall"],
                                operation=r["operation"],
                                trap_cause=r["trap_cause"],
                                clock_scope=kind,
                                mechanism=name,
                                sparse_ns=ns,
                            )
                        )
            for (number, name, cause), vals in by_op.items():
                operations.append(dict(**key, kcall=number, operation=name, trap_cause=cause, **vals))
            for m in a["modules"]:
                fields = dict(m)
                fields["module_role"] = fields.pop("role")
                modules.append(dict(**key, **fields))
    base = ["case", "ordinal", "tx", "role"]
    table(
        directory / "transactions.csv",
        list(dict.fromkeys(k for row in transactions for k in row)),
        transactions,
    )
    if any("sparse_unclassified_before_boundaries_ns" in row for row in transactions):
        table(
            directory / "unclassified-intervals.csv",
            base
            + [
                "start_ns",
                "end_ns",
                "frame",
                "kcall",
                "request",
                "previous",
                "following",
                "start_edge",
                "end_edge",
            ],
            gaps,
        )
    table(directory / "kernel-costs.csv", base + ["level", "mechanism", "sparse_exclusive_ns"], costs)
    table(
        directory / "requests.csv",
        base
        + [
            "request",
            "frame",
            "parent_frame",
            "contract",
            "function",
            "kcall",
            "operation",
            "trap_cause",
            "clock_scope",
            "mechanism",
            "sparse_ns",
        ],
        requests,
    )
    # Role here labels the transaction; module_role labels the image.
    # Keep the empty table with its schema for a workload with no independent modules.
    fields = base + [
        "frame",
        "parent_frame",
        "contract",
        "function",
        "handle",
        "entry",
        "kcall",
        "operation",
        "module_role",
        "module_id",
        "exported_entries",
        "sparse_self_ns",
        "fine_pc_ns",
        "fine_windows",
    ]
    table(directory / "modules.csv", fields, modules)
    table(
        directory / "operations.csv",
        base
        + [
            "kcall",
            "operation",
            "trap_cause",
            "requests",
            "sparse_kernel_ns",
            "sparse_hcall_ns",
            "sparse_module_body_ns",
        ],
        operations,
    )
    table(
        directory / "comparisons.csv",
        base + ["mechanism", "resolved", "sparse_diagnostic_ns"],
        comparisons,
    )
    selected = {r["case"]: r for r in transactions if r["selected"]}
    gate = {case: selected[case]["unclassified_pct"] for case in FIGURE if case in selected}
    eligible = len(gate) == len(FIGURE) and all(x is not None and x < 5 for x in gate.values())
    write(
        directory / "coverage.json",
        dict(
            denominator="sparse Kernel exclusive ns per selected transaction",
            threshold_pct=5,
            unclassified_pct=gate,
            all_five_below_threshold=eligible,
            representative_rule="last measure, or last non-first sample for G3",
            residual="outside an identified boundary; wrapper remainder is known-owner composite work",
            interpretation="diagnostic shares; production stage estimates require their own calibration",
        ),
    )
    return selected
