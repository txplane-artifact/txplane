"""Predeclare the test cohort and analyze paired process blocks for the E09 PGO study."""
import csv
import hashlib
import math
import random
import statistics
import subprocess
import struct
from datetime import datetime
from collections import defaultdict
from pathlib import Path

import e09_cases
from e09_executor import digest, now, read, write
from e01_build import sha


def kernel_image_sha256(path):
    """Identify exactly the RV32 entry point, ABI, load layout and segment contents."""
    data = path.read_bytes()
    if len(data) < 52 or data[:7] != b"\x7fELF\x01\x01\x01" or struct.unpack_from("<HHI", data, 16) != (2, 243, 1):
        raise ValueError("expected a little-endian RV32 executable Kernel")
    table = struct.unpack_from("<I", data, 28)[0]
    size, count = struct.unpack_from("<HH", data, 42)
    if size != 32 or table < 52 or table + size * count > len(data):
        raise ValueError("invalid Kernel program header table")
    # e_ident through e_entry, plus e_flags. Section tables and nonloaded debug strings are outside the VM.
    result = hashlib.sha256(data[:28] + data[36:40])
    segments = 0
    for index in range(count):
        kind, offset, va, pa, length, memory, flags, align = struct.unpack_from("<8I", data, table + index * size)
        if kind == 1:
            if length > memory or offset + length > len(data):
                raise ValueError("invalid Kernel load segment")
            result.update(struct.pack("<6I", va, pa, length, memory, flags, align))
            result.update(data[offset:offset+length])
            segments += 1
    if not segments:
        raise ValueError("Kernel has no load segments")
    return result.hexdigest()


def successful(spec):
    return [s["name"] for s in spec["steps"] if s["expect"] == "commit" or
            (isinstance(s["expect"], dict) and "failure" not in s["expect"])]


def select(root, args, bundle):
    cohort = e09_cases.toml(args.cohort)["holdout"] if args.cohort else {}
    if args.cohort and args.case:
        raise ValueError("choose a cohort manifest or explicit --case selections")
    requested = cohort.get("cases", args.case if args.case else list(e09_cases.CATALOG))
    if not requested or len(requested) != len(set(requested)) or not set(requested) <= e09_cases.CATALOG.keys():
        raise ValueError("unknown, empty or duplicate holdout candidate")
    tuned = set(bundle["training"]["tuning_cases"]) | set(cohort.get("tuning_cases", []))
    tuned_members = {tuple(sorted(e09_cases.members(case))) for case in tuned if case in e09_cases.CATALOG}
    training = set(bundle["training"]["cases"])
    entries = {}
    freeze_time = datetime.fromisoformat(bundle["frozen_at"])
    resolved = now()
    known_members = {tuple(sorted(x["members"])) for x in bundle["known_cases"].values()}
    known_specs = {x["spec"] for x in bundle["known_cases"].values()}
    for case in requested:
        row = e09_cases.CATALOG[case]
        app = row["application"]
        family = app.get("contract_family", case)
        ids = {case, family, *app["training_aliases"]}
        fingerprint = e09_cases.spec_digest(case)
        seen = (case in bundle["known_cases"] or tuple(sorted(app["members"])) in known_members or fingerprint in known_specs)
        reason = None
        if app["category"] == "baseline":
            reason = "foundation control"
        elif row["status"] != "ready" or case not in e09_cases.PRIMARY:
            reason = "no admitted production service protocol"
        elif ids & training:
            reason = "training overlap: " + ", ".join(sorted(ids & training))
        elif ids & tuned or tuple(sorted(app["members"])) in tuned_members:
            reason = "used for tuning: " + ", ".join(sorted(ids & tuned) or [case])
        path = "experiments/e09-application/" + row["manifest"]
        added = subprocess.check_output(["git", "log", "--reverse", "--diff-filter=A", "--format=%H %cI",
                                         "--", path], cwd=root, text=True).splitlines()
        change = added[0].split(maxsplit=1) if added else None
        observed = cohort.get("first_observed", {}).get(case)
        after_freeze = (observed is not None and not seen and change and datetime.fromisoformat(change[1]) > freeze_time and
                        change[0] != bundle["source_commit"] and subprocess.run(
                            ["git","merge-base","--is-ancestor",bundle["source_commit"],change[0]], cwd=root).returncode == 0)
        if observed:
            when = observed if isinstance(observed, datetime) else datetime.fromisoformat(observed)
            observed = when.isoformat()
            if when.tzinfo is None or when > datetime.fromisoformat(resolved):
                raise ValueError("first_observed must be a timezone-aware observation in the past")
            after_freeze = after_freeze and when >= freeze_time
        entries[case] = dict(family=family, category=app["category"], weight=app.get("input_weight", 1),
                             introduction=change, cohort="post-freeze" if after_freeze else "existing-or-unconfirmed",
                             contract=row["contract"], spec_sha256=fingerprint, members=app["members"],
                             training_aliases=app["training_aliases"],
                             known_at_freeze=seen, first_observed=observed,
                             exclusion=reason)
    return dict(schema="txplane.e09.cohort.v1", resolved_at=resolved, executor_frozen_at=bundle["frozen_at"],
                executor_sha256=sha(args.executors / "executor.json"), training=bundle["training"],
                tuning_cases=sorted(tuned), selection_sha256=sha(args.cohort) if args.cohort else None, cases=entries)


def bind_guests(cohort, artifacts, bundle):
    training_guest = {v["bpa_sha256"] for side in bundle["backends"].values() for v in side["inputs"].values()}
    for case, item in artifacts.items():
        entry = cohort["cases"][case]
        if sha(item["path"]/"spec.json") != entry["spec_sha256"]:
            raise ValueError("test input changed after cohort registration: " + case)
        ids = item["manifest"]["artifacts"]
        entry.update(kernel_sha256=ids["kernel.elf"], bpa_sha256=ids["smoke.bpa"],
                     success_operations=successful(item["spec"]))
        if entry["bpa_sha256"] in training_guest:
            entry["exclusion"] = "same Guest package as a training input"
        if not entry["success_operations"] or len(set(entry["success_operations"])) != len(entry["success_operations"]):
            raise ValueError("empty or duplicate successful operations: " + case)
    return [case for case, entry in cohort["cases"].items() if not entry["exclusion"]]


def schedule(cases, backends, phases, seed):
    rng = random.Random(seed)
    plan = []
    for phase, count in phases:
        orders = {}
        cells = [(backend, case) for backend in backends for case in cases]
        for cell in cells:
            choices = [("A", "B"), ("B", "A")] * (count // 2)
            if count % 2:
                choices.append(rng.choice([("A", "B"), ("B", "A")]))
            rng.shuffle(choices)
            orders[cell] = choices
        for block in range(count):
            rng.shuffle(cells)
            for backend, case in cells:
                for arm in orders[backend, case][block]:
                    plan.append((phase, block, backend, case, arm))
    return plan


def interval(values):
    ordered = sorted(values)
    return [ordered[int((len(ordered)-1)*p)] for p in (0.025, 0.975)]


def summarize(records, cohort, protocol, batch_for_family=None):
    expected = [tuple(x) for x in protocol["order"]]
    actual = [(r["phase"], r["block"], r["backend"], r["case"], r["arm"]) for r in records]
    if actual != expected or len(set(actual)) != len(actual):
        raise ValueError("missing, extra or reordered paired observations")
    groups = defaultdict(list)
    for case in protocol["cases"]:
        entry = cohort["cases"][case]
        if entry["exclusion"] or not math.isfinite(entry["weight"]) or entry["weight"] <= 0:
            raise ValueError("ineligible cohort member or invalid input weight")
        groups[entry["family"]].append(case)
    categories = {}
    for family, cases in groups.items():
        values = {cohort["cases"][c]["category"] for c in cases}
        if len(values) != 1:
            raise ValueError("input variants must share a business category")
        categories[family] = values.pop()
    cells, totals, witnesses = {}, [], {}
    for r in records:
        key = (r["phase"], r["block"], r["backend"], r["case"])
        if witnesses.setdefault(key, r["semantic_sha256"]) != r["semantic_sha256"]:
            raise ValueError("different business results across arms")
        ops = r["operations"]
        names = cohort["cases"][r["case"]]["success_operations"]
        successes = [o for o in ops if o["operation"] in names]
        if ([o["operation"] for o in successes] != names or any(o["status"] != "Committed" for o in successes)
                or any(type(o["elapsed_ns"]) is not int or o["elapsed_ns"] <= 0 for o in ops)):
            raise ValueError("invalid expected-success service window")
        total = sum(o["elapsed_ns"] for o in successes)
        cells[(*key, r["arm"])] = total
        totals.append(dict(phase=r["phase"], block=r["block"], backend=r["backend"], case=r["case"],
                           arm=r["arm"], successful_transactions=len(successes), sequence_transactions=len(ops),
                           success_ns=total, sequence_ns=sum(o["elapsed_ns"] for o in ops)))
    def ratios(backend, family, phase, blocks):
        members = groups[family]
        def service(block, arm):
            return sum(cohort["cases"][c]["weight"] * cells[phase, block, backend, c, arm] for c in members)
        return [service(i,"A") / service(i,"B") for i in range(blocks)]
    if protocol.get("calibration_only"):
        rows = []
        for backend in protocol["backends"]:
            for family in groups:
                values = ratios(backend, family, "measurement", protocol["blocks"])
                rows.append(dict(backend=backend, contract=family, blocks=len(values), paired_off_over_off=values,
                                 median=statistics.median(values), observed_range=[min(values),max(values)]))
        return dict(study_id="E09-PGO-HOLDOUT", phase="off/off pilot", smoke=protocol["smoke"],
                    paper_candidate=False, rows=rows, windows=totals)

    family_batch = batch_for_family or dict.fromkeys(groups, 0)
    batches = sorted(set(family_batch.values()))
    rows, aggregate = [], []
    for backend in protocol["backends"]:
        by_family = {f: ratios(backend, f, "measurement", protocol["blocks"]) for f in groups}
        point = {f: statistics.median(v) for f,v in by_family.items()}
        draws = defaultdict(list)
        geometric, balanced = [], []
        def category_mean(estimates):
            means = [statistics.geometric_mean(x for f,x in estimates.items() if categories[f] == cat)
                     for cat in sorted(set(categories.values()))]
            return statistics.geometric_mean(means)
        if not protocol["smoke"]:
            rng = random.Random(protocol["seed"])
            for _ in range(protocol["bootstrap_draws"]):
                # Families measured in the same block share its draw. Separate batches are independent.
                indices = {batch: rng.choices(range(protocol["blocks"]), k=protocol["blocks"])
                           for batch in batches}
                medians = {f: statistics.median(v[i] for i in indices[family_batch[f]])
                           for f,v in by_family.items()}
                for f,x in medians.items():
                    draws[f].append(x)
                geometric.append(statistics.geometric_mean(medians.values()))
                balanced.append(category_mean(medians))
        for f,x in point.items():
            ci = interval(draws[f]) if draws[f] else None
            verdict = ("smoke" if ci is None else "speedup" if ci[0] > 1 else "regression" if ci[1] < 1 else "uncertain")
            rows.append(dict(backend=backend, contract=f, category=categories[f], cases=groups[f],
                             speedup=x, ci95=ci, direction=verdict,
                             calibration_aa=ratios(backend, f, "calibration", protocol["calibration_blocks"])))
        selected = [r for r in rows if r["backend"] == backend]
        aggregate.append(dict(backend=backend, contracts=len(point), categories=len(set(categories.values())),
            geomean=statistics.geometric_mean(point.values()), ci95=interval(geometric) if geometric else None,
            category_equal_geomean=category_mean(point), category_equal_ci95=interval(balanced) if balanced else None,
            worst=min(point,key=point.get), point_above_one=sum(x>1 for x in point.values()),
            below_one=[f for f,x in point.items() if x<1],
            directions={k:sum(r["direction"]==k for r in selected) for k in ("speedup","regression","uncertain","smoke")}))
    return dict(study_id="E09-PGO-HOLDOUT", primary_claim=protocol.get("study_definition", {}).get("primary_claim","P1-Cost"),
                smoke=protocol["smoke"], measurement_valid=True, paper_candidate=False,
                **(dict(execution_mode=protocol["execution_mode"], formal_sampling_eligible=protocol["execution_mode"]=="normal") if "execution_mode" in protocol else {}),
                interval_scope="pointwise paired block bootstrap for this fixed cohort", rows=rows,
                aggregate=aggregate, windows=totals)


def publish(out, result):
    write(out / "summary.json", result)
    if result.get("phase") == "off/off pilot":
        with (out / "calibration.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["backend","contract","blocks","median_off_over_off","min","max"])
            for row in result["rows"]:
                writer.writerow([row["backend"],row["contract"],row["blocks"],row["median"],*row["observed_range"]])
        return
    with (out / "speedups.csv").open("w", newline="", encoding="utf-8") as f:
        csvout = csv.writer(f)
        csvout.writerow(["backend","contract","category","speedup_off_over_on","ci95_low","ci95_high","direction"])
        for r in result["rows"]:
            csvout.writerow([r["backend"],r["contract"],r["category"],r["speedup"],*(r["ci95"] or [None,None]),r["direction"]])
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    names = list(dict.fromkeys(r["contract"] for r in result["rows"]))
    fig, ax = plt.subplots(figsize=(8, max(2.6, len(names)*0.44+1.6)), layout="constrained")
    for j,side in enumerate(result["aggregate"]):
        for r in (r for r in result["rows"] if r["backend"] == side["backend"]):
            y = names.index(r["contract"]) + (0.12 if j else -0.12)
            color = ("#285f91","#bc572c")[j]
            if r["ci95"]:
                ax.hlines(y, *r["ci95"], color=color)
            ax.plot(r["speedup"],y,marker=("o","s")[j],color=color,linestyle="none",
                    label=side["backend"] if r["contract"] == names[0] else None)
    ax.set_yticks(range(len(names)),names)
    ax.axvline(1,color="0.5",linewidth=1)
    ax.set_xlabel("Service-time speedup (PGO off / on)" + ("  [smoke]" if result["smoke"] else ""))
    ax.legend()
    with matplotlib.rc_context({"svg.hashsalt": "txplane.e09.pgo-holdout.v1"}):
        fig.savefig(out / "speedups.svg", metadata={"Date": None})
    plt.close(fig)
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e09_pgo_paper
    export_e09_pgo_paper(out)
