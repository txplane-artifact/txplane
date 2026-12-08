"""Paired, fresh-process E06 capture. No phase is estimated by scaling another run."""

from contextlib import contextmanager, ExitStack
import time
import hashlib
import json
import math
import os
import random
import re
import statistics as st
import subprocess
from pathlib import Path
from e06_edges import build_map, digest
from e06_phase_replay import THREE, direct, explain
from domain_oracle import canonical_receipt
from execution_protocol import execution_environment, validate_common
from performance_host import exclusive, lane, snapshot, topology

ARMS = ("stock", "production", "off", "parent", *THREE, "all")
PARENT = dict(authorization="call", revocation="child-return", restore="child-return")
ANCHORS = {
    "authorization": ("grant.stage", "grant.commit", "grant.project", "grant.publish_arguments"),
    "revocation": ("return.settle", "return.commit_refs"),
    "restore": ("restore.activate", "restore.fast", "restore.slow"),
}


def put(p, v):
    p.write_text(json.dumps(v, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def read(p):
    return json.loads(p.read_bytes())


def business(raw):
    def state(row):
        # Bounded workload protocols add fields for fees, registries and native
        # balances. Preserve their actual business endpoints across replays.
        return {
            k: value
            for k, value in row.items()
            if k.endswith(("_before", "_after"))
            or k
            in (
                "transaction_hex",
                "payload_hex",
                "module",
                "function",
                "entry_id",
                "resource_limit",
                "fee_settlement",
                "system_effect_ids",
                "imports",
                "returned_hex",
                "before",
                "after",
                "rollback_equal",
                "batch",
            )
        }

    result = []
    for item in raw["transactions"]:
        r = item["receipt"]
        canonical = canonical_receipt(r)
        canonical["trace"] = [
            re.sub(r"\b(parse_ns|prelink_ns)=\d+", r"\1=<clock>", s) for s in canonical["trace"]
        ]
        result.append(
            [
                item["role"],
                canonical,
                r.get("returned_hex"),
                state(item),
            ]
        )
    return [
        result,
        raw.get("terminal_status"),
        raw.get("measurement_start_state"),
        state(raw),
    ]


@contextmanager
def measurement_lease():
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(exclusive())
                break
            except ValueError as err:
                if "another recorded build/perf measurement is active" not in str(err):
                    raise
                time.sleep(5)
        yield


def capture(out, request, protocol, kernel, symbols, stock, production, sparse, cpu, blocks, role):
    if blocks < 12:
        raise ValueError("calibration needs at least 12 independent matched blocks")
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    paths = dict(
        stock=stock,
        production=production,
        sparse=sparse,
        kernel=kernel,
        symbols=symbols,
        request=request,
    )
    paths = {k: Path(v).resolve() for k, v in paths.items()}
    (out / "request.json").write_bytes(paths["request"].read_bytes())
    edge_map = build_map(paths["kernel"], paths["symbols"], boundary_calls=False)
    # The engineering trace retains all detailed substeps. During calibration
    # read no clocks for nested functions already enclosed by a requested total.
    anchors = {name for group in ANCHORS.values() for name in group}
    edge_map["points"] = [p for p in edge_map["points"] if p["name"] in anchors]
    edge_map["module_boundaries"] = False
    edge_map["selection"] = "CALL grant; child RETURN revoke and verified/fallback parent restore"
    put(out / "edges.json", edge_map)
    rng = random.Random(61073)
    schedule = []
    for i in range(0, blocks, len(ARMS)):
        perm = list(ARMS)
        rng.shuffle(perm)
        rows = [perm[j:] + perm[:j] for j in range(len(ARMS))]
        rng.shuffle(rows)
        schedule += rows
    spec = dict(
        schema="txplane.e06.calibration.v2",
        cpu=cpu,
        blocks=blocks,
        role=role,
        protocol=protocol,
        schedule=schedule[:blocks],
        seed=61073,
        whole_margin=0.05,
        local_margin=0.02,
        statistic="typical warm transaction: within-process median, paired median across blocks, 95% whole-block bootstrap; means retained for sensitivity",
        files={k: dict(path=str(v), sha256=digest(v)) for k, v in paths.items()},
        edge_map_sha256=digest(out / "edges.json"),
    )
    put(out / "plan.json", spec)
    req = read(out / "request.json")
    with measurement_lease(), lane(cpu):
        put(out / "host-before.json", dict(topology=topology(cpu), snapshot=snapshot(cpu)))
        for n, order in enumerate(spec["schedule"]):
            for arm in order:
                folder = out / f"block-{n:03d}" / arm
                folder.mkdir(parents=True)
                exe = paths[arm if arm in ("stock", "production") else "sparse"]
                env = execution_environment()
                if arm != "stock":
                    env["TXPLANE_E06_CLOCKS"] = str(folder / "clocks.json")
                if arm not in ("stock", "production"):
                    env.update(TXPLANE_E06_MAP=str(out / "edges.json"), TXPLANE_E06_GROUP=arm)
                with (folder / "log").open("w") as log:
                    subprocess.run(
                        [
                            "taskset",
                            "-c",
                            str(cpu),
                            exe,
                            protocol,
                            out / "request.json",
                            folder / "raw.json",
                        ],
                        env=env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        check=True,
                    )
                raw = read(folder / "raw.json")
                validate_common(
                    raw, request=req, diagnostic=False, caller=req["execution"]["configuration"]["caller"]
                )
                if raw["driver_sha256"] != digest(exe):
                    raise ValueError("driver identity")
            if (n + 1) % 4 == 0:
                print(f"{n+1}/{blocks} paired blocks captured", flush=True)
        put(out / "host-after.json", snapshot(cpu))
    return collect(out)


def interval(vector, rng, stat=st.mean):
    from numpy import asarray, mean, median, percentile

    vals = asarray(vector)
    sample = vals[rng.integers(len(vals), size=(12000, len(vals)))]
    sim = median(sample, axis=1) if stat == st.median else mean(sample, axis=1)
    return [float(stat(vector)), *map(float, percentile(sim, [2.5, 97.5]))]


def collect(out):
    import numpy as np

    out = Path(out)
    spec = read(out / "plan.json")
    edge = read(out / "edges.json")
    req = read(out / "request.json")
    if (
        digest(out / "request.json") != spec["files"]["request"]["sha256"]
        or digest(out / "edges.json") != spec["edge_map_sha256"]
    ):
        raise ValueError("capture manifest mismatch")
    blocks = []
    reference = None
    sample = None
    sample_production = None
    manifest = {}
    counts_by_group = {}
    validation = {}
    for n, order in enumerate(spec["schedule"]):
        block = {}
        for arm in order:
            folder = out / f"block-{n:03d}" / arm
            raw = read(folder / "raw.json")
            validate_common(
                raw, request=req, diagnostic=False, caller=req["execution"]["configuration"]["caller"]
            )
            if (
                raw["driver_sha256"]
                != spec["files"][arm if arm in ("stock", "production") else "sparse"]["sha256"]
            ):
                raise ValueError("wrong binary for arm")
            identity = business(raw)
            if reference is None:
                reference = identity
            if reference != identity:
                raise ValueError(f"business mismatch block {n} arm {arm}")
            ix = [i for i, t in enumerate(raw["transactions"]) if t["role"] == spec["role"]]
            if not ix:
                raise ValueError("selected transaction role absent")
            rows = None if arm == "stock" else read(folder / "clocks.json")
            for name in ("raw.json", *(() if arm == "stock" else ("clocks.json",))):
                p = folder / name
                manifest[str(p.relative_to(out))] = digest(p)
            if rows is not None and [x["tx"] for x in rows] != [
                x["receipt"]["transaction_id"] for x in raw["transactions"]
            ]:
                raise ValueError("sidecar transactions differ")

            def middle(values):
                return float(st.median(values))

            data = dict(
                service=middle(
                    [
                        (
                            raw["transactions"][i]["service_end_ns"]
                            - raw["transactions"][i]["service_start_ns"]
                            if rows is None
                            else direct(rows[i])["service_ns"]
                        )
                        for i in ix
                    ]
                )
            )
            if arm == "production":
                stats = [direct(rows[i]) for i in ix]
                data.update(
                    {
                        k: middle([x[k] for x in stats])
                        for k in stats[0]
                        if k != "tx" and all(x[k] is not None for x in stats)
                    }
                )
                if n == 0:
                    sample_production = stats[0]
            if arm not in ("stock", "production", "off"):
                stages = [explain(rows[i], edge) for i in ix]
                if any(x["vm_ns"] == 0 for x in stages):
                    raise ValueError("selected transaction did not enter VM")
                for key in THREE:
                    data["parent_" + key] = middle(
                        [x["kernel_parents_ns"].get(PARENT[key], 0) for x in stages]
                    )
                    if arm in (key, "all"):
                        vals = [x["comparison_ns"].get(key, 0) for x in stages]
                        valid = key == "authorization" or all(x[key + "_resolved"] for x in stages)
                        validation[key] = validation.get(key, True) and valid
                        data[key] = middle(vals)
                        sel = ANCHORS[key]
                        signature = tuple(
                            tuple(
                                sum(
                                    e["phase"] == s and e["kcall"] == (1 if key == "authorization" else 2)
                                    for e in x["entries"]
                                )
                                for s in sel
                            )
                            for x in stages
                        )
                        if key in counts_by_group and counts_by_group[key] != signature:
                            raise ValueError("phase counts changed: " + key)
                        counts_by_group[key] = signature
                if arm == "all" and n == 0:
                    sample = stages[0]
            block[arm] = data
        blocks.append(block)
    manifest_path = out / "raw-sha256.json"
    if manifest_path.exists() and read(manifest_path) != manifest:
        raise ValueError("raw archive hash mismatch")
    if not manifest_path.exists():
        put(manifest_path, manifest)
    rng = np.random.default_rng(spec["seed"])
    measured = {
        k: interval([b["production"][k] for b in blocks], rng, st.median) for k in blocks[0]["production"]
    }
    paired = st.median if spec["schema"].endswith(".v2") else st.mean

    def ratio(arm, ref, stat=paired):
        x = interval([math.log(b[arm]["service"] / b[ref]["service"]) for b in blocks], rng, stat)
        return [math.expm1(v) for v in x]

    whole = {a: ratio(a, "stock") for a in ARMS if a != "stock"}

    def within(x, m):
        return x[1] >= -m and x[2] <= m

    phases = {}
    for key in THREE:
        p = "parent_" + key
        missing = set(ANCHORS[key]).difference(point["name"] for point in edge["points"])
        if (
            missing
            or not validation.get(key)
            or not all(b["parent"][p] and b["all"][key] for b in blocks)
        ):
            phases[key] = dict(
                status="unavailable",
                reason="missing stage/parent or unresolved optimized boundary",
                missing_anchors=sorted(missing),
            )
            continue
        sensitivity = interval(
            [(b["all"][key] - b[key][key]) / b["parent"][p] for b in blocks], rng, paired
        )
        shifts = {
            a: interval([(b[a][p] - b["parent"][p]) / b["parent"][p] for b in blocks], rng, paired)
            for a in (key, "all")
        }
        passed = (
            all(
                within(whole[a], spec["whole_margin"])
                for a in ("production", "off", "parent", key, "all")
            )
            and within(sensitivity, spec["local_margin"])
            and all(within(x, spec["local_margin"]) for x in shifts.values())
        )
        phases[key] = dict(
            status="calibrated-estimate" if passed else "diagnostic-only",
            ns=interval([b["all"][key] for b in blocks], rng, st.median),
            local_sensitivity=sensitivity,
            parent_shift=shifts,
            counts=list(counts_by_group[key][0]),
        )
    result = dict(
        schema=spec["schema"],
        blocks=len(blocks),
        production_ns=measured,
        whole_change=whole,
        phases=phases,
        selected_transactions_per_process=len(ix),
        canonical_business_equal=True,
        whole_mean_sensitivity={a: ratio(a, "stock", st.mean) for a in ARMS if a != "stock"},
    )
    put(out / "result.json", result)
    put(out / "transaction.json", dict(production=sample_production, sparse=sample))
    return result
