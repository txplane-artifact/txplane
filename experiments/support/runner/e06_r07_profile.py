"""E06 production, sparse boundary and deep diagnostic sidecars. One adapter per
existing sequence protocol, independent of guest/entry/number of frames."""

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
from e05_experiment import read, require, write
from e06_edges import build_map, digest
from e06_accounting import account
from e06_boundaries import check_sparse_driver
from e06_phase_replay import direct, explain
from e06_calibration import business
from execution_protocol import configuration, execution_environment, validate_common
from e07_r06_build import command, ROOT
from e07_build import HOST_PROFILE_ARGS

VERSION = "txplane.e06.profiles.v1"
MODES = ("production", "sparse", "fine")
VARIANTS = {
    "ordinary": [],
    "g6-bypass": ["e07-artifact-cache-bypass"],
    "g6-reuse": ["e07-artifact-cache-reuse"],
    "g5-reclaim": ["e07-lifetime-reclaim"],
    "g4": ["coin-lifecycle-acceptance"],
    "g3": [],
}


def variant(cell):
    return (
        cell["id"]
        if cell["family"] == "G6"
        else {"G3": "g3", "G4": "g4", "G5": "g5-reclaim"}.get(cell["family"], "ordinary")
    )


def host_build(folder, variant, mode):
    cache = ROOT / "experiments/results/compiler-cache/e06-profiles" / variant / mode
    base = [
        "cargo",
        "build",
        *HOST_PROFILE_ARGS,
        "--release",
        "--locked",
        "--offline",
        "--no-default-features",
    ]
    if variant == "g3":
        target = "txplane-control-driver"
        features = {"production": "e06-control", "sparse": "e06-sparse", "fine": "e06-fine"}[mode]
        base += ["--manifest-path", ROOT / "experiments/support/transaction-driver/Cargo.toml"]
    else:
        target = "txplane-contract-runner"
        features = ",".join(
            [
                "software-mmu-only",
                "e06-clock-export",
                *VARIANTS[variant],
                *({"production": [], "sparse": ["e06-sparse"], "fine": ["transaction-breakdown"]}[mode]),
            ]
        )
        base += ["-p", "txplane-chain"]
    from component_reuse import acquire
    folder.mkdir(parents=True,exist_ok=True)
    def produce():
        command(
            folder,
            "compile",
            base + ["--features", features, "--bin", target, "--message-format=json-render-diagnostics"],
            env=dict(CARGO_TARGET_DIR=str(cache), CARGO_NET_OFFLINE="true"),
        )
        products=[json.loads(s) for s in (folder/'compile.stdout').read_text().splitlines() if s.startswith('{')]
        exe=next(p['executable'] for p in products if p.get('executable') and p['target']['name']==target)
        shutil.copy2(exe,folder/'driver')
    acquire(ROOT,'e06-profile-host',
        ['experiments/support/transaction-driver/Cargo.toml' if variant=='g3' else 'chain/txplane-chain/Cargo.toml'],
        dict(variant=variant,mode=mode,features=features,profile=HOST_PROFILE_ARGS),
        {n:folder/n for n in ('driver','compile.stdout','compile.stderr','compile.command.json')},produce,
        compiler_target=cache,receipt=folder/'reuse.json')
    products = [
        json.loads(s) for s in (folder / "compile.stdout").read_text().splitlines() if s.startswith("{")
    ]
    actual = {
        p["target"]["name"]: p["features"] for p in products if p.get("reason") == "compiler-artifact"
    }
    chain = set(actual["txplane_chain"])
    vm = set(actual["riscv32_vm"])
    require(
        ("workload-measurement" in vm) == (mode == "fine")
        and ("e06-sparse" in vm) == (mode == "sparse")
        and "test-support" not in vm
        and "foundation-e2e" not in chain,
        "E06 driver feature isolation failed",
    )
    exe = next(
        p["executable"] for p in products if p.get("executable") and p["target"]["name"] == target
    )
    write(
        folder / "build.json",
        dict(
            features=features,
            chain=sorted(chain),
            vm=sorted(vm),
            binary=digest(folder / "driver"),
            target=target,
            profile=HOST_PROFILE_ARGS,
        ),
    )


def prepare(directory):
    folder = directory / "profiles"
    images = {
        "ordinary": (directory / "minimal/kernel.elf", directory / "minimal/kernel-symbols.elf"),
        "g3": (directory / "g3-off/kernel-module.elf", directory / "g3-off/kernel-module-symbols.elf"),
        "g4": (directory / "g4/coin-off.elf", directory / "g4/coin-off-symbols.elf"),
    }
    for name, pair in images.items():
        out = folder / name
        out.mkdir(parents=True, exist_ok=True)
        write(out / "edges.json", build_map(*pair))
    from intra_execution import parallel_map
    parallel_map('E06-profile-hosts',[(n,m) for n in VARIANTS for m in MODES],
        lambda job:host_build(folder/job[0]/job[1],*job),phase='build',out=directory)
    write(folder / "profile-build.json", dict(schema=VERSION, variants=list(VARIANTS), modes=MODES))


def selection(build, cell, original):
    family = cell["family"]
    tag = variant(cell)
    request = deepcopy(original)
    if family == "G3":
        from e07_g3_mixed import request as mixed

        directory = build / "g3-off"
        request = mixed(
            directory,
            cell["placement"],
            cell["S"],
            cell["R"],
            cell["N"],
            steps=[("sample", None)] * cell["invocations"],
            probe="off",
        )
        return (
            tag,
            "--control-sequence",
            request,
            directory / "kernel-module-symbols.elf",
            build / "profiles/g3/edges.json",
        )
    if family == "G4":
        kernel = build / "g4/coin-off.elf"
        request.update(kernel=str(kernel), kernel_sha256=digest(kernel), diagnostic=False)
        return (
            tag,
            "--coin-sequence",
            request,
            build / "g4/coin-off-symbols.elf",
            build / "profiles/g4/edges.json",
        )
    proto = "--t6-sequence" if family == "t6" else "--workload-sequence"
    return (
        tag,
        proto,
        request,
        build / "minimal/kernel-symbols.elf",
        build / "profiles/ordinary/edges.json",
    )


def for_mode(request, proto, mode):
    request = deepcopy(request)
    if proto in ("--t6-sequence", "--workload-sequence"):
        request["diagnostic"] = False
        old = request["execution"]["configuration"]
        backend = old["engine"]["memory_backend"]
        c = configuration(caller=old["caller"], instrumented=mode == "fine", memory_backend=backend)
        c["engine"].update(old["engine"])
        request["execution"]["configuration"] = c
    return request


def capture_mode(side, tools, proto, request, symbols, edges, cpu, mode):
    side.mkdir()
    req = for_mode(request, proto, mode)
    write(side / "request.json", req)
    env = execution_environment()
    env["TXPLANE_E06_CLOCKS"] = str(side / "clocks.json")
    if mode == "sparse":
        env.update(TXPLANE_E06_MAP=str(edges), TXPLANE_E06_GROUP="all")
    if mode == "fine":
        env.update(TXPLANE_E06_FINE=str(side / "fine.jsonl"), TXPLANE_E06_SYMBOLS=str(symbols))
    command(
        side,
        "run",
        [
            "taskset",
            "-c",
            str(cpu),
            tools / mode / "driver",
            proto,
            side / "request.json",
            side / "raw.json",
        ],
        env=env,
        inherit=False,
    )


def capture(folder, tools, proto, request, symbols, edges, cpu):
    folder.mkdir(parents=True, exist_ok=False)
    for mode in MODES:
        capture_mode(folder / mode, tools, proto, request, symbols, edges, cpu, mode)
        if mode == "sparse":
            catalog = read(edges)
            for row in read(folder / mode / "clocks.json"):
                check_sparse_driver(catalog, row["sparse"])
    bindings = dict(
        schema=VERSION,
        cpu=cpu,
        protocol=proto,
        edge_sha256=digest(edges),
        symbols_sha256=digest(symbols),
        drivers={m: digest(tools / m / "driver") for m in MODES},
        files={
            p.relative_to(folder).as_posix(): digest(p)
            for m in MODES
            for p in (folder / m).iterdir()
            if p.suffix in (".json", ".jsonl")
        },
    )
    write(folder / "sources.json", bindings)


def canonical(raw, proto):
    diagnostic_prefixes = ("txplane-workload-observation-v1;", "txplane-loaded-artifacts-v1;")
    if proto == "--coin-sequence":
        # Coin uses the shared encoded receipt. Its producer keeps deployment
        # apart from samples and also exposes the post-transaction object plane.
        raw = dict(raw, transactions=[raw["deployment"], *raw["transactions"]])
    if proto in ("--workload-sequence", "--t6-sequence", "--coin-sequence"):
        value = business(raw)
        for tx in value[0]:
            # These are additional diagnostic records; each real receipt is
            # decoded by canonical_receipt before comparing the business view.
            tx[1]["trace"] = [
                line for line in tx[1]["trace"] if not line.startswith(diagnostic_prefixes)
            ]
        return value

    def norm(v):
        if isinstance(v, dict):
            normalized = {k: norm(i) for k, i in v.items()}
            if "trace" in normalized:
                normalized["trace"] = [
                    s for s in normalized["trace"] if not s.startswith(diagnostic_prefixes)
                ]
            return normalized
        if isinstance(v, list):
            return [norm(i) for i in v]
        if isinstance(v, str):
            return re.sub(r"\b(parse_ns|prelink_ns)=\d+", r"\1=<clock>", v)
        return v

    return norm(raw)


def verify(folder, tools, proto, request, symbols, edges, cpu):
    from importlib.machinery import SourceFileLoader

    loader = SourceFileLoader("e06_checked_capture", str(ROOT / "scripts/diagnostics/txplane-breakdown.py"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    m = read(folder / "sources.json")
    require(
        m["schema"] == VERSION
        and m["protocol"] == proto
        and m["cpu"] == cpu
        and m["edge_sha256"] == digest(edges)
        and m["symbols_sha256"] == digest(symbols),
        "E06 capture identity changed",
    )
    expected_files = {
        f"{mode}/{file}"
        for mode in MODES
        for file in ("request.json", "raw.json", "clocks.json", "run.command.json")
    }
    expected_files.add("fine/fine.jsonl")
    require(
        set(m["files"]) == expected_files
        and all(digest(folder / k) == v for k, v in m["files"].items()),
        "E06 raw evidence mismatch",
    )
    baseline = None
    outputs = {}
    rows = {}
    for mode in MODES:
        side = folder / mode
        raw = read(side / "raw.json")
        r = read(side / "request.json")
        rows[mode] = read(side / "clocks.json")
        from e06_r07_run import request_projection

        require(
            request_projection(r) == request_projection(for_mode(request, proto, mode))
            and m["drivers"][mode] == digest(tools / mode / "driver"),
            "E06 driver/request differs",
        )
        if proto in ("--t6-sequence", "--workload-sequence"):
            validate_common(
                raw, request=r, diagnostic=False, caller=r["execution"]["configuration"]["caller"]
            )
        value = canonical(raw, proto)
        if mode == "production":
            baseline = value
        require(
            value == baseline,
            "E06 canonical business, state, returned values or execution work changed: " + mode,
        )
        txs = (
            raw
            if proto == "--control-sequence"
            else (
                [raw["deployment"]] + raw["transactions"]
                if proto == "--coin-sequence"
                else raw["transactions"]
            )
        )
        ids = [
            x["receipt"]["transaction" if proto == "--control-sequence" else "transaction_id"]
            for x in txs
        ]
        require(ids == [x["tx"] for x in rows[mode]], "E06 positional receipt/clock mismatch")
    dense = [json.loads(s) for s in (folder / "fine/fine.jsonl").read_text().splitlines()]
    require(
        dense[0]["detail"] == "symbols"
        and dense[0]["symbols_sha256"] == digest(symbols)
        and dense[0]["driver_sha256"] == m["drivers"]["fine"]
        and [r["id"] for r in dense[1:]] == ids,
        "E06 deep capture differs",
    )
    for r in dense[1:]:
        mod.checked(dense[0], r)
    catalog = read(edges)
    for i, (prod, sparse) in enumerate(zip(rows["production"], rows["sparse"])):
        trace = explain(sparse, catalog)
        if sparse["vm_interval_ns"] and dense[i + 1]["vm"]["runs_ns"]:
            require(trace["vm_ns"] > 0, "missing sparse loop")
            contexts = [
                w["frame"] for w in dense[i + 1]["vm"]["windows"] if w["kind"] == "guest.execute"
            ]
            require(
                [x["target"] for x in trace["frames"]] == contexts,
                "E06 protected context sequence disagrees",
            )
        outputs[i] = dict(
            ordinal=i,
            production=direct(prod),
            sparse=trace,
            evidence=dict(
                production="production-direct", sparse="diagnostic-replay", fine="diagnostic-replay"
            ),
        )
        if catalog.get("module_boundaries"):
            outputs[i]["role"] = txs[i]["role"]
            outputs[i]["accounting"] = account(trace, dense[i + 1])
            outputs[i]["pc_run"] = dict(
                gas=dense[i + 1]["gas"],
                retired=dense[i + 1]["instructions"],
                artifact_cache=(dense[i + 1]["terminal"] or {}).get("artifact_cache"),
            )
    return list(outputs.values())


def replay_cell(build, out, cell, *, capture_now=False, tools=None, edge_map=None):
    side = out / cell["id"]
    tag, proto, req, symbols, edges = selection(build, cell, read(side / "request.json"))
    folder = side / "profiles"
    tools = build / "profiles" / tag if tools is None else tools
    edges = edges if edge_map is None else edge_map
    cpu = read(out / "plan.json")["cpu"]
    if capture_now:
        capture(folder, tools, proto, req, symbols, edges, cpu)
    rows = verify(folder, tools, proto, req, symbols, edges, cpu)
    clean = read(folder / "production/raw.json")
    if cell["family"] in ("G3", "G4"):
        # Marker-enabled Kernel/guest code can have different gas and code IDs.
        # Require observable business effects and object bytes on both images,
        # and save the actual fee/work differences separately from wall clocks.
        if cell["family"] == "G3":
            from e07_security_oracle import transcript
            from real_evidence import returned

            source, original_req = transcript(side / "raw.jsonl", side / "request.json")
            require(
                original_req["vectors"][0]["recipe"] == req["vectors"][0]["recipe"]
                and original_req["genesis"] == req["genesis"],
                "G3 marker-off transaction recipe differs",
            )
            same_bpa = (
                original_req["artifacts"]["guest_bpa"]["sha256"]
                == req["artifacts"]["guest_bpa"]["sha256"]
            )
            reference = [x["execution"] for x in source[1]["executions"]]
            current = clean[1:]
            from e07_mixed_compute import registered_types

            original_types = registered_types(source[0]["seed_deployment"], (61449, 61450))
            clean_types = registered_types(clean[0], (61449, 61450))

            def state(v, types):
                local = {registered: declared for declared, registered in types.items()}
                return [
                    (x["id"], dict(x["value"], type=local[x["value"]["type"]])) for x in v["objects"]
                ]

            for a, b in zip(reference, current, strict=True):
                require(
                    (not same_bpa or a["input_sha256"] == b["input_sha256"])
                    and returned(a) == returned(b)
                    and state(a["before"], original_types) == state(b["before"], clean_types)
                    and state(a["after"], original_types) == state(b["after"], clean_types),
                    "G3 marker-off state differs",
                )
                for k in (
                    "transaction",
                    "status",
                    "changed",
                    "created",
                    "deleted",
                    "failure",
                    "events",
                    "cross_domain_calls",
                ):
                    require(a["receipt"][k] == b["receipt"][k], "G3 marker-off effect differs: " + k)
            reference = [x["receipt"] for x in reference]
            current = [x["receipt"] for x in current]
            work = "gas"
        else:
            from e07_g4_run import verify_coin

            verify_coin(folder / "production", route="A")
            original = read(side / "raw.json")
            for a, b in zip(original["transactions"], clean["transactions"], strict=True):
                require(a["after"] == b["after"], "Coin marker-off object plane differs")
                for k in (
                    "transaction_id",
                    "raw_status",
                    "returned_hex",
                    "changed_objects",
                    "created_objects",
                    "deleted_objects",
                    "events",
                ):
                    require(a["receipt"][k] == b["receipt"][k], "Coin marker-off receipt differs: " + k)
            reference = [x["receipt"] for x in original["transactions"]]
            current = [x["receipt"] for x in clean["transactions"]]
            work = "gas_consumed"
        for row, a, b in zip(rows[1:], reference, current, strict=True):
            row["marker_comparison"] = dict(
                original_work=a[work],
                marker_off_work=b[work],
                unit="guest gas",
                same_kernel=False,
                verified_business_effects=True,
            )
    else:
        ref = read(side / "raw.json")
        require(
            canonical(ref, proto) == canonical(clean, proto),
            "E06 representatives disagree with original business oracle",
        )
    return rows
