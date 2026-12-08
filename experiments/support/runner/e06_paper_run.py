"""Collect independent production blocks and a single explanatory replay per representative."""

import json
import random
import shutil
import statistics
import subprocess
from pathlib import Path

from e05_experiment import read, require, write
from e06_calibration import interval
from e06_edges import build_map, digest
from e06_phase_replay import direct
from e06_publication import export, representative, table
from e06_r07_diagnostics import catalog
import e06_r07_profile as profile
from performance_host import check_snapshot, exclusive, snapshot, topology

SCHEMA = "txplane.e06.paper-cohort.v1"
DIRECT_SCHEMA = "txplane.e06.paper-cohort.v2"
SEED = 61019


def schedule(blocks):
    rng = random.Random(SEED)
    cells = [c["id"] for c in catalog()]
    return [rng.sample(cells, len(cells)) for _ in range(blocks)]


def inputs(build, reference, cell):
    original = read(reference / cell["id"] / "request.json")
    tag, proto, req, symbols, _ = profile.selection(build, cell, original)
    kernel = Path(req["artifacts"]["kernel"]["path"] if cell["family"] == "G3" else req["kernel"])
    return tag, proto, req, symbols, kernel


def seal_tools(build, target, replacement):
    for tag in profile.VARIANTS:
        for mode in profile.MODES:
            old = build / "profiles" / tag / mode
            src = replacement / tag / mode if mode == "sparse" and replacement else old
            rec = read(src / "build.json")
            require(
                rec["binary"] == digest(src / "driver") and rec["vm"] == read(old / "build.json")["vm"],
                "native profile binary or compiled feature set differs",
            )
            side = target / tag / mode
            side.mkdir(parents=True)
            for file in ("build.json", "driver"):
                shutil.copy2(src / file, side / file)


def run(build, reference, out, cpu, blocks, replacement=None):
    from e06_r07_build import check
    from e06_r07_run import capture_reference, collect as verify_reference, verify_cell

    require(blocks >= 7, "paper cohort requires seven independent production processes per case")
    build, out = Path(build).resolve(), Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    case_root = out / "cases"
    if reference is None:
        check(build)
    else:
        reference = Path(reference).resolve()
        verify_reference(build, reference)
    seal_tools(build, out / "tools", replacement.resolve() if replacement else None)
    plan = dict(
        schema=DIRECT_SCHEMA if reference is None else SCHEMA,
        cpu=cpu,
        topology=topology(cpu),
        blocks=blocks,
        order=schedule(blocks),
        build_manifest=digest(build / "manifest.json"),
        guest_base=read(build / "source/source.json")["base_commit"],
        captured={},
    )
    plan["tool_base"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=profile.ROOT, text=True
    ).strip()
    plan["sparse_source_sha256"] = {
        p: digest(profile.ROOT / p)
        for p in (
            "vm/riscv32_vm/src/core/e06_sparse.rs",
            "vm/riscv32_vm/src/core/instruction_executor.rs",
            "vm/riscv32_vm/src/core/module_runtime.rs",
        )
    }
    if reference is None:
        write(case_root / "plan.json", dict(cpu=cpu, topology=plan["topology"], original_build=str(build)))
    else:
        plan["reference_phases"] = digest(reference / "kernel-phases.jsonl")
    data = {}
    write(out / "plan.json", plan)
    with exclusive():
        for cell in catalog():
            name = cell["id"]
            case = case_root / name
            if reference is None:
                capture_reference(build, case_root, cell, cpu)
                write(case / "verification.json", verify_cell(build, case_root, cell))
            else:
                case.mkdir(parents=True)
            tag, proto, req, syms, kernel = inputs(build, reference or case_root, cell)
            edges = case / "edges.json"
            write(edges, build_map(kernel, syms))
            data[name] = (out / "tools" / tag, proto, req, syms, edges, cpu)
            profile.capture(case / "profiles", *data[name])
        if reference is None:
            write(case_root / "reference.json", {name: digest(case_root/name/"verification.json") for name in data})
            plan["reference_phases"] = digest(case_root / "reference.json")
        from intra_execution import measurement_plan,measure
        schedule_plan=measurement_plan('E06-production',[dict(block=i,order=o) for i,o in enumerate(plan['order'])],
            dict(build=plan['build_manifest'],reference=plan['reference_phases'],runner=digest(Path(__file__))),cpu,out,strata=['representative-block']*len(plan['order']))
        plan['intra']=schedule_plan;write(out/'plan.json',plan)
        def capture_block(index,unit,cpu):
            i=unit["block"];order=unit["order"]
            block = out / "blocks" / f"{i:03}"
            block.mkdir(parents=True)
            before = snapshot(cpu)
            hashes = {}
            native_windows = []
            for name in order:
                side = block / name
                native_before = snapshot(cpu)
                profile.capture_mode(side, *data[name][:-1], cpu, "production")
                native_windows.append(dict(case=name,host_before=native_before,host_after=snapshot(cpu)))
                hashes[name] = {p.name: digest(p) for p in side.glob("*.json")}
            check = dict(before=before, after=snapshot(cpu), files=hashes)
            write(block / "bindings.json", check)
            metrics={}
            for name in order:
                clocks=read(block/name/'clocks.json')
                metrics[name]=statistics.median(direct(c)['service_ns'] for c in clocks)
            return dict(block=i,sha256=digest(block/'bindings.json'),metrics=metrics,
                native_windows=native_windows)
        for row in measure(schedule_plan,capture_block,out,metrics=lambda r:r['metrics']):
            plan['captured'][str(row['block'])]=row['sha256']
        write(out/'plan.json',plan)
    return collect(build, reference, out)


def collect(build, reference, out):
    from numpy.random import default_rng
    from e06_r07_build import check
    from e06_r07_run import collect as verify_reference, verify_cell

    build, out = Path(build).resolve(), Path(out).resolve()
    plan = read(out / "plan.json")
    direct_run = plan["schema"] == DIRECT_SCHEMA
    if direct_run:
        require(reference is None, "direct E06 cohort uses its own case evidence")
        check(build)
        reference = out / "cases"
        recorded = read(reference / "plan.json")
        require(recorded["cpu"] == plan["cpu"] and recorded["topology"] == plan["topology"],
                "E06 business reference used another CPU or topology")
        binding = reference / "reference.json"
        require(read(binding) == {c["id"]: digest(reference/c["id"]/"verification.json") for c in catalog()},
                "E06 case reference inventory differs")
    else:
        require(plan["schema"] == SCHEMA and reference is not None, "historical E06 cohort requires its reference")
        reference = Path(reference).resolve()
        verify_reference(build, reference)
        binding = reference / "kernel-phases.jsonl"
    require(
        plan["blocks"] >= 7
        and plan["order"] == schedule(plan["blocks"])
        and plan["build_manifest"] == digest(build / "manifest.json")
        and plan["reference_phases"] == digest(binding),
        "E06 reference or production schedule differs",
    )
    from intra_execution import read_plan
    execution=read_plan(out,'E06-production')
    require(plan.get('intra')==execution,'E06 schedule binding differs')
    profiles = {}
    samples = []
    keys = []
    for cell in catalog():
        name = cell["id"]
        tag, proto, req, symbols, kernel = inputs(build, reference, cell)
        tools = out / "tools" / tag
        base = build / "profiles" / tag
        for mode in profile.MODES:
            rec = read(tools / mode / "build.json")
            require(
                rec["binary"] == digest(tools / mode / "driver")
                and (mode == "sparse" or rec["binary"] == read(base / mode / "build.json")["binary"])
                and rec["vm"] == read(base / mode / "build.json")["vm"],
                "changed E06 driver",
            )
        side = out / "cases" / name
        edges = side / "edges.json"
        edge = read(edges)
        require(
            edge.get("module_boundaries")
            and edge["kernel_sha256"] == digest(kernel)
            and edge["symbols_sha256"] == digest(symbols),
            "mechanism map bound to a different image",
        )
        if direct_run:
            verified = verify_cell(build, reference, cell)
            require(json.loads(json.dumps(verified)) == read(side / "verification.json"),
                    "E06 business reference changed: " + name)
            rows = profile.replay_cell(build, reference, cell, tools=tools, edge_map=edges)
        else:
            rows = profile.verify(side / "profiles", tools, proto, req, symbols, edges, plan["cpu"])
        profiles[name] = rows
        expected = profile.canonical(read(side / "profiles/production/raw.json"), proto)
        if not direct_run:
            require(expected == profile.canonical(read(reference / name / "profiles/production/raw.json"), proto),
                    "sequence differs from R07 business reference")
        selected = representative(rows)
        selected_samples = []
        for i in range(plan["blocks"]):
            block = out / "blocks" / f"{i:03}"
            side = block / name
            require(
                digest(block / "bindings.json") == plan["captured"][str(i)], "changed block manifest"
            )
            binding = read(block / "bindings.json")
            for when in ("before", "after"):
                check_snapshot(plan["topology"] if execution is None else execution["host"][str(execution["cpus"][i])], binding[when])
            hashes = binding["files"][name]
            require(
                set(hashes) == {"request.json", "raw.json", "clocks.json", "run.command.json"}
                and all(digest(side / key) == value for key, value in hashes.items()),
                "changed production evidence",
            )
            require(
                read(side / "request.json") == profile.for_mode(req, proto, "production")
                and profile.canonical(read(side / "raw.json"), proto) == expected,
                "unmatched block input/effects",
            )
            clocks = read(side / "clocks.json")
            require(
                all("sparse" not in c for c in clocks)
                and [c["tx"] for c in clocks] == [r["production"]["tx"] for r in rows],
                "unmatched production clock/ordinal",
            )
            for r, c in zip(rows, clocks, strict=True):
                costs = direct(c)
                samples.append(dict(case=name, block=i, ordinal=r["ordinal"], role=r["role"], **costs))
                if r["ordinal"] == selected:
                    selected_samples.append(costs)
        item = dict(
            case=name,
            ordinal=selected,
            tx=rows[selected]["production"]["tx"],
            independent_blocks=len(selected_samples),
        )
        for field in (
            "service_ns",
            "vm_ns",
            "prepare_ns",
            "execute_ns",
            "cleanup_ns",
            "validate_ns",
            "commit_ns",
            "outer_residual_ns",
        ):
            values = [s[field] for s in selected_samples]
            bounds = interval(values, default_rng(SEED), statistics.median)
            for prefix, v in zip(("median", "lo95", "hi95"), bounds):
                item[f"{field}_{prefix}"] = v
        keys.append(item)
    directory = out / "derived"
    export(directory, profiles)
    table(directory / "production-blocks.csv", list(samples[0]), samples)
    table(directory / "paper-numbers.csv", list(keys[0]), keys)
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e06_paper
    export_e06_paper(directory)
    return dict(
        formal_sampling_eligible=execution is None or execution['mode']=='normal',
        cases=len(profiles),
        transactions=sum(map(len, profiles.values())),
        blocks=plan["blocks"],
        fig10_coverage=read(directory / "coverage.json")["all_five_below_threshold"],
    )
