"""Train and seal one reusable pair of E09 host executors per MMU backend."""
from experiment_timing import timed
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

import e09_cases
from build_storage import record_source, source_identity, source_layout, verify_provenance
from e01_build import sha
from e09_timing_build import build, compiler_flags, compilation_recipe, verify_current_recipe
from performance_host import exclusive, lane

HOST_INPUTS = ("chain/", "vm/", "common/", "kernel/", "sdk-and-tools/", ".cargo/", "scripts/txplane_config/",
               "experiments/e09-application/adapter/", "experiments/support/transaction-driver/")
HOST_FILES = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "txplane.toml",
              "scripts/build_tools/native_build_policy.py", "scripts/build_tools/native_link_layout.py", "scripts/build-toolchains.json"}
BACKENDS = ("software-mmu", "host-mmu")


def read(path):
    return json.loads(Path(path).read_bytes())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def host_inputs(files, *, root=None):
    from configured_build import cargo_source_files, compilation_files
    from compile_policy import select
    scripts = str(Path(__file__).resolve().parents[3] / 'scripts')
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    root=Path(root).resolve() if root is not None else Path(__file__).resolve().parents[3]
    host_files = HOST_FILES | {p.relative_to(root).as_posix() for p in cargo_source_files(root)}
    selected={name: value for name, value in files.items() if name in host_files or name.startswith(HOST_INPUTS)}
    manifest='experiments/e09-application/adapter/Cargo.toml'
    if manifest in files and (root/manifest).is_file():
        from txplane_build_cache.components import crate_inputs, compile_inputs
        selected=crate_inputs(root,manifest,files)
        if any(n.endswith(('rust_bpa_pack/build.rs','gen_contract_meta/build.rs')) for n in selected):
            # The metadata tools embed this SDK identity, so these remain real
            # inputs even if a particular filename looks like a test fixture.
            selected.update({n:files[n] for n in compile_inputs(root) if n in files})
        selected.update({n:h for n,h in files.items() if n in host_files or n.startswith('scripts/txplane_config/')})
    else:
        selected={n:h for n,h in selected.items() if not (n.startswith(('chain/','vm/')) and
                   set(Path(n).parts) & {'tests','benches','examples'})}
    return select(compilation_files(selected,root=root),root=root,inventory=files)


def recipe(path, available):
    data = e09_cases.toml(path)["training"]
    cases, rounds = data["cases"], data["rounds"]
    weights = data.get("weights", {})
    tuned = data.get("tuning_cases", [])
    if (not cases or len(cases) != len(set(cases)) or not set(cases) <= set(available)
            or type(rounds) is not int or rounds < 1 or not weights.keys() <= set(cases)
            or any(type(w) is not int or w < 1 for w in weights.values())
            or not isinstance(tuned, list) or any(not isinstance(i, str) or not i for i in tuned)):
        raise ValueError("invalid foundation training cases, rounds, weights or tuning exclusions")
    return dict(cases=cases, rounds=rounds, weights={i: weights.get(i, 1) for i in cases}, tuning_cases=tuned)


def llvm_tool(root, requested):
    rust = subprocess.check_output(["rustc", "-vV"], cwd=root, text=True)
    major = re.search(r"LLVM version: (\d+)", rust)[1]
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=root, text=True).strip()
    tools = [requested] if requested else [*Path(sysroot).glob("lib/rustlib/*/bin/llvm-profdata"),
                                            shutil.which("llvm-profdata-" + major), shutil.which("llvm-profdata")]
    for tool in filter(None, tools):
        version = subprocess.check_output([str(tool), "--version"], text=True)
        if re.search(r"version\s+" + major + r"\.", version):
            return Path(tool).resolve(), version
    raise ValueError("supply --llvm-profdata matching rustc LLVM " + major)


def freeze_inputs(root, out, backend, base, plan, known, panel):
    from performance.quick_perf_compare import case_evidence, comparable_request

    folder = base / backend if (base / backend / "summary.json").is_file() else base
    report = read(folder / "summary.json")
    if (report["status"] != "PASS" or report["memory_backend"] != backend or report["source_changed_during_measurement"]
            or report["vm_pgo"]["enabled"] is not False):
        raise ValueError("preflight requires a passing PGO-off run with stable sources for " + backend)
    source = report["source_commit"]
    changed=subprocess.check_output(['git','diff','--name-only',source,'--'],cwd=root,text=True).splitlines()
    current=host_inputs(source_identity(root),root=root)
    previous_names=subprocess.check_output(['git','ls-tree','-r','--name-only',source],cwd=root,text=True).splitlines()
    previous=host_inputs({n:'previous' for n in previous_names},root=root)
    if current.keys() != previous.keys() or any(name in current for name in changed):
        raise ValueError("training inputs and current executor have different sources")
    rows = {c["id"]: c for c in report["cases"]}
    inventory = {}
    for case in plan["cases"]:
        if case not in rows:
            raise ValueError("training input missing: " + case)
        case_evidence(folder, report, rows[case], panel.quick)
        sample = folder / "raw" / case / "repeat-01"
        request = panel.freeze_request(read(sample / "request.json"), out / backend / "inputs")
        business = panel.quick.comparable_business(known[case], read(sample / "sequence.json"))
        dest = out / backend / "inputs" / case
        write(dest / "request.json", request)
        write(dest / "expected.json", business)
        inventory[case] = dict(request=digest(comparable_request(request)), expected=digest(business),
                               bpa_sha256=request["bpa_sha256"], kernel_sha256=request["kernel_sha256"])
    return inventory


def train_backend(root, out, backend, cpu, plan, known, tool, panel):
    builds = out / "builds" / backend
    build(root, builds / "off", backend)
    build(root, builds / "generate", backend, generate=True)
    driver = builds / "generate" / "driver"
    training = out / backend / "training"
    entries = []
    args = []
    for repeat in range(1, plan["rounds"] + 1):
        for case in plan["cases"]:
            dest = training / case / f"repeat-{repeat:02}"
            pattern = dest / "counts-%p.profraw"
            panel.execute(out, {"cpu": cpu}, backend, known[case], driver, dest, raw_profile=pattern)
            files = list(dest.glob("counts-*.profraw"))
            if len(files) != 1 or not files[0].stat().st_size:
                raise ValueError("expected one nonempty profile from this registered process: " + str(dest))
            raw = files[0]
            entries.append(dict(case=case, repeat=repeat, file=raw.relative_to(out).as_posix(), sha256=sha(raw)))
            args.append(f"--weighted-input={plan['weights'][case]},{raw}")
    merged = training / "merged.profdata"
    command = [str(tool), "merge", "-o", str(merged), *args]
    subprocess.run(command, check=True)
    build(root, builds / "on", backend, profile=merged)
    return dict(raw=entries, profile=merged.relative_to(out).as_posix(), profile_sha256=sha(merged),
                merge_command=command, instrumented_sha256=sha(driver))


@timed('PGO preparation and reuse')
def freeze(root, out, args):
    from performance import pgo_panel as panel

    panel.check_build_environment()
    if any(os.environ.get(k) for k in ("LD_PRELOAD", "LD_AUDIT")):
        raise ValueError("external instrumentation is not admitted")
    if not args.training_inputs:
        raise ValueError("--freeze-executor requires --training-inputs pointing to verified quick-perf inputs")
    known = {c["id"]: c for c in panel.quick.cases()}
    path = args.training_plan or e09_cases.study("E09-PGO-HOLDOUT")[0]
    plan = recipe(path, known)
    backends = args.backend or list(BACKENDS)
    if len(set(backends)) != len(backends) or args.cpu not in os.sched_getaffinity(0):
        raise ValueError("duplicate backend or unavailable CPU")
    tool, version = llvm_tool(root, args.llvm_profdata)
    files = source_identity(root)
    record_source(root, out / "source", files)
    shutil.copyfile(path, out / "training-plan.toml")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    record = dict(schema="txplane.e09.executor.v1", study_id="E09-PGO-HOLDOUT", source_commit=commit,
                  training=plan, training_plan_sha256=sha(path),
                  llvm_profdata=dict(path=str(tool), version=version, sha256=sha(tool)), backends={},
                  known_cases={case: dict(members=e09_cases.members(case), spec=e09_cases.spec_digest(case))
                               for case in e09_cases.CATALOG}, started_at=now())
    from component_reuse import identity, preflight
    from reuse_registry import lookup, candidates
    frozen_inputs={backend:freeze_inputs(root,out,backend,args.training_inputs.resolve(),plan,known,panel)
                   for backend in backends}
    key,_=identity(root,'e09-executor',['experiments/e09-application/adapter/Cargo.toml'],
        dict(training=plan,inputs=frozen_inputs,backends=sorted(backends),llvm_profdata=record['llvm_profdata'],
             compiler_recipes=[compilation_recipe(root,b) for b in backends]),preflight(root))
    rustc=subprocess.check_output(['rustc','-Vv'],cwd=root,text=True)
    cargo=subprocess.check_output(['cargo','-V'],cwd=root,text=True)
    def verify(candidate):
        existing=open_executor(root,candidate,backends)
        if (existing['training']!=plan or existing['training_plan_sha256']!=sha(path)
                or existing['llvm_profdata']!=record['llvm_profdata']
                or any(existing['backends'][b]['inputs']!=frozen_inputs[b] for b in backends)):
            raise ValueError('frozen executor training inputs/tools/recipe differ')
        for backend in backends:
            for arm in ('off','on','generate'):
                compiled=read(candidate/'builds'/backend/arm/'build.json')
                if compiled['rustc']!=rustc or compiled['cargo']!=cargo:
                    raise ValueError('frozen executor compiler changed')
                verify_current_recipe(root,compiled)
        verify_current_recipe(root,read(candidate/'builds/reference/build.json'))
        return existing
    with lookup(root,'e09-executor',key,verify,candidates=candidates(root,'executor.json')) as (origin,publish,decision):
        if origin is not None:
            existing=verify(origin)
            # Preserve the producer's source, absolute profile references and raw records.
            shutil.copytree(origin,out,dirs_exist_ok=True)
            write(out/'reuse.json',dict(decision,consumer_commit=commit,consumer_inputs=host_inputs(files,root=root)))
            open_executor(root,out,backends)
            return existing
        with exclusive():
            def train_one(backend):
                inputs = frozen_inputs[backend]
                if inputs != frozen_inputs[backends[0]]:
                    raise ValueError("foundation requests or expected business results differ between MMUs")
                print("Train and freeze", backend, flush=True)
                side = train_backend(root, out, backend, min(os.sched_getaffinity(0)), plan, known, tool, panel)
                return backend,dict(side, inputs=inputs)
            from intra_execution import parallel_map
            record["backends"].update(parallel_map("E09-PGO-backends",backends,train_one,phase="build",out=out))
            build(root, out / "builds" / "reference", "software-mmu", diagnostics=True)
        if source_identity(root) != files:
            raise ValueError("source changed during executor freeze")
        record["frozen_at"] = now()
        record["hashes"] = {p.relative_to(out).as_posix(): sha(p) for p in sorted(out.rglob("*"))
                            if p.is_file() and "unused" not in p.relative_to(out).parts}
        write(out / "executor.json", record)
        publish(out)
        write(out/'reuse.json',decision)
        return record


def paired_build_command(command):
    """Ignore only Cargo's output directory when comparing off/on recipes.

    The two roles deliberately use separate Cargo targets. Original commands
    remain in the sealed records; features, manifest, target triple, profiles
    and every other argument must still match. Older recipes without an
    explicit target directory retain their original comparison.
    """
    result = list(command)
    if result.count('--target-dir') > 1:
        raise ValueError('ambiguous E09 Cargo output directory')
    if '--target-dir' in result:
        index = result.index('--target-dir') + 1
        if index == len(result) or not result[index] or result[index].startswith('-'):
            raise ValueError('missing E09 Cargo output directory')
        result[index] = '<cargo-output-directory>'
    return result


def open_executor(root, folder, backends):
    folder = folder.resolve()
    record = read(folder / "executor.json")
    frozen_source = verify_provenance(folder / "source")
    inputs = host_inputs(source_identity(root),root=root)
    if (record["schema"] != "txplane.e09.executor.v1"
            or record["hashes"]["source/source.json"] != sha(folder / "source/source.json")
            or inputs != host_inputs(frozen_source["files"],root=root)):
        raise ValueError("frozen host/Kernel sources differ; freeze a new executor version")
    if source_layout(root, inputs) != {n:frozen_source['layout'].get(n) for n in inputs}:
        raise ValueError('frozen host/Kernel source layout differs; freeze a new executor version')
    for name, expected in record["hashes"].items():
        path = (folder / name).resolve()
        if not path.is_relative_to(folder) or sha(path) != expected:
            raise ValueError("changed executor input: " + name)
    from performance import pgo_panel as panel
    plan = record["training"]
    if (sha(folder/"training-plan.toml") != record["training_plan_sha256"] or
            recipe(folder/"training-plan.toml", {c["id"] for c in panel.quick.cases()}) != plan):
        raise ValueError("frozen executor training recipe changed")
    from performance.quick_perf_compare import comparable_request
    common_inputs = None
    for backend in backends:
        if backend not in record["backends"]:
            raise ValueError("missing frozen backend: " + backend)
        side = record["backends"][backend]
        if set(side["inputs"]) != set(plan["cases"]) or (common_inputs is not None and common_inputs != side["inputs"]):
            raise ValueError("training sets or input identities differ across backends")
        common_inputs = side["inputs"]
        for case, recorded in side["inputs"].items():
            inputs = folder / backend / "inputs" / case
            request = read(inputs / "request.json")
            if (digest(comparable_request(request)) != recorded["request"]
                    or digest(read(inputs / "expected.json")) != recorded["expected"]):
                raise ValueError("frozen training workload changed: " + case)
        expected = [(case, n) for n in range(1, plan["rounds"] + 1) for case in plan["cases"]]
        if ([(x["case"], x["repeat"]) for x in side["raw"]] != expected
                or len({x["file"] for x in side["raw"]}) != len(expected)
                or any(record["hashes"].get(x["file"]) != x["sha256"] for x in side["raw"])
                or record["hashes"].get(side["profile"]) != side["profile_sha256"]):
            raise ValueError("frozen training process inventory differs")
        merged = side["merge_command"][4:]
        if len(merged) != len(expected):
            raise ValueError("wrong number of merge inputs")
        for item, argument in zip(side["raw"], merged):
            prefix = "--weighted-input=" + str(plan["weights"][item["case"]]) + ","
            raw = Path(item["file"])
            run = folder / raw.parent
            command = read(run / "command.json")
            if (not argument.startswith(prefix) or not Path(argument[len(prefix):]).as_posix().endswith("/"+raw.as_posix())
                    or raw.parent != Path(backend)/"training"/item["case"]/f"repeat-{item['repeat']:02}"
                    or command["driver_sha256"] != side["instrumented_sha256"]):
                raise ValueError("training process or merge weight differs")
        builds = folder / "builds" / backend
        off, on = (read(builds / arm / "build.json") for arm in ("off", "on"))
        for key in ("backend", "source_files", "source_commit", "rustc", "cargo", "command", "resolved_features",
                    "capabilities", "profile_overrides", "native_build_policy"):
            left, right = off[key], on[key]
            if key == 'command':
                left, right = paired_build_command(left), paired_build_command(right)
            if left != right:
                raise ValueError("unpaired E09 builds: " + key)
        plain = compiler_flags(off["effective_rustflags_environment"])
        enabled = compiler_flags(on["effective_rustflags_environment"])
        requested = on["pgo_flags"]
        matches = [(key, i) for key,tokens in enabled.items() for i in range(len(tokens))
                   if tokens[i:i+len(requested)] == requested]
        if len(matches) != 1 or len(requested) != 2 or requested[0] != "-C":
            raise ValueError("effective compiler flags do not bind the frozen profile")
        key, index = matches[0]
        del enabled[key][index:index+len(requested)]
        if {k:v for k,v in enabled.items() if v} != {k:v for k,v in plain.items() if v}:
            raise ValueError("off/on builds differ in compiler flags beyond profile use")
        if (off["backend"] != backend or off["pgo"] or not on["pgo"] or on["profile_sha256"] != side["profile_sha256"]
                or off["instrumentation_sections"] or on["instrumentation_sections"]
                or not any("profile-use=" in flag for flag in on["pgo_flags"])
                or any(sha(builds / arm / "driver") != row["sha256"] for arm, row in (("off", off), ("on", on)))):
            raise ValueError("wrong PGO, binary or backend identity")
    return record
