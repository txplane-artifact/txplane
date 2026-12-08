"""E05 lifecycle: separate causal cases, sealed raw, and offline re-evaluation."""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

from build_storage import record_source, seal_inputs, source_identity, source_layout, verify_inputs, verify_provenance
from real_build import sha

CASES = {"E05-COMP": "e05_comp", "E05-EVOL-FUNC": "e05_func", "E05-EVOL-SEC": "e05_sec"}
CONTRACT = "e05-composition-evolution-v2"
DIRECTORY = "experiments/e05-composition-evolution"


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    temporary.replace(path)


def require(value, message):
    if not value:
        raise ValueError(message)


def inventory(directory):
    paths = list(Path(directory).rglob("*"))
    require(not any(p.is_symlink() for p in paths), "E05 evidence contains a symlink")
    return {p.relative_to(directory).as_posix(): sha(p) for p in sorted(paths) if p.is_file()}


def plan(profile, case=None):
    require(profile in ("quick", "debug", "paper"), "E05 supports quick/debug/paper semantic experiments")
    require(case is None or case in CASES, "unknown E05 case")
    return dict(schema="txplane.e05.plan.v1", contract=CONTRACT, profile=profile,
                cases=[case] if case else list(CASES), seeds=[0, 1, 2] if profile == "paper" else [0],
                repetitions=1, warmup=0, run_kind="production-real", fixture_kind="production-deploy",
                primary_claims={c: "C4" if c == "E05-COMP" else "C3" for c in ([case] if case else CASES)},
                seed_usage={"E05-COMP": "settlement amount = 25 + seed; fixed within each OFAT comparison",
                            "E05-EVOL-FUNC": "independent repetition; semantic input unchanged",
                            "E05-EVOL-SEC": "independent repetition; semantic input unchanged"},
                sampling_scope="finite semantic matrix and fixed-key replay; no latency distribution claim",
                science_pass=False)


def prepare(root, directory, profile, case=None):
    root, directory = Path(root).resolve(), Path(directory).resolve()
    require(not directory.exists(), "E05 run already exists")
    metadata = plan(profile, case)
    directory.mkdir(parents=True)
    files = source_identity(root)
    source = record_source(root, directory, files)
    from source_applicability import t9_replay_input
    # Preserve the existing runner layout so imports resolve in a moved archive.
    names = [name for name in files if (
        name.startswith("experiments/support/runner/") and name.endswith(".py")
        or name.startswith(DIRECTORY + "/")
        or name in ("experiments/workloads/w-callback-v1.json", "experiments/workloads/w-app-liquidation-v1.json")
        or t9_replay_input(name))]
    frozen = seal_inputs(root, directory / "replay", names, files)
    lock = read(root / DIRECTORY / "config/design-source.json")
    from public_protocol import freeze
    freeze(root, lock, directory / "design")
    from configured_build import options
    configuration = options(root, {})
    write(directory / "configuration.json", configuration)
    if (root / "txplane.toml").exists():
        shutil.copyfile(root / "txplane.toml", directory / "txplane.toml")
    metadata.update(run_id=directory.name, source_commit=source["base_commit"],
                    source_dirty=source["dirty"], source_patch_sha256=source["patch_sha256"],
                    replay_inputs=frozen, design=lock)
    write(directory / "run.json", metadata)
    write(directory / "prepare.json", dict(schema="txplane.e05.prepare.v1", files={
        **{n: sha(directory / n) for n in ("run.json", "source.json", "source.patch", "configuration.json")},
        **({"txplane.toml": sha(directory / "txplane.toml")} if (directory / "txplane.toml").exists() else {}),
        **{"design/" + n: h for n, h in lock["documents"].items()}}))
    write(directory / "status.json", dict(state="prepared"))
    return metadata


def prepared(directory):
    directory = Path(directory)
    seal = read(directory / "prepare.json")
    require(seal.get("schema") == "txplane.e05.prepare.v1", "invalid E05 prepare schema")
    require(all(not Path(n).is_absolute() and ".." not in Path(n).parts and
                sha(directory / n) == h for n, h in seal["files"].items()), "E05 prepared evidence changed")
    metadata = read(directory / "run.json")
    expected = plan(metadata["profile"])
    require(metadata.get("contract") == CONTRACT and metadata.get("seeds") == expected["seeds"] and
            metadata.get("cases") and len(set(metadata["cases"])) == len(metadata["cases"]) and
            set(metadata["cases"]) <= CASES.keys(), "E05 schedule changed")
    source = verify_provenance(directory)
    require(source["base_commit"] == metadata["source_commit"] and
            source["patch_sha256"] == metadata["source_patch_sha256"] and
            type(metadata["source_dirty"]) is bool and
            metadata["source_dirty"] == source["dirty"] == bool((directory / "source.patch").read_bytes()),
            "E05 source identity differs")
    require("configuration.json" in seal["files"], "E05 configuration identity missing")
    if "txplane.toml" in source["files"]:
        require(seal["files"].get("txplane.toml") == source["files"]["txplane.toml"],
                "E05 frozen configuration differs from source")
    verify_inputs(directory / "replay", metadata["replay_inputs"])
    return metadata


def verify_build_source(manifest, source):
    from e05_build import compilation_inputs, legacy_compilation_inputs
    from compile_policy import included
    inputs = (compilation_inputs(source["files"], included=included(manifest))
              if 'compiler_input_policy' in manifest else legacy_compilation_inputs(source["files"]))
    require(manifest["inputs"] == inputs and
            manifest["layout"] == {name: source["layout"][name] for name in inputs},
            "E05 evolution artifacts came from different compilation inputs or layout")


def execute(root, directory):
    root, directory = Path(root), Path(directory)
    metadata = prepared(directory)
    source = verify_provenance(directory)
    from configured_build import options as configured_options, compiler_options
    require(configured_options(root, {}) == compiler_options(read(directory / "configuration.json")),
            "E05 resolved build configuration changed since prepare")
    require(source_identity(root) == source["files"] and source_layout(root, source["files"]) == source["layout"],
            "E05 source changed since prepare; create a fresh run")
    write(directory / "status.json", dict(state="running"))
    evolution_build = directory / "build/evolution" if any(c!='E05-COMP' for c in metadata['cases']) else None
    composition_build = directory / "build/composition" if 'E05-COMP' in metadata['cases'] else None
    def prepare_shared(kind):
        if kind=='evolution':
            from e05_build import prepare as build, check_build
            destination=evolution_build
        else:
            from e05_comp import prepare as build, check_build
            destination=composition_build
        if destination.exists():check_build(destination)
        else:build(root,destination)
        verify_build_source(check_build(destination),source)
        require(evolution_manifest_configuration(destination) == compiler_options(read(directory / "configuration.json")),
                "E05 build configuration differs from prepared configuration")
        write(directory / "records" / (kind+"-build.json"), dict(files=inventory(destination)))
    from intra_execution import parallel_map
    parallel_map('E05-shared-builds', [name for name,path in
        (('evolution',evolution_build),('composition',composition_build)) if path is not None],
        prepare_shared,phase='build',out=directory)
    def execute_case(case):
        output = directory / "raw" / case
        record_path = directory / "records" / (case + ".json")
        if record_path.exists():
            record = read(record_path)
            require(inventory(output) == record["files"], f"E05 saved raw changed: {case}")
            require(record["state"] == "executed", f"E05 {case} failed; preserved raw requires a new run")
            return
        require(not output.exists(), f"E05 unfinished raw retained at {output}; create a fresh run")
        print(f"E05 RUN {case} seeds={metadata['seeds']}", flush=True)
        try:
            options = {}
            options["build_directory"] = composition_build if case=="E05-COMP" else evolution_build
            importlib.import_module(CASES[case]).run(root, output, profile=metadata["profile"], seeds=metadata["seeds"], **options)
            require(source_identity(root) == source["files"] and source_layout(root, source["files"]) == source["layout"],
                    "E05 source changed during execution")
            write(record_path, dict(state="executed", files=inventory(output)))
        except Exception as error:
            write(record_path, dict(state="failed", error=f"{type(error).__name__}: {error}", files=inventory(output)))
            raise
    from intra_execution import parallel_map
    try:
        parallel_map('E05-cases',[c for c in metadata['cases'] if c!='E05-COMP'],execute_case,phase='functional',out=directory)
        # COMP owns the released pool, so its complete histories can fan out.
        # A nested case worker would otherwise serialize every COMP shard.
        if 'E05-COMP' in metadata['cases']:
            execute_case('E05-COMP')
    except BaseException:
        write(directory/'status.json',dict(state='failed',reason='native case failure; retained records'))
        raise
    write(directory / "status.json", dict(state="executed"))


def evolution_manifest_configuration(build):
    from configured_build import compiler_options
    options = read(Path(build) / "manifest.json")["options"]
    return compiler_options({"configuration": options["configuration"]} if "configuration" in options else {})


def verify(directory):
    """Read raw through each independent oracle; never trust a saved PASS."""
    from configured_build import compiler_options
    directory = Path(directory).resolve()
    metadata = prepared(directory)
    source = verify_provenance(directory)
    evolution_manifest = None
    if any(case != "E05-COMP" for case in metadata["cases"]):
        build_record = directory / "records/evolution-build.json"
        if build_record.exists():
            from e05_build import check_build
            build = directory / "build/evolution"
            evolution_manifest = check_build(build)
            require(inventory(build) == read(build_record)["files"], "E05 shared evolution artifacts changed")
            verify_build_source(evolution_manifest, source)
            require(evolution_manifest_configuration(build) == compiler_options(read(directory / "configuration.json")),
                    "E05 evolution build configuration differs")
    cases = {}
    for case in metadata["cases"]:
        output = directory / "raw" / case
        record_path = directory / "records" / (case + ".json")
        if not record_path.exists():
            cases[case] = dict(status="INCOMPLETE", reason="raw execution not sealed")
            continue
        record = read(record_path)
        require(record["files"] and inventory(output) == record["files"], f"E05 raw inventory changed: {case}")
        if record["state"] != "executed":
            cases[case] = dict(status="INCOMPLETE", reason=record.get("error", "execution incomplete"))
            continue
        if case == "E05-COMP":
            comp_build = output / "build"
            comp_artifacts = read(comp_build / "artifacts.json")
            require(inventory(comp_build) == {**comp_artifacts, "artifacts.json": sha(comp_build / "artifacts.json")},
                    "E05 COMP build inventory differs from actual artifacts")
            request = read(output / "request.json")
            from e05_comp import check_build as check_comp_build
            comp_manifest = check_comp_build(comp_build)
            verify_build_source(comp_manifest, source)
            require(evolution_manifest_configuration(comp_build) == compiler_options(read(directory / "configuration.json")),
                    "E05 COMP build configuration differs")
            require(request["artifacts"] == {name: digest for name, digest in comp_artifacts.items()
                    if name in ("producer", "kernel.elf") or name.endswith((".bpa", ".txar"))},
                    "E05 COMP executed identities differ from sealed build")
        else:
            require(evolution_manifest is not None, "E05 evolution build evidence missing")
            case_plan = read(output / ("plan.json" if case == "E05-EVOL-FUNC" else "index.json"))
            require(case_plan["driver_sha256"] == evolution_manifest["files"]["driver"], "E05 driver provenance differs")
            requests = list(output.glob("seed-*/request.json")) if case == "E05-EVOL-FUNC" else list(output.glob("*.request.json"))
            require(requests, "E05 execution requests missing")
            for path in requests:
                request = read(path)
                artifacts = [request["kernel"], *[v for v in request["scenario"].values()
                              if isinstance(v, dict) and "sha256" in v]]
                require(all(evolution_manifest["files"].get(Path(a["path"]).name) == a["sha256"] for a in artifacts),
                        "E05 executed artifact differs from sealed build")
            if case == "E05-EVOL-FUNC":
                structure = read(output / "structural.json")
                require(structure["baseline_commit"] == source["base_commit"] and
                        all(row["current_sha256"] == source["files"].get(row["path"]) for row in structure["sources"]),
                        "E05 structural comparison differs from sealed source")
                require(all(value["sha256"] == evolution_manifest["files"].get(name) and
                            value["bytes"] == (build / name).stat().st_size
                            for name, value in structure["artifacts"].items()),
                        "E05 structural artifact measurements differ from sealed build")
        try:
            cases[case] = importlib.import_module(CASES[case]).verify(output)
        except (ValueError, KeyError, TypeError) as error:
            cases[case] = dict(status="FAIL", seeds=metadata["seeds"], error=str(error))
        require(cases[case].get("status") in ("PASS", "FAIL", "INCOMPLETE"), f"invalid oracle report: {case}")
        require(cases[case]["status"] != "PASS" or cases[case].get("seeds") == metadata["seeds"],
                f"E05 oracle seed denominator differs: {case}")
    status = "FAIL" if any(r["status"] == "FAIL" for r in cases.values()) else (
        "PASS" if all(r["status"] == "PASS" for r in cases.values()) else "INCOMPLETE")
    from science_acceptance import result as science_result
    return dict(schema="txplane.e05.summary.v1", contract=CONTRACT, run_id=metadata["run_id"],
                profile=metadata["profile"], seeds=metadata["seeds"], status=status, cases=cases,
                e05_complete=status == "PASS" and set(cases) == CASES.keys(),
                source_commit=metadata["source_commit"], source_dirty=metadata["source_dirty"],
                source_patch_sha256=metadata["source_patch_sha256"],
                **science_result('E05 registered composition and evolution matrix; C3/C4 measured scope', dict(
                    native_oracles=status=='PASS', full_catalog=set(cases)==CASES.keys(),
                    formal_seeds=metadata['profile']=='paper' and metadata['seeds']==[0,1,2],
                    clean_source=metadata['source_dirty'] is False)),
                limitations=["E05 local semantic results do not discharge C1/C2 or cross-experiment H6-S gates",
                             "No arbitrary module composition, dynamic replacement/deactivation, or performance superiority claim"])


def collect(directory):
    directory = Path(directory).resolve()
    prepared(directory)
    script = directory / "replay/experiments/support/runner/e05_experiment.py"
    proc = subprocess.run([sys.executable, "-B", str(script), "verify", str(directory)],
                          capture_output=True, text=True, timeout=600)
    require(proc.returncode in (0, 1, 2) and proc.stdout.strip(), f"E05 frozen verifier failed: {proc.stderr}")
    result = json.loads(proc.stdout)
    require(result.get("schema") == "txplane.e05.summary.v1", f"E05 frozen verification failed: {result}")
    write(directory / "summary.json", result)
    rows = ["case\tstatus\n"] + [f"{case}\t{r['status']}\n" for case, r in result["cases"].items()]
    (directory / "tables").mkdir(exist_ok=True)
    (directory / "tables/cases.tsv").write_text("".join(rows))
    (directory / "report.md").write_text(
        f"# E05 {result['run_id']}\n\nStatus: **{result['status']}**. "
        f"Complete E05: `{str(result['e05_complete']).lower()}`.\n\n"
        f"Source: `{result['source_commit']}`; dirty: `{result['source_dirty']}`; "
        f"patch SHA-256: `{result['source_patch_sha256']}`.\n\n"
        "| Case | Status |\n| --- | --- |\n" +
        "".join(f"| {case} | {r['status']} |\n" for case, r in result["cases"].items()) +
        "\nFull checks and limitations: [summary.json](summary.json). "
        "Local semantic acceptance does not imply global C3/C4 scientific admission.\n")
    write(directory / "status.json", dict(state="verified" if result["status"] == "PASS" else result["status"].lower()))
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if plot_support.is_dir():
        if str(plot_support) not in sys.path:
            sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_e05_paper
        export_e05_paper(directory / "summary.json", directory / "paper")
    return result


def lifecycle(args, runner):
    require(not args.batch_id, "E05 uses --run-id")
    preview = plan(args.profile, args.case)
    require(args.action in ("list", "prepare", "run", "all", "collect", "verify", "plot"), "unsupported E05 action")
    if args.action == "list":
        for case in preview["cases"]:
            print(f"E05 {case:28} ready production-real primary_claim={preview['primary_claims'][case]}")
        return 0
    if args.dry_run:
        print(json.dumps(dict(action=args.action, **preview), ensure_ascii=False, indent=2))
        return 0
    identity = args.run_id or "e05-" + uuid.uuid4().hex[:12]
    require(runner.ID.fullmatch(identity), "invalid E05 run-id")
    directory = runner.run_path("E05", args.profile, identity)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with runner.locked(directory.parent):
        if args.action in ("prepare", "run", "all"):
            if directory.exists():
                require(args.resume or args.skip_existing, "E05 run exists; use --resume or a new --run-id")
                saved = prepared(directory)
                require(saved["cases"] == preview["cases"] and saved["profile"] == args.profile, "E05 selection differs from saved run")
                if args.skip_existing:
                    source = verify_provenance(directory)
                    require(source_identity(runner.ROOT) == source["files"] and
                            source_layout(runner.ROOT, source["files"]) == source["layout"],
                            "E05 source changed; use verify for historical evidence or create a new run")
            else:
                require(not (args.resume or args.skip_existing), "E05 resume/reuse requires an existing explicit --run-id")
                prepare(runner.ROOT, directory, args.profile, args.case)
            if args.action == "prepare":
                print(json.dumps(dict(status="PREPARED", directory=str(directory))))
                return 0
            if not args.skip_existing:
                execute(runner.ROOT, directory)
        else:
            require(args.run_id, "saved E05 stages require --run-id")
        result = collect(directory)
    print(json.dumps(dict(directory=str(directory), **result), ensure_ascii=False, indent=2))
    return 0 if result["status"] == "PASS" else 1 if result["status"] == "FAIL" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify",))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.directory)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        raise SystemExit(0 if result["status"] == "PASS" else 1 if result["status"] == "FAIL" else 2)
    except (ValueError, KeyError, OSError) as error:
        print(json.dumps(dict(status="FAIL", error=str(error))))
        raise SystemExit(1)
