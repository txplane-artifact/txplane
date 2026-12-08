#!/usr/bin/env python3
"""Portable E08 A-D / E09 raw replay. No rebuild, guest execution or paper admission.

Create: python3 -B evidence_archive.py --run RUN [--run RUN] --output EMPTY_DIRECTORY
Replay: python3 -B ARCHIVE/tools/evidence_archive.py --replay ARCHIVE
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys



def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(root, name):
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("archive path escapes root: " + str(name))
    return path


def copy_file(source, target, expected=None):
    if source.is_symlink() or not source.is_file():
        raise ValueError("not a regular evidence file: " + str(source))
    checksum = sha(source)
    if expected is not None and checksum != expected:
        raise ValueError("source evidence changed: " + str(source))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if sha(target) != checksum:
            raise ValueError("conflicting archive file: " + str(target))
    else:
        shutil.copy2(source, target)
    if sha(target) != checksum or sha(source) != checksum:
        raise ValueError("evidence changed while copying: " + str(source))


def create(runs, output):
    import e09_cases
    supported = {"E08-A", "E08-B", "E08-C", "E08-D"} | set(e09_cases.NAMES)
    # Never merge into or overwrite another archive, even if a prior attempt failed.
    output.mkdir(parents=True, exist_ok=False)
    entries = []
    seen = set()
    for source in runs:
        source = source.resolve()
        config = read(source / "config/effective.json")
        case, experiment, profile = config["case"]["id"], config["experiment_id"], config["profile"]["name"]
        if case not in supported or experiment != case[:3] or profile not in ("quick", "debug"):
            raise ValueError("unsupported scoped archive case/profile")
        relative = Path("experiments/results") / experiment / profile / source.name
        if str(relative) in seen:
            raise ValueError("duplicate archive run")
        seen.add(str(relative))
        target = inside(output, relative)
        binding = config[experiment.lower()]
        artifact_source = inside(source.parent, Path(source.name) / binding["artifacts"])
        artifact_target = inside(output / "experiments/results" / experiment / profile,
                                 Path(source.name) / binding["artifacts"])
        manifest = read(artifact_source / "manifest.json")
        if sha(artifact_source / "manifest.json") != binding["artifact_manifest_sha256"]:
            raise ValueError("artifact identity changed")
        copy_file(artifact_source / "manifest.json", artifact_target / "manifest.json", binding["artifact_manifest_sha256"])
        for name, checksum in manifest["artifacts"].items():
            copy_file(inside(artifact_source, name), inside(artifact_target, name), checksum)
        proof = read(source / "derived/verification.json")
        if proof["status"] != "verified" or proof["raw_checksums_sha256"] != sha(source / "checksums.json"):
            raise ValueError("source run is not independently verified")
        checksums = read(source / "checksums.json")
        for name, checksum in checksums["files"].items():
            copy_file(inside(source, name), inside(target, name), checksum)
        for name in ("checksums.json", "status.json"):
            copy_file(source / name, target / name)
        reference = Path("references") / experiment / profile / (source.name + ".json")
        copy_file(source / "derived/verification.json", output / reference)
        entries.append(dict(run=str(relative), case=case, reference=str(reference),
                            source_checksums_sha256=proof["raw_checksums_sha256"]))
    for name in ("evidence_archive.py", "case_reports.py", "e09_cases.py", "probe_counts.py"):
        copy_file(Path(__file__).with_name(name), output / "tools" / name)
    inventory = {str(p.relative_to(output)): sha(p) for p in sorted(output.rglob("*")) if p.is_file() and p.name != "status.json"}
    write(output / "archive.json", dict(schema_version=1, runs=entries, files=inventory,
        source_build_reproduced=False, long_term_archive=False, science_pass=False,
        scope="frozen raw/oracle replay; E08-F-style engineering check, not complete H6-A",
        command=["python3", "-B", "tools/evidence_archive.py", "--replay", "."]))


def check_inventory(root):
    manifest = read(root / "archive.json")
    if manifest["schema_version"] != 1 or not manifest["runs"]:
        raise ValueError("empty/unsupported archive")
    for name, checksum in manifest["files"].items():
        if sha(inside(root, name)) != checksum:
            raise ValueError("archive checksum mismatch: " + name)
    return manifest


def worker(root, entry):
    run = inside(root, entry["run"])
    support = run / "config/inputs/experiments/support/runner"
    sys.path.insert(0, str(support))
    import case_reports  # Use this run's frozen case registry and reporting code.
    spec = importlib.util.spec_from_file_location("archived_runner", support / "main.py")
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)
    runner.ROOT, runner.EXP, runner.RESULTS = root, root / "experiments", root / "experiments/results"
    with runner.locked(run):
        runner.integrity(run)
        if not runner.verify(run):
            raise ValueError("frozen oracle rejected archive: " + entry["run"])
        report = runner.read(run / "derived/verification.json")
        if report != read(inside(root, entry["reference"])):
            raise ValueError("replayed verification differs from reference")
        runner.plot(run)
        case_reports.export(run, runner)
        return dict(run=entry["run"], case=entry["case"], status="verified",
            verification_sha256=sha(run / "derived/verification.json"),
            raw_checksums_sha256=sha(run / "checksums.json"),
            tables={p.name: sha(p) for p in sorted((run / "tables").glob("*")) if p.is_file()})


def replay(root):
    manifest = check_inventory(root)
    rows = []
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME") and not k.startswith("TXPLANE_")}
    for index, entry in enumerate(manifest["runs"]):
        # Separate interpreter per run: no imports from another batch's oracle.
        process = subprocess.run([sys.executable, "-B", str(root / "tools/evidence_archive.py"),
            "--worker", str(root), str(index)], cwd=root, env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
        (root / f"replay-{index}.stderr.log").write_text(process.stderr)
        if process.returncode:
            raise ValueError(f"archive replay failed: {entry['run']}; see replay-{index}.stderr.log")
        rows.append(json.loads(process.stdout))
    # status.json is mutable lifecycle metadata; all actual evidence remains sealed.
    check_inventory(root)
    result = dict(status="pass", runs=rows, archive_sha256=sha(root / "archive.json"),
                  source_build_reproduced=False, long_term_archive=False, science_pass=False)
    write(root / "replay.json", result)
    return result


def application_gate(root, replayed):
    """Require both first-tier applications; never upgrade the full H6-S gate."""
    required = {'E09-TRANSFER': {'transfer'}, 'E09-COUNTER': {'read','increment'}}
    coverage, sources = {case:set() for case in required}, []
    common_modes={'off','count-only','trace'}
    for entry in replayed['runs']:
        case = entry['case']
        if case not in required:
            continue
        path = inside(root, Path(entry['run']) / 'tables/application-consistency.json')
        if sha(path) != entry['tables'].get(path.name):
            raise ValueError('application consistency table changed')
        report = read(path)
        if report['status'] != 'scoped-pass' or report['case'] != case:
            raise ValueError('application consistency not verified')
        common_modes.intersection_update(report['modes'])
        pairs = [p for p in report['pairs'] if p['iteration'] >= 0]
        coverage[case].update(p['operation'] for p in pairs if p['status']=='Committed')
        if not any(p['expected']!='commit' for p in pairs) or not any(p['name'].startswith('recovery') for p in pairs):
            raise ValueError('application negative/recovery coverage missing')
        sources.append(dict(run=entry['run'], case=case, table_sha256=sha(path),
                            verification_sha256=entry['verification_sha256'], pairs=len(pairs)))
    if any(not operations <= coverage[case] for case,operations in required.items()):
        raise ValueError('application gate requires TRANSFER and COUNTER read/increment evidence')
    result = dict(schema_version=1, gate='E08-D', status='scoped-pass',
        scope='E09 transfer and counter read/write; common verified probe modes only',
        coverage={k:sorted(v) for k,v in coverage.items()}, sources=sources,
        modes=[m for m in ('off','count-only','trace') if m in common_modes],
        missing_modes=[m for m in ('count-only','full-event') if m not in common_modes],
        missing_workloads=['E01/E04/E06/E07 not certified by this application gate'],
        archive_sha256=sha(root/'archive.json'), replay_sha256=sha(root/'replay.json'),
        full_gate_pass=False, science_pass=False, paper_candidate=False)
    write(root/'application-gate.json',result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, action="append")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--application-gate", action="store_true", help="also require E09 transfer and counter read/write E08-D pairs")
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        root, index = Path(args.worker[0]).resolve(), int(args.worker[1])
        print(json.dumps(worker(root, check_inventory(root)["runs"][index])))
        return
    if args.replay and not args.run and not args.output:
        root = args.replay.resolve()
    elif args.run and args.output and not args.replay:
        root = args.output.resolve()
        create(args.run, root)
    else:
        parser.error("use --run RUN [--run RUN] --output NEW_DIRECTORY, or --replay ARCHIVE")
    try:
        result = replay(root)
        if args.application_gate:
            application_gate(root, result)
    except Exception as error:
        write(root / "replay.json", dict(status="fail", reason=str(error), science_pass=False))
        if args.application_gate:
            write(root / "application-gate.json", dict(status="fail", reason=str(error), full_gate_pass=False, science_pass=False))
        raise
    print(json.dumps(dict(status=result["status"], runs=len(result["runs"]), archive=str(root))))


if __name__ == "__main__":
    main()
