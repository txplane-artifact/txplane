"""Relocate frozen evidence into an empty archive and regenerate derived/tables."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from e01_build import sha
from e08_adapter import artifacts_for


def replay_archive(root, run_ids, profile="quick"):
    profile_root = root / "experiments/results/E08" / profile
    first = profile_root / run_ids[0]
    module = first / "config/inputs/experiments/support/runner/main.py"
    spec = importlib.util.spec_from_file_location("e08_archived_runner", module)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    runner.ROOT, runner.EXP, runner.RESULTS = root, root / "experiments", root / "experiments/results"
    rows = []
    for run_id in run_ids:
        run = profile_root / run_id
        runner.integrity(run)
        runner.collect(run)
        if not runner.verify(run):
            raise ValueError("archived independent oracle failed: " + run_id)
        runner.plot(run)
        from case_reports import export
        export(run, runner)
        report = runner.read(run / "derived/verification.json")
        rows.append({"run_id": run_id, "verification_sha256": sha(run / "derived/verification.json"),
                     "table_sha256": sha(run / "tables/gate.tsv"),
                     "semantic_sha256": sorted({v["semantic_sha256"] for v in report["verdicts"] if v["status"] == "pass"}),
                     "engineering_tables": {p.name: sha(p) for p in (run / "tables").glob("*") if p.is_file() and p.name not in ("gate.tsv", "lineage.json")}})
    return rows


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--replay":
        root = Path(sys.argv[2])
        print(json.dumps(replay_archive(root, json.loads(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else "quick")))
        return
    run = Path(os.environ["TXPLANE_RUN_DIR"])
    sample = Path(os.environ["TXPLANE_SAMPLE_DIR"])
    config = json.loads((run / "config/effective.json").read_text())
    binding = config["e08"]
    artifacts, manifest = artifacts_for(run, binding)
    from workspace_paths import repository_root
    from e08_mwe import RECONSTRUCTION_BUDGET, execute as execute_mwe
    if config['profile'].get('reconstruction_budget') != RECONSTRUCTION_BUDGET:
        raise ValueError('E08-F requires the frozen reconstruction budget')
    mwe = execute_mwe(repository_root(__file__), artifacts, sample / "mwe")
    cases = ["E08-A", "E08-B", "E08-C", "E08-D"]
    if not all(c in binding["runs"] for c in cases):
        raise ValueError("E08-F requires A/B/C/D in the same batch")
    if "E08-E" in binding["runs"]:
        cases.append("E08-E")
    from performance_host import exclusive
    with exclusive():
        archive = sample / "archive"
        profile_root = archive / "experiments/results/E08" / config["profile"]["name"]
        profile_root.mkdir(parents=True)
        references = []
        for case in cases:
            name = binding["runs"][case]
            source = run.parent / name
            if source.parent != run.parent or not source.is_dir():
                raise ValueError("invalid source run")
            status = json.loads((source / "status.json").read_text())
            if status["state"] != "verified":
                raise ValueError("E08-F source is not verified: " + case)
            shutil.copytree(source, profile_root / name, ignore=shutil.ignore_patterns("derived", "tables", "figures", ".lock"))
            references.append({"case_id": case, "run_id": name, "checksums_sha256": sha(source / "checksums.json"),
                               "verification_sha256": sha(source / "derived/verification.json"),
                               "table_sha256": sha(source / "tables/gate.tsv"),
                               "engineering_tables": {p.name: sha(p) for p in (source / "tables").glob("*") if p.is_file() and p.name not in ("gate.tsv", "lineage.json")}})
        copied = profile_root / "batches" / binding["batch_id"] / "artifacts"
        copied.mkdir(parents=True)
        for name in ["manifest.json", *manifest["artifacts"]]:
            target = copied / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(artifacts / name, target)
        if "E08-E" in cases:
            for backend, selected in binding["backends"].items():
                source, backend_manifest = artifacts_for(run, selected)
                destination = (profile_root / run.name / selected["artifacts"]).resolve()
                if destination == copied.resolve():
                    continue
                destination.mkdir(parents=True)
                for name in ["manifest.json", *backend_manifest["artifacts"]]:
                    target = destination / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source / name, target)
        frozen = profile_root / binding["runs"]["E08-A"] / "config/inputs/experiments/support/runner/e08_rebuild.py"
        # New interpreter and empty cwd: archived code/oracle, no live checkout imports.
        command = [sys.executable, "-B", str(frozen), "--replay", str(archive), json.dumps([r["run_id"] for r in references]), config["profile"]["name"]]
        with (sample / "rebuild.stderr.log").open("w") as stderr:
            result = subprocess.run(command, cwd=archive, text=True, stdout=subprocess.PIPE,
                                    stderr=stderr, timeout=RECONSTRUCTION_BUDGET['replay_timeout_seconds'], check=True)
        rebuilt = json.loads(result.stdout)
        value = {"schema_version": 1, "case_id": "E08-F", "run_kind": "production-real",
                 "fixture_kind": "production-deploy", "terminal_status": "recorded",
                 "seed": int(os.environ["TXPLANE_SEED"]), "iteration": int(os.environ["TXPLANE_ITERATION"]),
                 "archive_profile": config["profile"]["name"], "references": references, "rebuilt": rebuilt, "source_build_reproduced": True, "mwe": mwe,
                 "long_term_archive": False, "scope": "clean checkout build/native MWE plus relocated raw-to-derived-to-table rebuild"}
        (sample / "result.json").write_text(json.dumps(value, sort_keys=True) + "\n")



if __name__ == "__main__":
    main()
