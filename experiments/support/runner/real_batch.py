"""E01 orchestration over the existing prepare/run/collect/verify lifecycle."""
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import uuid
import real_build
from science_acceptance import result as science_result, semantic_profile
from real_evidence import check_artifacts, profile_path


def summarize(batch, index, m):
    rows, verdicts = [], []
    required = index["required_cases"]
    for case in required:
        run = profile_path(index["runs"][case], index.get("real", {}), batch.parent.parent)
        m.integrity(run)
        path = run / "derived/verification.json"
        state = m.read(run / "status.json")["state"]
        case_result={"case": case, "state": state, "run": index["runs"][case], "verification_complete":False}
        rows.append(case_result)
        if not path.is_file():
            verdicts.append({"case": case, "id": "verification", "status": "not-run"})
            continue
        report = m.read(path)
        case_result.update({key:report.get(key) for key in ("sample_inventory_complete","recorded_samples","recorded_measured","recorded_warmup")})
        m.require(report["raw_checksums_sha256"] == m.digest(run / "checksums.json"), "stale verification")
        m.require(report.get("samples_sha256") == m.digest(run / "derived/samples.json"), "stale sample verification")
        profile = m.read(run / "config/effective.json")["profile"]
        expected = {(s, i) for s in profile["seeds"] for i in range(-profile["warmup"], profile["repetitions"])}
        samples = m.read(run / "derived/samples.json")["samples"]
        inventory = {(s["seed"], s["iteration"]) for s in samples}
        sample_ids = {s["sample"] for s in samples}
        judgments = report["verdicts"]
        case_result["verification_complete"] = (
            bool(expected) and inventory == expected and len(samples) == len(sample_ids) == len(expected)
            and len(judgments) == len(expected) and {v["sample"] for v in judgments} == sample_ids
            and report.get("sample_inventory_complete") is True
            and report.get("expected_samples") == report.get("recorded_samples") == len(expected)
            and all(v["status"] in ("pass", "semantic-fail") and v.get("requirements") for v in judgments)
        )
        if not case_result["verification_complete"]:
            verdicts.append({"case":case, "id":"verification-inventory", "status":"fail", "reason":"missing/duplicate/incomplete sample judgments"})
        for sample in report["verdicts"]:
            details = sample.get("requirements") or [{"id": "sample", "status": sample["status"], "reason": sample.get("reason", "missing oracle rows")}]
            verdicts.append({"case":case, "sample":sample["sample"], "id":"sample-status", "status":sample["status"]})
            verdicts.extend({"case": case, "sample": sample["sample"], **row} for row in details)
    passed = bool(rows) and all(r["state"] == "verified" and r["verification_complete"] for r in rows) and bool(verdicts) and all(v["status"] == "pass" for v in verdicts)
    complete = passed
    result = {"schema_version": 1, "contract": "design-20260921", "batch_id": index["batch_id"], "experiment": index["experiment"],
              "status": "PASS" if passed else "FAIL", "cases": rows, "requirements": verdicts,
              "h0_pass": passed if index["experiment"] == "E01" else None,
              "science_pass": False, "external_science_gates": "not-evaluated",
              "evidence_complete":complete,
              "paper_archive_complete": complete and index["profile"] == "paper",
              "batch_manifest_sha256": m.digest(batch / "batch.json")}
    result.update(science_result('E01 registered nine-case functional and fault matrix; H0 only', dict(
        complete_native_oracles=passed, full_catalog=len(set(required))==len(required)==9,
        formal_semantic_profile=index['profile']=='paper', clean_source=index.get('source',{}).get('dirty') is False)))
    m.write(batch / "design-verification.json", result)
    table = "case\trequirement\tstatus\treason\n"
    for row in verdicts:
        table += "\t".join(str(row.get(k, "")).replace("\t", " ").replace("\n", " ") for k in ("case", "id", "status", "reason")) + "\n"
    (batch / "requirements.tsv").write_text(table)
    plot_support = Path(__file__).resolve().parents[1] / "plot"
    if plot_support.is_dir():
        import sys as _sys
        if str(plot_support) not in _sys.path:
            _sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_e01_paper
        export_e01_paper(batch / "design-verification.json", batch / "paper")
    print(f"EXPERIMENT_RESULT {index['experiment']} {result['status']} cases={sum(r['state']=='verified' for r in rows)}/{len(rows)} science_pass={str(result['science_pass']).lower()}")
    print(f"Report: {batch / 'design-verification.json'}")
    return passed


def replay_profile(batch, m):
    """Verify a working copy of a portable E01 batch, using its sealed case inputs."""
    batch = Path(batch).resolve()
    index = m.read(batch / "batch.json")
    binding = index["real"]
    m.require(batch.name == index["batch_id"] == binding["batch_id"]
              and batch.parent.name == "batches" and index["experiment"] == "E01"
              and index["contract"] == "design-20260921" and binding.get("path_base") == "profile",
              "expected a profile-relative E01 batch in its original batches/<id> layout")
    profile_root = batch.parent.parent
    m.require(profile_path(binding["artifacts"], binding, profile_root) == batch / "artifacts",
              "E01 artifacts do not belong to this batch")
    check_artifacts({"real": binding}, profile_root)
    source = m.read(batch / "artifacts/source.json")
    m.require(source["base_commit"] == index["source"]["commit"]
              and (index["source"]["dirty"] or not source["dirty"]),
              "E01 batch source differs from its frozen artifacts")
    # The archived experiment manifest supplies the denominator even when the
    # new device has no checkout or registry for the other experiments.
    first = profile_path(index["runs"]["E01-SUCCESS"], binding, profile_root)
    manifest_dir = first / "config/inputs/experiments/e01-functional"
    manifest = m.toml(manifest_dir / "experiment.toml")
    expected = index["required_cases"]
    m.require(manifest["id"] == "E01" and len(set(expected)) == len(expected) == 9
              and len(manifest["cases"]) == len(expected) and index["selected_cases"] == expected
              and set(index["runs"]) == set(expected), "incomplete E01 case selection")
    dependencies = {}
    for case, case_path in zip(expected, manifest["cases"]):
        reference = index["runs"][case]
        name = index["batch_id"] + "-" + case.lower()
        m.require(reference == name, "E01 case is outside its batch")
        run = profile_path(reference, binding, profile_root)
        with m.locked(run):
            m.integrity(run, readonly=True)
            config = m.read(run / "config/effective.json")
            metadata = m.read(run / "run.json")
            case_root = run / "config/inputs/experiments/e01-functional"
            case_manifest = m.toml(m.contained(case_root, case_path))
            m.require(case_manifest["id"] == case and config["case"]["oracle_command"] == case_manifest["oracle_command"],
                      "E01 case or oracle differs from the frozen case catalog")
            m.require(metadata["source"] == index["source"] and metadata["run_id"] == name
                      and config["case"]["id"] == metadata["case_id"] == case
                      and config["experiment_id"] == metadata["experiment_id"] == "E01"
                      and config["profile"]["name"] == metadata["profile"] == index["profile"]
                      and config["real"] == {**binding, "dependencies": dependencies},
                      "E01 case source, profile or dependency binding changed")
            stored_profile = m.toml(run / "config/inputs/experiments/profiles" / (metadata["profile"] + ".toml"))
            if config['profile'].get('semantic_sampling') == 'finite-matrix-v1':
                stored_profile = semantic_profile('E01',case,stored_profile)
            m.require(all(config["profile"][key] == stored_profile[key]
                          for key in ("seeds", "warmup", "repetitions")), "E01 sample schedule changed")
            m.verify(run)
        dependencies[case] = reference
    return summarize(batch, index, m)


def lifecycle(args, configs, m):
    m.require(not args.resume and not args.skip_existing, "real batches are immutable; use run/verify --batch-id or a new batch")
    m.require(not args.run_id, "use --batch-id for E01 preparation (saved single-case verify supports --run-id)")
    eid = args.target
    batch_id = args.batch_id or datetime.now(timezone.utc).strftime("design-%Y%m%dT%H%M%S-") + uuid.uuid4().hex[:6]
    m.require(m.ID.fullmatch(batch_id), "invalid batch ID")
    batch = m.batch_path(eid, args.profile, batch_id)
    all_cases = [c["id"] for e in m.registries() if e["id"] == eid for c in e["case_configs"]]
    if batch.exists():
        m.require(args.action in ("run", "collect", "verify", "plot", "all"), "batch already exists")
        index = m.read(batch / "batch.json")
        m.require(index["contract"] == "design-20260921" and index["profile"] == args.profile and index["experiment"] == eid, "wrong/historical batch contract")
        m.require(set(index["runs"]) == set(index["selected_cases"]) and index["required_cases"] == all_cases, "case inventory changed")
        m.require(index["selected_cases"] == [c for c in all_cases if c in index["runs"]], "case dependency order changed")
        check_artifacts({"real": index["real"]}, batch.parent.parent)
    else:
        m.require(args.action in ("prepare", "run", "all"), "saved batch required")
        for c in configs:
            m.executable(c)
        m.require(not args.case or args.case not in ("E01-RESET",), "aggregate requires a complete batch")
        if args.profile == "paper":
            budget = max(c["profile"]["disk_mb"] for c in configs) * 1024**2
            m.require(shutil.disk_usage(m.ROOT).free >= budget, "paper archive requires its declared free disk budget; existing evidence will not be deleted")
        identity = m.source_identity()
        batch.mkdir(parents=True)
        artifacts = batch / "artifacts"
        artifacts.mkdir()
        try:
            real_build.build(m.ROOT, artifacts, m.invoke)
        except Exception as exc:
            m.write(batch / "preparation-failure.json", {"status": "infrastructure-fail", "reason": str(exc)})
            raise
        real = {"path_base": "profile", "batch_id": batch_id, "artifacts": artifacts.relative_to(batch.parent.parent).as_posix(), "artifact_manifest_sha256": m.digest(artifacts / "manifest.json")}
        m.require(m.source_identity() == identity, "source changed during preparation")
        runs = {}
        for c in configs:
            config = {**c, "real": {**real, "dependencies": dict(runs)}}
            run = m.prepare(config, identity, batch_id + "-" + c["case"]["id"].lower())
            runs[c["case"]["id"]] = run.relative_to(batch.parent.parent).as_posix()
        index = {"schema_version": 1, "contract": "design-20260921", "experiment": eid, "profile": args.profile,
                 "batch_id": batch_id, "source": identity, "real": real, "runs": runs,
                 "required_cases": all_cases, "selected_cases": list(runs)}
        m.write(batch / "batch.json", index)
    print(f"Batch: {batch}", flush=True)
    if args.action == "prepare":
        return 0
    executing = args.action in ("run", "all")
    if executing:
        m.require(m.source_identity() == index["source"], "source changed after batch prepare")
    # JSON objects are saved with sorted keys, not dependency order. In a
    # prepare/run split RESET must still run after all terminal cases.
    def run_case(case):
        run = profile_path(index["runs"][case], index.get("real", {}), batch.parent.parent)
        with m.locked(run):
            print(args.action.upper(), case, flush=True)
            if executing:
                state = m.read(run / "status.json")["state"]
                if state == "prepared":
                    if not m.execute(run):
                        return False  # Preserve the native interruption return code; do not start RESET.
                else:
                    m.require(state in ("executed", "collected", "verified", "semantic-fail"), "failed sample requires a new batch")
            if args.action == "collect":
                m.collect(run)
            if args.action in ("verify", "all"):
                if m.verify(run):
                    m.plot(run)
            if args.action == "plot":
                m.plot(run)
        return True
    from intra_execution import parallel_map
    terminals=[c for c in index['selected_cases'] if c!='E01-RESET']
    if executing:
        if not all(parallel_map('E01-terminals',terminals,run_case,out=batch)):
            return 2
    else:
        for case in terminals:run_case(case)
    if 'E01-RESET' in index['selected_cases']:
        if not run_case('E01-RESET'):
            return 2
    if executing:
        m.require(m.source_identity() == index["source"], "source changed during execution; no PASS")
    if args.action in ("verify", "all", "plot"):
        if set(index["runs"]) != set(all_cases):
            print("Incomplete selection: single-case evidence cannot pass the full experiment")
            return 1
        return 0 if summarize(batch, index, m) else 1
    return 0 if all(m.read(profile_path(r, index["real"], batch.parent.parent) / "status.json")["state"] in ("executed", "collected", "verified", "semantic-fail") for r in index["runs"].values()) else 2


if __name__ == "__main__":
    import argparse
    import main as runner

    parser = argparse.ArgumentParser(description="Replay a copied E01 batch with its frozen oracles.")
    parser.add_argument("batch", type=Path, help="working copy of the profile's batches/<id> directory")
    args = parser.parse_args()
    try:
        ok = replay_profile(args.batch, runner)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f"E01 offline verification failed: {error}\n")
    raise SystemExit(0 if ok else 1)
