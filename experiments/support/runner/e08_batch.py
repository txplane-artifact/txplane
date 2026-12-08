"""E08 production batch: one build, independent sample oracles, explicit scope gaps."""
from pathlib import Path
import uuid

import e01_build
import runtime_source

NATIVE = ("E08-A", "E08-B", "E08-C", "E08-D", "E08-E", "E08-F")
LIMITS = {
    "E08-A": "W-SMOKE engine/domain/object preparation only; no hardware cache claim",
    "E08-B": "W-SMOKE terminal histories and reset scans; no arbitrary workload or parallel reuse claim",
    "E08-C": "same-release schedule via governance API; no governance transaction/new-KCALL/H3 credit",
    "E08-D": "W-SMOKE off/count-only/trace; full-event and E04/E06/E07 workload coverage unavailable; E09 application gate separate",
    "E08-E": "single-capability Software/Host W-SMOKE terminal and off/count/trace transaction pairs; group representatives separately registered",
    "E08-F": "clean checkout native MWE and detached raw replay; long-term archive separately verified",
}


def lifecycle(args, configs, r):
    strict = runtime_source.strict_source()
    batch = None
    creating = operating = False
    try:
        r.require(args.profile in ("quick", "debug", "paper"), "unknown E08 profile")
        r.require(not args.resume and not args.skip_existing, "E08 uses explicit --batch-id for continuation; no implicit evidence reuse")
        r.require(not args.run_id, "E08 production runs use --batch-id, not --run-id")
        selected = [c for c in configs if c["case"]["id"] in (*NATIVE, "E08-E")]
        r.require(selected, "no E08 production cases selected")
        bid = args.batch_id or r.datetime.now(r.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
        r.require(r.ID.fullmatch(bid), "invalid batch ID")
        batch = r.batch_path("E08", args.profile, bid)
        if not (batch / "batch.json").exists():
            r.require(args.action in ("prepare", "run", "all"), "E08 batch not found")
            r.require(not batch.exists(), "incomplete batch retained; choose a new batch ID")
            cases = [c["case"]["id"] for c in selected]
            r.require("E08-F" not in cases or set(("E08-A", "E08-B", "E08-C", "E08-D")) <= set(cases), "E08-F requires full batch A/B/C/D inputs")
            batch.mkdir(parents=True)
            creating = True
            native = [c for c in selected if c["case"]["id"] in NATIVE]
            if native:
                for config in native:
                    r.executable(config)
                artifacts = batch / "artifacts"
                artifacts.mkdir()
                print(f"E08 batch={bid}: binding W-SMOKE drivers and artifacts", flush=True)
                manifest = e01_build.build(r.ROOT, artifacts, e08=True, backend="software-mmu")
                r.require(e01_build.identity(r.ROOT) == manifest["source_files"], "source changed during build")
                binding = {"batch_id": bid, "artifacts": f"../batches/{bid}/artifacts",
                           "artifact_manifest_sha256": r.digest(artifacts / "manifest.json"),
                           "runs": {c["case"]["id"]: f"{bid}-{c['case']['id']}" for c in native}}
                if "E08-E" in cases:
                    host_artifacts = batch / "host-artifacts"
                    host_artifacts.mkdir()
                    host = e01_build.build(r.ROOT, host_artifacts, e08=True, backend="host-mmu")
                    r.require(manifest["source_files"] == host["source_files"], "source changed between backend builds")
                    for name in ("kernel.elf", "smoke.bpa"):
                        r.require(manifest["artifacts"][name] == host["artifacts"][name], "backend guest/Kernel bytes differ")
                    binding["backends"] = {
                        "software-mmu": {k: binding[k] for k in ("artifacts", "artifact_manifest_sha256")},
                        "host-mmu": dict(artifacts=f"../batches/{bid}/host-artifacts",
                            artifact_manifest_sha256=r.digest(host_artifacts / "manifest.json"))}
                identity = {"commit": r.git("rev-parse", "HEAD").decode().strip(),
                            "source_sha256": r.digest_bytes(r.encoded(manifest["source_files"]))}
                for config in native:
                    config["e08"] = binding
                    r.prepare(config, identity, binding["runs"][config["case"]["id"]])
            else:
                binding = {"batch_id": bid, "runs": {}}
            plan = {"schema_version": 1, "batch_id": bid, "profile": args.profile, "cases": cases, "binding": binding}
            r.write(batch / "batch.json", plan)
            r.write(batch / "batch-lock.json", {"sha256": r.digest(batch / "batch.json")})
        r.require(r.digest(batch / "batch.json") == r.read(batch / "batch-lock.json")["sha256"], "batch identity changed")
        plan = r.read(batch / "batch.json")
        r.require(plan["batch_id"] == bid and plan["profile"] == args.profile, "wrong batch/profile")
        r.require(not args.case or args.case in plan["cases"], "case absent from frozen batch")
        already_prepared = args.action == "prepare" and not creating
        creating = False
        with r.locked(batch):
            operating = True
            summary = {"schema_version": 1, "batch_id": bid, "H6-S": "NOT_VERIFIED", "H6-A": "NOT_VERIFIED",
                       "science_pass": False, "paper_candidate": False, "cases": {}}
            executing = args.action in ("run", "all")
            if executing and plan["binding"]["runs"]:
                manifest = r.read(batch / "artifacts/manifest.json")
                summary["source_before"] = runtime_source.check(r.ROOT, manifest, strict)
            passed = True
            requested = [args.case] if args.case else plan["cases"]
            summary["requested_cases"] = requested
            previous = batch / "summary.json"
            if previous.exists():
                summary["cases"].update(r.read(previous).get("cases", {}))
            def execute_case(case):
                passed=True
                run = r.run_path("E08", args.profile, plan["binding"]["runs"][case])
                with r.locked(run):
                    r.integrity(run)
                    config = r.read(run / "config/effective.json")
                    r.require(config["e08"] == plan["binding"] and config["case"]["id"] == case, "mixed batch binding")
                    if already_prepared:
                        return case,None,True
                    state = r.read(run / "status.json")["state"]
                    print(f"E08 {case}: {args.action} ({state})", flush=True)
                    if executing and state in ("prepared", "interrupted", "running"):
                        from performance_host import exclusive
                        if case == "E08-F":
                            # The clean MWE child acquires the shared build/native lock itself.
                            passed = r.execute(run) and passed
                        else:
                            with exclusive():
                                passed = r.execute(run) and passed
                    if args.action in ("collect", "verify", "plot", "all"):
                        r.collect(run)
                    if args.action in ("verify", "all"):
                        ok = r.verify(run)
                        passed = ok and passed
                        if ok:
                            r.plot(run)
                    elif args.action == "plot":
                        r.plot(run)
                    if args.action in ("verify", "plot", "all") and r.read(run / "status.json")["state"] == "verified":
                        from case_reports import export
                        export(run, r)
                    state = r.read(run / "status.json")["state"]
                    row = {"run_id": run.name, "state": state, "scope": LIMITS[case],
                           "checksums_sha256": r.digest(run / "checksums.json"), "full_gate_pass": False, "run_outcome": "pass" if state == "verified" else state, "eligibility": "conditional"}
                    report = run / "derived/verification.json"
                    if report.exists():
                        result = r.read(report)
                        semantics = {v.get("semantic_sha256") for v in result["verdicts"] if v["status"] == "pass"}
                        r.require(state != "verified" or len(semantics) == 1 and None not in semantics, "independent repetitions disagree")
                        row.update(verification_sha256=r.digest(report), semantic_sha256=next(iter(semantics)) if len(semantics) == 1 else None)
                return case,row,passed
            from intra_execution import parallel_map
            completed=([execute_case(c) for c in requested if c!='E08-F'] if already_prepared or not executing else
                parallel_map('E08-functional-cases',[c for c in requested if c!='E08-F'],execute_case,out=batch if executing else None))
            # F consumes sealed A-D evidence and performs the independent rebuild.
            if 'E08-F' in requested and all(row[2] for row in completed):
                completed.append(execute_case('E08-F'))
            for case,row,ok in completed:
                passed=passed and ok
                if row is not None:summary['cases'][case]=row
            if already_prepared:
                print("E08 batch already prepared", batch)
                return 0
            if executing and plan["binding"]["runs"]:
                summary["source_after"] = runtime_source.check(r.ROOT, manifest, strict, announce=False)
            if args.action in ("verify", "all"):
                checked = [c for c in ("E08-A", "E08-C", "E08-D") if c in requested]
                if checked and all(summary["cases"][c]["state"] == "verified" for c in checked):
                    first = r.run_path("E08", args.profile, plan["binding"]["runs"][checked[0]])
                    script = first / "config/inputs/experiments/support/runner/e08_selftest.py"
                    command = [r.sys.executable, "-B", str(script), str(batch / "batch.json"), str(first.parent), r.json.dumps(checked)]
                    negatives = r.json.loads(r.subprocess.check_output(command, text=True, timeout=300))
                    required_negatives = 4 * len(checked)
                    if 'E08-D' in checked:
                        probe_run=r.run_path('E08',args.profile,plan['binding']['runs']['E08-D'])
                        probe_spec=probe_run / 'config/inputs/experiments/e08-consistency/expected/probes.json'
                        if probe_spec.exists() and 'count-only' in r.read(probe_spec)['modes']:
                            required_negatives += 2
                    r.require(negatives["status"] == "pass" and negatives["count"] == required_negatives, "negative oracle matrix incomplete")
                    r.write(batch / "negative-gates.json", negatives)
                    summary["negative_gates_sha256"] = r.digest(batch / "negative-gates.json")
            summary["status"] = "scoped-pass" if passed and args.action in ("verify", "all") else "prepared" if args.action == "prepare" else "incomplete" if passed else "FAIL"
            from science_acceptance import result as science_result
            source = r.read(batch/'artifacts/source.json') if args.profile=='paper' else {}
            summary.update(science_result('E08 registered A-F consistency and detached replay; not universal H6 coverage', dict(
                verified_now=passed and args.action in ('verify','all'),
                full_catalog=set(requested)==set(NATIVE),
                all_cases_verified=all(summary['cases'].get(c,{}).get('state')=='verified' for c in NATIVE),
                negative_oracles='negative_gates_sha256' in summary,
                formal_semantic_profile=args.profile=='paper', clean_source=source.get('dirty') is False)))
            r.write(batch / "summary.json", summary)
            lines = ["case\tstate\tfull_gate_pass\tscope"] + [f"{c}\t{v['state']}\tfalse\t{LIMITS[c]}" for c, v in summary["cases"].items()]
            (batch / "consistency.tsv").write_text("\n".join(lines) + "\n")
            r.write(batch / "summary-lock.json", {name: r.digest(batch / name) for name in ("summary.json", "consistency.tsv", "batch.json")})
            plot_support = Path(__file__).resolve().parents[1] / "plot"
            if plot_support.is_dir():
                if str(plot_support) not in r.sys.path:
                    r.sys.path.insert(0, str(plot_support))
                from experiment_hooks import export_e08_consistency_paper
                export_e08_consistency_paper(batch / "summary.json", batch / "paper")
            print(f"E08 {summary['status']} H6-S=NOT_VERIFIED H6-A=NOT_VERIFIED\nEvidence: {batch}", flush=True)
            return 0 if passed else 1
    except (OSError, ValueError, KeyError, r.subprocess.SubprocessError, KeyboardInterrupt) as error:
        failure = {"state": "interrupted" if isinstance(error, KeyboardInterrupt) else "infrastructure-fail",
                   "reason": str(error), "H6-S": "NOT_VERIFIED", "H6-A": "NOT_VERIFIED"}
        if creating:
            history = batch / ("failure-" + uuid.uuid4().hex + ".json")
            if (batch / "summary.json").exists():
                failure["previous_summary"] = r.read(batch / "summary.json")
            r.write(history, failure)
            r.write(batch / "summary.json", failure)
            r.write(batch / "summary-lock.json", {"summary.json": r.digest(batch / "summary.json"), history.name: r.digest(history)})
        elif operating:
            errors = r.RESULTS/"validation"/"e08-batch-errors"
            errors.mkdir(parents=True, exist_ok=True)
            receipt = errors/(uuid.uuid4().hex+".json")
            r.write(receipt, dict(failure, batch_id=bid, profile=args.profile, action=args.action, case=args.case))
            print("E08 batch error", receipt, flush=True)
        raise
