"""Unified E04 lifecycle; engineering execution never implies scientific closure."""
import json
import uuid

import control_workloads as workload
from control_execution import TARGET_SECONDS, host_budget, project_cost


def preview(args):
    report = workload.readiness(args.profile)
    draft = report["draft"]
    from control_normal import SUITES, producer_vectors, bindings
    counts={suite:sum(len(producer_vectors(draft,w,suite,b)[0]) for w in ('core','swap','liquidation')
                      for b in bindings(draft,suite))
            for suite in SUITES}
    from control_family import NATIVE
    report.update(action=args.action, experiment="E04", cases=list(workload.CASES),
                  execution_budget=host_budget(args.jobs),
                  logical_case_count=len(workload.CASES),
                  authorization_supplement=dict(layout_pairs=3, kernel_checks=len(NATIVE), fixed_targets_added=0),
                  frozen_execution_count=None, deployment_seed_count=None,
                  compilation_configuration_count=None,
                  available_engineering_samples_per_seed=counts,
                  available_engineering_samples=sum(counts.values())*len(draft['seeds']),
                  missing_targets_remain_required=True,
                  coverage_denominators={case: len(targets) for case, targets in draft["case_targets"].items()},
                  sampling=dict(seeds=draft["seeds"], repetitions=1, warmup=0),
                  efficiency=project_cost("paper" if args.profile == "paper" else "quick", phase_seconds={},
                                          artifact_bytes=None, raw_bytes=None, measured_identity=None, required_identity=None),
                  targets_seconds=TARGET_SECONDS,
                  note="Read-only implementation preview. Draft vectors do not replace the required frozen execution union.")
    return report


def lifecycle(args, runner):
    if args.case == "E04-FAMILY":
        from control_family import NATIVE, launch
        if args.action == "list" or args.dry_run:
            print(f"E04-FAMILY   3 cross-layout pairs and {len(NATIVE)} Kernel checks; separate from the 399 fixed targets")
            return 0
        identity = args.run_id or 'family-' + uuid.uuid4().hex[:12]
        runner.require(runner.ID.fullmatch(identity), "invalid E04 family run-id")
        runner.require(args.run_id or args.action in ("run", "all", "prepare"), "saved family run needs --run-id")
        directory = runner.run_path("E04", args.profile, identity) / "authority-family"
        runner.require(not args.skip_existing, "use --resume for an existing family run")
        print("E04 authorization batch:", directory, flush=True)
        launch(directory, "collect" if args.action == "plot" else args.action, jobs=args.jobs, resume=args.resume)
        return 0
    if args.action == "list":
        for case in workload.CASES:
            if not args.case or args.case == case:
                print(f"E04 {case:28} conditional  production-real  native matrix available; evidence required")
        if not args.case:
            print("E04 E04-FAMILY                   supplemental  live-loan transfer and view restoration")
        return 0
    runner.require(not args.case or args.case in workload.CASES, "unknown E04 case")
    runner.require(not args.skip_existing, "E04 new batches execute fresh samples; use --resume for the same run-id")
    report = preview(args)
    if args.dry_run:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    import control_closeout as closeout
    identity=args.run_id or 'control-'+uuid.uuid4().hex[:12]
    runner.require(runner.ID.fullmatch(identity), 'invalid E04 run-id')
    directory=runner.run_path('E04',args.profile,identity)
    if args.action in ('prepare','run','all'):
        if directory.exists():
            runner.require(args.resume, 'E04 run exists; use --resume or a new run-id')
            closeout.prepared(directory)
        else:
            runner.require(not args.resume, 'cannot resume an absent E04 run')
            closeout.prepare(directory,args.profile,args.jobs,args.case)
        if args.action=='prepare':
            print(json.dumps(dict(status='PREPARED',directory=str(directory),science_pass=False)))
            return 0
        closeout.execute(directory,args.jobs,resume=args.resume)
    else:
        runner.require(args.run_id, 'saved E04 stages require --run-id')
    result=closeout.verify(directory) if args.action=='verify' else closeout.collect(directory)
    if args.action=='verify':
        runner.require(closeout.read(directory/'summary.json')==result, 'saved E04 summary differs from recomputed evidence')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result['status']=='PASS' else 2
