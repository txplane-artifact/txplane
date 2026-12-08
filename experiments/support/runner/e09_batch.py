"""Application batches: frozen build and explicit capability gaps."""
from pathlib import Path
import uuid
import e01_build
import e09_cases
import runtime_source


def lifecycle(args, configs, r):
    from e09_scope import validate_request, RETIRED
    validate_request(args)
    strict = runtime_source.strict_source()
    r.require(args.profile in ('quick','debug','paper'), 'unknown E09 profile')
    r.require(not args.resume and not args.skip_existing and not args.run_id, 'E09 uses explicit --batch-id')
    bid = args.batch_id or r.datetime.now(r.timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:8]
    r.require(r.ID.fullmatch(bid), 'invalid batch ID')
    batch = r.batch_path('E09', args.profile, bid)
    if args.profile == 'paper':
        r.require((batch/'batch.json').is_file(), RETIRED)
    creating = operating = False
    try:
        if not (batch/'batch.json').exists():
            r.require(args.action in ('prepare','run','all') and not batch.exists(), 'batch missing or incomplete; use a new ID')
            batch.mkdir(parents=True)
            creating = True
            binding = dict(batch_id=bid, runs={}, cases={})
            def prepare_case(config):
                case=config['case']['id'];r.executable(config)
                artifacts=batch/'artifacts'/case;artifacts.mkdir(parents=True)
                options = dict(backend='software-mmu') if case in e09_cases.SEQUENCE_CASES else {}
                manifest=e01_build.build(r.ROOT, artifacts, experiment='e09-application',
                    workload=e09_cases.workload(case), members=e09_cases.members(case), **options)
                run_id=bid+'-'+case
                own=dict(batch_id=bid,artifacts=f'../batches/{bid}/artifacts/{case}',artifact_manifest_sha256=r.digest(artifacts/'manifest.json'))
                config['e09']=own
                r.prepare(config,{'commit':manifest['source_commit'],'source_sha256':r.digest_bytes(r.encoded(manifest['source_files']))},run_id)
                return case,run_id,own
            from intra_execution import parallel_map
            from cargo_binary_cache import frozen_batch, snapshot
            from component_reuse import preflight
            with frozen_batch(r.ROOT, snapshot(r.ROOT), preflight(r.ROOT)):
                prepared = parallel_map('E09-functional-builds', configs, prepare_case, phase='build',
                                        out=batch, identify=lambda config: config['case']['id'])
            for case,run_id,own in prepared:
                binding['runs'][case]=run_id;binding['cases'][case]=own
            r.write(batch/'batch.json',dict(batch_id=bid,profile=args.profile,cases=[c['case']['id'] for c in configs],binding=binding,
                                          study_id='E09-APP-FIT', admission_lock={}))
            r.write(batch/'batch-lock.json',dict(sha256=r.digest(batch/'batch.json')))
        r.require(r.digest(batch/'batch.json')==r.read(batch/'batch-lock.json')['sha256'],'batch identity changed')
        plan = r.read(batch/'batch.json')
        r.require(plan['batch_id']==bid and plan['profile']==args.profile,'batch/profile mismatch')
        requested = [args.case] if args.case else plan['cases']
        r.require(set(requested)<=set(plan['cases']),'case absent from frozen batch')
        already_prepared = args.action == 'prepare' and not creating
        creating = False
        with r.locked(batch):
            operating = True
            summary = dict(schema_version=1,batch_id=bid,requested_cases=requested,cases={},science_pass=False,paper_candidate=False)
            if (batch/"summary.json").exists():
                summary["cases"].update(r.read(batch/"summary.json").get("cases",{}))
            summary["source_checks"]={}
            passed=True
            def execute_case(case):
                passed=True
                source_checks={}
                run=r.run_path('E09',args.profile,plan['binding']['runs'][case])
                with r.locked(run):
                    r.integrity(run)
                    r.require(r.read(run/'config/effective.json')['e09']==plan['binding'].get('cases',{}).get(case,plan['binding']),'mixed batch')
                    if already_prepared:
                        return case,None,None,True
                    if args.action in ('run','all'):
                        from e08_adapter import artifacts_for
                        _,manifest=artifacts_for(run,r.read(run/'config/effective.json')['e09'])
                        source_checks=dict(before=runtime_source.check(r.ROOT,manifest,strict))
                        if r.read(run/'status.json')['state'] in ('prepared','running','interrupted'):
                            from performance_host import exclusive
                            with exclusive():
                                passed=r.execute(run) and passed
                        source_checks['after']=runtime_source.check(r.ROOT,manifest,strict,announce=False)
                    if args.action in ('collect','verify','plot','all'): r.collect(run)
                    if args.action in ('verify','all'):
                        ok=r.verify(run); passed=ok and passed
                        if ok:
                            r.plot(run)
                            script=run/'config/inputs/experiments/support/runner/e09_selftest.py'
                            negatives=r.json.loads(r.subprocess.check_output([r.sys.executable,'-B',str(script),str(run)],text=True,timeout=300))
                            spec = r.read(run / 'config/inputs' / e09_cases.specification(case))
                            if case in e09_cases.SCENARIOS:
                                required_negatives = 10 if spec.get('trusted_clock') else 6
                                required_negatives += int(bool(spec.get('members')))
                                required_negatives += int(any(s['expect'].get('calls', 0) for s in spec['steps']))
                            elif case == 'E09-COIN-SPLIT-MERGE':
                                required_negatives = 8
                            else:
                                required_negatives = 18 if case == 'E09-COUNTER' and spec.get('authorization_inputs') else 14
                                if 'count-only' in spec.get('probe_modes', []):
                                    required_negatives += 5
                            r.require(negatives['status']=='pass' and negatives['count']==required_negatives,'negative business matrix incomplete')
                            r.write(batch/(case+'-negative-gates.json'),negatives)
                            report=r.read(run/'derived/verification.json')
                            r.require(len({v['semantic_sha256'] for v in report['verdicts'] if v['status']=='pass'})==1,'independent repetitions disagree')
                            export(run, r)
                    elif args.action=='plot':
                        r.plot(run)
                        export(run, r)
                    state=r.read(run/'status.json')['state']
                    result=dict(state=state,run_id=run.name,eligibility='conditional',scope='engineering-only',full_gate_pass=False)
                return case,result,source_checks,passed
            from intra_execution import parallel_map
            completed=([execute_case(c) for c in requested] if already_prepared or args.action not in ('run','all') else
                parallel_map('E09-functional-cases',requested,execute_case,out=batch,identify=str))
            for case,result,source_checks,ok in completed:
                passed=passed and ok
                if result is not None:summary['cases'][case]=result
                if source_checks is not None:summary['source_checks'][case]=source_checks
            if already_prepared:
                print('E09 batch already prepared', batch)
                return 0
            if args.profile == 'paper' and args.action in ('verify','all') and passed:
                for name, checksum in plan.get('admission_lock',{}).items():
                    r.require(r.digest(batch/name)==checksum, 'frozen E09 admission changed: '+name)
                from e09_admission import statistics
                for case in requested:
                    run=r.run_path('E09',args.profile,plan['binding']['runs'][case])
                    result=statistics(run,r)
                    r.write(batch/(case+'-statistics.json'),result)
                    summary['cases'][case].update(scope='ten independent native 1+2+100 blocks',formal_sampling=True)
                summary['formal_sampling']=set(requested)==set(plan['cases']) and len(requested)==3
            if 'E09-COUNTER' in requested:
                counter_run=r.run_path('E09',args.profile,plan['binding']['runs']['E09-COUNTER'])
                counter_spec=r.read(counter_run/'config/inputs/experiments/e09-application/expected/counter-v1.json')
                summary['cases']['E09-COUNTER']['missing']=[] if counter_spec.get('authorization_inputs') else ['stale-object','foreign-object']
                summary['cases']['E09-COUNTER']['out_of_scope']=['admin-set','admin-delete']
                summary['cases']['E09-COUNTER']['core_gate_pass']=summary['cases']['E09-COUNTER']['state']=='verified'
            summary['status']='scoped-pass' if passed and args.action in ('verify','all') else 'incomplete' if passed else 'FAIL'
            from science_acceptance import result as science_result
            if args.profile == 'paper':
                # Historical raw keeps its original population and admission.
                summary.update(science_result('E09 three continuous-ledger application workloads and their registered independent blocks; holdout study separate', dict(
                    verified_now=passed and args.action == 'verify',
                    full_sequence_catalog=set(requested)==set(e09_cases.SEQUENCE_CASES),
                    formal_sampling=summary.get('formal_sampling') is True,
                    admitted_production=set(plan.get('admission_lock',{}))=={'admission.json','pgo-comparison.json'})))
            else:
                summary['study_id']='E09-APP-FIT'
                summary.update(science_result('E09-APP-FIT registered application functionality; service timing and E09-PGO-HOLDOUT are separate evidence', dict(
                    verified_now=passed and args.action in ('verify','all'),
                    full_application_catalog=set(requested)==set(e09_cases.CATALOG),
                    native_business_verified=all(summary['cases'][case]['state']=='verified' for case in requested))))
            r.write(batch/'summary.json',summary)
            if args.action in ('verify', 'all'):
                from e09_study_report import application
                application(batch, requested, batches=[batch])
            print(f"E09 {summary['status']}\nEvidence: {batch}",flush=True)
            return 0 if passed else 1
    except (OSError, ValueError, KeyError, r.subprocess.SubprocessError, KeyboardInterrupt) as error:
        failure=dict(state='interrupted' if isinstance(error,KeyboardInterrupt) else 'infrastructure-fail',
                     reason=str(error),science_pass=False)
        if creating:
            r.write(batch/('failure-'+uuid.uuid4().hex+'.json'),failure)
            r.write(batch/'summary.json',failure)
        elif operating:
            errors = r.RESULTS/'validation'/'e09-batch-errors'
            errors.mkdir(parents=True, exist_ok=True)
            receipt = errors/(uuid.uuid4().hex+'.json')
            r.write(receipt, dict(failure,batch_id=bid,profile=args.profile,action=args.action,case=args.case))
            print('E09 batch error', receipt, flush=True)
        raise


def export(run, r):
    from case_reports import export as export_reports
    export_reports(run, r)
