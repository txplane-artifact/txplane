"""E10 thin lifecycle over frozen ENG-002 inputs and the existing native scheduler."""
import csv
import gzip
import json
import os
from pathlib import Path
import shutil
import sys
import traceback
import uuid

from build_storage import record_source,source_identity,source_layout,verify_provenance,seal_inputs,verify_inputs
from e10_contract import CASES, frozen_plan, native_plan as plan, require, summarize
from e10_host_policy import controlled, cores_for, phase, verify_sample_host, verify_phases
from e10_provenance import read,sha,verify_pgo,backend_pids,execution_backend_pids
from e10_native import write,invoke,physical_cpus
from e10_oracle import verify as verify_sample
from e07_g4_resource_gate import require_released
from performance_host import exclusive


def input_id(cell): return f'{cell["workload"]}-p{cell["conflict_rate"]:g}'


def prepare(root,out,profile,configuration):
    out=Path(out)
    out.mkdir(parents=True,exist_ok=False)
    return _prepare_inputs(root,out,profile,configuration)


def _prepare_inputs(root,out,profile,configuration):
    root,out=Path(root).resolve(),Path(out).resolve();config=read(configuration)
    require(config.get('schema')=='txplane.e10.configuration.v1','explicit E10 frozen-input configuration required')
    if profile == 'paper':
        require(set(config.get('strict',{})) == {'software-mmu','host-mmu'},
                'same-source dual-backend strict evidence required')
        if config.get('skip_quick') is True:
            require('quick' not in config, 'full configuration both skips and requests quick')
        else:
            require(config.get('quick') and read(Path(config['quick'])/'protocol.json') == plan('quick'),
                    'new formal sampling requires an isolated quick batch or explicit skip_quick')
    owner=read(config['resource_owner']);observation=require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    protocol=plan(profile)
    if 'host_policy' in protocol:
        require(config.get('host_policy',protocol['host_policy']) == protocol['host_policy'], 'E10 host policy differs')
        config = dict(config, host_policy=protocol['host_policy'])
    with exclusive():
        source=record_source(root,out)
        write(out/'protocol.json',protocol)
        if 'host_policy' in protocol:
            harness = Path(__file__).resolve().parents[3]
            bundle = out/'measurement-source'
            code = record_source(harness,bundle)
            if profile == 'paper':
                require(not code['dirty'], 'formal host sampler must be committed before measurement')
            files = {n:h for n,h in code['files'].items() if n.endswith('.py') and
                     n.startswith(('experiments/support/runner/', 'scripts/'))}
            seal_inputs(harness,bundle/'checkout',files,code['files'])
            write(out/'measurement-host.json',dict(host_policy=protocol['host_policy'],
                runtime_commit=source['base_commit'], sampler_commit=code['base_commit'],
                source_sha256=sha(bundle/'source.json'), protocol_sha256=sha(out/'protocol.json')))

        from e07_r06_contract import freeze_opt012_design
        freeze_opt012_design(root, out)
        write(out/'coordination.json',dict(owner=owner,observation=observation,physical_cpus=physical_cpus(host=protocol['host'])))
        write(out/'configuration.json',config)
        write(out/'configuration-lock.json',dict(sha256=sha(out/'configuration.json'),
                                                science_policy='txplane.local-science.v1',
                                                coordination_sha256=sha(out/'coordination.json')))
        from txplane_config.integration import project
        write(out/'runtime.json',project(root))
        write(out/'runtime-lock.json',dict(sha256=sha(out/'runtime.json')))
        oracle={n:h for n,h in source['files'].items() if n.startswith(('experiments/support/runner/',
            'experiments/parallel/','scripts/'))}
        seal_inputs(root,out/'oracle-source',oracle,source['files'])
        origin=Path(config['pgo']).resolve()
        verify_pgo(origin,source['files'])
        # Preserve native logs, inputs, every parent/worker profraw, merged
        # profiles and source. Cargo intermediates are rebuildable caches.
        shutil.copytree(origin,out/'pgo',ignore=shutil.ignore_patterns('cargo-instrumented','cargo-pgo','target','__pycache__'))
        pgo=verify_pgo(out/'pgo',source['files']);write(out/'pgo-verification.json',pgo)
        from e10_inputs import verify as input_production
        input_production(config['input_bundle'],source)
        shutil.copytree(config['input_bundle'],out/'input-production',
            ignore=shutil.ignore_patterns('work','__pycache__'))
        input_production(out/'input-production',source)
        producers=read(out/'input-production/inputs.json')
        training={r['job']['workload']:r['sha256'] for r in producers if r['job']['purpose']=='training'}
        require(training=={w:r['sha256'] for w,r in pgo['training_inputs'].items()},
                'PGO training inputs were not generated by the same frozen native input stage')
        expected={input_id(c) for c in protocol['cells']}
        require(set(config['inputs'])==expected,'E10 needs exactly six shared measurement inputs')
        inputs={};(out/'inputs').mkdir()
        for identity,path in config['inputs'].items():
            dest=out/'inputs'/(identity+'.json');shutil.copy2(path,dest);frozen=read(dest);m=frozen['manifest'];cfg=m['config']
            cell=next(c for c in protocol['cells'] if input_id(c)==identity)
            require(m['schema']=='ENG-002/defined-writers-v3' and cfg['seed']==42 and
                cfg['count']==protocol['transactions_per_cell'] and cfg['workload']==cell['workload'] and
                cfg['conflict_rate']==cell['conflict_rate'] and cfg['hot_objects']==4 and
                cfg['version_mode']=='ordered-version' and cfg['shared_gas'] is False and
                (cfg['workload']=='minimal' or cfg['object_bytes']==4096),'frozen measurement protocol changed')
            producer=next(row for row in producers if row['job']['purpose']=='measurement' and row['job']['id']==identity)
            require(sha(dest)==producer['sha256'],'measurement input lacks sealed native generation')
            training=pgo['training_inputs'][cell['workload']]
            require(m['kernel_sha256']==training['kernel_sha256'] and m['bpa_sha256']==training['bpa_sha256'] and
                    sha(dest)!=training['sha256'],'measurement artifacts differ or training input reused')
            inputs[identity]=dict(path='inputs/'+dest.name,sha256=sha(dest))
        from e10_equivalence import cases
        require(set(config['semantic_inputs'])==set(cases(root)),'existing lifecycle semantic inputs incomplete')
        semantic={};(out/'semantic-inputs').mkdir()
        for case,path in config['semantic_inputs'].items():
            dest=out/'semantic-inputs'/(case+'.json');shutil.copy2(path,dest)
            frozen=read(dest)
            require(frozen['manifest']['schema']=='ENG-002/defined-writers-v3' and
                    frozen['manifest']['kernel_sha256']==next(iter(pgo['training_inputs'].values()))['kernel_sha256'],
                    'semantic input uses another source protocol/Kernel')
            producer=next(row for row in producers if row['job']['purpose']=='semantic' and row['job']['case']==case)
            require(sha(dest)==producer['sha256'],'semantic input lacks sealed native generation')
            semantic[case]=dict(path='semantic-inputs/'+dest.name,sha256=sha(dest))
        write(out/'inputs.json',dict(measurement=inputs,semantic=semantic))
        from e10_directed import verify as directed
        directed(root,Path(config['directed_tests']),source)
        shutil.copytree(config['directed_tests'],out/'directed')
        require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],
                'source changed during E10 freeze')
    if profile=='paper':
        with exclusive():
            freeze_admission(root, out, source, config)
    return protocol


def freeze_admission(root, out, source, config):
    """Copy and verify the evidence that will travel with this full batch."""
    from control_strict import verify_build
    require(not source['dirty'], 'formal E10 requires a clean committed PAPER_BASE')
    admission = out/'admission'
    admission.mkdir()
    strict = {}
    for backend, path in config['strict'].items():
        original = Path(path).resolve()
        initial = verify_build(original, out)
        require(initial['memory_backend'] == backend, 'strict evidence names the wrong actual backend')
        destination = admission / backend / original.name
        def exclude_caches(directory, names):
            # A sealed source-artifacts directory can itself contain a target/ path.
            if Path(directory).is_relative_to(original / 'retained-stage-artifacts'):
                return set()
            return set(names) & {'target', '.work', '__pycache__'}
        shutil.copytree(original, destination, ignore=exclude_caches)
        strict[backend] = verify_build(destination, out, reuse=initial.get('reuse_assessment'))
        require(strict[backend] == initial, 'copied strict proof differs')
    receipt = dict(status='PASS', strict=strict, quick=None)
    if config.get('skip_quick') is not True:
        from source_applicability import require_applicable
        original = Path(config['quick']).resolve()
        require(read(original/'protocol.json') == plan('quick'), 'expected the isolated quick protocol')
        quick = collect(root, original, persist=False)
        require(quick['status'] == 'PASS' and quick['profile'] == 'quick', 'complete E10 quick and semantic admission required')
        old = verify_provenance(original)
        require(not old['dirty'], 'E10 quick producer is dirty')
        applicability = require_applicable(old, source, 'E10', root=root)
        shutil.copytree(original, admission/'quick')
        require(collect(root, admission/'quick', persist=False) == quick, 'copied quick proof differs')
        receipt.update(quick='admission/quick', quick_summary_sha256=sha(admission/'quick/summary.json'),
                       quick_applicability=applicability)
    write(out/'admission.json', receipt)


def _check_configuration(out):
    binding = read(out/'configuration-lock.json')
    require(sha(out/'configuration.json') == binding['sha256'], 'E10 frozen configuration changed')
    if 'coordination_sha256' in binding:
        require(sha(out/'coordination.json') == binding['coordination_sha256'], 'E10 frozen coordination changed')
    return binding


def prepared(out):
    out=Path(out);source=verify_provenance(out);protocol=read(out/'protocol.json')
    require(protocol==frozen_plan(protocol),'E10 protocol changed')
    config=read(out/'configuration.json')
    if 'host_policy' in protocol or 'host_policy' in config or (out/'measurement-host.json').exists():
        require('host_policy' in protocol and config.get('host_policy') == protocol['host_policy'],
                'formal host policy cannot be downgraded')
        bundle=out/'measurement-source'
        code=verify_provenance(bundle)
        if protocol['profile'] == 'paper':
            require(not code['dirty'], 'dirty formal host-policy harness')
        binding=dict(host_policy=protocol['host_policy'],runtime_commit=source['base_commit'],
                     sampler_commit=code['base_commit'],source_sha256=sha(bundle/'source.json'),
                     protocol_sha256=sha(out/'protocol.json'))
        require(binding == read(out/'measurement-host.json'), 'registered sampler/runtime identity differs')
        verify_inputs(bundle/'checkout',{n:h for n,h in code['files'].items() if n.endswith('.py')
                     and n.startswith(('experiments/support/runner/','scripts/'))})
    _check_configuration(out)
    require(sha(out/'runtime.json')==read(out/'runtime-lock.json')['sha256'],'E10 frozen runtime changed')
    for group in read(out/'inputs.json').values():
        for value in group.values():require(sha(out/value['path'])==value['sha256'],'E10 frozen input changed')
    from e10_inputs import verify as input_production
    from e07_r06_contract import opt012_design_version
    opt012_design_version(out,source,'OPT-012-R10')
    input_production(out/'input-production',source)
    return source,protocol,verify_pgo(out/'pgo',source['files'])


def verify_admission(root,out,source,*,for_sampling=False):
    from control_strict import verify_build
    saved=read(out/'admission.json');strict={}
    config=read(out/'configuration.json')
    require(not source['dirty'], 'formal E10 source is dirty')
    for backend in ('software-mmu','host-mmu'):
        directory = out / 'admission' / backend
        if not (directory / 'summary.txt').is_file():
            # Strict receipts bind their native run basename, including after relocation.
            name = Path(config['strict'][backend]).name
            require(name not in ('', '.', '..'), 'invalid strict run identifier')
            directory = directory / name
        strict[backend]=verify_build(directory,out,reuse=saved['strict'][backend].get('reuse_assessment'))
        require(strict[backend]['memory_backend']==backend,'formal admission backend changed')
    require(saved['status']=='PASS' and saved['strict']==strict, 'formal strict proof changed')
    if config.get('skip_quick') is True:
        require('quick' not in config and saved == dict(status='PASS', strict=strict, quick=None)
                and not (out/'admission/quick').exists(), 'unexpected quick proof for direct full sampling')
        return saved
    require(saved.get('quick')=='admission/quick', 'formal quick proof missing')
    quick=out/'admission/quick';frozen=verify_provenance(quick)
    quick_protocol=read(quick/'protocol.json')
    require(quick_protocol.get('profile')=='quick','formal admission contains another paper batch')
    if for_sampling:
        require(quick_protocol == plan('quick'), 'new formal sampling requires a performance-isolated quick batch')
    require(not frozen['dirty'],'formal quick source is dirty')
    if 'quick_applicability' in saved:
        from source_applicability import verify as verify_applicability
        verify_applicability(saved['quick_applicability'],frozen,source,'E10',root=root)
    else:
        require(frozen['files']==source['files'] and frozen['layout']==source['layout'],
                'legacy formal quick source differs without an applicability receipt')
    require(sha(quick/'summary.json')==saved['quick_summary_sha256'],'formal quick summary changed')
    result=collect(root,quick,persist=False)
    require(result['status']=='PASS' and result['profile']=='quick' and not result['formal_sampling'],
            'formal quick admission failed')
    return saved


def execute(root,out):
    root,out=Path(root),Path(out);source,protocol,pgo=prepared(out)
    require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],
            'E10 source changed; use historical verify or a new run-id')
    require(protocol == plan(protocol['profile']), 'historical E10 batches can only be replayed')
    harness_files=verify_provenance(out/'measurement-source')['files']
    host_root=Path(__file__).resolve().parents[3]
    require(all(sha(host_root/n) == h for n,h in harness_files.items() if n.endswith('.py')
                and n.startswith(('experiments/support/runner/','scripts/'))), 'running harness differs from frozen source')
    if protocol['profile']=='paper':
        verify_admission(root,out,source,for_sampling=True)
    inputs=read(out/'inputs.json');cpus=[r['cpu'] for r in read(out/'coordination.json')['physical_cpus']]
    require(set(cpus)<=os.sched_getaffinity(0),'frozen CPU budget unavailable')
    from e10_equivalence import execute as semantics
    with exclusive() as lease, controlled(out, protocol, lease) as controller:
        # Start semantic verification in the same partition as the first timed
        # job. Four functional workers can share a smaller physical CPU budget.
        host = protocol['host']
        first = phase(1, host)
        semantic_cpus = host['layout'][first]['test'][:4]
        controller.select(first)
        semantic=semantics(root,out/'equivalence',pgo['backends'],
            {case:out/v['path'] for case,v in inputs['semantic'].items()},
            semantic_cpus,runtime=out/'runtime.json',controller=controller)
        write(out/'equivalence-verification.json',semantic)
        # Directed scheduler/child-fault evidence is validated separately from
        # successful business inputs; no performance batch can bypass it.
        from e10_directed import verify as directed
        direct=directed(root,out/'directed',source)
        write(out/'directed-verification.json',direct)
        measure_matrix(root, out, protocol, inputs, pgo, cpus, controller)
        require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],
                'E10 source changed during native execution')


def measure_matrix(root, out, protocol, inputs, pgo, cpus, controller):
    """Run the registered cells in order under the active host controller."""
    failures = []
    for job in protocol['jobs']:
        cell=next(c for c in protocol['cells'] if c['id']==job['cell'])
        cores=cores_for(protocol, cpus, cell['cores'])
        controller.select(phase(cell['cores'], protocol.get('host')))
        path=out/'raw'/f'b{job["block"]:02}-{job["ordinal"]:02}-{cell["id"]}'
        frozen=out/inputs['measurement'][input_id(cell)]['path'];build=pgo['backends'][cell['backend']]
        argv=['run','--input',frozen,'--output',path/'result.json','--mode',cell['mode'],
            '--workers',str(cell['cores']),'--memory-backend',cell['backend'],'--worker-model',cell['model'],
            '--cpus',','.join(map(str,cores)),'--thermal-state','warm','--window-size','64','--ledger-shards','64']
        pool=invoke(root,build['binary'],argv,path,cores,resources=True,runtime=out/'runtime.json',
                    controller=controller,short_batch_observer=job['count'] == 16)
        verify_sample_host(protocol, cell, path, read(path/'process.json'), pool)
        write(path/'job.json',job)
        try:
            raw=read(path/'result.json')
            execution_backend_pids(path/'stderr.log',cell['backend'],raw['manifest'])
            result=verify_sample(raw,read(frozen),cell,job,pool=pool,cpus=cores,runtime=read(out/'runtime.json'))
        except (FileNotFoundError, ValueError, KeyError, TypeError) as error:
            failures.append(dict(job=job, raw=str(path.relative_to(out)), error=f'{type(error).__name__}: {error}'))
            write(out/'sample-failures.json', dict(expected=len(protocol['jobs']), failures=failures))
            print(f'E10 invalid sample {path.name}: {error}', file=sys.stderr, flush=True)
            continue
        write(path/'verification.json',result)
        with (path/'result.json').open('rb') as incoming,(path/'result.json.gz').open('xb') as outgoing:
            with gzip.GzipFile(fileobj=outgoing,mode='wb',mtime=0,filename='') as archive:shutil.copyfileobj(incoming,archive)
        (path/'result.json').unlink()
        print('E10 sample',job['block'],cell['id'],flush=True)
    require(not failures, f'E10 {len(failures)}/{len(protocol["jobs"])} samples invalid; see sample-failures.json')


def replay_matrix(out, protocol, inputs, pgo):
    """Independently verify source-bound native receipts, host controls and the complete rotation."""
    verify_phases(protocol, out)
    cpus=[r['cpu'] for r in read(out/'coordination.json')['physical_cpus']];rows=[];processes=set()
    for job in protocol['jobs']:
        cell=next(c for c in protocol['cells'] if c['id']==job['cell'])
        path=out/'raw'/f'b{job["block"]:02}-{job["ordinal"]:02}-{cell["id"]}'
        require(read(path/'job.json')==job and read(path/'exit.json')['returncode']==0,'sample attempt differs or failed')
        with gzip.open(path/'result.json.gz','rt') as stream:raw=json.load(stream)
        process=read(path/'process.json');identity=(process['boot_id'],process['pid'],process['start_ticks'])
        require(identity not in processes and process['pid']==raw['manifest']['coordinator_pid'],
                'independent E10 process identity duplicated/missing');processes.add(identity)
        require(read(path/'command.json')['binary_sha256']==pgo['backends'][cell['backend']]['sha256'],
                'sample used another executable')
        require(read(path/'command.json')['runtime']['runtime_manifest_sha256']==sha(out/'runtime.json'),
                'sample runtime input differs')
        execution_backend_pids(path/'stderr.log',cell['backend'],raw['manifest'])
        pool=read(path/'pool.json')
        verify_sample_host(protocol, cell, path, process, pool)
        row=verify_sample(raw,read(out/inputs['measurement'][input_id(cell)]['path']),cell,job,
            pool=pool,cpus=cores_for(protocol, cpus, cell['cores']),runtime=read(out/'runtime.json'))
        require(row==read(path/'verification.json'),'saved sample oracle differs from raw')
        rows.append(row)
    return rows


def collect(root,out,*,persist=True,report_directory=None):
    require(report_directory is None or persist,'separate report output requires persistence')
    out=Path(out);source,protocol,pgo=prepared(out);inputs=read(out/'inputs.json')
    if protocol['profile']=='paper':verify_admission(root,out,source)
    from e10_equivalence import verify as semantics
    from e10_directed import verify as directed
    semantic=semantics(root,out/'equivalence',pgo['backends'],{c:out/v['path'] for c,v in inputs['semantic'].items()},
        runtime=read(out/'runtime.json'))
    direct=directed(root,out/'directed',source)
    rows = replay_matrix(out, protocol, inputs, pgo)
    result=dict(summarize(protocol,rows),profile=protocol['profile'],equivalence=semantic,directed=direct)
    if read(out/'configuration-lock.json').get('science_policy')=='txplane.local-science.v1':
        from science_acceptance import result as science_result
        result.update(science_result(f'E10 registered {len(protocol["cells"])}-cell strong-scaling and conflict matrix', dict(
            formal_sampling=result['formal_sampling'] is True,
            clean_source=source['dirty'] is False,
            native_oracles=result['status']=='PASS')))
    if persist:
        report=out
        if report_directory is not None:
            report=Path(report_directory).resolve()
            require(not report.is_relative_to(out.resolve()),'relocated report must be outside sealed input')
            report.mkdir(parents=True,exist_ok=False)
        write(report/'summary.json',result);write(report/'sample-verification.json',rows)
        with (report/'samples.csv').open('w',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=['block','cell','committed','rejected','elapsed_ns'])
            writer.writeheader();writer.writerows({k:r[k] for k in writer.fieldnames} for r in rows)
        from e10_reports import export
        export(report,protocol,result,paper_dir=report/'paper')
    elif (out/'summary.json').is_file():
        from science_acceptance import stage_record
        require(stage_record(read(out/'summary.json'))==result,'saved E10 statistics differ from raw recomputation')
    return result


def _claim_prepared(root, out, profile, configuration):
    from e10_release import registered_releases

    require(out.is_dir() and not out.is_symlink() and (out/'completion.json').is_file() and
            read(out/'completion.json')['status'] == 'PREPARED',
            'E10 can continue only a prepared batch; use a new run-id for an attempted batch')
    protocol = read(out/'protocol.json')
    require(protocol == plan(profile), 'prepared batch uses a different profile or historical protocol')
    require(not registered_releases(root, out),
            'prepared E10 batch is already registered and immutable; use a new run-id')
    require(not any((out/name).exists() for name in ('raw', 'equivalence', 'execution-started.json')) and
            not any(out.glob('failure-*.json')), 'E10 execution already attempted; use a new run-id')
    binding = _check_configuration(out)
    frozen = read(out/'configuration.json')
    if configuration is not None:
        supplied = read(configuration)
        if 'host_policy' in protocol:
            supplied.setdefault('host_policy', protocol['host_policy'])
        require(supplied == frozen, 'supplied configuration differs from prepared E10')
    owner = read(out/'coordination.json')['owner']
    if 'coordination_sha256' not in binding:
        require(read(frozen['resource_owner']) == owner, 'historical E10 coordination differs from the configured owner')
    require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK'] = owner['activity_lock']
    _mark_execution(out)


def _mark_execution(out):
    # Two processes can see PREPARED. Only the creator may record an outcome.
    with (out/'execution-started.json').open('x') as marker:
        json.dump(dict(pid=os.getpid()), marker)


def _register_attempt(root, out, verified_result=None):
    if (out/'source.json').is_file():
        from e10_release import register
        try:
            with exclusive():
                register(root, out, verified_result=verified_result)
        except Exception as error:
            # A previous case may already reference the immutable raw inventory.
            errors = root/'experiments/results/validation/e10-registration-errors'
            errors.mkdir(parents=True, exist_ok=True)
            receipt = errors/(out.parent.name+'-'+out.name+'-'+uuid.uuid4().hex+'.json')
            write(receipt, dict(run_dir=str(out.relative_to(root)),error=repr(error),traceback=traceback.format_exc()))
            print('E10 registration error', receipt, flush=True)
            raise


def lifecycle(args,runner):
    require(args.profile in ('quick','paper') and not args.batch_id,'E10 uses quick/full and --run-id')
    require(args.case is None or args.case in CASES,'unknown E10 case')
    if args.action=='list':
        for case in CASES:print('E10',case,'native fixed-model differential; complete host-specific matrix')
        return 0
    if args.dry_run:print(json.dumps(plan(args.profile),indent=2));return 0
    identity=args.run_id or 'e10-'+uuid.uuid4().hex[:12];require(runner.ID.fullmatch(identity),'invalid E10 run-id')
    out=runner.run_path('E10',args.profile,identity)
    if args.action not in ('prepare','run','all'):
        require(args.run_id is not None,'E10 replay requires explicit --run-id')
        require(args.action in ('verify','accept','collect','plot'), 'unknown E10 replay action')
        report = None
        if args.action in ('collect','plot'):
            report = runner.ROOT/'experiments/results/validation'/('e10-'+identity+'-'+args.action+'-'+uuid.uuid4().hex[:12])
        with exclusive():
            result = collect(runner.ROOT,out,persist=report is not None,report_directory=report)
        print('E10',result['status'],out,*(('reports', report) if report is not None else ()))
        return 0

    require(not args.resume and not args.skip_existing,'E10 attempted batches are immutable; use a new run-id')
    fresh = not out.exists()
    if fresh:
        from e10_release import registered_releases
        require(not registered_releases(runner.ROOT, out),
                'E10 run already indexed; restore its evidence or use a new run-id')
        require(args.e10_config is not None,'E10 requires --e10-config with frozen PGO and source-built inputs')
        out.mkdir(parents=True,exist_ok=False)
    else:
        require(args.action != 'prepare', 'E10 never overwrites a prepared or attempted batch')
        _claim_prepared(runner.ROOT, out, args.profile, args.e10_config)
    try:
        if fresh:
            _prepare_inputs(runner.ROOT,out,args.profile,args.e10_config)
            if args.action=='prepare':
                write(out/'completion.json',dict(status='PREPARED',formal_sampling=False))
                print('E10 PREPARED',out);return 0
            _mark_execution(out)
        execute(runner.ROOT,out)
        with exclusive():result=collect(runner.ROOT,out)
        write(out/'completion.json',dict(status='COMPLETED',functional_verified=True,formal_sampling=result['formal_sampling'],evidence_archived=False))
    except BaseException as error:
        failure=dict(status='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAIL',
            error=repr(error),traceback=traceback.format_exc(),formal_sampling=False)
        write(out/('failure-'+uuid.uuid4().hex+'.json'),failure)
        write(out/'completion.json',failure)
        try:
            _register_attempt(runner.ROOT, out)
        except Exception:
            pass  # The registration error is recorded separately from the native failure.
        raise
    _register_attempt(runner.ROOT, out, result)
    print('E10',result['status'],out)
    return 0
