"""Real engineering checks, not complete E04 acceptance.

Used by the E04 engineering acceptance phase. It consumes a validated build;
this is not another source/build entry point and cannot grant C2 or H6-S.
"""
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import time

from control_build import check_build, request_artifacts, write
from control_execution import driver_environment, host_budget
from control_inventory import digest, require
from control_oracle import member_ids, verify_execution, verify_history, validate_protocol_observations, verify_definitions
from control_workloads import contract, draft_plan, genesis_for_variant, sha
from performance_host import exclusive
from process_budget import run

CONDITIONS = [('ledger-snapshot','trace'),('fresh-deploy','trace'),('ledger-snapshot','count'),('ledger-snapshot','off')]
SUITES = {'normal':'vectors', 'attack':'attacks', 'history':'histories', 'cache':'cache_pairs', 'application':'applications'}
RUNNER_CONFIG = dict(max_resource_limit=8000000,block_height=11,epoch=7,timestamp=100)


def expectation(definition, binding):
    if 'expected_by_binding' in definition:
        return definition['expected_by_binding'][binding]
    return definition.get('expected',dict(outcome='commit',terminals=['Completed']))


def bindings(plan, suite):
    if suite == 'application':
        return sorted({b for row in plan['normal_draft'][SUITES[suite]] for b in row['bindings']})
    return ['mandatory','selected']


def producer_vectors(plan, workload, suite, binding=None, genesis_variant=None):
    require(suite in SUITES, 'unknown E04 engineering suite')
    definitions = [v for v in plan['normal_draft'][SUITES[suite]] if v['workload']==workload
                   and v.get('genesis_variant') == genesis_variant
                   and (binding is None or binding in v.get('bindings',['mandatory','selected']))]
    vectors = []
    for source in definitions:
        conditions = (CONDITIONS if suite=='normal' else
                      [('cache-replay',p) for p in source.get('probes',('trace','count','off'))] if suite=='cache' else
                      [('history' if suite=='history' else 'ledger-snapshot','trace'),('fresh-deploy','trace')])
        for setup,probe in conditions:
            vectors.append(dict(id=source['id']+'-'+setup+'-'+probe,family=source.get('family','control'),
                case_ids=['E04-ATTACK' if suite=='attack' else 'E04-EFFECT'],path_targets=[],
                recipe=deepcopy(source['recipe']),mutation=None,probe=probe,trace_scope='security-only',setup=setup))
    return vectors, definitions


def group_specs(plan, suite):
    """Freeze independent raw groups; split the costly selected attack pack.

    Both setup conditions for one attack remain in the same process, so the
    fresh/snapshot semantic comparison cannot be borrowed from another shard.
    """
    groups=[]
    expected=[]
    for workload in ('core','swap','liquidation'):
        for binding in bindings(plan,suite):
            variants=[None]+sorted({v['genesis_variant'] for v in plan['normal_draft'][SUITES[suite]]
                                   if v['workload']==workload and v.get('genesis_variant')})
            for variant in variants:
                vectors,definitions=producer_vectors(plan,workload,suite,binding,variant)
                if not vectors:continue
                require(variant is None or workload=='core', 'large-object sample escaped core')
                genesis_for_variant(variant)
                expected.extend(v['id'] for v in vectors)
                suffix='-'+variant if variant else ''
                extra={'genesis_variant':variant} if variant else {}
                if suite=='attack' and binding=='selected':
                    require(len(vectors)==2*len(definitions), 'attack setup pair is incomplete')
                    step=(len(definitions)+3)//4
                    for part,start in enumerate(range(0,len(definitions),step)):
                        groups.append(dict(name=f'{workload}-{binding}{suffix}-part-{part}',workload=workload,
                                           binding=binding,vectors=vectors[2*start:2*(start+step)],
                                           definitions=definitions[start:start+step],**extra))
                else:
                    groups.append(dict(name=workload+'-'+binding+suffix,workload=workload,binding=binding,
                                       vectors=vectors,definitions=definitions,**extra))
    require([v['id'] for g in groups for v in g['vectors']]==expected,
            'sharding changed the frozen attack schedule')
    return groups


def worker(job):
    name, directory, driver, cpu = job
    directory = Path(directory)
    with (directory/(name+'.log')).open('xb') as log:
        outcome = run(['taskset','--cpu-list',str(cpu),str(driver),'--control-sequence',
                       str(directory/(name+'.request.json')),str(directory/(name+'.jsonl'))],
                      cwd=directory,env=driver_environment(),stdout=log,stderr=log,timeout=900)
    raw = directory/(name+'.jsonl')
    if raw.exists():
        with raw.open('rb') as source, (directory/(name+'.jsonl.gz')).open('xb') as target:
            with gzip.GzipFile(fileobj=target,mode='wb',mtime=0,filename='') as packed:
                import shutil
                shutil.copyfileobj(source,packed)
        raw.unlink()  # Same bytes remain in the sealed gzip; failed raw is also retained.
    return dict(name=name,outcome=list(outcome),cpu=cpu)


def verify(directory):
    directory = Path(directory)
    configuration = json.loads((directory/'normal-config.json').read_text())
    require(configuration.get('schema') == 'txplane.control-normal-config.r02-v2'
            and configuration.get('build_options'), 'missing frozen R02 compiler configuration')
    suite = configuration['suite']
    require(suite in SUITES, 'unknown engineering suite')
    profile, seed = configuration.get('profile','quick'), configuration.get('seed',0)
    require(profile in ('quick','debug','paper') and seed in draft_plan(profile)['seeds'], 'unregistered seed/profile')
    require(configuration['plan']==draft_plan(profile) and configuration['contract']==contract(),'normal contract/plan differs')
    results = json.loads((directory/'execution.json').read_text())
    groups=group_specs(configuration['plan'],suite)
    require([r['name'] for r in results]==[g['name'] for g in groups],
            'missing/reordered engineering execution groups')
    verdicts=[]
    for result,group in zip(results,groups):
        name=result['name']; workload,binding=group['workload'],group['binding']
        require(result['outcome'][0]==0 and result['outcome'][2]=='finished','normal driver did not finish: '+name)
        req_bytes=(directory/(name+'.request.json')).read_bytes(); req=json.loads(req_bytes)
        require(req['schema']=='txplane.control-sequence.request.v1'
                and req['contract_id']==configuration['contract']['id'] and req['runner_config']==RUNNER_CONFIG
                and req['run_id']==directory.name and req['seed']==seed and req['profile']==profile
                and req['genesis']==genesis_for_variant(group.get('genesis_variant'))
                and req['plan_sha256']==digest(configuration['plan'])
                and req['contract_sha256']==configuration['plan']['source_contract_sha256'],'normal identity changed')
        wanted_vectors, definitions = group['vectors'],group['definitions']
        require(req['vectors']==wanted_vectors,'normal matrix coverage reduced or input changed')
        with gzip.open(directory/(name+'.jsonl.gz'),'rb') as stream: raw=stream.read()
        lines=raw.splitlines(keepends=True);rows=[json.loads(line) for line in lines]
        require(all(l.endswith(b'\n') for l in lines) and rows[-1]['completed'] is True,'truncated normal transcript')
        require(rows[0]['record_type']=='header' and rows[0]['schema']=='txplane.control-sequence.v1'
                and rows[0]['abi_suite_id']==7 and rows[0]['trace_level']=='LINEAGE'
                and rows[0]['backend']=='production-txplane-rv32' and rows[0]['source_mode']=='production-real'
                and rows[0]['interpreter_loop']=='reference-with-step-quiet'
                and rows[0]['static_validation']=='full','wrong normal backend')
        require(rows[0]['request_sha256']==hashlib.sha256(req_bytes).hexdigest() and rows[0]['request']==req,'normal request mismatch')
        require(rows[-1]['transcript_sha256']==hashlib.sha256(b''.join(lines[:-1])).hexdigest(),'normal transcript hash mismatch')
        require(rows[-1]['record_type']=='footer' and rows[-1]['record_count']==len(rows)-1
                and rows[-1]['vector_count']==len(rows)-2==len(req['vectors']),'missing normal vectors')
        bpa=req['artifacts']['guest_bpa']['sha256']
        expected_ids=member_ids(workload,bpa)
        require([m['artifact_id'] for m in rows[0]['seed_deployment']['modules']]==expected_ids,'deployment differs from frozen BPA identity')
        verify_definitions(rows[0]['seed_deployment'], workload)
        reference={}
        for index,(record,wanted) in enumerate(zip(rows[1:-1],req['vectors'])):
            validate_protocol_observations(record, configuration['build_options'])
            require(record['record_type']=='vector' and record['record_id']==index and record['completed'] is True
                    and record['source_mode']=='production-real' and record['trace_scope']=='security-only'
                    and record['vector_id']==wanted['id'] and record['probe']==wanted['probe'],'normal condition changed')
            init=record['initialization']
            require(init['setup']==wanted['setup'] and init['fresh_factory'] and init['snapshot_equal'],'incorrect fresh/snapshot initialization')
            if wanted['setup'] in ('ledger-snapshot','history','cache-replay'):
                require(init['preparation_build_counts']==[0,0],'snapshot unexpectedly warmed preparation')
            definition=next(v for v in definitions if wanted['id']==v['id']+'-'+wanted['setup']+'-'+wanted['probe'])
            vector=dict(workload=workload,mutation=None,recipe=definition['recipe'],
                        expected=expectation(definition,binding),genesis_variant=definition.get('genesis_variant'),
                        build_options=configuration.get('build_options'))
            if suite in ('history','cache'):
                outcomes=verify_history(record['executions'],vector,probe=wanted['probe'],bpa_sha256=bpa)
                if suite=='cache':
                    verify_cache_boundary(record,definition)
                    previous=reference.setdefault((workload,definition.get('interaction','ordinary-success')),outcomes[-1])
                    require(previous==outcomes[-1], 'cache/probe changed canonical measured semantics: '+wanted['id'])
                else:
                    previous=reference.setdefault(definition['id'],outcomes)
                    require(previous==outcomes, 'fresh/snapshot history changed canonical semantics: '+wanted['id'])
                verdicts.append(dict(id=name+'/'+wanted['id'],status='PASS',semantic_sha256=digest(outcomes),
                                     transactions=len(outcomes),raw=name+'.jsonl.gz'))
                continue
            require(len(record['executions'])==1,'unexpected engineering history')
            execution=record['executions'][0]['execution']
            step=definition['recipe']['steps'][0]
            require(execution['module']==step['module'] and execution['entry']==step['function'] and execution['op']==definition['mode'],'normal guest/input changed')
            semantic=verify_execution(execution,vector,probe=wanted['probe'],bpa_sha256=bpa)
            previous=reference.setdefault(definition['id'],semantic)
            require(previous==semantic,'fresh/snapshot or probe changed canonical semantics: '+wanted['id'])
            verdicts.append(dict(id=name+'/'+wanted['id'],status='PASS',semantic_sha256=semantic,raw=name+'.jsonl.gz'))
    return dict(schema='txplane.control-engineering-validation.v1',suite=suite,status='PASS',samples=len(verdicts),
                verdicts=verdicts,science_pass=False,artifact_ready=False,h6_s=False,
                scope='engineering subset only: '+suite+'; not the complete frozen E04 matrix')


def verify_cache_boundary(record, definition):
    first, measured=record['executions']
    condition=definition['recipe']['steps'][1]['cache']
    boundary=measured['cache_boundary']
    require(first['cache_boundary'] is None and boundary['condition']==condition
            and boundary['ledger_equal'] is True and boundary['pending']==0,
            'cache boundary altered state or missing actual intervention')
    require(measured['execution']['before']==first['execution']['after'], 'cache replay changed canonical prestate')
    require(boundary['counts_before']==first['preparation_after']
            and boundary['counts_after']==measured['preparation_before'], 'cache counter discontinuity')
    before,after=measured['preparation_before'],measured['preparation_after']
    require(boundary['fresh_factory']==(condition=='cold'), 'cache factory condition changed')
    if condition=='cold':
        require(before==[0,0] and after[0]>0 and after[1]>0, 'cold replay retained preparation state')
    else:
        require(before==first['preparation_after'] and all(n>0 for n in before), 'warm preparation was reset')
        require(after[1]>before[1] if condition=='evicted' else after[1]==before[1],
                'domain cache behavior differs from requested eviction')
    if record['probe']=='trace':
        reused=sum(e['kind']=='EngineReused' for e in measured['execution']['observations']['host'])
        require(reused==int(condition!='cold'), 'cache replay used wrong engine lifetime')


def validate(build_directory, output, jobs=4, suite='normal', *, profile='quick', seed=0):
    build_directory,output=Path(build_directory).resolve(),Path(output).resolve()
    require(not output.exists(),'normal validation needs a fresh output directory')
    with exclusive():
        started=time.monotonic();build=check_build(build_directory)
        output.mkdir(parents=True)
        budget=host_budget(jobs);plan=draft_plan(profile);spec=contract()
        require(seed in plan['seeds'], 'unregistered engineering seed')
        configuration=dict(schema='txplane.control-normal-config.r02-v2',suite=suite,build_sha256=sha(build_directory/'build.json'),
                           plan=plan,contract=spec,worker_budget=budget,profile=profile,seed=seed,science_pass=False,
                           build_options=json.loads((build_directory/'artifacts/manifest.json').read_text())['options'])
        write(output/'normal-config.json',configuration)
        tasks=[]
        for group in group_specs(plan,suite):
            name,workload,binding=group['name'],group['workload'],group['binding']
            req=dict(schema='txplane.control-sequence.request.v1',run_id=output.name,seed=seed,contract_id=spec['id'],
                contract_sha256=plan['source_contract_sha256'],plan_sha256=digest(plan),profile=profile,
                genesis=genesis_for_variant(group.get('genesis_variant')),
                runner_config=RUNNER_CONFIG,
                artifacts=request_artifacts(build_directory,workload,binding),vectors=group['vectors'])
            write(output/(name+'.request.json'),req)
            tasks.append((name,output,build_directory/'artifacts/driver',budget['cpus'][len(tasks)%budget['workers']]))
        from domain_execution import run_lanes
        execution=run_lanes(tasks,[t[3] for t in tasks],lambda i,t,c:worker(t))
        write(output/'lane-execution.json',execution)
        require(execution['outcome']=='finished','E04 normal worker failure retained')
        results=[r['value'] for r in execution['results']]
        write(output/'execution.json',results)
        try:
            report=verify(output)
        except (ValueError,KeyError,IndexError,TypeError) as error:
            write(output/'report.json',dict(schema='txplane.control-normal-validation.v1',status='FAIL',
                  reason=str(error),science_pass=False,artifact_ready=False,h6_s=False,
                  elapsed_seconds=time.monotonic()-started))
            raise
        report['elapsed_seconds']=time.monotonic()-started
        report['raw_bytes']=sum(p.stat().st_size for p in output.glob('*.jsonl.gz'))
        write(output/'report.json',report)
        return report
