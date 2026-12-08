"""G3 compile-fixed probes, real negative artifacts and frozen off sampling.

The trace oracle checks intervention/reset. The off oracle checks canonical
receipts, results, fees and unchanged business state; it never invents traces.
"""
import argparse,fcntl,json,os,shutil,statistics,subprocess,sys
from pathlib import Path
from e07_security import ROOT,request,check_build,sha
from e07_security_oracle import transcript
from e05_comp import command,write
from real_evidence import require,returned,terminal,cleanup,no_business_commit
from e07_security_paired import ORDERS,LOCATIONS,interval
VARIANTS=('kernel-unbound','kernel-bound','host-reference','contract-static')
NEGATIVES=('static-missing','static-corrupt','static-forge','static-bypass')
NAMES=('e07_a','e07_b1','e07_b2','e07_b3','e07_b4')

def make_request(build,variant,probe,kind,root='e07_a',op=1):
    base='kernel-unbound' if variant=='kernel-clean' else 'contract-static' if variant in NEGATIVES else variant
    req=request(build,base,1)
    req['profile']='paper' if kind=='paper' else 'debug'
    req['contract_id']='w-security-placement-v2'
    req['contract_sha256']=sha(build/'workspace-plain/guest.rs')
    req['plan_sha256']=sha(Path(__file__))
    req['run_id']=f'{variant}-{probe}-{kind}-{root}-{op}'
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    if variant=='kernel-clean':
        req['artifacts']['kernel']=item('clean.elf');req['artifacts']['symbols']=item('clean-symbols.txt')
    if variant in ('static-missing','static-corrupt'):
        tag=variant.split('-')[1];req['artifacts']['kernel']=item(tag+'.elf');req['artifacts']['symbols']=item(tag+'-symbols.txt')
    if variant in ('static-forge','static-bypass'):req['artifacts']['guest_bpa']=item(variant+'.bpa')
    def step(code,i,role,module=root):
        return dict(role=role,module=module,function='run',payload_hex=code.to_bytes(4,'little').hex(),objects=[],limit=100000000,transaction_id=1000+i)
    if kind=='paper':steps=[step(op,0,'cold')]+[step(op,i,'warmup') for i in (1,2)]+[step(op,i,'steady') for i in range(3,103)]
    elif kind=='equivalence':steps=[step(op,0,'cold'),step(op,1,'sample')]
    else:
        steps=[step(op,0,'negative'),step(200,1,'recovery')]
        if kind=='runtime-context':steps[0]['fault']='kernel-context-malformed'
    vector=dict(id='case',family='e07-security-v2',case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],probe=probe,trace_scope='security-only',setup='history',recipe=dict(steps=steps))
    req['vectors']=[vector]
    return req

def expected(variant,kind,op,role):
    if role=='recovery':return 'commit',7
    if kind=='runtime-context':return 'fault',None
    if op==64:return 'capacity',None
    if variant in ('static-missing','static-corrupt','static-forge'):return 'reject',78
    if op==100 and variant not in ('kernel-unbound','static-bypass'):return 'reject',77
    if op==101:return 'reject',79
    return 'commit',7*({1:1,8:8,18:8}.get(op,1))

def verify_job(build,directory,job):
    rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
    desired=make_request(build,job['variant'],job['probe'],job['kind'],job['root'],job['op'])
    # Freeze business and artifact selection, not the mutable consumer's source digest.
    desired['plan_sha256']=req['plan_sha256']
    require(req==desired,'request differs from declared frozen job')
    require(rows[0]['capabilities']['compiled_g3_probe']==job['probe'],'wrong compiled probe')
    for artifact in [req['artifacts'][key] for key in ('kernel','symbols','guest_bpa')]+[s['input'] for s in req['artifacts']['security_modules']]:
        require(sha(artifact['path'])==artifact['sha256'],'artifact content changed')
    commands=json.loads((directory/'commands.json').read_text())
    binary=build/(('host' if job['variant']=='host-reference' else 'plain')+'-'+job['probe']+'-driver')
    require(len(commands)==1 and commands[0]['exit_code']==0 and commands[0]['outcome']=='finished' and Path(commands[0]['argv'][0])==binary,'execution command differs')
    vector=rows[1];steps=req['vectors'][0]['recipe']['steps'];executions=vector['executions']
    require(len(executions)==len(steps),'missing executions')
    records=[]
    for step,raw in zip(steps,executions):
        require('execution' in raw,'submission failed')
        e=raw['execution'];r=e['receipt'];op=int.from_bytes(bytes.fromhex(step['payload_hex']),'little')
        require(e['op']==op and e['module']==step['module'] and e['entry']=='run','wrong executed input')
        require(r['transaction']==step['transaction_id'] and raw['role']==step['role'],'transaction/role mismatch')
        kind,value=expected(job['variant'],job['kind'],op,step['role'])
        require(e['before']['objects']==e['after']['objects'] and e['before']['bindings']==e['after']['bindings'],'business state changed')
        require(not any(r[k] for k in ('changed','created','deleted','events')),'unexpected effects')
        if kind=='commit':
            require(r['status']=='Committed' and returned(e)==list(value.to_bytes(4,'little')),'business result differs')
        elif kind=='reject':
            require(r['status']=='Rejected(InvalidEffect)' and r['failure'] and r['failure']['code']==value,'wrong policy/library rejection')
            no_business_commit(e)
        else:
            require(r['status']=='Rejected(VmExecutionFailed)' and r['failure'] is None and r['gas']==0 and r['fee'] is None,'expected trusted execution fault')
            require(e['before']['gas']==e['after']['gas'],'trusted fault charged fee')
            no_business_commit(e)
        if kind in ('commit','reject'):
            require(r['gas']>0 and r['fee']['amount']==r['gas'],'fee does not match gas')
            require(e['before']['gas']['balance']-e['after']['gas']['balance']==r['gas'] and e['after']['gas']['version']==e['before']['gas']['version']+1,'fee state differs')
        counts=None
        if job['probe']=='trace':
            root_records=[c for c in e['observations']['input']['contracts'] if c['artifact']==e['root_contract']]
            require(len(root_records)==1 and root_records[0]['name']==step['module'],'wrong real root contract')
            if op==100 and kind=='reject':require(r['failure']['contract']==root_records[0]['id'] and r['failure']['frame']==2,'reentry rejection is not the selected root')
            require(terminal(e)==({'commit':'Completed','reject':'UserError'}.get(kind,'KernelFault')),'terminal provenance differs')
            cleanup(e)
            published=[v for v in e['observations']['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
            traps=[t for m in e['observations']['meters'] for t in m['traps']]
            queries=sum(t['gpr'][17]==0x707 for t in traps)
            services=[h for m in e['observations']['meters'] for h in m['hcalls'] if h[0]==0x85000701]
            counts=dict(published=len(published),queries=queries,semantic_hcalls=len(services),context_bytes=sum(h[1] for h in services))
            if kind in ('commit','reject'):
                calls=2 if op==100 else 1 if op in (1,101) else 8 if op in (8,18) else 0
                require(sum(t['gpr'][17]==1 for t in traps)==calls,'business KCALL count differs')
                entries=3 if op==100 else 2 if op in (1,101) else 9 if op in (8,18) else 1
                require(len(services)==(entries if job['variant']=='host-reference' else 0),'native rule invocation count differs')
                require(queries==(entries if job['variant']=='contract-static' else 2 if job['variant'] in ('static-missing','static-corrupt','static-forge') and step['role']=='negative' else 1 if job['variant'] in ('static-missing','static-corrupt','static-forge') else 0),'static query count differs')
                require(all(h[2]==0 and h[3] for h in services),'native context service failed')
            if op==100:
                require(len(published)==(2 if job['variant'] in ('kernel-bound','host-reference') else 3),'reentry intervention differs')
                if job['variant']=='static-bypass':require(queries==0,'bypass still queried guard')
            if kind=='capacity':
                require(len(published)==16 and 'event=resource_frames ' in e['observations']['termination'][0]['detail'],'wrong resource fault')
            if job['kind']=='runtime-context' and step['role']=='negative':
                require(raw['fault_hits']==1,'injection did not hit exactly once')
                require(any(v.get('fault')=='KernelContextMalformed' for v in e['observations']['vm']),'missing real fault event')
            if job['variant'] in ('static-missing','static-corrupt','static-forge') and step['role']=='negative':
                require(queries==2 and len(published)==2,'context fault did not reach child query')
                if job['variant']=='static-forge':
                    query_traps=[t for t in traps if t['gpr'][17]==0x707]
                    require(query_traps[1]['gpr'][10]==0xdeadbeef,'forged target never reached checked KCALL')
        elif job['probe']=='off':
            require(all(not value for value in e['observations'].values()),'off emitted diagnostics')
        records.append(dict(role=step['role'],status=r['status'],gas=r['gas'],outcome=kind,service_ns=raw['e07_service_ns'],cpu_ns=raw['g3_thread_cpu_ns'],counts=counts))
    calibration=rows[0]['clock_calibration_ns']
    require(len(calibration)==128 and all(isinstance(x,int) and x>=0 for x in calibration),'missing clock calibration')
    steady=[r['service_ns'] for r in records if r['role']=='steady']
    if steady:
        require(min(steady)>10*statistics.median(calibration),'service window below clock noise admission')
        cpu=rows[0]['cpu_calibration_ns'];require(len(cpu)==128 and all(isinstance(x,int) for x in cpu),'CPU clock unavailable')
        require(min(r['cpu_ns'] for r in records if r['role']=='steady')>10*statistics.median(cpu),'CPU window below clock noise admission')
    return dict(status='PASS',records=records,preparation_ns=rows[0]['preparation_ns'],vector_preparation_ns=vector['preparation_ns'],clock_median_ns=statistics.median(calibration))

def jobs(stage):
    result=[]
    def add(variant,probe,kind,op=1,root='e07_a',cohort=None,block=None):
        result.append(dict(id=f'{len(result):04d}',variant=variant,probe=probe,kind=kind,root=root,op=op,cohort=cohort,block=block))
    if stage=='acceptance':
        for variant in VARIANTS:
            for probe in ('off','count','trace'):
                for op in (1,8,18):add(variant,probe,'equivalence',op)
            for root in NAMES:add(variant,'trace','reentry',100,root)
            add(variant,'trace','runtime-context')
            add(variant,'trace','capacity',64)
            add(variant,'trace','user-fail',101)
        for probe in ('off','count','trace'):
            for op in (1,8,18):add('kernel-clean',probe,'equivalence',op)
        for variant in NEGATIVES:
            if variant=='static-bypass':
                for root in NAMES:add(variant,'trace','bypass',100,root)
            else:add(variant,'trace','security-context')
    elif stage=='negative-off':
        for job in jobs('acceptance'):
            # Runtime injection requires trace wiring; off must reject it.
            if job['kind'] not in ('equivalence','runtime-context'):
                add(job['variant'],'off',job['kind'],job['op'],job['root'])
    elif stage=='paper':
        for block in range(10):
            for variant in (('kernel-unbound','kernel-bound') if block%2==0 else ('kernel-bound','kernel-unbound')):
                for op in (1,8,18):add(variant,'off','paper',op,cohort='binding',block=block)
            for variant in [LOCATIONS[v] for v in ORDERS[block]]:
                for op in (1,8,18):add(variant,'off','paper',op,cohort='placement',block=block)
    else:raise ValueError('unknown stage')
    return result

def verify(build,out):
    build=Path(build).resolve();out=Path(out).resolve();require(check_build(build).get('experiment_revision')=='v2','v2 build required')
    plan=json.loads((out/'plan.json').read_text())
    require(plan['build_sha256']==sha(build/'resolved.json'),'build reference changed')
    require(plan['oracle_runner_sha256']==sha(out/'oracle-runner-snapshot.py'),'oracle snapshot changed')
    require(plan['jobs']==jobs(plan['stage']),'frozen stage changed')
    preflight=json.loads((out/'probe-preflight.json').read_text())
    require(len(preflight)==6,'missing compiled probe checks')
    require({Path(p['binary']).name for p in preflight}=={tag+'-'+probe+'-driver' for tag in ('plain','host') for probe in ('off','count','trace')},'missing probe variant')
    for p in preflight:
        require(sha(p['binary'])==p['sha256'] and p['mismatch_exit']!=0 and 'G3 compiled probe mismatch' in p['mismatch_stderr'],'invalid probe preflight evidence')
    results=[]
    for job in plan['jobs']:
        value=verify_job(build,out/job['id'],job);results.append(dict(job=job,**value))
    if plan['stage']=='acceptance':
        require('e07_security::' not in (build/'clean-symbols.txt').read_text(),'clean retained experimental adapters')
        for op in (1,8,18):
            values=[r['records'] for r in results if r['job']['variant'] in ('kernel-clean','kernel-unbound') and r['job']['op']==op and r['job']['kind']=='equivalence']
            require(len(values)==6 and len({tuple((x['status'],x['gas']) for x in v) for v in values})==1,'clean vs gate calibration semantic mismatch')
        for variant in VARIANTS:
            for op in (1,8,18):
                values=[r['records'] for r in results if r['job']['variant']==variant and r['job']['op']==op and r['job']['kind']=='equivalence']
                require(len(values)==3 and len({tuple((x['status'],x['gas']) for x in v) for v in values})==1,'off/count/trace semantic or gas mismatch')
    result=dict(status='PASS',science_pass=False,stage=plan['stage'],checks=sum(len(x['records']) for x in results),results=results)
    write(out/'verification.json',result);return result

def run(build,out,stage):
    build=Path(build).resolve();require(check_build(build).get('experiment_revision')=='v2','v2 build required');out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    cpu=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpu})
    locks=[]
    for path in (ROOT.parent/'.txplane-cache/locks/activity.lock',ROOT/'target/opt004-performance.lock'):
        path.parent.mkdir(parents=True,exist_ok=True);handle=path.open('a');fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(handle)
    plan=dict(stage=stage,cpu=cpu,build=str(build),build_sha256=sha(build/'resolved.json'),jobs=jobs(stage),host_exclusivity='repository locks only; external workload not excluded')
    shutil.copyfile(__file__,out/'oracle-runner-snapshot.py')
    plan['oracle_runner_sha256']=sha(out/'oracle-runner-snapshot.py')
    write(out/'plan.json',plan)
    preflight=[]
    for tag in ('plain','host'):
        for probe in ('off','count','trace'):
            binary=build/(tag+'-'+probe+'-driver')
            caps=json.loads(subprocess.check_output([binary,'--capabilities'],text=True))
            require(caps['compiled_g3_probe']==probe and caps['probes']==[probe],'binary probe not fixed')
            wrong=make_request(build,'host-reference' if tag=='host' else 'kernel-bound',probe,'equivalence')
            wrong['vectors'][0]['probe']='off' if probe=='trace' else 'trace'
            path=out/(tag+'-'+probe+'-mismatch.json');write(path,wrong)
            output=out/(tag+'-'+probe+'-mismatch.jsonl')
            rejected=subprocess.run([binary,'--control-sequence',path,output],capture_output=True,text=True)
            require(rejected.returncode!=0 and 'G3 compiled probe mismatch' in rejected.stderr and not output.exists(),'wrong probe request was not rejected before execution')
            preflight.append(dict(binary=str(binary),sha256=sha(binary),capabilities=caps,mismatch_exit=rejected.returncode,mismatch_stderr=rejected.stderr))
    write(out/'probe-preflight.json',preflight)
    for job in plan['jobs']:
        directory=out/job['id'];directory.mkdir()
        write(directory/'request.json',make_request(build,job['variant'],job['probe'],job['kind'],job['root'],job['op']))
        binary=build/(('host' if job['variant']=='host-reference' else 'plain')+'-'+job['probe']+'-driver')
        command([binary,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
        try:result=verify_job(build,directory,job)
        except (ValueError,KeyError,TypeError) as error:
            write(directory/'verification.json',dict(status='FAIL',error=str(error)));raise
        write(directory/'verification.json',result)
        print(job['id'],job['variant'],job['kind'],job['op'],result['status'],flush=True)
    verify(build,out)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['run','verify']);p.add_argument('--build',required=True);p.add_argument('--output',required=True);p.add_argument('--stage',choices=['acceptance','negative-off','paper'],default='acceptance');a=p.parse_args()
    if a.action=='run':run(a.build,a.output,a.stage)
    else:print(verify(a.build,a.output)['status'])


def lifecycle(args,runner):
    """Unified paper lifecycle; admission remains separate from sample volume."""
    if args.dry_run or args.action=='list':
        print(json.dumps(dict(case='E07-SEMANTIC-PLACEMENT-SEC',revision='v2',probe='compile-fixed-off',blocks=10,cold=1,warmup=2,steady=100,negative_artifacts=list(NEGATIVES),science_pass=False),indent=2));return 0
    import uuid
    identity=args.run_id or ('g3-v2-'+uuid.uuid4().hex[:12] if args.action in ('prepare','run','all') else None)
    require(identity is not None and runner.ID.fullmatch(identity),'valid run id required')
    directory=runner.run_path('E07','paper',identity);build=directory/'build';acceptance=directory/'acceptance';raw=directory/'raw'
    if args.action in ('prepare','run','all') and not build.exists():
        from e07_security import prepare
        directory.mkdir(parents=True,exist_ok=True);prepare(build,extended=True)
    if args.action=='prepare':return 0
    if args.action in ('run','all'):
        if not acceptance.exists():run(build,acceptance,'acceptance')
        else:verify(build,acceptance)
        run(build,raw,'paper')
    verify(build,acceptance);result=verify(build,raw)
    if args.action in ('all','plot','collect'):
        from e07_security_v2_report import report
        report(build,acceptance,raw,directory/'report')
    print(json.dumps(dict(directory=str(directory),status=result['status'],science_pass=False)))
    return 0
