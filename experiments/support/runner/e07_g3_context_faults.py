"""G3-C/D build-fixed static snapshot fault acceptance (never timing evidence).

A first B call commits only to the pending transaction. On the second query the
fault artifact invalidates or replays that first real snapshot. A subsequent
N=1 transaction on the SAME Factory must recover. No USER fault selector exists.
"""
import argparse, copy, hashlib, json, shutil, struct
from pathlib import Path
from e05_comp import command, write
from e07_security import ROOT, sha
from build_storage import record_source, source_identity
from e07_security_oracle import transcript
from real_evidence import require, returned

FAULTS=('missing','corrupt','stale')


def executable_digest(path):
    data=Path(path).read_bytes()
    require(data[:6]==b'\x7fELF\x01\x01' and len(data)>=52,'fault Kernel must be ELF32 little endian')
    start=struct.unpack_from('<I',data,32)[0]
    stride,count=struct.unpack_from('<HH',data,46)
    require(stride==40 and start+stride*count<=len(data),'invalid fault ELF sections')
    digest=hashlib.sha256();sections=0
    for index in range(count):
        row=struct.unpack_from('<10I',data,start+index*stride)
        if row[2]&4:
            address,offset,length=row[3:6]
            require(length and offset+length<=len(data),'invalid executable fault section')
            digest.update(struct.pack('<II',address,length));digest.update(data[offset:offset+length]);sections+=1
    require(sections,'fault ELF has no executable sections')
    return digest.hexdigest()


def fault_trace_digest(rows):
    # Header/run labels and timing cannot make a copied execution a new fault.
    values=[]
    for raw in rows[1]['executions']:
        obs=raw['execution']['observations']
        meters=[{key:meter[key] for key in ('instructions','hcalls','traps','g3_pc_counts')}
                for meter in obs['meters']]
        values.append(dict(vm=obs['vm'],meters=meters,termination=obs['termination']))
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def distinct_fault(proof, previous):
    for prior in previous:
        require(proof['executable_sha256']!=prior['executable_sha256'],'context faults reuse the same executable Kernel')
        require(proof['execution_sha256']!=prior['execution_sha256'],'context faults reuse the same actual execution trace')


def verify_build(directory,rule,fault,base_build,*,original_directory=None,original_base=None):
    """Bind a fault label to successful construction and its actual code/trace."""
    from e07_g3_build_profile import ENV,llvm_tool
    from e07_g3_execution import absolute_locator,verify_command
    directory,base_build=Path(directory),Path(base_build)
    recorded_directory=Path(absolute_locator(str(original_directory or directory.resolve())))
    recorded_base=Path(absolute_locator(str(original_base or base_build.resolve())))
    require(rule in ('synthetic','grant-shape') and fault in FAULTS,'unknown context build proof')
    identity=json.loads((directory/'identity.json').read_text())
    manifest=json.loads((base_build/'resolved.json').read_text())
    source=manifest.get('source') or json.loads((base_build/'source.json').read_text())['files']
    copied_source=json.loads((directory.parent/'source.json').read_text())
    require(copied_source==source,'context build source identity differs from current baseline')
    filename='e07_synthetic.rs' if rule=='synthetic' else 'e07_grant_shape.rs'
    require(sha(directory.parent/filename)==source['kernel/src/'+filename],'context adapter source differs from frozen baseline')
    configuration=json.loads((directory.parent/'build-configuration.json').read_text())
    require(configuration==json.loads((base_build/'build-options.json').read_text())['configuration'],
            'context build configuration differs from measured baseline')
    features=('e07-synth-static' if rule=='synthetic' else 'e07-gs-static')+',e07-context-'+fault+',e07-stage-trace'
    require(identity['kernel_feature']==features,'fault name does not match compiler feature')
    commands=json.loads((directory/'commands.json').read_text())
    require(len(commands)==3 and all(c.get('exit_code')==0 and c.get('outcome')=='finished' for c in commands),
            'context proof lacks exactly three successful build/symbol/run commands')
    compile,symbols,execute=commands
    argv=compile['argv']
    require(argv[:2]==['make','-C'] and Path(argv[2])==Path(compile['cwd'])/'kernel'
            and len(argv)==7 and argv[3]=='FEATURES='+features
            and argv[4].startswith('CARGO_TARGET_DIR=')
            and argv[5]=='KERNEL_ELF='+identity['kernel']['path'] and argv[6]=='all',
            'actual context compilation does not select the declared fault')
    require(compile['environment']==dict(ENV,CARGO_NET_OFFLINE='true'),'context compiler options differ')
    tools=json.loads((base_build/'toolchains.json').read_text())['toolchains']
    cache=Path(argv[4].split('=',1)[1])
    require(symbols['argv']==[str(llvm_tool(tools,'llvm-nm')),'-S','-C',
            str(cache/'riscv32im-unknown-none-elf/release-lto/minikernel')], 'context symbols came from another compiler output')
    require(sha(directory/symbols['log'])==sha(directory/'symbols.txt'),'context symbol log/output differs')
    expected_driver=base_build/('plain-trace-driver' if rule=='synthetic' else 'plain-driver')
    recorded_driver=recorded_base/expected_driver.name
    require(identity['driver']==dict(path=str(recorded_driver),sha256=sha(expected_driver)),
            'context proof used another driver')
    require(sha(directory/'kernel.elf')==identity['kernel']['sha256'],'context Kernel changed after construction')
    rows,request=transcript(directory/'raw.jsonl',directory/'request.json')
    verify_command(directory,request,expected_driver,original_directory=recorded_directory,
                   original_driver=recorded_driver,allow_setup=True)
    require(request['run_id']=='g3-context-'+rule+'-'+fault
            and request['artifacts']['kernel']==dict(path=str(recorded_directory/'kernel.elf'),sha256=sha(directory/'kernel.elf'))
            and request['artifacts']['symbols']==dict(path=str(recorded_directory/'symbols.txt'),sha256=sha(directory/'symbols.txt')),
            'context raw does not bind constructed fault artifacts')
    return dict(fault=fault,executable_sha256=executable_digest(directory/'kernel.elf'),
                execution_sha256=fault_trace_digest(rows),source_sha256=sha(directory.parent/filename),
                configuration_sha256=sha(directory.parent/'build-configuration.json'))

def item(path):
    path=Path(path).resolve()
    return dict(path=str(path),sha256=sha(path))


def verify_gs_recovery(execution, deployment, vector):
    from opt009_grant_shape_oracle import expected_transition, object_types
    types=object_types(deployment,vector)
    expected,checksum,changed=expected_transition(execution['before']['objects'],4,1,
        state_type=types[61447],config_type=types[61448])
    require({o['id']:o['value'] for o in execution['after']['objects']}==expected,
            'recovery GS business differs')
    require(returned(execution)==list(checksum.to_bytes(4,'little'))
            and execution['receipt']['changed']==changed,'recovery GS effects differ')


def verify(directory,rule):
    rows,request=transcript(directory/'raw.jsonl',directory/'request.json')
    require(len(rows)==3 and len(rows[1]['executions'])==2,'expected rejection and same-Factory recovery')
    bad,good=[r['execution'] for r in rows[1]['executions']]
    receipt=bad['receipt']
    require(receipt['status'].startswith('Rejected(') and receipt.get('failure') is not None and receipt['failure']['code']==77,'context failed open / wrong layer')
    require(bad['before']['objects']==bad['after']['objects'],'business rollback failed')
    require(not any(receipt[k] for k in ('changed','created','deleted','events')),'rejected effects escaped')
    require(returned(bad) is None,'rejection retained return')
    vm=bad['observations']['vm'];query_id=0x709 if rule=='synthetic' else 0x708
    queries=[v for v in vm if v['kind']=='EcallEnter' and v.get('call')==query_id]
    require(len(queries)==2,'fault did not reach second genuine query')
    require(queries[0]['view']!=queries[1]['view'] and queries[0]['generation']!=queries[1]['generation'],'fault did not cross a real View/generation boundary')
    pages=[p for v in vm for p in (v.get('pages') or [])]
    stores=[v for v in vm if v['kind']=='ObjectStore' and v['mode']=='User' and queries[0]['sequence']<v['sequence']<queries[1]['sequence'] and any(v['view']==p['view'] and v['owner']==p['slot'] and v['access_address']//4096==p['va'] and p['object'] in v['ids'] for p in pages)]
    require(stores,'no real pending object write before snapshot refusal')
    require(good['before']==bad['after'],'Factory state discontinuity')
    require(good['receipt']['status']=='Committed','normal recovery failed')
    if rule=='synthetic':
        from e07_g3_synthetic_oracle import verify_execution
        verify_execution(good,request['vectors'][0]['recipe']['steps'][1],bad['after']['objects'],101)
    else:
        verify_gs_recovery(good,rows[0].get('seed_deployment'),request['vectors'][0])
    for e in (bad,good):
        r=e['receipt'];before,after=e['before']['gas'],e['after']['gas']
        require(r['gas']>0 and r['fee']['amount']==r['gas'] and before['balance']-after['balance']==r['gas'] and after['version']==before['version']+1,'fee settlement differs')
    return dict(status='PASS',rule=rule,raw_sha256=sha(directory/'raw.jsonl'),pending_stores=len(stores),queries_before_rejection=2,query_views=[q['view'] for q in queries],query_generations=[q['generation'] for q in queries],same_factory_recovery=True,formal_timing_eligible=False,limitation='stale is the real previous B Frame in one transaction, not cross-transaction memory persistence')

def selected_builds(synth_build,gs_build,rules):
    require(isinstance(rules,(tuple,list)) and rules and len(set(rules))==len(rules)
            and set(rules)<={'synthetic','grant-shape'},'unknown/duplicate context rule selection')
    candidates={'synthetic':synth_build,'grant-shape':gs_build}
    require(all(candidates[rule] is not None for rule in rules),'missing selected context build')
    return [(rule,Path(candidates[rule]).resolve()) for rule in rules]


def run(out,synth_build,gs_build,driver_override=None,*,rules=('synthetic','grant-shape'),cpu=None,compiler_cache=None):
    selected=selected_builds(synth_build,gs_build,rules)
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    cache=Path(compiler_cache).resolve() if compiler_cache else out/'compiler-cache';reports=[]
    initial_source=source_identity(ROOT)
    write(out/"source.json",initial_source)
    from configured_build import options
    initial_configuration=options(ROOT,{})['configuration']
    write(out/'build-configuration.json',initial_configuration)
    for name in ({'synthetic':'e07_synthetic.rs','grant-shape':'e07_grant_shape.rs'}[rule] for rule,_ in selected):
        shutil.copyfile(ROOT/"kernel/src"/name,out/name)
    from e07_g3_build_profile import ENV,llvm_tool
    for rule,build in selected:
        for fault in FAULTS:
            d=out/(rule+'-'+fault);d.mkdir()
            feature=('e07-synth-static' if rule=='synthetic' else 'e07-gs-static')+',e07-context-'+fault+',e07-stage-trace'
            command(['make','-C',ROOT/'kernel','FEATURES='+feature,f'CARGO_TARGET_DIR={cache}',f'KERNEL_ELF={d/"kernel.elf"}','all'],ROOT,d,dict(ENV,CARGO_NET_OFFLINE='true'))
            tools=json.loads((build/'toolchains.json').read_text())['toolchains']
            symbols=command([llvm_tool(tools,'llvm-nm'),'-S','-C',cache/'riscv32im-unknown-none-elf/release-lto/minikernel'],ROOT,d)
            shutil.copyfile(symbols,d/'symbols.txt')
            if rule=='synthetic':
                from e07_g3_synthetic import make_request
                request,_=make_request(build,'contract-static',n=2,probe='trace')
                recovery,_=make_request(build,'contract-static',n=1,probe='trace')
                step=recovery['vectors'][0]['recipe']['steps'][0];step.update(role='recovery',transaction_id=1001)
                request['vectors'][0]['recipe']['steps'].append(step)
                driver=build/'plain-trace-driver'
            else:
                from opt009_grant_shape import make_request
                request=make_request(build,[(4,2)],False)
                step=copy.deepcopy(request['vectors'][0]['recipe']['steps'][0]);step.update(role='recovery',transaction_id=1001,payload_hex='01000000')
                request['vectors'][0]['recipe']['steps'].append(step)
                request['artifacts']=dict(guest_bpa=item(build/'static.bpa'),security_modules=[dict(artifact_id=59023,input=item(build/'grant_shape.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])])
                driver=build/'plain-driver'
            if driver_override:driver=Path(driver_override).resolve()
            from e07_g3_providers import is_v4,provider_artifacts
            if is_v4(json.loads((build/'resolved.json').read_text())):
                request['artifacts'].update(provider_artifacts(build,'contract-static','SyntheticGuard' if rule=='synthetic' else 'GrantShapeGuard'))
            request['artifacts'].update(kernel=item(d/'kernel.elf'),symbols=item(d/'symbols.txt'))
            request['run_id']='g3-context-'+rule+'-'+fault
            write(d/'request.json',request)
            write(d/'identity.json',dict(base_manifest=item(build/'resolved.json'),driver=item(driver),kernel_feature=feature,kernel=item(d/'kernel.elf'),formal_timing_eligible=False))
            pin=['taskset','-c',str(cpu)] if cpu is not None else []
            command(['env','-u','TXPLANE_CACHE_ROOT',*pin,driver,'--control-sequence',d/'request.json',d/'raw.jsonl'],ROOT,d,timeout=1800)
            report=verify(d,rule);write(d/'verification.json',report);reports.append(dict(fault=fault,**report))
    require(source_identity(ROOT)==initial_source,'source changed during context construction/execution')
    require(options(ROOT,{})['configuration']==initial_configuration,'configuration changed during context construction/execution')
    write(out/'verification.json',dict(status='PASS',cases=reports,transactions=len(reports)*2,formal_timing_eligible=False))
    return reports

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True);p.add_argument('--synthetic-build');p.add_argument('--gs-build',required=True);p.add_argument('--driver');p.add_argument('--gs-only',action='store_true');p.add_argument('--cpu',type=int);a=p.parse_args()
    if not a.gs_only and not a.synthetic_build:p.error('--synthetic-build required unless --gs-only')
    run(a.output,a.synthetic_build,a.gs_build,a.driver,rules=('grant-shape',) if a.gs_only else ('synthetic','grant-shape'),cpu=a.cpu)
