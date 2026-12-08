"""Adjustable NoReentry four-location functional runner; not formal X5 timing."""
import argparse,json
from pathlib import Path
from e07_security import ROOT,NR_POSITIONS,check_build,request,sha
from e07_security_oracle import transcript
from e05_comp import command,write
from real_evidence import require,returned,no_business_commit,cleanup

def opcode(calls,contracts):
    if not 1<=calls<=12 or contracts not in (2,5):raise ValueError('calls must be 1..12; contracts must be 2 or 5')
    if contracts==5 and calls<4:raise ValueError('five-contract scenario requires at least four calls')
    return (1000 if contracts==2 else 2000)+calls

def make_request(build,position,calls=8,contracts=2,probe='off',repetitions=2):
    op=opcode(calls,contracts)
    if position not in NR_POSITIONS or probe not in ('off','count','trace') or not 1<=repetitions<=100:raise ValueError('invalid location, probe or repetitions')
    req=request(build,position,1)
    req.update(contract_id='w-security-placement-v3',contract_sha256=sha(build/'workspace-plain/guest.rs'),plan_sha256=sha(Path(__file__)),run_id=f'nr-{position}-{contracts}-{calls}')
    manifest=build/'resolved.json'
    if manifest.is_file() and json.loads(manifest.read_text()).get('nr_genesis')=='gas-only':
        req['genesis']['objects']=[]
    def step(code,i,role):return dict(role=role,module='e07_a',function='run',payload_hex=code.to_bytes(4,'little').hex(),objects=[],limit=100000000,transaction_id=1000+i)
    steps=[step(op,i,'cold' if i==0 else 'sample') for i in range(repetitions)]
    steps += [step(100,repetitions,'negative'),step(op,repetitions+1,'recovery')]
    req['vectors']=[dict(id='nr',family='e07-security-v3-nr',case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],probe=probe,trace_scope='security-only',setup='history',recipe=dict(steps=steps))]
    return req

def verify(build,directory,position,calls,contracts,probe,repetitions):
    rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
    from e07_g3_mixed_replay import portable_inputs
    require(portable_inputs(req)==portable_inputs(make_request(build,position,calls,contracts,probe,repetitions)),
            'request changed')
    require(rows[0]['capabilities']['compiled_g3_probe']==probe,'compiled probe mismatch')
    from e07_g3_providers import is_v4
    abi=4 if is_v4(json.loads((Path(build)/'resolved.json').read_text())) else 3
    executions=rows[1]['executions'];steps=req['vectors'][0]['recipe']['steps']
    require(len(executions)==len(steps),'missing execution')
    topologies=[]
    for raw,step in zip(executions,steps):
        e=raw['execution'];r=e['receipt'];negative=step['role']=='negative'
        require(r['transaction']==step['transaction_id'] and raw['role']==step['role'],'identity mismatch')
        require(e['before']['objects']==e['after']['objects'] and e['before']['bindings']==e['after']['bindings'],'unexpected state mutation')
        require(not any(r[k] for k in ('changed','created','deleted','events')),'unexpected effect')
        if negative:
            require(r['status']=='Rejected(InvalidEffect)' and r['failure'] and r['failure']['code']==77,'NoReentry did not reject')
            no_business_commit(e)
        else:require(r['status']=='Committed' and returned(e)==list((7*calls).to_bytes(4,'little')),'wrong result')
        require(r['gas']>0 and r['fee']['amount']==r['gas'],'incorrect fee')
        require(e['before']['gas']['balance']-e['after']['gas']['balance']==r['gas'],'fee state mismatch')
        if probe=='trace':
            cleanup(e)
            traps=[t for m in e['observations']['meters'] for t in m['traps']]
            services=[h for m in e['observations']['meters'] for h in m['hcalls'] if h[0]==0x85000701]
            from e07_g3_call_trace import verify_nr,verify_nr_topology
            verify_nr(e,position,calls,contracts,negative,abi)
            if not negative:topologies.append(dict(transaction=r['transaction'],**verify_nr_topology(e,calls,contracts)))
            entries=3 if negative else calls+1
            require(sum(t['gpr'][17]==1 for t in traps)==(2 if negative else calls),'wrong actual call count')
            require(sum(t['gpr'][17]==0x707 for t in traps)==(entries if position=='contract-static' else 0),'wrong static query count')
            require(len(services)==(entries if position=='host-reference' else 0),'wrong native rule count')
            require(all(h[2]==0 and h[3] for h in services),'native bridge failure')
            if negative:
                published=[v for v in e['observations']['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
                require(len(published)==(3 if position=='contract-static' else 2),'wrong intervention boundary')
        if probe=='off':require(all(not v for v in e['observations'].values()),'off emitted diagnostics')
    return dict(position=position,status='PASS',calls=calls,contracts=contracts,executions=len(executions),negative_reentry=True,same_factory_recovery=True,topologies=topologies)

def run(build,out,calls=8,contracts=2,probe='off',repetitions=2,cpu=None):
    build=Path(build).resolve();out=Path(out).resolve()
    require(check_build(build)['experiment_revision'] in ('v3-nr','v4-nr'),'requires newly frozen four-position NR build')
    opcode(calls,contracts)
    out.mkdir(parents=True,exist_ok=False);results=[]
    write(out/'build-reference.json',dict(path=str(build),sha256=sha(build/'resolved.json')))
    for position in NR_POSITIONS:
        directory=out/position;directory.mkdir()
        write(directory/'request.json',make_request(build,position,calls,contracts,probe,repetitions))
        driver=build/(('host' if position=='host-reference' else 'plain')+'-'+probe+'-driver')
        pin=['taskset','-c',str(cpu)] if cpu is not None else []
        command(['env','-u','TXPLANE_CACHE_ROOT',*pin,driver,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
        results.append(verify(build,directory,position,calls,contracts,probe,repetitions))
    write(out/'verification.json',dict(status='PASS',formal_timing_eligible=False,results=results))
    return results

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',required=True);p.add_argument('--output',required=True);p.add_argument('--calls',type=int,default=8);p.add_argument('--contracts',type=int,choices=(2,5),default=2);p.add_argument('--probe',choices=('off','count','trace'),default='off');p.add_argument('--repetitions',type=int,default=2);a=p.parse_args()
    print(json.dumps(run(a.build,a.output,a.calls,a.contracts,a.probe,a.repetitions),indent=2))
