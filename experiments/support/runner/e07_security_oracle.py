"""Independent G3 oracle. No decision-core import and no producer PASS flags."""
import hashlib,json,statistics,struct
from pathlib import Path
from real_evidence import cleanup,no_business_commit,returned,terminal,require
VARIANTS=('kernel-bound','kernel-unbound','host-reference','contract-static')
OPS=(1,8,64,18,100,101)
def expected(variant,op):
    require(variant in VARIANTS and op in (*OPS,200,0),'unknown G3 input')
    # Production's frozen logical history has 16 entries including root.
    # resource_ledger's earlier frame reservation gate terminates KernelFault
    # RESOURCE_LIMIT (0x21), before reserve_cross_domain_candidate's fallback.
    if op==64:return ('capacity','resource_frames')
    if op==101:return ('reject',79)
    # Independently model a path with a set of active contract identities.
    path=('A','B1','A') if op==100 else ('A','B1')
    active=set();reentry=False
    for contract in path:
        if contract in active:reentry=True
        active.add(contract)
    if variant!='kernel-unbound' and reentry:return ('reject',77)
    return ('commit',7*({1:1,8:8,64:64,18:8}.get(op,1)))

def validate_request(request):
    """Freeze the historical pilot protocol before interpreting its records."""
    vectors=request.get('vectors',[])
    require([v.get('id') for v in vectors]==[f'op-{op}' for op in OPS],'frozen vectors differ')
    lengths=[len(v.get('recipe',{}).get('steps',[])) for v in vectors]
    require(len(set(lengths))==1 and 3<=lengths[0]<=62,'pilot sample counts differ')
    for op,vector in zip(OPS,vectors):
        require(vector.get('probe')=='trace' and vector.get('trace_scope')=='security-only' and vector.get('setup')=='history','pilot probe/setup differs')
        for i,step in enumerate(vector['recipe']['steps']):
            expected=dict(role='cold' if i==0 else 'recovery' if i==1 else 'sample',
                          payload_hex=(1 if i==1 else op).to_bytes(4,'little').hex(),
                          module='e07_a',function='run',objects=[],limit=100000000,transaction_id=1000+i)
            require(step==expected,'pilot step differs')

def transcript(path,request_path):
    raw=Path(path).read_bytes();lines=raw.splitlines(keepends=True);rows=[json.loads(x) for x in lines]
    require(len(rows)>=3 and all(x.endswith(b'\n') for x in lines),'truncated JSONL')
    h,f=rows[0],rows[-1];request_bytes=Path(request_path).read_bytes();request=json.loads(request_bytes)
    require(h['record_type']=='header' and f['record_type']=='footer' and f['completed'],'missing completion')
    require(f['transcript_sha256']==hashlib.sha256(b''.join(lines[:-1])).hexdigest(),'transcript digest mismatch')
    require(h['request']==request and h['request_sha256']==hashlib.sha256(request_bytes).hexdigest(),'request mismatch')
    require(f['vector_count']==len(rows)-2==len(request['vectors']),'missing vector')
    require([r['vector_id'] for r in rows[1:-1]]==[v['id'] for v in request['vectors']],'vector order differs')
    require(h['abi_suite_id']==7 and h['backend']=='production-txplane-rv32','wrong backend')
    return rows,request

def verify(out):
    out=Path(out);results=[];samples=[]
    reference=json.loads((out/'build-reference.json').read_text())
    build=Path(reference['path']);manifest_bytes=(build/'resolved.json').read_bytes()
    require(hashlib.sha256(manifest_bytes).hexdigest()==reference['sha256'],'build manifest changed')
    manifest=json.loads(manifest_bytes)
    require(manifest['schema']=='txplane.e07.security-build.v1','wrong build schema')
    for variant in VARIANTS:
        rows,request=transcript(out/(variant+'.jsonl'),out/(variant+'-request.json'))
        validate_request(request)
        kernel={'host-reference':'host','contract-static':'static'}.get(variant,'kernel')
        for key,name in (('kernel',kernel+'.elf'),('symbols',kernel+'-symbols.txt'),('guest_bpa',variant+'.bpa')):
            artifact=request['artifacts'][key]
            require(artifact['sha256']==manifest['files'][name]
                    and hashlib.sha256(Path(artifact['path']).read_bytes()).hexdigest()==artifact['sha256'],
                    'requested artifact not bound to selected variant')
        security=request['artifacts']['security_modules']
        require(len(security)==(1 if variant in ('kernel-bound','host-reference') else 0),'wrong optional binding')
        if security:
            require(security[0]['input']['sha256']==manifest['files']['no_reentry.txar'] and
                    security[0]['error_codes']==[77] and not security[0]['system_hooks'], 'wrong NoReentry module')
        require([int(v['id'][3:]) for v in request['vectors']]==list(OPS),'frozen matrix changed')
        for vector,spec in zip(rows[1:-1],request['vectors']):
            require(len(vector['executions'])==len(spec['recipe']['steps']),'missing transaction')
            for index,(raw,step) in enumerate(zip(vector['executions'],spec['recipe']['steps'])):
                op=int.from_bytes(bytes.fromhex(step['payload_hex']),'little')
                record=dict(variant=variant,vector=vector['vector_id'],index=index,op=op,role=step['role'],pass_=False)
                try:
                    require('execution' in raw,'submission failed')
                    e=raw['execution'];r=e['receipt'];kind,value=expected(variant,op)
                    require(e['op']==op and e['module']=='e07_a' and e['entry']=='run','business input differs')
                    require(r['transaction']==step['transaction_id'],'wrong transaction identity')
                    cls=terminal(e)
                    if kind=='commit':
                        require(cls=='Completed' and r['status']=='Committed','expected complete transaction')
                        require(returned(e)==list(value.to_bytes(4,'little')),'independent business result differs')
                        require(not any(r[k] for k in ('changed','created','deleted','events')),'unexpected business effect')
                    elif kind=='capacity':
                        require(cls=='KernelFault' and r['status']=='Rejected(VmExecutionFailed)', 'expected frame resource fault')
                        detail=e['observations']['termination'][0]['detail']
                        require('event=resource_frames ' in detail and 'a0=0x00000021' in detail,'wrong resource failure provenance')
                        require(r['failure'] is None and r['gas']==0 and r['fee'] is None,'trusted fault incorrectly settled fee')
                        require(e['before']['gas']==e['after']['gas'],'resource fault changed fee state')
                        no_business_commit(e)
                    else:
                        require(cls=='UserError'  and r['status'].startswith('Rejected('),'expected metered rejection')
                        require(r['failure'] and r['failure']['code']==value,'wrong rejection code')
                        no_business_commit(e)
                    require(e['before']['objects']==e['after']['objects'],'unrequested object mutation')
                    if kind!='capacity':
                        require(r['gas']>0 and r['fee']['amount']==r['gas'],'missing metered settlement')
                        b,a=e['before']['gas'],e['after']['gas']
                        require(a['balance']==b['balance']-r['gas'] and a['version']==b['version']+1,'fee-state mismatch')
                    reset=cleanup(e)
                    # Count actual authenticated USER KCALL traps, not expected N.
                    traps=[t for m in e['observations']['meters'] for t in m['traps']]
                    calls=sum(t['gpr'][17]==1 for t in traps)
                    queries=sum(t['gpr'][17]==0x707 for t in traps)
                    published=[v for v in e['observations']['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
                    services=[h for m in e['observations']['meters'] for h in m['hcalls'] if h[0]==0x85000701]
                    entered=struct.unpack('<20I',bytes(e['observations']['security'][0]))[11]
                    require(len(services)==(entered if variant=='host-reference' else 0),'native rule execution count differs')
                    require(all(h[2]==0 and h[3] for h in services),'native context service failed')
                    if op==100:
                        require(len(published)==(2 if variant in ('kernel-bound','host-reference') else 3),'reentry refusal publication boundary differs')
                        require(entered==3,'reentry did not reach the expected candidate')
                    if kind=='capacity':
                        require(len(published)==16,'capacity boundary lacks 16 real published frames')
                        require(calls==16,'capacity failure did not occur at frozen Frame limit')
                    if kind=='commit':
                        n={1:1,8:8,64:64,18:8,100:2}.get(op,0)
                        require(calls==n,'cross-domain call count differs')
                        require(queries==(n+1 if variant=='contract-static' else 0),'query count differs')
                    record.update(pass_=True,published_views=len(published),call_enter_count=entered,semantic_hcalls=len(services),context_bytes=sum(h[1] for h in services),outcome=kind,status=r['status'],gas=r['gas'],terminal=cls,kcalls=calls,queries=queries,service_ns=raw['e07_service_ns'],reset=reset)
                    if step['role']=='sample' and kind=='commit':samples.append(record.copy())
                except (ValueError,KeyError,TypeError) as error:record['error']=str(error)
                results.append(record)
    summary=[]
    for variant in VARIANTS:
        for op in (1,8,64,18):
            selected=[r for r in samples if r['variant']==variant and r['op']==op]
            summary.append(dict(variant=variant,op=op,n=len(selected),median_ns=statistics.median([r['service_ns'] for r in selected]) if selected else None,gas=sorted(set(r['gas'] for r in selected)),queries=sorted(set(r['queries'] for r in selected)),kcalls=sorted(set(r['kcalls'] for r in selected))))
    return dict(schema='txplane.e07.security-verification.v1',status='PASS' if all(r['pass_'] for r in results) else 'FAIL',science_pass=False,formal_performance_eligible=False,records=results,summary=summary,limitations=['pilot trace timings are diagnostic, not probe-off performance','no clean before/after regression yet','finite declared entries only','native service tariff differs from interpreted instruction charge','no physical residency attribution yet'])
if __name__=='__main__':
    import sys
    result=verify(sys.argv[1]);(Path(sys.argv[1])/'verification.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ('records','summary')}));sys.exit(result['status']!='PASS')
