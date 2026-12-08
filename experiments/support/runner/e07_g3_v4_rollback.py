"""Real object write -> NoReentry rejection -> read/write recovery, no timing claims."""
import argparse,json,shutil,sys
from pathlib import Path
_REPO=next(p for p in Path(__file__).resolve().parents if (p/"experiments/support/runner").is_dir())
sys.path.insert(0,str(_REPO/"experiments/support/runner"))
from e07_security import ROOT,check_build,sha
from e07_guests import bind,NAMES
from e07_security_v2 import make_request
from e07_security_oracle import transcript
from e05_comp import command,write
from real_evidence import require,returned,cleanup
from e07_g3_build_profile import ENV
from build_storage import source_identity
VARIANTS=('kernel-unbound','kernel-module','kernel-builtin','host-reference','contract-static','static-bypass')

def rollback_source(workspace,probe):
    source=(ROOT/'experiments/workloads/w-security-rollback-v1/guest.rs').read_text()
    original=(workspace/'guest.rs').read_text()
    marker='include!("measurement.rs");'
    require(source.count(marker)==0,'rollback template unexpectedly contains measurement setup')
    require(original.count(marker)==(1 if probe=='trace'else 0),'base guest measurement setup differs from probe')
    if probe=='trace':
        require((workspace/'measurement.rs').is_file(),'missing generated trace measurement source')
        return marker+'\n'+source
    require(probe=='off','unsupported rollback probe')
    return source

def compile_members(members,compiler,out,env):
    require([m.name for m in members]==list(NAMES),'rollback must compile exact five-member catalog')
    for member in members:
        command(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={member.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',f'CARGO_TARGET_DIR={compiler/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],member,out,env)


def prepare(base,out):
    base,out=Path(base).resolve(),Path(out).resolve();manifest=check_build(base)
    if manifest.get("security_abi")!=4 or manifest.get("compiled_probe") not in ("off","trace"):raise ValueError("requires frozen V4 probe-specific build")
    from source_applicability import live_build
    frozen,applicability=live_build(base,ROOT,'e07-g3-build',manifest['source'])
    out.mkdir(parents=True,exist_ok=False)
    write(out/'base-applicability.json',applicability)
    tools=json.loads((base/'toolchains.json').read_text())['toolchains']['metadata']
    compiler=ROOT/'experiments/results/compiler-cache/e07-security-rollback'
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_RUSTC=tools['rustc']['path'],GEN_CONTRACT_META_CARGO=tools['cargo']['path'],GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/'packer'))
    for tag in ('plain','static','bypass'):
        workspace=out/('workspace-'+tag)
        shutil.copytree(base/('workspace-'+tag),workspace,ignore=shutil.ignore_patterns('target','target-gen-meta','out'))
        (workspace/'rollback.rs').write_text(rollback_source(workspace,manifest['compiled_probe']))
        member=workspace/'modules/e07_a';p=member/'src/lib.rs';p.write_text(p.read_text().replace('../../../guest.rs','../../../rollback.rs').replace('pub fn run(_:u32)->u32 {0}', 'pub fn run(_:u32)->u32 {0}\n#[txplane_runtime::entry(module=e07_a)]\npub fn state(_:u32)->u32 {0}'))
        cargo=member/'Cargo.toml'
        with cargo.open('a') as stream:stream.write('''
[[package.metadata.txplane.contract_manifest.entries]]
name="state"
entry_id=1
rva_symbol="__txplane_domain_entry"
parameters=["u32"]
returns=["u32"]
[[package.metadata.txplane.contract_manifest.entries.object_slots]]
position=0
direction="input"
policy_id=2
source="sender_provided"
bound_state_key=0
object_type_id=61447
layout_ref=1
''')
        members=[workspace/'modules'/n for n in NAMES]
        compile_members(members,compiler,out,env)
        for bound in ((False,True) if tag=='plain' else (False,)):
            bind(members,bound)
            name=('kernel-module' if bound else 'kernel-unbound') if tag=='plain' else 'contract-static' if tag=='static' else 'static-bypass'
            command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/(name+'.bpa')],ROOT,out,env)
    shutil.copyfile(out/'kernel-module.bpa',out/'host-reference.bpa')
    shutil.copyfile(out/'kernel-module.bpa',out/'kernel-builtin.bpa')
    if source_identity(ROOT)!=frozen:raise ValueError('source changed during rollback build')
    write(out/'resolved.json',dict(base=str(base),base_sha256=sha(base/'resolved.json'),source_sha256=sha(ROOT/'experiments/workloads/w-security-rollback-v1/guest.rs'),files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))

def request(build,variant,probe):
    manifest=json.loads((build/'resolved.json').read_text());base=Path(manifest['base'])
    req=make_request(base,variant,probe,'equivalence')
    req.update(contract_id='w-security-rollback-v1',contract_sha256=manifest['source_sha256'],run_id='rollback-'+variant+'-'+probe)
    bpa=build/(variant+'.bpa');req['artifacts']['guest_bpa']=dict(path=str(bpa),sha256=sha(bpa))
    req['genesis']['objects'][0]['data_hex']='00000000'
    vector=req['vectors'][0];vector.update(trace_scope='full',family='e07-security-rollback')
    vector['recipe']['steps']=[dict(role=role,module='e07_a',function='state',payload_hex=op.to_bytes(4,'little').hex(),objects=[dict(id=101,access=access)],limit=100000000,transaction_id=1000+i) for i,(op,role,access) in enumerate(((302,'write-then-reentry','write'),(301,'read-after-reentry','write'),(300,'normal-write','write'),(301,'read-after-recovery','write')))]
    return req

def verify(build,out):
    build,out=Path(build).resolve(),Path(out).resolve();manifest=json.loads((build/'resolved.json').read_text());base=Path(manifest['base'])
    check_build(base);require(sha(base/'resolved.json')==manifest['base_sha256'],'base changed')
    for name,digest in manifest['files'].items():require(sha(build/name)==digest,'rollback build changed')
    plan=json.loads((out/'plan.json').read_text())
    require(plan['build_sha256']==sha(build/'resolved.json') and plan['oracle_sha256']==sha(out/'oracle-snapshot.py'),'rollback plan/source changed')
    results=[]
    for variant in VARIANTS:
        for probe in (json.loads((base/'resolved.json').read_text())['compiled_probe'],):
            directory=out/(variant+'-'+probe);rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
            expected_request=request(build,variant,probe)
            expected_request['plan_sha256']=plan['request_plan_sha256']
            require(req==expected_request,'rollback request changed')
            commands=json.loads((directory/'commands.json').read_text())
            binary=base/(('host' if variant=='host-reference' else 'plain')+'-'+probe+'-driver')
            require(len(commands)==1 and commands[0]['exit_code']==0 and commands[0]['outcome']=='finished' and Path(commands[0]['argv'][0])==binary,'wrong rollback execution command')
            require(rows[0]['capabilities']['compiled_g3_probe']==probe,'wrong binary probe')
            executions=rows[1]['executions'];require(len(executions)==4,'incomplete rollback sequence')
            protected=variant in ('kernel-module','kernel-builtin','host-reference','contract-static')
            value=0 if protected else 42
            expected_values=(None if protected else 7,value,value+1,value+1)
            records=[]
            ledger_value=0;ledger_version=1
            for i,(raw,expected_value) in enumerate(zip(executions,expected_values)):
                require('execution' in raw,'rollback submission failed')
                e=raw['execution'];r=e['receipt'];before=e['before']['objects'];after=e['after']['objects']
                expected_before=[dict(id=101,value=dict(bytes=list(ledger_value.to_bytes(4,'little')),owner='account:42',type=61447,version=ledger_version))]
                require(before==expected_before,'unexpected ledger prestate')
                if expected_value is None:
                    require(r['status']=='Rejected(InvalidEffect)' and r['failure']['code']==77,'wrong rollback rejection')
                    require(before==after and not any(r[k] for k in ('changed','created','deleted','events')),'rejected write committed')
                else:
                    require(r['status']=='Committed' and returned(e)==list(expected_value.to_bytes(4,'little')),'wrong read/write recovery result')
                    if i in (0,2):require(before!=after and r['changed']==[101],'write positive control absent')
                    else:require(before==after and not r['changed'],'read changed state')
                if expected_value is not None and i in (0,2):
                    ledger_value=42 if i==0 else ledger_value+1;ledger_version+=1
                require(after==[dict(id=101,value=dict(bytes=list(ledger_value.to_bytes(4,'little')),owner='account:42',type=61447,version=ledger_version))],'wrong committed object bytes/version')
                require(not r['created'] and not r['deleted'] and not r['events'],'unexpected effects')
                require(r['gas']>0 and r['fee']['amount']==r['gas'],'wrong fee')
                require(e['before']['gas']['balance']-e['after']['gas']['balance']==r['gas'] and e['after']['gas']['version']==e['before']['gas']['version']+1,'fee balance/version mismatch')
                if probe=='off':require(all(not x for x in e['observations'].values()),'off emitted diagnostics')
                else:
                    cleanup(e)
                    if i==0:
                        views=[v for v in e['observations']['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
                        if protected:
                            root=[c for c in e['observations']['input']['contracts'] if c['artifact']==e['root_contract']]
                            require(len(root)==1 and r['failure']['frame']==2 and r['failure']['contract']==root[0]['id'],'wrong rollback rejection attribution')
                        require(len(views)==(2 if variant in ('kernel-module','kernel-builtin','host-reference') else 3),'wrong rollback intervention stage')
                    imports=e['observations']['input']['objects']
                    require(len(imports)==1 and imports[0]['id']==101,'missing unique ledger object import')
                    # VM object IDs are opaque host handles, not import-table indices.
                    pages=[p for event in e['observations']['vm'] for p in (event['pages'] or []) if p['slot']==0]
                    handles={p['object'] for p in pages}
                    require(len(handles)==1,'missing unique root object mapping')
                    stores=[v for v in e['observations']['vm'] if v['kind']=='ObjectStore' and v['owner']==0 and set(v['ids'])==handles and any(v['view']==p['view'] and v['access_address']//4096==p['va'] and p['object'] in v['ids'] for p in pages)]
                    if i in (0,2):
                        written=42 if i==0 else ledger_value
                        require(any(v['output']==list(written.to_bytes(4,'little')) for v in stores),'no observed real object store')
                        if i==0:require(stores[0]['sequence']<views[1]['sequence'],'write did not precede child publication')
                records.append(dict(status=r['status'],gas=r['gas'],returned=expected_value))
            results.append(dict(variant=variant,probe=probe,records=records,raw_sha256=sha(directory/'raw.jsonl')))
    for variant in VARIANTS:
        selected=[r['records'] for r in results if r['variant']==variant];require(len(selected)==1,'rollback off/trace differs')
    result=dict(status='PASS',checks=len(results)*4,science_pass=False,build=str(build),build_sha256=sha(build/'resolved.json'),results=results)
    write(out/'verification.json',result);return result

def run(build,out):
    build,out=Path(build).resolve(),Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    base=Path(json.loads((build/'resolved.json').read_text())['base']);check_build(base)
    shutil.copyfile(__file__,out/'oracle-snapshot.py')
    write(out/'plan.json',dict(build_sha256=sha(build/'resolved.json'),oracle_sha256=sha(out/'oracle-snapshot.py'),request_plan_sha256=sha(ROOT/'experiments/support/runner/e07_security_v2.py')))
    for variant in VARIANTS:
        for probe in (json.loads((base/'resolved.json').read_text())['compiled_probe'],):
            directory=out/(variant+'-'+probe);directory.mkdir();write(directory/'request.json',request(build,variant,probe))
            binary=base/(('host' if variant=='host-reference' else 'plain')+'-'+probe+'-driver')
            command([binary,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
            print(variant,probe,'executed',flush=True)
    print(json.dumps(verify(build,out)))

def selftest(build,out):
    import hashlib,tempfile
    out=Path(out).resolve();verify(build,out);results=[]
    cases=[('rejected object changed','kernel-module-trace',0,'bytes','rejected write committed'),
           ('missing real write event','kernel-module-trace',0,'store','no observed real object store'),
           ('no positive-control commit','kernel-unbound-off',0,'effect','write positive control absent'),
           ('wrong recovered bytes','kernel-module-off',2,'bytes','wrong committed object bytes/version')]
    for name,job,index,field,reason in cases:
        with tempfile.TemporaryDirectory(prefix='e07-rollback-oracle-') as tmp:
            target=Path(tmp)/'raw';shutil.copytree(out,target)
            path=target/job/'raw.jsonl';rows=[json.loads(line) for line in path.read_text().splitlines()]
            e=rows[1]['executions'][index]['execution']
            if field=='bytes':e['after']['objects'][0]['value']['bytes']=[99,0,0,0]
            elif field=='store':e['observations']['vm']=[v for v in e['observations']['vm'] if v['kind']!='ObjectStore']
            else:e['receipt']['changed']=[]
            lines=[(json.dumps(row,separators=(',',':'))+'\n').encode() for row in rows[:-1]]
            rows[-1]['transcript_sha256']=hashlib.sha256(b''.join(lines)).hexdigest()
            path.write_bytes(b''.join(lines)+(json.dumps(rows[-1])+'\n').encode())
            try:verify(build,target)
            except ValueError as error:
                require(str(error)==reason,'unexpected mutation rejection: '+str(error))
            else:raise ValueError('accepted mutation '+name)
            results.append(dict(mutation=name,rejected=True,reason=reason,footer_recomputed=True))
    write(out/'oracle-mutations.json',dict(status='PASS',mutations=results))
    print('rollback semantic mutations: 4/4 PASS')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','run','verify','selftest']);p.add_argument('--build',required=True);p.add_argument('--output',required=True);a=p.parse_args()
    if a.action=='prepare':prepare(a.build,a.output)
    elif a.action=='run':run(a.build,a.output)
    elif a.action=='selftest':selftest(a.build,a.output)
    else:print(json.dumps(verify(a.build,a.output)))
