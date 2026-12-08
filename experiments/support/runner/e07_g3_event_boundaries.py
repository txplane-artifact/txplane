"""G3 V4 event boundaries: actual KCALL/EFFECT policies and activation controls.

Correctness only. Prepare from one frozen, probe-specific NR build. Off verifies
business outcomes with empty diagnostics; trace additionally checks V4 dispatch.
"""
import argparse, copy, json, shutil, struct
from pathlib import Path
from e07_security import ROOT, sha, check_build
from e07_security_oracle import transcript
from e07_g3_providers import validate_native_driver
from e07_g3_build_profile import ENV, workspace, target, record
from e07_g3_trace_build import guard_linker
from e07_guests import materialize, bind
from build_storage import source_identity
from e05_comp import command, write
from real_evidence import require, returned, no_business_commit

CASES = ('unbound','request','system-effect','entry-effect')
COUNTERFACTUALS = ('builtin-unactivated','v3-module-always-allow')
REQUEST_GUARD = "#![no_std]\nuse txplane_security_sdk::{borrowed::{Context,Facts},typed};\nfn check(c:&Context<'_>)->typed::SecurityHookOutputV1 {let Facts::KCall(k)=&c.facts else{return typed::deny(77)};\n let (Some(abi),Some(input))=(k.abi,k.input) else{return typed::deny(77)};\n if k.kcall_id!=4 || abi.len()!=16 || input.len()<12{return typed::deny(77)}\n let event=u32::from_le_bytes(input[0..4].try_into().unwrap());\n if event==3 {typed::deny(77)} else {typed::allow()}}\ntxplane_security_sdk::borrowed_security_module!(check,2,48);\n"
EFFECT_GUARD = "#![no_std]\nuse txplane_security_sdk::{borrowed::{Context,Facts},typed};\nfn check(c:&Context<'_>)->typed::SecurityHookOutputV1 {let Facts::Effect(e)=&c.facts else{return typed::deny(77)};\n let (Some(material),Some(frames),Some(grants))=(e.material,e.frames(),e.grants()) else{return typed::deny(77)};\n if frames.count()==0 || grants.count()!=0{return typed::deny(77)}\n let Ok(stage)=txplane_abi::suite::stable_v1::effect::validate_effect_stage_request(material) else{return typed::deny(77)};\n if stage.header.event_material_count!=2 || stage.event_materials().any(|e|e.event_type==3){typed::deny(77)}else{typed::allow()}}\ntxplane_security_sdk::borrowed_security_module!(check,3,896);\n"
ALLOW_GUARD = '#![no_std]\nuse txplane_security_sdk::{typed,TypedHookContext};\nfn check(_: &TypedHookContext)->typed::SecurityHookOutputV1 {typed::allow()}\ntxplane_security_sdk::typed_security_module!(check);\n'

def item(path):
    path=Path(path).resolve();return dict(path=str(path),sha256=sha(path))


def prepare(base,out):
    base=Path(base).resolve();out=Path(out).resolve();manifest=check_build(base)
    require(manifest.get('security_abi')==4 and manifest.get('compiled_probe') in ('off','trace'),'requires V4 NR off/trace build')
    from source_applicability import live_build
    frozen,applicability=live_build(base,ROOT,'e07-g3-build',manifest['source'])
    probe=manifest['compiled_probe'];out.mkdir(parents=True,exist_ok=False)
    write(out/'base-applicability.json',applicability)
    metadata=json.loads((base/'toolchains.json').read_text())['toolchains']['metadata']
    cache=out/'compiler'
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'],GEN_CONTRACT_META_CARGO=metadata['cargo']['path'])
    def cmd(args,cwd=ROOT):return command(args,cwd,out,env,timeout=1800)
    for src,dst in [('kernel.elf','kernel.elf'),('kernel-symbols.txt','kernel-symbols.txt'),('builtin.elf','builtin.elf'),('builtin-symbols.txt','builtin-symbols.txt'),('plain-'+probe+'-driver','plain-driver'),('kernel-unbound.bpa','nr-unbound.bpa'),('kernel-bound.bpa','nr-bound.bpa'),('toolchains.json','toolchains.json'),('compile-profile.json','base-compile-profile.json')]:
        shutil.copy2(base/src,out/dst)
    validate_native_driver(out/'plain-driver',probe,[])
    work=out/'workspace-events';members=materialize(ROOT,work,False,'v3');workspace(work)
    for member in members:
        cargo = member / 'Cargo.toml'
        cargo.write_text(cargo.read_text().replace('[package.metadata.txplane.contract_manifest]', '[package.metadata.txplane.contract_manifest]\nevent_types=[1,2,3]', 1))
    guest=work/'guest.rs';text=guest.read_text();needle='    let result=if ROLE==0 {'
    require(text.count(needle)==1,'event workload insertion point changed')
    text=text.replace(needle,'''    if ROLE==0 && (op==300 || op==301) {
        call::emit_event(1,&[],b"first").unwrap_or_else(|_|stop(905));
        call::emit_event(if op==301 {3}else{2},&[],b"second").unwrap_or_else(|_|stop(905));
        call::return_value(&7u32.to_le_bytes());
    }
'''+needle);guest.write_text(text)
    cmd(['cargo','generate-lockfile','--offline'],work)
    for member in members:
        cmd(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={member.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],member)
    bind(members,False)
    def pack(name):cmd(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[v for m in members for v in ('--module',m)],'-o',out/name])
    pack('events.bpa')
    abi_path=members[0]/'out/package.abi';abi=json.loads(abi_path.read_text())
    for row in abi[0]['metadata']:
        if bytes(row['key'])==b'txplane.contract-manifest.v1':
            envelope=json.loads(bytes(row['value']))
            for entry in envelope['manifest']['entries']:
                entry['security_bindings']=[dict(binding_id=0,module_id=97,hook_mask=4,config=[])]
            row['value']=list(json.dumps(envelope,separators=(',',':')).encode())
    abi_path.write_text(json.dumps(abi));pack('events-entry-effect.bpa')
    template=ROOT/'contract-examples/txplane_t9_serial_callback'
    for name,mid,mask,version,source in [('request',96,2,4,REQUEST_GUARD),('effect',97,4,4,EFFECT_GUARD),('activation-control',91,1,3,ALLOW_GUARD)]:
        work=out/('guard-'+name);work.mkdir();shutil.copytree(template/'.cargo',work/'.cargo');shutil.copyfile(template/'rust-toolchain.toml',work/'rust-toolchain.toml')
        (work/'guard.rs').write_text(source)
        (work/'Cargo.toml').write_text(f'''[package]
name="g3-event-{name}"
version="0.1.0"
edition="2021"
[workspace]
[lib]
path="guard.rs"
crate-type=["cdylib"]
[dependencies]
txplane-security-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-security-sdk"}}
txplane_abi={{path="{ROOT}/common/txplane_abi",default-features=false,features=["stable-v1"]}}
[profile.release]
panic="abort"
opt-level=3
lto=true
codegen-units=1
''')
        platform=target(work,ROOT/'contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json')
        linker=guard_linker(ROOT,work,version==4)
        (work/'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T'+str(linker)+'");println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");}')
        cmd(['cargo','generate-lockfile','--offline'],work)
        cmd(['cargo','build','--release','--offline','--locked','--target',platform,'--target-dir',cache/'guards'],work)
        cmd(['cargo','run','--offline','--locked','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','--target-dir',cache/'pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack','--input',cache/('guards/riscv32im-unknown-linux-musl/release/libg3_event_'+name.replace('-','_')+'.so'),'--output',out/(name+'.txar'),'--module-id',str(mid),'--hook-mask',str(mask),'--stack-budget','1024','--error-code','77','--abi-version',str(version)],ROOT/'sdk-and-tools')
    record(out);require(source_identity(ROOT)==frozen,'source changed during event fixture build')
    fixture_sources={str(p.relative_to(out)):sha(p) for pattern in ('workspace-events/guest.rs','guard-*/guard.rs','guard-*/Cargo.toml','guard-*/Cargo.lock','guard-*/.platform/*.json') for p in out.glob(pattern)}
    write(out/'resolved.json',dict(schema='txplane.e07.g3-event-fixture.v1',base=item(base/'resolved.json'),source=frozen,fixture_sources=fixture_sources,compiled_probe=probe,request_profile='quick',profile_authority=item(out/'kernel.elf'),files={p.name:sha(p) for p in out.iterdir() if p.is_file()},formal_timing_eligible=False))
    return out


def request(build,case):
    build=Path(build).resolve();manifest=json.loads((build/'resolved.json').read_text());probe=manifest['compiled_probe']
    require(case in CASES+COUNTERFACTUALS,'unknown event fixture case')
    counter=case in COUNTERFACTUALS
    if counter:
        from e07_security import request as nr_request
        base=Path(manifest['base']['path']).parent
        req=nr_request(base,'kernel-unbound',1)
        req['artifacts']=dict(kernel=item(build/'builtin.elf'),symbols=item(build/'builtin-symbols.txt'),guest_bpa=item(build/('nr-unbound.bpa' if case=='builtin-unactivated' else 'nr-bound.bpa')),security_modules=[],security_builtins=[])
        if case=='v3-module-always-allow':req['artifacts']['security_modules']=[dict(artifact_id=59091,input=item(build/'activation-control.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])]
        steps=[dict(role='activation-counterfactual',module='e07_a',function='run',payload_hex=(100).to_bytes(4,'little').hex(),objects=[],limit=100000000,transaction_id=1000)]
    else:
        modules=[]
        if case!='unbound':modules=[dict(artifact_id=59096 if case=='request' else 59097,input=item(build/('request.txar' if case=='request' else 'effect.txar')),error_codes=[77],kcall_ids=[4] if case=='request' else [],system_hooks=[3] if case=='system-effect' else [])]
        req=dict(schema='txplane.control-sequence.request.v1',seed=0,profile=manifest['request_profile'],contract_id='g3-v4-event-boundaries',contract_sha256=sha(build/'workspace-events/guest.rs'),genesis=dict(objects=[dict(id=101,version=1,owner=42,type_id=61447,data_hex='00')],gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),artifacts=dict(kernel=item(build/'kernel.elf'),symbols=item(build/'kernel-symbols.txt'),guest_bpa=item(build/('events-entry-effect.bpa' if case=='entry-effect' else 'events.bpa')),security_modules=modules,security_builtins=[]))
        steps=[dict(role=role,module='e07_a',function='run',payload_hex=op.to_bytes(4,'little').hex(),objects=[],limit=100000000,transaction_id=1000+i) for i,(role,op) in enumerate([('allow',300),('deny',301),('recovery',300)])]
    req.update(run_id='g3-event-'+case,plan_sha256=sha(Path(__file__)),vectors=[dict(id=case,family='g3-v4-event-boundaries',case_ids=['E07-G03-V4-EVENTS'],path_targets=[],probe=probe,trace_scope='full',setup='history',recipe=dict(steps=steps))])
    return req


def verify_trace(execution,case,negative):
    records=[json.loads(t.split(';',1)[1]) for t in execution['receipt']['trace'] if t.startswith('txplane-workload-observation-v1;')]
    require(len(records)==1,'missing unique trace evidence')
    invocation=records[0]['security_invocations'];require(invocation['schema']=='txplane.security-invocations.v2' and invocation['error'] is None,'wrong/error invocation capture')
    calls=invocation['calls'];expected=0 if case in ('unbound','builtin-unactivated') else 3 if case=='v3-module-always-allow' else 2 if case=='request' else 1
    require(len(calls)==expected,'wrong real rule invocation count')
    for i,call in enumerate(calls):
        require(call['abi_status']==0,'rule ABI failed')
        output=bytes.fromhex(call['output_hex']);require(len(output)==8,'missing actual rule decision')
        deny=negative and i==len(calls)-1
        require(struct.unpack('<2I',output)==((2,77) if deny else (1,0)),'wrong optional rule decision')
        if case=='v3-module-always-allow':
            require(call['module_id']==91 and call['borrowed'] is None and isinstance(call['input_hex'],str),'V3 diagnostic module was replaced');continue
        event=2 if case=='request' else 3;mid=96 if event==2 else 97
        require(call['module_id']==mid and call['input_hex'] is None,'wrong V4 module')
        b=call['borrowed'];require(b and b['invocation_abi']==4,'not real V4 dispatch')
        descriptor=bytes.fromhex(b['descriptor_hex']);require(len(descriptor)==48,'bad borrowed descriptor')
        h=struct.unpack('<12I',descriptor);require(h[:3]==(4,48,event),'wrong borrowed event kind')
    evidence=bytes.fromhex(records[0]['security_evidence_hex']);require(len(evidence)==80,'missing SEV1')
    words=struct.unpack('<20I',evidence);require(words[:3]==(int.from_bytes(b'SEV1','little'),1,80),'bad SEV1 version')
    if case=='request':
        require(words[12]==2 and words[15]==4,'wrong actual hooked requests')
        require(bool(words[3]&8)==negative and words[14]==int(negative),'wrong KCALL decision evidence')
        if negative:require(words[7]>words[8],'request rejection did not precede handler')
    if case in ('system-effect','entry-effect'):
        require(words[13]==1 and bool(words[3]&32)==negative,'wrong effect hook evidence')
    return dict(invocations=len(calls),event_kind=2 if case=='request' else 3 if case in ('system-effect','entry-effect') else None)


def verify_executions(executions,case,probe):
    counter=case in COUNTERFACTUALS;require(len(executions)==(1 if counter else 3),'incomplete event sequence')
    results=[];previous=None
    for i,raw in enumerate(executions):
        require('execution' in raw,'submission failed before Kernel')
        e=raw['execution'];r=e['receipt'];negative=not counter and i==1 and case!='unbound'
        require(r['transaction']==1000+i,'wrong transaction identity')
        require(e['before']['objects']==e['after']['objects'],'unexpected object mutation')
        if previous is not None:require(e['before']==previous,'same Factory history discontinuity')
        previous=e['after']
        if negative:
            code=0xffffffff if case=='request' else 77
            require(r['status']=='Rejected(InvalidEffect)' and r['failure'] and r['failure']['code']==code,'wrong optional rejection layer/code')
            no_business_commit(e);require(returned(e) is None,'rejection retained return');require(not r['events'],'rejected events committed')
        else:
            require(r['status']=='Committed' and returned(e)==[7,0,0,0],'wrong allow/recovery result')
            events=[] if counter else [dict(contract=0,frame=0,payload=list(b'first'),topics=[],type=1),dict(contract=0,frame=0,payload=list(b'second'),topics=[],type=3 if i==1 else 2)]
            require(r['events']==events,'wrong committed event bytes/order')
        require(not any(r[k] for k in ('changed','created','deleted')),'unexpected object effects')
        require(r['gas']>0 and r['fee']['amount']==r['gas'],'fee bypass')
        require(e['after']['gas']['balance']==e['before']['gas']['balance']-r['gas'] and e['after']['gas']['version']==e['before']['gas']['version']+1,'fee state mismatch')
        if probe=='off':
            require(all(not v for v in e['observations'].values()),'off emitted diagnostics')
            require(not any(t.startswith(('txplane-workload-observation-v1;','TXPLANE_KERNEL_SECURITY_EVIDENCE')) for t in r['trace']),'off emitted diagnostic receipt')
            trace=None
        else:trace=verify_trace(e,case,negative)
        results.append(dict(role=raw['role'],status=r['status'],gas=r['gas'],events=len(r['events']),trace=trace))
    return dict(status='PASS',case=case,probe=probe,executions=results,counterfactual=counter,formal_timing_eligible=False,scope='activation-only diagnostic; not security-equivalent' if counter else 'real event policy, optional refusal, rollback and same Factory recovery')


def run(build,out):
    build=Path(build).resolve();out=Path(out).resolve();manifest=json.loads((build/'resolved.json').read_text())
    require(manifest['schema']=='txplane.e07.g3-event-fixture.v1','wrong fixture schema')
    require(sha(manifest['base']['path'])==manifest['base']['sha256'],'base identity changed')
    for name,digest in manifest['files'].items():require(sha(build/name)==digest,'fixture changed '+name)
    for name,digest in manifest['fixture_sources'].items():require(sha(build/name)==digest,'fixture source changed '+name)
    probe=manifest['compiled_probe'];validate_native_driver(build/'plain-driver',probe,[])
    out.mkdir(parents=True,exist_ok=False);shutil.copyfile(__file__,out/'oracle-snapshot.py');results=[]
    for case in CASES+COUNTERFACTUALS:
        d=out/case;d.mkdir();req=request(build,case);write(d/'request.json',req)
        command([build/'plain-driver','--control-sequence',d/'request.json',d/'raw.jsonl'],ROOT,d,timeout=1800)
        rows,actual=transcript(d/'raw.jsonl',d/'request.json');require(actual==req,'request changed')
        require(rows[0]['capabilities']['compiled_g3_probe']==probe and rows[0]['capabilities']['compiled_host_rules']==[],'wrong copied driver capabilities')
        require(len(rows)==3,'wrong vector count')
        result=verify_executions(rows[1]['executions'],case,probe);result['raw']=item(d/'raw.jsonl');write(d/'verification.json',result);results.append(result)
    result=dict(status='PASS',build=item(build/'resolved.json'),source=manifest['source'],compiled_probe=probe,cases=results,formal_timing_eligible=False)
    write(out/'verification.json',result);return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','run'));p.add_argument('--base',type=Path);p.add_argument('--build',type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
    if a.action=='prepare':
        if not a.base:p.error('--base required')
        print(prepare(a.base,a.output))
    else:
        if not a.build:p.error('--build required')
        print(json.dumps(run(a.build,a.output)))
