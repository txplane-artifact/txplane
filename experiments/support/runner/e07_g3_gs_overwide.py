"""G3-D optional GrantShape overwide-config check and unwired counterfactual.

Root receives RW configuration grants legitimately; child requests RW too. The
mandatory authority permits this subset, but GS requires config RO. Both root
and child use real objects; B updates its defined state before the optional decision.
"""
import argparse,copy,hashlib,json,shutil,re,struct
try:
    import tomllib
except ImportError:
    import tomli as tomllib
from pathlib import Path
from e05_comp import command,write
from e07_security import ROOT,sha
from e07_g3_context_faults import item
from e07_security_oracle import transcript
from real_evidence import require,returned
from opt009_grant_shape import make_request
from opt009_grant_shape_oracle import expected_transition,verify_trace_evidence

def variant_features(text, tag):
    require(tag in ('bound','static','unwired','forged'),'unknown GS variant')
    parsed=tomllib.loads(text);features=parsed.get('features',{});defaults=features.get('default')
    require(isinstance(defaults,list) and all(isinstance(x,str) for x in defaults),'missing default feature array')
    require(len(defaults)==len(set(defaults)) and defaults.count('static-rule')==1,'expected exactly one original static-rule')
    expected=[x for x in defaults if x!='static-rule'] if tag=='bound' else defaults
    section=re.search(r'(?m)^\[features\][^\n]*\n(?P<body>[\s\S]*?)(?=^\[|\Z)',text)
    require(section is not None,'missing unique features section')
    body=section.group('body')
    replacement,count=re.subn(r'(?m)^default\s*=\s*\[[^\]\n]*\]([^\n]*)$',lambda m:'default='+json.dumps(expected,separators=(',',':'))+m[1],body)
    require(count==1,'ambiguous/multiline feature defaults; refuse imprecise rewrite')
    result=text[:section.start('body')]+replacement+text[section.end('body'):]
    after=tomllib.loads(result);wanted=copy.deepcopy(parsed);wanted['features']['default']=expected
    require(after==wanted,'feature rewrite changed unrelated metadata')
    require(('e07-stage-trace' in expected)==('e07-stage-trace' in defaults),'probe feature changed')
    require(('static-rule' in expected)==(tag!='bound'),'wrong actual static wiring')
    return result


def variant_source(text,tag):
    require(tag in ('bound','static','unwired','forged'),'unknown GS variant')
    def replace(old,new):
        nonlocal text
        require(text.count(old)==1,'missing/ambiguous GS variant source anchor: '+old)
        text=text.replace(old,new)
    replace('fault>3','fault>4')
    # batch_4 has deliberately widened policy metadata. Use the unchanged
    # batch_2 entry for the first B write; narrowing its requested rights alone
    # would not undo batch_4's overwide layout-access/lifetime shape.
    # The forged query keeps legitimate RO configuration grants throughout.
    widen = '' if tag=='forged' else '''
            for i in k/2..k {
                child[i*24..(i+1)*24].copy_from_slice(&call::ObjectValueSlotV1::request(views[i].word0,3).to_le_bytes());
            }
'''
    replacement = '''if fault == 4 {
            if k != 4 {fail()}
            let mut preupdate=[0u8;52];
            preupdate[..24].copy_from_slice(&child[..24]);
            preupdate[24..48].copy_from_slice(&child[(k/2)*24..(k/2+1)*24]);
            preupdate[48..].copy_from_slice(&op.to_le_bytes());
            if call::invoke(import_for(3),&preupdate,&mut result).unwrap_or_else(|_|fail()) != 4 {fail()}
''' + widen + '''
            child[k*24..k*24+4].copy_from_slice(&control.to_le_bytes());
        } else if fault != 0 {'''
    replace('if fault != 0 {',replacement)
    if tag=='forged':
        replace('fn guard() {','fn guard(forged:bool) {')
        replace('let mut status=0u32;','let mut status=if forged {1u32}else{0u32};')
        replace('if ROLE==1 {guard();}','if ROLE==1 {let control=unsafe {core::ptr::read_unaligned((ptr+len-4) as *const u32)}; guard(control>>16==4);}')
    if tag=='unwired':replace('if ROLE==1 {guard();}','if ROLE==1 { /* deliberate unwired counterfactual */ }')
    return text


def build_variant(build,out,tag,compiler_cache=None):
    work=out/'workspace';shutil.copytree(build/'workspace',work,ignore=shutil.ignore_patterns('out','target*'))
    p=work/'guest.rs';p.write_text(variant_source(p.read_text(),tag))
    members=[work/'modules'/n for n in ('e07_a','e07_b1')]
    cache=Path(compiler_cache).resolve() if compiler_cache else out.parent/'compiler-cache';meta=json.loads((build/'toolchains.json').read_text())['toolchains']['metadata']
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    from e07_g3_build_profile import ENV
    env.update(ENV)
    for m in members:
        manifest=m/'Cargo.toml';s=manifest.read_text()
        if tag!='forged':
            import re
            active=False; sections=[]
            for section in re.split(r'(?=\n\[\[)',s):
                header=section.splitlines()[1] if section.startswith('\n[[') else ''
                if header.endswith('.entries]]'):active='name="batch_4"' in section
                elif header.endswith('.call_imports]]'):active='target_entry_id=2\n' in section
                if active:section=section.replace('policy_id=1\n','policy_id=2\n')
                sections.append(section)
            s=''.join(sections)
        s=variant_features(s,tag)
        manifest.write_text(s)
        command(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],m,out,env,timeout=1800)
        if tag=='bound' and m.name=='e07_b1':
            p=m/'out/package.abi';abi=json.loads(p.read_text())
            for row in abi[0]['metadata']:
                if bytes(row['key'])==b'txplane.contract-manifest.v1':
                    e=json.loads(bytes(row['value']))
                    for entry in e['manifest']['entries']:entry['security_bindings']=[dict(binding_id=0,module_id=93,hook_mask=1,config=[])]
                    row['value']=list(json.dumps(e,separators=(',',':')).encode())
            p.write_text(json.dumps(abi))
    command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/'guest.bpa'],ROOT,out,env,timeout=1800)

def packaged_members(path):
    """Read the exact v1 format emitted by this recipe; reject other recipes.

    Check payload hashes and bounds before comparing embedded ABI/ELF bytes to
    the actual successful make outputs. An ELF substring alone is insufficient.
    """
    data=Path(path).read_bytes()
    require(len(data)>=40,'truncated scope BPA')
    magic,version,header,deps,types,count,dep,typ,directory,start=struct.unpack_from('<4s9I',data)
    require((magic,version,header,count,dep)==(b'BPA\0',1,40,2,40)
            and dep+32*deps==typ and typ<=directory<=start<=len(data),'wrong scope BPA recipe/header')
    cursor=directory;entries=[]
    for expected in range(count):
        require(cursor+8<=start,'truncated scope BPA directory')
        unit,length=struct.unpack_from('<II',data,cursor);cursor+=8
        require(unit==expected and 0<length<=64 and cursor+length+40<=start,'invalid scope BPA member')
        name=data[cursor:cursor+length].decode('ascii');cursor+=length
        offset,size=struct.unpack_from('<II',data,cursor);digest=data[cursor+8:cursor+40];cursor+=40
        entries.append((name,unit,offset,size,digest))
    require(cursor==start and [e[0] for e in entries]==['e07_a','e07_b1'],'wrong scope BPA members')
    result={};end=start
    for name,unit,offset,size,digest in entries:
        require(offset==end and size>=20 and offset+size<=len(data),'overlapping/truncated scope BPA member')
        payload=data[offset:offset+size];end=offset+size
        index,abi_encoding,layout_encoding,flags,abi_len,layout_len,elf_len=struct.unpack_from('<IBBHIII',payload)
        require((index,abi_encoding,layout_encoding,flags)==(unit,1,1,0)
                and 20+abi_len+layout_len+elf_len==size,'wrong scope BPA payload recipe')
        # BPA content identity excludes the unit index and flags. Validate
        # those fields above, then hash encodings, lengths and exact body.
        content=bytes((abi_encoding,layout_encoding))+struct.pack('<III',abi_len,layout_len,elf_len)+payload[20:]
        require(hashlib.sha256(content).digest()==digest,'scope BPA member content hash differs')
        abi=json.loads(payload[20:20+abi_len]);elf=payload[20+abi_len+layout_len:]
        require(elf.startswith(b'\x7fELF'),'scope BPA member is not an ELF')
        result[name]=dict(abi=abi,elf=elf)
    require(end==len(data),'unaccounted scope BPA bytes')
    return result


def verify_forged_build(directory,base_build,*,original_directory=None):
    """Replay the exact forged recipe and bind it to packaged machine code."""
    from e07_g3_build_profile import ENV
    from e07_g3_execution import absolute_locator
    directory,base_build=Path(directory).resolve(),Path(base_build).resolve()
    recorded_directory=Path(absolute_locator(str(original_directory or directory)))
    work=directory/'workspace';base=base_build/'workspace'
    manifest=json.loads((base_build/'resolved.json').read_text())
    inputs_path=base_build/'workspace-inputs.json'
    require(manifest['files'].get('workspace-inputs.json')==sha(inputs_path),
            'GS baseline has no sealed workspace construction inputs')
    inputs=json.loads(inputs_path.read_text())
    files=[]
    for original in sorted(base.rglob('*')):
        relative=original.relative_to(base)
        if not original.is_file() or any(p=='out' or p.startswith('target') for p in relative.parts):continue
        actual=work/relative
        require(not original.is_symlink() and not actual.is_symlink(),'symlink in forged build inputs')
        require(inputs.get(str(relative))==sha(original),'GS baseline workspace input changed')
        expected=original.read_bytes()
        if relative==Path('guest.rs'):expected=variant_source(expected.decode(),'forged').encode()
        elif relative in (Path('modules/e07_a/Cargo.toml'),Path('modules/e07_b1/Cargo.toml')):
            expected=variant_features(expected.decode(),'forged').encode()
        require(actual.read_bytes()==expected,'forged workspace differs from frozen baseline recipe: '+str(relative))
        files.append(str(relative))
    require(set(files)==set(inputs),'GS baseline workspace input inventory differs')
    actual_files={str(p.relative_to(work)) for p in work.rglob('*') if p.is_file()
        and not any(part=='out' or part.startswith('target') for part in p.relative_to(work).parts)}
    require(actual_files==set(files),'forged workspace adds unregistered compilation inputs')
    require('guest.rs' in files and 'modules/e07_b1/Cargo.toml' in files,'missing frozen forged source')
    commands=json.loads((directory/'commands.json').read_text())
    require(len(commands)==3 and all(c.get('exit_code')==0 and c.get('outcome')=='finished' for c in commands),
            'forged build lacks successful make/make/pack commands')
    first=commands[0]['argv'];require(len(first)==9 and first[6].startswith('CARGO_TARGET_DIR='),'wrong forged make recipe')
    cache=Path(first[6].split('=',1)[1]).parent
    source_root=Path(commands[-1]['cwd']);members=[work/'modules'/name for name in ('e07_a','e07_b1')]
    recorded_members=[recorded_directory/'workspace/modules'/member.name for member in members]
    meta=json.loads((base_build/'toolchains.json').read_text())['toolchains']['metadata']
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',
        RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],
        GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    logs=set()
    for command,member in zip(commands[:2],recorded_members):
        require(command['argv']==['make','-f',str(source_root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk'),
            'PROJECT_NAME='+member.name,'SDK_ROOT='+str(source_root/'sdk-and-tools'),'MAKEFILE_DIR='+str(member)+'/',
            'CARGO_TARGET_DIR='+str(cache/'guest'),'CARGO_FLAGS=--offline --locked','artifacts']
            and command['cwd']==str(member),'forged actual compiler recipe differs')
    require(commands[-1]['argv']==['sh',str(source_root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'),'pack',
        *[x for member in recorded_members for x in ('--module',str(member))],'-o',str(recorded_directory/'guest.bpa')],
        'forged BPA was not packed from the actual two compiled members')
    for command in commands:
        require(command['environment']==env,'forged compiler settings differ from baseline')
        log=command['log']
        require(isinstance(log,str) and re.fullmatch(r'command-[0-9]{3,}\.log',log)
                and log not in logs and (directory/log).is_file() and not (directory/log).is_symlink(),
                'missing/duplicate forged construction log')
        logs.add(log)
    require({p.name for p in directory.glob('command-*.log')}==logs,'unrecorded forged construction attempt')
    packaged=packaged_members(directory/'guest.bpa');proof={}
    for member in members:
        actual=packaged[member.name];elf=member/'out'/ (member.name+'.so')
        require(actual['elf']==elf.read_bytes(),'executed forged BPA contains another member ELF')
        require(actual['abi']==json.loads((member/'out/package.abi').read_text()),'executed forged BPA contains another member ABI')
        proof[member.name]=sha(elf)
    return dict(status='PASS',guest_sha256=sha(directory/'guest.bpa'),source_sha256=sha(work/'guest.rs'),members=proof)


def query_registers(execution,placement,phase,*,defined_writer=False):
    """Bind each actual KCALL; the pre-update query must remain ordinary."""
    obs=execution['observations'];transaction=execution['receipt']['transaction']
    events=[v for v in obs['vm'] if v['kind']=='EcallEnter' and v.get('call')==0x708]
    traps=[t for m in obs['meters'] for t in m['traps'] if t['gpr'][17]==0x708]
    expected=(2 if defined_writer and phase==0 else 1) if placement in ('contract-static','forged') else 0
    require(len(events)==len(traps)==expected,'wrong actual GS query count')
    if not expected:return dict(queries=0)
    require([v['sequence'] for v in events]==sorted({v['sequence'] for v in events}),
            'GS query sequence duplicate or out of order')
    rows=[]
    for index,(event,trap) in enumerate(zip(events,traps)):
        gpr=trap['gpr']
        require(event['mode']=='User' and event['transaction']==transaction
                and trap['cause']==1 and trap['pc']==event['pc'],
                'GS query does not match its actual USER architectural trap')
        a0=1 if placement=='forged' and phase==0 and index==expected-1 else 0
        require(len(gpr)==32 and gpr[10:12]==[a0,0],
                'GS query A0/A1 does not prove the registered forged/normal request')
        require(type(gpr[12]) is int and 0<gpr[12]<=0xffffffff-2320 and gpr[13]==2320,
                'GS query uses another output buffer contract')
        rows.append(dict(pc=trap['pc'],sequence=event['sequence'],a0=gpr[10],a1=gpr[11],
                    output_address=gpr[12],output_capacity=gpr[13]))
    return dict(queries=expected,**rows[0]) if expected==1 else dict(queries=expected,requests=rows)


def verify(directory,placement):
    rows,req=transcript(directory/'raw.jsonl',directory/'request.json');require(len(rows)==3,'wrong vector count');executions=rows[1]['executions'];require(len(executions)==2,'missing recovery');before=None;reports=[]
    from opt009_grant_shape_oracle import object_types
    types=object_types(rows[0]['seed_deployment'],req['vectors'][0])
    require(req['vectors'][0]['family']=='e07-g03-grant-shape-defined-writer','scope requires current defining-domain protocol')
    for i,raw in enumerate(executions):
        e=raw['execution'];r=e['receipt'];deny=i==0 and placement!='unwired';require(before is None or e['before']==before,'same-Factory discontinuity');before=e['after']
        if deny:
            require(r['status'].startswith('Rejected(') and r.get('failure') and r['failure']['code']==77,'not optional GS denial')
            require(e['after']['objects']==e['before']['objects'] and not any(r[k] for k in ('changed','created','deleted','events')),'write/effects escaped rollback')
            evidence=verify_trace_evidence(e,'contract-static' if placement=='forged' else placement,4,2,True,defined_writer=True,call_widths=(2,4))
        else:
            model=copy.deepcopy(e['before']['objects'])
            if i==0:
                expected,checksum,changed=unwired_transition(model,types)
            else:
                expected,checksum,changed=expected_transition(model,2,1,
                    state_type=types[61447],config_type=types[61448])
            require(r['status']=='Committed','valid or unwired result did not commit')
            require({o['id']:o['value'] for o in e['after']['objects']}==expected,'wrong object state/version/type/owner')
            require(returned(e)==list(checksum.to_bytes(4,'little')) and r['changed']==changed,'wrong return/effects')
            evidence=verify_trace_evidence(e,'contract-static' if placement=='forged' else placement,
                4 if i==0 else 2,2 if i==0 else 1,False,defined_writer=True,
                call_widths=(2,4) if i==0 else (2,))
        require(not r['created'] and not r['deleted'] and not r['events'],'unexpected effects')
        require(r['gas']>0 and r['fee']['amount']==r['gas'] and e['before']['gas']['balance']-e['after']['gas']['balance']==r['gas'],'fee mismatch')
        require(r['cross_domain_calls']==(2 if i==0 else 1),'wrong actual scope pre-update and target CALL population')
        evidence['query_registers']=query_registers(e,placement,i,defined_writer=True)
        reports.append(dict(status='DENY-77' if deny else 'COMMIT',evidence=evidence))
    return dict(status='PASS',placement=placement,transactions=reports,raw_sha256=sha(directory/'raw.jsonl'),formal_timing_eligible=False)


def unwired_transition(before,types):
    """One batch_2 update followed by batch_4; one transaction version bump."""
    values={o['id']:o['value'] for o in before}
    after=copy.deepcopy(values);checksum=0
    for object_id,config_id,updates in ((101,201,2),(102,202,1)):
        state,config=values[object_id],values[config_id]
        require(state['type']==types[61447] and config['type']==types[61448],
                'scope object type differs from deployment')
        step=int.from_bytes(bytes(config['bytes']),'little')
        value=(int.from_bytes(bytes(state['bytes']),'little')+updates*step)&0xffffffff
        after[object_id].update(bytes=list(value.to_bytes(4,'little')),version=state['version']+1)
        checksum=(checksum+value+step)&0xffffffff
    return after,checksum,[101,102]

def run(build,out,*,cpu=None,compiler_cache=None):
    build=Path(build).resolve();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    from build_storage import source_identity
    initial_source=source_identity(ROOT)
    for tag in ('bound','static','unwired','forged'):
        d=out/tag;d.mkdir();build_variant(build,d,tag,compiler_cache)
    reports=[]
    for place,tag in (('kernel-module','module'),('kernel-builtin','builtin'),('host-reference','host'),('contract-static','static'),('unwired','static'),('forged','static')):
        d=out/('run-'+place);d.mkdir();req=make_request(build,[(4,1)],False);steps=req['vectors'][0]['recipe']['steps'];steps[0]['payload_hex']=(0x40001).to_bytes(4,'little').hex()
        if place!='forged':
            for ref in steps[0]['objects']:ref['access']='write'
        recovery=copy.deepcopy(steps[0]);recovery.update(role='recovery',transaction_id=1001,payload_hex='01000000',function='batch_2',objects=[dict(id=101,access='write'),dict(id=201,access='read')]);steps.append(recovery)
        guesttag=place if place in ('unwired','forged') else 'static' if tag=='static' else 'bound'
        req['artifacts']=dict(kernel=item(build/(tag+'.elf')),symbols=item(build/(tag+'-symbols.txt')),guest_bpa=item(out/guesttag/'guest.bpa'),security_modules=[dict(artifact_id=59023,input=item(build/'grant_shape.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])])
        from e07_g3_providers import is_v4,provider_artifacts
        if is_v4(json.loads((build/'resolved.json').read_text())):
            req['artifacts'].update(provider_artifacts(build,'contract-static' if place in ('unwired','forged') else place,'GrantShapeGuard'))
        req['run_id']='gs-overwide-'+place;write(d/'request.json',req)
        pin=['taskset','-c',str(cpu)] if cpu is not None else []
        command(['env','-u','TXPLANE_CACHE_ROOT',*pin,build/('host-driver' if tag=='host' else 'plain-driver'),'--control-sequence',d/'request.json',d/'raw.jsonl'],ROOT,d,timeout=1800)
        report=verify(d,place);write(d/'verification.json',report);reports.append(report)
    require(source_identity(ROOT)==initial_source,'source changed during scope construction/execution')
    write(out/'verification.json',dict(status='PASS',cases=reports,scope='RW config is mandatory-authorized but optional-rule forbidden; unwired is deliberate counterfactual'))
    return reports

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',required=True);p.add_argument('--output',required=True);a=p.parse_args();run(a.build,a.output)
