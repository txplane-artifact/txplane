"""Compile separate untrusted-query and unwired static G3 contract artifacts.

These are explicitly counterfactual fixtures, never normal static performance.
No runtime experiment toggle is added to production contracts or Kernel.
"""
import argparse,copy,json,shutil
from pathlib import Path
from e05_comp import command,write
from e07_security import ROOT,sha
from e07_g3_context_faults import item,verify as verify_fault
from e07_security_oracle import transcript
from real_evidence import require

def build_variant(build,out,variant):
    work=out/'workspace';shutil.copytree(build/'workspace-static',work,ignore=shutil.ignore_patterns('out','target*'))
    p=work/'guest.rs';s=p.read_text()
    if variant=='forged-query':
        s=s.replace('fn guard() {','fn guard(forged:bool) {').replace('let mut status=0u32;','let mut status=if forged {1u32}else{0u32};')
        s=s.replace('if ROLE==1 {guard();}', 'if ROLE==1 {\n        let index=unsafe {core::ptr::read_unaligned((ptr+len-PAYLOAD_BYTES as u32-4) as *const u32)};\n        guard(index==1);\n    }')
    elif variant=='unwired-counterfactual':
        s=s.replace('if ROLE==1 {guard();}','if ROLE==1 { /* Deliberately unwired B; counterfactual only. */ }')
    else:raise ValueError('unknown counterfactual')
    p.write_text(s)
    cache=out.parent/'compiler-cache';meta=json.loads((build/'toolchains.json').read_text())['toolchains']['metadata']
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    members=[work/'modules'/n for n in ('e07_a','e07_b1')]
    for m in members:
        command(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],m,out,env,timeout=1800)
    command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/'guest.bpa'],ROOT,out,env,timeout=1800)

def run(build,out):
    from e07_g3_synthetic import make_request
    from e07_g3_synthetic_oracle import verify_execution,decode_root
    build=Path(build).resolve();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False);reports=[]
    for variant in ('forged-query','unwired-counterfactual'):
        d=out/variant;d.mkdir();build_variant(build,d,variant)
        req,_=make_request(build,'contract-static',n=2,probe='trace',negative=variant=='unwired-counterfactual')
        if variant=='forged-query':
            recovery,_=make_request(build,'contract-static',n=1,probe='trace');step=recovery['vectors'][0]['recipe']['steps'][0];step.update(role='recovery',transaction_id=1001);req['vectors'][0]['recipe']['steps'].append(step)
        req['artifacts']['guest_bpa']=item(d/'guest.bpa');req['run_id']='g3-synthetic-'+variant
        write(d/'request.json',req);write(d/'identity.json',dict(base_manifest=item(build/'resolved.json'),variant=variant,guest_source=item(d/'workspace/guest.rs'),guest_bpa=item(d/'guest.bpa'),formal_timing_eligible=False))
        command([build/'plain-trace-driver','--control-sequence',d/'request.json',d/'raw.jsonl'],ROOT,d,timeout=1800)
        if variant=='forged-query':report=verify_fault(d,'synthetic')
        else:
            rows,request=transcript(d/'raw.jsonl',d/'request.json');records=rows[1]['executions'];steps=request['vectors'][0]['recipe']['steps']
            require(len(records)==2,'counterfactual missing recovery')
            require(not all(c['allow'] for c in decode_root(steps[0]['payload_hex'])['calls']),'counterfactual contains no violation')
            before=records[0]['execution']['before']['objects']
            for raw,step in zip(records,steps):
                # Recompute corrected tokens only in the independent outcome model.
                # The real submitted request retains its invalid final token.
                model=copy.deepcopy(step);data=bytearray.fromhex(step['payload_hex'])
                for i,call in enumerate(decode_root(step['payload_hex'])['calls']):data[16+i*4:20+i*4]=call['token'].to_bytes(4,'little')
                model['payload_hex']=data.hex();e=raw['execution'];verify_execution(e,model,before,101);before=e['after']['objects']
                require(not any(v['kind']=='EcallEnter' and v.get('call')==0x709 for v in e['observations']['vm']),'unwired contract secretly queried rule')
            report=dict(status='PASS',counterfactual='deliberately unwired B accepts invalid token; not an attack bypassing normally wired static code',transactions=2,formal_timing_eligible=False,raw_sha256=sha(d/'raw.jsonl'))
        write(d/'verification.json',report);reports.append(dict(variant=variant,**report))
    write(out/'verification.json',dict(status='PASS',cases=reports,formal_timing_eligible=False))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',required=True);p.add_argument('--output',required=True);a=p.parse_args();run(a.build,a.output)
