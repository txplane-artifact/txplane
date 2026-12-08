"""Actual V4 VM oracle mutants. No source-tree edits or formal timing.

Prerequisite: newly prepared V4 Synthetic S=1024 build, probe off.
A driver/build failure is NOT DETECTED. Only a completed sealed transcript whose
independent business oracle rejects the deliberate mutant counts as detection.
"""
import argparse,copy,json,shutil,sys
from pathlib import Path
from e05_comp import command,write
from e07_security import ROOT,sha
from e07_g3_synthetic import make_request,bind_child
from e07_g3_synthetic_oracle import verify
from e07_security_oracle import transcript
from e07_g3_providers import is_v4
from e07_g3_build_profile import ENV
from build_storage import source_identity


def run(build,out):
    build=Path(build).resolve();out=Path(out).resolve()
    manifest=json.loads((build/'resolved.json').read_text())
    if not is_v4(manifest) or manifest['s']!=1024:raise ValueError('new V4 S1024 build required')
    for name,digest in manifest['files'].items():
        if sha(build/name)!=digest:raise ValueError('build artifact changed')
    from source_applicability import live_build
    frozen,applicability=live_build(build,ROOT,'e07-g3-build',manifest['source'])
    out.mkdir(parents=True,exist_ok=False)
    write(out/'base-applicability.json',applicability)
    meta=json.loads((build/'toolchains.json').read_text())['toolchains']['metadata']
    cache=out/'cache'
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    def item(path):return dict(path=str(path),sha256=sha(path))
    records=[]
    for mutant in ('omit-last-byte','omit-last-round','constant-allow','omit-last-call'):
        d=out/mutant;d.mkdir();req,_=make_request(build,'kernel-module',r=64,n=8,probe='off',negative=mutant=='constant-allow')
        if mutant!='omit-last-call':
            work=d/'guard-workspace';shutil.copytree(build/'guard-workspace',work,ignore=shutil.ignore_patterns('target'))
            guard=(ROOT/'experiments/workloads/w-synthetic-guard-v1/guard_v4.rs').read_text()
            rule=(ROOT/'experiments/workloads/w-synthetic-guard-v1/rule.rs').read_text()
            if mutant=='omit-last-byte':
                assert 'for &b in payload {' in rule
                rule=rule.replace('for &b in payload {','for &b in &payload[..payload.len().saturating_sub(1)] {',1)
            elif mutant=='omit-last-round':
                assert 'for r in 0..rounds {' in rule
                rule=rule.replace('for r in 0..rounds {','for r in 0..rounds.saturating_sub(1) {',1)
            else:
                assert 'synthetic_guard(payload)' in guard
                guard=guard.replace('synthetic_guard(payload)','true /* deliberate mutant */',1)
            (work/'guard.rs').write_text(guard);(work/'rule.rs').write_text(rule)
            p=work/'Cargo.toml';s=p.read_text().replace(str(ROOT/'experiments/workloads/w-synthetic-guard-v1/guard_v4.rs'),str(work/'guard.rs'));p.write_text(s)
            command(['cargo','build','--offline','--locked','--release','--manifest-path',p,'--target',work/'.platform/riscv32im-unknown-linux-musl.json','--target-dir',cache/'guards'],work,d,env,timeout=1800)
            command(['cargo','run','--offline','--locked','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','--target-dir',cache/'pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack','--input',cache/'guards/riscv32im-unknown-linux-musl/release/libe07_synthetic_guard.so','--output',d/'mutant.txar','--module-id','94','--hook-mask','1','--stack-budget','1024','--error-code','77','--abi-version','4'],ROOT/'sdk-and-tools',d,env,timeout=1800)
            req['artifacts']['security_modules'][0]['input']=item(d/'mutant.txar')
        else:
            work=d/'workspace';shutil.copytree(build/'workspace-plain',work,ignore=shutil.ignore_patterns('target','target-gen-meta','out'))
            p=work/'guest.rs';s=p.read_text();assert 'for i in 0..n {' in s
            p.write_text(s.replace('for i in 0..n {','for i in 0..n.saturating_sub(1) {',1))
            members=[work/'modules'/n for n in ('e07_a','e07_b1')]
            for member in members:
                command(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={member.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],member,d,env,timeout=1800)
            bind_child(members[1],True)
            command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',d/'mutant.bpa'],ROOT,d,env,timeout=1800)
            req['artifacts']['guest_bpa']=item(d/'mutant.bpa')
        write(d/'request.json',req)
        command([build/'plain-off-driver','--control-sequence',d/'request.json',d/'raw.jsonl'],ROOT,d,timeout=1800)
        rows,_=transcript(d/'raw.jsonl',d/'request.json')
        if not all(r['completed'] and all('execution' in e for e in r['executions']) for r in rows[1:-1]):
            raise ValueError('mutant did not produce a complete real execution')
        first=rows[1]['executions'][0]['execution']['receipt']
        if mutant in ('omit-last-byte','omit-last-round'):
            if not (first['status'].startswith('Rejected(') and (first.get('failure') or {}).get('code')==77):
                raise ValueError('compute mutant did not reach its deliberate wrong rule decision')
        elif first['status']!='Committed':
            raise ValueError('allow/skip mutant did not complete deliberate wrong business outcome')
        try:verify(d)
        except (ValueError,AssertionError) as error:
            detected=dict(mutant=mutant,status='DETECTED',oracle_rejection=str(error),raw=item(d/'raw.jsonl'),request=item(d/'request.json'))
        else:raise ValueError('independent oracle missed mutant '+mutant)
        write(d/'detection.json',detected);records.append(detected)
    if source_identity(ROOT)!=frozen:raise ValueError('source changed during mutant build')
    write(out/'verification.json',dict(status='PASS',meaning='all four actual VM mutants were DETECTED by independent oracle',build=item(build/'resolved.json'),mutants=records,formal_timing_eligible=False))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',required=True);p.add_argument('--output',required=True);a=p.parse_args();run(a.build,a.output)
