"""Adversarial offline checks against a real sealed E04 batch (never synthetic PASS)."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2)+'\n')


def verify(directory, forbidden):
    # The relocated verifier cannot open the source checkout, original batch,
    # artifact cache or a former worktree. No network or build is needed.
    code = '''import os,runpy,sys
from pathlib import Path
root=Path(sys.argv[1]); forbidden=[Path(p) for p in sys.argv[2:]]
def audit(event,args):
    if event=='open' and isinstance(args[0],(str,bytes,os.PathLike)):
        path=Path(os.fsdecode(args[0])).resolve()
        if any(path.is_relative_to(base) for base in forbidden):
            raise RuntimeError('offline verifier opened external evidence: '+str(path))
sys.addaudithook(audit)
entry=root/'replay/experiments/support/runner/control_closeout.py'
sys.path.insert(0,str(entry.parent))
sys.argv=[str(entry),'verify',str(root)]
runpy.run_path(str(entry),run_name='__main__')
'''
    return subprocess.run([sys.executable,'-B','-c',code,str(directory),*map(str,forbidden)],
                          cwd=directory,env={k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME')},
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=600)


def seal_group(group):
    write(group/'seal.json',{p.relative_to(group).as_posix():sha(p) for p in sorted(group.rglob('*'))
                            if p.is_file() and p.name!='seal.json'})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('batch',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--forbid-path',type=Path,action='append',default=[],
                        help='additional source checkout/cache excluded from relocated verification')
    args=parser.parse_args(); original=args.batch.resolve()
    source=json.loads((original/'build/source.json').read_text())
    if not source['files']: raise ValueError('missing actual source')
    summary=json.loads((original/'summary.json').read_text())
    if summary['status'] not in ('PASS','INCOMPLETE'): raise ValueError('no completed E04 verdict')
    expected_exit=0 if summary['status']=='PASS' else 2
    checks=[];started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix='e04-offline-') as temp:
        root=Path(temp)/'bundle';shutil.copytree(original,root)
        forbidden = [original]
        checkout = next((parent for parent in Path(__file__).resolve().parents
                         if (parent/'experiments/support/runner').is_dir()), None)
        if checkout:
            forbidden.append(checkout)
        elif not args.forbid_path:
            parser.error('provide --forbid-path for the source checkout when running a copied checker')
        forbidden += [path.resolve() for path in args.forbid_path]
        def check(name,expected,change=None):
            backups={}
            if change: change(backups)
            start=time.monotonic();result=verify(root,forbidden)
            checks.append(dict(name=name,returncode=result.returncode,expected=expected,seconds=time.monotonic()-start,
                               status='PASS' if result.returncode==expected else 'FAIL',stderr=result.stderr[-2000:]))
            for path,content in backups.items(): path.write_bytes(content)
            if result.returncode!=expected:
                raise AssertionError(name+': '+result.stderr+'\n'+result.stdout[-1500:])
        def edit(backups,path,value):
            backups.setdefault(path,path.read_bytes());write(path,value)
        check('relocated-no-original-source-or-cache',expected_exit)
        def fake(backups):
            path=root/'summary.json';value=json.loads(path.read_text())
            value.update(status='INCOMPLETE' if expected_exit==0 else 'PASS',
                         science_pass=not value['science_pass'])
            edit(backups,path,value)
        check('reject-forged-verdict',1,fake)
        def reduced(backups):
            path=root/'config.json';value=json.loads(path.read_text());value['schedule'].pop()
            edit(backups,path,value)
            seal=root/'prepare-seal.json';s=json.loads(seal.read_text());s['config.json']=sha(path);edit(backups,seal,s)
        check('reject-reduced-seed-or-suite-schedule-even-if-resealed',1,reduced)
        if (root/'path-implementation.json').exists():
            def missing_edge(backups):
                path=root/'path-implementation.json';value=json.loads(path.read_text())
                sites=value.get('compiler_graph',{}).get('indirect_sites')
                if not isinstance(sites,list) or not sites:
                    raise AssertionError('implementation graph has no compiler indirect site to remove')
                sites.pop()
                edit(backups,path,value)
                seal=root/'prepare-seal.json';value=json.loads(seal.read_text())
                value['path-implementation.json']=sha(path);edit(backups,seal,value)
            check('reject-removed-compiler-indirect-site-even-if-resealed',1,missing_edge)
            def changed_mir(backups):
                mir=root/'path-build/mir/vm.mir'
                backups[mir]=mir.read_bytes()
                mir.write_bytes(backups[mir]+b'\nfn e04_forged_mir() -> () {\n    bb0: {\n    }\n}\n')
                path=root/'path-implementation.json';value=json.loads(path.read_text())
                value['mir_units']['vm']['sha256']=sha(mir)
                edit(backups,path,value)
                seal=root/'prepare-seal.json';value=json.loads(seal.read_text())
                value['path-implementation.json']=sha(path);edit(backups,seal,value)
            check('reject-altered-mir-even-if-record-and-prepare-seal-rehashed',1,changed_mir)
        group=root/'runs/normal-seed-0';raw=group/'core-mandatory.jsonl.gz'
        def raw_change(backups,mutation,raw=raw,group=group):
            backups[raw]=raw.read_bytes();rows=[json.loads(line) for line in gzip.decompress(backups[raw]).splitlines()]
            mutation(rows)
            lines=[json.dumps(row,separators=(',',':')).encode()+b'\n' for row in rows[:-1]]
            rows[-1]['transcript_sha256']=hashlib.sha256(b''.join(lines)).hexdigest()
            raw.write_bytes(gzip.compress(b''.join(lines)+json.dumps(rows[-1],separators=(',',':')).encode()+b'\n',mtime=0))
            path=group/'seal.json';backups[path]=path.read_bytes();seal_group(group)
        def remove_event(rows):
            rows[1]['executions'][0]['execution']['observations']['security']=[]
        check('reject-missing-trusted-event-even-if-rehashed',1,lambda b:raw_change(b,remove_event))
        def wrong_gas(rows):
            rows[1]['executions'][0]['execution']['receipt']['gas']+=1
        check('reject-altered-gas-even-if-rehashed',1,lambda b:raw_change(b,wrong_gas))
        application=root/'runs/application-seed-0'
        selected=application/'swap-selected.jsonl.gz'
        def bypass_topology(rows):
            matches=[row for row in rows[1:-1]
                     if row.get('vector_id')=='swap-wrong-ancestor-ledger-snapshot-trace']
            if len(matches)!=1:
                raise AssertionError('missing selected wrong-ancestor attack')
            matches[0]['executions'][0]['execution']['receipt']['status']='Committed'
        check('reject-forged-selected-topology-outcome-even-if-rehashed',1,
              lambda b:raw_change(b,bypass_topology,selected,application))
        def charged_duplicate_stage(rows):
            matches=[row for row in rows[1:-1]
                     if row.get('vector_id')=='swap-duplicate-stage-ledger-snapshot-trace']
            if len(matches)!=1:
                raise AssertionError('missing real application terminal Stage retry')
            matches[0]['executions'][0]['execution']['observations']['terminal_stage_retries'][1]['read_calls']=1
        check('reject-forged-application-duplicate-stage-even-if-rehashed',1,
              lambda b:raw_change(b,charged_duplicate_stage,selected,application))
        counterfactual=root/'counterfactual-runs'
        def forged_grant_witness(backups):
            path=counterfactual/'report.json';value=json.loads(path.read_text())
            grant=next(item for item in value['findings']
                       if item['kind']=='disable-grant-bound-check')
            grant['witness']['record']['rights']=grant['witness']['parent']['rights']
            edit(backups,path,value)
            seal=counterfactual/'seal.json';backups[seal]=seal.read_bytes();seal_group(counterfactual)
        check('reject-forged-grant-counterfactual-even-if-resealed',1,forged_grant_witness)
        directed=root/'directed'
        def forged_directed_result(backups):
            manifest=json.loads((directed/'manifest.json').read_text())
            path=directed/manifest['tests']['effect/observe-repeat-readonly']['log']
            backups[path]=path.read_bytes()
            path.write_bytes(backups[path].replace(b'1 passed; 0 failed',b'0 passed; 1 failed'))
            seal=directed/'seal.json';backups[seal]=seal.read_bytes();seal_group(directed)
            config=root/'config.json';value=json.loads(config.read_text())
            value['directed_sha256']=sha(seal);edit(backups,config,value)
            prepare=root/'prepare-seal.json';value=json.loads(prepare.read_text())
            value['config.json']=sha(config);edit(backups,prepare,value)
        check('reject-forged-directed-test-result-even-if-resealed',1,forged_directed_result)
        history=root/'runs/history-seed-0'
        history_raw=history/'core-mandatory.jsonl.gz'
        def duplicate_row(rows):
            return next(row for row in rows if 'duplicate-submit' in row.get('vector_id',''))
        if any('duplicate-submit' in row.get('vector_id','') for row in
               map(json.loads,gzip.decompress(history_raw.read_bytes()).splitlines())):
            def repeated_bytes(rows):
                step=duplicate_row(rows)['executions'][2]['submission']
                step['input'][0]^=1
                step['input_sha256']=hashlib.sha256(bytes(step['input'])).hexdigest()
            def repeated_state(rows):
                step=duplicate_row(rows)['executions'][2]['submission']
                step['after']['gas']['balance']-=1
            check('reject-second-resubmission-with-different-bytes',1,
                  lambda b:raw_change(b,repeated_bytes,history_raw,history))
            check('reject-fee-change-on-second-resubmission',1,
                  lambda b:raw_change(b,repeated_state,history_raw,history))
        cache=root/'runs/cache-seed-0';cache_raw=cache/'core-selected.jsonl.gz'
        def changed_interaction_condition(rows):
            matches=[row for row in rows[1:-1]
                     if row.get('vector_id')=='core-stale-grant-recovery-cache-warm-cache-replay-trace']
            if len(matches)!=1:
                raise AssertionError('missing real stale-Grant/cache interaction')
            matches[0]['executions'][1]['cache_boundary']['condition']='cold'
        check('reject-forged-history-cache-interaction-even-if-rehashed',1,
              lambda b:raw_change(b,changed_interaction_condition,cache_raw,cache))
        def truncated(backups):
            backups[raw]=raw.read_bytes();raw.write_bytes(backups[raw][:-20])
            path=group/'seal.json';backups[path]=path.read_bytes();seal_group(group)
        check('reject-truncated-raw-even-if-resealed',1,truncated)
        def changed_source(backups):
            path=root/'build/source.patch';backups[path]=path.read_bytes();path.write_bytes(backups[path]+b'\nforged\n')
        check('reject-altered-source-provenance',1,changed_source)
        check('restored-bundle-still-verifies',expected_exit)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    write(args.output,dict(schema='txplane.control-offline-validation.v1',status='PASS',batch=str(original),
                          build_sha256=sha(original/'build/build.json'),source_patch_sha256=source['patch_sha256'],
                          forbidden_paths=[str(path) for path in forbidden],checker_sha256=sha(Path(__file__)),
                          checks=checks,elapsed_seconds=time.monotonic()-started,
                          scope='bundle integrity and independent engineering oracle; not complete E04 science'))
    print(args.output)


if __name__=='__main__': main()
