"""Prepare E10 native tests, 27 source-built inputs and equal-weight dual-backend PGO."""
from experiment_timing import timed
import argparse
from datetime import datetime,timezone
import os
from pathlib import Path
import subprocess
import sys
import traceback

from build_storage import record_source,source_identity,source_layout
from e10_contract import native_plan, require
from e10_topology import discover
from e10_native import write
from e10_provenance import read,verify_pgo,sha
from e07_g4_resource_gate import require_released
from process_budget import run


def existing_prerequisite(root,source,kind,profile, *, tools=None):
    """Native verification of existing inputs/tests, with no producer calls."""
    from reuse_registry import candidates, inspect
    from configured_build import compiler_options, options
    from e10_inputs import verify as verify_inputs
    from e10_directed import verify as verify_directed
    require(kind in ('inputs','directed'),'unknown E10 reusable prerequisite')
    def check(candidate):
        if kind=='inputs':
            require(read(candidate/'schedule.json')['profile']==profile,'input profile differs')
            result=verify_inputs(candidate,source,root=root)
            records=[read(p) for p in (candidate/'fixtures').glob('*/manifest.json')]
            require(len(records)==5,'input fixture population differs')
            require(all('configuration' in r for r in records),'input fixture compiler configuration missing')
            configurations=[read(candidate/'generator/build.json')['options']]
            configurations += [r['configuration'] for r in records]
            if tools is not None:
                require(all(r['tools']==tools for r in records),'input compiler/tool identity differs')
        else:
            result=verify_directed(root,candidate,source)
            configurations=[read(candidate/'configuration.json')]
            if tools is not None:
                require(read(candidate/'toolchain-identity.json')==tools,'directed compiler/tool identity differs')
        for recorded in configurations:
            expected=options(root,{k:v for k,v in recorded.items() if k!='configuration'})
            require(compiler_options(recorded)==expected,'prerequisite effective compiler configuration differs')
        return result
    return inspect(candidates(root,'schedule.json'),check)


@timed('Experiment entry')
def prepare(root,out,profile,owner,profdata,*,strict=None,quick=None,skip_quick=False):
    root,out,owner=Path(root).resolve(),Path(out).resolve(),Path(owner).resolve()
    require(not out.exists() and out.is_relative_to(root/'experiments/results/validation'),'new E10 prerequisite output required')
    require(not skip_quick or (profile == 'paper' and quick is None),
            '--skip-quick requires full without a quick batch')
    if profile == 'paper':
        require(strict and set(strict)=={'software-mmu','host-mmu'} and all(strict.values()),
                'full requires both strict runs')
        if not skip_quick:
            require(quick and read(Path(quick)/'protocol.json') == native_plan('quick'),
                    'supply an isolated quick batch or explicitly select --skip-quick')
    training_cpus = discover()['physical'][:4]
    training_cores = len(training_cpus)
    release=require_released(read(owner));os.environ['TXPLANE_ACTIVITY_LOCK']=read(owner)['activity_lock']
    out.mkdir(parents=True);source=record_source(root,out/'source')
    write(out/'coordination.json',dict(owner=read(owner),observation=release,started_utc=datetime.now(timezone.utc).isoformat()))
    write(out/'plan.json',dict(profile=profile,stages=['directed-tests','input-production','equal-weight-PGO'],
        training_cores=training_cores,training_rounds=1,training_seed=1847,measurement_seed=42,formal_sampling=False))
    try:
        from e10_directed import execute as directed
        from e10_inputs import prepare as inputs
        from component_reuse import preflight
        from build_storage import tool_identity
        tools=tool_identity(preflight(root))
        selected={}
        for kind,produce in (('directed',lambda:directed(root,out/'directed')),
                             ('inputs',lambda:inputs(root,out/'inputs',profile))):
            decision=existing_prerequisite(root,source,kind,profile,tools=tools)
            if decision['hit']:
                selected[kind]=Path(decision['origin'])
            else:
                produce();selected[kind]=out/kind
            write(out/(kind+'-reuse.json'),dict(decision,selected=str(selected[kind]),
                                               producer_executed=not decision['hit']))
        producers=read(selected['inputs']/'inputs.json')
        training=[selected['inputs']/row['file'] for row in producers if row['job']['purpose']=='training']
        argv=[sys.executable,'-B',str(root/'experiments/parallel/build-process-pgo.py'),'--output',str(out/'pgo'),
            '--memory-backend','both','--llvm-profdata',str(Path(profdata).resolve()),'--training-cores',str(training_cores),'--training-cpus',','.join(map(str,training_cpus)),'--training-rounds','1','--offline']
        for path in training:argv+=['--input',str(path)]
        write(out/'pgo-command.json',dict(argv=argv,profdata_sha256=sha(profdata),state='PLANNED'))
        from component_reuse import identity, preflight
        from reuse_registry import lookup, candidates
        expected={read(p)['manifest']['config']['workload']:sha(p) for p in training}
        key,_=identity(root,'e10-pgo',['chain/txplane-chain/Cargo.toml'],
            dict(training=expected,rounds=1,cpus=training_cpus,models=['threads','processes'],profdata=sha(profdata)),
            preflight(root),extra=('experiments/parallel/build-process-pgo.py',))
        rustc=subprocess.check_output(['rustc','-vV'],cwd=root,text=True).strip()
        cargo=subprocess.check_output(['cargo','-V'],cwd=root,text=True).strip()
        def check(candidate):
            result=verify_pgo(candidate,source['files']);protocol=read(candidate/'protocol.json')
            require({w:r['sha256'] for w,r in result['training_inputs'].items()}==expected
                and protocol['training_rounds']==1 and protocol['training_cores']==training_cpus
                and protocol['llvm_profdata_sha256']==sha(profdata)
                and protocol['rustc']==rustc and protocol['cargo']==cargo
                and protocol['script_sha256']==sha(root/'experiments/parallel/build-process-pgo.py'),
                'PGO training/compiler recipe differs')
        with lookup(root,'e10-pgo',key,check,candidates=candidates(root,'protocol.json')) as (origin,publish,decision):
            if origin is None:
                write(out/'pgo-command.json',dict(argv=argv,profdata_sha256=sha(profdata),state='EXECUTING'))
                with (out/'pgo.stdout').open('xb') as stdout,(out/'pgo.stderr').open('xb') as stderr:
                    code,seconds,outcome=run(argv,cwd=root,env=os.environ.copy(),stdout=stdout,stderr=stderr,timeout=21600)
                write(out/'pgo-exit.json',dict(returncode=code,seconds=seconds,outcome=outcome))
                require(code==0 and outcome=='finished','PGO stage failed; preserve the attempted prerequisite bundle')
                origin=out/'pgo';publish(origin)
                write(out/'pgo-command.json',dict(argv=argv,profdata_sha256=sha(profdata),state='EXECUTED'))
            else:
                write(out/'pgo-command.json',dict(argv=argv,profdata_sha256=sha(profdata),
                    state='NOT_EXECUTED_REUSED',origin=str(origin)))
            write(out/'pgo-reuse.json',dict(decision,selected=str(origin)))
        pgo=origin
        config=dict(schema='txplane.e10.configuration.v1',resource_owner=str(owner),pgo=str(pgo),
            input_bundle=str(selected['inputs']),directed_tests=str(selected['directed']),
            inputs={row['job']['id']:str(selected['inputs']/row['file']) for row in producers if row['job']['purpose']=='measurement'},
            semantic_inputs={row['job']['case']:str(selected['inputs']/row['file']) for row in producers if row['job']['purpose']=='semantic'})
        if profile=='paper':
            config['strict'] = {b:str(Path(p).resolve()) for b,p in strict.items()}
            if skip_quick:
                config['skip_quick'] = True
            else:
                config['quick'] = str(Path(quick).resolve())
        require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],'E10 prerequisite source changed')
        write(out/'configuration.json',config);write(out/'completion.json',dict(status='COMPLETED',formal_sampling=False))
        return out/'configuration.json'
    except BaseException as error:
        write(out/'completion.json',dict(status='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAIL',
            error=repr(error),traceback=traceback.format_exc(),formal_sampling=False));raise


def main():
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[3]);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--profile',type=public_profile, choices=('quick','full'),default='full');parser.add_argument('--resource-owner',type=Path,required=True)
    parser.add_argument('--llvm-profdata',type=Path,required=True);parser.add_argument('--strict-software',type=Path);parser.add_argument('--strict-host',type=Path)
    admission = parser.add_mutually_exclusive_group()
    admission.add_argument('--quick',type=Path)
    admission.add_argument('--skip-quick',action='store_true',help='Prepare full inputs without a quick batch')
    args=parser.parse_args()
    args.profile = protocol_profile(args.profile)
    strict={'software-mmu':args.strict_software,'host-mmu':args.strict_host} if args.strict_software and args.strict_host else None
    print(prepare(args.root,args.output,args.profile,args.resource_owner,args.llvm_profdata,
                  strict=strict,quick=args.quick,skip_quick=args.skip_quick))
if __name__=='__main__':main()
