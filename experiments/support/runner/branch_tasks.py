"""Compose existing OPT-012 runners without weakening their native predicates."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import traceback

from build_storage import record_source, source_identity
from e05_experiment import read, write, require
from e07_g4_resource_gate import require_released
from e07_r06_contract import freeze_opt012_design
from performance_host import exclusive, selected_cpu
from process_budget import run

ROOT = Path(__file__).resolve().parents[3]


def e04(rid, owner):
    """One same-source E04 build, strict T1--T10, then all 399 obligations."""
    native = ROOT/'experiments/results/E04/quick'/rid
    out = ROOT/'experiments/results/validation'/rid
    require(not out.exists() and not native.exists(), 'new E04 attempt required')
    out.mkdir()
    source = record_source(ROOT,out/'source')
    require(not source['dirty'], 'complete E04 strict proof needs the frozen clean source')
    freeze_opt012_design(ROOT, out)
    records=[]
    commands=[('prepare',['bash',str(ROOT/'experiments/run.sh'),'prepare','E04','--profile','quick',
        '--run-id',rid,'--jobs','4']),
        ('strict',['bash',str(ROOT/'vm/scripts/e2e-txplane-stable-v1.sh'),'--build-policy','source']),
        ('execute',['bash',str(ROOT/'experiments/run.sh'),'all','E04','--profile','quick',
        '--run-id',rid,'--jobs','4','--resume'])]
    write(out/'plan.json',dict(commands=commands,profile='quick',formal_paper_acceptance=False))
    for phase, argv in commands:
        env=dict(os.environ)
        for key in ('TXPLANE_STRICT_SOURCE','TXPLANE_STABLE_RESULTS'):
            env.pop(key,None)
        if phase=='strict':
            env.update(TXPLANE_STRICT_SOURCE='1',TXPLANE_STABLE_RESULTS=str(native/'strict-t1-t10'))
        require(source_identity(ROOT)==source['files'],'source changed before E04 '+phase)
        with (out/(phase+'.log')).open('xb') as log:
            code,seconds,outcome=run(argv,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=21600)
        records.append(dict(phase=phase,exit_code=code,seconds=seconds,outcome=outcome))
        write(out/'phases.json',records)
        require(code==0 and outcome=='finished','E04 '+phase+' failed; original retained')
        if phase=='strict':
            from control_closeout import strict_run
            from control_strict import verify
            write(out/'strict-verification.json',verify(strict_run(native),native))
    from control_closeout import verify
    result=verify(native)
    require(result==read(native/'summary.json') and result['science_pass'],'E04 full-scope oracle incomplete')
    write(out/'completion.json',dict(status='PASS',native=str(native),full_e04_verified=True,
        source_commit=source['base_commit'],formal_paper_acceptance=False))


def g4(rid, owner):
    """Reuse each off/trace build for its gates, calibration and full quick catalog."""
    from e07_g4_build import prepare
    from e07_g4_run import gates
    from e07_g4_sampling import compare_probes, sample, calibrate
    out=ROOT/'experiments/results/E07/quick'/rid
    out.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,out/'source')
    freeze_opt012_design(ROOT, out)
    cpu=selected_cpu()
    with exclusive() as lease:
        builds={}
        for probe in ('off','trace'):
            builds[probe]=prepare(out/('build-'+probe),probe,lease=lease)
        for probe in ('off','trace'):
            gates(builds[probe],out/('gates-'+probe),cpu)
        result=compare_probes(builds['off'],out/'gates-off',builds['trace'],out/'gates-trace')
        write(out/'probe-comparison.json',result)
        calibrate(builds['off'],out/'calibration',cpu)
        sample(builds['off'],out/'samples','quick',cpu,dict(off_gates=str(out/'gates-off')))
        require(source_identity(ROOT)==source['files'],'source changed during G4 cohort')
        write(out/'completion.json',dict(status='PASS',functional_cells=result['cells_per_probe']*2,
            statistics='samples/statistics.json',formal_sampling=False))


def host_strict(rid):
    from control_closeout import strict_run
    from control_strict import verify_build
    out=ROOT/'experiments/results/validation'/rid
    out.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,out/'source')
    require(not source['dirty'],'Host strict requires the frozen clean source')
    env=dict(os.environ,TXPLANE_STRICT_SOURCE='1',TXPLANE_STABLE_RESULTS=str(out/'strict-t1-t10'))
    argv=['bash',str(ROOT/'vm/scripts/e2e-txplane-stable-v1.sh'),'host-mmu','--build-policy','source']
    write(out/'command.json',dict(argv=argv))
    with (out/'native.log').open('xb') as log:
        code,seconds,outcome=run(argv,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=21600)
    write(out/'exit.json',dict(exit_code=code,seconds=seconds,outcome=outcome))
    require(code==0 and outcome=='finished','Host strict failed; preserve original')
    actual=verify_build(strict_run(out),out/'source')
    write(out/'verification.json',actual)
    write(out/'completion.json',dict(status='PASS',source_commit=source['base_commit'],formal_paper_acceptance=False))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('task',choices=('E04','G3','G4','HOST-STRICT'))
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--resource-owner',type=Path,required=True)
    args=parser.parse_args()
    require_released(read(args.resource_owner))
    try:
        if args.task=='E04':e04(args.run_id,args.resource_owner)
        elif args.task=='HOST-STRICT':host_strict(args.run_id)
        elif args.task=='G4':g4(args.run_id,args.resource_owner)
        elif args.task=='G3':
            from branch_g3 import run
            run(ROOT/'experiments/results/E07/quick'/args.run_id,selected_cpu())
    except BaseException as error:
        failure=ROOT/'experiments/results/validation'/(args.run_id+'-failure.json')
        require(not failure.exists(),'preserve prior task failure')
        write(failure,dict(status='FAILED_OR_INTERRUPTED',error=repr(error),traceback=traceback.format_exc()))
        raise


if __name__=='__main__':main()
