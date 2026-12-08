#!/usr/bin/env python3
"""OPT-012 R05 lifecycle. Heavy actions always use the recorded shared lock."""
import argparse
import json
import os
from pathlib import Path
import sys
import traceback

from e07_g4_catalog import registration, CASE
ROOT=Path(__file__).resolve().parents[3]


def read(path): return json.loads(Path(path).read_text())


def check_sampling_config(config):
    from e07_g4_sampling import check_paper_admission_paths
    from real_evidence import require
    for key in ('resource_owner', 'build'):
        require(isinstance(config.get(key), (str, Path)) and config[key], 'R05 sampling requires ' + key)
    require(Path(config['resource_owner']).is_file() and (Path(config['build'])/'resolved.json').is_file(),
            'R05 sampling requires the recorded resource owner and build manifest')
    if config.get('failure_review'):
        require(Path(config['failure_review']).is_file(), 'R05 failure review missing')
    check_paper_admission_paths(config.get('admission'))


def compiler_storage():
    """Cargo's mutable package locks/GC database must also be local.

    Populate a private offline registry once; never symlink writable registry
    directories into the other checkout or the user's active Cargo cache.
    """
    import subprocess
    local=ROOT/'experiments/results/compiler-cache/r05-cargo-home'
    local.mkdir(parents=True,exist_ok=True)
    if not (local/'registry').exists():
        source=Path(os.environ.get('CARGO_HOME',str(Path.home()/'.cargo')))/'registry'
        if not source.is_dir():raise ValueError('offline registry source absent')
        subprocess.run(['cp','-a','--reflink=auto',str(source),str(local/'registry')],check=True)
    os.environ['CARGO_HOME']=str(local)
    os.environ['CARGO_CACHE_AUTO_CLEAN_FREQUENCY']='never'
    os.environ['RUSTUP_AUTO_INSTALL']='0'


def heavy(action,out,owner_path,failure_review=None,build=None,probe='off',profile='quick',cpu=None,config=None,selected=None):
    from e07_g4_resource_gate import require_released
    from performance_host import exclusive,selected_cpu
    from build_storage import record_source,source_identity,seal_inputs
    from e05_comp import write
    if action == 'sample' and profile == 'paper':
        from e07_g4_sampling import check_paper_admission_paths
        check_paper_admission_paths(config)
    owner=read(owner_path)
    observation=require_released(owner,read(failure_review) if failure_review else None)
    require_path=Path(out).resolve()
    if not require_path.is_relative_to(ROOT/'experiments/results/E07'):
        raise ValueError('use the canonical E07/profile/run-id output in this checkout')
    # Exactly the already-established shared lock; only its read-only fd is
    # flocked. Compiler caches and the legacy checkout lock remain local.
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    os.environ['TXPLANE_CACHE_ROOT']=str(ROOT/'experiments/results/compiler-cache/r05-shared')
    out=require_path
    os.environ['PYTHONDONTWRITEBYTECODE']='1'
    # Both Cargo build.rs/Make and the runtime node configuration bridge need
    # the controlled Python that parsed the public TOML in this runner.
    os.environ['TXPLANE_CONFIG_PYTHON']=sys.executable
    os.environ['PATH']=str(Path(sys.executable).parent)+os.pathsep+os.environ['PATH']
    with exclusive() as lease:
        # A contention race leaves no half-created run that looks executed.
        out.mkdir(parents=True,exist_ok=False)
        (out/'tmp').mkdir();os.environ['TMPDIR']=str(out/'tmp')
        write(out/'coordination.json',observation)
        completed = False
        try:
            source=record_source(ROOT,out)
            # Freeze replay code before any command. A failed/drifting build
            # must never acquire an oracle from the later working tree.
            replay=[name for name in source['files'] if name.startswith('experiments/support/runner/')
                and name.endswith('.py') and '/tests/' not in name]
            seal_inputs(ROOT,out/'oracle-source',replay,source['files'])
            write(out/'registration.json',registration(profile))
            from configured_build import options
            write(out/'configuration.json',options(ROOT,dict(recipe='g4-r05-v1',action=action,probe=probe)))
            from e07_g4_archive import record_build_dependencies
            dependencies=([build] if build else [])+[
                config[key] for key in ('off_build','trace_build') if config and config.get(key)]
            if dependencies:record_build_dependencies(out,dependencies)
            from e07_r06_contract import freeze_opt012_design
            freeze_opt012_design(ROOT, out)
            if action in ('prepare','refresh-drivers','targeted'):compiler_storage()
            if action=='prepare':
                from e07_g4_build import prepare
                result=dict(status='PASS',build=str(prepare(out/'build',probe,lease=lease)))
            elif action=='refresh-drivers':
                from e07_g4_build import refresh_drivers
                result=dict(status='PASS',build=str(refresh_drivers(out/'build',build)))
            elif action=='targeted':
                from e05_comp import command
                import re
                cache=ROOT/'experiments/results/compiler-cache/r05-targeted'
                def tested(argv,expected,env=None):
                    log=command(argv,ROOT,out,env)
                    counts=re.findall(r'test result: ok\. (\d+) passed; 0 failed;',log.read_text())
                    if sum(map(int,counts))<expected:
                        raise ValueError(f'targeted test coverage shrank: at least {expected}, observed {counts}; {log}')
                command([sys.executable,'-B',ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'],ROOT,out)
                command(['rustc','--edition=2021','--test',ROOT/'experiments/workloads/w-synthetic-function-v1/native_tests.rs',
                    '-o',out/'function-native-tests'],ROOT,out)
                tested([out/'function-native-tests'],3)
                tested(['cargo','+nightly-2025-11-25','test','--manifest-path',ROOT/'kernel/Cargo.toml',
                    '--target-dir',cache/'kernel','--release','--locked','--offline','-p','minikernel','--lib',
                    '--features','e07-function-builtin','function_borrow_tests','--','--test-threads=1'],1)
                tested(['cargo','+nightly-2025-11-25','test','--manifest-path',ROOT/'kernel/Cargo.toml',
                    '--target-dir',cache/'kernel','--release','--locked','--offline','-p','minikernel','--lib',
                    '--features','e07-function-builtin','coin::services::typed_tests','--','--test-threads=1'],6)
                tested(['cargo','test','--manifest-path',ROOT/'kernel/kernel_abi/Cargo.toml',
                    '--target-dir',cache/'abi','--release','--locked','--offline','service_bindings'],5)
                tested(['cargo','test','--manifest-path',ROOT/'common/txplane_abi/Cargo.toml',
                    '--target-dir',cache/'vm','--release','--locked','--offline','--lib','object_services'],1)
                tested(['cargo','test','--manifest-path',ROOT/'Cargo.toml',
                    '--target-dir',cache/'vm','--release','--locked','--offline','-p','riscv32_vm','--lib',
                    '--features','software-mmu-only,test-support,e07-function-host,workload-measurement','r05_',
                    '--','--test-threads=1'],4)
                from e07_g3_build_profile import ENV
                tested(['cargo','test','--release','--locked','--offline','--manifest-path',
                    ROOT/'experiments/support/transaction-driver/Cargo.toml',
                    '--target-dir',ROOT/'experiments/results/compiler-cache/r05-v1/native',
                    '--features','e07-sec-off,e07-function-builtin','--bin','txplane-control-driver',
                    '--','--test-threads=1'],10,ENV)
                tested(['cargo','test','--release','--locked','--offline','--manifest-path',
                    ROOT/'sdk-and-tools/Cargo.toml','--target-dir',cache/'sdk',
                    '-p','txplane-function-sdk','--lib','--','--test-threads=1'],3)
                result=dict(status='PASS',tests=33,scope='native model/wire, Kernel borrowing, typed object services, ABI/service bindings, VM USER/Host privilege and gas, bounded diagnostic capture, full control driver tests, FUNCTION SDK byte ABI')
            elif action=='smoke':
                from e07_g4_run import smoke
                result=smoke(build,out/'smoke',cpu if cpu is not None else selected_cpu())
            elif action=='gates':
                from e07_g4_run import gates
                result=gates(build,out/'gates',cpu if cpu is not None else selected_cpu())
            elif action=='calibrate':
                from e07_g4_sampling import calibrate,replay_gates
                if not config or not config.get('off_gates'):raise ValueError('calibration requires same-build semantics/capacity gates')
                replay_gates(config['off_gates'],build)
                result=calibrate(build,out/'calibration',cpu if cpu is not None else selected_cpu())
            elif action=='probe-check':
                from e07_g4_sampling import compare_probes
                if not config:raise ValueError('probe-check requires off_build, off_gates and trace_gates')
                result=compare_probes(config['off_build'],config['off_gates'],build,config['trace_gates'])
                write(out/'verification.json',result)
            elif action=='sample':
                from e07_g4_sampling import sample
                result=sample(build,out/'samples',profile,cpu if cpu is not None else selected_cpu(),config,selected)
            else:raise ValueError('unknown heavy action')
            if source_identity(ROOT)!=source['files']:
                raise ValueError('source changed during the batch; preserve results and use a new run-id')
            if action=='sample' and profile=='paper' and not source['dirty'] and not (out/'report').exists():
                from e07_g4_report import render as render_g4_report
                render_g4_report(build, out/'samples', out/'report')
            write(out/'completion.json',dict(action=action,status='COMPLETED',result=result,
                code_implemented=True,functional_validation=action=='gates',formal_sampling=action=='sample' and profile=='paper',
                evidence_archived=False))
            completed = True
        except BaseException as error:
            write(out/'completion.json',dict(action=action,status='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAIL',
                error=str(error),traceback=traceback.format_exc(),formal_sampling=False,evidence_archived=False))
            raise
        finally:
            from e07_g4_archive import register
            try:register(out)
            except Exception as error:
                # Archive failure is separate from the functional batch result.
                write(out/'registration-error.json',dict(error=str(error),traceback=traceback.format_exc()))
                if completed:
                    raise
        return result


def lifecycle(args,runner):
    if args.dry_run or args.action in ('list','prepare'):
        print(json.dumps(registration(args.profile),indent=2));return 0
    from result_layout import run_directory
    out=run_directory(ROOT/'experiments/results','E07',args.profile,args.run_id)
    if args.action in ('verify', 'collect', 'plot'):
        from e07_g4_sampling import verify_sample
        samples = out / 'samples'
        build = read(args.e07_g4_config)['build'] if args.e07_g4_config else read(samples/'plan.json')['build']
        if args.action == 'plot':
            from e07_g4_report import render
            result = render(build, samples, ROOT/'experiments/results/validation'/('r05-report-'+args.run_id))
        else:
            result = verify_sample(build, samples)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if args.action not in ('run','all'):raise ValueError('unsupported R05 action')
    config=read(args.e07_g4_config)
    heavy('sample',out,config['resource_owner'],config.get('failure_review'),
        build=config['build'],profile=args.profile,cpu=config.get('cpu'),config=config.get('admission'))
    return 0


def main():
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','observe','targeted','prepare','refresh-drivers','smoke','gates','probe-check','calibrate','sample'))
    parser.add_argument('--run-id');parser.add_argument('--owner',type=Path)
    parser.add_argument('--failure-review',type=Path);parser.add_argument('--build',type=Path)
    parser.add_argument('--profile',type=public_profile, choices=('quick','full'),default='quick')
    parser.add_argument('--probe',choices=('off','count','trace'),default='off')
    parser.add_argument('--cpu',type=int);parser.add_argument('--config',type=Path)
    parser.add_argument('--point',action='append')
    args=parser.parse_args()
    args.profile = protocol_profile(args.profile)
    if args.action=='plan':result=registration(args.profile)
    elif args.action=='observe':
        if not args.owner:parser.error('--owner required')
        from e07_g4_resource_gate import observe
        result=observe(read(args.owner))
    else:
        if not args.run_id or not args.owner:parser.error('--run-id and --owner required')
        if args.action not in ('prepare','targeted') and not args.build:parser.error('--build required')
        from result_layout import run_directory
        out=run_directory(ROOT/'experiments/results','E07',args.profile,args.run_id)
        result=heavy(args.action,out,args.owner,args.failure_review,args.build,args.probe,args.profile,args.cpu,
            read(args.config) if args.config else None,args.point)
    print(json.dumps(result,indent=2));return 0

if __name__=='__main__':raise SystemExit(main())
