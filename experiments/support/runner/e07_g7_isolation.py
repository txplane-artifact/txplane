"""Bind G7 component tests and optimized clean/off isolation to release sources."""
from configured_build import environment as configured_environment
import argparse
import gzip
import os
from pathlib import Path
import re
import subprocess

from build_storage import record_source, verify_provenance
from e05_experiment import inventory, read, require, write
from e07_build import HOST_PROFILE_ARGS, _check_compiler_settings, _isolation_evidence
from e07_g7_build import check_build, sha
from e07_g7_contract import MODES
from execution_protocol import execution_environment
from performance_host import exclusive
from process_budget import run

REQUIRED_TESTS = (
    'g7_projection_preserves_permissions_and_rejects_cross_transaction_context',
    'g7_projection_rejects_stale_mapping_before_any_evidence_publication',
    'g7_separate_user_instance_cannot_dispatch_user_hcall',
    'g7_host_frame_context_feeds_cpu_and_rejects_wrong_view_before_overwrite',
    'g7_user_oog_notifies_canonical_ledger_exactly_once_and_cannot_resume',
    'g7_pool_failed_transaction_discards_touched_p_resources_but_preserves_untouched',
    'g7_pool_quarantines_faults_and_requires_reclaim_before_staging',
)
TRANSACTION_TESTS = ('g7_transaction_matches_production_state_and_step_limit',
                     'g7_transaction_preserves_production_fault_and_oog')


RESOURCE_API_BUILDS = ('txplane.e07.g7.build.v2','txplane.e07.g7.build.v3','txplane.e07.g7.build.v4','txplane.e07.g7.build.v5','txplane.e07.g7.build.v6','txplane.e07.g7.build.v7')
DIRECT_TRANSACTION_BUILDS = ('txplane.e07.g7.build.v3','txplane.e07.g7.build.v4','txplane.e07.g7.build.v5','txplane.e07.g7.build.v6','txplane.e07.g7.build.v7')
SPLIT_BOUNDARY_BUILDS = ('txplane.e07.g7.build.v4','txplane.e07.g7.build.v5','txplane.e07.g7.build.v6','txplane.e07.g7.build.v7')


def component_tests(log, mode, schema):
    """The v4 split boundary graph keeps T on the production transaction loop."""
    direct = mode == 'T' and schema in SPLIT_BOUNDARY_BUILDS
    required = TRANSACTION_TESTS if direct else REQUIRED_TESTS
    result = re.search(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored;', log)
    rows = re.findall(r'^test (\S+) \.\.\. (.+)$', log, re.MULTILINE)
    require(result and int(result[1]) >= (2 if direct else 18)
            and all([status for test, status in rows if test.rsplit('::', 1)[-1] == name] == ['ok']
                    for name in required),
            'G7 component permission/restore/pool coverage missing: ' + mode)
    return int(result[1])


def check_ir(ir, mode, features):
    report,hot = _isolation_evidence(ir,features,dict(reference_paths=mode!='clean'))
    require('e07_execution_probe' not in ir,'G7 off LLVM contains execution probes')
    experimental = ('execution_organization','user_execution','execution_projection',
                    'run_until_execution_boundary','UserFrameContext','UserExecutionInstance')
    found = {name:ir.count(name) for name in experimental}
    if mode=='clean':
        require(not any(found.values()),'G7 production LLVM contains reference execution components')
    elif 'e07-execution-boundaries' in features:
        require(found['run_until_execution_boundary']>0 and found['user_execution']>0,
                'G7 reference LLVM lacks compiled resumable execution components')
    else:
        require(mode=='T' and found['execution_organization']>0 and
                not any(count for name,count in found.items() if name!='execution_organization'),
                'G7 T compiled resumable state or USER resource components')
    report.update(execution_references=found,mode=mode,
                  qualification='compiled cfg and optimized module inspection; timing calibration remains separate')
    return report,hot


def execute(root,directory,build):
    root,directory,build=map(lambda p:Path(p).resolve(),(root,directory,build))
    manifest=check_build(build);directory.mkdir(parents=True,exist_ok=False)
    source=record_source(root,directory)
    require(all(source['files'].get(n)==h for c in manifest['components'].values()
                for n,h in c['inputs']['files'].items()),'G7 isolation build/source differs')
    env=os.environ|dict(CARGO_NET_OFFLINE='true',RUSTUP_AUTO_INSTALL='0')
    compiler=root/'target/g7-release-compiler/isolation'
    commands=[];selections={}
    def command(name,argv,extra,expected_code=0,*,execution=False):
        argv=list(map(str,argv))
        # The supervisor owns coordination/configuration variables. Even a
        # deliberate CLI rejection must reach the frozen execution frontend,
        # not fail earlier on an inherited build-only environment override.
        environment=(execution_environment(environment=env|extra) if execution else
                     configured_environment(root, argv, env|extra))
        with (directory/(name+'.log')).open('x') as stream:
            code,seconds,outcome=run(argv,cwd=root,env=environment,stdout=stream,
                stderr=subprocess.STDOUT,timeout=1200)
        commands.append(dict(name=name,argv=argv,code=code,seconds=seconds,outcome=outcome,
                             expected_code=expected_code,
                             environment_policy='frozen-execution' if execution else 'configured-build'))
        write(directory/'commands.json',commands)
        require(code==expected_code and outcome=='finished','G7 isolation check failed: '+name)
    with exclusive():
        # The semantic-only lifecycle frontend belongs to G7 builds. Check the
        # actual host image and rejection behavior, in addition to VM LLVM.
        for mode in ('clean','T'):
            driver=build/(mode+'-off')/'driver'
            command(mode+'-host-symbols',['nm','--defined-only',driver],{})
            command(mode+'-lifecycle-rejection',[driver,'--execution-lifecycle-sequence'],{},1,execution=True)
        for mode in MODES:
            selected=read(build/(mode+'-off')/'features.json')['riscv32_vm'];selections[mode]=selected
            print('G7 COMPONENT TEST',mode,flush=True)
            command(mode+'-tests',['cargo','test','--offline','--locked','-p','riscv32_vm','--lib',
                '--no-default-features','--features',','.join(selected),'g7_','--','--test-threads=1'],
                dict(CARGO_TARGET_DIR=str(compiler/'tests')))
        for mode in ('clean','T'):
            selected=read(build/(mode+'-off')/'features.json')['riscv32_vm'];selections[mode]=selected
            target=compiler/('ir-'+mode)
            print('G7 LLVM',mode,flush=True)
            command(mode+'-ir-clean',['cargo','clean','--release','--offline','--locked','-p','riscv32_vm'],
                dict(CARGO_TARGET_DIR=str(target)))
            for stale in (target/'release/deps').glob('riscv32_vm-*.ll'):stale.unlink()
            command(mode+'-ir',['cargo','rustc',*HOST_PROFILE_ARGS,'-vv','--release','--offline','--locked',
                '-p','riscv32_vm','--lib','--no-default-features','--features',','.join(selected),
                '--','--emit=llvm-ir'],dict(CARGO_TARGET_DIR=str(target)))
            _check_compiler_settings(directory/(mode+'-ir.log'),{'riscv32_vm'})
            candidates=list((target/'release/deps').glob('riscv32_vm-*.ll'))
            require(len(candidates)==1,'G7 ambiguous LLVM output')
            ir=candidates[0].read_text();report,hot=check_ir(ir,mode,selected)
            (directory/(mode+'-vm.ll.gz')).write_bytes(gzip.compress(ir.encode(),mtime=0))
            (directory/(mode+'-hot-path-ir.txt')).write_text(hot)
            write(directory/(mode+'-isolation.json'),report)
    require(all(sha(root/n)==h for c in manifest['components'].values()
                for n,h in c['inputs']['files'].items()),'G7 isolation compiler inputs changed')
    write(directory/'manifest.json',dict(schema='txplane.e07.g7.isolation.v2',
        build_manifest_sha256=sha(build/'manifest.json'),selections=selections,
        files=inventory(directory),helper_sha256=sha(Path(__file__))))
    return verify(directory,build)


def verify(directory,build):
    directory,build=Path(directory),Path(build);manifest=read(directory/'manifest.json')
    require(manifest['schema'] in ('txplane.e07.g7.isolation.v1','txplane.e07.g7.isolation.v2') and
            manifest['build_manifest_sha256']==sha(build/'manifest.json'),'G7 isolation release binding differs')
    require(manifest['files']=={n:h for n,h in inventory(directory).items() if n not in ('manifest.json','checks.json')},
            'G7 isolation evidence changed')
    artifacts=check_build(build);source=verify_provenance(directory)
    require(all(source['files'].get(n)==h for c in artifacts['components'].values()
                for n,h in c['inputs']['files'].items()),'G7 isolation source binding differs')
    commands=read(directory/'commands.json')
    rejected={'clean-lifecycle-rejection','T-lifecycle-rejection'} \
        if manifest['schema'].endswith('.v2') else set()
    require(all(c['code']==int(c['name'] in rejected) and
                c.get('expected_code',0)==int(c['name'] in rejected) and
                c['outcome']=='finished' for c in commands),
            'G7 isolation command failed')
    host_cli=None
    if manifest['schema'].endswith('.v2'):
        for mode in ('clean','T'):
            symbols=(directory/(mode+'-host-symbols.log')).read_text()
            rejection=(directory/(mode+'-lifecycle-rejection.log')).read_text()
            require(('execution_lifecycle' in symbols)==(mode=='T'),
                    'G7 lifecycle frontend compilation differs: '+mode)
            message='unknown argument `--execution-lifecycle-sequence`' if mode=='clean' else \
                    'usage: --execution-lifecycle-sequence REQUEST.json NEW-OUTPUT.json'
            require(message in rejection,'G7 lifecycle frontend rejection differs: '+mode)
            require(any(c['name']==mode+'-lifecycle-rejection' and c['code']==1 for c in commands),
                    'G7 lifecycle rejection was not executed')
        host_cli=True
    passed={}
    for mode in MODES:
        log=(directory/(mode+'-tests.log')).read_text()
        count=component_tests(log,mode,artifacts['schema'])
        require(manifest['selections'][mode]==read(build/(mode+'-off')/'features.json')['riscv32_vm'],
                'G7 component features differ')
        passed[mode]=count
    for mode in ('clean','T'):
        _check_compiler_settings(directory/(mode+'-ir.log'),{'riscv32_vm'})
        ir=gzip.decompress((directory/(mode+'-vm.ll.gz')).read_bytes()).decode()
        report,hot=check_ir(ir,mode,manifest['selections'][mode])
        require(report==read(directory/(mode+'-isolation.json')) and
                hot==(directory/(mode+'-hot-path-ir.txt')).read_text(),'G7 LLVM isolation replay differs')
    result=dict(status='PASS',component_tests=passed,clean_isolation_pass=True,
                off_execution_probe_absent=True,performance_accepted=False)
    if host_cli is not None:result['clean_lifecycle_frontend_absent']=host_cli
    if artifacts['schema'] in RESOURCE_API_BUILDS:
        require(host_cli is True,'G7 v2 needs host isolation evidence')
        symbols=(directory/'clean-host-symbols.log').read_text()
        require('finalize_transaction_resources' not in symbols,
                'G7 resource API callback remained in clean')
        for mode in ('clean','T'):
            driver=(build/(mode+'-off')/'driver').read_bytes()
            require((b'resources_after_factory_drop' in driver)==(mode=='T'),
                    'G7 resource output fields compilation differs: '+mode)
        result['clean_api_and_resource_fields_absent']=True
    if artifacts['schema'] in DIRECT_TRANSACTION_BUILDS:
        symbols=(directory/'T-host-symbols.log').read_text()
        require(all(name not in symbols for name in
            ('ExecutionSession','ExecutionPool','CompatibilityKey','finalize_transaction_resources')),
            'G7 T retained out-of-transaction USER resource management')
        result['transaction_vm_has_no_user_resource_manager']=True
    if artifacts['schema'] in SPLIT_BOUNDARY_BUILDS:
        require('e07-execution-boundaries' not in manifest['selections']['T'],
                'G7 T retained F/P/H boundary state')
        result['transaction_vm_has_no_resumable_boundary_state']=True
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['run','verify'])
    parser.add_argument('directory',type=Path);parser.add_argument('--build',type=Path,required=True)
    args=parser.parse_args()
    result=(execute(Path(__file__).resolve().parents[3],args.directory,args.build)
            if args.action=='run' else verify(args.directory,args.build))
    write(args.directory/'checks.json',result)
    print(result)
