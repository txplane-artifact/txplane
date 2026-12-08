"""Retain the existing scheduler, process-fault and resource-boundary test transcripts."""
import os
import json
import shutil
from pathlib import Path
import re
import subprocess
import sys
import time

from build_storage import record_source,source_identity,source_layout,verify_provenance
from e10_contract import require
from e10_native import write
from e10_provenance import read,sha
from performance_host import exclusive
from process_budget import run as bounded_run

LIB_PARALLEL={
    'waiting_writer_reserves_all_keys_and_does_not_block_unrelated_work',
    'readers_share_but_cannot_pass_a_waiting_writer',
    'successor_starts_while_unrelated_slow_transaction_is_running',
    'missing_reservation_or_changed_last_record_fails_before_installing_anything',
    'final_gas_validation_failure_never_installs_earlier_object_changes',
    'occupied_empty_slot_and_create_collision_are_not_overwritten'}
POOL={'runtime_handshake_binds_explicit_cache_budgets_before_ready',
      'runtime_handshake_rejects_invalid_configuration_and_protocol',
      'frame_length_and_truncation_are_rejected_before_allocation',
      'rebuilding_preload_requires_identical_authority_bytes_and_padding'}
CORE={'parallel_admission_errors_preserve_state_and_allow_resubmitting_the_valid_prefix',
      'parallel_serial_equivalence_versions_rw_no_write_failure_and_full_window',
      'parallel_shared_gas_failure_then_success_preserves_fee_and_rejection_order',
      'parallel_deployment_is_an_explicit_barrier_and_refreshes_worker_catalogs',
      'single_hot_writer_is_serial_and_panic_invalidates_the_round',
      'vm_panics_and_cleanup_failures_are_deterministic_rejections'}
WORKERS={'workers_are_distinct_resident_processes_and_drop_reaps_them',
         'worker_death_fails_requests_without_respawn_and_is_reaped',
         'worker_uses_explicit_runtime_without_child_configuration_lookup',
         'worker_rejects_invalid_runtime_before_ready'}


def jobs(target):
    result=[]
    for backend in ('software-mmu','host-mmu'):
        common=['cargo','test','--release','--offline','--locked','--target-dir',str(target),
                '-p','txplane-chain','--no-default-features','--features',backend+'-only',
                '--message-format=json-render-diagnostics']
        for name,arguments,required in (
            ('parallel-lib',['--lib','parallel'],LIB_PARALLEL),
            ('process-lib',['--lib','vm::process_pool::tests'],POOL),
            ('core',['--test','core'],CORE),
            ('configuration-barrier',['--test','configuration_activation','parallel_configuration_barriers_preserve_trusted_create_capability'],
                {'parallel_configuration_barriers_preserve_trusted_create_capability'}),
            ('process-workers',['--test','process_workers'],WORKERS)):
            result.append(dict(id=backend+'-'+name,arguments=common+arguments+['--','--test-threads=1'],required=sorted(required)))
    result.append(dict(id='host-fault-context',arguments=['cargo','test','--release','--offline','--locked',
        '--target-dir',str(target),'-p','riscv32_vm','--no-default-features','--features','host-mmu,software-mmu',
        '--lib','eng002_parallel_faults','--message-format=json-render-diagnostics','--','--test-threads=1'],
        required=['eng002_parallel_faults_keep_worker_context_and_release_all_resources']))
    return result


def passed_tests(text,required):
    passed={m.group(1).split('::')[-1] for m in re.finditer(r'^test ([^\s]+) \.\.\. ok$',text,re.M)}
    totals=re.findall(r'test result: ok\. (\d+) passed; 0 failed;',text)
    require(totals and sum(map(int,totals))>0 and set(required)<=passed,
            'directed tests missing, filtered out, ignored or failed')
    require(not re.search(r'^test result: FAILED\.|^error:',text,re.M),'directed test transcript contains failure')
    return sorted(passed)


def compiler_executables(stdout):
    records={}
    for line in stdout.splitlines():
        if not line.startswith('{'):continue
        try:row=json.loads(line)
        except json.JSONDecodeError:continue
        if row.get('reason')=='compiler-artifact' and row.get('executable'):
            item=dict(path=row['executable'],target=row['target']['name'],
                      test=row['profile']['test'],features=row['features'])
            require(item['path'] not in records or records[item['path']]==item,
                    'ambiguous compiler executable')
            records[item['path']]=item
    require(sum(int(row['test']) for row in records.values())==1,
            'each directed job must identify one actual test executable')
    return [records[k] for k in sorted(records)]


def seal_executables(root,folder):
    artifacts=folder/'artifacts';artifacts.mkdir()
    rows=[]
    for number,row in enumerate(compiler_executables((folder/'stdout.log').read_text())):
        original=Path(row['path']).resolve()
        require(original.is_relative_to(Path(root).resolve()/'target') and original.is_file(),
                'compiler executable outside this checkout target')
        destination=artifacts/(str(number)+'-'+row['target'])
        shutil.copy2(original,destination)
        rows.append(row|dict(file=str(destination.relative_to(folder)),sha256=sha(destination)))
    write(folder/'artifacts.json',rows)
    return rows


def execute(root,out):
    root,out=Path(root).resolve(),Path(out).resolve();require(not out.exists(),'new directed-test directory required')
    target=root/'target'/('e10-directed-'+out.name)
    with exclusive():
        out.mkdir(parents=True);source=record_source(root,out)
        from txplane_build_cache.components import preflight
        from build_storage import tool_identity
        from configured_build import options
        write(out/'toolchains.json',preflight(root))
        write(out/'toolchain-identity.json',tool_identity(read(out/'toolchains.json')))
        write(out/'configuration.json',options(root,dict(task='E10 directed native tests')))
        schedule=jobs(target);write(out/'schedule.json',dict(root=str(root),target=str(target),jobs=schedule))
        for job in schedule:
            folder=out/job['id'];folder.mkdir()
            argv=[sys.executable,'-B',str(root/'scripts/txplane-build.py'),'run',*job['arguments']]
            write(folder/'command.json',dict(argv=argv,cwd=str(root)))
            with (folder/'stdout.log').open('xb') as stdout,(folder/'stderr.log').open('xb') as stderr:
                code,seconds,outcome=bounded_run(argv,cwd=root,env=os.environ.copy(),stdout=stdout,stderr=stderr,timeout=3600)
            write(folder/'exit.json',dict(returncode=code,seconds=seconds,outcome=outcome))
            try:seal_executables(root,folder)
            except (ValueError,OSError) as error:
                write(folder/'artifact-retention-error.json',dict(error=repr(error)))
                if code==0 and outcome=='finished':raise
            require(code==0 and outcome=='finished','directed tests failed; retained '+str(folder))
            passed_tests((folder/'stdout.log').read_text(),job['required'])
        require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],
                'source changed during directed tests')
        result=verify(root,out,source);write(out/'verification.json',result);return result


def verify(root,out,source):
    out=Path(out);observed=verify_provenance(out);schedule=read(out/'schedule.json')
    from source_applicability import require_applicable
    applicability=require_applicable(observed,source,'e10-directed',root=root)
    require(schedule['jobs']==jobs(schedule['target']),'directed test recipe/population changed')
    from build_storage import tool_identity
    require(tool_identity(read(out/'toolchains.json'))==read(out/'toolchain-identity.json'), 'directed toolchain identity differs')
    rows=[]
    for job in schedule['jobs']:
        folder=out/job['id'];attempt=read(folder/'exit.json');argv=read(folder/'command.json')['argv']
        require(attempt['returncode']==0 and attempt['outcome']=='finished' and
                argv[-len(job['arguments']):]==job['arguments'], 'directed invocation differs or failed')
        artifact_rows=read(folder/'artifacts.json')
        require([{k:v for k,v in row.items() if k not in ('file','sha256')} for row in artifact_rows]
                ==compiler_executables((folder/'stdout.log').read_text()),'test binary inventory differs')
        for row in artifact_rows:
            relative=Path(row['file'])
            require(not relative.is_absolute() and '..' not in relative.parts
                    and sha(folder/relative)==row['sha256'],'test binary identity differs')
        passed=passed_tests((folder/'stdout.log').read_text(),job['required'])
        rows.append(dict(id=job['id'],passed=passed,stdout_sha256=sha(folder/'stdout.log'),
                         stderr_sha256=sha(folder/'stderr.log'),artifacts=artifact_rows))
    result=dict(status='PASS',groups=len(rows),rows=rows,scope='native unit/integration fault and scheduler tests; business differential is separate')
    if any(observed[k]!=source[k] for k in ('files','layout','base_commit')):
        result['source_applicability']=applicability
    return result
