"""Core conformance for the statically linked G2 experiment; never timing data."""
import argparse
import json
from pathlib import Path
import re

from e07_g2_isolated_build import ROOT, inputs, settings, run_command, feature_set, sha
from e07_build import _compiler_lock
from e05_experiment import require, read, write
from performance_host import exclusive


def conformance_output(text, backend, mode, probe):
    match=re.search(r'test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',text)
    require(match is not None and int(match[1])>=465,'core conformance count incomplete')
    required=['g2_entry_rejects_projection_before_transport_mutation',
        'g2_transport_actual_backing_and_latest_return','g2_invalid_transport_is_atomic',
        'g2_transport_never_grants_ro_or_stale_view_write_authority']
    if mode=='cow':required+=['g2_cow_unique_reuses_and_real_owner_splits','g2_cow_first_write_metadata_is_probe_only']
    if mode=='cow' and probe!='off':required+=['g2_cow_probe_counts_first_write_per_owner_and_rearm']
    if mode=='copy' and backend=='plain':required+=['g2_copy_does_not_pollute_shared_source']
    rows=re.findall(r'^test (\S+) \.\.\. (.+)$',text,re.MULTILINE)
    require(all([status for test,status in rows if test.rsplit('::',1)[-1]==name]==['ok']
                for name in required),'required transport tests missing')
    return match,required


def run(backend,mode,probe,out,fixture,*,lease=None):
    require(not out.exists(),'preserve previous conformance attempt')
    out.mkdir(parents=True)
    before=inputs();host,env,configuration=settings(before)
    target=ROOT/'experiments/results/compiler-cache/e07-g2-isolated-v1/tests'/f'{backend}-{mode}-{probe}'
    env['CARGO_TARGET_DIR']=str(target)
    # These cfgs select only the #[cfg(test)] copy of the separately compiled
    # transport source. Formal build commands never inherit this environment.
    env['RUSTFLAGS']='--cfg g2_'+mode+' '+ ' '.join(
        '--check-cfg=cfg(g2_'+m+')' for m in ('copy','share','handoff','cow'))
    features=feature_set(backend,probe)
    guest=read(fixture/'manifest.json')
    kernel=fixture/'kernel.elf'
    require(guest['schema']=='txplane.r06.fixture.v1' and sha(kernel)==guest['artifacts']['kernel.elf'],
            'current-source guest kernel changed')
    write(out/'plan.json',dict(schema='txplane.g2.isolated-conformance.v1',inputs=before,
        backend=backend,mode=mode,probe=probe,features=features,
        rustflags=env['RUSTFLAGS'],compiler=host,configuration=configuration,
        kernel=dict(path=str(kernel),sha256=sha(kernel),manifest_sha256=sha(fixture/'manifest.json')),
        new_performance_sequences=0))
    try:
        with exclusive(lease=lease),_compiler_lock(target):
            run_command(out,'tests',[host['cargo']['path'],'test','--offline','--locked','-p','riscv32_vm',
                '--lib','--no-default-features','--features',','.join(features),
                'core::','--','--test-threads=1'],env)
            run_command(out,'source-kernel',[host['cargo']['path'],'test','--offline','--locked','-p','riscv32_vm',
                '--lib','--no-default-features','--features',','.join(features),
                'source_kernel_helpers_use_actual_mapped_pages','--','--ignored','--test-threads=1'],
                dict(env,TXPLANE_RISCV32_KERNEL=str(kernel)))
        text=(out/'tests.stdout').read_text()
        match,required=conformance_output(text,backend,mode,probe)
        kernel_text=(out/'source-kernel.stdout').read_text()
        require('test result: ok. 1 passed; 0 failed;' in kernel_text,'source kernel test incomplete')
        require(inputs()==before,'source changed during conformance')
        write(out/'result.json',dict(status='PASS',tests_passed=int(match[1]),tests_ignored=int(match[2]),
            tests_measured=int(match[3]),tests_filtered=int(match[4]),
            ignored_test_lines=[line for line in text.splitlines() if ' ... ignored' in line],required=required,
            source_kernel_test='PASS',source_kernel_stdout_sha256=sha(out/'source-kernel.stdout'),
            stdout_sha256=sha(out/'tests.stdout'),new_performance_sequences=0))
    except BaseException as error:
        write(out/'failure.json',dict(error=str(error),new_performance_sequences=0));raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend',choices=('plain','cow'),required=True)
    parser.add_argument('--mode',choices=('copy','share','handoff','cow'),required=True)
    parser.add_argument('--probe',choices=('off','count','trace'),default='count')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--fixture',type=Path,required=True)
    args=parser.parse_args()
    require((args.backend=='plain' and args.mode!='cow') or
        (args.backend=='cow' and args.mode!='share'),'invalid backend/transport pairing')
    run(args.backend,args.mode,args.probe,args.output.resolve(),args.fixture.resolve())
