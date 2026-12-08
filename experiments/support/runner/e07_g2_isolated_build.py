"""Compile a mode-neutral core and separately link one G2 transport object.

This builder does not time transactions or grant performance admission. Every
attempt has its own output; failed builds and logs are retained.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from e07_build import _compiler_lock, _cargo_configuration
from e05_experiment import require, read, write
from build_storage import source_layout, prebuilt_payload
from performance_host import exclusive
from process_budget import run

ROOT = Path(__file__).resolve().parents[3]
PROFILE = ['--config','profile.release.opt-level=3','--config','profile.release.lto=false',
           '--config','profile.release.codegen-units=1']
MODES = {'plain':('copy','share','handoff'), 'cow':('copy','handoff','cow')}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def feature_set(backend, probe, object_source=False, phase_timing=False):
    result = ['software-mmu-only','e07-transport-isolated']
    if backend == 'cow': result.append('e07-cow-backend')
    if probe != 'off': result.append('e07-probe-'+probe)
    if object_source: result.append('e07-object-source')
    if phase_timing: result.append('e07-phase-timing')
    return result


def legacy_input_names(names):
    """Historical inventories stay verifiable under their original rules."""
    return sorted(n for n in names if not prebuilt_payload(n) and
        not {'target','out','__pycache__'}.intersection(Path(n).parts) and
        (n.startswith(('chain/','vm/','common/','sdk-and-tools/','scripts/'))
            or ('.cargo' in Path(n).parts and Path(n).name in ('config','config.toml'))
            or n in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','txplane.toml','txplane.local.toml',
                     'kernel/kernel_abi/src/l2/module_image_seal.rs')
            or n.startswith(('kernel/kernel_abi/src/l2/', 'kernel/txplane-kernel-abi/src/l2/', 'kernel/rbpf_abi/src/l2/'))
            or n.startswith('contract-examples/txplane_t9_serial_callback/contracts/')
            or n in ('experiments/support/runner/g2_static_transport.rs',
                     'experiments/support/runner/e07_g2_isolated_build.py',
                     'experiments/support/runner/e07_g2_link_capture.py')))


def input_names(names, *, legacy=False, root=None, included=()):
    population=legacy_input_names(names)
    if legacy:return population
    from compile_policy import select
    return sorted(select(dict.fromkeys(population),root=root,inventory=dict.fromkeys(names),included=included))


def inputs():
    names = subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'],cwd=ROOT)
    selected = input_names({os.fsdecode(n) for n in names.split(b'\0') if n},root=ROOT)
    return {n:sha(ROOT/n) for n in selected if (ROOT/n).is_file()}


def settings(before):
    # Re-freeze current tools/configuration. No old host25 artifact or cache is
    # a source of authority for an R06 build.
    import sys
    sys.path.insert(0,str(ROOT/'scripts'))
    from txplane_build_cache.components import preflight
    from e05_build import reject_build_overrides
    reject_build_overrides()
    report=preflight(ROOT)
    host,metadata=(report['toolchains'][name] for name in ('host','metadata'))
    configuration=_cargo_configuration(ROOT,before)
    env=dict(os.environ,CARGO_NET_OFFLINE='true',RUSTUP_AUTO_INSTALL='0',
        RUSTC=host['rustc']['path'],RUSTDOC=str(Path(host['rustc']['path']).with_name('rustdoc')),
        GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'],GEN_CONTRACT_META_CARGO=metadata['cargo']['path'])
    return host,env,configuration


def run_command(out, name, argv, env):
    require(not (out/(name+'.command.json')).exists(), 'command output already exists')
    write(out/(name+'.command.json'),dict(argv=list(map(str,argv)),cwd=str(ROOT),
        environment={k:v for k,v in env.items() if k.startswith(('CARGO_','GEN_CONTRACT_','G2_','RISCV_','TXPLANE_'))
                     or k in ('RUSTC','RUSTUP_AUTO_INSTALL','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS')}))
    print(name, 'START', flush=True)
    start=time.monotonic_ns()
    with (out/(name+'.stdout')).open('x') as stdout, (out/(name+'.stderr')).open('x') as stderr:
        code,seconds,outcome=run(list(map(str,argv)),cwd=ROOT,
            env=__import__("configured_build").environment(ROOT,argv,env),stdout=stdout,stderr=stderr,timeout=1800)
    write(out/(name+'.exit.json'),dict(returncode=code,elapsed_ns=time.monotonic_ns()-start,
                                     seconds=seconds,outcome=outcome))
    require(code == 0 and outcome == 'finished', name+' failed; logs retained in '+str(out))
    print(name, 'PASS', flush=True)


def build(backend,probe,out,*,lease=None,object_source=False,fat_lto=False,phase_timing=False):
    require(not out.exists(),'preserve previous build attempt')
    out.mkdir(parents=True)
    before=inputs()
    from compile_policy import metadata
    host,env,configuration=settings(before)
    target=ROOT/f'experiments/results/compiler-cache/e07-g2-isolated-v1/{backend}-{probe}{"-object-source" if object_source else ""}{"-fat" if fat_lto else ""}{"-phases" if phase_timing else ""}'
    env['CARGO_TARGET_DIR']=str(target)
    features=feature_set(backend,probe,object_source,phase_timing)
    profile=[arg.replace('profile.release.lto=false','profile.release.lto="fat"') for arg in PROFILE] if fat_lto else PROFILE
    write(out/'plan.json',dict(schema='txplane.g2.isolated-build.v1',backend=backend,probe=probe,
        inputs=before,source_layout=source_layout(ROOT,before),features=features,
        compiler_input_policy=metadata(before,{n:before[n] for n in legacy_input_names(before)}),
        compiler=host,configuration=configuration,profile=profile,public_configuration=__import__("configured_build").options(ROOT,{}),
        fat_lto=fat_lto,phase_timing=phase_timing,
        optimization_scope=('opt3/fat-LTO/cgu1 common core compiled once; only native transport object varies' if fat_lto else
                            'opt3/cgu1; cross-crate LTO disabled uniformly in isolated cohort; not a production-speed comparison'),
        output=str(out),target=str(target),new_performance_sequences=0))
    cargo=host['cargo']['path'];rustc=host['rustc']['path']
    common=[*profile,'-vv','--release','--offline','--locked','-p','txplane-chain','--no-default-features',
        '--features',','.join(features),'--message-format=json-render-diagnostics']
    try:
        with exclusive(lease=lease),_compiler_lock(target):
            run_command(out,'core',[cargo,'build',*common,'--lib'],env)
            vm=[]; feature_graph={}
            for line in (out/'core.stdout').read_text().splitlines():
                try: item=json.loads(line)
                except ValueError: continue
                if item.get('reason')=='compiler-artifact':
                    if item['target']['name'] in ('riscv32_vm','txplane_chain'):
                        feature_graph[item['target']['name']]=item['features']
                    if item['target']['name']=='riscv32_vm':
                        vm.extend(Path(p) for p in item['filenames'] if p.endswith('.rlib'))
            require(len(vm)==1,'ambiguous VM rlib')
            require(not any(f.startswith('e07-ipc-') for fs in feature_graph.values() for f in fs),
                'mode-specific feature reached common compiler')
            chain_features=set(features)|{'software-mmu','e07-reference-paths','e07-cleanup-dirty-pages','riscv32-vm'}
            vm_features=(chain_features-{'riscv32-vm'})|{'e07-transport'}
            require({k:set(v) for k,v in feature_graph.items()}==
                {'txplane_chain':chain_features,'riscv32_vm':vm_features},'neutral core feature graph mismatch')
            write(out/'core.json',dict(rlib=str(vm[0]),sha256=sha(vm[0]),features=feature_graph))
            from intra_execution import parallel_map
            def transport(mode):
                folder=out/mode;folder.mkdir()
                obj=folder/'transport.o'
                run_command(folder,'transport',[rustc,'--edition=2024','--crate-name','g2_static_transport',
                    '--crate-type=lib','--emit=obj','-C','opt-level=3','-C','codegen-units=1',
                    '-C','panic=unwind','-C','embed-bitcode=no','--cfg','g2_'+mode,
                    '--extern','riscv32_vm='+str(vm[0]),'-L','dependency='+str(vm[0].parent),
                    ROOT/'experiments/support/runner/g2_static_transport.rs','-o',obj],env)
                return mode, dict(path=str(obj),sha256=sha(obj))
            objects=dict(parallel_map("G2-transport-objects", MODES[backend], transport, phase="build", out=out))
            write(out/'objects.json',objects)
            wrapper=ROOT/'experiments/support/runner/e07_g2_link_capture.py'
            require(os.access(wrapper,os.X_OK),'link capture must be executable')
            env['G2_LINK_CAPTURE']=str(out/'link')
            run_command(out,'driver',[cargo,'rustc',*common,'--bin','txplane-contract-runner','--',
                '-C','linker='+str(wrapper),'-C','link-arg='+objects['copy']['path']],env)
            require(sha(vm[0])==read(out/'core.json')['sha256'],'VM rlib changed during final linking')
            require(inputs()==before,'registered source changed during build')
            # Preserve the unplaced copy driver only as an engineering build.
            executable=target/'release/txplane-contract-runner'
            shutil.copy2(executable,out/'unplaced-copy-driver')
        write(out/'result.json',dict(status='BUILT_NOT_ADMITTED',objects=objects,
            core=read(out/'core.json'),driver_sha256=sha(out/'unplaced-copy-driver'),new_performance_sequences=0))
    except BaseException as error:
        write(out/'failure.json',dict(error=str(error),new_performance_sequences=0))
        raise


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend',choices=MODES,required=True)
    parser.add_argument('--probe',choices=('off','count','trace'),default='off')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--object-source',action='store_true')
    parser.add_argument('--fat-lto',action='store_true')
    parser.add_argument('--phase-timing',action='store_true')
    args=parser.parse_args()
    try:
        build(args.backend,args.probe,args.output.resolve(),object_source=args.object_source,
              fat_lto=args.fat_lto,phase_timing=args.phase_timing)
    except BaseException as error:
        failure=args.output.resolve()/'failure.json'
        if args.output.is_dir() and not failure.exists():
            write(failure,dict(error=str(error),new_performance_sequences=0))
        raise
