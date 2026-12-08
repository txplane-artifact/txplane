"""Independent diagnostic artifacts for OPT-012 R07's finite catalog.

Existing G3/G4 builders own their placements. Small source fixtures reuse the
public build adapter, pinned tool identities and cross-checkout activity lease.
No current G1/G2/G5/G6/G7 performance executable is relabelled as diagnostics.
"""
import os
from pathlib import Path
import shutil

import e07_r06_build as common
from build_storage import record_source, source_identity
from build_workspace import prepare_guest
from configured_build import options
from e05_experiment import read, require, write
from e07_build import sha
from performance_host import exclusive

ROOT=common.ROOT


def artifact(path):
    return dict(path=str(path),sha256=sha(path))


def d1(directory,kernel):
    """The existing two independent T6 domains; no generated replacement guest."""
    directory.mkdir();shutil.copy2(kernel,directory/'kernel.elf')
    from txplane_build_cache.components import preflight
    report=preflight(ROOT);write(directory/'toolchains.json',report)
    metadata=report['toolchains']['metadata'];cache=ROOT/'experiments/results/compiler-cache/r07-d1'
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',
        RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'],
        GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    modules=[]
    for project,member in (('txplane_t7_entryprobe','entryprobe'),('txplane_t7_call_router','call_router')):
        work=prepare_guest(ROOT,ROOT/'contract-examples'/project,directory/project)
        module=work/'modules'/member;modules.append(module)
        common.command(directory,member,['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
            f'PROJECT_NAME={member}',f'SDK_ROOT={ROOT}/sdk-and-tools',f'MAKEFILE_DIR={module}/',
            f'CARGO_TARGET_DIR={cache}/guest','CARGO_FLAGS=--offline --locked','artifacts'],env=env,cwd=module)
    pack=ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
    common.command(directory,'pack',['sh',pack,'pack',*[arg for m in modules for arg in ('--module',m)],
        '-o',directory/'guest.bpa'],env=env)
    common.command(directory,'verify',['sh',pack,'verify','-i',directory/'guest.bpa'],env=env)
    from t6_scan import manifest_from_abi,check_entry
    manifests={m.name:manifest_from_abi(m/'out/package.abi') for m in modules}
    require(len({m['domain_id'] for m in manifests.values()})==2,'D1 requires two protection domains')
    entry=check_entry(manifests['call_router'],'call_capability')
    write(directory/'entry.json',entry)


def g5(directory,kernel):
    common.fixture(directory,'contract-examples/txplane_frame_reuse_p2',('frame_b','frame_c','root_a'),kernel=kernel)
    from e07_g5_oracle import ranges
    from e07_g5_current import budget
    from sensitive_workloads import symbol_range
    write(directory/'data-ranges.json',ranges(directory/'work'))
    write(directory/'budget.json',budget())
    write(directory/'guard-ranges.json',{name:dict(elf_sha256=sha(directory/(name+'.so')),
        **{key:symbol_range((directory/(name+'.so')).read_bytes(),symbol,kind=1) for key,symbol in
           (('data','G5_P2_DATA_GUARD'),('bss','G5_P2_BSS_GUARD'))}) for name in ('root_a','frame_b','frame_c')})
    cache=ROOT/'experiments/results/compiler-cache/r07-guard'
    cwd=ROOT/'contract-examples/txplane_perf_sensitive/security-modules'
    common.command(directory,'guard-build',['cargo','+nightly-2025-11-25','build','--release','--offline','--locked',
        '--target','.platform/riscv32im-unknown-linux-musl.json','--target-dir',cache,'-p','cost_guard'],cwd=cwd)
    shutil.copy2(cache/'riscv32im-unknown-linux-musl/release/libcost_guard.so',directory/'cost.so')
    common.command(directory,'guard-pack',['cargo','run','--offline','--locked','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml',
        '--target-dir',cache/'packer','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack',
        '--input',directory/'cost.so','--output',directory/'allow.txar','--module-id','49','--hook-mask','4',
        '--stack-budget','1024','--error-code','77','--config-hex','01000000','--target-profile','stable-v1',
        '--kernel',directory/'kernel.elf'])


def g4(directory):
    """Build only the preregistered built-in Coin loop with its diagnostic driver."""
    from e05_comp import command
    from e07_g3_build_profile import ENV, llvm_tool
    from e07_g3_trace_build import kernel_features, audit_kernel_probes
    from e07_g4_build import local_coin_workspace, pack_guest
    from txplane_build_cache.components import preflight

    directory.mkdir()
    report=preflight(ROOT)
    write(directory/'toolchains.json',report)
    tools=report['toolchains']
    metadata=tools['metadata']
    cache=ROOT/'experiments/results/compiler-cache/r07-coin'
    env=dict(ENV,CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',
        GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'],GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    def cmd(argv,cwd=ROOT):
        return command(argv,cwd,directory,env)
    features=kernel_features('e07-reference-paths','trace')
    cmd(['make','-C',ROOT/'kernel','ABI_SUITE=7','FUNCTION_LOCATION=kernel-builtin','FEATURES='+features,
         f'CARGO_TARGET_DIR={cache/"kernel"}',f'KERNEL_ELF={directory/"coin-A.elf"}','all'])
    symbols=cmd([llvm_tool(tools,'llvm-nm'),'-S','-C',directory/'coin-A.elf.symbols.elf'])
    shutil.copyfile(symbols,directory/'coin-A-symbols.txt')
    audit_kernel_probes(directory,'trace')
    # Keep the measured image free of the original guest stage markers.
    cmd(['make','-C',ROOT/'kernel','ABI_SUITE=7','FUNCTION_LOCATION=kernel-builtin','FEATURES=e07-reference-paths',
         f'CARGO_TARGET_DIR={cache/"kernel"}',f'KERNEL_ELF={directory/"coin-off.elf"}','all'])
    shutil.copyfile(directory/'coin-off.elf.symbols.elf',directory/'coin-off-symbols.elf')
    pack_guest(cmd,cache,directory,local_coin_workspace(directory),('basic_probe',),'coin.bpa')
    common.host(directory/'native',['software-mmu-only','workload-measurement','r07-stage-capacity','coin-lifecycle-acceptance'])
    shutil.copy2(directory/'native/driver',directory/'coin-diagnostic-driver')


def prepare(directory):
    directory=Path(directory).resolve()
    require(directory.is_relative_to(ROOT/'experiments/results'),'R07 build must remain in task results')
    directory.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,directory/'source');write(directory/'configuration.json',options(ROOT,dict(pgo=False,diagnostic=True)))
    with exclusive():
        common.fixture(directory/'minimal','contract-examples/txplane_perf_sensitive',('bench','depth0','depth1','depth2','depth3'))
        shutil.copyfile(directory/'minimal/kernel.elf.symbols.elf',
                        directory/'minimal/kernel-symbols.elf')
        d1(directory/'d1',directory/'minimal/kernel.elf')
        g5(directory/'g5',directory/'minimal/kernel.elf')
        from intra_execution import parallel_map
        jobs=[('ordinary',[]),('g6-bypass',['e07-artifact-cache-bypass']),
              ('g6-reuse',['e07-artifact-cache-reuse']),('g5-reclaim',['e07-lifetime-reclaim','e07-probe-trace'])]
        parallel_map('E06-diagnostic-hosts',jobs,lambda job:common.host(directory/job[0],
            ['software-mmu-only','workload-measurement','r07-stage-capacity',*job[1]],ir=job[0].startswith('g6-')),
            phase='build',out=directory)
        from e07_g3_synthetic import prepare as mixed
        mixed(directory/'g3',1024,'trace',True,mixed=True,e06_module_only=True)
        mixed(directory/'g3-off',1024,'off',True,mixed=True,e06_module_only=True)
        g4(directory/'g4')
        from e06_r07_profile import prepare as prepare_profiles
        prepare_profiles(directory)
    require(source_identity(ROOT)==source['files'],'R07 source changed while building')
    # Keep actual compiler, guest and configuration records with each source
    # bundle; the outer R00 inventory also retains all generated inputs/logs.
    artifacts={p.relative_to(directory).as_posix():sha(p) for p in directory.rglob('*')
        if p.is_file() and (p.name=='driver' or p.name.endswith('-driver') or p.suffix in ('.bpa','.elf','.txar','.so','.abi')
            or p.name in ('build.json','manifest.json','resolved.json','source.json','source.patch','toolchains.json',
                         'configuration.json','edges.json','profile-build.json','build-options.json','entry.json','data-ranges.json','guard-ranges.json','budget.json'))
        and not any(part in ('target','.git') for part in p.relative_to(directory).parts)}
    write(directory/'manifest.json',dict(schema='txplane.r07.diagnostic-build.v2',artifacts=artifacts,
        source_sha256=sha(directory/'source/source.json'),pgo=False,diagnostic=True,formal_timing_eligible=False,
        host_stage_schema='txplane.host-stages.v3'))
    return check(directory)


def check(directory):
    from build_storage import verify_provenance
    directory=Path(directory);record=read(directory/'manifest.json')
    require(record['schema'] in ('txplane.r07.diagnostic-build.v1','txplane.r07.diagnostic-build.v2') and record['diagnostic'] is True
        and record['formal_timing_eligible'] is False,'wrong diagnostic build identity')
    source=verify_provenance(directory/'source')
    require(sha(directory/'source/source.json')==record['source_sha256'],'R07 build source changed')
    for name,digest in record['artifacts'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts
            and (directory/name).resolve().is_relative_to(directory.resolve()) and sha(directory/name)==digest,
            'R07 retained diagnostic build changed: '+name)
    extended=record.get('host_stage_schema')=='txplane.host-stages.v3'
    require(extended or 'host_stage_schema' not in record,'unknown R07 stage schema')
    for name in ('ordinary','g6-bypass','g6-reuse','g5-reclaim',*(('g4/native',) if extended else ())):
        build=read(directory/name/'build.json');chain=set(build['resolved']['txplane_chain'])
        require(('r07-stage-capacity' in chain)==extended,'R07 stage capacity differs from actual driver')
        require('software-mmu-only' in chain and 'workload-measurement' in chain
            and not any(f.startswith('host-mmu') for f in chain),'diagnostic/backend compile selection differs')
        if name.startswith('g6-'):
            policy=name.removeprefix('g6-');other='bypass' if policy=='reuse' else 'reuse'
            require('e07-artifact-cache-'+policy in chain and 'e07-artifact-cache-'+other not in chain,
                'G6 diagnostic cache policy is not compile-fixed')
            require('e07-artifact-cache-count' not in chain,'G6 representative uses stage observations, not experiment counters')
    if record['schema'].endswith('.v2'):
        from e06_r07_profile import MODES,VARIANTS,VERSION
        require(read(directory/'profiles/profile-build.json')['schema']==VERSION,'missing E06 profile build')
        for variant in VARIANTS:
            for mode in MODES:
                base=directory/'profiles'/variant/mode
                require(read(base/'build.json')['binary']==sha(base/'driver'),'wrong E06 variant')
    return record
