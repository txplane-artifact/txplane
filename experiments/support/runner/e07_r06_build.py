"""Small R06 build adapters over the existing configured build/toolchain policy.

Callers hold performance_host.exclusive and build from the active source tree.
"""
import os
from pathlib import Path
import shutil
import sys

from build_storage import record_source, source_identity, tool_identity
from build_workspace import prepare_guest
from configured_build import environment, options
from e05_build import reject_build_overrides
from e05_experiment import require, write
from e07_build import HOST_PROFILE_ARGS, _cargo_evidence, _check_compiler_settings, sha
from process_budget import run

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT/'scripts'))


def command(directory, label, argv, *, root=ROOT, env=None, cwd=None, timeout=1800, inherit=True):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    argv = list(map(str, argv)); cwd = Path(cwd or root)
    selected = (os.environ if inherit else {}) | (env or {})
    selected = environment(root, argv, selected, cwd=cwd)
    logs=[directory/(label+'.stdout'), directory/(label+'.stderr')]
    def execute(actual):
        with logs[0].open('x') as out, logs[1].open('x') as err:
            return run(actual, cwd=cwd, env=selected, stdout=out, stderr=err, timeout=timeout)
    from compiler_command import run as reuse_command
    code,seconds,outcome=reuse_command(root,argv,cwd,selected,logs,execute)
    write(directory/(label+'.command.json'), dict(argv=argv, cwd=str(cwd), exit_code=code,
                                                seconds=seconds, outcome=outcome))
    require(code == 0 and outcome == 'finished', 'R06 command failed; preserve logs: '+str(directory/label))


def host(directory, features, *, ir=False):
    """Release driver + actual Cargo selection; optional optimized library IR."""
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=False)
    root = ROOT
    target = ROOT/'experiments/results/compiler-cache/r06-host'/sha(root/'chain/txplane-chain/Cargo.toml')
    from intra_execution import digest
    target=target/digest(dict(features=features,ir=ir))[:20]
    env = dict(CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0')
    selection = ['-p','txplane-chain','--no-default-features','--features',','.join(features)]
    def produce():
        # Capture compiler evidence only on a component miss. Hits retain the original logs.
        command(directory,'invalidate',['cargo','clean','--release','--offline','--locked',
                                       '-p','txplane-chain','-p','riscv32_vm'],root=root,env=env)
        command(directory,'build',['cargo','build',*HOST_PROFILE_ARGS,'-vv','--release','--locked','--offline',
                *selection,'--bin','txplane-contract-runner','--message-format=json-render-diagnostics'],root=root,env=env)
        resolved, executable = _cargo_evidence(directory/'build.stdout')
        _check_compiler_settings(directory/'build.stderr',{'txplane_chain','riscv32_vm','txplane_contract_runner'})
        shutil.copy2(executable,directory/'driver')
        if ir:
            command(directory,'ir',['cargo','rustc',*HOST_PROFILE_ARGS,'--release','--offline','--locked',
                    *selection,'--lib','--','--emit=llvm-ir'],root=root,env=env)
            candidates = list((target/'release/deps').glob('txplane_chain-*.ll'))
            require(candidates,'R06 optimized Chain IR missing')
            shutil.copyfile(max(candidates,key=lambda p:p.stat().st_mtime_ns),directory/'chain.ll')
    from component_reuse import acquire
    names = ['driver'] + [label+suffix for label in ('invalidate','build',*(('ir',) if ir else ()))
                        for suffix in ('.stdout','.stderr','.command.json')]
    if ir: names.append('chain.ll')
    acquire(root,'r06-host',['chain/txplane-chain/Cargo.toml'],
            dict(features=features,ir=ir,profile=HOST_PROFILE_ARGS),
            {n:directory/n for n in names},produce,compiler_target=target,receipt=directory/'reuse.json')
    resolved, _ = _cargo_evidence(directory/'build.stdout')
    _check_compiler_settings(directory/'build.stderr',{'txplane_chain','riscv32_vm','txplane_contract_runner'})
    build_options = dict(opt_level=3,lto=True,codegen_units=1,pgo=False)
    build_options = options(root,build_options)
    record=dict(schema='txplane.r06.host-build.v1',requested=features,resolved=resolved,
                options=build_options,
                artifacts={p.name:sha(p) for p in directory.iterdir() if p.is_file()})
    write(directory/'build.json',record)
    return record


def fixture(directory, project, members, *, kernel=None, guest_features=()):
    """Build the guest and bind its artifacts to the active source."""
    from txplane_build_cache.components import preflight
    workload = {}
    if guest_features or project == 'contract-examples/txplane_ipc_object':
        from e07_g2_object_scale import SCALE_FEATURE, fixture_workload
        guest_features = guest_features or (SCALE_FEATURE,)
        workload['guest_features'] = list(guest_features)
        workload['workload'] = fixture_workload(workload)
    directory = Path(directory); directory.mkdir(parents=True,exist_ok=False)
    reject_build_overrides()
    root=ROOT
    source=record_source(root,directory/'source')
    source_manifest=directory/'source/source.json'
    from experiment_cargo import locked_metadata
    locked_metadata(root/project/'Cargo.toml')
    report=preflight(root);write(directory/'toolchains.json',report)
    metadata=report['toolchains']['metadata']
    target=ROOT/'experiments/results/compiler-cache/r06-fixtures'
    env=dict(CARGO_NET_OFFLINE='true',RUSTUP_AUTO_INSTALL='0',GEN_CONTRACT_META_NO_INSTALL='1',
        GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'],GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(target/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(target/'packer'))
    if kernel:
        shutil.copy2(kernel,directory/'kernel.elf')
    else:
        command(directory,'kernel',['make','-C',root/'kernel','ABI_SUITE=7','FEATURES=',
            f'CARGO_TARGET_DIR={target}/kernel',f'KERNEL_ELF={directory}/kernel.elf','all'],env=env,root=root)
    workspace=prepare_guest(root,root/project,directory/'work')
    reuse=[]
    from component_reuse import acquire
    for member in members:
        module=workspace/'modules'/member
        def produce():
            command(directory,member,['make','-f',root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
                f'PROJECT_NAME={member}',f'SDK_ROOT={root}/sdk-and-tools',f'MAKEFILE_DIR={module}/',
                'CARGO_FLAGS=--offline --locked'+(' --features '+','.join(guest_features) if guest_features else ''),
                'artifacts'],env=env,cwd=module,root=root)
        names=(member+'.so',member+'.so.provenance.json','package.abi',member+'_struct_layouts.yaml',
               'txplane-depend-compile.toml')
        outputs={n:module/'out'/n for n in names}
        outputs.update({member+suffix:directory/(member+suffix) for suffix in ('.stdout','.stderr','.command.json')})
        shared=[str(path.relative_to(root)) for path in (root/project).iterdir() if path.is_file()]
        reuse.append(acquire(root,'r06-guest-member',
            [project+'/modules/'+member+'/Cargo.toml','sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml'],
            dict(project=project,member=member,features=list(guest_features)),outputs,produce,report=report,
            extra=(*shared,project+'/.platform',project+'/.cargo',
                   'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
                   'contract-examples/txplane_foundation_acceptance/config_abi_v2.mk',
                   'experiments/support/runner/build_workspace.py','scripts/txplane-module-reuse.mk'),
            compiler_target=target/'metadata',receipt=directory/(member+'-reuse.json')))
        shutil.copy2(module/'out'/(member+'.so'),directory/(member+'.so'))
    pack=root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
    def package():
        command(directory,'pack',['sh',pack,'pack',*[a for m in members for a in
            ('--module',workspace/'modules'/m)],'-o',directory/'guest.bpa'],env=env,root=root)
        command(directory,'verify',['sh',pack,'verify','-i',directory/'guest.bpa'],env=env,root=root)
    hashes={m:{n:sha(workspace/'modules'/m/'out'/n) for n in
        (m+'.so',m+'.so.provenance.json','package.abi',m+'_struct_layouts.yaml','txplane-depend-compile.toml')} for m in members}
    names=['guest.bpa',*[label+suffix for label in ('pack','verify') for suffix in ('.stdout','.stderr','.command.json')]]
    reuse.append(acquire(root,'r06-guest-package',['sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml'],
        dict(members=list(members),inputs=hashes),{n:directory/n for n in names},package,report=report,
        compiler_target=target/'packer',receipt=directory/'pack-reuse.json'))
    require(source_identity(root)==source['files'],'source changed during fixture build')
    write(directory/'manifest.json',dict(schema='txplane.r06.fixture.v1',project=project,members=list(members),
        source_sha256=sha(source_manifest),configuration=options(root,{}),tools=tool_identity(report),reuse= reuse,
        **workload,
        artifacts={n:sha(directory/n) for n in ('kernel.elf','guest.bpa',*(m+'.so' for m in members))}))
