"""G7 release artifacts, shared component cache and exact compiled identities.

A successful build grants no semantic, regression or paper qualification.
"""
from configured_build import environment as configured_environment
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from build_storage import record_source, source_identity, tool_identity, verify_provenance
from build_workspace import prepare_guest
from e05_experiment import require, read, write
from e07_build import HOST_PROFILE_ARGS, _reject_overrides, _check_compiler_settings, _cargo_evidence
from e07_g2_build import host_dependencies
from e07_g7_contract import MODES, PROBES, compiled, features, verify_build_selection
from execution_protocol import execution_environment
from performance_host import exclusive
from process_budget import run
from real_build import sha

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
from txplane_build_cache.components import Components, preflight

LEGACY_RECIPE = 'txplane.e07.g7.build.v1'
RESOURCE_API_RECIPE = 'txplane.e07.g7.build.v2'
DIRECT_T_RECIPE = 'txplane.e07.g7.build.v3'
SPLIT_BOUNDARIES_RECIPE = 'txplane.e07.g7.build.v4'
TYPED_CAPACITY_RECIPE = 'txplane.e07.g7.build.v5'
REGISTERED_RECIPE = 'txplane.e07.g7.build.v6'
RECIPE = 'txplane.e07.g7.build.v7'
PROJECT = 'contract-examples/txplane_execution_organization'
HELPERS = ('experiments/support/runner/e07_g7_build.py',
    'experiments/support/runner/configured_build.py',
    'experiments/support/runner/e07_g7_contract.py', 'experiments/support/runner/e07_r06_contract.py', 'experiments/support/runner/e07_build.py',
    'experiments/support/runner/e07_g2_build.py',
    'experiments/support/runner/build_workspace.py', 'experiments/support/runner/build_storage.py',
    'experiments/support/runner/process_budget.py', 'scripts/txplane_build_cache/',
    'scripts/build_tools/check-build-toolchains.py')


def selection(mode, probe, *, backend="software-mmu"):
    require(backend in ("software-mmu", "host-mmu"), "G7 unknown backend")
    if mode == 'clean':
        require(probe == 'off', 'G7 clean cannot enable probes')
        return [backend+'-only']
    return features(mode, probe, backend=backend)


def expected_compiled(mode, probe, *, backend="software-mmu"):
    return (dict(reference_paths=False, execution_mode='production', probe_mode='off')
            if mode == 'clean' else compiled(mode, probe, backend=backend))


def cargo_evidence(path, mode, probe, *, include_api=False, split_api=False, split_boundaries=False, backend="software-mmu"):
    actual, executable = _cargo_evidence(path)
    require(set(actual) == {'txplane_chain', 'riscv32_vm', 'txplane_abi'} and
            'host-cost-observation' not in actual['txplane_abi'], 'G7 unexpected ABI observer/features')
    resolved = {name: actual[name] for name in ('txplane_chain', 'riscv32_vm')}
    if mode == 'clean':
        require(resolved == dict(txplane_chain=sorted(['riscv32-vm', backend, backend+'-only']),
            riscv32_vm=sorted([backend, backend+'-only'])), 'G7 clean contains experiment code')
    else:
        verify_build_selection(resolved, mode, probe,split_boundaries=split_boundaries,backend=backend)
    api=[]
    for line in Path(path).read_text().splitlines():
        if line.startswith('{'):
            row=json.loads(line)
            if row.get('reason')=='compiler-artifact' and row.get('target',{}).get('name')=='chain_vm_api':
                profile=row.get('profile',{})
                require(profile.get('opt_level')=='3' and profile.get('debug_assertions') is False and
                        profile.get('test') is False,'G7 resource API release profile differs')
                api.append(row['features'])
    require(not split_api or include_api,'G7 split API identity requires its feature inventory')
    expected=[] if mode=='clean' or not include_api or (split_api and mode=='T') else ['e07-execution-resources']
    require(api==[expected],'G7 resource API feature selection differs')
    if include_api:resolved['chain_vm_api']=expected
    require(executable, 'G7 compiler did not name an executable')
    return resolved, executable


def prepare(root, directory, *, probes=PROBES, include_clean=True, lease=None, backend="software-mmu"):
    root, directory = Path(root).resolve(), Path(directory).resolve()
    _reject_overrides()
    require(backend in ("software-mmu", "host-mmu"), "G7 unknown backend")
    require(not directory.exists() and probes and len(set(probes)) == len(probes) and
            set(probes) <= set(PROBES), 'G7 invalid build destination/probes')
    directory.mkdir(parents=True)
    files = source_identity(root)
    record_source(root, directory/'provenance', files)
    report = preflight(root)
    write(directory/'toolchains.json', report)
    context = Components(root, report)
    compiler = root/'target/g7-release-compiler'
    meta = report['toolchains']['metadata']
    env = os.environ | dict(CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0', GEN_CONTRACT_META_NO_INSTALL='1', GEN_CONTRACT_META_LOCKED='1', RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=meta['rustc']['path'], GEN_CONTRACT_META_CARGO=meta['cargo']['path'],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/'packer'))
    components, variants = {}, {}

    def acquire(kind, manifests, options, target, names, produce, extra=()):
        target.mkdir(parents=True, exist_ok=False)
        identity = context.identity(kind, manifests, options, (*HELPERS, *extra))
        context.acquire(kind, manifests, options, {n:target/n for n in names}, produce,
                        (*HELPERS, *extra))
        components[str(target.relative_to(directory))] = dict(build_key=identity[0], inputs=identity[1],
            artifacts={n:sha(target/n) for n in names})

    def command(argv, target, *, cwd=root, extra=None, prefix='build'):
        argv = list(map(str, argv))
        with (target/(prefix+'.stdout')).open('x') as stdout, (target/(prefix+'.stderr')).open('x') as stderr:
            code, seconds, outcome = run(argv, cwd=cwd, env=configured_environment(root, argv, env|(extra or {}), cwd=cwd), stdout=stdout,
                stderr=stderr, timeout=1800)
        write(target/(prefix+'.command.json'), dict(argv=argv, cwd=str(cwd), code=code,
            outcome=outcome, seconds=seconds))
        require(code == 0 and outcome == 'finished', 'G7 build failed; retained: '+str(target/prefix))

    with exclusive(lease=lease):
        kernel = directory/'kernel'
        acquire('kernel-g7-release', ['kernel/Cargo.toml'], dict(suite=7, features='', profile='release-lto'),
            kernel, ('kernel.elf','build.stdout','build.stderr','build.command.json'),
            lambda: command(['make','-C',root/'kernel','ABI_SUITE=7','FEATURES=',
                f'CARGO_TARGET_DIR={root}/kernel/target',f'KERNEL_ELF={kernel}/kernel.elf','all'],kernel),
            extra=('kernel/Makefile','kernel/scripts/','kernel/linker/'))
        guest = directory/'guest'
        guest_names = ['guest.bpa']
        for prefix in [*('module-'+m for m in ('g7_a','g7_b','g7_c')), 'pack', 'verify']:
            guest_names += [prefix+s for s in ('.stdout','.stderr','.command.json')]
        def build_guest():
            workspace = prepare_guest(root, root/PROJECT, directory/'guest-work')
            for member in ('g7_a','g7_b','g7_c'):
                module = workspace/'modules'/member
                command(['make','-f',root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
                    f'PROJECT_NAME={member}',f'SDK_ROOT={root}/sdk-and-tools',f'MAKEFILE_DIR={module}/',
                    'CARGO_FLAGS=--offline --locked','artifacts'],guest,cwd=module,prefix='module-'+member)
            pack = root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
            command(['sh',pack,'pack',*[x for m in ('g7_a','g7_b','g7_c') for x in
                ('--module',workspace/'modules'/m)],'-o',guest/'guest.bpa'],guest,prefix='pack')
            command(['sh',pack,'verify','-i',guest/'guest.bpa'],guest,prefix='verify')
        acquire('guest-g7-release',[PROJECT+'/Cargo.toml','sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml',
            'sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml'],dict(tools=tool_identity(report)),guest,
            guest_names,build_guest,extra=(PROJECT,'contract-examples/txplane_foundation_acceptance/',
                'kernel/kernel_abi/src/l2/'))
        selections = ([('clean','off')] if include_clean else []) + [(m,p) for p in probes for m in MODES]
        def build_host(pair):
            mode,probe=pair
            name = mode+'-'+probe
            target = directory/name
            host_target=compiler/'host'/backend/name
            before_records=len(context.records)
            options = dict(features=selection(mode,probe,backend=backend), defaults=False, profile='release',
                opt_level=3, lto=True, codegen_units=1)
            host_extra = ('kernel/kernel_abi/src/l2/',)
            def host():
                # Component hits are content-addressed. On a miss, invalidate
                # these two mutable Cargo packages: copied/frozen sources can
                # have older mtimes than a different variant's cached binary.
                command(['cargo','clean','--release','--offline','--locked','-p','txplane-chain',
                    '-p','riscv32_vm'],target,extra=dict(CARGO_TARGET_DIR=str(host_target)),prefix='invalidate')
                command(['cargo','build',*HOST_PROFILE_ARGS,'-vv','--release','--offline','--locked',
                    '-p','txplane-chain','--no-default-features','--features',','.join(options['features']),
                    '--bin','txplane-contract-runner','--message-format=json-render-diagnostics'],target,
                    extra=dict(CARGO_TARGET_DIR=str(host_target)))
                resolved,exe = cargo_evidence(target/'build.stdout',mode,probe,include_api=True,split_api=True,split_boundaries=True,backend=backend)
                _check_compiler_settings(target/'build.stderr', {'txplane_chain','riscv32_vm','txplane_contract_runner'})
                _, inputs = context.identity('host-g7-release', ['chain/txplane-chain/Cargo.toml'],
                    options, (*HELPERS, *host_extra))
                registry={}
                dependencies = host_dependencies(root, host_target, inputs['files'],
                                                 registry_record=registry, cargo_output=target/'build.stdout')
                write(target/'dependencies.json', dependencies)
                write(target/'registry-dependencies.json',registry)
                shutil.copy2(exe,target/'driver')
                result=subprocess.check_output([target/'driver','--execution-organization-sequence','--capabilities'],
                    cwd=root,env=execution_environment(),text=True)
                require(json.loads(result)['compiled']==expected_compiled(mode,probe,backend=backend), 'G7 binary capabilities differ')
                write(target/'capabilities.json',json.loads(result))
                write(target/'features.json',resolved)
            print('G7 BUILD',name,flush=True)
            acquire('host-g7-release',['chain/txplane-chain/Cargo.toml'],options,target,
                ('driver','build.stdout','build.stderr','build.command.json','capabilities.json','features.json',
                 'invalidate.stdout','invalidate.stderr','invalidate.command.json','dependencies.json','registry-dependencies.json'),
                host,extra=host_extra)
            return (name,dict(mode=mode,probe=probe,driver=name+'/driver',sha256=sha(target/'driver')),
                    components[name],context.records[before_records:])
        from intra_execution import parallel_map
        for name,variant,component,records in parallel_map('E07-G7-hosts-'+backend,selections,build_host,phase='build',out=directory):
            variants[name]=variant;components[name]=component
            # Fork-local cache records are merged by the parent only.
            for row in records:
                if row not in context.records:context.records.append(row)
    require(all(sha(root/n)==h for c in components.values() for n,h in c['inputs']['files'].items()),
            'G7 compilation inputs changed')
    manifest=dict(schema=RECIPE, memory_backend=backend, probes=list(probes), include_clean=include_clean,
        variants=variants, components=components,
        cache_records=context.records, semantic_accepted=False, performance_accepted=False)
    write(directory/'manifest.json',manifest)
    check_build(directory)
    return manifest


def check_build(directory):
    directory=Path(directory)
    manifest=read(directory/'manifest.json')
    require(manifest['schema'] in (LEGACY_RECIPE,RESOURCE_API_RECIPE,DIRECT_T_RECIPE,SPLIT_BOUNDARIES_RECIPE,TYPED_CAPACITY_RECIPE,REGISTERED_RECIPE,RECIPE), 'G7 build schema differs')
    backend=manifest.get('memory_backend','software-mmu')
    require(backend in ('software-mmu','host-mmu') and
            (manifest['schema']==RECIPE or backend=='software-mmu'), 'G7 backend/schema differs')
    probes=manifest['probes']
    require(probes and len(set(probes))==len(probes) and set(probes)<=set(PROBES) and
            type(manifest['include_clean']) is bool, 'G7 invalid build inventory')
    expected={m+'-'+p for m in MODES for p in probes}
    if manifest['include_clean']:
        expected.add('clean-off')
    require(set(manifest['variants'])==expected and
            set(manifest['components'])==expected|{'kernel','guest'}, 'G7 incomplete build inventory')
    source=verify_provenance(directory/'provenance')
    for name,component in manifest['components'].items():
        require(all(not Path(n).is_absolute() and '..' not in Path(n).parts
                    for n in component['artifacts']), 'G7 invalid artifact path')
        require(all(source['files'].get(n)==h for n,h in component['inputs']['files'].items()),
                'G7 component/source identity differs')
        require(all(sha(directory/name/n)==h for n,h in component['artifacts'].items()),
                'G7 build artifact modified')
    for name,variant in manifest['variants'].items():
        mode,probe=variant['mode'],variant['probe']
        require(name==mode+'-'+probe and variant['driver']==name+'/driver' and
                variant['sha256']==sha(directory/variant['driver']), 'G7 executable identity differs')
        resolved,_=cargo_evidence(directory/name/'build.stdout',mode,probe,
                                 include_api=manifest['schema']!=LEGACY_RECIPE,
                                 split_api=manifest['schema'] in (DIRECT_T_RECIPE,SPLIT_BOUNDARIES_RECIPE,TYPED_CAPACITY_RECIPE,REGISTERED_RECIPE,RECIPE),
                                 split_boundaries=manifest['schema'] in (SPLIT_BOUNDARIES_RECIPE,TYPED_CAPACITY_RECIPE,REGISTERED_RECIPE,RECIPE),backend=backend)
        dependencies = read(directory/name/'dependencies.json')
        require(dependencies and set(dependencies) <= manifest['components'][name]['inputs']['files'].keys(),
                'G7 compiler dependency binding absent')
        _check_compiler_settings(directory/name/'build.stderr',
                                 {'txplane_chain','riscv32_vm','txplane_contract_runner'})
        require(read(directory/name/'features.json')==resolved and
                read(directory/name/'capabilities.json')['compiled']==expected_compiled(mode,probe,backend=backend),
                'G7 resolved manifest differs')
    return manifest
