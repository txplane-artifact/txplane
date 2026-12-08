"""Current-source R08 representative artifacts; callers hold the shared lease."""
import json
from pathlib import Path
import shutil

from build_storage import record_source,verify_provenance
from cargo_binary_cache import frozen_batch
from component_reuse import preflight
from e05_experiment import read,require,write
from e07_build import HOST_PROFILE_ARGS,sha
from e07_r06_build import command
from e08_group_contract import BACKENDS,PROBES


def selection(log,binary_name,backend):
    actual={};executable=None
    for line in Path(log).read_text().splitlines():
        if not line.startswith('{'):continue
        row=json.loads(line)
        if row.get('reason')!='compiler-artifact':continue
        name=row['target']['name']
        if name in ('txplane_chain','riscv32_vm','txplane_abi',binary_name):
            profile=row['profile']
            require(profile['opt_level']=='3' and not profile['test'] and not profile['debug_assertions'],
                    'E08 actual release profile differs')
            actual[name]=row['features']
        if name==binary_name and row.get('executable'):executable=Path(row['executable'])
    require(executable is not None and set(actual)=={'txplane_chain','riscv32_vm','txplane_abi',binary_name},
            'E08 compiler feature/executable evidence incomplete')
    other=next(b for b in BACKENDS if b!=backend)
    for name in ('txplane_chain','riscv32_vm'):
        require({backend,backend+'-only'}<=set(actual[name]) and
                not any(f.startswith(other) for f in actual[name]),'E08 mixed or wrong compiled backend')
    return actual,executable


def native(root,out,backend,features,*,control=False):
    out.mkdir(parents=True,exist_ok=False)
    binary='txplane-control-driver' if control else 'txplane-contract-runner'
    manifest=root/('experiments/support/transaction-driver/Cargo.toml' if control else 'Cargo.toml')
    target=root/'experiments/results/compiler-cache/r08-representatives'/('control' if control else 'chain')
    from intra_execution import digest
    target=target/digest(dict(backend=backend,features=features,control=control))[:20]
    env=dict(CARGO_TARGET_DIR=str(target),CARGO_NET_OFFLINE='true')
    argv=['cargo','build',*HOST_PROFILE_ARGS,'--release','--offline','--locked','--manifest-path',manifest,
        '--no-default-features','--features',','.join(features),'--bin',binary,
        '--message-format=json-render-diagnostics']
    if not control:argv+=['-p','txplane-chain']
    command(out,'build',argv,root=root,env=env)
    resolved, executable = selection(out/'build.stdout',binary,backend)
    shutil.copy2(executable,out/'driver')
    receipt = read(out/'build.reuse.json')
    products = {name: [sha(out/name), (out/name).stat().st_size, (out/name).stat().st_mode & 0o7777]
                for name in ('driver','build.stdout','build.stderr','build.command.json')}
    write(out/'reuse.json', dict(receipt, schema='txplane.component-reuse.v1', kind='r08-native',
                                 compiler_receipt='build.reuse.json', products=products))
    result=dict(backend=backend,features=features,resolved=resolved,binary_sha256=sha(out/'driver'),fallback=False)
    if control:
        command(out,'capabilities',[out/'driver','--capabilities'],root=root)
        result['capabilities']=read(out/'capabilities.stdout')
        require(result['capabilities']['memory_backend']==backend,'actual factory does not use selected backend')
    write(out/'manifest.json',result)
    return result


def reuse_build(origin, destination, family, probe, source):
    """Copy already sealed same-cohort artifacts; never reuse their verdicts."""
    origin, destination = Path(origin).resolve(), Path(destination).resolve()
    manifest = read(origin/'resolved.json')
    expected = {'G3':'txplane.e07.g3-mixed-build.v5', 'G4':'txplane.e07.g4-build.v2'}
    require(family in expected and manifest['schema'] == expected[family]
            and manifest['compiled_probe'] == probe, 'reused family/probe differs')
    producer=verify_provenance(origin)
    require('development_derivation' not in manifest and manifest['source'] == producer['files'],
            'reused artifacts do not belong to their original snapshot')
    from source_applicability import require_applicable
    applicability=require_applicable(producer,source,'e08-'+family+'-build')
    for name, digest in manifest['files'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts
                and (origin/name).resolve().is_relative_to(origin) and sha(origin/name) == digest,
                'reused artifact changed or escaped')
    shutil.copytree(origin,destination,ignore=shutil.ignore_patterns('target','.git','__pycache__'))
    require(all(sha(destination/name) == digest for name,digest in manifest['files'].items()),
            'copied artifact differs from frozen producer')
    write(destination/'reuse.json',dict(original_build=str(origin),manifest_sha256=sha(origin/'resolved.json'),
        source_commit=producer['base_commit'],consumer_commit=source['base_commit'],
        source_applicability=applicability,
        scope='artifact reuse only; current R08 requests and oracles run independently'))


def prepare(root,out,*,lease,reuse=None):
    from e07_g3_synthetic import prepare as mixed
    from e07_g4_build import prepare as function
    from e07_g5_current import prepare as lifetime
    from e07_g7_build import prepare as organization
    from e07_g7_semantics import prepare_fixture
    root,out=Path(root).resolve(),Path(out).resolve()
    out.mkdir();source=record_source(root,out/'source')
    reuse = {} if reuse is None else reuse
    require(set(reuse) <= {family+'-'+probe for family in ('G3','G4') for probe in PROBES},
            'unregistered representative build reuse')
    for probe in PROBES:
        if 'G3-'+probe in reuse:reuse_build(reuse['G3-'+probe],out/('G3-'+probe),'G3',probe,source)
        else:mixed(out/('G3-'+probe),probe=probe,borrowed_v4=True,mixed=True)
        if 'G4-'+probe in reuse:reuse_build(reuse['G4-'+probe],out/('G4-'+probe),'G4',probe,source)
        else:function(out/('G4-'+probe),probe=probe,lease=lease)
    lifetime(out/'G5')
    for backend in BACKENDS:
        organization(root,out/('G7-'+backend),include_clean=False,lease=lease,backend=backend)
    from e08_g7_native_tests import prepare as native_organization_tests
    native_organization_tests(root,out)
    prepare_fixture(root,out/'G7-lifecycle',out/'G7-software-mmu/kernel/kernel.elf',lease=lease)
    from e08_g6_representatives import prepare as cache
    cache(root,out/'G6')
    from intra_execution import parallel_map
    jobs=[]
    for backend in BACKENDS:
        for probe in PROBES:
            prefix='e07-sec-' if backend=='software-mmu' else 'e08-sec-'
            for family,variant,extra in (
                ('G3','plain',[]),('G3','host',['e07-mixed-host']),
                ('G4','A',['e07-function-builtin']),('G4','C',['e07-function']),
                ('G4','B',['e07-function-host'])):
                jobs.append((f'{family}-{variant}-{backend}-{probe}',backend,[prefix+probe,*extra],True,probe))
            jobs.append((f'coin-{backend}-{probe}',backend,
                [backend+'-only','coin-lifecycle-acceptance']+
                ([] if probe=='off' else ['workload-measurement']),False,probe))
            for policy in ('retain','reclaim'):
                jobs.append((f'G5-{policy}-{backend}-{probe}',backend,
                    [backend+'-only','e07-lifetime-'+policy]+
                    ([] if probe=='off' else ['workload-measurement','e07-probe-'+probe]),False,probe))
    def build_native(job):
        name,backend,features,control,probe=job
        info=native(root,out/'drivers'/name,backend,features,control=control)
        if control:require(info['capabilities']['compiled_g3_probe']==probe,'control probe capability differs')
        return info
    with frozen_batch(root, source, preflight(root)):
        parallel_map('E08-representative-drivers',jobs,build_native,phase='build',out=out)
    files={p.relative_to(out).as_posix():sha(p) for p in out.rglob('*') if p.is_file() and not p.is_symlink()}
    # Generated workspaces can have same-checkout source links; preserve their
    # target bytes before any archive is indexed.
    for path in out.rglob('*'):
        if path.is_symlink():
            target=path.resolve();require(target.is_file() and target.is_relative_to(root),'external generated link')
            data=target.read_bytes();mode=target.stat().st_mode;path.unlink();path.write_bytes(data);path.chmod(mode&0o777)
            files[path.relative_to(out).as_posix()]=sha(path)
    result=dict(schema='txplane.e08.group-build.v1',source_sha256=sha(out/'source/source.json'),files=files)
    write(out/'manifest.json',result)
    return result


def verify(out):
    out=Path(out).resolve();manifest=read(out/'manifest.json');source=verify_provenance(out/'source')
    require(manifest['schema']=='txplane.e08.group-build.v1' and sha(out/'source/source.json')==manifest['source_sha256'],
            'R08 build source binding changed')
    require(all(not Path(p).is_absolute() and '..' not in Path(p).parts and
        (out/p).resolve().is_relative_to(out) and sha(out/p)==h for p,h in manifest['files'].items()),
        'R08 frozen artifact changed')
    for directory in (out/'drivers').iterdir():
        info=read(directory/'manifest.json');binary='txplane-control-driver' if 'capabilities' in info else 'txplane-contract-runner'
        resolved,_=selection(directory/'build.stdout',binary,info['backend'])
        require(resolved==info['resolved'] and sha(directory/'driver')==info['binary_sha256'] and info['fallback'] is False,
                'R08 native producer identity changed')
    return source
