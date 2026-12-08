"""Four-placement real GrantShape acceptance; all runs use the same public quotas."""
import argparse,json,shutil,sys
from pathlib import Path
from e07_g3_build_profile import ENV as G3_PROFILE, workspace as g3_workspace, target as g3_target, record as g3_record, llvm_tool
from e05_comp import command,write
from e07_security import ROOT,sha
from build_storage import source_identity,record_source
from configured_build import options as configured_options

# GS fixture V2 has a dense frozen entry catalog. This does not change the
# separate archived capacity fixture or reinterpret any historical raw file.
SCALES=(64,16,4,2)
def entry_for(k):
    if isinstance(k,bool) or not isinstance(k,int) or k not in SCALES:
        raise ValueError('K must be one of 2, 4, 16, 64')
    return SCALES.index(k)

def validate_points(points):
    if not points:
        raise ValueError('select at least one K/N point')
    for k,n in points:
        entry_for(k)
        if isinstance(n,bool) or not isinstance(n,int) or not 1<=n<=12:
            raise ValueError('N must be between 1 and 12')
        if k*(n+1)>512:
            raise ValueError('Grant history exceeds the common 512-row Profile')
        # Root RW provenance plus child RW publication and parent RW resume
        # for every call. Alternating source Frames cannot reuse a prior row.
        if (k//2)*(1+2*n)>256:
            raise ValueError('WriteEpoch history exceeds the common 256-row Profile (K/2)*(1+2*N)')
    if len(set(points))!=len(points):raise ValueError('duplicate K/N point')
    return points

DEFAULT_POINTS=((4,1),(16,1),(64,1),(16,8))

def generate_workspace(out,points):
    validate_points(points)
    work=out/'workspace';work.mkdir()
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    for name in ('.platform','.cargo'):shutil.copytree(template/name,work/name)
    shutil.copyfile(template/'rust-toolchain.toml',work/'rust-toolchain.toml')
    for name in ('guest.rs','rule.rs'):shutil.copyfile(ROOT/'experiments/workloads/w-grant-shape-v1'/name,work/name)
    (work/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=["modules/e07_a","modules/e07_b1"]\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    def slots(prefix,k):
        # ABI accepts the same role types for all placements. Optional GS checks
        # exact rights/source/borrow shape in addition to mandatory validity.
        return ''.join(f'\n[[{prefix}.object_slots]]\nposition={i}\ndirection="input"\npolicy_id={2 if i<k//2 else 1}\nsource="sender_provided"\nbound_state_key=0\nobject_type_id={61447 if i<k//2 else 61448}\nlayout_ref=1\n' for i in range(k))
    scales=SCALES
    for role,name in enumerate(('e07_a','e07_b1')):
        m=work/'modules'/name;(m/'src').mkdir(parents=True)
        text=f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
crate-type=["rlib","cdylib"]
[features]
static-rule=[]
[dependencies]
txplane-runtime={{path="{ROOT}/sdk-and-tools/crates/txplane-runtime"}}
[build-dependencies]
txplane-build={{path="{ROOT}/sdk-and-tools/crates/txplane-build"}}
[package.metadata.txplane]
collect=true
[package.metadata.txplane.dependencies]
txplane-runtime="0x1"
[package.metadata.txplane.contract_manifest]
schema=1
member="{name}"
member_index=0
domain_id={300+role}
creatable_object_types={([61447,61448] if role else [])}
heap_size=65536
stack_size=65536
instruction_budget=100000000
dependencies=[]
'''
        if role==0:
            for local in (61447,61448):
                text+=f'\n[[package.metadata.txplane.contract_manifest.object_type_imports]]\nlocal_type_id={local}\ndefining_contract="self::e07_b1"\ndefining_type_id={local}\n'
        for k in scales:
            prefix='package.metadata.txplane.contract_manifest.entries'
            text+=f'\n[[{prefix}]]\nname="batch_{k}"\nentry_id={entry_for(k)}\nrva_symbol="__txplane_domain_entry"\nparameters=["u32"]\nreturns=["u32"]\n'+slots(prefix,k)
        if role==0:
            for import_id,k in enumerate(scales):
                prefix='package.metadata.txplane.contract_manifest.call_imports'
                text+=f'\n[[{prefix}]]\nimport_id={import_id}\ntarget_contract="self::e07_b1"\ntarget_entry_id={entry_for(k)}\nparameters=["u32"]\nreturns=["u32"]\n'+slots(prefix,k)
        (m/'Cargo.toml').write_text(text)
        (m/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nconst ROLE:u32={role};\nmod {name} {{\n'+''.join(f'#[txplane_runtime::entry(module={name})]\npub fn batch_{k}(_:u32)->u32 {{0}}\n' for k in scales)+'}\nfn import_for(entry:u32)->u32 {match entry {'+''.join(f'{entry_for(k)}=>{i},' for i,k in enumerate(scales))+'_=>fail()}}\ninclude!("../../../guest.rs");\n')
        (m/'build.rs').write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
    g3_workspace(work)
    return work

def enable_static_rule(work):
    """Select the static consumer without erasing the generated trace rule.

    guest_markers has already selected the probe on these generated manifests;
    append the static feature to that same default list rather than defining a
    second default key. The rule copy from generate_workspace is authoritative.
    """
    for manifest in (work/'modules').glob('*/Cargo.toml'):
        text=manifest.read_text()
        if 'default=[' in text:
            text=text.replace('default=[','default=["static-rule",',1)
        else:
            text=text.replace('[features]','[features]\ndefault=["static-rule"]',1)
        manifest.write_text(text)

def make_request(build,points,negative=True):
    probe=json.loads((build/'points.json').read_text()).get('probe','trace')
    validate_points(points)
    catalog=json.loads((build/'points.json').read_text())
    families={'e07-g03-gs-points-v2':'e07-g03-grant-shape',
              'e07-g03-gs-points-v3':'e07-g03-grant-shape-registered',
              'e07-g03-gs-points-v4':'e07-g03-grant-shape-defined-writer'}
    if catalog.get('schema') not in families or catalog.get('compiled_scales')!=list(SCALES):
        raise ValueError('incompatible GS dense entry catalog')
    objects=[]
    # Separate object identity ranges let arbitrary K reuse the same state/config
    # role types. Initial configuration bytes affect every state transition.
    for i in range(32):
        for object_id,type_id,value in ((101+i,61447,10+i),(201+i,61448,1+i%3)):
            objects.append(dict(id=object_id,version=1,owner=42,type_id=type_id,data_hex=value.to_bytes(4,'little').hex()))
    vectors=[]
    for k,n in points:
        faults=(0,1,2,3) if negative else (0,)
        for fault in faults:
            name=f'GS-{k}x{n}'+(f'-rights-{fault}' if fault else '')
            refs=[dict(id=101+i,access='write') for i in range(k//2)]+[dict(id=201+i,access='read') for i in range(k//2)]
            steps=[]
            # Rejected transaction followed by normal transaction in the same
            # Factory; clean initial state per vector is driver setup=history.
            for index,control in enumerate(((fault<<16)|n,n) if fault else (n,)):
                steps.append(dict(role='sample' if index==0 else 'recovery',module='e07_a',function=f'batch_{k}',payload_hex=control.to_bytes(4,'little').hex(),objects=refs,limit=100000000,transaction_id=1000+index))
            vectors.append(dict(id=name,family=families[catalog['schema']],case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],probe=probe,trace_scope='full',setup='history',recipe=dict(steps=steps)))
    manifest_path=build/'resolved.json'
    if manifest_path.exists():
        from e07_g3_providers import is_v4
        manifest=json.loads(manifest_path.read_text())
        if is_v4(manifest):
            for vector in vectors:vector['recipe']['parameters']=dict(security_build=dict(path=str(manifest_path.resolve()),sha256=sha(manifest_path),security_abi=4))
    return dict(schema='txplane.control-sequence.request.v1',run_id='pending',seed=0,artifacts={},profile='quick',genesis=dict(objects=objects,gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),vectors=vectors,contract_id='w-grant-shape-v1',contract_sha256=sha(ROOT/'experiments/workloads/w-grant-shape-v1/guest.rs'),plan_sha256=sha(Path(__file__)))

from e07_g3_providers import serialized_preparation

@serialized_preparation(ROOT)
def prepare(source,out,resume=False,points=DEFAULT_POINTS,probe='trace',borrowed_v4=False):
    if not borrowed_v4:raise ValueError("New placement builds require --borrowed-v4; historical V3 must use frozen source/artifacts")
    validate_points(points)
    out.mkdir(parents=True,exist_ok=resume)
    initial_source=source_identity(ROOT)
    build_options = configured_options(ROOT, dict(recipe='g3-r04-gs-v3', probe=probe,
        compiler_profile=G3_PROFILE, security_abi=4))
    cache=ROOT/'experiments/results/compiler-cache/opt009'/probe
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    env.update(G3_PROFILE)
    if source is None:
        command([sys.executable,ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'],ROOT,out)
        toolchains=out/'toolchains.json'
    else:toolchains=source/'toolchains.json'
    meta=json.loads(toolchains.read_text())['toolchains']['metadata'];env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    def cmd(args,cwd=ROOT,extra=None):return command(args,cwd,out,env|(extra or {}),timeout=1800)
    work=out/'workspace'
    if not resume:
        work=generate_workspace(out,points)
        from e07_g3_trace_build import guest_markers
        guest_markers(ROOT,work,borrowed_v4 and probe=='trace')
        write(out/'points.json',dict(schema='e07-g03-gs-points-v4',points=points,probe=probe,compiled_scales=SCALES))
    elif json.loads((out/'points.json').read_text()) != dict(schema='e07-g03-gs-points-v4',points=[list(p) for p in points],probe=probe,compiled_scales=list(SCALES)):
        raise ValueError('resume GS protocol, points or probe differ')
    members=[work/'modules'/n for n in ('e07_a','e07_b1')]
    if not resume:
        for m in members:
            cmd(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline','artifacts'],m)
            p=m/'out/package.abi';data=json.loads(p.read_text())
            for r in data[0]['metadata']:
                if bytes(r['key'])==b'txplane.contract-manifest.v1':
                    e=json.loads(bytes(r['value']))
                    for entry in e['manifest']['entries']:entry['security_bindings']=[dict(binding_id=0,module_id=93,hook_mask=1,config=[])] if m.name=='e07_b1' else []
                    r['value']=list(json.dumps(e,separators=(',',':')).encode())
            p.write_text(json.dumps(data))
        pack=['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)]]
        cmd(pack+['-o',out/'bound.bpa'])
        saved=[]
        for m in members:
            p=m/'out/package.abi';saved.append((p,p.read_text()));data=json.loads(p.read_text())
            for row in data[0]['metadata']:
                if bytes(row['key'])==b'txplane.contract-manifest.v1':
                    envelope=json.loads(bytes(row['value']))
                    for entry in envelope['manifest']['entries']:entry['security_bindings']=[]
                    row['value']=list(json.dumps(envelope,separators=(',',':')).encode())
            p.write_text(json.dumps(data))
        cmd(pack+['-o',out/'unbound.bpa'])
        for p,contents in saved:p.write_text(contents)
        # Same business and positions, with the rule as the first protected-entry action.
        enable_static_rule(work)
        for m in members:
            cmd(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline','artifacts'],m)
        cmd(pack+['-o',out/'static.bpa'])
    guards=out/'guard-workspace';guards.mkdir(exist_ok=resume);template=ROOT/'contract-examples/txplane_t9_serial_callback'
    shutil.copytree(template/'.cargo',guards/'.cargo',dirs_exist_ok=resume);shutil.copyfile(template/'rust-toolchain.toml',guards/'rust-toolchain.toml')
    (guards/'Cargo.toml').write_text(f'''[package]
name="e07-grant-shape"
version="0.1.0"
edition="2021"
[workspace]
[lib]
path="{ROOT}/experiments/workloads/w-grant-shape-v1/{"guard_v4.rs" if borrowed_v4 else "guard.rs"}"
crate-type=["cdylib"]
[dependencies]
txplane-security-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-security-sdk"}}
[profile.release]
panic="abort"
opt-level="z"
lto=true
codegen-units=1
''')
    from e07_g3_trace_build import sdk_markers
    sdk_markers(guards/'Cargo.toml',borrowed_v4 and probe=='trace')
    from e07_g3_trace_build import guard_linker
    linker=guard_linker(ROOT,guards,borrowed_v4)
    (guards/'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T'+str(linker)+'");println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");println!("cargo:rustc-link-arg=-Wl,-soname,libe07_grant_shape.so");}')
    guard_target=g3_target(guards,ROOT/'contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json')
    g3_workspace(guards)
    cmd(['cargo','build','--release','--offline','--target',guard_target,'--target-dir',cache/'guards'],guards)
    cmd(['cargo','run','--offline','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','--target-dir',cache/'pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack','--input',cache/'guards/riscv32im-unknown-linux-musl/release/libe07_grant_shape.so','--output',out/'grant_shape.txar','--module-id','93','--hook-mask','1','--stack-budget','1024','--error-code','77',*(['--abi-version','4'] if borrowed_v4 else [])],ROOT/'sdk-and-tools')
    from e07_g3_trace_build import kernel_features, audit_kernel_probes
    for tag,features in [('module','e07-reference-paths'),('builtin','e07-gs-builtin'),('host','e07-gs-host'),('static','e07-gs-static')]:
        cmd(['make','-C',ROOT/'kernel','FEATURES='+kernel_features(features,probe),
             f'CARGO_TARGET_DIR={cache/"kernel"}',f'KERNEL_ELF={out/(tag+".elf")}', 'all'])
        log=cmd([llvm_tool(json.loads(toolchains.read_text())['toolchains'],'llvm-nm'),'-S','-C',out/(tag+'.elf.symbols.elf')]);shutil.copyfile(log,out/(tag+'-symbols.txt'))
    audit_kernel_probes(out,probe)
    for tag,features in [('plain','e07-sec-'+probe),('host','e07-sec-'+probe+',e07-gs-host')]:
        from e07_g3_providers import native_driver_lock, validate_native_driver
        native_target=cache/'native'/tag
        with native_driver_lock(ROOT,native_target):
            cmd(['cargo','build','--release','--offline','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml','--features',features,'--bin','txplane-control-driver','--target-dir',native_target],extra=dict(CARGO_PROFILE_RELEASE_LTO='true',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1'))
            shutil.copy2(native_target/'release/txplane-control-driver',out/(tag+'-driver'))
            validate_native_driver(out/(tag+'-driver'), probe, ['GrantShapeGuard'] if tag=='host' else [])
    write(out/'workspace-inputs.json', {str(p.relative_to(work)): sha(p) for p in sorted(work.rglob('*'))
        if p.is_file() and not any(part == 'out' or part.startswith('target') for part in p.relative_to(work).parts)})
    g3_record(out)
    if configured_options(ROOT, {k:v for k,v in build_options.items() if k!='configuration'}) != build_options:
        raise ValueError('configuration changed during G3 build; preserve failed batch')
    write(out/'build-options.json', build_options)
    if source_identity(ROOT)!=initial_source:raise ValueError('source changed during build; rerun in an isolated output')
    record_source(ROOT,out,initial_source)
    if toolchains.resolve()!=(out/'toolchains.json').resolve():shutil.copy2(toolchains,out/'toolchains.json')
    write(out/'resolved.json',dict(schema='txplane.opt009.grant-shape-build.v4',compiled_probe=probe,security_abi=4 if borrowed_v4 else 3,provider_dispatch='formal-v2' if borrowed_v4 else 'historical-module',probe_mode=probe,formal_timing_eligible=False,files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))

def run(build,base_request,out,points=DEFAULT_POINTS,negative=True,cpu=None):
    from opt009_grant_shape_oracle import verify
    out.mkdir(parents=True,exist_ok=False)
    manifest=json.loads((build/'resolved.json').read_text())
    for name,digest in manifest['files'].items():
        if sha(build/name)!=digest:raise ValueError('artifact changed: '+name)
    reports=[]
    for variant,tag in [('kernel-module','module'),('kernel-builtin','builtin'),('host-reference','host'),('contract-static','static')]:
        directory=out/variant;directory.mkdir()
        request=json.loads(base_request.read_text()) if base_request else make_request(build,points,negative);request['run_id']=variant;request['plan_sha256']=sha(Path(__file__))
        def item(n):return dict(path=str(build/n),sha256=sha(build/n))
        request['artifacts']=dict(kernel=item(tag+'.elf'),symbols=item(tag+'-symbols.txt'),guest_bpa=item('static.bpa' if tag=='static' else 'bound.bpa'),security_modules=[dict(artifact_id=59023,input=item('grant_shape.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])])
        from e07_g3_providers import is_v4, provider_artifacts
        if is_v4(manifest):request['artifacts'].update(provider_artifacts(build,variant,'GrantShapeGuard'))
        write(directory/'request.json',request)
        pin=['taskset','-c',str(cpu)] if cpu is not None else []
        command(['env','-u','TXPLANE_CACHE_ROOT',*pin,build/('host-driver' if tag=='host' else 'plain-driver'),'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
        report=verify(directory);report['placement']=variant;reports.append(report);write(directory/'verification.json',report)
    write(out/'verification.json',dict(status='PASS',profile_quota='OPT009-R1 shared wire-v4',placements=reports))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','run'],nargs='?',default='prepare');p.add_argument('--resume',action='store_true');p.add_argument('--source');p.add_argument('--output',required=True);p.add_argument('--request');p.add_argument('--points',default='4x1,16x1,64x1,16x8',help='KxN comma list; K in {2,4,16,64}, N 1..12, common quotas enforced');p.add_argument('--success-only',action='store_true');p.add_argument('--probe',choices=('off','count','trace'),default='trace');p.add_argument('--borrowed-v4',action='store_true');a=p.parse_args()
    try:points=validate_points([tuple(map(int,point.lower().split('x'))) for point in a.points.split(',')])
    except (ValueError,TypeError) as e:p.error(str(e))
    if a.action=='prepare':prepare(Path(a.source).resolve() if a.source else None,Path(a.output).resolve(),a.resume,points,a.probe,a.borrowed_v4)
    else:
        if not a.source:p.error('--source must name the prepared GS build for run')
        run(Path(a.source).resolve(),Path(a.request).resolve() if a.request else None,Path(a.output).resolve(),points,not a.success_only)
