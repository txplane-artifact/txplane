"""G3 real-guest pilot. Reuses the common transaction producer and build tooling."""
import argparse,hashlib,json,os,shutil,subprocess,sys,time,uuid
from pathlib import Path
from e07_g3_build_profile import ENV as G3_PROFILE, workspace as g3_workspace, target as g3_target, record as g3_record, llvm_tool
from e05_comp import command,write
from e05_build import reject_build_overrides
from e07_guests import materialize,bind,NAMES
from build_storage import source_identity, record_source
from configured_build import options as configured_options
ROOT=Path(__file__).resolve().parents[3]
VARIANTS=('kernel-bound','kernel-unbound','host-reference','contract-static')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
NR_POSITIONS=('kernel-builtin','kernel-module','host-reference','contract-static')
from e07_g3_providers import serialized_preparation

@serialized_preparation(ROOT)
def prepare(out,extended=False,four_positions=False,borrowed_v4=False,probe=None,*,business_only=False):
    if not borrowed_v4:raise ValueError("New placement builds require --borrowed-v4 --four-positions; replay historical V3 with its frozen artifacts/source")
    if borrowed_v4 and probe not in ('off','count','trace'):raise ValueError("V4 requires separate --probe off/count/trace")
    if borrowed_v4 and not four_positions:raise ValueError("V4 requires --four-positions")
    extended = extended or four_positions
    initial_source = source_identity(ROOT) if four_positions else None
    build_options = configured_options(ROOT, dict(recipe='g3-r04-nr-v2', probe=probe, business_only=business_only,
        compiler_profile=G3_PROFILE, security_abi=4))
    reject_build_overrides();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    compiler=ROOT/'experiments/results/compiler-cache/e07-security-v1'/str(probe);compiler.mkdir(parents=True,exist_ok=True)
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/'packer'))
    if four_positions:env.update(G3_PROFILE)
    def cmd(args,cwd=ROOT,overrides=None):
        print('E07 BUILD',len(list(out.glob('command-*.log'))),str(args[0]),flush=True)
        return command(args,cwd,out,env|(overrides or {}))
    cmd([sys.executable,'-B',ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'])
    tools=json.loads((out/'toolchains.json').read_text());assert tools['status']=='PASS'
    meta=tools['toolchains']['metadata'];env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    guest_specs=[('plain',False,None),('static',True,None)]
    if extended and not business_only:guest_specs += [('forge',True,'forge-target'),('bypass',True,'bypass-rule')]
    for tag,static,fault in guest_specs:
        work=out/('workspace-'+tag)
        members=materialize(ROOT,work,static,'v3' if four_positions else 'v2' if extended else 'v1',fault)
        if four_positions:g3_workspace(work)
        from e07_g3_trace_build import guest_markers
        guest_markers(ROOT,work,borrowed_v4 and probe=='trace')
        shutil.copyfile(ROOT/'experiments/workloads/w-security-placement-v1'/(('static' if static else 'plain')+'.lock'),work/'Cargo.lock')
        if four_positions:cmd(['cargo','generate-lockfile','--offline'],work)
        cmd(['cargo','metadata','--offline','--locked','--format-version','1'],work)
        for member in members:
            cmd(['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',f'PROJECT_NAME={member.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',f'CARGO_TARGET_DIR={compiler/"guest"}', 'CARGO_FLAGS=--offline --locked','artifacts'],member)
        for bound in ((False,) if static else (False,True)):
            bind(members,bound);name='contract-static' if static else ('kernel-bound' if bound else 'kernel-unbound')
            if fault:name='static-'+tag
            cmd(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/(name+'.bpa')])
        write(out/(tag+'-elf-sizes.json'),{m.name:{p.name:dict(bytes=p.stat().st_size,sha256=sha(p)) for p in (m/'out').glob('*.so')} for m in members})
    shutil.copyfile(out/'kernel-bound.bpa',out/'host-reference.bpa')
    guards=out/'guard-workspace';guards.mkdir()
    template=ROOT/'contract-examples/txplane_t9_serial_callback'
    shutil.copytree(template/'.cargo',guards/'.cargo');shutil.copyfile(template/'rust-toolchain.toml',guards/'rust-toolchain.toml')
    (guards/'Cargo.toml').write_text(f'''[package]
name="e07-no-reentry"
version="0.1.0"
edition="2021"
[workspace]
[lib]
path="{ROOT}/experiments/workloads/w-security-placement-v1/{"guard_v4.rs" if borrowed_v4 else "guard.rs"}"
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
    (guards/'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T'+str(linker)+'");println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");println!("cargo:rustc-link-arg=-Wl,-soname,libe07_no_reentry.so");}')
    shutil.copyfile(ROOT/'experiments/workloads/w-security-placement-v1/guard.lock',guards/'Cargo.lock')
    if four_positions:cmd(['cargo','generate-lockfile','--offline'],guards)
    cmd(['cargo','metadata','--offline','--locked','--format-version','1'],guards)
    guard_target=ROOT/'contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json'
    if four_positions:
        guard_target=g3_target(guards,guard_target)
        g3_workspace(guards)
    cmd(['cargo','build','--release','--offline','--locked','--target',guard_target,'--target-dir',compiler/'guards'],guards)
    cmd(['cargo','run','--offline','--locked','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','--target-dir',compiler/'pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack','--input',compiler/'guards/riscv32im-unknown-linux-musl/release/libe07_no_reentry.so','--output',out/'no_reentry.txar','--module-id','91','--hook-mask','1','--stack-budget','1024','--error-code','77',*(['--abi-version','4'] if borrowed_v4 else [])],ROOT/'sdk-and-tools')
    kernels=[('kernel','e07-reference-paths'),('host','e07-nr-host' if four_positions else 'e07-host'),('static','e07-nr-static' if four_positions else 'e07-static')]
    if four_positions:kernels += [('builtin','e07-nr-builtin')]
    if extended and not business_only:kernels += [('missing','e07-static-context-missing'),('corrupt','e07-static-context-corrupt')]
    if extended:kernels.append(('clean',''))
    from e07_g3_trace_build import kernel_features, audit_kernel_probes
    for tag,features in kernels:
        cmd(['make','-C',ROOT/'kernel','ABI_SUITE=7','FEATURES='+kernel_features(features,probe),f'CARGO_TARGET_DIR={compiler/"kernel"}',f'KERNEL_ELF={out/(tag+".elf")}','all'])
        log=cmd([llvm_tool(tools['toolchains'],'llvm-nm'),'-S','-C',out/(tag+'.elf.symbols.elf')])
        shutil.copyfile(log,out/(tag+'-symbols.txt'))
    audit_kernel_probes(out,probe)
    drivers=[('plain','e07-sec-trace'),('host','e07-sec-trace,e07-host')]
    if extended:drivers=[(tag+'-'+probe,'e07-sec-'+probe+((',e07-nr-host' if four_positions else ',e07-host') if tag=='host' else '')) for tag in ('plain','host') for probe in ('off','count','trace')]
    if borrowed_v4:drivers=[(tag,features) for tag,features in drivers if tag.endswith('-'+probe)]
    for tag,features in drivers:
        from e07_g3_providers import native_driver_lock, validate_native_driver
        native_target=compiler/'native'/tag
        with native_driver_lock(ROOT,native_target):
            cmd(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml','--features',features,'--bin','txplane-control-driver'],overrides={'CARGO_TARGET_DIR':str(native_target),'CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1'})
            shutil.copy2((native_target)/'release/txplane-control-driver',out/(tag+'-driver'))
            validate_native_driver(out/(tag+'-driver'), next(p for p in ('off','count','trace') if 'e07-sec-'+p in features), (['NoReentry','GrantShapeGuard'] if 'e07-host' in features.split(',') else ['NoReentry']) if tag.startswith('host') else [])
    if extended:
        for tag in ('plain','host'):shutil.copy2(out/(tag+'-'+(probe if borrowed_v4 else 'trace')+'-driver'),out/(tag+'-driver'))
    if four_positions:g3_record(out)
    if four_positions and source_identity(ROOT)!=initial_source:
        raise ValueError("source changed during four-position build; rebuild in an isolated output")
    # Preserve the exact rebuild delta, including untracked experiment sources.
    if configured_options(ROOT, {k:v for k,v in build_options.items() if k!='configuration'}) != build_options:
        raise ValueError('configuration changed during G3 build; preserve failed batch')
    write(out/'build-options.json', build_options)
    record_source(ROOT, out, initial_source)
    if four_positions:
        for tag,_,_ in guest_specs:shutil.copyfile(out/('workspace-'+tag)/'Cargo.lock',out/(tag+'-Cargo.lock'))
        shutil.copyfile(guards/'Cargo.lock',out/'guard-Cargo.lock')
    tracked=source_identity(ROOT)
    source_files={}
    snapshot=out/'source-snapshot'
    for relative in tracked:
        path=ROOT/relative
        if path.is_file():
            destination=snapshot/relative;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,destination)
            source_files[relative]=sha(destination)
    write(out/'source-snapshot.json',source_files)
    write(out/'resolved.json',dict(compiled_probe=probe if borrowed_v4 else None,security_abi=4 if borrowed_v4 else 3,provider_dispatch='formal-v2' if borrowed_v4 else 'historical-module',experiment_revision='v4-nr' if borrowed_v4 else 'v3-nr' if four_positions else 'v2' if extended else 'v1',business_only=business_only,nr_genesis='gas-only',driver_source_sha256=sha(ROOT/'experiments/support/transaction-driver/src/control.rs'),schema='txplane.e07.security-build.v1',variants=NR_POSITIONS if four_positions else VARIANTS,probe_mode='compile-fixed-off-count-trace' if extended else 'compile-fixed-trace-pilot',formal_timing_eligible=False,source=source_identity(ROOT),files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))

def check_build(build):
    v=json.loads((build/'resolved.json').read_text())
    if v['schema']!='txplane.e07.security-build.v1' or v['variants']!=list(NR_POSITIONS if v.get('experiment_revision') in ('v3-nr','v4-nr') else VARIANTS):raise ValueError('wrong E07 build')
    for name,digest in v['files'].items():
        if sha(build/name)!=digest:raise ValueError('artifact changed: '+name)
    commands=json.loads((build/'commands.json').read_text())
    if not commands or any(c['exit_code']!=0 or c['outcome']!='finished' for c in commands):
        raise ValueError('incomplete/failed build commands')
    features={arg for c in commands for arg in c['argv'] if arg.startswith('FEATURES=')}
    expected_features={'FEATURES=e07-reference-paths','FEATURES=e07-host','FEATURES=e07-static'}
    revision=v.get('experiment_revision','v1')
    if revision not in ('v1','v2','v3-nr','v4-nr'):raise ValueError('unknown E07 build revision')
    if revision in ('v2','v3-nr','v4-nr'):
        expected_features.add('FEATURES=')
        if not v.get('business_only',False):
            expected_features|={'FEATURES=e07-static-context-missing','FEATURES=e07-static-context-corrupt'}
    if revision in ('v3-nr','v4-nr'):expected_features.add('FEATURES=e07-nr-builtin')
    if revision in ('v3-nr','v4-nr'):
        expected_features.discard('FEATURES=e07-host');expected_features.discard('FEATURES=e07-static')
        expected_features.update(('FEATURES=e07-nr-host','FEATURES=e07-nr-static'))
    if revision=='v4-nr':
        from e07_g3_trace_build import kernel_features
        expected_features={'FEATURES='+kernel_features(f.removeprefix('FEATURES='),v['compiled_probe']) for f in expected_features}
    if features!=expected_features:
        raise ValueError('Kernel location compile options differ')
    return v

def request(build,variant,reps):
    kernel={'host-reference':'host','contract-static':'static','kernel-builtin':'builtin'}.get(variant,'kernel')
    package='kernel-bound' if variant in ('kernel-builtin','kernel-module') else variant
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    artifacts=dict(kernel=item(kernel+'.elf'),symbols=item(kernel+'-symbols.txt'),guest_bpa=item(package+'.bpa'),security_modules=[])
    if variant in ('kernel-bound','kernel-module','kernel-builtin','host-reference'):artifacts['security_modules']=[dict(artifact_id=59021,input=item('no_reentry.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])]
    manifest_path=Path(build)/'resolved.json'
    if manifest_path.exists():
        from e07_g3_providers import is_v4, provider_artifacts
        if is_v4(json.loads(manifest_path.read_text())) and variant in NR_POSITIONS:
            artifacts.update(provider_artifacts(build,variant,'NoReentry'))
    def step(op,i,role='sample'):
        return dict(role=role,module='e07_a',function='run',payload_hex=op.to_bytes(4,'little').hex(),objects=[],limit=100000000,transaction_id=1000+i)
    vectors=[]
    for op in (1,8,64,18,100,101):
        steps=[step(op,0,'cold'),step(1,1,'recovery')]+[step(op,i+2) for i in range(reps)]
        vectors.append(dict(id=f'op-{op}',family='e07-security',case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],probe='trace',trace_scope='security-only',setup='history',recipe=dict(steps=steps)))
    return dict(schema='txplane.control-sequence.request.v1',run_id=variant,seed=0,artifacts=artifacts,profile='quick',genesis=dict(objects=[dict(id=101,version=1,owner=42,type_id=61447,data_hex='00')],gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),vectors=vectors,contract_id='w-security-placement-v1',contract_sha256=sha(ROOT/'experiments/workloads/w-security-placement-v1/guest.rs'),plan_sha256=sha(Path(__file__)))

def run(build,out,reps):
    build=Path(build).resolve();manifest=check_build(build)
    if manifest.get('experiment_revision','v1')!='v1':raise ValueError('new revisions require their dedicated runner')
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    write(out/'build-reference.json',dict(path=str(build),sha256=sha(build/'resolved.json')))
    shutil.copyfile(Path(__file__).with_name('e07_security_oracle.py'),out/'oracle-snapshot.py')
    write(out/'sampling.json',dict(repetitions=reps,seed=0,probe='trace',oracle_sha256=sha(out/'oracle-snapshot.py'),pid=os.getpid(),allowed_cpus=sorted(os.sched_getaffinity(0))))
    for variant in VARIANTS:
        req=request(build,variant,reps);write(out/(variant+'-request.json'),req)
        binary=build/('host-driver' if variant=='host-reference' else 'plain-driver')
        command([binary,"--control-sequence",out/(variant+'-request.json'),out/(variant+'.jsonl')],ROOT,out,timeout=1800)
    return out

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','run']);p.add_argument('--output',required=True);p.add_argument('--build');p.add_argument('--extended',action='store_true');p.add_argument('--four-positions',action='store_true');p.add_argument('--borrowed-v4',action='store_true');p.add_argument('--probe',choices=('off','count','trace'));p.add_argument('--repetitions',type=int,default=3)
    p.add_argument('--business-only',action='store_true',help='build the normal call paths and the unbound calibration control')
    a=p.parse_args()
    if not 1<=a.repetitions<=60:p.error('repetitions must be 1..60')
    if a.action=='prepare':prepare(a.output,extended=a.extended,four_positions=a.four_positions,borrowed_v4=a.borrowed_v4,probe=a.probe,business_only=a.business_only)
    elif not a.build:p.error('--build required')
    else:run(a.build,a.output,a.repetitions)
if __name__=='__main__':main()


def lifecycle(args,runner):
    if args.profile=='paper':
        from e07_security_v2 import lifecycle as paper_lifecycle
        return paper_lifecycle(args,runner)
    case='E07-SEMANTIC-PLACEMENT-SEC'
    if args.profile not in ('quick','debug'):raise ValueError('G3 pilot supports quick/debug; paper admission is not closed')
    if args.dry_run or args.action=='list':
        print(json.dumps(dict(case=case,status='pilot',variants=VARIANTS,workloads=[1,8,64,'five-contracts-8'],science_pass=False,probe='trace',formal_performance_eligible=False),ensure_ascii=False,indent=2));return 0
    identity=args.run_id or ('e07-'+uuid.uuid4().hex[:12] if args.action in ('prepare','run','all') else None)
    if not identity:raise ValueError('saved E07 stages require --run-id')
    if not runner.ID.fullmatch(identity):raise ValueError('invalid run id')
    directory=runner.run_path('E07',args.profile,identity);directory.parent.mkdir(parents=True,exist_ok=True)
    build=directory/'build';raw=directory/'raw'
    if args.action in ('prepare','run','all') and not build.exists():
        directory.mkdir(exist_ok=False);prepare(build)
    if args.action=='prepare':print(str(build));return 0
    if args.action in ('run','all'):run(build,raw,3)
    if args.action not in ('run','all','verify','collect','plot'):raise ValueError('unsupported E07 stage')
    from e07_security_oracle import verify
    result=verify(raw);write(directory/'verification.json',result)
    if args.action in ('all','collect','plot'):
        from e07_security_report import report
        report(raw,directory/'report')
    print(json.dumps(dict(directory=str(directory),status=result['status'],science_pass=False)))
    return 0 if result['status']=='PASS' else 1
