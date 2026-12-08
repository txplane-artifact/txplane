"""E05 fixed-profile OFAT adapter over the real T9 serial callback guests."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from process_budget import run as supervised

from real_evidence import file_digest, require

BINDINGS = ('base', 'callback', 'reentry-entry', 'reentry-contract', 'reentry-domain', 'grant', 'effect', 'all-bound')
MODULES = ('lending_market', 'lending_market_peer', 'liquidation_adapter', 'liquidation_adapter_alt_contract', 'liquidation_adapter_alt_domain')
BUILD_OPTIONS = dict(suite=7, features="software-mmu-only,workload-measurement,foundation-e2e",
                     kernel_features="security-evidence", profile="release", offline=True, locked=True)
RECIPE = "e05-composition-v4"
SCENARIOS = {
    'no-callback': 46, 'callback': 0, 'wrong-caller-contract': 4,
    'wrong-caller-domain': 5, 'wrong-caller-entry': 6, 'recursive-callback': 21,
    'withdraw': 2, 'same-domain-member': 23, 'same-domain-direct': 20,
    'grant-count': 30, 'grant-rights': 31, 'effect-outside': 33,
    'private-a1': 40, 'private-b1': 41, 'callback-panic': 7,
    'deep-callback': 8, 'out-of-gas': 44, 'repeated-callback': 45,
    'forged-context': 0x015b00fe,
}

def write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


DRIVER_LAUNCH_SETTINGS = ('TXPLANE_CACHE_ROOT', 'TXPLANE_ACTIVITY_LOCK', 'TXPLANE_PERF_CPU',
                          'TXPLANE_PLOT_PYTHON', 'TXPLANE_CLOC_BIN', 'TXPLANE_STABLE_RESULTS', 'TXPLANE_STRICT_SOURCE',
                          'TXPLANE_WORKSPACE_ROOT', 'TXPLANE_ACCEPTANCE_CACHE_ROOT', 'TXPLANE_ARTIFACT_CACHE_DIR',
                          'TXPLANE_DATA_ROOT', 'TXPLANE_BUILD_ROOT', 'TXPLANE_RESULT_ROOT', 'TXPLANE_STORAGE_SELECTION',
                          'TXPLANE_CONFIG_PYTHON', 'TXPLANE_DESIGN_DOCS', 'TXPLANE_EXPERIMENT_PYTHON',
                          'TXPLANE_EXPERIMENT_LEASE', 'TXPLANE_TIMING_LOG', 'TXPLANE_TIMING_CONTEXT',
                          'TXPLANE_REUSE_ROOTS','TXPLANE_ARTIFACT_POLICY',
                          'TXPLANE_INTRA_MODE','TXPLANE_INTRA_CHILD','TXPLANE_INTRA_WORKERS',
                          'TXPLANE_INTRA_MEASUREMENT_WORKERS','TXPLANE_INTRA_QUALIFICATION',
                          'TXPLANE_INTRA_MEMORY_BYTES','TXPLANE_INTRA_WORKER_MEMORY_BYTES',
                          'TXPLANE_INTRA_IO_SLOTS','TXPLANE_BUILD_JOBS','TXPLANE_ACCEPTANCE_BUILD_JOBS',
                          'TXPLANE_CONFIG_BUILD_JOBS','TXPLANE_COMPONENT_JOBS','TXPLANE_TEST_JOBS')
DRIVER_LAUNCH_SETTINGS += ('TXPLANE_INTRA_WINDOW_DIRECTORY','TXPLANE_INTRA_WINDOW_GROUP','TXPLANE_INTRA_WINDOW_SCOPE')
DRIVER_LAUNCH_SETTINGS += ('TXPLANE_INTRA_POLICY','TXPLANE_INTRA_PROOFS','TXPLANE_INTRA_CONTRACT',
                          'TXPLANE_INTRA_STATUS','TXPLANE_INTRA_QUALIFICATION_ROOT','TXPLANE_SCHEDULE_AUTHORITY')


def strip_build_parallelism(environment):
    """Scheduling overrides are not transaction semantics; keep other overrides."""
    if 'TXPLANE_CONFIG_CLI' in environment:
        overrides=json.loads(environment['TXPLANE_CONFIG_CLI'])
        if isinstance(overrides,dict):
            remaining={k:v for k,v in overrides.items() if k not in {
                'build.parallelism.build_jobs','build.parallelism.component_jobs','build.parallelism.test_jobs'}}
            if remaining:environment['TXPLANE_CONFIG_CLI']=json.dumps(remaining,sort_keys=True)
            else:environment.pop('TXPLANE_CONFIG_CLI')


def command(argv, root, output, env=None, timeout=1800):
    from configured_build import environment
    selected_env = environment(Path(__file__).resolve().parents[3], argv, os.environ | (env or {}), cwd=root)
    argv=list(map(str,argv))
    if len(argv) >= 4 and argv[-3] in ('--control-sequence', '--coin-sequence',
                                       '--execution-lifecycle-sequence'):
        # Locks, build storage, interpreter and CPU selection belong to the
        # launcher. The driver still sees and rejects unknown semantic overrides.
        for selector in DRIVER_LAUNCH_SETTINGS:
            if selector not in (env or {}):
                selected_env.pop(selector, None)
        strip_build_parallelism(selected_env)
    log = output / f'command-{len(list(output.glob("command-*.log"))):03}.log'
    tool = Path(argv[0]).name
    split = (tool == 'cargo' or tool in ('nm','llvm-nm','llvm-objdump') or '--capabilities' in argv)
    logs = [log, log.with_suffix('.stderr')] if split else [log]
    def execute(actual):
        with log.open('xb') as stream, (logs[1].open('xb') if split else nullcontext(stream)) as err:
            return supervised(actual, cwd=root, env=selected_env,
                stdout=stream, stderr=err, timeout=timeout)
    from compiler_command import run as reuse_command
    code,elapsed,outcome=reuse_command(Path(__file__).resolve().parents[3],argv,root,selected_env,logs,execute)
    record=output/'commands.json'
    commands=json.loads(record.read_text()) if record.exists() else []
    commands.append(dict(argv=argv,cwd=str(root),environment=env or {},exit_code=code,
                         elapsed_seconds=elapsed,outcome=outcome,log=log.name,**({'stderr':logs[1].name} if split else {})))
    write(record,commands)
    require(code == 0 and outcome == 'finished', f'E05 command failed ({outcome}/{code}): {", ".join(map(str,logs))}')
    return log


def symbol_tool(report):
    """Use the pinned Kernel toolchain, never an incidental system llvm-nm."""
    kernel = report['toolchains']['kernel']
    path = Path(kernel['sysroot']) / 'lib/rustlib' / kernel['rustc']['host'] / 'bin/llvm-nm'
    require(path.is_file() and os.access(path, os.X_OK), f'E05 pinned llvm-nm missing: {path}')
    return dict(path=str(path), sha256=file_digest(path))


def prepare(root, output):
    from build_storage import artifact_cache, cache_key, source_identity, source_layout, tool_identity
    from configured_build import options
    from e05_build import compilation_inputs, legacy_compilation_inputs, reject_build_overrides
    from compile_policy import metadata, importer
    root, output = Path(root).resolve(), Path(output).resolve()
    require(not output.exists(), 'COMP build destination already exists')
    reject_build_overrides()
    output.parent.mkdir(parents=True, exist_ok=True)
    inputs = compilation_inputs(source_identity(root), root=root)
    layout = source_layout(root, inputs)
    build_options = options(root, BUILD_OPTIONS)
    with tempfile.TemporaryDirectory(prefix='e05-comp-', dir=output.parent) as temporary:
        temporary = Path(temporary)
        subprocess.run([sys.executable, '-B', str(root / 'scripts/build_tools/check-build-toolchains.py'),
                        '--output', str(temporary / 'toolchains.json')], cwd=root,
                       check=True, stdout=subprocess.DEVNULL)
        report = json.loads((temporary / 'toolchains.json').read_text())
        report['linker']['e05-llvm-nm'] = symbol_tool(report)
        tools = tool_identity(report)
        key = cache_key(RECIPE, inputs, tools, build_options, layout)
        cache = root / 'experiments/results/build-cache' / RECIPE / key
        def inventory(directory):
            return {p.relative_to(directory).as_posix():file_digest(p) for p in directory.rglob('*')
                    if p.is_file() and p.name != 'artifacts.json'}
        def finalize(directory):
            (directory/'artifacts.json').write_text(json.dumps(inventory(directory), sort_keys=True, indent=2)+'\n')
        policy = metadata(inputs, legacy_compilation_inputs(source_identity(root)))
        reuse = importer(cache, check_build, inputs, layout, tools, build_options, policy,
                         read_inventory=lambda d,r:{n:h for n,h in json.loads((d/'artifacts.json').read_text()).items()
                                                    if n != 'manifest.json'},
                         inventory_exclusions=('artifacts.json',), finalize=finalize)
        with artifact_cache(cache, check_build, reuse=reuse) as (products, hit):
            if not hit:
                work = temporary / 'build'
                try:
                    _build(root, work)
                except BaseException:
                    if work.exists():
                        failed = output.with_name(output.name + '-failed-' + uuid.uuid4().hex[:8])
                        shutil.move(str(work), failed)
                        print(f'E05 COMP failed build logs retained: {failed}', file=sys.stderr, flush=True)
                    raise
                require(check_build(work)['key'] == key, 'E05 COMP build source/tools changed')
                shutil.copytree(work, products, dirs_exist_ok=True)
            require(check_build(products)['key'] == key, 'E05 COMP cached build does not match current inputs')
            require(compilation_inputs(source_identity(root), root=root) == inputs and source_layout(root, inputs) == layout,
                    'E05 COMP source changed during cache selection')
            shutil.copytree(products, output)
    print(f"E05 COMP build cache {'HIT' if hit else 'PUBLISHED'} {key}", flush=True)
    return output


def _build(root, output):
    output=Path(output).resolve()
    require(not output.exists(),'COMP build destination already exists')
    try:
        return _prepare(root,output)
    finally:
        # Preserve failed command logs, never source symlinks in a sealed batch.
        for name in ('workspace','guard-workspace','txplane_t7_reentry_pair','modules','bindings'):
            path=output/name
            if path.exists(): shutil.rmtree(path)


def _prepare(root, output):
    from build_workspace import prepare_guest
    from control_build import build_guards, GUARDS
    from e05_build import reject_build_overrides
    reject_build_overrides()
    root, output = Path(root).resolve(), Path(output).resolve()
    from build_storage import source_identity, source_layout, tool_identity, cache_key
    from configured_build import options
    from e05_build import compilation_inputs, legacy_compilation_inputs
    from compile_policy import metadata
    inputs = compilation_inputs(source_identity(root), root=root)
    layout = source_layout(root, inputs)
    build_options = options(root, BUILD_OPTIONS)
    output.mkdir(parents=True, exist_ok=True)
    compiler=root/'experiments/results/compiler-cache/e05-comp-v1'
    fixture = root / 'contract-examples/txplane_t9_serial_callback'
    env = {'CARGO_NET_OFFLINE': 'true', 'TXPLANE_T9_SUITE': '7',
           'GEN_CONTRACT_META_NO_INSTALL':'1','GEN_CONTRACT_META_LOCKED':'1','RISCV_TOOLCHAIN_MODE':'check',
           'GEN_CONTRACT_META_BUILD_TARGET_DIR':str(compiler/'metadata'),
           'RUST_BPA_PACK_BUILD_TARGET_DIR':str(compiler/'packer')}
    def invoke(argv,cwd=root,overrides=None):
        return command(argv,cwd,output,env | (overrides or {}))
    import sys
    invoke([sys.executable,'-B',root/'scripts/build_tools/check-build-toolchains.py','--output',output/'toolchains.json'])
    tools=json.loads((output/'toolchains.json').read_text());require(tools['status']=='PASS','toolchain preflight failed')
    tools['linker']['e05-llvm-nm'] = symbol_tool(tools)
    write(output / 'toolchains.json', tools)
    meta=tools['toolchains']['metadata']
    env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    guest=prepare_guest(root,fixture,output/'workspace')
    shutil.copytree(root/'contract-examples/txplane_t7_reentry_pair/.platform',
                    output/'txplane_t7_reentry_pair/.platform')
    for name in MODULES:
        module=guest/'modules'/name
        invoke(['make','-f',root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
                f'PROJECT_NAME={name}',f'SDK_ROOT={root/"sdk-and-tools"}',f'MAKEFILE_DIR={module}/',
                f'CARGO_TARGET_DIR={compiler/"guest"}', 'CARGO_FLAGS=--offline --locked','artifacts'],module)
    shutil.copytree(guest/'modules',output/'modules',ignore=shutil.ignore_patterns('target','deps','target-gen-meta'))
    security=output/'security-modules';security.mkdir()
    from component_reuse import acquire,record_commands
    import inspect
    guard_outputs={name+'.txar':security/(name+'.txar') for name,*_ in GUARDS}
    guard_outputs.update({'guards.lock':security/'guards.lock',
        'fault_probe.so':compiler/'guards/riscv32im-unknown-linux-musl/release/libfault_probe.so',
        'compiler.json':output/'guard-compiler.json'})
    acquire(root,'e05-guard-set',['sdk-and-tools/crates/txplane-security-sdk/Cargo.toml',
            'contract-examples/txplane_t9_serial_callback/contracts/Cargo.toml',
            'sdk-and-tools/crates/txplane-kernel-module/Cargo.toml'],
        dict(guards=GUARDS,recipe=inspect.getsource(build_guards)),guard_outputs,
        lambda:record_commands(output,'guard-compiler.json',lambda:
            build_guards(root,output/'guard-workspace',security,compiler,invoke)),report=tools,
        extra=('contract-examples/txplane_t9_serial_callback/security-modules',
               'contract-examples/txplane_t9_serial_callback/fixture_codes.rs',
               'contract-examples/txplane_t9_serial_callback/.cargo',
               'contract-examples/txplane_t9_serial_callback/rust-toolchain.toml',
               'contract-examples/txplane_control_security/guards.lock',
               'contract-examples/txplane_t7_entryprobe_v2/.platform',
               'contract-examples/txplane_t7_reentry_pair/.platform'),
        compiler_target=compiler/'guards',receipt=output/'guard-reuse.json')
    # T9 invalid-return counterexample replaces module 92, with identical admission identity.
    invoke(['cargo','run','--offline','--locked','--quiet','--manifest-path',root/'sdk-and-tools/Cargo.toml',
        '--target-dir',compiler/'security-pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack',
        '--input',compiler/'guards/riscv32im-unknown-linux-musl/release/libfault_probe.so',
        '--output',security/'fault_probe.txar','--module-id',92,'--hook-mask',1,'--stack-budget',1024])
    # The composition oracle watches the SEV1 effect-check boundary symbol.
    invoke(['make', '-C', root / 'kernel', 'ABI_SUITE=7', 'FEATURES=security-evidence', 'STRIP=',
             f'CARGO_TARGET_DIR={compiler/"kernel"}',f'KERNEL_ELF={output / "kernel.elf"}', 'all'])
    log = invoke(['cargo', 'test', '--offline', '--locked', '--release', '-p', 'txplane-chain',
                  '--no-default-features', '--features', BUILD_OPTIONS['features'], '--test', 'serial_callbacks', '--no-run',
                  '--message-format=json'],overrides={'CARGO_TARGET_DIR':str(root/'experiments/results/compiler-cache/e05-v1/host')})
    binaries = []
    for line in log.read_text().splitlines():
        if not line.startswith('{'): continue
        row = json.loads(line)
        if row.get('reason') == 'compiler-artifact' and row.get('executable') and row['target']['name'] == 'serial_callbacks':
            binaries.append(row['executable'])
    require(len(binaries) == 1, 'E05 producer binary not found')
    shutil.copy2(binaries[0], output / 'producer')
    build_bindings(root, output, env)
    # Generated manifests/source links are build-only; batches retain closed artifacts.
    for name in ('workspace','guard-workspace','txplane_t7_reentry_pair','modules','bindings'):
        if (output/name).exists():shutil.rmtree(output/name)
    require(compilation_inputs(source_identity(root), root=root) == inputs and source_layout(root, inputs) == layout,
            'E05 COMP compilation source changed during build')
    tools = tool_identity(tools)
    write(output / 'manifest.json', dict(recipe=RECIPE, inputs=inputs, layout=layout,
        tools=tools, options=build_options, compiler_input_policy=metadata(inputs, legacy_compilation_inputs(source_identity(root))), key=cache_key(RECIPE, inputs, tools, build_options, layout)))
    write(output / 'artifacts.json', {str(p.relative_to(output)): file_digest(p)
          for p in sorted(output.rglob('*')) if p.is_file() and p.name != 'artifacts.json'})
    return output


def check_build(output):
    from build_storage import cache_key, tool_identity
    from configured_build import recipe_matches
    output = Path(output)
    value = json.loads((output / 'manifest.json').read_text())
    paths = list(output.rglob('*'))
    require(not any(p.is_symlink() for p in paths), 'E05 COMP build contains a symlink')
    actual = {p.relative_to(output).as_posix(): file_digest(p) for p in paths
              if p.is_file() and p != output / 'artifacts.json'}
    require(actual == json.loads((output / 'artifacts.json').read_text()), 'E05 COMP build artifacts changed')
    if 'compiler_reuse_origin' in value:
        require(value.get('files') == {n:h for n,h in actual.items() if n != 'manifest.json'},
                'E05 COMP reused product inventory changed')
    require(value.get('recipe') == RECIPE and recipe_matches(value.get('options'), BUILD_OPTIONS)
            and value['key'] == cache_key(RECIPE, value['inputs'], value['tools'], value['options'], value['layout']),
            'E05 COMP build identity changed')
    commands = json.loads((output / 'commands.json').read_text())
    require(commands and all(c['exit_code'] == 0 and c['outcome'] == 'finished' for c in commands),
            'E05 COMP incomplete build commands')
    report = json.loads((output / 'toolchains.json').read_text())
    require(report['status'] == 'PASS' and tool_identity(report) == value['tools'],
            'E05 COMP toolchain identity changed')
    required = {'producer', 'kernel.elf', 'toolchains.json',
        *[b + '.bpa' for b in (*BINDINGS, 'reverse-order', 'invalid-return')],
        *['security-modules/' + n + '.txar' for n in
          ('no_reentry', 'callback_topology_guard', 'grant_shape_guard', 'effect_commitment_guard', 'fault_probe')]}
    require(required <= actual.keys() and value['tools']['linker'].get('e05-llvm-nm'),
            'E05 COMP build products or pinned symbol tool missing')
    from compile_policy import verify_origin
    verify_origin(output, value)
    return value


def build_bindings(root, output, env=None):
    """ELFs remain identical; only optional entry declarations vary."""
    for variant in (*BINDINGS, 'reverse-order', 'invalid-return'):
        members = []
        for name in MODULES:
            source = output / 'modules' / name
            target = output / 'bindings' / variant / name
            target.mkdir(parents=True)
            shutil.copyfile(source / 'Cargo.toml', target / 'Cargo.toml')
            shutil.copytree(source / 'out', target / 'out')
            abi = json.loads((target / 'out/package.abi').read_text())
            for record in abi[0]['metadata']:
                if bytes(record['key']) != b'txplane.contract-manifest.v1': continue
                envelope = json.loads(bytes(record['value']))
                for entry in envelope['manifest']['entries']:
                    eid = entry['entry_id']; hooks = []
                    def add(mid, mask, words, refs=None):
                        row = dict(binding_id=len(hooks), module_id=mid, hook_mask=mask,
                                   config=list(struct.pack('<' + 'I'*len(words), *words)))
                        if refs: row['config_refs'] = dict(version=1, rows=refs)
                        hooks.append(row)
                    full = variant in ('all-bound', 'reverse-order')
                    if (variant.startswith('reentry-') or full) and (
                        name == 'lending_market' and eid in (0, 3, 4) or name == 'lending_market_peer'):
                        scope = {'reentry-entry':1, 'reentry-contract':2}.get(variant, 3)
                        add(91, 1, [1, scope])
                    if name == 'lending_market' and eid in (1,5,6):
                        if variant in ('callback','invalid-return') or full:
                            caller_entry = {1:0,5:1,6:2}[eid]
                            add(92,1,[1,7,0,caller_entry,0,0,0,3], [
                                dict(offset=8,kind='contract_handle',target='self::liquidation_adapter'),
                                dict(offset=16,kind='domain_id',target='self::liquidation_adapter'),
                                dict(offset=20,kind='contract_handle',target='self::lending_market')])
                        if variant == 'grant' or full: add(93,1,[1,2,3,1])
                    if name == 'lending_market' and eid == 0 and (variant == 'effect' or full):
                        add(94,4,[1,5,3,0,2,1,2,2,2,4,2,5,2])
                    if variant == 'reverse-order':
                        hooks.reverse()
                        for index, hook in enumerate(hooks): hook['binding_id'] = index
                    entry['security_bindings'] = hooks
                record['value'] = list(json.dumps(envelope,separators=(',',':')).encode())
            write(target / 'out/package.abi', abi)
            members += ['--module', target]
        command(['sh', root / 'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh', 'pack',
                 *members, '-o', output / f'{variant}.bpa'], root, output, env)


def sample_plan(profile='quick', seeds=(0,)):
    """Complete execution catalog, also used by the no-build preflight."""
    require(profile in ('quick','debug','paper'), 'unsupported E05 profile')
    require(list(seeds)==([0,1,2] if profile=='paper' else [0]), 'E05 profile seed denominator changed')
    samples = []
    for seed in seeds:
        for binding in (*BINDINGS, 'reverse-order'):
            for scenario,mode in SCENARIOS.items():
                for replay in range(2):
                    samples.append(dict(id=f'{seed}-{binding}-{scenario}-{replay}', seed=seed,
                        binding=binding, scenario=scenario, mode=mode, replay=replay,
                        limit=2_000_000 if scenario=='out-of-gas' else 50_000_000))
                    if scenario=='forged-context':
                        samples[-1].update(root_module='liquidation_adapter',root_entry='execute_sale')
        for replay in range(2):
            for binding in ('base','callback','all-bound'):
                samples.append(dict(id=f'{seed}-{binding}-wrong-ancestor-{replay}', seed=seed,
                    binding=binding,scenario='wrong-ancestor', mode=0, replay=replay,
                    root_module='liquidation_adapter',root_entry='execute_sale', limit=50_000_000))
            binding='invalid-return'
            samples.append(dict(id=f'{seed}-{binding}-callback-{replay}',seed=seed,binding=binding,
                scenario='callback',mode=0,replay=replay,limit=50_000_000))
    return samples


def run(root, output, profile='quick', seeds=(0,), build_directory=None):
    root, output = Path(root).resolve(), Path(output).resolve()
    samples = sample_plan(profile,seeds)
    output.mkdir(parents=True, exist_ok=True)
    if build_directory:
        original=Path(build_directory).resolve()
        check_build(original)
        build=output/'build'
        if original != build:
            shutil.copytree(original,build)
        check_build(build)
    else:
        build=prepare(root, output/'build')
    inventory = json.loads((build / 'artifacts.json').read_text())
    require(all(file_digest(build / name) == sha for name,sha in inventory.items()), 'COMP build changed')
    for sample in samples:
        bpa = build/(sample['binding']+'.bpa')
        sample.update(bpa_path=str(bpa),bpa_sha256=file_digest(bpa))
    request=dict(schema='txplane.e05-comp-request.v1',profile=profile,seeds=list(seeds),samples=samples,
        matrix=list(BINDINGS),scenarios=SCENARIOS,entry_selective_no_reentry=[0,3,4],
        artifacts={name:sha for name,sha in inventory.items() if name in ('producer','kernel.elf') or name.endswith(('.bpa','.txar'))},
        profile_control='identical four activated modules; only deployed optional entry bindings vary')
    write(output/'request.json',request)
    packages=output/'packages';packages.mkdir()
    for binding in (*BINDINGS,'reverse-order','invalid-return'):
        shutil.copy2(build/f'{binding}.bpa',packages/f'{binding}.bpa')
    raw=output/'raw';raw.mkdir()
    env={'TXPLANE_E05_COMP_REQUEST':str(output/'request.json'),'TXPLANE_E05_COMP_OUTPUT':str(raw),
         'TXPLANE_RISCV32_KERNEL':str(build/'kernel.elf'),'TXPLANE_T9_SUITE':'7',
         'TXPLANE_T9_SECURITY_DIR':str(build/'security-modules'),'TXPLANE_MEMORY_BACKEND':'software-mmu'}
    tool = check_build(build)['tools']['linker']['e05-llvm-nm']
    require(file_digest(tool['path']) == tool['sha256'], 'E05 pinned symbol tool changed before execution')
    env['PATH'] = str(Path(tool['path']).parent) + os.pathsep + os.environ.get('PATH', '')
    # Each sample creates its own ledger in the native producer. Keep the whole
    # sample/history intact; only immutable admission caches used to span samples.
    # Small fixed batches amortize producer startup without three-case long tails.
    from intra_execution import parallel_map
    chunks = [samples[i:i+32] for i in range(0, len(samples), 32)]
    def capture(item):
        number, rows = item
        folder = output/'shards'/f'{number:04d}'
        folder.mkdir(parents=True)
        (folder/'raw').mkdir()
        write(folder/'request.json', dict(request, samples=rows))
        local = dict(env, TXPLANE_E05_COMP_REQUEST=str(folder/'request.json'),
                     TXPLANE_E05_COMP_OUTPUT=str(folder/'raw'))
        command([build/'producer','e05_comp::emit_composition_raw','--ignored','--exact','--nocapture'],
                root,folder,local,7200)
        expected = {row['id']+'.json' for row in rows}
        require({p.name for p in (folder/'raw').iterdir()} == expected,
                'COMP shard missing or unexpected raw samples')
        return dict(shard=number, files={name:file_digest(folder/'raw'/name) for name in sorted(expected)})
    shards = parallel_map('E05-COMP-histories', enumerate(chunks), capture, phase='functional', out=output)
    for shard in shards:
        for name, checksum in shard['files'].items():
            source = output/'shards'/f"{shard['shard']:04d}"/'raw'/name
            require(file_digest(source)==checksum and not (raw/name).exists(), 'COMP shard changed or duplicated')
            shutil.copy2(source, raw/name)
    write(output/'shards.json',dict(schema='txplane.e05-comp-shards.v1', samples=len(samples), shards=shards))
    report=verify(output);write(output/'oracle.json',report);return report


def verify(output):
    from e05_comp_oracle import verify as oracle
    return oracle(Path(output))
