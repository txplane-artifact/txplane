"""Additive E08 study builder: one Kernel/BPA, two clean native backends."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from build_storage import record_source, source_identity, source_layout, verify_provenance
from build_workspace import prepare_guest
from configured_build import environment, options, compiler_options, compilation_files
from compile_policy import select
from e01_build import sha
from performance_host import inherited_lease

WORKLOAD = 'experiments/workloads/w-backend-crossover-v1'
ADAPTER = 'experiments/e08-consistency/crossover/adapter'
BACKENDS = ('software-mmu', 'host-mmu')


def inputs(root, inventory=None):
    # README/report edits do not invalidate binaries. Bind all compiler inputs,
    # including the public configuration projection and native build policy.
    prefixes = ('chain/', 'vm/', 'kernel/', 'common/', 'sdk-and-tools/', 'scripts/',
                WORKLOAD+'/', ADAPTER+'/', 'experiments/support/transaction-driver/',
                'contract-examples/txplane_foundation_acceptance/')
    files = source_identity(root) if inventory is None else inventory
    selected = {n:h for n,h in compilation_files(files,root=root).items()
                if n.startswith(prefixes) or n in ('Cargo.toml','Cargo.lock','rust-toolchain.toml')
                or n.startswith('.cargo/')}
    return select(selected,root=root,inventory=files)


def verify(out, root=None):
    out = Path(out).resolve()
    info = json.loads((out/'build.json').read_text())
    if info['schema'] != 'txplane.e08.crossover-build.v1':
        raise ValueError('wrong crossover build schema')
    source = verify_provenance(out/'source')
    for n, digest in info['files'].items():
        p = out/n
        if Path(n).is_absolute() or '..' in Path(n).parts or not p.resolve().is_relative_to(out) or sha(p)!=digest:
            raise ValueError('changed crossover artifact: '+n)
    if any(source['files'].get(n)!=h for n,h in info['inputs'].items()):
        raise ValueError('crossover compiler source provenance changed')
    if root is not None:
        current, frozen = inputs(root), inputs(root, source['files'])
        if (current!=frozen or compiler_options(options(root,{}))!=compiler_options(info['configuration'])
                or source_layout(root,current)!={n:source['layout'][n] for n in current}):
            raise ValueError('compiler inputs changed; prepare a new build directory')
    return info


def prepare(root, out, *, workspace=None):
    from compiler_command import run_logged
    from performance.quick_perf_driver import check_features
    root, out = Path(root).resolve(), Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    for name in os.environ:
        if name in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC','RUSTC_WRAPPER',
                    'RUSTC_WORKSPACE_WRAPPER','RUSTUP_TOOLCHAIN','CARGO_TARGET_DIR') or name.startswith(('CARGO_PROFILE_','CARGO_TARGET_')):
            raise ValueError('external build override: '+name)
    source = record_source(root, out/'source')
    before = inputs(root)
    config = options(root, {})
    cache = root/'target/e08-crossover'
    cache.mkdir(parents=True, exist_ok=True)
    # Invoking a venv Python through a symlink in another directory loses
    # pyvenv.cfg and its installed packages (notably tomli on Python 3.10).
    base = dict(os.environ, CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0',
                GEN_CONTRACT_META_NO_INSTALL='1', GEN_CONTRACT_META_LOCKED='1',
                RISCV_TOOLCHAIN_MODE='check', TXPLANE_CONFIG_PYTHON=sys.executable,
                PYTHONDONTWRITEBYTECODE='1', PATH=str(Path(sys.executable).parent)+os.pathsep+os.environ['PATH'])
    commands = []

    def run(argv, cwd=root, extra=None, log=None):
        argv = list(map(str, argv)); log = log or f'build-{len(commands):02}.log'
        env = environment(root, argv, base | (extra or {}), cwd=cwd)
        started = time.monotonic()
        print('BUILD', ' '.join(argv), flush=True)
        run_logged(root, argv, cwd, env, out/log, timeout=2400)
        commands.append(dict(argv=argv, cwd=str(cwd), log=log, stderr=Path(log).with_suffix('.stderr').name,
                             seconds=time.monotonic()-started,
                             flags={k:v for k,v in env.items() if k.endswith('RUSTFLAGS') or k.startswith('CARGO_PROFILE_')}))

    run([sys.executable, '-B', root/'scripts/build_tools/check-build-toolchains.py', '--output', out/'toolchains.json'])
    tools = json.loads((out/'toolchains.json').read_text())
    if tools['status']!='PASS': raise ValueError('toolchain preflight failed')
    metadata = tools['toolchains']['metadata']
    base.update(GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'], GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],
                GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'), RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    guest = prepare_guest(root, root/WORKLOAD, (workspace or out)/'guest')
    for member in ('backend_worker','backend_root'):
        module = guest/'modules'/member
        run(['make','-f',root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
             f'PROJECT_NAME={member}', f'SDK_ROOT={root/"sdk-and-tools"}', f'MAKEFILE_DIR={module}/',
             f'WORKSPACE_ROOT={guest}', 'CARGO_FLAGS=--offline --locked','artifacts'], cwd=module)
    pack = root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
    run(['sh',pack,'pack','--module',guest/'modules/backend_root','--module',guest/'modules/backend_worker',
         '-o',out/'workload.bpa'])
    run(['sh',pack,'verify','-i',out/'workload.bpa'])
    run(['make','-C',root/'kernel','ABI_SUITE=7','FEATURES=',f'CARGO_TARGET_DIR={cache/"kernel"}',
         f'KERNEL_ELF={out/"kernel.elf"}','all'])
    backends = {}
    for backend in BACKENDS:
        log = backend+'.jsonl'
        run(['cargo','build','--release','--offline','--locked','--manifest-path',root/ADAPTER/'Cargo.toml',
             '--target','x86_64-unknown-linux-gnu','--target-dir',cache/'native',
             '--no-default-features','--features',backend+'-only',
             '--bin','txplane-e08-crossover','--message-format=json-render-diagnostics'], log=log)
        resolved, executable = {}, None
        for line in (out/log).read_text().splitlines():
            row = json.loads(line)
            if row.get('reason')=='compiler-artifact':
                name = row['target']['name']
                if name in ('txplane_chain','riscv32_vm','txplane_abi'): resolved[name]=row['features']
                if name=='txplane-e08-crossover': executable=row.get('executable')
        check_features(resolved, memory_backend=backend)
        if not executable: raise ValueError('compiler executable missing')
        binary = out/backend; shutil.copy2(executable,binary)
        capability = json.loads(subprocess.check_output([str(binary),'--capabilities'],
                               env=base|{'TXPLANE_REPORT_MEMORY_BACKEND':'0'},text=True))
        if capability['backend']!=backend or not capability['backend_only'] or capability['diagnostics_compiled']:
            raise ValueError('wrong backend capability')
        backends[backend]=dict(features=resolved,capabilities=capability)
    if inputs(root)!=before or options(root,{})!=config: raise ValueError('compiler inputs changed while building')
    names = ['kernel.elf','workload.bpa',*BACKENDS,'toolchains.json','source/source.json','source/source.patch']
    for command in commands:
        names.extend((command['log'], command['stderr'], str(Path(command['log']).with_suffix('.command.json'))))
    files = {n:sha(out/n) for n in names}
    result = dict(schema='txplane.e08.crossover-build.v1',source_commit=source['base_commit'],
                  inputs=before,configuration=config,commands=commands,backends=backends,files=files)
    (out/'build.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    # No frozen SDK/toolchain checkout and no per-run source copies.
    shutil.rmtree(guest)
    return result


def prepare_cached(root, destination):
    """Materialize the verified production artifacts into this run before any timing."""
    from build_storage import artifact_cache, cache_key, tool_identity
    from performance_host import exclusive
    with exclusive():
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp)/'tools.json'
            subprocess.run([sys.executable, '-B', root/'scripts/build_tools/check-build-toolchains.py', '--output', report],
                           cwd=root, check=True, stdout=subprocess.DEVNULL, pass_fds=inherited_lease() or ())
            tools = tool_identity(json.loads(report.read_text()))
        files = inputs(root)
        configuration = compiler_options(options(root, {}))
        key = cache_key(sha(Path(__file__)), files, tools, configuration, source_layout=source_layout(root, files))
        cache = root/'experiments/results/build-cache/e08-crossover'/key
        def validate(stage):
            info = verify(stage/'payload', root)
            if not {'kernel.elf', 'workload.bpa', 'toolchains.json', *BACKENDS} <= info['files'].keys():
                raise ValueError('incomplete crossover artifacts')
            old_tools = tool_identity(json.loads((stage/'payload/toolchains.json').read_text()))
            if old_tools != tools or compiler_options(info['configuration']) != configuration:
                raise ValueError('crossover toolchain or production options changed')
            if not all(os.access(stage/'payload'/name, os.X_OK) for name in BACKENDS):
                raise ValueError('crossover driver is not executable')
        with artifact_cache(cache, validate) as (stage, hit):
            if not hit:
                # Only disposable Guest objects belong to the temporary stage.
                # Command receipts and both streams are visible in the run even
                # if the compiler, the supervisor or the host stops mid-build.
                prepare(root, destination, workspace=stage)
                shutil.copytree(destination, stage/'payload')
            else:
                shutil.copytree(stage/'payload', destination, ignore=shutil.ignore_patterns('python-bin'))
        verify(destination, root)
        return dict(cache_key=key, cache_hit=hit)
