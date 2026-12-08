"""Component identities and verified delivery, using build_storage's publisher.

The first adapter targets quick-perf/T6 builds. Mutable Make/Cargo outputs remain
under their existing build lease; only sealed artifacts cross invocation boundaries.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from build_storage import artifact_cache, cache_key, source_layout, tool_identity
from compile_policy import source_references
from t6_scan import encoded, read, require, sha


def cache_root(root):
    from txplane_build_cache.context import resolve_context
    return Path(resolve_context(root)['cache_root'])


def preflight(root):
    result = subprocess.run([sys.executable, '-B', str(root / 'scripts/build_tools/check-build-toolchains.py')],
        cwd=root, env=os.environ | {'TXPLANE_STRICT_SOURCE': '1'}, text=True, capture_output=True)
    require(result.returncode == 0, 'toolchain preflight failed: ' + result.stdout + result.stderr)
    report = json.loads(result.stdout)
    require(report.get('status') == 'PASS', 'toolchain preflight failed')
    return report


def validate_environment():
    for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
                'RUSTUP_TOOLCHAIN', 'RUSTC', 'CARGO_TARGET_DIR', 'SDK_ROOT', 'GEN_CONTRACT_META',
                'MAKEFLAGS', 'RISCV32_AS', 'RISCV32_LD', 'CC', 'CXX', 'AR', 'LD', 'CARGOFLAGS', 'CARGO_FLAGS',
                'PROFILE', 'FEATURES', 'ABI_SUITE', 'OBJCOPY', 'STRIP', 'TXPLANE_BUILD_TOOL_ID', 'SOURCE_DATE_EPOCH'):
        require(not os.environ.get(key), f'unset {key} for recorded component builds')
    require(not any(k.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or
        (k.startswith('CARGO_BUILD_') and k != 'CARGO_BUILD_JOBS') for k in os.environ),
        'unset Cargo profile/target/build overrides')
    # These overrides bypass the preflight tool identity before the inner
    # metadata cache is even consulted (an outer Guest cache hit skips it).
    require(not any(k.startswith(('GEN_CONTRACT_META_', 'TXPLANE_RUSTC_', 'TXPLANE_META_INTERNAL_'))
                    for k in os.environ),
        'unset GEN_CONTRACT_META_/TXPLANE_RUSTC_/TXPLANE_META_INTERNAL_ overrides for recorded component builds')


def crate_inputs(root, manifest, inventory):
    """Conservative local production dependency closure, including build deps.

    Registry dependencies remain pinned by each workspace lock. File selection
    retains all package inputs except standalone tests/docs and build outputs.
    """
    selected, seen = set(), set()
    def visit(path):
        path = path.resolve()
        require(path.is_relative_to(root), f'external Cargo dependency: {path}')
        if path in seen:
            return
        seen.add(path)
        data = tomllib.loads(path.read_text())
        # Cargo compiles the shared Rust bridge via #[path]. The bridge also
        # executes Python sources outside the crate and reads the stable ABI.
        build = data['package'].get('build', True) if 'package' in data else False
        if build:
            script = (path.parent / ('build.rs' if build is True else build)).resolve()
            require(script.is_relative_to(root), f'external Cargo build script: {script}')
            if isinstance(build, str):
                require(script.is_file(), f'missing Cargo build script declared by {path}: {script}')
            if script.is_file():
                name = script.relative_to(root).as_posix()
                selected.add(name)
                bridge = root / 'scripts/txplane_config/build.rs'
                references = source_references(root, name, script.read_text())
                if any((script.parent / ref).resolve() == bridge for ref in references):
                    from configured_build import cargo_source_files
                    selected.update(p.relative_to(root).as_posix() for p in cargo_source_files(root))
        workspace = path.parent
        while workspace != root and not (tomllib.loads((workspace / 'Cargo.toml').read_text()).get('workspace') is not None
                if (workspace / 'Cargo.toml').is_file() else False):
            workspace = workspace.parent
        workspace_data = tomllib.loads((workspace / 'Cargo.toml').read_text())
        prefix = path.parent.relative_to(root).as_posix() + '/'
        for name in inventory:
            if name.startswith(prefix):
                parts = Path(name[len(prefix):]).parts
                if not set(parts) & {'tests', 'benches', 'examples', 'docs', 'target', 'out', 'deps'}:
                    if Path(name).suffix != '.md':
                        selected.add(name)
        for folder in (path.parent, workspace):
            for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo/config.toml'):
                rel = (folder / name).relative_to(root).as_posix()
                if rel in inventory:
                    selected.add(rel)
        tables = [data, *data.get('target', {}).values()]
        for table in tables:
            for section in ('dependencies', 'build-dependencies'):
                for name, dep in table.get(section, {}).items():
                    if not isinstance(dep, dict):
                        continue
                    base = path.parent
                    if dep.get('workspace'):
                        dep = workspace_data.get('workspace', {}).get('dependencies', {}).get(name, {})
                        base = workspace
                    if isinstance(dep, dict) and 'path' in dep:
                        visit(base / dep['path'] / 'Cargo.toml')
    visit(root / manifest)
    missing = sorted(selected.difference(inventory))
    require(not missing, 'Cargo build or configuration compiler inputs missing from source inventory: ' + str(missing))
    # Ancestor Cargo configuration applies to all local workspace members.
    selected.update(n for n in inventory if n in {'Cargo.toml', 'rust-toolchain.toml'} or n.startswith('.cargo/'))
    # Compile-time included data is a build dependency even when named README.md.
    for name in list(selected):
        if name.endswith('.rs'):
            import re
            for relative in re.findall(r'include_(?:str|bytes)!\s*\(\s*"([^"]+)"', (root / name).read_text()):
                included = (root / name).parent / relative
                rel = included.resolve().relative_to(root).as_posix()
                if rel in inventory:
                    selected.add(rel)
    return {n: inventory[n] for n in sorted(selected)}


def compile_inputs(root):
    helper_path = root / 'scripts/build_tools/txplane-compile-id.py'
    if not helper_path.is_file():
        helper_path = root / 'scripts/txplane-compile-id.py'
    spec = importlib.util.spec_from_file_location('txplane_compile_identity', helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in helper.compile_files()}


class Components:
    def __init__(self, root, report, *, no_build=False, rebuild=False):
        self.root = Path(root).resolve()
        self.report = report
        self.no_build, self.rebuild = no_build, rebuild
        self.records = []
        self.store = cache_root(self.root) / 'artifacts/v2'

    def identity(self, kind, manifests, options, extra=()):
        from t6_build import source_files
        inventory = source_files(self.root)
        files = {}
        for manifest in manifests:
            files.update(crate_inputs(self.root, manifest, inventory))
        if any(n.endswith(('rust_bpa_pack/build.rs', 'gen_contract_meta/build.rs')) for n in files):
            # These build.rs files embed depend_compile_id, including transitive
            # SDK/tool sources outside the Cargo package dependency graph.
            files.update(compile_inputs(self.root))
        for prefix in extra:
            files.update({n: v for n, v in inventory.items() if n == prefix or n.startswith(prefix.rstrip('/') + '/')})
        # One recipe implementation; edits to report/panel code do not invalidate components.
        recipe = 'scripts/txplane_build_cache/components.py'
        files[recipe] = sha((self.root / recipe).read_bytes())
        all_tools = tool_identity(self.report)
        roles = ['kernel'] if kind.startswith('kernel') else ['host']
        tools = {r: all_tools['toolchains'][r] for r in roles}
        # Kernel uses strip; native Rust builds may invoke the system C linker.
        for program in (('llvm-strip', 'riscv32-unknown-elf-strip', 'make') if kind.startswith('kernel')
                        else ('cc', 'ld', 'ar')):
            path = shutil.which(program)
            tools[program] = {'path': path, 'sha256': sha(Path(path).read_bytes()) if path else None}
        from txplane_config.integration import component_inputs
        configuration = component_inputs(self.root, kind, options)
        inputs = {'files': files, 'layout': source_layout(self.root, files), 'options': options,
                  'tools': tools, 'checkout': str(self.root), 'configuration': configuration}
        # Checkout binding is intentional until native debug/build-script paths are remapped.
        key = cache_key(kind + '-v2', files, tools,
                        {'options': options, 'checkout': str(self.root), 'configuration': configuration}, inputs['layout'])
        return key, inputs

    def acquire(self, kind, manifests, options, outputs, produce, extra=()):
        started = time.monotonic()
        key, inputs = self.identity(kind, manifests, options, extra)
        destination = self.store / kind / key
        names = set(outputs)
        def validate(folder):
            require(not any(p.is_symlink() for p in folder.rglob('*')), 'CACHE_INVALID: symlink')
            record = read(folder / 'manifest.json')
            require(record.get('schema') == 2 and record.get('kind') == kind and record.get('build_key') == key
                    and read(folder / 'inputs.json') == inputs, 'CACHE_INVALID: identity')
            actual = {p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}
            require(actual == names | {'manifest.json', 'inputs.json'}, 'CACHE_INVALID: role inventory')
            require(set(record['artifacts']) == names, 'CACHE_INVALID: missing role')
            for name, item in record['artifacts'].items():
                path = folder / name
                require(path.stat().st_size == item['size'] and sha(path.read_bytes()) == item['sha256']
                        and stat.S_IMODE(path.stat().st_mode) == item['mode'], 'CACHE_INVALID: artifact ' + name)
            return record
        # --rebuild forces the producer but never overwrites a valid immutable entry.
        if self.rebuild:
            produce()
            require(self.identity(kind, manifests, options, extra) == (key, inputs), 'inputs changed during build')
            self.records.append({'kind': kind, 'build_key': key, 'hit': False, 'policy': 'source',
                                 'seconds': time.monotonic() - started})
            return
        with artifact_cache(destination, validate, recover_corrupt=False) as (folder, hit):
            if not hit:
                require(not self.no_build, f'component missing: {kind}; rerun without --no-build')
                produce()
                require(self.identity(kind, manifests, options, extra) == (key, inputs), 'inputs changed during build')
                artifacts = {}
                for name, output in outputs.items():
                    shutil.copy2(output, folder / name)
                    path = folder / name
                    artifacts[name] = {'size': path.stat().st_size, 'sha256': sha(path.read_bytes()),
                                       'mode': stat.S_IMODE(path.stat().st_mode)}
                (folder / 'inputs.json').write_bytes(encoded(inputs))
                (folder / 'manifest.json').write_bytes(encoded({'schema': 2, 'kind': kind, 'build_key': key,
                    'source_digest': sha(encoded(inputs)),
                    'producer_status': subprocess.check_output(['git', '-C', str(self.root), 'status', '--short'], text=True),
                    'producer_commit': subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip(),
                    'artifacts': artifacts}))
            record = validate(folder)
            if hit:
                for name, output in outputs.items():
                    output.parent.mkdir(parents=True, exist_ok=True)
                    # Cargo may hard-link its public executable to deps/. Never
                    # truncate that inode when restoring a different flavor.
                    fd, temporary = tempfile.mkstemp(prefix='.component-', dir=output.parent)
                    os.close(fd)
                    try:
                        shutil.copy2(folder / name, temporary)
                        os.replace(temporary, output)
                    finally:
                        if os.path.exists(temporary):
                            os.unlink(temporary)
        self.records.append({'kind': kind, 'build_key': key, 'hit': hit, 'producer_commit': record['producer_commit'],
                             'artifacts': record['artifacts'], 'seconds': time.monotonic() - started})
        print(f'Component {kind}: {"hit" if hit else "built"} {key[:12]}', flush=True)
