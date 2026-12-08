"""Reuse a single Cargo executable from its producer's transitive dep-info."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import time

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from build_storage import artifact_cache, source_identity, source_layout, tool_identity
from component_reuse import compiler_lock, preflight, sha, storage, write
from configured_build import options as configured_options

_BATCH = ContextVar('cargo_binary_batch', default=None)


def selected_binary(argv, env):
    """Restrict dep-info reuse to one explicit, locked, native Cargo binary."""
    if argv[1:2] != ['build'] or not ('--frozen' in argv or {'--offline','--locked'} <= set(argv)):
        return None
    binary = None
    args = iter(argv[2:])
    switches = {'--release', '--locked', '--offline', '--frozen', '--no-default-features',
                '--all-features', '-v', '-vv', '--verbose', '-q', '--quiet'}
    values = {'--bin', '--manifest-path', '-p', '--package', '--features', '-F',
              '--target-dir', '--profile', '--config', '--message-format', '-j', '--jobs'}
    for arg in args:
        if arg in switches:
            continue
        flag, sep, value = arg.partition('=')
        if flag not in values:
            return None
        value = value if sep else next(args, None)
        if not value:
            return None
        if flag == '--bin':
            if binary or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
                return None
            binary = value
        if flag == '--config' and not re.fullmatch(
                r'profile\.[\w-]+\.(opt-level|lto|codegen-units|panic|debug|strip|debug-assertions|overflow-checks|incremental)',
                value.partition('=')[0]):
            return None
        if flag == '--message-format' and value not in ('json', 'json-render-diagnostics'):
            return None
    # Custom wrappers, profiles imported by filename and linker inputs need the
    # enclosing build adapter's own evidence (notably E09's PGO training file).
    from build_tools.native_build_policy import FLAGS
    for name, value in env.items():
        if name in ('RUSTC', 'RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_TARGET','CARGO_BUILD_TARGET_DIR') and value:
            return None
        if name.endswith('RUSTFLAGS') and value:
            if any(flag not in FLAGS for flag in shlex.split(value.replace(chr(31), ' '))):
                return None
    return binary


def snapshot(root):
    files = source_identity(root)
    return dict(files=files, layout=source_layout(root, files))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False,
                                     separators=(',', ':')).encode()).hexdigest()


@contextmanager
def frozen_batch(root, source, report):
    """Forked driver workers share one recorded checkout and one tool preflight."""
    root = Path(root).resolve()
    token = _BATCH.set((root, source, report))
    try:
        yield
        if tool_identity(preflight(root)) != tool_identity(report):
            raise ValueError('toolchain changed during compiler batch')
        if source_identity(root) != source['files'] or source_layout(root, source['files']) != source['layout']:
            raise ValueError('source changed during compiler batch')
    finally:
        _BATCH.reset(token)


def batch(root):
    current = _BATCH.get()
    return current if current is not None and current[0] == root else None


def manifest_digest(path):
    # Typed TOML distinguishes a change to an array, target, feature or dependency.
    # Unsupported Cargo extension values (e.g. dates) retain their byte identity.
    try:
        return digest(tomllib.loads(path.read_text(encoding='utf-8')))
    except (TypeError, ValueError):
        return sha(path)


def dep_paths(path, executable):
    # Cargo emits a Make rule for the final linked binary (all local crates,
    # include_bytes!, linker/build-script declarations and generated sources).
    text = path.read_text().replace('\\\n', '')
    if '$' in text:
        raise ValueError('unsupported dollar escaping in Cargo dep-info')
    target, separator, dependencies = text.rstrip('\n').partition(': ')
    if not separator or '\n' in dependencies:
        raise ValueError('unsupported Cargo binary dep-info')
    def words(value):
        return [re.sub(r'\\(.)', r'\1', word) for word in re.findall(r'(?:\\.|[^\s\\])+', value)]
    targets = words(target)
    if len(targets) != 1 or Path(targets[0]).resolve() != executable.resolve():
        raise ValueError('Cargo dep-info belongs to another executable')
    return words(dependencies)


def workspace(root, manifest):
    for folder in (manifest.parent, *manifest.parent.parents):
        path = folder/'Cargo.toml'
        if not folder.is_relative_to(root):
            break
        if path.is_file() and 'workspace' in tomllib.loads(path.read_text()):
            return path
    return manifest


def uses_workspace(value):
    if isinstance(value, dict):
        return value.get('workspace') is True or any(uses_workspace(v) for v in value.values())
    return isinstance(value, list) and any(uses_workspace(v) for v in value)


def resolution(root, argv, selected, cwd, env):
    """Ask Cargo to validate workspace membership, feature unification and the lock."""
    args = [argv[0], 'metadata', '--offline', '--locked', '--format-version', '1',
            '--manifest-path', str(root/selected)]
    tokens = iter(argv[2:])
    for arg in tokens:
        flag, sep, value = arg.partition('=')
        if flag in ('--features', '-F'):
            args += ['--features', value if sep else next(tokens)]
        elif flag in ('--no-default-features', '--all-features'):
            args.append(flag)
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise ValueError('locked Cargo resolution failed: ' + result.stderr.strip()[-1000:])
    nodes = json.loads(result.stdout)['resolve']['nodes']
    return {node['id']: digest([sorted(node['features']), sorted(node['deps'], key=lambda dep:(dep['name'], dep['pkg']))])
            for node in nodes}


def witness(root, selected, executable, rows, env, cwd, target, log):
    manifest = root/selected
    workspace_file = workspace(root, manifest)
    manifests = {workspace_file, manifest}
    raw = {workspace_file.parent/'Cargo.lock'}
    directories, variables, guards = set(), set(), set()
    opaque = []
    packages = {}
    compiled = set()
    package_dirs = {}
    projections = {}
    for component in ('abi', 'vm'):
        directory = env.get('TXPLANE_PREPARED_' + component.upper())
        if directory:
            projections[component + '_config.rs'] = Path(directory).resolve() / (component + '_config.rs')
    for row in rows:
        if row.get('reason') != 'compiler-artifact':
            continue
        path = Path(row['manifest_path']).resolve()
        compiled.add(row['package_id'])
        package_dirs[row['package_id']] = path.parent
        kinds = row['target']['kind']
        if path.is_relative_to(root):
            manifests.add(path)
            raw.add(Path(row['target']['src_path']))
            guards.update(path.parent/name for name in ('build.rs','src/lib.rs'))
            packages[row['package_id']] = path
            if uses_workspace(tomllib.loads(path.read_text())):
                manifests.add(workspace(root, path))
            # Local procedural macros may open files outside rustc's dep-info.
            if 'proc-macro' in kinds:
                opaque.append(str(path.relative_to(root)) + ' has a local procedural macro')
        elif row['package_id'].startswith('path+'):
            opaque.append('external path dependency ' + str(path))
    # Share E07's artifact-to-rustc-depfile mapping. Cargo's top-level .d
    # covers the linked inputs; the hashed binary .d also carries env! reads.
    from e07_g2_build import cargo_depfiles
    depfiles = set(cargo_depfiles(target, log))
    binary_stem = executable.stem.replace('-', '_')
    depfiles.update(executable.parent.joinpath('deps').glob(binary_stem + '-*.d'))
    for depfile in depfiles:
        for line in depfile.read_text(errors='replace').splitlines():
            if line.startswith('# env-dep:'):
                variables.add(line[len('# env-dep:'):].partition('=')[0])
    declared = dep_paths(executable.with_suffix('.d'), executable)
    if not declared:
        raise ValueError('empty Cargo dep-info')
    for item in declared:
        path = Path(item)
        if not path.is_absolute():
            path = cwd/path
        expected = projections.get(path.name)
        if path.parent.name == 'out' and expected and expected.is_file() and sha(path) == sha(expected):
            # configure.py copies the checked projection verbatim into OUT_DIR.
            # The mutable Cargo target can be cleaned between consumers.
            path = expected
        (directories if path.is_dir() else raw).add(path)
        if path.suffix == '.rs' and path.is_relative_to(root) and not path.is_relative_to(executable.parent):
            # Adding the alternate module location makes rustc reject the build.
            alternate = path.parent.with_suffix('.rs') if path.name == 'mod.rs' else path.with_suffix('')/'mod.rs'
            guards.add(alternate)
    for row in rows:
        if row.get('reason') != 'build-script-executed':
            continue
        output = Path(row['out_dir']).parent/'output'
        owner = packages.get(row['package_id'])
        changes = []
        for line in output.read_text().splitlines():
            key, _, value = line.removeprefix('cargo:').removeprefix(':').partition('=')
            if key == 'rerun-if-env-changed':
                variables.add(value)
            if key == 'rerun-if-changed':
                changes.append(value)
                # Relative declarations are relative to the owning manifest;
                # absolute native headers/configuration can also be external.
                path = package_dirs[row['package_id']] / value
                if owner is not None or Path(value).is_absolute():
                    (directories if path.is_dir() else raw).add(path)
        if owner is not None:
            # Cargo watches the whole package when there are no path declarations.
            # Only the in-tree configuration bridges have an audited TOML interface.
            if not changes:
                directories.add(owner.parent)
            bridge = owner.relative_to(root).as_posix() in (
                'common/txplane_abi/Cargo.toml', 'vm/riscv32_vm/Cargo.toml', 'kernel/gkostd/Cargo.toml')
            if not bridge:
                opaque.append(str(owner.relative_to(root)) + ' has a custom build script')
    for folder in (cwd, *cwd.parents):
        guards.update(folder/'.cargo'/name for name in ('config','config.toml'))
        if folder.is_relative_to(root):
            guards.update(folder/name for name in ('rust-toolchain','rust-toolchain.toml'))
    cargo_home = Path(env.get('CARGO_HOME',Path.home()/'.cargo'))
    guards.update(cargo_home/name for name in ('config','config.toml'))
    guards.update(manifest.parent/'src/bin'/name for name in
                  (executable.name+'.rs', executable.name+'/main.rs'))
    def name(p):
        p = Path(os.path.normpath(p))
        if not p.is_relative_to(root) and p.resolve().is_relative_to(root):
            p = p.resolve()
        return str(p.relative_to(root)) if p.is_relative_to(root) else str(p)
    # A manifest explicitly consumed as data (include_str! or build.rs) stays raw.
    raw_names = {name(p) for p in raw | guards}
    manifest_names = {name(p) for p in manifests}
    semantic = set() if opaque else manifest_names - raw_names
    plan = dict(raw=sorted(raw_names | (manifest_names - semantic)), manifests=sorted(semantic),
                directories=sorted({name(p) for p in directories}), packages=sorted(name(p) for p in packages.values()),
                environment=sorted(variables), compiled=sorted(compiled))
    if opaque:
        plan.update(delegate='Cargo verifies ' + ', '.join(sorted(set(opaque))), observed_sha256=sha(executable))
    return plan


def project(root, plan, source, env):
    files, modes = source['files'], source['layout']
    values = {}
    def file(name):
        path = root/name
        if name in files:
            return [files[name], modes[name]]
        if path.is_file():
            return [sha(path), dict(mode=stat.S_IMODE(path.stat().st_mode), target=os.readlink(path) if path.is_symlink() else None)]
        return None
    for name in plan['raw']:
        values[name] = file(name)
    raw_manifests = {}
    for name in plan['manifests']:
        path = root/name
        raw_manifests[name] = files.get(name) or (sha(path) if path.is_file() else None)
        values[name] = [manifest_digest(path), modes.get(name)] if path.is_file() else None
    package_dirs = {str(Path(n).parent) for n in plan['packages']}
    for name in plan['directories']:
        path = root/name
        if not path.is_dir():
            values[name+'/'] = None
        elif name == '.' or (not Path(name).is_absolute() and name in package_dirs):
            # Cargo package source inputs are the frozen source tree, not target/ outputs.
            prefix = '' if name == '.' else name+'/'
            for item in files:
                if item.startswith(prefix):
                    values[item] = file(item)
            values[name+'/'] = True
        else:
            values[name+'/'] = {str(p.relative_to(path)): sha(p) for p in sorted(path.rglob('*')) if p.is_file()}
    for name in plan['raw']:
        if Path(name).name == 'Cargo.toml' and values[name]:
            raw_manifests[name] = values[name][0]
    # Keep environment contents private, including variables declared by third-party scripts.
    variables = {k:digest(env.get(k)) for k in plan['environment']}
    return dict(files=values, environment=variables), raw_manifests


def restore_file(source, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.cargo-restore-',dir=dest.parent)
    os.close(fd)
    try:
        shutil.copy2(source, name)
        os.replace(name, dest)
    finally:
        Path(name).unlink(missing_ok=True)


def differences(before, after, plan):
    rows = []
    for category in ('files', 'environment', 'resolution'):
        old, new = before.get(category, {}), after.get(category, {})
        for name in sorted(old.keys() | new.keys()):
            if old.get(name) != new.get(name) or (name in old) != (name in new):
                package = None
                if category == 'files':
                    package = max((p for p in plan['packages'] if Path(name).is_relative_to(Path(p).parent)),
                                  key=len, default=None)
                rows.append(dict(path=name, dependency=package or category, before=old.get(name), after=new.get(name),
                                 change='added' if old.get(name) is None else 'removed' if new.get(name) is None else 'changed'))
    return rows


def record_key(record):
    return digest([record[k] for k in ('options', 'tools', 'dependencies', 'inputs')])


def product_record(folder, target, binary, log_count, expected_key):
    record = json.loads((folder/'command.json').read_bytes())
    if expected_key != record['key'] or record_key(record) != expected_key:
        raise ValueError('invalid Cargo dependency evidence')
    destination = Path(record['executable'])
    if destination.name != binary or not destination.resolve().is_relative_to(target):
        raise ValueError('invalid Cargo executable path')
    required = {'executable', *(f'log-{i}' for i in range(log_count))}
    if record['dependencies'].get('dep_info'):
        required.add('binary.d')
    if (set(record['files']) != required or {p.name for p in folder.iterdir()} != required | {'command.json'}
            or any(p.is_symlink() or not p.is_file() for p in folder.iterdir())):
        raise ValueError('invalid Cargo product inventory')
    for name, expected in record['files'].items():
        path = folder/name
        if [sha(path), path.stat().st_size, stat.S_IMODE(path.stat().st_mode)] != expected:
            raise ValueError('changed Cargo product: ' + name)
    return record


def cargo_rows(log):
    for line in Path(log).read_text(errors='replace').splitlines():
        if line.startswith('{'):
            try:
                row = json.loads(line)
            except ValueError:
                continue  # combined transcripts can also contain diagnostics
            if isinstance(row, dict):
                yield row


def run(root, argv, cwd, env, logs, execute, selected, binary, target, settings, report, source):
    from compiler_command import require_success
    started = time.monotonic()
    options = configured_options(root, dict(argv=argv, cwd=str(cwd), settings=settings,
        checkout=str(root), manifest=selected, binary=binary, target=str(target), log_streams=len(logs)))
    tools = tool_identity(report)
    family = storage(root)/'cargo-binary-v1'/digest([str(root), selected, binary, argv, str(cwd), str(target), len(logs)])
    family.mkdir(parents=True, exist_ok=True)
    source = snapshot(root) if source is None else source
    immutable_only = os.environ.get('TXPLANE_ARTIFACT_POLICY') == 'reuse-only'
    previous = None
    changes = []
    def verify(folder):
        return product_record(folder, target, binary, len(logs), current)

    graph = None
    def current_inputs(plan):
        nonlocal graph
        inputs, raw = project(root, plan, source, env)
        if not plan.get('delegate'):
            if graph is None:
                graph = resolution(root, argv, selected, cwd, env)
            if not set(plan['compiled']) <= graph.keys():
                raise ValueError('Cargo metadata did not resolve every compiled package')
            inputs['resolution'] = {package: graph[package] for package in plan['compiled']}
        return inputs, raw

    with compiler_lock(target):
        hit = False
        candidates = (p for p in family.glob('*/command.json') if re.fullmatch('[0-9a-f]{64}', p.parent.name))
        for path in sorted(candidates, key=lambda p:p.stat().st_mtime_ns, reverse=True):
            matching = False
            try:
                if path.parent.is_symlink() or path.is_symlink():
                    raise ValueError('linked Cargo evidence')
                old = json.loads(path.read_bytes())
                if record_key(old) != path.parent.name or old['key'] != path.parent.name:
                    raise ValueError('invalid Cargo dependency evidence')
                plan = old['dependencies']
                if plan.get('delegate'):
                    continue
                inputs, raw = current_inputs(plan)
                current = digest([options, tools, plan, inputs])
                if current == old['key']:
                    matching = True
                    location = path.parent
                    record = verify(location)
                    hit = True
                    break
                if previous is None:
                    previous = old
                    changes = differences(old['inputs'], inputs, plan)
            except (KeyError, TypeError, ValueError, FileNotFoundError) as error:
                # The immutable publisher quarantines the matching corrupt entry
                # on rebuild. Measurement workers may never regenerate products.
                if immutable_only and matching:
                    raise ValueError('corrupt Cargo product: ' + str(error)) from error
                changes.append(dict(path=str(path), change='invalid', reason=str(error)))

        if not hit:
            if immutable_only:
                raise ValueError(f'missing before measurement: {binary}: {changes}')
            command = argv if any(x.startswith('--message-format') for x in argv) else [*argv,'--message-format=json-render-diagnostics']
            result = execute(command)
            require_success(result, command, cwd, logs)
            rows = list(cargo_rows(logs[0]))
            matches = [Path(r['executable']) for r in rows if r.get('reason') == 'compiler-artifact'
                       and r.get('executable') and r['target']['name'] == binary and 'bin' in r['target']['kind']]
            if len(matches) != 1 or not matches[0].resolve().is_relative_to(target):
                raise ValueError('missing or ambiguous Cargo executable: ' + binary)
            executable = matches[0]
            try:
                plan = witness(root, selected, executable, rows, env, cwd, target, logs[0])
                plan['dep_info'] = True
                inputs, raw = current_inputs(plan)
            except (ValueError, FileNotFoundError, UnicodeError) as error:
                # An older compiler or a custom dependency producer may not emit
                # a usable .d. Keep this successful build and always consult Cargo
                # on the next invocation. An opaque dependency cannot grant a hit.
                plan = dict(raw=[], manifests=[], directories=[], environment=[], packages=[],
                            delegate=str(error), observed_sha256=sha(executable))
                inputs, raw = project(root, plan, source, env)
            if snapshot(root) != {'files': source['files'], 'layout': source['layout']}:
                raise ValueError('compiler inputs changed during build: ' + binary)
            if previous:
                changes = differences(previous['inputs'], inputs, plan) + [c for c in changes if c['change']=='invalid']
                for name, value in [('options', options), ('tools', tools)]:
                    for field in sorted(previous[name].keys() | value.keys()):
                        before, after = previous[name].get(field), value.get(field)
                        if before != after:
                            changes.append(dict(path=f'{name}.{field}', dependency='compiler invocation',
                                                change='changed', before=digest(before), after=digest(after)))
            current = digest([options, tools, plan, inputs])
            location = family/current
            with artifact_cache(location, verify) as (folder, exists):
                if not exists:
                    shutil.copy2(executable, folder/'executable')
                    for i, path in enumerate(logs):
                        shutil.copy2(path, folder/f'log-{i}')
                    if plan.get('dep_info'):
                        shutil.copy2(executable.with_suffix('.d'), folder/'binary.d')
                    files = {p.name:[sha(p), p.stat().st_size, stat.S_IMODE(p.stat().st_mode)] for p in folder.iterdir()}
                    commit = subprocess.check_output(['git','rev-parse','HEAD'], cwd=root, text=True).strip()
                    write(folder/'command.json', dict(key=current, options=options, tools=tools, dependencies=plan,
                        inputs=inputs, manifest_sha256=raw, files=files, executable=str(executable), producer_commit=commit))
            record = verify(location)
        if hit:
            destination = Path(record['executable'])
            expected_hash, _, expected_mode = record['files']['executable']
            if (destination.is_symlink() or not destination.is_file()
                    or stat.S_IMODE(destination.stat().st_mode) != expected_mode or sha(destination) != expected_hash):
                restore_file(location/'executable', destination)
                # Cargo may next select a different feature set sharing this target.
                # Leave its own hashed artifact newer than the materialized alias.
                os.utime(destination, ns=(0, 0))
            for i, path in enumerate(logs):
                shutil.copy2(location/f'log-{i}', path)
        log = Path(logs[0])
        log.write_text(log.read_text(errors='replace').replace(json.dumps(record['executable']),
                                                               json.dumps(str(location/'executable'))))
    elapsed = time.monotonic() - started
    reason = ('verified Cargo target dependencies and products' if hit else plan.get('delegate')
              or ('Cargo target inputs changed' if previous else 'invalid cached product' if changes
                  else 'first build with compiler dependency evidence'))
    write(Path(logs[0]).with_suffix('.reuse.json'), dict(schema='txplane.cargo-binary-reuse.v1', key=current,
        hit=hit, reason=reason, previous_key=previous['key'] if previous else None, changes=[] if hit else changes,
        origin=str(location), producer_commit=record['producer_commit'], manifest_sha256=raw, seconds=elapsed))
    return 0, elapsed, 'finished'
