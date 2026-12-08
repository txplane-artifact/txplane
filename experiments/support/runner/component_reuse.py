"""Content-addressed compiler products; source revisions and verdicts are not keys."""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from build_storage import artifact_cache, cache_key, source_identity, source_layout, tool_identity
from configured_build import compilation_files, options as configured_options

ROOT = Path(__file__).resolve().parents[3]
_LOCKS = ContextVar('compiler_locks', default=frozenset())
sys.path.insert(0, str(ROOT/'scripts'))
from txplane_build_cache.components import crate_inputs, compile_inputs, preflight
from txplane_build_cache.context import resolve_context


def sha(path):
    with Path(path).open('rb') as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024*1024), b''):
            digest.update(block)
    return digest.hexdigest()


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name+'.new')
    temporary.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)+'\n')
    temporary.replace(path)


def storage(root):
    return Path(resolve_context(root)['cache_root'])/'artifacts/experiment-components-v1'


def record_commands(directory, name, produce, *, commands=None):
    """Keep the original compiler transcripts with generated Guest/TXAR products."""
    import base64
    directory=Path(directory);index=directory/'commands.json'
    before=len(commands) if commands is not None else len(json.loads(index.read_text())) if index.exists() else 0
    produce()
    rows=commands[before:] if commands is not None else json.loads(index.read_text())[before:]
    names={row[field] for row in rows for field in ('log','stderr') if row.get(field)}
    names.update(str(Path(name).with_suffix('.stderr')) for name in list(names)
                 if (directory/Path(name).with_suffix('.stderr')).is_file())
    logs={name:dict(sha256=sha(directory/name),
              base64=base64.b64encode((directory/name).read_bytes()).decode()) for name in names}
    write(directory/name,dict(commands=rows,logs=logs))


@contextmanager
def compiler_lock(target):
    """Different artifact keys must not race the same mutable Cargo/Make target."""
    target = Path(target).resolve()
    if str(target) in _LOCKS.get():
        yield
        return
    lock = target.parent/('.'+target.name+'-compiler.lock')
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open('a') as stream:
        from experiment_timing import stage
        with stage('Waiting for compilation cache lock',str(target),paths=[target]):
            fcntl.flock(stream, fcntl.LOCK_EX)
        token=_LOCKS.set(_LOCKS.get() | {str(target)})
        try:
            with stage('Compilation cache occupancy',str(target),paths=[target],recursive=True):
                yield
        finally:
            _LOCKS.reset(token)


def identity(root, kind, manifests, options, report, extra=()):
    root = Path(root).resolve()
    original=source_identity(root)
    inventory = compilation_files(original,root=root)
    inputs = {}
    for manifest in manifests:
        inputs.update(crate_inputs(root, manifest, inventory))
    if any(n.endswith(('rust_bpa_pack/build.rs', 'gen_contract_meta/build.rs')) for n in inputs):
        inputs.update(compile_inputs(root))
    from compile_policy import adapter, eligible, select
    explicit = set()
    for prefix in extra:
        if prefix in inventory and not adapter(prefix):
            explicit.add(prefix)
        inputs.update({n:h for n,h in inventory.items() if n in explicit or
                       n.startswith(prefix.rstrip('/')+'/') and eligible(n)})
    inputs = select(inputs, root=root, inventory=original, included=explicit)
    # The recipe's effective flags/options and explicit generators are inputs.
    # Report/oracle maintenance and the Git commit are provenance, not inputs.
    effective_options=configured_options(root, options)
    if 'configuration' in effective_options:
        # Effective projections, generators and declared compiler choices are
        # the contract. An unrelated edit to the adapter/oracle is provenance.
        effective_options['configuration'].pop('adapter_sha256',None)
    value = dict(recipe=kind, inputs=inputs, layout=source_layout(root, inputs),
                 tools=tool_identity(report), options=effective_options,
                 checkout=str(root))
    value=json.loads(json.dumps(value,allow_nan=False))
    return cache_key('experiment-component-v1', inputs, value['tools'],
                     {k:value[k] for k in ('recipe','options','checkout')}, value['layout']), value


def check_cache(directory):
    """Verify both original and migrated component records without live inputs."""
    from compile_policy import verify_origin
    directory=Path(directory)
    record=json.loads((directory/'component.json').read_text())
    value=record['identity']
    expected=cache_key('experiment-component-v1',value['inputs'],value['tools'],
        {k:value[k] for k in ('recipe','options','checkout')},value['layout'])
    paths=list(directory.rglob('*'))
    actual={p.relative_to(directory).as_posix() for p in paths if p.is_file()}
    retained=record.get('files',{}) if 'compiler_reuse_origin' in record else record['products']
    if (record['key']!=expected or actual!=set(retained)|{'component.json'}
            or any(p.is_symlink() for p in paths)):
        raise ValueError('component cache identity or inventory changed')
    for name, expected in record['products'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('invalid component product path')
        path=directory/name
        if (sha(path),path.stat().st_size,stat.S_IMODE(path.stat().st_mode))!=tuple(expected):
            raise ValueError('component cache product changed: '+name)
    if 'compiler_reuse_origin' in record:
        if {n:sha(directory/n) for n in actual if n!='component.json'}!=record['files']:
            raise ValueError('component cache origin inventory changed')
    verify_origin(directory,record)
    return record


def acquire(root, kind, manifests, options, outputs, produce, *, extra=(), report=None,
            compiler_target=None, receipt=None):
    """Validate every output on hits; atomically publish complete successful builds."""
    root = Path(root).resolve()
    if (not kind or Path(kind).name != kind or kind in ('.', '..') or not outputs
            or 'component.json' in outputs
            or any(not n or Path(n).is_absolute() or '..' in Path(n).parts for n in outputs)):
        raise ValueError('component needs named, relative compiler products')
    outputs = {n:Path(p) for n,p in outputs.items()}
    report = preflight(root) if report is None else report
    key, inputs = identity(root, kind, manifests, options, report, extra)
    location = storage(root)/kind/key
    started = time.monotonic()

    def validate(directory):
        record = check_cache(directory)
        if record['identity'] != inputs or record['key'] != key or set(record['products']) != set(outputs):
            raise ValueError('component cache identity or inventory changed: '+kind)
        return record

    from compile_policy import importer, metadata, effective_options
    def choices(value):
        return dict(recipe=value['recipe'],checkout=value['checkout'],options=effective_options(value['options']))
    expected_choices = choices(inputs)
    previous = None
    newest = -1
    def compare_candidate(path, record):
        nonlocal previous, newest
        before = record['identity']
        if choices(before) == expected_choices and path.stat().st_mtime_ns > newest:
            previous, newest = record, path.stat().st_mtime_ns

    def update_import(record):
        record.pop('inputs',None);record.pop('layout',None)
        record.update(identity=inputs,key=key)
    reuse=importer(location,check_cache,inputs['inputs'],inputs['layout'],inputs['tools'],choices(inputs),
        metadata(inputs['inputs'],inputs['inputs']),manifest='component.json',
        read_inputs=lambda d,r:r['identity']['inputs'],read_layout=lambda d,r:r['identity']['layout'],
        read_tools=lambda d,r:r['identity']['tools'],read_options=lambda d,r:choices(r['identity']),
        read_inventory=lambda d,r:{n:p[0] for n,p in r['products'].items()},update=update_import, observe=compare_candidate)
    with artifact_cache(location, validate, reuse=reuse) as (cached, hit):
        if not hit:
            if os.environ.get('TXPLANE_ARTIFACT_POLICY') == 'reuse-only':
                raise ValueError('component missing before measurement: '+kind+'; run its preparation node first')
            if compiler_target is None:
                produce()
            else:
                with compiler_lock(compiler_target):
                    produce()
            if identity(root, kind, manifests, options, report, extra) != (key, inputs):
                raise ValueError('compiler inputs changed during build: '+kind)
            products = {}
            for name, output in outputs.items():
                if not output.is_file() or output.is_symlink():
                    raise ValueError('missing or linked compiler product: '+str(output))
                dest = cached/name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(output, dest)
                products[name] = [sha(dest), dest.stat().st_size, stat.S_IMODE(dest.stat().st_mode)]
            write(cached/'component.json', dict(key=key, identity=inputs, products=products,
                producer_commit=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()))
        record = validate(cached)
        if hit:
            for name, output in outputs.items():
                output.parent.mkdir(parents=True, exist_ok=True)
                fd, temporary = tempfile.mkstemp(prefix='.component-', dir=output.parent)
                os.close(fd)
                try:
                    shutil.copy2(cached/name, temporary)
                    os.replace(temporary, output)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
    changes = []
    if previous and not hit:
        before = previous['identity']
        for name in sorted(before['inputs'].keys() | inputs['inputs'].keys()):
            old = [before['inputs'].get(name), before['layout'].get(name)]
            new = [inputs['inputs'].get(name), inputs['layout'].get(name)]
            if old != new:
                change = 'added' if old[0] is None else 'removed' if new[0] is None else 'changed'
                changes.append(dict(path=name, change=change, before=old, after=new))
        if before['tools'] != inputs['tools']:
            changes.append(dict(path='compiler toolchain', change='changed',
                                before=before['tools'], after=inputs['tools']))
    decision = dict(schema='txplane.component-reuse.v1', kind=kind, key=key, hit=hit,
                    reason='verified matching inputs and products' if hit else (
                        'component inputs changed' if changes else 'no matching complete component'),
                    changes=changes, previous_key=previous['key'] if previous and not hit else None,
                    origin=str(location), producer_commit=record['producer_commit'],
                    products=record['products'], seconds=time.monotonic()-started)
    if receipt is not None:
        write(receipt, decision)
    return decision
