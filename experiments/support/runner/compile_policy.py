"""Compiler inputs and migration of immutable legacy artifact caches.

Full source inventories and the original cache keys remain provenance. New
lookups exclude maintenance files; old records are verified before importing
their byte-identical products into a new, explicitly traced cache entry.
"""
import base64
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

SCHEMA = 'txplane.compiler-input-policy.v1'
_SPACE = re.compile(r'\s*(?:(?://[^\n]*(?:\n|$)|/\*.*?\*/)\s*)*', re.S)
# These adapters select an explicit recipe/options or perform bookkeeping.
# Actual source generators (e.g. generate.py and build_guards) remain inputs.
ADAPTERS = {'build_storage.py', 'configured_build.py', 'process_budget.py',
            'performance_host.py', 'real_build.py', 'e01_build.py',
            'domain_build.py', 'domain_workloads.py', 'e07_build.py',
            'e07_g2_build.py', 'compile_policy.py'}


def adapter(name):
    return (name == 'experiments/e02-authorization/build.py' or
            name.startswith('experiments/support/runner/') and Path(name).name in ADAPTERS)


def eligible(name):
    path = Path(name)
    if adapter(name):
        return False
    if path.suffix.lower() in ('.md', '.rst', '.svg', '.png', '.pdf'):
        return False
    if path.parts and path.parts[0] in ('docs', '.github'):
        return False
    # The Cargo generator declares every Python module in this package, even
    # when its name resembles a maintenance script.
    if path.parent == Path('scripts/txplane_config') and path.suffix == '.py':
        return True
    if name.startswith('scripts/') and path.suffix in ('.py', '.sh') and (
            {'test', 'tests'} & set(re.split('[-_]', path.stem)) or 'tests' in path.parts
            or path.name.startswith('check-')):
        return False
    if name.startswith('experiments/support/runner/') and (
            'tests' in path.parts or adapter(name)):
        return False
    if (name.startswith(('experiments/support/plot/', 'experiments/support/production-sloc/')) or
            name in ('experiments/reproduce-paper.sh', 'experiments/support/runner/r13_production.py')):
        return False
    return True


def _path_expression(source, offset, manifest_dir):
    """Resolve Rust literal/concat paths; OUT_DIR is generated, not a source file."""
    offset = _SPACE.match(source, offset).end()
    raw = re.match(r'r(#{0,255})"(.*?)"\1', source[offset:], re.S)
    if raw:
        return raw[2], offset + raw.end()
    literal = re.match(r'"(?:\\.|[^"\\])*"', source[offset:], re.S)
    if literal:
        return ast.literal_eval(literal[0]), offset + literal.end()
    macro = re.match(r'(concat|env)!\s*\(', source[offset:])
    if not macro:
        raise ValueError('not a static path expression')
    cursor = offset + macro.end()
    parts = []
    while True:
        cursor = _SPACE.match(source, cursor).end()
        if source[cursor:cursor+1] == ')':
            cursor += 1
            break
        part, cursor = _path_expression(source, cursor, manifest_dir)
        parts.append(part)
        cursor = _SPACE.match(source, cursor).end()
        if source[cursor:cursor+1] == ',':
            cursor += 1
        elif source[cursor:cursor+1] != ')':
            raise ValueError('not a static path expression')
    if macro[1] == 'env':
        return (str(manifest_dir()) if parts and parts[0] == 'CARGO_MANIFEST_DIR' else None), cursor
    return (''.join(parts) if all(p is not None for p in parts) else None), cursor


def source_references(root, name, source):
    def manifest_dir():
        parent = (root/name).parent
        while parent != root and not (parent/'Cargo.toml').is_file():
            parent = parent.parent
        return parent
    for match in re.finditer(r'include(?:_str|_bytes)?!\s*[(\[{]|#\s*\[\s*path\s*=\s*', source):
        try:
            value, _ = _path_expression(source, match.end(), manifest_dir)
        except (ValueError, SyntaxError):
            # Nonliteral macro-generated paths retain their generating sources;
            # they cannot be resolved by scanning the source inventory alone.
            continue
        if value is not None:
            yield value
    if Path(name).name == 'build.rs':
        # Direct build-script data reads and Cargo's literal dependency notices.
        for value in re.findall(r'"([^"\n]+\.(?:md|rst|svg|png|pdf))"', source):
            yield re.sub(r'^cargo::?rerun-if-changed=', '', value)


def select(files, *, root=None, inventory=None, included=()):
    inventory = files if inventory is None else inventory
    result = {n: h for n, h in files.items() if eligible(n)}
    for name in included:
        if name not in inventory:
            raise ValueError('missing explicit compiler input: ' + name)
        result[name] = inventory[name]
    if root is None:
        return result
    root = Path(root).resolve()
    pending = [n for n in result if n.endswith('.rs')]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen or not (root/name).is_file():
            continue
        seen.add(name)
        source = (root/name).read_text()
        for relative in source_references(root, name, source):
            lexical = Path(os.path.normpath((root/name).parent/relative))
            path = lexical.resolve()
            if not path.is_relative_to(root):
                raise ValueError('external compile-time input: ' + str(path))
            for dependency in (lexical, path):
                if not dependency.is_relative_to(root):
                    continue
                item = dependency.relative_to(root).as_posix()
                if item in inventory:
                    result[item] = inventory[item]
                    if item.endswith('.rs'):
                        pending.append(item)
    return result


def metadata(inputs, legacy):
    return dict(schema=SCHEMA, included=sorted(set(inputs) - set(select(legacy))))


def included(record):
    policy = record.get('compiler_input_policy')
    if policy is None:
        return ()
    if (policy.get('schema') != SCHEMA or not isinstance(policy.get('included'), list)
            or policy['included'] != sorted(set(policy['included']))
            or any(Path(n).is_absolute() or '..' in Path(n).parts for n in policy['included'])):
        raise ValueError('invalid compiler dependency policy')
    return policy['included']


def effective_options(options):
    result = json.loads(json.dumps(options))
    if isinstance(result.get('configuration'), dict):
        result['configuration'].pop('adapter_sha256', None)
    # Helpers are retained in provenance; generation sources and recipe choices
    # are independently present in the compiler input map and effective options.
    result.pop('build_helpers', None)
    if result.get('component') == 'host' and 'driver_overlay' in result and 'baseline_commit' in result:
        # G1 records the selected baseline commit for provenance. Actual baseline
        # sources/layout, overlay bytes, options and toolchains are compared
        # separately. Preserve baseline-vs-current distinction: their required
        # conformance evidence differs even when their executable bytes match.
        result['baseline_commit'] = '<source-provenance>'
    if isinstance(result.get('e08_shared_kernel'), dict):
        result['e08_shared_kernel'].pop('recipe_sha256', None)
    return result


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def verify_origin(directory, record, *, ignore=None, origin_directory=None):
    """A migrated cache must still contain every original product and log."""
    included(record)
    link = record.get('compiler_reuse_origin')
    if link is None:
        return
    directory = Path(origin_directory if origin_directory is not None else directory)
    name = link['path']
    if Path(name).name != name or sha(directory/name) != link['sha256']:
        raise ValueError('compiler reuse origin changed')
    proof = json.loads((directory/name).read_text())
    raw = base64.b64decode(proof['manifest_base64'], validate=True)
    if hashlib.sha256(raw).hexdigest() != proof['manifest_sha256']:
        raise ValueError('original compiler manifest changed')
    original = json.loads(raw)
    for name, digest in proof.get('files', original.get('files', {})).items():
        if ignore and ignore(name):
            continue
        if Path(name).is_absolute() or '..' in Path(name).parts or record['files'].get(name) != digest:
            raise ValueError('original compiler product changed: ' + name)


def importer(cache, validate, inputs, layout, tools, options, policy, *,
             manifest='manifest.json', inputs_field='inputs', layout_field='layout',
             project=None, read_options=None, read_tools=None, update=None,
             read_inventory=None, inventory_exclusions=(), finalize=None,
             read_inputs=None, read_layout=None, observe=None):
    """Return an import callback; original entries are never rewritten.

    The native validator runs on a matching original before any copying. The
    destination is the atomic artifact_cache staging directory, not a new run.
    """
    cache = Path(cache)
    def restore(destination):
        for candidate in sorted(cache.parent.iterdir()):
            path = candidate/manifest
            if candidate.name.startswith('.') or candidate.is_symlink() or not path.is_file():
                continue
            raw = path.read_bytes()
            old = json.loads(raw)
            if observe:
                observe(path, old)
            before = read_inputs(candidate, old) if read_inputs else old.get(inputs_field, {})
            if not set(policy['included']) <= before.keys():
                continue
            projected = project(before) if project is not None else select(before, included=policy['included'])
            old_layout = read_layout(candidate, old) if read_layout else old.get(layout_field, {})
            choices = read_options(candidate, old) if read_options else old.get('options', {})
            actual_tools = read_tools(candidate, old) if read_tools else old.get('tools')
            if (projected != inputs or {n:old_layout.get(n) for n in inputs} != layout
                    or actual_tools != tools or effective_options(choices) != effective_options(options)):
                continue
            validate(candidate)
            shutil.copytree(candidate, destination, dirs_exist_ok=True)
            original_name = 'compiler-origin-' + hashlib.sha256(raw).hexdigest() + '.json'
            proof = dict(schema='txplane.compiler-cache-migration.v1', path=str(candidate),
                         manifest_sha256=hashlib.sha256(raw).hexdigest(),
                         manifest_base64=base64.b64encode(raw).decode(),
                         reason='equal compiler inputs, effective options, tools and products')
            if read_inventory:
                proof['files'] = read_inventory(candidate, old)
            (destination/original_name).write_text(json.dumps(proof, sort_keys=True, indent=2)+'\n')
            record = dict(old)
            record.update({inputs_field:inputs, layout_field:layout,
                           'compiler_input_policy':policy,
                           'compiler_reuse_origin':dict(path=original_name, sha256=sha(destination/original_name))})
            if update:
                update(record)
            else:
                record.update(key=cache.name, options=options)
            record['files'] = {p.relative_to(destination).as_posix():sha(p)
                               for p in destination.rglob('*') if p.is_file() and p != destination/manifest
                               and p.relative_to(destination).as_posix() not in inventory_exclusions}
            (destination/manifest).write_text(json.dumps(record, sort_keys=True, indent=2)+'\n')
            if finalize:
                finalize(destination)
            verify_origin(destination, record)
            return True
        return False
    return restore
