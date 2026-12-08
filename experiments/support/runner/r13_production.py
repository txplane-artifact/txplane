"""Reproducible, configuration-selected production SLOC. No experiment execution.

Reads a committed Git tree and counts production SLOC on a fixed wide layout.
Rust is reformatted in a temporary copy before cfg selection. Original line
counts and audit locations are retained. Assembly uses pinned cloc.
"""
import argparse
from collections import defaultdict
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

TOOL_DIR = Path(__file__).resolve().parents[1] / 'production-sloc'
CLOC_SHA = '8c440a7da8ba2a166e294c298776807fd67c4a7de77126dd7c40d09878d51faa'
PARSER_FILES = ('Cargo.toml', 'Cargo.lock', 'src/main.rs', 'profiles.json')
RUSTFMT_TOOLCHAIN = 'nightly-2025-11-25'
RUSTFMT_VERSION = 'rustfmt 1.8.0-nightly (c871d09d1c 2025-11-24)'
SCHEMA = 'txplane.r13.production-sloc.v3'
POLICY = {
    'schema': 'txplane.r13.production-policy.v3',
    'unit': 'Wide-formatted production SLOC. Rust is reformatted with the pinned wide_rustfmt settings before cfg selection and physical-line counting. Assembly is counted as committed with cloc 2.04.',
    'source_code': 'Physical production SLOC in the committed layout. Audit line numbers refer to that layout.',
    'reference': 'https://dwheeler.com/sloccount/sloccount.html#sloc-definition',
    'selection': 'Release production contexts in profiles.json; normal local Cargo dependencies only. No dev/build dependencies or proc-macro implementation in runtime totals.',
    'syntax': 'syn 2.0.119; cfg/cfg_attr evaluated at item, field, variant, method, statement and expression boundaries. test, ktest and debug_assertions are false.',
    'macros': 'Authored macro definitions/invocations counted once, not expanded. cfg! expressions and optimizer-dead code remain source. Generated OUT_DIR configuration constants excluded and individually recorded.',
    'deduplication': 'Canonical Git paths and retained bytes unioned within each table. Shared ABI/Coin and symlink aliases never summed twice; software and host totals must not be added.',
    'unsafe': 'Explicit unsafe source tokens by construct, including macro templates, excluding comments/strings and generated expansions. Unsafe attributes listed separately.',
    'scope': 'Production source SLOC, not linked binary size, live instruction count, exact TCB, originality, or a memory-safety proof. Registry dependencies, Rust runtime, libc and OS are not counted.',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + '\n')


def read_manifest(path):
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    return tomllib.loads(path.read_text())


def read_json(path):
    return json.loads(Path(path).read_bytes())


def csv_data(rows, fields):
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def snapshot(root, revision, destination):
    """Copy only source/manifests, never SDK binaries, toolchains or old results."""
    commit = subprocess.check_output(['git', 'rev-parse', '--verify', revision + '^{commit}'], cwd=root, text=True).strip()
    tree = subprocess.check_output(['git', 'ls-tree', '-r', '-z', commit], cwd=root)
    selected = []
    for entry in tree.split(b'\0'):
        if not entry:
            continue
        meta, path = entry.decode().split('\t', 1)
        mode, kind, oid = meta.split()
        p = Path(path)
        if kind != 'blob' or set(p.parts) & {'target', 'docs', 'doc', 'vendor', 'prebuilt-tools', 'out'}:
            continue
        if path == 'Cargo.toml' or (path.startswith(('kernel/', 'common/', 'vm/', 'chain/', 'sdk-and-tools/crates/', 'sdk-and-tools/tools/source/'))
                and (p.suffix in {'.rs', '.S', '.s'} or p.name == 'Cargo.toml')) or path == 'experiments/support/g3_stage_marker.rs':
            selected.append(dict(path=path, mode=mode, git_blob=oid))
    process = subprocess.run(['git', 'cat-file', '--batch'], cwd=root,
        input=(''.join(r['git_blob'] + '\n' for r in selected)).encode(), capture_output=True, check=True)
    stream = io.BytesIO(process.stdout)
    for row in selected:
        oid, kind, length = stream.readline().decode().split()
        require(oid == row['git_blob'] and kind == 'blob', 'Git source identity changed')
        data = stream.read(int(length))
        require(stream.read(1) == b'\n', 'invalid Git blob stream')
        row['sha256'] = digest(data)
        path = destination / row['path']
        path.parent.mkdir(parents=True, exist_ok=True)
        if row['mode'] == '120000':
            require(not Path(data.decode()).is_absolute(), 'absolute source symlink')
            path.symlink_to(data.decode())
            row['target'] = data.decode()
        else:
            path.write_bytes(data)
    for row in selected:
        if row['mode'] == '120000':
            path = destination / row['path']
            require(path.resolve().is_relative_to(destination.resolve()) and path.is_file(), 'unresolved or external source alias: ' + row['path'])
    return dict(commit=commit, files=selected)


class Parser:
    def __init__(self, binary):
        self.process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def analyze(self, source, cfg, tokens_only=False):
        self.process.stdin.write(json.dumps(dict(source=source, cfg=sorted(cfg), tokens_only=tokens_only), ensure_ascii=False) + '\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        require(bool(line), 'Rust source parser exited unexpectedly')
        result = json.loads(line)
        require('error' not in result, 'Rust source parse failed: ' + result.get('error', ''))
        return result

    def predicate(self, expression, cfg):
        return not self.analyze('#[' + expression + '] fn selected() {}', cfg)['removed']

    def close(self):
        self.process.stdin.close()
        require(self.process.wait() == 0, 'Rust source parser failed')


def build_parser(tool, target):
    subprocess.run(['cargo', 'build', '--locked', '--release', '--manifest-path', str(tool / 'Cargo.toml'),
                    '--target-dir', str(target)], check=True)
    return target / 'release/txplane-production-sloc'


class CargoSources:
    """Resolve normal local path dependencies without building the measured project."""
    def __init__(self, tree, parser, cfg):
        self.tree, self.parser, self.cfg = tree, parser, cfg
        self.documents = {}

    def doc(self, name):
        name = (self.tree / name).resolve().relative_to(self.tree).as_posix()
        if name not in self.documents:
            self.documents[name] = read_manifest(self.tree / name)
        return self.documents[name]

    def workspace(self, manifest):
        package = self.doc(manifest).get('package', {})
        directory = (self.tree / manifest).parent
        if 'workspace' in package:
            return (directory / package['workspace'] / 'Cargo.toml').resolve().relative_to(self.tree).as_posix()
        for parent in (directory, *directory.parents):
            file = parent / 'Cargo.toml'
            if file.is_file() and parent.is_relative_to(self.tree):
                name = file.relative_to(self.tree).as_posix()
                if 'workspace' in self.doc(name):
                    return name
        raise ValueError('missing workspace for ' + manifest)

    def edition(self, manifest):
        edition = self.doc(manifest)['package'].get('edition', '2015')
        if edition == {'workspace': True}:
            edition = self.doc(self.workspace(manifest))['workspace']['package']['edition']
        return edition

    def dependencies(self, manifest):
        doc = self.doc(manifest)
        entries = dict(doc.get('dependencies', {}))
        for selector, section in doc.get('target', {}).items():
            if selector.startswith('cfg('):
                enabled = self.parser.predicate(selector, self.cfg)
            else:
                raise ValueError('explicit target triple needs a registered selection: ' + selector)
            if enabled:
                for name, settings in section.get('dependencies', {}).items():
                    # Cargo unions dependency features across active declarations.
                    old = entries.get(name, {})
                    if isinstance(old, dict) and isinstance(settings, dict):
                        settings = old | settings | {'features': sorted(set(old.get('features', [])) | set(settings.get('features', [])))}
                    entries[name] = settings
        result = {}
        for name, settings in entries.items():
            if isinstance(settings, str):
                settings = {'version': settings}
            base = Path(manifest).parent
            if settings.get('workspace'):
                workspace = self.workspace(manifest)
                parent = self.doc(workspace)['workspace']['dependencies'][name]
                if isinstance(parent, str):
                    parent = {'version': parent}
                settings = parent | settings | {'features': sorted(set(parent.get('features', [])) | set(settings.get('features', [])))}
                base = Path(workspace).parent
            settings = dict(settings)
            if 'path' in settings:
                settings['manifest'] = (self.tree / base / settings['path'] / 'Cargo.toml').resolve().relative_to(self.tree).as_posix()
            result[name] = settings
        return result

    def resolve(self, roots):
        requested = defaultdict(set)
        for root in roots:
            requested[root['manifest']].update(root['features'])
        excluded = set()
        previous = None
        while previous != {k: sorted(v) for k, v in requested.items()}:
            previous = {k: sorted(v) for k, v in requested.items()}
            for manifest in list(requested):
                doc = self.doc(manifest)
                features = doc.get('features', {})
                deps = self.dependencies(manifest)
                expanded = requested[manifest]
                active = {k for k, v in deps.items() if not v.get('optional', False)}
                forwards = defaultdict(set)
                visited = set()
                while expanded - visited:
                    feature = sorted(expanded - visited)[0]
                    visited.add(feature)
                    if feature.startswith('dep:'):
                        active.add(feature[4:])
                    elif '/' in feature:
                        dep, child = feature.split('/', 1)
                        if not dep.endswith('?'):
                            active.add(dep)
                        forwards[dep.removesuffix('?')].add(child)
                    elif feature in features:
                        expanded.update(features[feature])
                    elif feature in deps and deps[feature].get('optional'):
                        active.add(feature)
                    elif feature != 'default':
                        raise ValueError(f'unknown Cargo feature {manifest}: {feature}')
                for name in sorted(active):
                    require(name in deps, 'unknown dependency feature: ' + name)
                    dep = deps[name]
                    if 'manifest' not in dep:
                        excluded.add((manifest, name, 'registry dependency; not authored repository source'))
                        continue
                    child = dep['manifest']
                    child_doc = self.doc(child)
                    if child_doc.get('lib', {}).get('proc-macro'):
                        excluded.add((manifest, name, 'compile-time procedural macro; generated expansion not counted'))
                        continue
                    requested[child].update(dep.get('features', []))
                    requested[child].update(forwards[name])
                    if dep.get('default-features', True):
                        requested[child].add('default')
        units = []
        for manifest, expanded in sorted(requested.items()):
            doc = self.doc(manifest)
            lib = doc.get('lib', {}).get('path', 'src/lib.rs')
            roots_for_unit = [lib] if (self.tree / Path(manifest).parent / lib).is_file() else []
            roots_for_unit += [r['binary'] for r in roots if r['manifest'] == manifest and 'binary' in r]
            require(roots_for_unit, 'no runtime source root: ' + manifest)
            # Cargo does not invent a `feature="default"` cfg for crates with
            # no default feature declaration.
            features = sorted(f for f in expanded if ':' not in f and '/' not in f
                              and (f != 'default' or f in doc.get('features', {})))
            units.append(dict(manifest=manifest, package=doc['package']['name'], features=features,
                roots=[(Path(manifest).parent / p).as_posix() for p in roots_for_unit]))
        return units, [dict(manifest=m, dependency=d, reason=r) for m, d, r in sorted(excluded)]


def mask_bytes(source, ranges):
    data = bytearray(source)
    for r in ranges:
        for i in range(r['start'], r['end']):
            if data[i] not in (10, 13):
                data[i] = 32
    return bytes(data)


def merge_masks(original, versions):
    # Union membership, not string/line deduplication: distinct same-text lines
    # remain distinct and two production statements on one line count once.
    if len(versions) == 1:
        return versions[0]
    merged = bytearray(b' ' * len(original))
    for version in versions:
        for i, value in enumerate(version):
            if value != 32:
                merged[i] = value
    return bytes(merged)


def component(path):
    for prefix, label in (
        ('kernel/src/', 'kernel-core'), ('kernel/gkostd/', 'kernel-support'),
        ('kernel/kernel_abi/', 'shared-abi'), ('kernel/txplane-kernel-abi/', 'shared-abi'), ('kernel/rbpf_abi/', 'shared-abi'), ('common/txplane_abi/', 'shared-abi'),
        ('common/txplane_coin/', 'coin-semantics'),
        ('vm/riscv32_vm/src/core/host_mmu/', 'host-mmu'),
        ('vm/riscv32_vm/', 'vm-common'),
        ('vm/ledger_mock/', 'compiled-reference-support'), ('chain/chain-vm-mock/', 'compiled-reference-support'),
        ('chain/txplane-chain/src/workloads/', 'compiled-workload-support'),
        ('chain/', 'chain-runtime'), ('vm/', 'host-services'),
        ('sdk-and-tools/crates/txplane-runtime/', 'contract-sdk'),
        ('sdk-and-tools/crates/txplane-function-sdk/', 'function-sdk'),
        ('sdk-and-tools/crates/txplane-security-sdk/', 'security-sdk'),
        ('sdk-and-tools/', 'deployment-artifact-libraries'),
        ('experiments/support/g3_stage_marker.rs', 'compiled-marker-stubs'),
    ):
        if path.startswith(prefix):
            return label
    raise ValueError('uncategorized active source: ' + path)


def collect(tree, profiles, parser, *, editions=None, formatted=None):
    masks, audit, units_log, dependencies, generated, aliases = {}, [], {}, [], [], []
    manifests = set()
    for context, spec in profiles['contexts'].items():
        target_cfg = set(profiles['targets'][spec['target']])
        resolver = CargoSources(tree, parser, target_cfg)
        units, omitted = resolver.resolve(spec['roots'])
        units_log[context] = units
        dependencies += [dict(context=context, **r) for r in omitted]
        selected = defaultdict(list)
        for unit in units:
            cfg = target_cfg | {'feature=' + f for f in unit['features']}
            if editions is not None:
                edition = resolver.edition(unit['manifest'])
            queue = [(p, (tree / p).parent) for p in unit['roots']]
            seen = set()
            while queue:
                requested, module_dir = queue.pop()
                file = tree / requested
                canonical = file.resolve()
                require(canonical.is_relative_to(tree) and canonical.is_file(), 'missing module: ' + requested)
                path = canonical.relative_to(tree).as_posix()
                key = (path, str(module_dir))
                if key in seen:
                    continue
                seen.add(key)
                if path != requested:
                    aliases.append(dict(context=context, alias=requested, canonical=path))
                if canonical.suffix in ('.S', '.s'):
                    selected[path].append(canonical.read_bytes())
                    continue
                if editions is not None:
                    # A shared include must parse in every edition that consumes it.
                    editions[path] = min(edition, editions.get(path, edition))
                source = ((formatted / path) if formatted is not None else canonical).read_bytes()
                try:
                    result = parser.analyze(source.decode(), cfg)
                except ValueError as e:
                    raise ValueError(f'{context}:{path}: {e}') from e
                selected[path].append(mask_bytes(source, result['removed']))
                for r in result['removed']:
                    audit.append(dict(context=context, manifest=unit['manifest'], path=path,
                        start_line=source[:r['start']].count(b'\n')+1, end_line=source[:r['end']].count(b'\n')+1, **r))
                for link in result['links']:
                    kind = link['kind']
                    if kind == 'include' and link['path'] is None:
                        expected = profiles['generated_includes'].get(path)
                        require(expected and 'OUT_DIR' in link['name'] and ('"/' + expected + '"') in link['name'],
                                f'unregistered generated include at {path}:{link["line"]}: {link["name"]}')
                        generated.append(dict(context=context, path=path, line=link['line'], generated=expected,
                            reason='build-generated configuration constants, not authored production SLOC'))
                        continue
                    if kind == 'mod':
                        base = module_dir.joinpath(*link['modules'])
                        if link['path']:
                            # Out-of-line #[path] is relative to the containing file;
                            # in an inline module it is relative to that module directory.
                            base = base if link['modules'] else file.parent
                            candidates = [base / link['path']]
                        else:
                            candidates = [base / (link['name'] + '.rs'), base / link['name'] / 'mod.rs']
                        existing = [p for p in candidates if p.is_file()]
                        require(len(existing) == 1, f'missing/ambiguous module {path}:{link["name"]}: {candidates}')
                        child = existing[0]
                        directory = child.parent if child.name == 'mod.rs' else child.with_suffix('')
                    else:
                        child = file.parent / link['path']
                        directory = module_dir.joinpath(*link['modules'])
                    # Normalize .. without resolving symlink identity until dequeue.
                    child_name = Path(os.path.normpath(child)).relative_to(tree).as_posix()
                    queue.append((child_name, directory))
        manifests.update(resolver.documents)
        masks[context] = {p: merge_masks(rows[0], rows) for p, rows in selected.items()}
    return masks, dict(units=units_log, manifests=sorted(manifests), removed_ranges=audit, excluded_dependencies=dependencies,
        generated_includes=generated, aliases=aliases)


def count_cloc(directory, tool, paths):
    if not paths:
        return {}
    listing = directory.parent / (directory.name + '-files.txt')
    listing.write_text(''.join(p + '\n' for p in sorted(paths)))
    report = directory.parent / (directory.name + '-cloc.json')
    subprocess.run(['perl', str(tool), '--by-file', '--json', '--quiet', '--skip-uniqueness',
                    '--list-file=' + str(listing), '--report-file=' + str(report)], cwd=directory, check=True)
    raw = read_json(report)
    counts = {k.removeprefix('./'): v for k, v in raw.items() if k not in ('header', 'SUM')}
    for path in paths:
        if path not in counts:
            require(not (directory / path).read_bytes().strip(), 'cloc omitted nonempty source: ' + path)
            counts[path] = dict(code=0, comment=0, blank=len((directory / path).read_bytes().splitlines()), language='Rust')
    require(set(counts) == set(paths), 'cloc input set differs')
    return counts


def checked_rustfmt():
    rustup = shutil.which('rustup')
    command = [rustup, 'run', RUSTFMT_TOOLCHAIN, 'rustfmt'] if rustup else [shutil.which('rustfmt')]
    hint = f'R13 requires {RUSTFMT_VERSION}. Install with: rustup toolchain install {RUSTFMT_TOOLCHAIN} --profile minimal --component rustfmt'
    require(command[0], hint)
    version = subprocess.run([*command, '--version'], capture_output=True, text=True)
    require(version.returncode == 0 and version.stdout.strip() == RUSTFMT_VERSION, hint)
    return command


def format_sources(tree, directory, editions, formatter, settings):
    directory.mkdir()
    config = directory / 'rustfmt.toml'
    config.write_text(''.join(f'{name} = {json.dumps(value)}\n' for name, value in settings.items()))
    by_edition = defaultdict(list)
    for path, edition in sorted(editions.items()):
        destination = directory / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tree / path, destination)
        by_edition[edition].append(path)
    for edition, paths in sorted(by_edition.items()):
        result = subprocess.run([*formatter, '--edition', edition, '--config-path', str(config.resolve()), *paths],
                                cwd=directory, capture_output=True, text=True)
        require(result.returncode == 0, f'R13 wide formatting failed (edition {edition}): ' + result.stderr.strip())


def table_sources(masks, contexts):
    versions = defaultdict(list)
    for context in contexts:
        for path, data in masks[context].items():
            versions[path].append(data)
    return {p: merge_masks(rows[0], rows) for p, rows in sorted(versions.items())}


def calculate(tree, profiles, parser, cloc, work, *, formatter=None):
    editions = {}
    masks, audit = collect(tree, profiles, parser, editions=editions)
    formatted = work / 'wide-rust'
    format_sources(tree, formatted, editions, formatter or checked_rustfmt(), profiles['wide_rustfmt'])
    wide_masks, _ = collect(tree, profiles, parser, formatted=formatted)
    for context in masks:
        require(masks[context].keys() == wide_masks[context].keys(), 'formatted production scope changed: ' + context)
    files, unsafe = [], []
    for table, contexts in profiles['tables'].items():
        directory = work / table
        directory.mkdir()
        selected = table_sources(masks, contexts)
        counted = table_sources(wide_masks, contexts)
        cloc_paths = [p for p in selected if not p.endswith('.rs')]
        for path in cloc_paths:
            destination = directory / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(selected[path])
        codes = {p: row['code'] for p, row in count_cloc(directory, cloc, cloc_paths).items()}
        for path, data in selected.items():
            sites = []
            if path.endswith('.rs'):
                metrics = parser.analyze(data.decode(), set(), tokens_only=True)
                sites = metrics['unsafe_sites']
                codes[path] = metrics['physical_sloc']
            original_code = codes[path]
            if path.endswith('.rs') and counted[path] != data:
                codes[path] = parser.analyze(counted[path].decode(), set(), tokens_only=True)['physical_sloc']
            for line, kind in sites:
                unsafe.append(dict(table=table, path=path, line=line, kind=kind))
            files.append(dict(table=table, path=path, component=component(path), code=codes[path],
                unsafe=sum(kind != 'attribute' for _, kind in sites), unsafe_attributes=sum(kind == 'attribute' for _, kind in sites),
                original_sha256=digest((tree/path).read_bytes()), selected_sha256=digest(data),
                source_code=original_code, wide_selected_sha256=digest(counted[path])))
    measures = ('code', 'unsafe', 'unsafe_attributes', 'source_code')
    groups = defaultdict(lambda: dict(files=0, **dict.fromkeys(measures, 0)))
    for row in files:
        group = groups[(row['table'], row['component'])]
        group['files'] += 1
        for key in measures:
            group[key] += row[key]
    components = [dict(table=k[0], component=k[1], **v) for k, v in sorted(groups.items())]
    used = {r['path'] for r in files}
    excluded = [dict(path=p.relative_to(tree).as_posix(), reason='not reached from the registered production roots; test, tool, optional module or inactive backend')
                for p in sorted(tree.rglob('*')) if p.is_file() and not p.is_symlink() and p.suffix in ('.rs', '.S', '.s') and p.relative_to(tree).as_posix() not in used]
    return dict(policy=POLICY, files=files, components=components,
                unsafe_sites=unsafe, excluded_files=excluded, **audit)


def macro_name(row):
    return 'Sloc' + ''.join(p.title() for p in (row['table'] + '-' + row['component']).split('-'))


def products(out, result):
    write_json(out / 'production-sloc.json', result)
    for name, fields in (
        ('files', ('table', 'path', 'component', 'code', 'unsafe', 'unsafe_attributes', 'original_sha256', 'selected_sha256',
                   'source_code', 'wide_selected_sha256')),
        ('components', ('table', 'component', 'files', 'code', 'unsafe', 'unsafe_attributes', 'source_code')),
        ('unsafe_sites', ('table', 'path', 'line', 'kind')),
        ('excluded_files', ('path', 'reason')),
    ):
        (out / (name.replace('_', '-') + '.csv')).write_bytes(csv_data(result[name], fields))
    lines = ['# Production SLOC', '', 'Source: `' + result['source_commit'] + '`.', '',
             'Release source before macro expansion and dead-code elimination; shared paths deduplicated. Tests and disabled features excluded.', '']
    width = result['tools']['rustfmt']['settings']['max_width']
    lines += [result['policy']['unit'], '',
              f'The paper macros use the {width:,}-column layout. Source SLOC uses the committed layout.', '',
              '| Configuration | Component | Wide-formatted production SLOC | Source SLOC | Explicit unsafe | Unsafe attributes |',
              '| --- | --- | ---: | ---: | ---: | ---: |']
    for r in result['components']:
        lines.append(f'| {r["table"]} | {r["component"]} | {r["code"]:,} | {r["source_code"]:,} | {r["unsafe"]} | {r["unsafe_attributes"]} |')
    lines += ['', 'Software/Host tables each include the common Kernel and SDK; combined counts their source union. Do not add the tables.',
              'Compiled reference/workload support is disclosed separately. These are repository source counts, not a TCB-size or memory-safety claim.', '']
    (out / 'production-sloc.md').write_text('\n'.join(lines))
    tex = ['% Generated from production-sloc.json; never edit these numbers manually.']
    tex.append(f'% Wide-formatted production SLOC (rustfmt max_width={width}). Original counts are in components.csv.')
    for row in result['components']:
        name, value = macro_name(row), str(row['code'])
        tex.append('\\newcommand{\\' + name + '}{' + value + '}')
    (out / 'production-sloc.tex').write_text('\n'.join(tex) + '\n')


def check_cloc(cloc):
    require(digest(cloc.read_bytes()) == CLOC_SHA, 'expected the pinned upstream cloc 2.04 script')
    version = subprocess.check_output(['perl', str(cloc), '--version'], text=True).strip()
    require(version == '2.04', 'cloc 2.04 or its Perl dependencies are unavailable')


def resolve_cloc(explicit=None):
    """Use a pinned local copy offline, or cache the byte-verified upstream release."""
    explicit = explicit or os.environ.get('TXPLANE_CLOC_BIN')
    if explicit:
        tool = Path(explicit).expanduser().resolve()
        check_cloc(tool)
        return tool
    cache = Path(os.environ.get('XDG_CACHE_HOME') or Path.home()/'.cache')/'txplane/r13'
    tool = cache/'cloc-2.04'
    if not tool.is_file():
        installed = shutil.which('cloc')
        if installed and digest(Path(installed).read_bytes()) == CLOC_SHA:
            check_cloc(Path(installed))
            return Path(installed)
        from urllib.request import urlopen
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as scratch:
            candidate = Path(scratch)/'cloc'
            try:
                with urlopen('https://raw.githubusercontent.com/AlDanial/cloc/v2.04/cloc', timeout=30) as upstream:
                    candidate.write_bytes(upstream.read())
            except OSError as error:
                raise ValueError('could not obtain pinned cloc 2.04; supply --cloc FILE for offline use') from error
            check_cloc(candidate)
            candidate.replace(tool)
    check_cloc(tool)
    return tool


def count(root, revision, out, cloc, parser_binary=None):
    root, out, cloc = Path(root).resolve(), Path(out).resolve(), Path(cloc).resolve()
    require(not out.exists(), 'use a new statistics output directory')
    check_cloc(cloc)
    formatter = checked_rustfmt()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.r13-count-', dir=out.parent) as staging:
        bundle = Path(staging) / 'bundle'
        bundle.mkdir()
        result = write_count(root, revision, bundle, cloc, parser_binary, formatter)
        bundle.rename(out)
    return result


def write_count(root, revision, out, cloc, parser_binary, formatter):
    tree = out / 'source'
    tree.mkdir()
    source = snapshot(root, revision, tree)
    write_json(out / 'source-manifest.json', source)
    tool = out / 'tools/parser'
    for name in PARSER_FILES:
        destination = tool / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(TOOL_DIR / name, destination)
    shutil.copyfile(__file__, out / 'tools/r13_production.py')
    shutil.copyfile(cloc, out / 'tools/cloc')
    with tempfile.TemporaryDirectory(prefix='r13-production-') as temporary:
        work = Path(temporary)
        binary = Path(parser_binary).resolve() if parser_binary else build_parser(tool, work / 'parser-target')
        parser = Parser(binary)
        try:
            result = calculate(tree, read_json(tool/'profiles.json'), parser, out/'tools/cloc', work, formatter=formatter)
        finally:
            parser.close()
    result['source_commit'] = source['commit']
    result['schema'] = SCHEMA
    result['tools'] = tool_identity(out)
    products(out, result)
    seal = {p.relative_to(out).as_posix(): digest(p.read_bytes()) for p in sorted(out.rglob('*')) if p.is_file() and not p.is_symlink()}
    write_json(out / 'seal.json', seal)
    return result


def tool_identity(out):
    identity = dict(cloc=dict(version='2.04', sha256=CLOC_SHA), rust_parser='syn 2.0.119',
        analysis_sources={p.relative_to(out/'tools').as_posix(): digest(p.read_bytes())
                          for p in sorted((out/'tools').rglob('*')) if p.is_file() and p.name != 'cloc'})
    identity['rustfmt'] = dict(toolchain=RUSTFMT_TOOLCHAIN, version=RUSTFMT_VERSION,
                                   settings=read_json(out/'tools/parser/profiles.json')['wide_rustfmt'])
    return identity


def verify(out, parser_binary=None):
    out = Path(out).resolve()
    seal = read_json(out / 'seal.json')
    actual_paths = {p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file() and not p.is_symlink() and p.name != 'seal.json'}
    require(actual_paths == set(seal), 'statistics bundle file set changed')
    for name, sha in seal.items():
        require(digest((out/name).read_bytes()) == sha, 'statistics bundle changed: ' + name)
    source = read_json(out/'source-manifest.json')
    for row in source['files']:
        file = out/'source'/row['path']
        if row['mode'] == '120000':
            require(file.is_symlink() and file.readlink().as_posix() == row['target'], 'source alias changed')
        else:
            require(not file.is_symlink() and digest(file.read_bytes()) == row['sha256'], 'source changed')
    require(digest((out/'tools/cloc').read_bytes()) == CLOC_SHA, 'cloc identity changed')
    expected = read_json(out/'production-sloc.json')
    require(expected['schema'] == SCHEMA, 'expected a current production SLOC census')
    with tempfile.TemporaryDirectory(prefix='r13-production-replay-') as temporary:
        work = Path(temporary)
        binary = Path(parser_binary).resolve() if parser_binary else build_parser(out/'tools/parser', work/'parser-target')
        parser = Parser(binary)
        try:
            actual = calculate(out/'source', read_json(out/'tools/parser/profiles.json'), parser, out/'tools/cloc', work)
        finally:
            parser.close()
        actual.update(source_commit=source['commit'], schema=SCHEMA, tools=tool_identity(out))
        require(actual == expected, 'independent production SLOC recount differs')
        products(work, actual)
        for name in ('files.csv', 'components.csv', 'unsafe-sites.csv', 'excluded-files.csv', 'production-sloc.md', 'production-sloc.tex'):
            require((work/name).read_bytes() == (out/name).read_bytes(), 'derived table differs: ' + name)
    return dict(status='PASS', source_commit=source['commit'], independent_recount=True, performance_sampling=False)


def input_digest(files):
    return digest(json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode())


def publication_inputs(census, result, source):
    # Only production modules, actual Cargo inputs and the measurement implementation
    # establish identity. Git history, archived evidence and generated macros do not.
    paths = {row['path'] for row in result['files']} | set(result['manifests'])
    paths.update(row['alias'] for row in result['aliases'])
    hashes = {row['path']: row['sha256'] for row in source['files'] if row['path'] in paths}
    require(hashes.keys() == paths, 'missing production input in the source manifest')
    for name in PARSER_FILES:
        hashes['experiments/support/production-sloc/'+name] = digest((census/'tools/parser'/name).read_bytes())
    hashes['experiments/support/runner/r13_production.py'] = digest((census/'tools/r13_production.py').read_bytes())
    return hashes


def paper_macros(root, summary):
    """Read current-source paper counts, including in exports with a new or absent Git history."""
    require(summary['schema'] == 'txplane.r13.paper-input.v1' and summary['count_schema'] == SCHEMA,
            'unsupported R13 publication policy')
    root = root.resolve()
    hashes = {}
    for name in summary['inputs']:
        relative = Path(name)
        path = root/relative
        require(not relative.is_absolute() and '..' not in relative.parts and path.resolve().is_relative_to(root),
                'invalid R13 source input: ' + name)
        data = os.fsencode(path.readlink()) if path.is_symlink() else path.read_bytes()
        hashes[name] = digest(data)
    require(hashes and input_digest(hashes) == summary['source_sha256'],
            'R13 inputs differ from this checkout; refresh with experiments/run.sh reproduce --full --target R13')
    rows = summary['components']
    require(rows and all(type(r['code']) is int and r['code'] >= 0 for r in rows),
            'invalid R13 production counts')
    macros = {macro_name(row): str(row['code']) for row in rows}
    require(len(macros) == len(rows) and 'SlocCombinedKernelCore' in macros, 'incomplete or duplicate R13 components')
    return macros


def publish(root, revision, destination, cloc=None):
    """Recount before publishing. A resume reuses only a matching sealed census."""
    destination.mkdir(parents=True, exist_ok=True)
    census = destination/'census'
    if not census.exists():
        count(root, revision, census, resolve_cloc(cloc))
    source = read_json(census/'source-manifest.json')
    require(source['commit'] == revision, 'R13 source differs from the selected revision')
    result = read_json(census/'production-sloc.json')
    require(result['schema'] == SCHEMA and result['tools']['rustfmt']['settings'] == read_json(TOOL_DIR/'profiles.json')['wide_rustfmt'],
            'R13 publication requires the current wide-format counting policy')
    proof = verify(census)
    hashes = publication_inputs(census, result, source)
    summary = dict(schema='txplane.r13.paper-input.v1', count_schema=SCHEMA, rustfmt=result['tools']['rustfmt'],
                   source_sha256=input_digest(hashes), inputs=sorted(hashes), components=result['components'])
    summary_file = destination/'paper-input.json'
    write_json(summary_file, summary)
    identity = digest(summary_file.read_bytes())
    shutil.copyfile(census/'production-sloc.tex', destination/'production-sloc.tex')
    write_json(destination/'paper-inputs.json', dict(schema='txplane.paper-inputs.v1',
               inputs=dict(r13_summary=summary_file.name), r13_sha256=identity))
    return dict(status='published', source_commit=proof['source_commit'], independent_recount=True,
                source_sha256=summary['source_sha256'], input_sha256=identity,
                macro_sha256=digest((census/'production-sloc.tex').read_bytes()), macro_count=len(result['components']))


def publish_standalone(root, output, cloc):
    output = output.resolve()
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())),
            'choose a new or empty output directory for R13')
    output.parent.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], cwd=root, text=True).strip()
    with tempfile.TemporaryDirectory(prefix='.r13-publish-', dir=output.parent) as temporary:
        stage = Path(temporary)/'publication'
        receipt = publish(root, commit, stage/'R13', cloc)
        (stage/'derived').mkdir()
        macros = stage/'R13/census/production-sloc.tex'
        for name in ('production-sloc.tex', 'eval_numbers.tex'):
            shutil.copyfile(macros, stage/'derived'/name)
        stage.rename(output)
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('count', 'verify', 'publish'))
    p.add_argument('directory', type=Path)
    p.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    p.add_argument('--cloc', type=Path, help='pinned upstream cloc 2.04 script')
    p.add_argument('--parser', type=Path, help='already built pinned source parser (local development only)')
    args = p.parse_args()
    if args.action == 'publish':
        print(json.dumps(publish_standalone(args.root, args.directory, args.cloc)))
    elif args.action == 'count':
        result = count(args.root, 'HEAD', args.directory, resolve_cloc(args.cloc), args.parser)
        print(json.dumps(dict(status='COMPLETED', source_commit=result['source_commit'],
            directory=str(args.directory.resolve()), component_rows=len(result['components']), performance_sampling=False), ensure_ascii=False))
    else:
        print(json.dumps(verify(args.directory, args.parser), ensure_ascii=False))


if __name__ == '__main__':
    main()
