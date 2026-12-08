"""Assess maintenance-only changes without renaming or resampling old evidence.

This is a source applicability proof, not a cached PASS. Native consumers must
still verify the original artifacts, raw population, strict run and test logs.
Unknown paths are measurement inputs: the allowlist cannot hide a system change.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from functools import lru_cache

from workspace_paths import experiment_status
from build_storage import git_source_inventory, source_identity, source_layout, verify_provenance


SCHEMA = 'txplane.acceptance-reuse.v1'
SELF = 'experiments/support/runner/acceptance_reuse.py'
VALIDATORS = {SELF, 'experiments/support/runner/domain_acceptance.py',
              'experiments/support/runner/r07_closeout.py', 'experiments/support/runner/control_strict.py',
              'experiments/support/runner/source_applicability.py'}
TEST_ROOTS = {'experiments/support/runner/tests/': 'runner',
              'experiments/e02-authorization/tests/': 'e02'}
TEST_ENTRIES = {'experiments/support/runner/runner_regression.py': 'runner'}
def require(ok, message):
    if not ok:
        raise ValueError('evidence reuse: ' + message)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def sha(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def category(name):
    # Workloads, protocols, compiler configuration, statistics, native tests and
    # T1--T10 launchers remain protected, regardless of their file extension.
    if name in VALIDATORS:
        return 'acceptance'
    if name in TEST_ENTRIES or any(name.startswith(root) for root in TEST_ROOTS):
        return 'unit-test'
    # Editorial docs are not measurement inputs; they are never hashed as design seals.
    if name.startswith(('docs/', 'experiments/publication/')):
        return 'documentation'
    return 'measurement'


def source_record(record):
    """Keep portable provenance, including link targets and executable modes."""
    value = {key: record[key] for key in ('base_commit', 'files', 'layout', 'dirty')}
    require(re.fullmatch('[0-9a-f]{40}', value['base_commit']) and value['dirty'] is False,
            'a clean committed source is required')
    require(value['files'] and value['files'].keys() == value['layout'].keys(), 'incomplete source layout')
    for name, checksum in value['files'].items():
        path = PurePosixPath(name)
        require(not path.is_absolute() and '..' not in path.parts and str(path) == name
                and re.fullmatch('[0-9a-f]{64}', checksum), 'invalid source inventory')
        layout = value['layout'][name]
        require(set(layout) == {'mode', 'target'} and layout['mode'] in ('100644', '100755', '120000'),
                'invalid source mode')
        if layout['mode'] == '120000':
            require(isinstance(layout['target'], str) and layout['target'], 'missing link target')
        else:
            require(layout['target'] is None, 'regular file has a link target')
    return value


def snapshot(root):
    root = Path(root).resolve()
    def state():
        commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
        status = experiment_status(root)
        require(not status, 'validation checkout must be clean, including untracked files')
        return commit
    commit = state()
    files = source_identity(root)
    layout = source_layout(root, files)
    require(state() == commit and source_identity(root) == files and source_layout(root, files) == layout,
            'source changed while assessing reuse')
    return source_record(dict(base_commit=commit, files=files, layout=layout, dirty=False))


@lru_cache(maxsize=8)
def _git_source(root, commit):
    """Read immutable Git blobs in one batch, without checking out or building."""
    require(re.fullmatch('[0-9a-f]{40}',commit),'invalid source commit')
    files, layout = git_source_inventory(root, commit)
    return source_record(dict(base_commit=commit,files=files,layout=layout,dirty=False))


def create_for_source(original_commit, validation, root, *, scope):
    """Automatic, explicit proof for a frozen consumer and an old strict run."""
    validation=source_record(validation);root=str(Path(root).resolve())
    original=_git_source(root,original_commit)
    require(validation==_git_source(root,validation['base_commit']),
            'consumer source inventory differs from its clean Git commit')
    result=dict(schema=SCHEMA,policy_sha256=sha(__file__),original=original,validation=validation,
                applicability_scope=scope,
                assessment=assessment(original,validation,scope=scope,root=Path(root)),
                scope='Retained complete original evidence; no new execution or renamed producer')
    if result['assessment']['measurement_inputs_unchanged']:
        result['protected_git_tree_sha256']=git_equivalence(root,original_commit,validation['base_commit'],scope=scope)
    verify(result)
    return result


def assessment(original, validation, *, scope='all', root=None, witnesses=None):
    original, validation = source_record(original), source_record(validation)
    def entry(source, name):
        return (dict(sha256=source['files'][name], **source['layout'][name])
                if name in source['files'] else None)
    changes = [dict(path=name, category=category(name), before=entry(original, name), after=entry(validation, name))
               for name in sorted(original['files'].keys() | validation['files'].keys())
               if entry(original, name) != entry(validation, name)]
    scoped = None
    config = None
    if scope != 'all':
        from source_applicability import assess, ROOT
        scoped = assess(original, validation, scope, root=ROOT if root is None else root, witnesses=witnesses)
        protected_names = set(scoped['inputs'])
        for row in changes:
            if row['path'] not in protected_names:
                row['category'] = ('unit-test' if row['path'].startswith('experiments/support/runner/tests/')
                                   else 'maintenance' if row['path'].startswith('experiments/support/runner/')
                                   else 'outside-scope')
    else:
        from source_applicability import config_projection, ROOT
        config = config_projection(original, validation, ROOT if root is None else root,
                                   (witnesses or {}).get('txplane.toml'))
        if config and config['values_sha256']['producer'] == config['values_sha256']['consumer']:
            for row in changes:
                if row['path'] == 'txplane.toml':
                    row['category'] = 'configuration-format'
    blocked = scoped['changed_inputs'] if scoped is not None else [row['path'] for row in changes if row['category'] == 'measurement']
    checks = set()
    for row in changes:
        name = row['path']
        if row['category'] == 'acceptance':
            checks.add('runner')
        if row['category'] == 'maintenance':
            checks.add('runner')
        checks.update(kind for root, kind in TEST_ROOTS.items() if name.startswith(root))
        if name in TEST_ENTRIES:
            checks.add(TEST_ENTRIES[name])
    protected = {name: entry(original, name) for name in original['files'] if category(name) == 'measurement'}
    if scoped is not None:
        protected = scoped['inputs']
    elif config:
        protected['txplane.toml']['sha256'] = config['values_sha256']['producer']
    result = dict(changes=changes, blocked_paths=blocked, measurement_inputs_unchanged=not blocked,
                protected_inputs_sha256=digest(protected), required_fresh_test_kinds=sorted(checks),
                strict_rerun_required=None if blocked else False,
                next_action='review changed measurement inputs' if blocked else 'verify original artifacts/raw/strict; supplement affected checks')
    if scoped is not None:
        result['source_applicability'] = scoped
    elif config:
        result['configuration'] = config
    return result


def git_equivalence(root, original_commit, validation_commit, *, scope='all'):
    """Independently check the named Git objects, not a supplied unchanged flag."""
    if scope != 'all':
        from source_applicability import require_applicable
        proof=require_applicable(_git_source(str(Path(root).resolve()), original_commit),
                                 _git_source(str(Path(root).resolve()), validation_commit), scope, root=root)
        require(proof['inputs'], 'empty protected Git tree')
        return digest(proof['inputs'])
    trees = []
    for commit in (original_commit, validation_commit):
        require(re.fullmatch('[0-9a-f]{40}', commit), 'invalid Git commit')
        raw = subprocess.check_output(['git', '-C', str(root), 'ls-tree', '-rz', '--full-tree', commit])
        tree = {}
        for row in raw.split(b'\0'):
            if row:
                identity, path = row.split(b'\t', 1)
                name = path.decode('utf-8')
                tree[name] = identity.decode('ascii')
        if scope == 'all':
            tree = {n:h for n,h in tree.items() if category(n) == 'measurement'}
        require(tree, 'empty protected Git tree')
        trees.append(tree)
    config_path = 'txplane.toml'
    old, new = (tree.get(config_path, '').split() for tree in trees)
    if old and new and old != new and old[:2] == new[:2] and old[0] in ('100644', '100755'):
        from source_applicability import config_values_sha256
        for tree, entry in zip(trees, (old, new)):
            data = subprocess.check_output(['git', '-C', str(root), 'cat-file', 'blob', entry[2]])
            tree[config_path] = ' '.join((*entry[:2], config_values_sha256(data)))
    require(trees[0] == trees[1], 'protected Git source trees differ')
    return digest(trees[0])


def create(bundle, source, *, scope='all'):
    bundle = Path(bundle)
    original = verify_provenance(bundle)
    require((bundle / 'source.patch').read_bytes() == b'', 'original source patch is not clean')
    original = source_record(original)
    validation = snapshot(source)
    result = dict(schema=SCHEMA, policy_sha256=sha(__file__), original=original, validation=validation,
                  observed_utc=datetime.now(timezone.utc).isoformat(),
                  assessment=assessment(original, validation, scope=scope, root=source),
                  scope='Original population and artifacts only; no new backend, sampling policy or scientific claim')
    if scope != 'all':result['applicability_scope'] = scope
    if result['assessment']['measurement_inputs_unchanged']:
        result['protected_git_tree_sha256'] = git_equivalence(source, original['base_commit'], validation['base_commit'], scope=scope)
    return result


def verify(record, *, original=None, source=None):
    require(record.get('schema') == SCHEMA and record.get('policy_sha256') == sha(__file__),
            'unknown or changed reuse policy; use the retained validator')
    witnesses=record['assessment'].get('source_applicability',{}).get('code_witnesses')
    if 'configuration' in record['assessment']:
        witnesses = {'txplane.toml': record['assessment']['configuration']['witnesses']}
    expected = assessment(record['original'], record['validation'], scope=record.get('applicability_scope','all'),
                          root=source, witnesses=witnesses)
    require(record['assessment'] == expected, 'change classification or required checks changed')
    require(expected['measurement_inputs_unchanged'], 'system/workload/measurement inputs changed: ' + ', '.join(expected['blocked_paths'][:8]))
    if original is not None:
        require(record['original'] == source_record(original), 'original source binding changed')
    if source is not None:
        require(record['validation'] == snapshot(source), 'validation source binding changed')
        require(git_equivalence(source, record['original']['base_commit'], record['validation']['base_commit'],
                                scope=record.get('applicability_scope','all'))
                == record['protected_git_tree_sha256'], 'protected Git identity changed')
    return expected


def check_test_origin(record, kind, source):
    verify(record)
    source = source_record(source)
    require(source in (record['original'], record['validation']), 'test source is outside the assessed pair')
    if kind in record['assessment']['required_fresh_test_kinds']:
        require(source == record['validation'], 'changed ' + kind + ' tests require fresh validation-source logs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True, help='original sealed source/build provenance')
    parser.add_argument('--source', type=Path, required=True, help='clean validation checkout')
    parser.add_argument('--output', type=Path, required=True, help='new receipt outside immutable evidence')
    parser.add_argument('--strict-run', type=Path, help='optionally reverify the original complete T1--T10 run')
    from source_applicability import SCOPES
    parser.add_argument('--scope', choices=('all', *SCOPES), default='all',
                        help='registered dependency scope; strict suites use strict-t1-t10')
    args = parser.parse_args()
    record = create(args.bundle, args.source, scope=args.scope)
    if record['assessment']['measurement_inputs_unchanged'] and args.strict_run:
        from control_strict import verify_build
        record['original_strict'] = dict(path=str(args.strict_run.resolve()),
                                        verification=verify_build(args.strict_run, args.bundle))
    require(not args.output.resolve().is_relative_to(args.bundle.resolve()), 'receipt must not modify the original bundle')
    with args.output.open('xb') as stream:
        stream.write(encoded(record))
    print(json.dumps(record['assessment'], ensure_ascii=False))
    return 0 if record['assessment']['measurement_inputs_unchanged'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
