"""Strict compatibility audit for validation-only E06 checkpoint handoff.

This does not stop services or alter evidence. It permits only a new downstream
analysis implementation while requiring all validation code and inputs to match.
The caller must freeze both operators and stop the old writer before publishing.
"""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(folder, expected):
    folder = Path(folder)
    raw = (folder/'operator.json').read_bytes()
    if sha(raw) != expected:
        raise ValueError('operator manifest changed')
    value = json.loads(raw)
    for name, digest in value['files'].items():
        if Path(name).name != name or sha((folder/name).read_bytes()) != digest:
            raise ValueError('operator source changed')
    return value


def compatible(old, old_sha, new, new_sha):
    old, new = Path(old), Path(new)
    before, after = manifest(old, old_sha), manifest(new, new_sha)
    if {k:v for k,v in before.items() if k != 'files'} != {k:v for k,v in after.items() if k != 'files'}:
        raise ValueError('measurement dependency metadata changed')
    if set(after['files']) != set(before['files']) | {'e06_evidence_analysis.py'}:
        raise ValueError('unexpected operator file set')
    changed = {name for name, digest in before['files'].items() if after['files'][name] != digest}
    if changed - {'e06_acceptance.py', 'e06_archive_operator.py'}:
        raise ValueError('validation dependency changed')

    trees = [ast.parse((path/'e06_acceptance.py').read_text()) for path in (old, new)]
    for tree in trees:
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_auxiliary_analyses')
        # Preserve imports and the complete serial path, permitting only the
        # downstream executor branch to differ. Every other AST node is fixed.
        stop = next(i for i, node in enumerate(function.body) if isinstance(node, ast.If)
                    and ast.dump(node.test) == ast.dump(ast.parse('executor is None', mode='eval').body))
        function.body = function.body[:stop + 1]
    if ast.dump(trees[0]) != ast.dump(trees[1]):
        raise ValueError('acceptance or validation semantics changed')

    class Loader(ast.NodeTransformer):
        def visit_Tuple(self, node):
            node.elts = [item for item in node.elts if not (isinstance(item, ast.Constant) and item.value == 'e06_evidence_analysis')]
            return self.generic_visit(node)
    loader = [Loader().visit(ast.parse((path/'e06_archive_operator.py').read_text())) for path in (old, new)]
    if ast.dump(loader[0]) != ast.dump(loader[1]):
        raise ValueError('archive loader changed beyond new analysis module')
    return {'changed_files': sorted(changed), 'added_files': ['e06_evidence_analysis.py'],
            'scope': 'accept/validation only; validator AST and dependency files unchanged; independent replay is never reused'}


def rekey(pool, record, identity, new_binding):
    if identity['namespace'] != 'accept' or identity['stage'] != 'validation':
        raise ValueError('only acceptance validation checkpoints may be transferred')
    if record['key'] != sha(pool.encoded(identity)):
        raise ValueError('checkpoint input/code/boot binding changed')
    if record['result_sha256'] != sha(pool.result_bytes(record['result'])):
        raise ValueError('checkpoint result changed')
    return {**record, 'key': sha(pool.encoded({**identity, 'binding': new_binding}))}


def prepare(old_config, new_config):
    """Return audited records in memory; this function never publishes them."""
    allowed = {'operator', 'operator_sha256', 'output', 'parallel'}
    if {k:v for k,v in old_config.items() if k not in allowed} != {k:v for k,v in new_config.items() if k not in allowed}:
        raise ValueError('postprocessing measurement configuration changed')
    if {k:v for k,v in old_config['parallel'].items() if k != 'checkpoints'} != {k:v for k,v in new_config['parallel'].items() if k != 'checkpoints'}:
        raise ValueError('postprocessing resource budget changed')
    audit = compatible(old_config['operator'], old_config['operator_sha256'], new_config['operator'], new_config['operator_sha256'])
    run = Path(old_config['collection']).resolve()
    destinations = [Path(new_config['parallel']['checkpoints']).resolve(), Path(new_config['output']).resolve()]
    protected = [run, Path(old_config['operator']).resolve(), Path(new_config['operator']).resolve(),
                 Path(old_config['parallel']['checkpoints']).resolve(), Path(old_config['output']).resolve()]
    for i, destination in enumerate(destinations):
        if any(destination.is_relative_to(p) or p.is_relative_to(destination) for p in protected + destinations[:i]):
            raise ValueError('handoff destination overlaps evidence or prior outputs')
    if sha((run/'campaign.json').read_bytes()) != old_config['campaign_sha256']:
        raise ValueError('campaign changed')
    manifest_path = run/'completed.json'
    completion = manifest_path.read_bytes()
    names = json.loads(completion)['runs']
    if len(names) != len(json.loads((run/'campaign.json').read_text())['entries']):
        raise ValueError('collection is incomplete')
    spec = importlib.util.spec_from_file_location('handoff_processing', Path(old_config['operator'])/'e06_processing.py')
    pool = importlib.util.module_from_spec(spec); spec.loader.exec_module(pool)
    stage = sha(pool.encoded(['accept', 'validation']))[:24]
    source, destination = (Path(config['parallel']['checkpoints'])/stage for config in (old_config, new_config))
    if destination.parent.exists() or Path(new_config['output']).exists():
        raise ValueError('handoff destination already exists')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    records, missing, fingerprints, units = {}, [], [], []
    for index, name in enumerate(names):
        path = (run/name).resolve()
        if not path.is_relative_to(run) or path == run:
            raise ValueError('run path escapes collection')
        job = f'{index:03}:{path.name}'
        filename = sha(pool.encoded(job))+'.json'
        checkpoint = source/filename
        if not checkpoint.is_file():
            missing.append(job)
            continue
        raw = checkpoint.read_bytes(); record = json.loads(raw)
        inputs = [str(path)]
        identity = {'binding': old_config['operator_sha256'], 'boot_id': boot, 'namespace': 'accept', 'stage': 'validation',
                    'arguments': {'path': str(path), 'index': index, 'total': len(names)}, 'inputs': pool.fingerprint(inputs)}
        value = rekey(pool, record, identity, new_config['operator_sha256'])
        fingerprints.append((inputs, identity['inputs'], job))
        records[str(destination/filename)] = value
        units.append({'job': job, 'source': str(checkpoint), 'source_sha256': sha(raw), 'old_key': record['key'],
                      'new_key': value['key'], 'result_sha256': value['result_sha256']})
    for args in fingerprints:
        pool.require_unchanged(*args)
    if manifest_path.read_bytes() != completion:
        raise ValueError('collection completion manifest changed')
    return records, {**audit, 'count': len(records), 'total': len(names), 'missing': missing, 'checkpoints': units,
                     'old_operator_sha256': old_config['operator_sha256'], 'new_operator_sha256': new_config['operator_sha256'],
                     'campaign_sha256': old_config['campaign_sha256'], 'completed_sha256': sha(completion)}
