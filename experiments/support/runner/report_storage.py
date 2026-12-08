"""Optional lossless JSON references for derived reports, never raw evidence.

Each logical field lives in one existing detail file. Both the referenced bytes
and the reconstructed JSON value are checked. Legacy JSON remains readable.
"""
import hashlib
import json
from pathlib import Path

from t6_scan import require, sha, unique, write_new

SCHEMA = 'txplane.report-references.v1'
FIELDS = {
    'e06_cost': 'e06-cost.json',
    'e06_fine_diagnostics': 'e06-fine-diagnostics.json',
    'failure_termination': 'failure-termination.json',
    'observation_coverage': 'observation-coverage.json',
    'diagnostic_host_work': 'diagnostic-host-work.json',
    'diagnostic_stage_observation': 'diagnostic-stage-observation.json',
    'diagnostic_resources': 'diagnostic-resources.json',
    'lifecycle_cost': 'lifecycle-cost.json',
}


def logical_sha(value):
    """Hash canonical JSON using the C encoder, at most one top-level field at a time."""
    digest = hashlib.sha256()
    def emit(part):
        digest.update(json.dumps(part, ensure_ascii=False, sort_keys=True,
                                 allow_nan=False, separators=(',', ':')).encode())
    if isinstance(value, dict):
        digest.update(b'{')
        for index, key in enumerate(sorted(value)):
            if index: digest.update(b',')
            emit(key); digest.update(b':'); emit(value[key])
        digest.update(b'}')
    elif isinstance(value, list):
        digest.update(b'[')
        for index, item in enumerate(value):
            if index: digest.update(b',')
            emit(item)
        digest.update(b']')
    else:
        emit(value)
    return digest.hexdigest()


def local_file(parent, name):
    require(isinstance(name, str) and name not in ('', '.', '..')
            and Path(name).name == name and '/' not in name and '\\' not in name,
            'report reference must name a local file')
    path = parent / name
    require(not path.is_symlink(), 'report reference must not be a symlink')
    return path


def read_record(path):
    """Read legacy JSON or verify and rehydrate the compact report format."""
    cache = {}

    def load(current, expected=None, ancestors=()):
        require(current not in ancestors and len(ancestors) < 8, 'cyclic/deep report reference')
        raw = current.read_bytes() if current not in cache else cache[current]
        cache[current] = raw
        if expected is not None:
            require(sha(raw) == expected, 'report reference checksum differs')
        def invalid(value):
            raise ValueError(f'non-finite report number: {value}')
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
        if not isinstance(value, dict) or value.get('schema') != SCHEMA:
            return value
        require(set(value) == {'schema', 'inline', 'references', 'logical_sha256'}, 'invalid report envelope')
        require(isinstance(value['inline'], dict) and isinstance(value['references'], dict), 'invalid report fields')
        result = dict(value['inline'])
        for field, ref in value['references'].items():
            require(field not in result and isinstance(ref, dict) and set(ref) == {'file', 'sha256'},
                    'overlapping/invalid report reference')
            target = local_file(current.parent, ref['file'])
            result[field] = load(target, ref['sha256'], (*ancestors, current))
        require(logical_sha(result) == value['logical_sha256'], 'reconstructed report differs')
        return result

    return load(Path(path))


def write_record(path, value, references):
    """Write a new report only after each replacement is verified equivalent."""
    path = Path(path)
    require(isinstance(value, dict), 'referenced report must be an object')
    inline, refs = dict(value), {}
    for field, name in references.items():
        require(field in value, 'referenced field is missing')
        target = local_file(path.parent, name)
        require(target != path, 'self report reference')
        from storage import sha as file_sha
        before = file_sha(target)
        require(read_record(target) == value[field], f'report reference differs: {field}')
        require(file_sha(target) == before, 'reference changed while writing report')
        refs[field] = {'file': name, 'sha256': before}
        del inline[field]
    write_new(path, {'schema': SCHEMA, 'inline': inline, 'references': refs,
                     'logical_sha256': logical_sha(value)})


def write_chart(path, chart):
    write_record(path, chart, {key: name for key, name in FIELDS.items()
                              if key in chart and (path.parent / name).is_file()})
