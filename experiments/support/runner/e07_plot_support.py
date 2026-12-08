"""Restore G1's plotting imports from its recorded source, without rebuilding.

Historical G1 replay inventories omitted support/plot. Keep those inventories
and the frozen oracle unchanged: provide only hash-checked Python dependencies
through a private temporary import directory. A later checkout can retrieve the
original bytes from the recorded Git commit when its working files differ.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import tempfile

PREFIX = 'experiments/support/plot/'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_bytes(root, source, name, expected):
    path = root / name
    # Content is copied, never linked; an internal source symlink is allowed.
    if path.is_file() and path.resolve().is_relative_to(root.resolve()):
        data = path.read_bytes()
        if digest(data) == expected:
            return data, 'matching-working-tree-bytes'
    commit = source['base_commit']
    if source['dirty'] or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit):
        raise ValueError('G1 recorded plot dependency unavailable: ' + name + '; restore matching source, do not resample')
    logical, seen, data = name, set(), None
    while logical not in seen:
        seen.add(logical)
        result = subprocess.run(['git', 'cat-file', 'blob', commit + ':' + logical],
                                cwd=root, capture_output=True, timeout=30)
        if result.returncode != 0:
            break
        layout = source.get('layout', {}).get(logical, {})
        if layout.get('mode') != '120000':
            data = result.stdout
            break
        target = layout.get('target')
        if not isinstance(target, str) or result.stdout != target.encode() or target.startswith('/'):
            break
        logical = posixpath.normpath(str(PurePosixPath(logical).parent / target))
        if logical == '..' or logical.startswith('../'):
            break
    if data is None or digest(data) != expected:
        raise ValueError('G1 recorded plot dependency hash mismatch or unavailable: ' + name
                         + '; restore matching source, do not resample')
    return data, 'recorded-git-blob'


@contextmanager
def frozen_plot_environment(directory, root):
    directory, root = Path(directory).resolve(), Path(root).resolve()
    source_data = (directory / 'source.json').read_bytes()
    source = json.loads(source_data)
    files = {name: value for name, value in source['files'].items()
             if name.startswith(PREFIX) and name.endswith('.py')}
    if PREFIX + 'experiment_hooks.py' not in files:
        raise ValueError('G1 source inventory lacks its plotting dependency closure')
    for name, value in files.items():
        logical = PurePosixPath(name)
        if logical.is_absolute() or '..' in logical.parts or not re.fullmatch(r'[0-9a-f]{64}', value):
            raise ValueError('Invalid G1 plot dependency identity: ' + name)
    with tempfile.TemporaryDirectory(prefix='g1-frozen-plot-') as temporary:
        imports = Path(temporary)
        origins = {}
        for name, value in files.items():
            data, origins[name] = source_bytes(root, source, name, value)
            target = imports / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        environment = dict(os.environ, PYTHONPATH=str(imports / PREFIX), PYTHONDONTWRITEBYTECODE='1')
        proof = dict(schema='txplane.e07.frozen-plot-support.v1',
                     source_commit=source['base_commit'], source_sha256=digest(source_data),
                     files=files, origins=origins,
                     helper_sha256=digest(Path(__file__).read_bytes()),
                     scope='Presentation dependencies only; original oracle, build manifest and samples unchanged')
        yield environment, proof
