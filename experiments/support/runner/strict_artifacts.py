"""Retain completed T1--T9 artifact bytes before strict checkout cleanup.

Reads only the already completed stage manifests and their named artifacts.
No build, transaction, package scan or lock replacement is performed.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil

RETENTION_DIR = 'retained-stage-artifacts'


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def verify(root, manifest, *, inventory=None):
    """Verify retained bytes using only relocated native manifests and files."""
    root = Path(root).resolve()
    manifest = Path(manifest).resolve()
    if not manifest.is_relative_to(root):
        raise ValueError('retention manifest escapes run')
    value = json.loads(manifest.read_text())
    if value['schema'] != 'txplane.strict-artifact-retention.v1' or value['status'] != 'PASS' or value['failures']:
        raise ValueError('retention attempt was not complete')
    old_root = Path(value['strict_root'])
    expected = {}
    external = {}

    def need(origin, pointer, digest, original=None):
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid native SHA-256 at ' + origin + pointer)
        expected[(origin, pointer, digest)] = original

    def walk(item, origin, pointer=''):
        if isinstance(item, dict):
            if isinstance(item.get('path'), str) and isinstance(item.get('sha256'), str):
                key = (origin, pointer, item['sha256'])
                if Path(item['path']).is_relative_to(old_root):
                    need(*key, item['path'])
                else:
                    if not re.fullmatch('[0-9a-f]{64}', item['sha256']):
                        raise ValueError('invalid external toolchain SHA-256')
                    external[key] = item['path']
            for k, v in item.items():
                walk(v, origin, pointer + '/' + k.replace('~', '~0').replace('/', '~1'))
        elif isinstance(item, list):
            for i, v in enumerate(item):
                walk(v, origin, pointer + '/' + str(i))

    for name in ('foundation-results/artifact-manifest.json',
                 't6-t8-results/runs/stable-final/artifact-manifest.json'):
        native = json.loads((root / name).read_text())
        if name.startswith('foundation-results/'):
            if not old_root.is_absolute() or Path(native['kernel']['path']) != old_root / 'foundation-results/kernel-stable-v1.elf':
                raise ValueError('retained strict root differs from Foundation kernel origin')
        walk(native, name)
    children = list((root / 't9-results').glob('run-*'))
    if len(children) != 1:
        raise ValueError('T9 identity is ambiguous')
    t9 = children[0]
    result = json.loads((t9 / 'acceptance.json').read_text())
    if result['overall_status'] != 'PASS':
        raise ValueError('T9 was not accepted')
    origin = (t9 / 'acceptance.json').relative_to(root).as_posix()
    a = result['artifacts']
    for name in ('bpa_sha256', 'kernel_sha256', 'fault_probe_sha256'):
        need(origin, '/artifacts/' + name, a[name])
    for group in ('security_modules_sha256', 'lifecycle_observation_sources_sha256',
                  'type_projection_sources_sha256', 'performance_workloads_sha256'):
        for name, digest in a[group].items():
            need(origin, '/artifacts/' + group + '/' + name, digest)
    perf = json.loads((t9 / 'performance.json').read_text())
    origin = (t9 / 'performance.json').relative_to(root).as_posix()
    need(origin, '/artifacts/kernel_sha256', perf['artifacts']['kernel_sha256'])
    for digest in {r['bpa_sha256'] for r in perf['samples']}:
        need(origin, '/samples/*/bpa_sha256', digest)
    actual = {}
    paths = {}
    for row in value['records']:
        key = (row['origin'], row['pointer'], row['sha256'])
        if key in actual:
            raise ValueError('duplicate retained artifact identity')
        actual[key] = row['original_path']
        relative = Path(row['retained_path'])
        file = (root / relative).resolve()
        if relative.is_absolute() or '..' in relative.parts or not file.is_relative_to(root) or not file.is_file():
            raise ValueError('missing or escaped retained artifact')
        if file not in paths:
            paths[file] = (file.stat().st_size, sha(file))
        if type(row['bytes']) is not int or paths[file] != (row['bytes'], row['sha256']):
            raise ValueError('retained bytes differ from native reference')
    if actual.keys() != expected.keys() or any(original is not None and actual[k] != original for k, original in expected.items()):
        raise ValueError('retained inventory differs from native manifests')
    observed_external = {(r['origin'], r['pointer'], r['sha256']): r['path'] for r in value['external_toolchain_identities']}
    if observed_external != external or len(observed_external) != len(value['external_toolchain_identities']):
        raise ValueError('external toolchain identity inventory differs')
    if inventory is not None:
        # Run directory names are provenance. Keep the native JSON field as the
        # role so swapping the bytes of two differently used products is visible.
        for origin, pointer, digest in expected:
            if origin.startswith('t9-results/'):
                origin = 't9-results/' + Path(origin).name
            inventory.setdefault(origin + '#' + pointer, []).append(digest)
        for values in inventory.values():
            values.sort()
    return dict(status='PASS', references=len(actual), unique_files=len(paths),
        unique_bytes=sum(size for size, digest in paths.values()), external_toolchain_identities=len(external),
        scope='artifact integrity and native manifest coverage; no new semantic acceptance')


def compare_retained(left, right, name=RETENTION_DIR):
    inventories = []
    for root in (left, right):
        roles = {}
        verify(root, Path(root) / name / 'manifest.json', inventory=roles)
        inventories.append(roles)
    before, after = inventories
    changed = [key for key in sorted(before.keys() | after.keys())
               if before.get(key) != after.get(key)]
    return dict(scope='retained T1-T9 artifact roles', equal=not changed,
                changed_roles=changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('strict', type=Path)
    parser.add_argument('--name', default=RETENTION_DIR)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--verify-only', action='store_true')
    mode.add_argument('--compare-retained', type=Path, metavar='OTHER_STRICT_RUN',
                      help='compare verified retained T1-T9 artifacts by native role')
    args = parser.parse_args()
    assert args.name and all(c.isascii() and (c.isalnum() or c in '._-') for c in args.name)
    root = args.strict.resolve()
    source = root / '.work/source'
    out = root / args.name
    if args.compare_retained:
        comparison = compare_retained(root, args.compare_retained.resolve(), args.name)
        print(json.dumps(comparison))
        raise SystemExit(0 if comparison['equal'] else 1)
    if args.verify_only:
        print(json.dumps(verify(root, out / 'manifest.json')))
        return
    out.mkdir(exist_ok=False)
    shutil.copy2(Path(__file__), out / 'retain.py')
    records = []
    external = []
    failures = []

    def retain(path, expected, origin, pointer):
        path = Path(path)
        if not path.is_relative_to(root):
            external.append(dict(path=str(path), sha256=expected,
                origin=origin, pointer=pointer, scope='toolchain identity; not a run artifact'))
            return
        try:
            observed = sha(path)
            if observed != expected:
                raise ValueError('original bytes differ from completed stage')
            if path.is_relative_to(source):
                destination = out / 'source-artifacts' / path.relative_to(source)
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists():
                    if sha(destination) != expected:
                        raise ValueError('retained artifact collision')
                else:
                    shutil.copy2(path, destination)
                if sha(destination) != expected:
                    raise ValueError('copied bytes differ')
            else:
                destination = path
            records.append(dict(origin=origin, pointer=pointer,
                original_path=str(path), retained_path=destination.relative_to(root).as_posix(),
                bytes=path.stat().st_size, sha256=expected))
        except (OSError, ValueError) as error:
            failures.append(dict(origin=origin, pointer=pointer, path=str(path),
                expected_sha256=expected, error=str(error)))

    def walk(value, origin, pointer=''):
        if isinstance(value, dict):
            if isinstance(value.get('path'), str) and isinstance(value.get('sha256'), str):
                retain(value['path'], value['sha256'], origin, pointer)
            for key, item in value.items():
                walk(item, origin, pointer + '/' + key.replace('~', '~0').replace('/', '~1'))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                walk(item, origin, pointer + '/' + str(i))

    manifests = ['foundation-results/artifact-manifest.json',
        't6-t8-results/runs/stable-final/artifact-manifest.json']
    for name in manifests:
        walk(json.loads((root / name).read_text()), name)
    t9s = list((root / 't9-results').glob('run-*'))
    assert len(t9s) == 1
    t9 = t9s[0]
    result = json.loads((t9 / 'acceptance.json').read_text())
    assert result['overall_status'] == 'PASS'
    artifacts = result['artifacts']
    origin = (t9 / 'acceptance.json').relative_to(root).as_posix()
    fixture = source / 'contract-examples/txplane_t9_serial_callback'
    retain(fixture / 'out/txplane_t9_serial_callback.bpa', artifacts['bpa_sha256'], origin, '/artifacts/bpa_sha256')
    for name, digest in artifacts['security_modules_sha256'].items():
        retain(fixture / 'security-modules/out' / name, digest, origin, '/artifacts/security_modules_sha256/' + name)
    retain(fixture / 'security-modules/out/fault_probe.txar', artifacts['fault_probe_sha256'], origin, '/artifacts/fault_probe_sha256')
    # T10 may already have replaced the shared output. The same frozen T6
    # security-evidence Kernel is retained by its own stage manifest.
    retain(root / 't6-t8-results/runs/stable-final/kernel-stable-v1.elf',
        artifacts['kernel_sha256'], origin, '/artifacts/kernel_sha256')
    for group in ('lifecycle_observation_sources_sha256', 'type_projection_sources_sha256'):
        for name, digest in artifacts[group].items():
            retain(source / name, digest, origin, '/artifacts/' + group + '/' + name)
    for name, digest in artifacts['performance_workloads_sha256'].items():
        retain(source / 'experiments/workloads' / name, digest, origin, '/artifacts/performance_workloads_sha256/' + name)
    perf = json.loads((t9 / 'performance.json').read_text())
    kernels = list(t9.glob('txplane-t9-acceptance.*/performance-kernel.elf'))
    matches = [p for p in kernels if sha(p) == perf['artifacts']['kernel_sha256']]
    if len(matches) != 1:
        failures.append(dict(error='missing or ambiguous measured T9 Kernel', matches=list(map(str, matches))))
    else:
        retain(matches[0], perf['artifacts']['kernel_sha256'],
            (t9 / 'performance.json').relative_to(root).as_posix(), '/artifacts/kernel_sha256')
    candidates = [fixture / 'out/txplane_t9_serial_callback.bpa',
        *sorted((root / 'tmp').glob('t9-bindings-*/configured.bpa'))]
    by_hash = {}
    for path in candidates:
        if path.is_file():
            by_hash.setdefault(sha(path), path)
    for digest in sorted({row['bpa_sha256'] for row in perf['samples']}):
        if digest not in by_hash:
            failures.append(dict(error='measured BPA bytes missing', sha256=digest))
        else:
            retain(by_hash[digest], digest, (t9 / 'performance.json').relative_to(root).as_posix(), '/samples/*/bpa_sha256')
    report = dict(schema='txplane.strict-artifact-retention.v1',
        status='PASS' if not failures else 'INCOMPLETE',
        utc=datetime.now(timezone.utc).isoformat(), strict_root=str(root),
        records=records, external_toolchain_identities=external, failures=failures,
        scope='Completed T1--T9 manifest artifacts; T10 retains its own manifest/artifacts')
    (out / 'manifest.json').write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], records=len(records),
        unique_files=len({r['retained_path'] for r in records}), external=len(external), failures=failures), ensure_ascii=False))
    if failures:
        raise SystemExit(1)
    print(json.dumps(verify(root, out / 'manifest.json')))


if __name__ == '__main__':
    main()
