"""Verify the shipped redraw closure and VM fixture assets without Git or downloads."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'experiments/support/plot'))
from paper_style import DEFAULT_DATASET_REL
from source_resolver import PaperSources


def require(condition, message):
    if not condition:
        raise ValueError(message)


def contained(root, relative):
    root = root.resolve()
    name = Path(relative)
    require(not name.is_absolute() and '..' not in name.parts, 'unsafe input path: ' + str(relative))
    path = (root/name).resolve()
    require(path.is_relative_to(root) and path.is_file(), 'missing or external input: ' + str(relative))
    return path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_bytes(root, name, expected):
    require(isinstance(expected, str) and re.fullmatch(r'[0-9a-f]{64}', expected), 'invalid SHA-256: ' + name)
    require(digest(contained(root, name)) == expected, 'input digest mismatch: ' + name)


def verify_dataset(root, dataset):
    batch = root/Path(dataset)
    inputs = json.loads(contained(root, str(Path(dataset)/'paper-inputs.json')).read_text())
    require(inputs.get('schema') == 'txplane.paper-inputs.v1', 'unsupported paper input schema')
    require(inputs.get('inputs'), 'empty dataset inputs')
    for relative in inputs['inputs'].values():
        name = Path(relative)
        require(not name.is_absolute() and '..' not in name.parts, 'unsafe dataset reference')
        path = (batch/name).resolve()
        require(path.is_relative_to(batch.resolve()) and path.exists(), 'missing dataset reference: ' + str(relative))
    manifest = json.loads(contained(root, str(Path(dataset)/'paper/figures_manifest.json')).read_text())
    require(manifest.get('schema') == 'txplane.paper-figures-manifest.v1', 'unsupported figure manifest schema')
    require(manifest.get('dataset') == dataset, 'dataset identity mismatch')
    artifacts = manifest.get('artifacts', {})
    require(artifacts and manifest.get('inputs_sha256'), 'empty figure input inventory')
    collected, outputs = {}, {}
    for name, row in artifacts.items():
        require(row.get('inputs') and row.get('outputs'), 'empty artifact: ' + name)
        for path, checksum in row['inputs'].items():
            require(path not in collected or collected[path] == checksum, 'conflicting input identity: ' + path)
            require(Path(path).is_relative_to(Path(dataset)), 'input outside selected dataset: ' + path)
            collected[path] = checksum
        for path, checksum in row['outputs'].items():
            require(path not in outputs or outputs[path] == checksum, 'conflicting output identity: ' + path)
            outputs[path] = checksum
    require(collected == manifest['inputs_sha256'], 'artifact inputs differ from global inventory')
    for name, checksum in collected.items():
        check_bytes(root, name, checksum)
    if 'crossover_csv' in inputs['inputs']:
        environment = (Path(dataset)/inputs['inputs']['crossover_csv']).with_name('environment.json')
        require(environment.as_posix() in collected, 'missing E08 crossover environment input')
        record = json.loads(contained(root, environment.as_posix()).read_text())
        build = record.get('build')
        require(isinstance(build, str) and Path(build).parts[:2] == ('experiments', 'results')
                and '..' not in Path(build).parts, 'E08 build must identify a checkout-relative experiment result')
    for name, checksum in outputs.items():
        check_bytes(batch/'paper', name, checksum)
    return dict(artifacts=len(artifacts), inputs=len(collected), frozen_outputs=len(outputs))


def verify_sloc(root):
    directory = root/'experiments/support/production-sloc/publication'
    sources = PaperSources(root=root, dataset=directory, r13_summary=directory/'paper-input.json')
    macros, _ = sources.resolve_r13()
    return len(macros)


def verify_vm_fixtures(root):
    check_bytes(root, 'vm/tests/assets/LICENSE-MIT',
                'c5cefff9f3cbe07d98050323f0b49fb981cb25c599c0dcf1b05a2b117632ef20')
    # Neither the retired interpreter nor old VM binaries belong in the current
    # delivery. Source-built test products are generated outside this directory.
    old_core = root/'chain/rv32-core'
    require(not old_core.exists() and not old_core.is_symlink(),
            'retired interpreter present: chain/rv32-core')
    binaries = [p.relative_to(root).as_posix() for p in (root/'vm/tests/assets').rglob('*')
                if p.suffix.lower() in {'.elf', '.so', '.bpa'}]
    require(not binaries, 'prebuilt VM fixture present: ' + ', '.join(sorted(binaries)))
    return dict(prebuilt_binaries=len(binaries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--dataset', default=str(DEFAULT_DATASET_REL), help='selected dataset path relative to the source root')
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        name = Path(args.dataset)
        require(not name.is_absolute() and '..' not in name.parts, 'unsafe dataset path')
        result = dict(status='PASS', dataset=verify_dataset(root, args.dataset),
                      vm_fixtures=verify_vm_fixtures(root), production_sloc_macros=verify_sloc(root), scientific_admission='NOT_EVALUATED')
        index = json.loads(contained(root, 'experiments/e06-cost-breakdown/evidence-index.json').read_text())
        require(index.get('schema') == 'txplane.e06-evidence-index.v1' and isinstance(index.get('entries'), list),
                'invalid E06 evidence index')
        result['e06_recorded_entries'] = len(index['entries'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
