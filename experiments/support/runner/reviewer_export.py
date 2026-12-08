"""Publish one verified native run without looking up any other run or publication."""
import csv
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

PLOT = Path(__file__).resolve().parents[1]/'plot'
sys.path.insert(0, str(PLOT))
from e05_experiment import read, write
from real_evidence import file_digest as digest


def csv_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as stream:
        csv.writer(stream).writerows(rows)


def portable_input(path, data):
    data.mkdir(parents=True, exist_ok=True)
    dest = data/path.name
    if dest.exists() and digest(dest) != digest(path):
        raise ValueError('colliding evidence names: ' + str(path))
    shutil.copyfile(path, dest)
    if path.suffix == '.tsv':
        with path.open(newline='', encoding='utf-8') as stream:
            csv_rows(data/(path.stem + '.csv'), csv.reader(stream, delimiter='\t'))
    return dest


NO_FIGURE = {'e01', 'e02', 'e04', 'e05', 'e08_consistency'}
SUPPLEMENTS = {'completion', 'diagnostics', 'semantic-gates', 'representatives', 'full-read'}


def quick_evidence(source, label, stage):
    """Retain the native engineering tables/plots and scalar observations, without deriving confidence intervals."""
    if source.is_file():
        paths = [source]
    else:
        paths = sorted(p for p in source.iterdir() if p.is_file() and (
            p.suffix in ('.tsv', '.csv', '.png', '.svg', '.pdf') or p.name in
            ('statistics.json', 'verification.json', 'result.json', 'summary.json', 'paired.json', 'curves.json')))
    if not paths:
        raise ValueError('missing native quick observations: ' + str(source))
    copied, rows = {}, []
    for path in paths:
        plot = path.suffix in ('.png', '.svg', '.pdf')
        dest = portable_input(path, stage/('figures' if plot else 'data')/label)
        copied[str(dest.relative_to(stage))] = digest(dest)
        if path.suffix == '.json':
            data = read(path)
            if isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(value, (str, bool, float, int)):
                        rows.append((path.name, key, value))
                    elif isinstance(value, dict) and 'sha256' in value:
                        rows.append((path.name, key, value['sha256']))
    if rows:
        csv_rows(stage/'data'/label/'observations.csv', [('receipt', 'field', 'value'), *rows])
    return copied


def publish(root, destination, target, profile, native_inputs, *, commit, run_id):
    from experiment_profile import public_profile, protocol_profile
    import experiment_hooks as hooks
    from paper_style import has_plotting_deps

    if not has_plotting_deps():
        raise ValueError('install experiments/requirements.txt to export selected results')
    profile = public_profile(profile)
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    evidence = dict(native_inputs)
    with TemporaryDirectory(prefix='.' + target + '-', dir=destination.parent) as temp:
        stage = Path(temp)/target
        stage.mkdir()
        manifest = dict(schema='txplane.reviewer-target.v1', target=target, profile=profile,
                        source_commit=commit, run_id=run_id, inputs={}, products={}, figure_bundles=[])
        for label, source in evidence.items():
            source = Path(source)
            if not source.exists():
                raise FileNotFoundError(f'{target} did not produce {label}: {source}')
            part = stage/'paper'/label
            result = None
            if profile == 'quick' and label not in NO_FIGURE and label != 'e08_crossover':
                manifest['inputs'].update(quick_evidence(source, label, stage))
                continue
            if label not in SUPPLEMENTS:
                export = getattr(hooks, 'export_' + label + '_paper')
                if label == 'g2':
                    result = export(source, part, paired_all_tsv=evidence['full-read'])
                elif label == 'e08_crossover':
                    result = export(source, part, run_profile=protocol_profile(profile))
                else:
                    result = export(source, part)
                if result is None and (profile == 'full' or label == 'e08_crossover'):
                    raise ValueError(f'{target}: incomplete paper inputs for {label} at {source}')
            if result:
                record = read(result)
                if not record['inputs_sha256'] or not record['outputs_sha256'] or not record['macro_count']:
                    raise ValueError(f'{target}: empty export for {label}')
                if label not in NO_FIGURE and not record['figures_rendered']:
                    raise ValueError(f'{target}: figure missing for {label}')
                portable = {}
                parents = [(root/name).parent for name in record['inputs_sha256']]
                common = Path(os.path.commonpath(parents))
                for filename, sha in record['inputs_sha256'].items():
                    path = root/filename
                    if digest(path) != sha:
                        raise ValueError('input changed during publication: ' + str(path))
                    dest = portable_input(path, stage/'data'/label/path.parent.relative_to(common))
                    portable[str(dest.relative_to(stage))] = sha
                manifest['inputs'].update(portable)
                for filename, sha in record['outputs_sha256'].items():
                    if digest(part/filename) != sha:
                        raise ValueError('output changed during publication: ' + filename)
                # All paths in the delivered per-part manifest can resolve after copying the bundle.
                record['inputs_sha256'] = {os.path.relpath(stage/name, part): sha for name, sha in portable.items()}
                record['input_path_base'] = 'this manifest directory'
                write(result, record)
                manifest['figure_bundles'].append(str(result.relative_to(stage)))
            else:
                if source.is_dir():
                    source = next((source/name for name in ('summary.json', 'statistics.json', 'result.json', 'metrics.tsv',
                                                            'cells.csv', 'application-coverage.tsv', 'paired.csv')
                                   if (source/name).is_file()), None)
                    if source is None:
                        raise ValueError(f'{target}: no native quick result for {label}')
                dest = portable_input(source, stage/'data'/label)
                manifest['inputs'][str(dest.relative_to(stage))] = digest(dest)
        macros = sorted((stage/'paper').glob('*/derived/eval_numbers_*.tex'))
        # The mode and the complete raw quick receipts stay explicit even when a
        # diagnostic-only quick run supplies no paper estimand or figure.
        if macros:
            values = merge_macros(macros, stage/'derived/eval_numbers.tex')
            csv_rows(stage/'data/metrics.csv', [('metric', 'value'), *sorted(values.items())])
        table = stage/'data/index.csv'
        csv_rows(table, [('input', 'sha256'), *sorted(manifest['inputs'].items())])
        manifest['products'] = {str(p.relative_to(stage)): digest(p) for p in sorted(stage.rglob('*')) if p.is_file()}
        write(stage/'manifest.json', manifest)
        stage.rename(destination)
    return manifest


def merge_macros(paths, destination):
    from paper_style import parse_tex_macros, write_tex_macros
    commands = {}
    for path in paths:
        for name, value in parse_tex_macros(path).items():
            if name in commands and commands[name] != value:
                raise ValueError('conflicting macro ' + name)
            commands[name] = value
    if not commands:
        raise ValueError('empty macro export')
    write_tex_macros(destination, commands)
    return commands


def campaign_macros(output, unit_macros, sloc=None):
    """Merge only source-verified SLOC and the selected groups' publications."""
    paths = list(unit_macros)
    destination = output/'derived/eval_numbers.tex'
    if sloc is not None:
        summary = output/'R13/paper-input.json'
        tex = output/'R13/census/production-sloc.tex'
        if digest(summary) != sloc['input_sha256'] or digest(tex) != sloc['macro_sha256']:
            raise ValueError('R13 macro input changed since the independent recount')
        paths.append(tex)
    merge_macros(paths, destination)
    if sloc is not None:
        shutil.copyfile(tex, destination.with_name('production-sloc.tex'))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('record', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    options = read(args.record)
    publish(Path(__file__).resolve().parents[3], args.destination, options['target'], options['profile'],
            [(key, Path(path)) for key, path in options['native_inputs']], commit=options['commit'], run_id=options['run_id'])
