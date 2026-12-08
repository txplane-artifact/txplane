"""Seal a measured G4 campaign without changing its source files or old publications."""
import gzip
import hashlib
import json
import shutil
from pathlib import Path

PLOT_NAMES = ('latency', 'latency-mean', 'paired-deltas', 'paired-mean-deltas', 'cold-first-call')
PLOT_FORMATS = ('png', 'svg', 'pdf')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular_file(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and '..' not in relative.parts,
            f'unsafe archive member: {name}')
    path = root / relative
    for part in (path, *path.parents):
        if part == root:
            break
        require(not part.is_symlink(), f'symlink input is not archived: {part}')
    require(path.is_file() and path.resolve().is_relative_to(root),
            f'missing/nonregular archive input: {path}')
    return path


def file_list(root):
    require(root.is_dir(), f'missing input directory: {root}')
    result = []
    for path in sorted(root.rglob('*')):
        require(not path.is_symlink(), f'symlink input is not archived: {path}')
        if path.is_file():
            result.append(regular_file(root, path.relative_to(root)))
    return result


def copy_file(source, target, expected=None):
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with source.open('rb') as reader, target.open('xb') as writer:
        while chunk := reader.read(1024 * 1024):
            digest.update(chunk)
            writer.write(chunk)
    actual = digest.hexdigest()
    require(expected is None or actual == expected, f'input changed during copy: {source}')
    shutil.copystat(source, target, follow_symlinks=False)
    return actual


def compress_file(source, target, expected):
    """Preserve exact uncompressed bytes; normalize gzip timestamps and names."""
    target.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if source.suffix == '.gz' else open
    digest = hashlib.sha256()
    with opener(source, 'rb') as reader, target.open('xb') as writer:
        with gzip.GzipFile(filename='', mode='wb', fileobj=writer, mtime=0) as compressed:
            while chunk := reader.read(1024 * 1024):
                digest.update(chunk)
                compressed.write(chunk)
    require(digest.hexdigest() == expected, f'raw bytes changed during archive: {source}')


def uncompressed_sha(path, api):
    if path.suffix != '.gz':
        return api.sha(path)
    digest = hashlib.sha256()
    with gzip.open(path, 'rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def check_binding(raw, request, letter, build, api, diagnostic=False):
    require(raw['driver_sha256'] == api.sha(build / ('driver-diagnostic' if diagnostic else 'driver-off')),
            'receipt driver does not match the selected frozen build')
    for field, path in [('bpa_sha256', build / 'user.bpa'),
                        ('kernel_sha256', build / letter / 'kernel.elf')]:
        require(raw[field] == request[field] == api.sha(path), f'build binding mismatch: {letter} {field}')
    expected = api.sha(build / 'coin-function.txar') if letter == 'C' else None
    require(request['coin_module_sha256'] == expected, 'Coin module build binding mismatch')
    require(raw['diagnostic'] is diagnostic and request['diagnostic'] is diagnostic,
            'wrong probe mode in archived sequence')


def archive_campaign(api, results, out, build=None, figures=None, quick=None,
                     diagnostic=None, functional=None):
    require(__debug__, 'archive requires Python assertions enabled (do not use python -O)')
    results, out = Path(results).resolve(), Path(out).absolute()
    # Test the lexical destination before resolving it, so an existing symlink is rejected.
    figures = Path(figures).absolute() if figures is not None else (
        api.ROOT / 'experiments/e07-conditional-sharing/cases/semantic-placement-func/figures' / out.name)
    require(not out.exists() and not out.is_symlink(), f'archive destination already exists: {out}')
    require(not figures.exists() and not figures.is_symlink(), f'figure destination already exists: {figures}')
    out, figures = out.resolve(), figures.resolve()
    require(out != figures and not out.is_relative_to(figures) and not figures.is_relative_to(out),
            'archive and publication directories must be separate')
    sampling = api.read_json(results / 'sampling.json')
    build = Path(build if build is not None else sampling['build']).resolve()
    optional = {name: Path(path).resolve() for name, path in
                [('quick', quick), ('diagnostic', diagnostic), ('functional', functional)] if path is not None}
    require(('quick' in optional) == ('diagnostic' in optional),
            '--quick-results and --diagnostic-results must be supplied together')
    inputs = [results, build, *optional.values()]
    for destination in (out, figures):
        for source in inputs:
            require(destination != source and not destination.is_relative_to(source)
                    and not source.is_relative_to(destination),
                    f'output overlaps an input directory: {destination} / {source}')

    with api.exclusive():
        # Every input is validated before either destination is created. No source
        # verification/report function may write into an already measured directory.
        source_files = file_list(results)
        build_files = file_list(build)
        extra_files = {name: file_list(path) for name, path in optional.items()}
        require(sampling.get('profile') == 'paper' and sampling.get('blocks') == 10
                and sampling.get('steady') == 100 and sampling.get('warmup') == 2
                and sampling.get('cold') == 1, 'archive requires the frozen formal paper sampling protocol')
        manifest = api.read_json(regular_file(build, 'manifest.json'))
        require(api.sha(build / 'manifest.json') == sampling['manifest_sha256'],
                'build manifest differs from the measured campaign')
        for name, record in manifest['files'].items():
            path = regular_file(build, name)
            require(api.sha(path) == record['sha256'] and path.stat().st_size == record['bytes'],
                    f'changed frozen build file: {name}')
        for name in ['user.bpa', 'coin-function.txar', 'driver-off', 'driver-diagnostic',
                     'A/kernel.elf', 'C/kernel.elf', 'B/kernel.elf', 'source.tar.gz', 'source.patch']:
            regular_file(build, name)
        index = api.read_json(regular_file(results, 'index.json'))
        raw_plan, excluded, seen = [], set(), set()
        for item in index:
            name = item['name']
            expected_name = f"b{item['block']:02d}-{item['route']}-op{item['operation']}-n{item['count']}"
            require(name == expected_name and name not in seen, f'invalid/duplicate sequence name: {name}')
            seen.add(name)
            source = regular_file(results, item['raw'])
            require(api.sha(source) == item['sha256'], f'raw checksum mismatch: {source}')
            candidates = [results / (name + '.request.json'), results / 'requests' / (name + '.request.json.gz')]
            candidates = [p for p in candidates if p.exists()]
            require(len(candidates) == 1, f'missing/ambiguous recorded request: {name}')
            request_path = regular_file(results, candidates[0].relative_to(results))
            raw, request = api.read_json(source), api.read_json(request_path)
            check_binding(raw, request, item['route'], build, api)
            require((request['operation'], request['count']) == (item['operation'], item['count'])
                    and request['measured_transactions'] == 100 and request['warmup_transactions'] == 2
                    and request['resource_limit'] == 50_000_000, f'changed request protocol: {name}')
            raw_digest = uncompressed_sha(source, api)
            require(item.get('uncompressed_sha256', raw_digest) == raw_digest,
                    f'uncompressed checksum mismatch: {source}')
            raw_plan.append((item, source, raw_digest, request_path, uncompressed_sha(request_path, api)))
            excluded.update((source, request_path))
        verification = api.verify_saved(results, write_result=False)
        require(verification['status'] == 'PASS', 'formal campaign verification failed')
        if optional:
            if 'quick' in optional:
                quick_sampling = api.read_json(optional['quick'] / 'sampling.json')
                require(quick_sampling['manifest_sha256'] == sampling['manifest_sha256'],
                        'quick and formal campaigns used different builds')
                api.verify_saved(optional['quick'], write_result=False)
                for letter in api.ROUTES:
                    for op, n in api.CELLS + [(10, 8), (11, 1)]:
                        name = f'{letter}-op{op}-n{n}'
                        raw = api.read_json(regular_file(optional['diagnostic'], name + '.json'))
                        request = api.read_json(regular_file(optional['diagnostic'], name + '.request.json'))
                        check_binding(raw, request, letter, build, api, diagnostic=True)
                        api.verify(raw)
            if 'functional' in optional:
                require(api.read_json(regular_file(optional['functional'], 'verification.json'))['status'] == 'PASS',
                        'functional evidence does not report PASS')
        # Capture hashes before copying, including logs and optional metadata not
        # covered by prepare's original manifest.
        copied_plan = []
        for source in source_files:
            relative = source.relative_to(results)
            if source not in excluded and len(relative.parts) == 1:
                copied_plan.append((source, Path('source') / relative, api.sha(source)))
        copied_plan += [(p, Path('build') / p.relative_to(build), api.sha(p)) for p in build_files]
        for name, files in extra_files.items():
            copied_plan += [(p, Path(name) / p.relative_to(optional[name]), api.sha(p)) for p in files]
        archive_info = dict(schema='txplane.e07.coin-archive.v1', status='incomplete',
                            source_results=str(results), measurement_run=results.name,
                            source_build=str(build), source_manifest_sha256=sampling['manifest_sha256'],
                            figure_directory=str(figures), archive_script_sha256=api.sha(Path(__file__)),
                            runner_script_sha256=api.sha(Path(api.__file__)),
                            raw_sequences=len(index), transactions_reexecuted=False,
                            optional_inputs={k: str(v) for k, v in optional.items()})
        out.mkdir(parents=True, exist_ok=False)
        api.write(out / 'archive.json', archive_info)
        publication_created = False
        try:
            new_index = []
            for item, source, raw_digest, request_path, request_digest in raw_plan:
                target = out / 'raw' / (item['name'] + '.json.gz')
                compress_file(source, target, raw_digest)
                row = {**item, 'raw': str(target.relative_to(out)), 'sha256': api.sha(target),
                       'uncompressed_sha256': raw_digest}
                new_index.append(row)
                compress_file(request_path, out / 'requests' / (item['name'] + '.request.json.gz'), request_digest)
            api.write(out / 'index.json', new_index)
            copy_file(results / 'sampling.json', out / 'sampling.json', api.sha(results / 'sampling.json'))
            for source, relative, digest in copied_plan:
                copy_file(source, out / relative, digest)
            copy_file(Path(api.__file__), out / 'reconstruction-script.py', api.sha(Path(api.__file__)))
            copy_file(Path(__file__), out / 'archive-script.py', api.sha(Path(__file__)))
            report_script = Path(__file__).with_name('e07_coin_report.py')
            copy_file(report_script, out / 'report-script.py', api.sha(report_script))
            # Recompute inside the new archive. The measured source and its
            # published figures remain untouched even if this stage fails.
            api.verify_saved(out)
            if 'diagnostic' in optional:
                api.diagnostics_report(out / 'diagnostic', out / 'quick')
            api.report(out)
            require((out / 'experiment-report.md').is_file(), 'missing generated Markdown report')
            plots = [(out / f'{name}.{extension}', f'{name}.{extension}')
                     for name in PLOT_NAMES for extension in PLOT_FORMATS]
            if 'diagnostic' in optional:
                plots += [(out / 'diagnostic' / f'diagnostic-boundaries.{ext}', f'diagnostic-boundaries.{ext}')
                          for ext in PLOT_FORMATS]
            for source, _ in plots:
                require(source.is_file(), f'missing archive figure: {source}')
            figures.mkdir(parents=True, exist_ok=False)
            publication_created = True
            api.write(figures / 'publication.json', dict(status='incomplete', archive=str(out)))
            for source, name in plots:
                copy_file(source, figures / name, api.sha(source))
            publication = {name: dict(sha256=api.sha(figures / name), bytes=(figures / name).stat().st_size)
                           for _, name in plots}
            api.write(figures / 'checksums.json', publication)
            api.write(figures / 'publication.json', dict(status='complete', archive=str(out),
                      measurement_run=results.name, figures=publication))
            api.write(out / 'figures.json', publication)
            archive_info['status'] = 'complete'
            archive_info['verification'] = verification
            api.write(out / 'archive.json', archive_info)
            checks = {str(p.relative_to(out)): dict(sha256=api.sha(p), bytes=p.stat().st_size)
                      for p in sorted(out.rglob('*')) if p.is_file() and p.name != 'checksums.json'}
            # Nested checksum files are also covered by the outer manifest.
            checks.update({str(p.relative_to(out)): dict(sha256=api.sha(p), bytes=p.stat().st_size)
                           for p in out.rglob('checksums.json') if p != out / 'checksums.json'})
            api.write(out / 'checksums.json', checks)
            for name, record in checks.items():
                require(api.sha(out / name) == record['sha256'], f'archive verification failed: {name}')
            for name, record in publication.items():
                require(api.sha(figures / name) == record['sha256'], f'publication checksum mismatch: {name}')
        except Exception as error:
            api.write(out / 'archive.json', {**archive_info, 'status': 'failed', 'error': str(error)})
            if publication_created:
                api.write(figures / 'publication.json', dict(status='failed', archive=str(out), error=str(error)))
            raise
        result = dict(status='PASS', archive=str(out), figures=str(figures),
                      sequences=len(index), verification=verification, transactions_reexecuted=False)
        print(json.dumps(result, ensure_ascii=False))
        return result
