#!/usr/bin/env python3
"""G1-only archive/closeout. Offline rebuild uses the archived, frozen oracle."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys

VALIDATION = Path('target/e07-g1-validation')
PAPER = Path('experiments/results/E07/paper')
RUNS = ('e07-g1-20261015-paper-v1', 'e07-g1-20261015-paper-v2')
QUICK = Path('experiments/results/E07/quick/e07-g1-20261015-quick-v5')
ATTR = VALIDATION / 'attribution-v1'
PATCH = '8cefa8fe36a95b6c80f032a8648573c8f4471449ed10cd1e25bf0fed7a73b511'
EXTERNAL = ['P1-Cost external C2/H0/H1/H5/H6-S acceptance']


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + '\n')


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def inventory(root):
    result = {}
    for p in sorted(root.rglob('*')):
        require(not p.is_symlink(), 'archive must not depend on symlinks: ' + str(p))
        if p.is_file() and p != root / 'archive-manifest.json':
            result[str(p.relative_to(root))] = sha(p)
    return result


def verify_inventory(root):
    manifest = read(root / 'archive-manifest.json')
    require(manifest['schema'] == 'txplane.e07.g1-archive.v1', 'archive schema')
    require(inventory(root) == manifest['files'], 'archive file inventory/hash mismatch')
    return manifest


def pack(repo, archive):
    require(not archive.exists(), 'archive exists; choose a new archive id')
    archive.mkdir(parents=True)
    # Preserve historical bytes/paths beneath payload; only compiler intermediates are omitted.
    sources = [VALIDATION, QUICK, *(PAPER / r for r in RUNS)]
    for relative in sources:
        print('COPY', relative, flush=True)
        shutil.copytree(repo / relative, archive / 'payload' / relative,
                        ignore=shutil.ignore_patterns('aligned-compiler-cache', '__pycache__', '*.pyc'))
    shutil.copyfile(__file__, archive / 'closeout.py')
    write(archive / 'archive-manifest.json', dict(schema='txplane.e07.g1-archive.v1',
        original_workspace=str(repo), source_patch_sha256=PATCH,
        excluded=['aligned-compiler-cache', '__pycache__', '*.pyc'],
        provenance='Historical raw, binaries, scripts and reports copied byte-for-byte; no performance rerun',
        files=inventory(archive)))


def check_references(root, original_root, value):
    """Recheck historical path+sha records using the archive's relative path mapping."""
    if isinstance(value, dict):
        if isinstance(value.get('path'), str) and 'sha256' in value:
            old = Path(value['path'])
            if old.is_absolute() and old.is_relative_to(original_root):
                relative = old.relative_to(original_root)
                local = root / 'payload' / relative
                require(local.is_file() and sha(local) == value['sha256'], 'missing evidence: ' + str(relative))
        for item in value.values():
            check_references(root, original_root, item)
    elif isinstance(value, list):
        for item in value:
            check_references(root, original_root, item)


def diagnostics(payload, metadata, build):
    from e07_oracle import verify_sequence
    from e07_stats import analyze, paired
    attr = payload / ATTR
    aligned = read(attr / 'aligned-builds/manifest.json')
    require(aligned['status'] == 'PASS' and aligned['source_patch_sha256'] == PATCH, 'aligned source/status')
    require(aligned['original_manifest_sha256'] == sha(payload / PAPER / RUNS[0] / 'build/manifest.json'), 'aligned parent')
    for variant, record in aligned['variants'].items():
        for name, checksum in record['files'].items():
            require(sha(attr / 'aligned-builds' / variant / name) == checksum, 'aligned artifact ' + name)
    all_fixed, address_bases = [], {}
    for name, count in [('layout-control-v1', 200), ('layout-fixed-address-v1', 200), ('layout-fixed-extension-v1', 280)]:
        print('REBUILD', name, flush=True)
        directory = attr / name
        plan, saved = read(directory / 'plan.json'), read(directory / 'summary.json')
        require(plan['source_patch_sha256'] == PATCH and len(plan['jobs']) == count, 'diagnostic plan')
        samples = {'original': [], 'aligned64': []}
        for item in plan['jobs']:
            layout, job = item['layout'], item['job']
            admission = copy.deepcopy(build)
            if layout == 'aligned64':
                for variant, record in aligned['variants'].items():
                    admission['variants'][variant].update(driver=record['driver'], sha256=record['sha256'])
            raw = directory / 'raw' / layout / job['id']
            sample = verify_sequence(raw, job, admission, metadata)
            original = payload / PAPER / RUNS[0] / 'raw' / job['id']
            require((raw/'request.json').read_bytes() == (original/'request.json').read_bytes(), 'diagnostic input changed')
            reference = verify_sequence(original, job, build, metadata)
            require([r['semantics'] for r in sample['transactions']] ==
                    [r['semantics'] for r in reference['transactions']], 'diagnostic semantics')
            samples[layout].append(sample)
            if name != 'layout-control-v1':
                attempt = read(raw/'attempt.json')
                require(attempt['argv'][3:6] == ['setarch', 'x86_64', '-R'], 'address control')
                driver = attempt['argv'][6]
                maps = [line.split() for line in (raw/'process.maps').read_text().splitlines()
                        if line.split()[-1] == driver]
                require(bool(maps), 'recorded executable maps absent')
                base = min(int(r[0].split('-')[0], 16)-int(r[2], 16) for r in maps)
                address_bases.setdefault(layout+':'+job['variant'], set()).add(base)
        charts = {layout: analyze(metadata, rows) for layout, rows in samples.items()}
        for layout, chart in charts.items():
            require(chart['timer_qualified'], 'diagnostic timer')
            require(chart['comparisons'] == read(directory/(layout+'-statistics.json'))['comparisons'], 'diagnostic statistics')
        interactions = []
        for a, b in zip(charts['original']['comparisons'], charts['aligned64']['comparisons']):
            keys = ('group', 'workload', 'path', 'business_pages')
            require(all(a[k] == b[k] for k in keys), 'layout pairing')
            require([p['block'] for p in a['pairs']] == [p['block'] for p in b['pairs']] == list(range(10)), 'blocks')
            interactions.append(dict(**{k:a[k] for k in keys}, original=a, aligned64=b,
                aligned_minus_original_delta_ns=paired([y['delta_ns']-x['delta_ns'] for x,y in zip(a['pairs'],b['pairs'])], True),
                aligned_minus_original_thread_cpu_delta_ns=paired([y['thread_cpu_delta_ns']-x['thread_cpu_delta_ns'] for x,y in zip(a['pairs'],b['pairs'])], True)))
        require(interactions == saved['comparisons'], 'interaction regeneration')
        require(saved['sequences'] == count and saved['measured_transactions'] == count*100, 'sample totals')
        if name != 'layout-control-v1':
            all_fixed.extend(dict(r, diagnostic_batch=name) for r in interactions)
    require(all(len(v) == 1 for v in address_bases.values()), 'inconsistent executable load addresses')
    require(all_fixed == read(attr/'fixed-matrix.json')['comparisons'], 'complete fixed matrix')
    return all_fixed


def profile_check(payload, metadata, build):
    from e07_oracle import verify_sequence
    attr = payload / ATTR
    spec = importlib.util.spec_from_file_location('archived_callgrind', attr/'callgrind_recovery.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for path in ('resident', 'store'):
        directory = attr / (path+'16-callgrind')
        for variant in ('full-off', 'dirty-off'):
            raw = directory / variant
            job = read(raw/'attempt.json')['job']
            sample = verify_sequence(raw, job, build, metadata)
            saved = read(raw/'dumps.json')
            for dump in saved:
                parsed = module.parse_dump(raw/dump['file'])
                require(all(dump[k] == v for k,v in parsed.items()), 'Callgrind parse differs')
            populated = [d for d in saved if int(d['headers']['summary']) > 0]
            require(len(populated) == len(sample['transactions']) == 6, 'Callgrind population')
            inv = read(raw/'invocation.json')
            for dump, transaction in zip(populated, sample['transactions']):
                edge = [e for e in dump['calls'] if e['caller'] == inv['roi_symbol'] and e['callee'] == inv['run_next_symbol']]
                require(len(edge) == 1 and edge[0]['calls'] == 1 and edge[0]['Ir'] == dump['run_next_Ir'], 'Callgrind ROI')
                require(dump['role'] == transaction['role'], 'Callgrind role')
    # The instruction attribution is separately scoped; never converted into native time percentages.
    for row in read(attr/'recovery-instruction-attribution.json')['observations']:
        counts = {}
        for variant, key in [('full-off', 'full_Ir'), ('dirty-off', 'dirty_Ir')]:
            dumps = read(attr/(row['path']+'16-callgrind')/variant/'dumps.json')
            dump = next(d for d in dumps if d.get('ordinal') == row['ordinal'])
            require(row[key] == dump['run_next_Ir'], 'instruction total')
            counts[variant] = sum(e['calls'] for e in dump['calls'] if 'PageResetRecipeV1' in e['callee'] and 'apply_to_page' in e['callee'])
            require(counts[variant] == row['routine_calls'][variant]['apply_to_page'], 'recipe calls')


def verify(archive, output):
    require(not output.exists() and not output.is_relative_to(archive), 'use a new output directory outside the archive')
    manifest = verify_inventory(archive)
    payload = archive/'payload'
    sys.path.insert(0, str(payload/PAPER/RUNS[0]/'replay/experiments/support/runner'))
    from e07_experiment import verify as frozen_verify
    from e07_stats import render
    charts, summaries = {}, {}
    output.mkdir(parents=True)
    for relative in [QUICK, *(PAPER/r for r in RUNS)]:
        print('VERIFY', relative.name, flush=True)
        summary, chart = frozen_verify(payload/relative)
        require(summary['status'] == 'PASS' and summary['source_patch_sha256'] == PATCH, 'formal batch verification')
        require(summary == read(payload/relative/'summary.json'), 'historical summary changed')
        destination = output/relative.name
        destination.mkdir()
        render(destination, read(payload/relative/'run.json'), summary, chart)
        for name in ('chart-data.json', 'comparisons.tsv', 'costs.tsv', 'support-row.json', 'cleanup.svg', 'report.md'):
            require(sha(destination/name) == sha(payload/relative/'derived'/name), 'raw-to-derived mismatch: '+name)
        charts[relative.name], summaries[relative.name] = chart, summary
    batch = payload/PAPER/RUNS[0]
    metadata, build = read(batch/'run.json'), read(batch/'build/manifest.json')
    fixed = diagnostics(payload, metadata, build)
    profile_check(payload, metadata, build)
    acceptance = read(payload/VALIDATION/'fixes-v5/final-acceptance.json')
    implementation = read(payload/VALIDATION/'fixes-v5/implementation-validation.json')
    check_references(archive, Path(manifest['original_workspace']), acceptance)
    check_references(archive, Path(manifest['original_workspace']), implementation)
    require(acceptance['repairs_qualified'] and acceptance['clean_build_isolation_verified'], 'implementation/isolation')
    require(implementation['status'] == 'PASS' and implementation['source_patch_sha256'] == PATCH, 'implementation source')
    for chart in charts.values():
        if chart is charts[QUICK.name]:
            continue
        require(chart['timer_qualified'], 'formal timer')
        require(not any(r['regression_detected'] for r in chart['comparisons'] if r['group']=='clean-before-after'), 'clean regression')
    ablation = [r for r in fixed if r['group']=='ablation']
    gates = [r for r in fixed if r['group']=='gate-calibration']
    require({(r['path'],r['business_pages']) for r in ablation} == {(p,n) for p in ('resident','store') for n in (0,1,16,128)}, 'matrix coverage')
    require(all(r[l]['change_percent']['ci95'][1] < 0 for r in ablation for l in ('original','aligned64')), 'benefit claim')
    require(len(gates)==4 and all(r['original']['change_percent']['ci95'][1] < 0 < r['aligned64']['change_percent']['ci95'][0]
                and r['aligned_minus_original_delta_ns']['ci95'][0] > 0 for r in gates), 'layout attribution claim')
    result = dict(schema='txplane.e07.g1-closeout.v1', status='G1_COMPLETE', case_id='E07-COST-CLEANUP',
        source_commit=metadata['source_commit'], source_patch_sha256=PATCH, applies_to='Frozen measured source and artifacts, not arbitrary later HEAD',
        archive_manifest_sha256=sha(archive/'archive-manifest.json'), g1_pending=[], external_pending=EXTERNAL,
        clean_regression_qualified=True, clean_gate_attribution='Layout sensitivity established and disclosed; no zero-overhead claim',
        semantic_pass=True, paper_sampling_qualified=True, g1_development_acceptance=True,
        science_pass=False, paper_ready=False, original_batch_qualification_unchanged=True,
        formal_steady_transactions=64000, diagnostic_steady_transactions=68000,
        verification=['Complete archive hashes', 'Frozen oracle: quick and two paper batches', 'Raw-to-derived TSV/JSON/SVG equality',
                      '680 native diagnostic sequences and paired statistics', '480 actual executable maps',
                      'Off-build Callgrind raw parse, ROI and recipe-call counts', 'Historical implementation evidence references'],
        interpretation='When the standard write set is obtained, reducing the recovery range can be beneficial; it affects the layout. It’s not about tracking the net benefits compared to not tracking at all.')
    write(output/'acceptance.json', result)
    support = read(batch/'derived/support-row.json')
    support.update(run_id=archive.name, status='PASS', missing=EXTERNAL, clean_regression_qualified=True,
        closeout_schema='txplane.e07.g1-closeout.v1', g1_development_acceptance=True,
        source_batches=list(RUNS), archive_manifest_sha256=result['archive_manifest_sha256'],
        replication_comparisons=charts[RUNS[1]]['comparisons'][:8],
        layout_sensitivity_comparisons=ablation, limitations=[result['interpretation'],
            'Pointwise 95% intervals; no multiple-comparison adjustment', 'No pure algorithm percentage or hardware-cycle attribution'])
    write(output/'support-row.json', support)
    write(output/'verification.json', dict(status='PASS', archive_manifest_sha256=result['archive_manifest_sha256'],
        files_verified=len(manifest['files']), g1_pending=[], external_pending=EXTERNAL))
    print(json.dumps(result, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('pack')
    p.add_argument('repo', type=Path)
    p.add_argument('archive', type=Path)
    p = sub.add_parser('verify')
    p.add_argument('archive', type=Path)
    p.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'pack':
        pack(args.repo.resolve(), args.archive.resolve())
    else:
        verify(args.archive.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
