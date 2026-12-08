"""Plot G2's registered disjoint-write sweeps at the boundary and transaction scales."""
import argparse
import csv
from pathlib import Path
from statistics import median

import e07_g2_locality as loc
from e05_experiment import require, write
from e07_g2_scale_plot import COLORS, PAIR_STYLES, RW_PAIRS, read, rows, sha


def control_file(directory, filename, profile, schedules, *, phase):
    manifest = read(directory / 'manifest.json')
    result = read(directory / 'verification.json')
    require(result['semantic_verification'] == 'PASS' and result['profile'] == profile,
            'control and ordinary measurements must use the same verified profile')
    require(manifest.get('layout_scope') == 'one audited interpreter per semantic group',
            'control uses a different interpreter policy')
    for probe, (spec_hash, binaries) in schedules.items():
        require(manifest['source_specs']['write-locality-rw-' + probe] == spec_hash,
                'control uses a different source schedule')
        if phase and probe == 'off':
            continue  # The boundary clock has its own audited, instrumented ELF.
        hosts = manifest['hosts'][probe]
        for mode, binary in binaries.items():
            key = 'cow' if mode == 'cow' else 'rw-' + mode
            require(hosts[key]['sha256'] == binary['sha256'], 'control uses a different transport build')
    if phase:
        require(result.get('clock_counts_verified') and manifest.get('metric') == 'crossing and deferred first-write clocks',
                'missing count-verified crossing clocks')
    else:
        require(manifest.get('recheck_from') and 'metric' not in manifest,
                'supplementary points require an independent, uninstrumented recheck')
    path = directory / filename
    require(sha(path) == result['artifacts'][filename], 'control data changed since verification')
    return path


def figure_rows(run, crossings, recheck):
    study = run / 'write-locality'
    report = read(study / 'report/manifest.json')
    profile = report['profile']
    arm = study / 'batch/rw-off'
    pairs = arm / 'paired.json'
    require(profile in ('quick', 'paper') and sha(pairs) == report['inputs']['rw-off']['paired.json'],
            'registered locality results changed')
    schedules = {}
    for probe in ('count', 'off'):
        spec = study / 'batch' / ('rw-' + probe) / 'spec.json'
        spec_hash = sha(spec)
        require(spec_hash == report['inputs']['rw-' + probe]['spec.json'], 'registered schedule changed')
        schedules[probe] = spec_hash, read(spec)['binaries']
    whole = {(loc.key(r), r['baseline'], r['target']): r for r in read(pairs)}
    phase_file = control_file(crossings, 'blocks.csv', profile, schedules, phase=True)
    phase_blocks = {}
    for row in rows(phase_file):
        if (row['study'], row['semantic']) != ('write-locality', 'rw'):
            continue
        by_block = phase_blocks.setdefault((loc.key(row), row['mode']), {})
        block = int(row['block'])
        require(block not in by_block, 'duplicate crossing measurement in the same block')
        by_block[block] = sum(float(row[k]) for k in ('crossing_ms', 'source_first_write_ms', 'deferred_cow_ms'))
    repeats = {}
    if recheck:
        path = control_file(recheck, 'comparisons.json', profile, schedules, phase=False)
        repeats = {(tuple(r['point'][2:]), r['baseline'], r['target']): r for r in read(path)
                   if r['point'][:2] == ['write-locality', 'rw']}
    crossing_blocks = 3 if profile == 'quick' else 12
    whole_blocks = 6 if profile == 'quick' else 12
    records = []
    for axis in ('size', 'calls'):
        for point in loc.series()[axis]:
            size, calls, width, windows = point
            base = dict(sweep=axis, size=size, calls=calls, write_bytes=width, distinct_windows=windows)
            for mode in loc.MODES:
                values = phase_blocks[point, mode]
                require(set(values) == set(range(crossing_blocks)), 'incomplete crossing blocks')
                records.append(dict(base, metric='crossing_and_first_write_ms', target=mode,
                                    baseline='', value=median(values.values()), blocks=len(values),
                                    repeat='', repeat_blocks='', confidence='', ci_low_pct='', ci_high_pct=''))
            for baseline, target in RW_PAIRS:
                row = whole[point, baseline, target]
                require(row['blocks'] == whole_blocks, 'incomplete ordinary paired blocks')
                repeat = repeats.get((point, baseline, target))
                interval = {k: row[k] if profile == 'paper' else '' for k in ('confidence','ci_low_pct','ci_high_pct')}
                records.append(dict(base, metric='paired_service_saving_pct', target=target, baseline=baseline,
                                    value=row['saving_pct'], blocks=row['blocks'],
                                    repeat=repeat['saved_pct'] if repeat else '',
                                    repeat_blocks=repeat['blocks'] if repeat else '', **interval))
    return records


def render(records, out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    from matplotlib.ticker import MaxNLocator

    out.mkdir(parents=True, exist_ok=True)
    with (out / 'cross-domain-evidence.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, list(records[0]))
        writer.writeheader()
        writer.writerows(records)

    available = {font.name for font in font_manager.fontManager.ttflist}
    fonts = ['DejaVu Sans'] + [f for f in ('Noto Sans CJK SC', 'Source Han Sans SC',
                                          'Droid Sans Fallback', 'WenQuanYi Zen Hei') if f in available]
    def label(chinese, english):
        return chinese if len(fonts) > 1 else english

    names = {'handoff': 'Handoff', 'cow': 'CoW', 'copy': 'Copy'}
    captions = {'size': (label('Complete object size (KiB))', 'Object size (KiB)'),
                         label('Each transaction involves 8 calls, with each call reading or writing a different 8 KiB of data', '8 calls, 8 KiB per call in disjoint regions')),
                'calls': (label('Number of cross-domain calls per transaction', 'Cross-domain calls per transaction'),
                          label('The same 1 MiB object, with 128 KiB read and 128 KiB written per transaction', '1 MiB object, 128 KiB read and 128 KiB written'))}
    with plt.rc_context({'font.family': fonts, 'pdf.fonttype': 42,
                         'axes.unicode_minus': False, 'axes.spines.top': False, 'axes.spines.right': False}):
        fig, axes = plt.subplots(2, 2, figsize=(10.8, 7.2))
        for col, (axis, (xlabel, subtitle)) in enumerate(captions.items()):
            upper, lower = axes[:, col]
            sweeps = loc.series()[axis]
            x = list(range(len(sweeps)))
            for mode, marker in (('handoff', 'o'), ('cow', '^'), ('copy', 's')):
                samples = [r for r in records if r['sweep'] == axis and r['target'] == mode and not r['baseline']]
                upper.plot(x, [r['value'] for r in samples], marker=marker, color=COLORS[mode], label=names[mode])
            for baseline, target in RW_PAIRS:
                samples = [r for r in records if (r['sweep'], r['baseline'], r['target']) == (axis, baseline, target)]
                color, marker = PAIR_STYLES[baseline, target]
                lower.plot(x, [r['value'] for r in samples], marker=marker, color=color,
                           label=label(f'{names[target]} to {names[baseline]}', f'{names[target]} vs {names[baseline]}'))
                if samples[0]['confidence'] != '':
                    lower.vlines(x, [r['ci_low_pct'] for r in samples], [r['ci_high_pct'] for r in samples],
                                 color=color, linewidth=1)
                repeated = [(i, r['repeat']) for i, r in enumerate(samples) if r['repeat'] != '']
                if repeated:
                    px, py = zip(*repeated)
                    lower.scatter(px, py, s=75, marker=marker, facecolors='none', edgecolors=color)
            upper.set_title(subtitle, fontsize=11, loc='left')
            upper.set_ylim(bottom=0)
            lower.axhline(0, color='#556474', lw=.8)
            lower.set_xlabel(xlabel)
            upper.set_ylabel(label('Handover and initial write-up (ms))', 'Boundary and first-write cost (ms)'))
            lower.set_ylabel(label('Total latency savings (%))', 'Warm transaction time saved (%)'))
            for ax in (upper, lower):
                ax.set_xticks(x, [size // 1024 if axis == 'size' else calls for size, calls, _, _ in sweeps])
                ax.yaxis.set_major_locator(MaxNLocator(nbins=5))
                ax.grid(axis='y', alpha=.2)
        for ax, height in ((axes[0, 0], .88), (axes[1, 0], .485)):
            handles, labels = ax.get_legend_handles_labels()
            fig.legend(handles, labels, loc='upper left', bbox_to_anchor=(.075, height),
                       ncol=3, frameon=False, fontsize=9)
        fig.text(.075, .96, label('How much time is saved for cross-domain parameter transmission in G2?', 'G2  Cross-domain object transport'), fontsize=18, weight='bold')
        fig.text(.075, .913, label('A complete object is transferred each time. The upper row represents the metering mechanism, while the lower row represents the entire hot transaction within the same interpreter.',
                                   'Each call hands over the full object. The upper panels time the boundary and the lower panels time the warm transaction.'), fontsize=10)
        first = next(r for r in records if r['baseline'])
        note = label(f"The actual value is the median of the paired blocks {records[0]['blocks']} Paired block, in one lump sum {first['blocks']} block.",
                     f"Paired medians use {records[0]['blocks']} blocks for boundary work and {first['blocks']} for whole transactions. ")
        if any(r['repeat'] != '' for r in records):
            note += label('Hollow points indicate independent re-tests.', 'Open symbols show independent repeats. ')
        if first['confidence'] != '':
            note += label('The vertical lines represent the pre-registered block-level paired intervals.', 'Bars show the registered paired-block intervals. ')
        fig.text(.075, .025, note + label('Below the zero line indicates a slower target path.', 'Negative values mean slower.'), fontsize=9)
        fig.subplots_adjust(left=.10, right=.975, top=.78, bottom=.13, wspace=.27, hspace=.67)
        fig.savefig(out / 'cross-domain-evidence.png', dpi=180)
        fig.savefig(out / 'cross-domain-evidence.pdf', metadata={'CreationDate': None, 'ModDate': None})
        plt.close(fig)


def export(run, crossings, recheck, out):
    records = figure_rows(run, crossings, recheck)
    study = run / 'write-locality' / 'report' / 'manifest.json'
    profile = read(study)['profile']
    manifest = out / 'figures_manifest.json'
    if manifest.is_file():
        require(read(manifest)['profile'] == profile, 'use separate figure directories for quick and paper')
    render(records, out)
    inputs = {'study_manifest': sha(study), 'crossing_manifest': sha(crossings / 'manifest.json'),
              'crossing_verification': sha(crossings / 'verification.json')}
    if recheck:
        inputs.update(recheck_manifest=sha(recheck / 'manifest.json'),
                      recheck_verification=sha(recheck / 'verification.json'))
    files = [out / ('cross-domain-evidence.' + ext) for ext in ('png','pdf','csv')]
    if profile == 'paper':
        macros = []
        for r in records:
            name = f"GTwo{r['sweep'].title()}S{r['size']}N{r['calls']}{r['target'].title()}"
            suffix = 'BoundaryMs' if not r['baseline'] else 'Vs' + r['baseline'].title() + 'SavingPct'
            macros.append(r'\expandafter\def\csname ' + name + suffix + r'\endcsname{' + f"{r['value']:.4f}" + '}')
        tex = out / 'paper_numbers.tex'
        tex.write_text('\n'.join(macros) + '\n')
        files.append(tex)
    write(manifest, dict(profile=profile, workload=loc.WORKLOAD, inputs=inputs,
          plot_sha256=sha(Path(__file__)), artifacts={p.name:sha(p) for p in files}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', type=Path, required=True)
    parser.add_argument('--crossings', type=Path, required=True)
    parser.add_argument('--recheck', type=Path, help='optional independent common-core repeat')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    export(args.run_dir, args.crossings, args.recheck, args.out)
