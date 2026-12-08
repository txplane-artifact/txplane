#!/usr/bin/env python3
"""Recompute and publish the 1000-sample, before/after E07 Coin comparison."""
import argparse
import csv
import json
import math
import os
import shutil
import statistics
from pathlib import Path

import e07_coin as coin
from performance_host import exclusive

os.environ.setdefault('MPLCONFIGDIR', str(coin.ROOT / 'target/matplotlib-config'))
ROUTES = [('A', 'kernel-builtin', '#2878b5'), ('C', 'kernel-module', '#e69f00'),
          ('B', 'host-reference (default)', '#389861')]
NAMES = {0: 'Fib(10)', 1: 'transfer', 2: 'split', 3: 'merge (join)'}


def verify_archive(path):
    assert coin.read_json(path / 'archive.json')['status'] == 'complete'
    for name, entry in coin.read_json(path / 'checksums.json').items():
        assert coin.sha(path / name) == entry['sha256'], (path, name)
    record = coin.verify_saved(path, write_result=False)
    assert record['sequences'] == 300 and record['committed'] == 21630 and record['rejected_resource_points'] == 90
    for item in coin.read_json(path / 'index.json'):
        raw = coin.read_json(path / item['raw'])
        assert raw['backend'] == 'software-mmu' and raw['formal_loop'] == 'reference-with-step-quiet'
    return record


def collect(path):
    rows = coin.read_json(path / 'summary.json')
    summary = {(r['operation'], r['count'], r['route']): r for r in rows}
    assert len(rows) == len(summary) == 30
    assert set(summary) == {(op, n, route) for op, n in coin.CELLS for route in coin.ROUTES}
    groups = {}
    with (path / 'samples.csv').open() as stream:
        for row in csv.DictReader(stream):
            if row['role'] == 'measure' and row['status'] == 'Committed':
                key = int(row['operation']), int(row['count']), row['route']
                groups.setdefault(key, []).append(dict(block=int(row['block']), ns=int(row['service_ns']),
                                                       instructions=int(row['instructions'])))
    for key, row in summary.items():
        group = groups.get(key, [])
        if key[1] == 64:
            assert not group and row['steady_samples'] == 0
            assert row['mean_ns'] is None and row['median_ns'] is None
        else:
            assert len(group) == row['steady_samples'] == 1000
            for block in range(10):
                assert sum(r['block'] == block for r in group) == 100
            for field, fn in [('median_ns', statistics.median), ('mean_ns', statistics.fmean)]:
                assert math.isclose(fn(r['ns'] for r in group), row[field], rel_tol=1e-12)
    return summary, groups


def draw(rows, figures):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np

    plt.rcParams.update({'font.size': 11, 'axes.titlesize': 15, 'axes.labelsize': 11})
    lookup = {(r['operation'], r['count'], r['route']): r for r in rows}
    ceiling = max(r[v][metric + '_ms'] for r in rows if r['count'] != 64
                  for v in ('before', 'after') for metric in ('median', 'mean')) * 1.22
    for metric, label in [('median', 'Median'), ('mean', 'Arithmetic mean')]:
        fig, axes = plt.subplots(1, 3, figsize=(16, 5), sharey=True)
        for op, ax in zip((1, 2, 3), axes):
            for index, (route, route_name, color) in enumerate(ROUTES):
                xs = np.arange(3) + (index - 1) * .24
                values = [lookup[op, n, route]['after'][metric + '_ms'] for n in (1, 8, 64)]
                bars = ax.bar(xs, [v or 0 for v in values], .23, color=color, label=f'{route} {route_name}')
                for bar, value, x in zip(bars, values, xs):
                    if value is None:
                        ax.text(x, .45, 'R', ha='center', color=color, fontsize=12)
                    else:
                        ax.text(x, value + .28, f'{value:.2f}', ha='center', fontsize=9)
            ax.set(title=NAMES[op], xticks=range(3), xticklabels=['1', '8', '64'],
                   xlabel='Coin operations per transaction', ylim=(0, ceiling))
            ax.set_axisbelow(True)
            ax.grid(axis='y', alpha=.22)
            ax.tick_params(labelleft=True)
        axes[0].set_ylabel(f'Full transaction {metric} latency (ms)')
        fig.suptitle(f'E07-G4 optimized A/C/B | {label} | 1000 steady transactions/valid cell | probe off', fontsize=16)
        handles, labels = axes[0].get_legend_handles_labels()
        fig.legend(handles, labels, loc='upper center', bbox_to_anchor=(.5, .91), ncol=3, frameon=False)
        fig.text(.5, .025, '10 blocks x 100 steady; cold/warmup excluded. Full checks, commit and fees included. R = resource rejection.',
                 ha='center', fontsize=10)
        fig.subplots_adjust(top=.77, bottom=.17, left=.065, right=.99, wspace=.12)
        for suffix in ('png', 'svg', 'pdf'):
            fig.savefig(figures / f'optimized-{metric}.{suffix}', dpi=200)
        plt.close(fig)

        fig, axes = plt.subplots(3, 3, figsize=(15, 11), sharey=True)
        for row_index, (route, route_name, color) in enumerate(ROUTES):
            for column, op in enumerate((1, 2, 3)):
                ax = axes[row_index, column]
                for variant, offset, shade in [('before', -.18, '#aab2bb'), ('after', .18, color)]:
                    xs = np.arange(3) + offset
                    values = [lookup[op, n, route][variant][metric + '_ms'] for n in (1, 8, 64)]
                    ax.bar(xs, [v or 0 for v in values], .34, color=shade,
                           label='Before' if variant == 'before' else 'After')
                    for x, value in zip(xs, values):
                        ax.text(x, .4 if value is None else value + .25,
                                'R' if value is None else f'{value:.2f}', ha='center', fontsize=9,
                                color=shade if value is None else 'black')
                ax.set(title=f'{route} {route_name} / {NAMES[op]}', xticks=range(3),
                       xticklabels=['1', '8', '64'], ylim=(0, ceiling))
                ax.set_axisbelow(True)
                ax.grid(axis='y', alpha=.22)
                if column == 0:
                    ax.set_ylabel(f'Full transaction {metric} (ms)')
                if row_index == 2:
                    ax.set_xlabel('Coin operations per transaction')
                ax.tick_params(labelleft=True)
                ax.legend(loc='upper left', fontsize=8, frameon=False)
        fig.suptitle(f'E07-G4 before / after | {label} | 1000 steady transactions/valid cell/version', fontsize=17)
        fig.text(.5, .015, 'Same frozen historical Host, USER and module; paired sequence order. 10 x (1 cold + 2 warmup + 100 steady). R = resource rejection.',
                 ha='center', fontsize=10)
        fig.subplots_adjust(top=.92, bottom=.065, left=.065, right=.99, wspace=.12, hspace=.32)
        for suffix in ('png', 'svg', 'pdf'):
            fig.savefig(figures / f'before-after-{metric}.{suffix}', dpi=180)
        plt.close(fig)


def publish(before, after, reference, protocol_path, output, figures):
    import numpy as np

    protocol = coin.read_json(protocol_path)
    assert protocol['status'] == 'complete' and protocol['sequences'] == 600
    original_sampling = coin.read_json(reference / 'sampling.json')
    for name in ('frequency_policy', 'cpu_core_id', 'cpu_package_id', 'thread_siblings'):
        assert protocol['topology'][name] == original_sampling['topology'][name], ('historical topology', name)
    verification = {v: verify_archive(p) for v, p in [('before', before), ('after', after)]}
    for name in ('driver-off', 'user.bpa', 'coin-function.txar'):
        assert coin.sha(before / 'build' / name) == coin.sha(after / 'build' / name) == coin.sha(reference / 'build' / name)
    assert coin.sha(before / 'build/A/kernel.elf') == coin.sha(after / 'build/A/kernel.elf')
    data = {v: collect(p) for v, p in [('before', before), ('after', after)]}
    for v, path in [('before', before), ('after', after)]:
        for item in coin.read_json(path / 'index.json'):
            for phase in ('host_before', 'host_after'):
                assert item[phase]['frequency_policy'] == protocol['topology']['frequency_policy'], (v, item['name'], phase, 'frequency policy changed')
    # Per-variant verification checks three routes. Check the two variants too.
    indices = {v: {r['name']: r for r in coin.read_json(p / 'index.json')} for v, p in [('before', before), ('after', after)]}
    for name, item in indices['before'].items():
        assert coin.verify(coin.read_json(before / item['raw'])) == coin.verify(coin.read_json(after / indices['after'][name]['raw'])), name
    rows = []
    rng = np.random.default_rng(0)
    for op, n in coin.CELLS:
        for route in coin.ROUTES:
            key = op, n, route
            row = dict(operation=op, count=n, route=route, status='RESOURCE_REJECTED' if n == 64 else 'PASS')
            sequence_names = [f'b{block:02d}-{route}-op{op}-n{n}' for block in range(10)]
            before_first = sum(indices['before'][name]['host_before']['unix_ns'] <
                               indices['after'][name]['host_before']['unix_ns'] for name in sequence_names)
            row['variant_order_counts'] = dict(before_first=before_first, after_first=10 - before_first)
            for v in data:
                source = data[v][0][key]
                row[v] = dict(samples=source['steady_samples'],
                              **{metric + '_ms': None if source[field] is None else source[field] / 1e6
                                 for metric, field in [('median', 'median_ns'), ('mean', 'mean_ns'), ('p95', 'p95_ns')]},
                              vm_instructions=source['instructions_median'])
            if n != 64:
                paired = []
                for block in range(10):
                    entry = dict(block=block)
                    for v in data:
                        values = [r['ns'] / 1e6 for r in data[v][1][key] if r['block'] == block]
                        entry[v + '_median_ms'] = statistics.median(values)
                        entry[v + '_mean_ms'] = statistics.fmean(values)
                    paired.append(entry)
                row['paired_blocks'] = paired
                for metric in ('median', 'mean'):
                    row[metric + '_change_percent'] = (row['after'][metric + '_ms'] / row['before'][metric + '_ms'] - 1) * 100
                    deltas = np.array([p['after_' + metric + '_ms'] - p['before_' + metric + '_ms'] for p in paired])
                    samples = deltas[rng.integers(0, 10, (10000, 10))]
                    boots = np.median(samples, axis=1) if metric == 'median' else np.mean(samples, axis=1)
                    row['paired_' + metric + '_delta_ms'] = float(np.median(deltas) if metric == 'median' else np.mean(deltas))
                    row['paired_' + metric + '_delta_ci95_ms'] = np.quantile(boots, [.025, .975]).tolist()
            rows.append(row)
    output.mkdir(parents=True, exist_ok=False)
    figures.mkdir(parents=True, exist_ok=False)
    coin.write(output / 'summary.json', dict(schema='txplane.e07.coin-full-comparison-summary.v1', status='PASS',
        samples_per_valid_cell_per_variant=1000, before=str(before), after=str(after), reference=str(reference),
        verified=verification, frequency_policy='unchanged in all captured sequence snapshots', cells=rows))
    shutil.copy2(protocol_path, output / 'comparison-protocol.json')
    shutil.copy2(__file__, output / 'report-script.py')
    sampling_scripts = [protocol_path.parent / name for name in ('comparison-script.py', 'sampling-script.py')]
    sampling_script = next(path for path in sampling_scripts if path.is_file())
    assert coin.sha(sampling_script) == protocol['script_sha256']
    shutil.copy2(sampling_script, output / 'sampling-script.py')
    shutil.copytree(protocol_path.parent / 'compatibility', output / 'compatibility')
    draw(rows, figures)
    write_report(rows, before, after, reference, output, figures)
    coin.write(figures / 'publication.json', dict(status='complete', source_summary=str(output / 'summary.json'),
        source_summary_sha256=coin.sha(output / 'summary.json'), samples_per_cell=1000,
        statistics='pooled transaction median / arithmetic mean, not per operation', source_protocol_sha256=coin.sha(protocol_path)))
    for directory in (output, figures):
        coin.write(directory / 'checksums.json', {str(p.relative_to(directory)): dict(sha256=coin.sha(p), bytes=p.stat().st_size)
                   for p in sorted(directory.rglob('*')) if p.is_file()})
    print(f'FULL_REPORT PASS 1000 samples/cell; report={output}; figures={figures}')


def write_report(rows, before, after, reference, output, figures):
    lines = ['# E07-G4: Comparison of 1000 artifacts before and after optimization under the same protocol', '',
        'This report is prepared by `e07_coin_formal_report.py` Generated from two sets of newly collected and sealed complete protocol data. It does not involve expanding 120 samples, nor does it involve combining historical data with new data.', '',
        'There are 10 paired blocks in each group. Each block includes 1 cold call, 2 preheating phases, and 100 steady-state operations. For each valid parameter point and each version, there are 1000 steady-state operations. Each group contains 300 sequences, with 21630 successful transactions and 90 resource rejections. In total, there are 42000 steady-state operations for both groups.',
        'The total transaction time is measured from before run_next() to the receipt after submission/fee settlement. Mean represents the arithmetic average of all 1000 transactions, while median represents the median value of the entire dataset. No division by the number of transactions is performed, and no outliers are removed. Cold calls, warm periods, and failures are not included in the main chart.', '',
        '## control variable', '',
        '- The receipt of USER BPA, Coin TXAR, probe-off Host executor, and the original historical archive are identical byte by byte. The three paths and two versions share the same structure. The Kernel ELF of A is identical byte by byte before and after optimization.',
        '- Fixed CPU 3, software MMU, reference-with-step-quiet, resource limit of 50000000, same account/UID/initial amount/permissions, same USER entry, and same compilation settings.',
        '- For each sequence, create the same ledger/Factory. Pre-set 103 pairs of independent artifacts. The status within the sequence is advanced without restoring the creation process. The three routes follow the original ten-block rotation order. Previous and subsequent versions are executed in sequence, alternating in order.',
        '- The actual precedence counts for each parameter are stored in the variant_order_counts field of summary.json. It is not assumed that all parameter points are evenly distributed. Both the sequence order and the host snapshot can be traced back.',
        '- Both groups only changed this time’s Kernel optimization. The current Kernel is the new reference point; historical Kernels or historical timestamps are not used as the reference point. The Host source code and Guest source code are stored separately in each component’s build source.',
        '- The shared activity locks prohibit parallel construction/retrieval; all sequences have the same frequency strategy snapshot. The actual frequency, scheduling, and external host load cannot be guaranteed to be constant. Observations are made per sequence, and it is not claimed that the physical environment is completely stable.', '',
        '## Total transaction time: Before optimization → After optimization', '',
        'Unit: ms/transaction; valid for 1000 transactions. Negative values indicate shortening.', '',
        '| operation | N | path | median anterior/posterior | median change | mean before/after | mean change |',
        '| --- | ---: | --- | ---: | ---: | ---: | ---: |']
    for row in rows:
        if row['operation'] == 0:
            continue
        if row['status'] != 'PASS':
            values = 'R / R | — | R / R | —'
        else:
            values = (f"{row['before']['median_ms']:.3f} / {row['after']['median_ms']:.3f} | {row['median_change_percent']:+.2f}% | "
                      f"{row['before']['mean_ms']:.3f} / {row['after']['mean_ms']:.3f} | {row['mean_change_percent']:+.2f}%")
        lines.append(f"| {NAMES[row['operation']]} | {row['count']} | {row['route']} | {values} |")
    lines += ['', '## Time-consuming diagram', '']
    relative = os.path.relpath(figures, output)
    for title, filename in [('Optimized median of three paths', 'optimized-median.png'), ('Optimized arithmetic average of three routes', 'optimized-mean.png'),
                            ('Median before and after optimization', 'before-after-median.png'), ('Arithmetic mean before and after optimization', 'before-after-mean.png')]:
        lines += [f'![{title}]({relative}/{filename})', '']
    lines += ['## Uncertainty, rejection, and review', '',
        'First, calculate the median/mean of 100 values per block. Then, calculate the difference after minus before. The median difference is calculated as the median of differences in ten blocks, while the mean difference is calculated as the arithmetic average of differences in ten blocks. Both the 95% confidence intervals are calculated using bootstrap methods with 10,000 iterations, seed=0. For more details, refer to summary.json. These are not intervals obtained through independent sampling per item, nor are they combined using both types of statistics.', '',
        'N=64, with nine parameter points per group. In the first cold call, there was a resource denial and business rollback was verified. No successful steady-state samples were obtained; mean/median/p95 values were all empty. Marked as R. The failure time cannot be considered as a successful operation time. All business effects, type-based results, creation/deletion of collections, errors, and rollbacks are consistent across all versions. Gas and VM instructions are actual outputs; they do not have to be equal.', '',
        'The changes in the small-scale wall clock need to be judged in conjunction with the A comparison, Fib background, and paired block confidence intervals. It is not possible to interpret all differences as exclusive to Coin or boundary call time consumption. No new internal probe-on diagnostics have been added here, and old diagnostics are not reused, claiming to be new measurements.', '',
        f"Raw data: [Before optimization]({os.path.relpath(before, output)}/experiment-report.md), [After optimization]({os.path.relpath(after, output)}/experiment-report.md); historical reference: [Original official report]({os.path.relpath(reference, output)}/experiment-report.md).", '',
        'This report and the images are generated from existing raw data. They do not involve any compilation or transaction processing. Any redrawing requires the use of new output and image directories.', '']
    (output / '1000-transaction-optimization-comparison.md').write_text('\n'.join(lines))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'reference', 'protocol', 'output', 'figures-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    with exclusive():
        publish(*(getattr(args, name.replace('-', '_')).resolve()
                  for name in ('before', 'after', 'reference', 'protocol', 'output', 'figures-dir')))


if __name__ == '__main__':
    main()
