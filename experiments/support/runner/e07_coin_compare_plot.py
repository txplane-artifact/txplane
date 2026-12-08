#!/usr/bin/env python3
"""Plot optimized A/C/B transaction median and mean from directional samples."""
import argparse
import csv
import hashlib
import json
import math
import os
import shutil
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
os.environ.setdefault('MPLCONFIGDIR', str(ROOT / 'target/matplotlib-config'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def plot(results, output):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np

    checksums = json.loads((results / 'checksums.json').read_text())
    for name in ('samples.csv', 'summary.json', 'protocol.json'):
        assert digest(results / name) == checksums[name], ('source checksum', name)
    protocol = json.loads((results / 'protocol.json').read_text())
    summary = json.loads((results / 'summary.json').read_text())
    assert summary['status'] == 'PASS' and summary['formal'] is False
    with (results / 'samples.csv').open() as stream:
        samples = [row for row in csv.DictReader(stream) if row['variant'] == 'after']
    routes = [('A', 'A kernel-builtin', '#287db3'),
              ('C', 'C kernel-module', '#e89d00'),
              ('B', 'B host-reference (default)', '#379667')]
    expected = protocol['blocks'] * protocol['steady_per_block']
    values = {}
    for op in (1, 2, 3):
        for count in (1, 8):
            for route, _, _ in routes:
                group = [row for row in samples if
                         (int(row['operation']), int(row['count']), row['route']) == (op, count, route)]
                assert len(group) == expected, (op, count, route, len(group))
                for block in range(protocol['blocks']):
                    assert sum(int(row['block']) == block for row in group) == protocol['steady_per_block']
                times = [float(row['ms']) for row in group]
                entry = next(row for row in summary['comparisons'] if
                             (row['operation'], row['count'], row['route']) == (op, count, route))
                for metric, function in [('median', statistics.median), ('mean', statistics.mean)]:
                    value = function(times)
                    assert math.isclose(value, entry[f'after_{metric}_ms'], rel_tol=1e-12)
                    values[(metric, op, count, route)] = value
    output.mkdir(parents=True, exist_ok=False)
    plt.rcParams.update({'font.size': 12, 'axes.titlesize': 16, 'axes.labelsize': 12})
    ceiling = max(values.values()) * 1.24
    for metric in ('median', 'mean'):
        fig, axes = plt.subplots(1, 3, figsize=(16, 5), sharey=True)
        for ax, op, name in zip(axes, (1, 2, 3), ('transfer', 'split', 'merge (join)')):
            x = np.arange(2)
            for index, (route, label, color) in enumerate(routes):
                bars = ax.bar(x + (index - 1) * .25,
                              [values[(metric, op, n, route)] for n in (1, 8)],
                              width=.24, color=color, label=label)
                ax.bar_label(bars, fmt='%.2f', padding=3, fontsize=10)
            ax.set_title(name)
            ax.set_xticks(x, ['1', '8'])
            ax.set_xlabel('Coin operations per transaction')
            ax.set_ylim(0, ceiling)
            ax.set_axisbelow(True)
            ax.grid(axis='y', alpha=.22)
            ax.tick_params(labelleft=True)
        axes[0].set_ylabel(f'Full transaction {metric} latency (ms)')
        fig.suptitle(f'E07-G4 optimized A/C/B | {metric.capitalize()} | probe off | '
                     f'{expected} steady transactions per cell', fontsize=17, y=.99)
        handles, labels = axes[0].get_legend_handles_labels()
        fig.legend(handles, labels, loc='upper center', bbox_to_anchor=(.5, .92), ncol=3, frameon=False)
        fig.text(.5, .02,
                 f'Development measurement: {protocol["blocks"]} blocks x '
                 f'{protocol["steady_per_block"]} steady transactions. '
                 'Timing includes common checks, commit and fees. Cold/warmup excluded.',
                 ha='center', fontsize=10)
        fig.subplots_adjust(top=.77, bottom=.17, left=.065, right=.99, wspace=.12)
        for suffix in ('png', 'svg', 'pdf'):
            fig.savefig(output / f'optimized-{metric}.{suffix}', dpi=200)
        plt.close(fig)
    shutil.copy2(__file__, output / 'plot-script.py')
    (output / 'publication.json').write_text(json.dumps(dict(
        schema='txplane.e07.coin-directional-figures.v1', formal=False,
        source=str(results), variant='after', samples_per_cell=expected,
        timing='full transaction service to receipt after common checks, commit and fees',
        statistics='pooled steady transaction median / arithmetic mean; not block averages; not per Coin operation',
        source_sha256={name: digest(results / name) for name in ('samples.csv', 'summary.json', 'protocol.json')},
        metrics=['median', 'mean'], operations=['transfer', 'split', 'merge'], counts=[1, 8],
    ), ensure_ascii=False, indent=2) + '\n')
    (output / 'checksums.json').write_text(json.dumps(
        {path.name: digest(path) for path in sorted(output.iterdir()) if path.is_file()}, indent=2) + '\n')
    print(f'PASS: recomputed 18 cells from samples.csv; median and mean match summary; figures={output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='new figure directory; existing paths rejected')
    args = parser.parse_args()
    plot(args.results.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
