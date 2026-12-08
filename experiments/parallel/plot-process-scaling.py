#!/usr/bin/env python3
"""Plot measured TPS, speedup and changes for thread/process worker scaling."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

COLORS = {'software-mmu': '#1c7c9c', 'host-mmu': '#d66b27'}
LABELS = {'software-mmu': 'Soft MMU', 'host-mmu': 'Host MMU'}
MODELS = {'threads': 'Threads', 'processes': 'Resident processes'}


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_figure(fig, out, name):
    for suffix in ('png', 'svg'):
        fig.savefig(out / f'{name}.{suffix}', dpi=180, bbox_inches='tight', facecolor='white')
    plt.close(fig)


def series(rows, backend, model):
    found = [r for r in rows if r['backend'] == backend and r.get('worker_model', 'threads') == model]
    # Multiple separately built revisions must not be silently joined as one curve.
    if len({r['variant'] for r in found}) > 1:
        raise ValueError(f'multiple variants for {backend}/{model}; select one build per backend')
    return sorted(found, key=lambda r: r['cores'])


def setup_axis(ax, cores, ylabel):
    ax.set_xticks(cores)
    ax.set_xlabel('Physical-core budget (parent + execution workers)')
    ax.set_ylabel(ylabel)
    ax.grid(alpha=.2)
    ax.spines[['top', 'right']].set_visible(False)
    ax.set_xlim(min(cores) - 1.5, max(cores) + 2.2)
    ax.set_ylim(bottom=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    args = parser.parse_args()
    out = args.results.resolve()
    if read(out / 'status.json')['status'] != 'PASS':
        raise ValueError('only a complete, passing measurement can be plotted')
    rows = read(out / 'summary.json')
    protocol = read(out / 'protocol.json')
    cores = sorted({r['cores'] for r in rows})
    backends = [b for b in LABELS if any(r['backend'] == b for r in rows)]
    models = [m for m in MODELS if any(r.get('worker_model', 'threads') == m for r in rows)]
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
                         'axes.titlesize': 13, 'axes.titleweight': 'bold',
                         'svg.fonttype': 'none'})
    fig, axes = plt.subplots(len(backends), 2, figsize=(16, 5.1 * len(backends)), squeeze=False)
    for index, backend in enumerate(backends):
        for model in models:
            values = series(rows, backend, model)
            if not values:
                continue
            x = [r['cores'] for r in values]
            y = [r['median_tps'] for r in values]
            low = [r['min_tps'] for r in values]
            high = [r['max_tps'] for r in values]
            style = {'color': COLORS[backend], 'linestyle': '-' if model == 'processes' else '--',
                     'marker': 'o' if model == 'processes' else 's',
                     'alpha': 1 if model == 'processes' else .58,
                     'linewidth': 2, 'label': MODELS[model]}
            axes[index, 0].plot(x, y, **style)
            axes[index, 0].fill_between(x, low, high, color=COLORS[backend], alpha=.08)
            axes[index, 1].plot(x, [r['speedup'] for r in values], **style)
            for row in values:
                peer = next((r for r in rows if r['backend'] == backend and r['cores'] == row['cores']
                             and r.get('worker_model', 'threads') != model), None)
                for column, field in ((0, 'median_tps'), (1, 'speedup')):
                    if column == 0 and row['cores'] == 1:
                        continue  # Both TPS baselines are shown below the legend.
                    if column == 1 and row['cores'] == 1 and peer and model == 'processes':
                        continue  # Both normalized curves start at exactly 1x.
                    dy = 12 if peer is None or row[field] >= peer[field] else -18
                    if column == 1 and row[field] < 3.2 and dy < 0:
                        dy = 8  # Keep low Host-thread speedups off the x axis.
                    if row['cores'] == 1:
                        dy = 12 if model == 'threads' else 33
                    label = f"{row[field]:,.0f}" if column == 0 else f"{row[field]:.2f}x"
                    axes[index, column].annotate(label, (row['cores'], row[field]),
                        xytext=(0, dy), textcoords='offset points', ha='center',
                        fontsize=8 if column == 0 else 9, color=COLORS[backend],
                        bbox={'facecolor': 'white', 'alpha': .75, 'edgecolor': 'none', 'pad': .5})
        baselines = [r for r in rows if r['backend'] == backend and r['cores'] == 1]
        baseline_text = '1-core baseline\n' + '\n'.join(
            f"{MODELS[r.get('worker_model', 'threads')]}: {r['median_tps']:,.0f} TPS" for r in baselines)
        axes[index, 0].text(.02, .75, baseline_text, transform=axes[index, 0].transAxes,
                            va='top', fontsize=9, color=COLORS[backend],
                            bbox={'facecolor': 'white', 'alpha': .85, 'edgecolor': '#dddddd', 'pad': 5})
        axes[index, 0].set_title(LABELS[backend] + ': successful transactions / second')
        axes[index, 1].set_title(LABELS[backend] + ': speedup over its own 1-core result')
        axes[index, 1].plot(cores, cores, color='#777777', linewidth=1, linestyle=':', label='Ideal linear')
        for column, ylabel in enumerate(('Successful TPS', 'Speedup (1 core = 1x)')):
            setup_axis(axes[index, column], cores, ylabel)
            axes[index, column].margins(y=.16)
            axes[index, column].legend(loc='upper left')
        axes[index, 0].yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.0f}'))
    fig.suptitle('PGO scaling: shared ledger, thread workers vs resident execution processes',
                 fontsize=17, fontweight='bold', y=1.01)
    fig.text(.5, -.015,
             f"{protocol['rounds']} runs per point; median, TPS bands show min-max. "
             'Same frozen input and per-backend binary for both models.\n'
             'Each speedup uses that backend/model\'s own single-core median; shared host and dynamic CPU frequency.',
             ha='center', fontsize=10)
    fig.tight_layout(h_pad=3, w_pad=3)
    write_figure(fig, out, 'process-scaling')

    # A separate figure puts every rise/fall directly in a readable table. This
    # avoids hiding small or negative changes under overlapping curve labels.
    fig, axes = plt.subplots(len(backends), 1, figsize=(16, 3.6 * len(backends)), squeeze=False)
    change_rows = []
    for index, backend in enumerate(backends):
        ax = axes[index, 0]
        data, rowlabels = [], []
        for model in models:
            values = series(rows, backend, model)
            if not values:
                continue
            indexed = {r['cores']: r for r in values}
            data.append([f"{indexed[n]['speedup']:.2f}x" if n in indexed else '—' for n in cores])
            rowlabels.append(MODELS[model] + '\nvs its own 1 core')
            cells, prior = [], None
            for n in cores:
                row = indexed.get(n)
                if row is None:
                    cells.append('—')
                    continue
                delta = None if prior is None else (row['median_tps'] / prior['median_tps'] - 1) * 100
                cells.append('baseline' if delta is None else f'{delta:+.1f}%')
                change_rows.append({'backend': backend, 'worker_model': model, 'cores': n,
                                    'speedup': row['speedup'], 'previous_cores': prior['cores'] if prior else None,
                                    'change_from_previous_pct': delta})
                prior = row
            data.append(cells)
            rowlabels.append(MODELS[model] + '\nvs previous core count')
        ax.axis('off')
        ax.set_title(LABELS[backend] + ': measured growth and decline', loc='left', pad=16)
        table = ax.table(cellText=data, rowLabels=rowlabels,
                         colLabels=[f'{n} cores' for n in cores], cellLoc='center', loc='center')
        table.auto_set_font_size(False)
        table.set_fontsize(11)
        table.scale(1, 2.5)
        for (r, c), cell in table.get_celld().items():
            cell.set_edgecolor('#dddddd')
            if r == 0:
                cell.set_facecolor('#e8eef3')
                cell.get_text().set_fontweight('bold')
            elif c >= 0:
                text = cell.get_text().get_text()
                if text.startswith('-'):
                    cell.set_facecolor('#ffe6e3')
                    cell.get_text().set_color('#b13a2f')
                elif text.startswith('+'):
                    cell.set_facecolor('#e4f3ea')
                    cell.get_text().set_color('#23613b')
        ax.text(.5, -.09, 'Previous core count means the column immediately to the left; red cells indicate a throughput decline.',
                transform=ax.transAxes, ha='center', fontsize=10)
    fig.suptitle('All ratios are computed from measured median TPS', fontsize=16, fontweight='bold', y=1.02)
    fig.tight_layout(h_pad=3)
    write_figure(fig, out, 'process-scaling-changes')
    with (out / 'plot-changes.csv').open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(change_rows[0]))
        writer.writeheader()
        writer.writerows(change_rows)

    comparison_path = out / 'model-comparison.json'
    if comparison_path.exists() and (comparison := read(comparison_path)):
        fig, ax = plt.subplots(figsize=(12, 5))
        for backend in backends:
            values = sorted([r for r in comparison if r['backend'] == backend], key=lambda r: r['cores'])
            if not values:
                continue
            ax.plot([r['cores'] for r in values], [r['processes_vs_threads_pct'] for r in values],
                    color=COLORS[backend], marker='o', label=LABELS[backend], linewidth=2)
            for row in values:
                ax.annotate(f"{row['processes_vs_threads_pct']:+.1f}%",
                            (row['cores'], row['processes_vs_threads_pct']),
                            xytext=(0, -18 if backend == 'software-mmu' else 12),
                            textcoords='offset points', ha='center', color=COLORS[backend])
        ax.axhline(0, color='#777777', linestyle=':', linewidth=1)
        ax.set_xticks(cores)
        ax.set_xlabel('Same total physical-core budget')
        ax.set_ylabel('TPS change: resident processes / threads - 1 (%)')
        ax.set_title('Effect of process isolation at the same core count')
        ax.grid(alpha=.2)
        ax.legend()
        ax.margins(y=.18)
        fig.tight_layout()
        write_figure(fig, out, 'process-vs-threads')
    images = sorted(out.glob('process-*.png')) + sorted(out.glob('process-*.svg'))
    (out / 'plot-manifest.json').write_text(json.dumps({
        'script_sha256': digest(Path(__file__)), 'summary_sha256': digest(out / 'summary.json'),
        'protocol_sha256': digest(out / 'protocol.json'),
        'outputs': {path.name: digest(path) for path in images},
        'definitions': {'speedup': 'median TPS / same backend/model single-core median TPS',
                        'step_change_pct': '(median TPS / previous measured core-count median TPS - 1) * 100',
                        'model_change_pct': '(process median TPS / thread median TPS at same cores - 1) * 100'},
    }, indent=2) + '\n')
    print(out / 'process-scaling.png')
    print(out / 'process-scaling-changes.png')


if __name__ == '__main__':
    main()
