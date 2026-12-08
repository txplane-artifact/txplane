#!/usr/bin/env python3
"""Plot verified panel-pgo comparison.json; does not build or run transactions."""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    assert json.loads((root / 'status.json').read_text())['status'] == 'PASS'
    results = json.loads((root / 'comparison.json').read_text())
    backends = list(results)
    fig, axes = plt.subplots(1, len(backends), figsize=(17, 15), sharey=True, squeeze=False)
    for ax, backend in zip(axes[0], backends):
        data = results[backend]
        assert data['status'] == 'PASS' and len(data['self']) == len(data['heldout']) == 26
        names = [r['case'] for r in data['self']]
        heldout = {r['case']: r for r in data['heldout']}
        y = list(range(len(names)))
        ax.barh([v - .18 for v in y], [r['change_percent'] for r in data['self']],
                height=.34, color='#2563eb', label='Trained on all 26 cases')
        ax.barh([v + .18 for v in y], [heldout[n]['change_percent'] for n in names],
                height=.34, color='#d97706', label='Trained on five cases')
        ax.set_yticks(y, [n + (' *' if heldout[n]['trained'] else '') for n in names], fontsize=9)
        ax.set_title(backend, fontsize=14)
        ax.set_xlabel('Hot TPS change vs reference (%)')
        ax.axvline(0, color='#475569', linewidth=.8)
        ax.grid(axis='x', alpha=.2)
        ax.set_axisbelow(True)
        ax.legend(loc='best', fontsize=9)
    axes[0, 0].invert_yaxis()
    fig.suptitle('PGO: 26-case serial throughput survey', fontsize=17)
    fig.text(.5, .015, 'Six-round medians per binary. * = included in the five-case training set.\n'
             'Point estimates; inter-call gaps included. Not concurrent capacity or p95/p99.',
             ha='center', fontsize=10)
    fig.tight_layout(rect=(0, .045, 1, .97))
    for suffix in ('png', 'svg'):
        fig.savefig(root / ('pgo-changes.' + suffix), dpi=160, bbox_inches='tight')
    plt.close(fig)


if __name__ == '__main__':
    main()
