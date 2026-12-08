"""G4 publication CSV and S/R/N figures from independently replayed raw.

No estimator is added here. The owning sampler reconstructs all ten rotation
blocks, business outcomes and paired intervals before any table is emitted.
Admission and R00 retrieval remain separate from these numerical products.
"""
import argparse
import csv
import json
from pathlib import Path

from build_storage import verify_provenance
from e05_experiment import read, require, write
from e07_build import sha
from e07_g4_catalog import COMPARISONS, PLACEMENTS
from e07_g4_sampling import verify_sample

LABELS = dict(zip(PLACEMENTS, ('Kernel builtin', 'Kernel module', 'Host reference')))
COLORS = dict(zip(PLACEMENTS, ('#4c566a', '#0072b2', '#d55e00')))


def csv_file(path, rows, fields):
    with path.open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
        writer.writeheader(); writer.writerows(rows)


def tables(data):
    rows, contrasts = [], []
    for family in ('coin', 'synthetic_function'):
        for result in data[family]:
            point = result['point']
            capacity = result['classification'] == 'CAPACITY_REJECTION'
            require(capacity or result['classification'] == 'Committed', 'unknown G4 outcome')
            base = dict(point=point['id'], family=point['family'], S_bytes=point.get('S'),
                        R_rounds=point.get('R'), N=point['N'], operation=point.get('operation'),
                        topology=point.get('topology'), classification=result['classification'])
            for place in PLACEMENTS:
                rows.append(dict(base, placement=place,
                    median_block_latency_ms=None if capacity else result['median_ns'][place] / 1e6,
                    successful_service_tx_per_s=None if capacity else result['successful_service_tx_per_s'][place]))
            for left, right in COMPARISONS:
                contrast = None if capacity else result['comparisons'][left + ' minus ' + right]
                contrasts.append(dict(base, comparison=left + ' minus ' + right,
                    median_paired_delta_ms=None if capacity else contrast['estimate'] / 1e6,
                    ci95_low_ms=None if capacity else contrast['ci95'][0] / 1e6,
                    ci95_high_ms=None if capacity else contrast['ci95'][1] / 1e6,
                    blocks=None if capacity else contrast['independent_blocks'],
                    bootstrap_samples=None if capacity else contrast['bootstrap_samples']))
    return rows, contrasts


def population_description(plan):
    roles = plan['roles']
    return (f"Each point has {plan['independent_blocks']} independent rotated paired blocks. Each successful cell has {roles.count('cold')} cold transaction, "
            f"{roles.count('warmup')} warmups and {roles.count('measure')} steady-state transactions.")


def draw_synthetic_panels(synthetic, out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'svg.hashsalt': 'txplane-g4-r05-v1'})
    def panels(differences=False):
        fig, axes = plt.subplots(1, 3, figsize=(14.4, 4.2))
        for ax, axis in zip(axes, ('S', 'R', 'N')):
            selected = sorted((r for r in synthetic if axis in r['point']['axes']), key=lambda r: r['point'][axis])
            xs = [r['point'][axis] for r in selected]
            if differences:
                for (left, right), color in zip(COMPARISONS, COLORS.values()):
                    values = [r['comparisons'].get(left + ' minus ' + right)
                              if r['classification'] == 'Committed' else None for r in selected]
                    y = [v['estimate'] / 1e6 if v else float('nan') for v in values]
                    lo = [v['ci95'][0] / 1e6 if v else float('nan') for v in values]
                    hi = [v['ci95'][1] / 1e6 if v else float('nan') for v in values]
                    ax.plot(xs, y, color=color, marker='o', markersize=3, label=LABELS[left] + ' minus ' + LABELS[right])
                    ax.fill_between(xs, lo, hi, color=color, alpha=.14)
                ax.axhline(0, color='#888888', linewidth=.7)
            else:
                for place in PLACEMENTS:
                    ys = [r['median_ns'][place] / 1e6 if r['classification'] == 'Committed' else float('nan') for r in selected]
                    ax.plot(xs, ys, color=COLORS[place], marker='o', markersize=3, label=LABELS[place])
            rejected = [r['point'][axis] for r in selected if r['classification'] == 'CAPACITY_REJECTION']
            if rejected:
                ax.text(.03, .97, 'Capacity refusal: ' + ', '.join(map(str, rejected)),
                        transform=ax.transAxes, va='top', fontsize=8)
            if axis in ('S', 'R'):
                ax.set_xscale('log', base=2)
            ax.set_xlabel({'S': 'Input S (bytes); R=1, N=1', 'R': 'Scalar rounds R; S=1024, N=1',
                           'N': 'Invocations N; S=1024, R=1'}[axis])
            ax.set_ylabel('Paired block difference (ms)' if differences else 'Median block service latency (ms)')
            ax.grid(alpha=.2)
        axes[0].legend(fontsize=8, loc='best')
        fig.suptitle('SyntheticFunction: paired differences and pointwise 95% CI' if differences else
                     'SyntheticFunction: three execution placements')
        fig.tight_layout()
        name = 'synthetic-paired-differences' if differences else 'synthetic-three-panels'
        fig.savefig(out / (name + '.svg'), metadata={'Date': None, 'Creator': 'TxPlane G4 report'})
        fig.savefig(out / (name + '.png'), dpi=180, metadata={'Software': 'TxPlane G4 report'})
        plt.close(fig)
    panels(); panels(True)


def render(build, samples, out):
    build, samples, out = (Path(p).resolve() for p in (build, samples, out))
    require(not out.exists(), 'select a new report directory; preserve earlier products')
    verified = verify_sample(build, samples)
    source = verify_provenance(build)
    data, plan = read(samples / 'statistics.json'), read(samples / 'plan.json')
    require(data['profile'] == plan['profile'] == 'paper' and not source['dirty'],
            'G4 publication tables require the clean-source formal schedule')
    rows, contrasts = tables(data)
    out.mkdir(parents=True)
    csv_file(out / 'sampling.csv', rows, tuple(rows[0]))
    csv_file(out / 'paired-differences.csv', contrasts, tuple(contrasts[0]))
    csv_file(out / 'capacity.csv', [row for row in rows if row['classification'] == 'CAPACITY_REJECTION'], tuple(rows[0]))
    blocks = [dict(point=r['point'], route=r['route'], block=r['block'], classification=r['classification'],
                   cold_ns=r['cold_ns'], median_steady_ns=r['median_ns'], successful_steady_samples=len(r['steady_ns']))
              for r in read(samples / 'progress.json')]
    csv_file(out / 'blocks.csv', blocks, tuple(blocks[0]))

    draw_synthetic_panels(data['synthetic_function'], out)
    command = ['python', '-B', 'experiments/support/runner/e07_g4_report.py', '--build', str(build),
               '--samples', str(samples), '--output', '<new-output-directory>']
    write(out / 'report.json', dict(schema='txplane.e07.g4.publication-tables.v1', source_commit=source['base_commit'],
        source_patch_sha256=source['patch_sha256'], statistics_sha256=sha(samples / 'statistics.json'),
        plan_sha256=sha(samples / 'plan.json'), build_sha256=sha(build / 'resolved.json'),
        generator_sha256=sha(Path(__file__)), numerical_verification=verified, command=command,
        admission='Not reassessed by rendering; use the original strict/semantics/calibration evidence and R00 retrieval',
        units='Service rate = successful steady transactions / summed service windows; not saturated throughput',
        confidence='Ten independent paired rotation blocks;10000 resamples;seed0;pointwise95%,not simultaneous bands',
        files={p.name: sha(p) for p in out.iterdir() if p.is_file()}))
    (out / 'report.md').write_text('# G4 Function Location Statistics\n\n'
        'Source code: `' + source['base_commit'] + 'All sampling grids have been recalculated from the original receipt.'
        'For details on formal admission and long-term archiving qualifications, please refer to the corresponding R00 records.\n\n'
        '![three-position curve](synthetic-three-panels.svg)\n\n'
        '![paired difference](synthetic-paired-differences.svg)\n\n'
        + population_description(plan) + ' The median of the median values at steady state for each block is used in the curve,'
        'The differences are paired based on the same block, with three fixed comparisons retained. The 95% interval is obtained by re-sampling ten complete blocks ten thousand times, with seed=0,'
        'It belongs to a point-to-point interval, not a simultaneous confidence band.\n\n'
        '`sampling.csv` Separate the Coin and synthetic directories. The capacity field cannot retain empty values, and… `capacity.csv` single column,'
        'No zero values are filled in, or the TPS is successful. The service rate is calculated based on the number of successful transactions divided by the total number of service windows. This value is not equal to the saturated throughput or the complete batch TPS.\n')
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_g4_paper
    export_g4_paper(out)
    return read(out / 'report.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--samples', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    from performance_host import exclusive
    with exclusive():
        result = render(args.build, args.samples, args.output)
    print(json.dumps(dict(status='NUMERICAL_PRODUCTS_RECONSTRUCTED', source_commit=result['source_commit'])))


if __name__ == '__main__':
    main()
