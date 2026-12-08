#!/usr/bin/env python3
"""Analyze clock-probed A/A runs to distinguish execution cost from scheduling noise.
Use a run produced by mmu_aa_check.py measure --probe-library. It must contain run.json and per-process sequence.json, clock.csv and capture.json. Build directories, uninstrumented A/A runs and P1/P2 paired directories are unsupported. Raw inputs, tools and artifacts are verified before recomputation.
From the repository root:
    target/quick-perf-venv/bin/python -B scripts/diagnostics/mmu_aa_diagnose.py --help
    target/quick-perf-venv/bin/python -B scripts/diagnostics/mmu_aa_diagnose.py target/mmu-aa-investigation/clock-cpu4-final-01
Writes attribution.md and attribution.json alongside regenerated report.json and summary.md, without rerunning transactions. Compare wall time, thread CPU time, page faults and context switches. Wall minus CPU is approximate and can be slightly negative. Probe overhead limits these results to diagnostics. They cannot establish release performance or P2 acceptance.
Tests for clock alignment, evidence integrity and calibration: PYTHONPATH=scripts/tests python3 -B -m unittest test_mmu_aa_check
"""
import argparse
from pathlib import Path
import statistics

import mmu_aa_check as aa


def symmetric(a, b):
    return abs(a - b) / ((a + b) / 2) * 100


def diagnose(folder):
    aa.report(folder)  # Revalidate all raw evidence and the frozen schedule first.
    metadata = aa.read(folder / 'run.json')
    aa.require(metadata['probe_library'], 'requires detached clock-probe captures')
    rows = []
    for round_index in range(metadata['rounds']):
        for group in metadata['groups']:
            for case in metadata['cases']:
                for pair in range(metadata['pairs']):
                    arms = [aa.read(folder / f'round-{round_index}' / group / case['id'] / str(pair) /
                                    arm / 'capture.json')['windows'] for arm in ('A', 'B')]
                    for cohort, indices in [('cold', [1]), ('second', [2]), ('steady', list(range(4, len(arms[0]))))]:
                        metrics = []
                        for arm in arms:
                            metrics.append({key: statistics.mean(arm[i][key] for i in indices) for key in
                                ('wall_ns', 'cpu_ns', 'wall_minus_cpu_ns', 'minor_faults', 'major_faults',
                                 'voluntary_switches', 'involuntary_switches')})
                        a, b = metrics
                        rows.append({'round': round_index + 1, 'group': group, 'case': case['id'],
                            'pair': pair + 1, 'cohort': cohort, 'A': a, 'B': b,
                            'wall_noise_percent': symmetric(a['wall_ns'], b['wall_ns']),
                            'cpu_noise_percent': symmetric(a['cpu_ns'], b['cpu_ns'])})
    result = {'status': 'DIAGNOSTIC_ONLY', 'scope':
        'Exact monotonic matches to service windows. Thread CPU and rusage sampled just after the wall '
        'clock, with probe overhead. Wall minus CPU is approximate and can be slightly negative; '
        'it is not precise scheduler wait time. No exclusions, corrections or admission from these samples.',
        'rows': rows}
    aa.p1.write_json(folder / 'attribution.json', result)
    lines = ['# Transaction-window A/A diagnosis', '', result['scope'], '',
             '| Round/group/case/pair | Cohort | Wall noise % | CPU noise % | A/B wall−CPU µs | A/B minor faults | A/B involuntary switches |',
             '| --- | --- | ---: | ---: | --- | --- | --- |']
    for row in rows:
        pairs = [' / '.join(f'{row[arm][key] / scale:.2f}' for arm in ('A', 'B')) for key, scale in
                 [('wall_minus_cpu_ns', 1000), ('minor_faults', 1), ('involuntary_switches', 1)]]
        lines.append(f"| {row['round']}/{row['group']}/{row['case']}/{row['pair']} | {row['cohort']} | "
                     f"{row['wall_noise_percent']:.3f} | {row['cpu_noise_percent']:.3f} | " + ' | '.join(pairs) + ' |')
    (folder / 'attribution.md').write_text('\n'.join(lines) + '\n')
    print(folder / 'attribution.md')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', type=Path, help='Existing clock-probed A/A run directory')
    diagnose(parser.parse_args().directory.resolve())
