#!/usr/bin/env python3
"""Directional, paired E07 Coin comparison; never replaces the formal campaign."""
import argparse
import csv
import gzip
import json
import os
import shutil
import statistics
from pathlib import Path

import e07_coin as coin
from performance_host import exclusive, selected_cpu, snapshot, topology

CELLS = [(0, 1)] + [(op, n) for op in (1, 2, 3) for n in (1, 8)]


def compare(before, after, out, work, blocks=4, steady=30, allow_module_change=False, write_markdown=True):
    if not 2 <= blocks <= 10 or not 1 <= steady <= 100:
        raise ValueError('blocks must be 2..10; steady must be 1..100')
    builds = {'before': before, 'after': after}
    for build in builds.values():
        manifest = coin.read_json(build / 'manifest.json')
        for name, entry in manifest['files'].items():
            assert coin.sha(build / name) == entry['sha256'], (build, name)
    common = ('user.bpa', 'driver-off') if allow_module_change else ('user.bpa', 'coin-function.txar', 'driver-off')
    for name in common:
        assert coin.sha(before / name) == coin.sha(after / name), ('changed common artifact', name)
    out.mkdir(parents=True, exist_ok=False)
    work.mkdir(parents=True, exist_ok=False)
    cpu = selected_cpu()
    coin.write(out / 'protocol.json', dict(
        schema='txplane.e07.coin-directional-comparison.v1', formal=False,
        blocks=blocks, steady_per_block=steady, cold_per_sequence=1, warmup_per_sequence=2,
        cells=CELLS, orders=coin.ORDERS[:blocks],
        variants='adjacent before/after pairs; reverse pair order by block and route index',
        cpu=cpu, topology=topology(cpu), before=str(before), after=str(after), work=str(work),
        comparison_script_sha256=coin.sha(__file__),
        common_artifacts={name: coin.sha(before / name) for name in common},
        module_transport_changed=allow_module_change,
        markdown_report=write_markdown,
        module_sha256={variant: coin.sha(build / 'coin-function.txar') for variant, build in builds.items()},
        clock='service_start_ns to service_end_ns: full transaction through receipt, commit and fees',
        probes='off', purpose='development comparison; not a replacement for the frozen formal archive'))
    shutil.copy2(__file__, out / 'comparison-script.py')
    for variant, build in builds.items():
        dest = out / 'build' / variant
        dest.mkdir(parents=True)
        for name in ('manifest.json', 'source.patch', 'source.tar.gz'):
            shutil.copy2(build / name, dest / name)
        for path in build.glob('*.log'):
            shutil.copy2(path, dest / path.name)
    index, samples = [], []
    env = {k: v for k, v in os.environ.items() if k != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    with exclusive():
        for block, order in enumerate(coin.ORDERS[:blocks]):
            for op, n in CELLS:
                reference = None
                for route_index, route in enumerate(order):
                    variants = ['before', 'after'] if (block + route_index) % 2 == 0 else ['after', 'before']
                    for variant in variants:
                        build = builds[variant]
                        name = f'b{block:02d}-{route}-{variant}-op{op}-n{n}'
                        req = coin.request(build, route, op, n)
                        req.update(measured_transactions=steady, warmup_transactions=2)
                        reqpath = out / (name + '.request.json')
                        coin.write(reqpath, req)
                        rawpath = work / (name + '.json')
                        host_before = snapshot(cpu)
                        coin.run(['taskset', '-c', str(cpu), build / 'driver-off', '--coin-sequence', reqpath, rawpath], out / (name + '.log'), env)
                        raw = coin.read_json(rawpath)
                        effects = coin.verify(raw)
                        assert len(raw['transactions']) == steady + 3
                        if reference is None:
                            reference = effects
                        assert effects == reference, ('business mismatch', name)
                        compressed = out / (name + '.json.gz')
                        with rawpath.open('rb') as source, gzip.open(compressed, 'wb') as dest:
                            shutil.copyfileobj(source, dest)
                        index.append(dict(name=name, block=block, route=route, variant=variant,
                                          operation=op, count=n, raw=compressed.name, sha256=coin.sha(compressed),
                                          host_before=host_before, host_after=snapshot(cpu)))
                        coin.write(out / 'index.json', index)
                        for tx in raw['transactions']:
                            if tx['role'] != 'measure':
                                continue
                            samples.append(dict(block=block, route=route, variant=variant, operation=op, count=n,
                                                batch=tx['batch'], ms=(tx['service_end_ns'] - tx['service_start_ns']) / 1e6,
                                                instructions=tx['receipt']['native_instructions']))
                        print(name, 'PASS', flush=True)
    with (out / 'samples.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(samples[0]))
        writer.writeheader()
        writer.writerows(samples)
    rows = []
    for op, n in CELLS:
        for route in coin.ROUTES:
            groups = {variant: [s for s in samples if (s['route'], s['operation'], s['count'], s['variant']) == (route, op, n, variant)] for variant in builds}
            a, b = ([s['ms'] for s in groups[v]] for v in builds)
            paired = []
            for block in range(blocks):
                old, new = (statistics.median(s['ms'] for s in groups[v] if s['block'] == block) for v in builds)
                paired.append((new / old - 1) * 100)
            rows.append(dict(operation=op, count=n, route=route, samples_each=len(a),
                             before_median_ms=statistics.median(a), after_median_ms=statistics.median(b),
                             before_mean_ms=statistics.mean(a), after_mean_ms=statistics.mean(b),
                             median_change_percent=(statistics.median(b) / statistics.median(a) - 1) * 100,
                             paired_block_median_changes_percent=paired,
                             before_instructions=sorted(set(s['instructions'] for s in groups['before'])),
                             after_instructions=sorted(set(s['instructions'] for s in groups['after']))))
    coin.write(out / 'summary.json', dict(status='PASS', formal=False, sequences=len(index),
                                        verified_transactions=len(index) * (steady + 3), comparisons=rows))
    lines = ['# Coin Hot Path Optimization Directional Contrast', '',
             f'Develop targeted measurements: {blocks} Receipt of each paired block with 1 cold call and 2 warm-ups, {steady} Steady state; each cell {blocks * steady} Stable transaction mechanism.',
             ('The same USER and probe-off Host executor; the Coin TXAR are frozen due to changes in the service parameter ABI.' if allow_module_change else 'The same USER, Coin TXAR, and probe-off Host executor.') + 'Fix the CPU usage, optimize the paired blocks before and after the adjustment, and rotate their order. The timing is measured from the completion of the transaction service until the receipt is submitted/received.',
             'All cold calls, preheating, and steady-state transactions are processed through the business oracle. The business performance in all three aspects is consistent before and after optimization. The old formal archiving remains unchanged. This result does not replace the formal sampling.', '',
             '| operation | frequency | path | Front median ms | Median time in milliseconds after the operation | change | Average milliseconds | Average milliseconds |',
             '| --- | --- | --- | --- | --- | --- | --- | --- |']
    for row in rows:
        lines.append('| {} | {} | {} | {:.4f} | {:.4f} | {:+.2f}% | {:.4f} | {:.4f} |'.format(
            {0: 'Fib(10)', 1: 'transfer', 2: 'split', 3: 'merge'}[row['operation']], row['count'], row['route'],
            row['before_median_ms'], row['after_median_ms'], row['median_change_percent'], row['before_mean_ms'], row['after_mean_ms']))
    lines += ['', 'Negative numbers indicate shortening; wall clock time is affected by host scheduling, frequency, and external load. For details on paired block changes and the number of VM instructions, refer to summary.json; the time taken for exclusive operations cannot be derived from the overall transaction difference.', '']
    if write_markdown:
        (out / 'comparison-notes.md').write_text('\n'.join(lines))
    checksums = {str(p.relative_to(out)): coin.sha(p) for p in sorted(out.rglob('*')) if p.is_file()}
    coin.write(out / 'checksums.json', checksums)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--after', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True, help='new directory for retained uncompressed driver output')
    parser.add_argument('--blocks', type=int, default=4)
    parser.add_argument('--steady', type=int, default=30)
    parser.add_argument('--allow-module-change', action='store_true', help='explicit ABI transport comparison; still requires identical USER and probe-off Host')
    parser.add_argument('--no-markdown', action='store_true', help='keep JSON/CSV evidence only; maintain discussion and results in the unified optimization document')
    args = parser.parse_args()
    compare(*(p.resolve() for p in (args.before, args.after, args.output, args.work_dir)), args.blocks, args.steady, args.allow_module_change, not args.no_markdown)


if __name__ == '__main__':
    main()
