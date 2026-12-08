#!/usr/bin/env python3
"""Read-only shadow study of the frozen quick-perf panel; never enables reuse.

Build/run under the shared performance lock. Output is diagnostic cost evidence,
not a candidate throughput measurement. Requires the explicit diagnostic features.
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from performance_host import exclusive, snapshot, topology, check_snapshot
from execution_protocol import execution_environment, probe_capabilities
from performance.quick_perf_driver import check_diagnostic_loop, check_features

spec = importlib.util.spec_from_file_location('quick', ROOT / 'scripts/quick-perf.py')
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(output, kind):
    folder = output / kind
    folder.mkdir()
    features = ['software-mmu-only']
    if kind != 'production':
        features += ['workload-measurement', 'e06-transport', 'jump-target-' + kind]
    argv = ['cargo', 'build', '--offline', '--locked', '--release', '-p', 'txplane-chain',
            '--no-default-features', '--features', ','.join(features), '--bin',
            'txplane-contract-runner', '--message-format=json-render-diagnostics']
    env = os.environ | {'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'}
    from txplane_config.integration import build_environment
    env = build_environment(argv, env, prepare=True, script_recipe=True)
    with (folder / 'cargo-messages.jsonl').open('w') as stdout, (folder / 'build.log').open('w') as stderr:
        subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr, check=True)
    resolved, executable = {}, None
    for line in (folder / 'cargo-messages.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact':
            name = item['target']['name']
            if name in ('txplane_chain', 'riscv32_vm', 'txplane_abi'):
                resolved[name] = item['features']
            if name == 'txplane-contract-runner' and item.get('executable'):
                executable = item['executable']
    assert executable
    shutil.copy2(executable, folder / 'driver')
    if kind == 'production':
        check_features(resolved)
    else:
        for package in ('txplane_chain', 'riscv32_vm'):
            expected = set(features) | {'software-mmu'}
            if package == 'txplane_chain':
                expected.add('riscv32-vm')
            if kind == 'timing':
                expected.add('jump-target-counts')
            assert set(resolved[package]) == expected, resolved
    record = dict(argv=argv, resolved_features=resolved, driver_sha256=digest(folder / 'driver'))
    record['capabilities'] = {mode: probe_capabilities(folder / 'driver', mode,
        instrumented=kind != 'production', memory_backend='software-mmu') for mode in ('workload', 't6')}
    write(folder / 'build.json', record)
    return record


def run(output, baseline, case, kind, repeat, builds):
    source = baseline / 'raw' / case['id'] / 'diagnostic'
    folder = output / 'raw' / case['id'] / kind / str(repeat)
    folder.mkdir(parents=True)
    shutil.copy2(source / 'request.json', folder / 'request.json')
    mode = 't6' if case['batch'] == 't6' else 'workload'
    argv = ['taskset', '--cpu-list', '0', str(output / kind / 'driver'),
            f'--{mode}-sequence', str(folder / 'request.json'), str(folder / 'sequence.json')]
    write(folder / 'command.json', dict(argv=argv, request_sha256=digest(folder / 'request.json')))
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        subprocess.run(argv, cwd=ROOT, env=execution_environment(), stdout=stdout,
                       stderr=stderr, check=True, timeout=300)
    value, request = read(folder / 'sequence.json'), read(folder / 'request.json')
    assert quick.comparable_business(case, value) == quick.comparable_business(case, read(source / 'sequence.json'))
    quick.sequence_statistics(value)
    check_diagnostic_loop(value, 'reference-with-step-quiet')
    if mode == 't6':
        from measurement import validate_sequence
        validate_sequence(value, roles=['deploy'] + ['measure'] * 8,
            driver_sha256=builds[kind]['driver_sha256'], entry_id=request['entry_id'], request=request)
    else:
        from workload_protocol import validate_sequence
        validate_sequence(value, request, builds[kind]['driver_sha256'])
    result = []
    for call, tx in enumerate(value['transactions'][1:], 1):
        report = tx['host_cost']['jump_targets']
        assert report['schema'] == 'txplane.jump-target-diagnostics.v1'
        assert report['timing'] == (kind == 'timing')
        for category, counters in report['rows'].items():
            assert counters['checks'] == counters['targets'] + counters['slot_rejects'] + counters['guard_rejects']
            assert counters['targets'] == counters['hits'] + sum(counters[k] for k in ('miss_absent', 'miss_identity', 'miss_range'))
            assert counters['targets'] == counters['translation_ok'] + counters['translation_err']
            assert counters['shadow_mismatch'] == 0
            assert kind == 'timing' or all(v == 0 for k, v in counters.items() if k.endswith('_ns'))
            result.append(dict(case=case['id'], kind=kind, repeat=repeat, call=call,
                phase='cold' if call == 1 else 'warmup' if call < 4 else 'warm', category=category, **counters))
    return result


def aggregate(rows):
    summed = {k: sum(r[k] for r in rows) for k in rows[0] if isinstance(rows[0][k], int) and k not in ('repeat', 'call')}
    n = len({(r['repeat'], r['call']) for r in rows})
    clock = summed['clock_ns'] / summed['targets'] if summed['targets'] else 0
    # Calibrate each category/call separately so category costs are additive.
    hit_cost = sum(max(0, r['hit_translation_ns'] - r['hits'] * r['clock_ns'] / r['targets'])
                   for r in rows if r['targets'])
    probe_cost = sum(max(0, r['probe_ns'] - r['clock_ns']) for r in rows)
    return dict(totals=summed, transactions=n, checks_per_tx=summed['checks'] / n,
        targets_per_tx=summed['targets'] / n,
        hit_rate=summed['hits'] / summed['targets'] if summed['targets'] else None,
        clock_ns_per_target=clock, hit_translation_us_per_tx=hit_cost / n / 1000,
        probe_us_per_tx=probe_cost / n / 1000, net_proxy_us_per_tx=(hit_cost - probe_cost) / n / 1000,
        translation_ns_per_target=summed['translation_ns'] / summed['targets'] if summed['targets'] else None,
        probe_ns_per_target=summed['probe_ns'] / summed['targets'] if summed['targets'] else None)


def analyze(output, baseline, rows, metadata):
    counts = {(r['case'], r['repeat'], r['call'], r['category']):
        {k: v for k, v in r.items() if k not in ('kind',) and not k.endswith('_ns')}
        for r in rows if r['kind'] == 'counts'}
    for r in rows:
        if r['kind'] == 'timing':
            assert counts[(r['case'], r['repeat'], r['call'], r['category'])] == {
                k: v for k, v in r.items() if k not in ('kind',) and not k.endswith('_ns')}
    summaries, table = [], []
    old = {c['id']: c for c in read(baseline / 'summary.json')['cases']}
    for case in quick.cases():
        result = dict(id=case['id'], baseline_warm_ms=old[case['id']]['warm_ms'], phases={})
        for phase in ('cold', 'warmup', 'warm'):
            subset = [r for r in rows if r['case'] == case['id'] and r['phase'] == phase and r['kind'] == 'timing']
            groups = {'direct': ('jal', 'branch_taken'), 'jalr': ('jalr',),
                      'all': ('jal', 'branch_taken', 'jalr'), 'jal': ('jal',), 'branch_taken': ('branch_taken',)}
            result['phases'][phase] = {name: aggregate([r for r in subset if r['category'] in cats])
                for name, cats in groups.items()}
        warm = result['phases']['warm']
        repeat_warm = [{name: aggregate([r for r in rows if r['kind'] == 'timing'
            and r['case'] == case['id'] and r['phase'] == 'warm' and r['repeat'] == rep
            and r['category'] in cats]) for name, cats in groups.items()} for rep in range(3)]
        result['warm_repeats'] = repeat_warm
        repeat_proxy = [r['all']['net_proxy_us_per_tx'] for r in repeat_warm]
        result['warm_net_proxy_repeats_us'] = repeat_proxy
        median = lambda group, field: statistics.median(r[group][field] for r in repeat_warm)
        table.append(dict(case=case['id'], direct_checks=warm['direct']['checks_per_tx'],
            direct_hit_rate=warm['direct']['hit_rate'], jalr_checks=warm['jalr']['checks_per_tx'],
            jalr_hit_rate=warm['jalr']['hit_rate'],
            direct_translation_ns=median('direct', 'translation_ns_per_target'),
            jalr_translation_ns=median('jalr', 'translation_ns_per_target'),
            direct_hit_translation_us=median('direct', 'hit_translation_us_per_tx'),
            jalr_hit_translation_us=median('jalr', 'hit_translation_us_per_tx'),
            probe_us=median('all', 'probe_us_per_tx'),
            net_proxy_us=statistics.median(repeat_proxy), net_proxy_min_us=min(repeat_proxy),
            net_proxy_max_us=max(repeat_proxy), baseline_warm_ms=result['baseline_warm_ms'],
            proxy_pct_baseline=statistics.median(repeat_proxy) / (result['baseline_warm_ms'] * 10)))
        summaries.append(result)
    with (output / 'transactions.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    with (output / 'warm-summary.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(table[0])); writer.writeheader(); writer.writerows(table)
    write(output / 'summary.json', dict(**metadata, status='PASS', cases=summaries,
        checked_processes=120, checked_calls=960, counter_rows=len(rows)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output, baseline = args.output.resolve(), args.baseline.resolve()
    output.mkdir(parents=True, exist_ok=True)
    assert not (output / 'run.json').exists(), 'preserve existing run'
    metadata = dict(schema='txplane.jump-target-study.v1', baseline=str(baseline),
        baseline_summary_sha256=digest(baseline / 'summary.json'), cpu=0, topology=topology(0),
        source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    write(output / 'run.json', metadata)
    with exclusive():
        builds = {}
        for kind in ('production', 'counts', 'timing'):
            print('Build', kind, flush=True)
            builds[kind] = build(output, kind)
        metadata['builds'] = builds
        metadata['host_before'] = snapshot(0)
        check_snapshot(metadata['topology'], metadata['host_before'])
        rows = []
        for case in quick.cases():
            print('Sample', case['id'], flush=True)
            for repeat in range(3):
                for kind in ('counts', 'timing'):
                    rows += run(output, baseline, case, kind, repeat, builds)
                    write(output / 'rows.json', rows)
        metadata['host_after'] = snapshot(0)
        check_snapshot(metadata['topology'], metadata['host_after'])
        analyze(output, baseline, rows, metadata)
    print('PASS:', output / 'summary.json', flush=True)


if __name__ == '__main__':
    main()
