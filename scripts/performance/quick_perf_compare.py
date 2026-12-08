"""Compare raw S/H MMU receipts and report deltas, ratios and percentages relative to software MMU. Called by quick-perf.py --memory-backend both.
Redraw: python3 -B scripts/quick-perf.py --report target/quick-perf-pair/RUN
Tests: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf_pair
Missing, failed or incomparable cases show N/A. Redraw uses recorded results without compiling or running contracts.
"""
from copy import deepcopy
import csv
import importlib.util
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
BACKENDS = ('software-mmu', 'host-mmu')
METRICS = ('cold_ms', 'warm_ms', 'warm_tps')
BUSINESS_METRICS = ('cold_transaction_ms', 'warm_transaction_ms', 'warm_transaction_tps')


def metrics_for(case):
    return METRICS + BUSINESS_METRICS if case.get('batch') == 'business' else METRICS


def require(condition, message):
    if not condition:
        raise ValueError(message)


def difference(software, host):
    require(all(type(v) in (int, float) and math.isfinite(v) and v > 0
                for v in (software, host)), 'Metrics must be finite and positive')
    return {'software': software, 'host': host, 'delta': host - software,
            'host_over_software': host / software, 'change_percent': (host / software - 1) * 100}


def comparable_request(request):
    """Normalize only run identities, paths already identified by digest, and permitted backend/loop selections."""
    value = deepcopy(request)
    for field in ('sequence_id', 'kernel', 'bpa'):
        value.pop(field, None)
    value['execution'].pop('logical_sequence_id', None)
    engine = value['execution']['configuration']['engine']
    for field in ('memory_backend', 'interpreter_loop'):
        engine.pop(field)
    # Security activation packages have backend-specific bundle paths, too.
    def paths(item):
        if isinstance(item, dict):
            return {k: paths(v) for k, v in item.items()
                    if not (k == 'path' and 'sha256' in item)}
        if isinstance(item, list):
            return [paths(v) for v in item]
        return item
    return paths(value)


def driver_command(command, folder, report):
    """Validate host priming evidence before exposing the final exec argv."""
    import hashlib
    argv = command['argv']
    milliseconds = report.get('cpu_conditioning', {}).get('milliseconds', 0)
    if report.get('cpu_conditioning', {}).get('policy') == 'fixed-host-cpu-time-per-round':
        ordered = [case['id'] for case in report['cases']]
        repetition = 0 if command.get('diagnostic') else int(folder.name.removeprefix('repeat-')) - 1
        if folder.parent.name != ordered[repetition % len(ordered)]:
            milliseconds = 0
    require(command.get('cpu_prime_ms', 0) == milliseconds, 'CPU priming policy differs')
    if not milliseconds:
        return argv
    require(type(milliseconds) is int and 0 < milliseconds <= 5000, 'Invalid CPU priming duration')
    require(len(argv) >= 12 and argv[5:7] == ['--prime-exec', str(milliseconds)], 'Invalid priming launcher')
    require(Path(argv[7]).resolve() == (folder/'cpu-priming.json').resolve(), 'Priming evidence path differs')
    require(hashlib.sha256(Path(argv[4]).read_bytes()).hexdigest() == command['priming_script_sha256'],
            'CPU priming script changed')
    evidence = json.loads((folder/'cpu-priming.json').read_text())
    require(evidence['schema'] == 'txplane.cpu-priming.v1' and evidence['cpu'] == report['cpu']
            and evidence['requested_ms'] == milliseconds and evidence['cpu_ns'] >= milliseconds*1_000_000,
            'CPU priming did not complete on the measured CPU')
    return argv[:3] + argv[8:]


def case_evidence(root, report, case, quick):
    from t6_scan import read
    from performance.quick_perf_driver import check_features, check_unobserved_sequence
    backend = report['memory_backend']
    driver = report['timing_build']
    check_features(driver['resolved_features'], memory_backend=backend)
    require(driver['host_build'] == {
        'features': [backend + '-only'], 'default_features': False,
        'profile': 'release', 'lto': True, 'codegen_units': 1}, 'Timing build configurations differ')
    require(case['status'] == 'PASS' and not case['errors'], 'Scenario did not pass in full')
    require(case['completed_repetitions'] == case['requested_repetitions'] == report['repetitions'],
            'Incomplete measurement repetitions')
    samples, inputs, results, processes = [], [], [], []
    for repetition in range(report['repetitions']):
        folder = root / 'raw' / case['id'] / f'repeat-{repetition + 1:02}'
        request, value, command = (read(folder / name) for name in ('request.json', 'sequence.json', 'command.json'))
        require(request.get('diagnostic', False) is False and command['diagnostic'] is False, 'Diagnostic executable included in timing')
        require(request['repetition'] == repetition, 'Repetition index mismatch')
        require(command['driver_sha256'] == driver['driver_sha256'], 'Timing executable digest mismatch')
        argv = driver_command(command, folder, report)
        require(argv[:3] == ['taskset', '--cpu-list', str(report['cpu'])], 'Actual CPU affinity differs')
        engine = value['configuration']['engine']
        require(engine['memory_backend'] == backend and engine['interpreter_loop'] == report['interpreter_loop'],
                'Actual backend or loop differs from the report')
        check_unobserved_sequence(value)
        if case['batch'] == 't6':
            from measurement import validate_sequence
            validate_sequence(value, roles=['deploy'] + ['measure'] * quick.CALLS,
                              driver_sha256=driver['driver_sha256'], entry_id=request['entry_id'], request=request)
        else:
            from workload_protocol import validate_sequence
            validate_sequence(value, request, driver['driver_sha256'])
        samples.append({'repetition': repetition, **quick.sequence_statistics(value)})
        inputs.append(comparable_request(request))
        results.append(quick.comparable_business(case, value))
        processes.append(value['process_instance_id'])
    require(len(set(processes)) == len(processes), 'Timing process reused')
    recomputed = quick.summarize_case(case, samples, [], report['repetitions'])
    metrics = (*metrics_for(case), 'warm_instructions', 'warm_gas')
    if case.get('batch') == 'business':
        metrics += ('warm_prepare_ms', 'warm_fee', 'warm_effects', 'warm_events')
    if case.get('id', '').startswith('business-coin-'):
        require(case.get('business_model') == 'native-coin-v2', 'Missing native Coin workload identity')
        metrics += quick.COIN_METRICS
    for key in metrics:
        require(recomputed[key] == case[key], f'{key} summary differs from raw receipts')
    return inputs, results, processes


def compare(output, summary, reports):
    spec = importlib.util.spec_from_file_location('quick_perf_comparison_survey', ROOT / 'scripts/quick-perf.py')
    quick = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(quick)
    ids = list(dict.fromkeys(r['id'] for report in reports.values() for r in report.get('cases', [])))
    common_errors = []
    try:
        require(all(b in reports and summary['backends'].get(b, {}).get('status') == 'PASS' for b in BACKENDS),
                'At least one backend did not complete')
        s, h = (reports[b] for b in BACKENDS)
        for backend, report in zip(BACKENDS, (s, h)):
            require(report['schema'] == 'txplane.quick-perf.v1' and report['memory_backend'] == backend
                    and report['status'] == 'PASS', 'Invalid single-backend report identity or status')
            require(type(report['repetitions']) is int and report['repetitions'] > 0
                    and type(report['cpu']) is int and report['cpu'] >= 0, 'Invalid repetition count or CPU')
            require(len({r['id'] for r in report['cases']}) == len(report['cases']), 'Duplicate scenario')
        require(s.get('build_source_identity') and s['build_source_identity'] == h.get('build_source_identity'),
                'Build source digests differ across backends')
        pgo_states = [r.get('timing_build', {}).get('vm_pgo', {'enabled': False}) for r in (s, h)]
        require(pgo_states[0].get('enabled') == pgo_states[1].get('enabled'),
                'PGO settings differ across backends')
        require(pgo_states[0].get('cpu_cfg') == pgo_states[1].get('cpu_cfg'),
                'PGO target CPU settings differ')
        require(s.get('cpu_conditioning', {}).get('milliseconds', 0) == h.get('cpu_conditioning', {}).get('milliseconds', 0),
                'CPU priming conditions differ')
        require(s.get('cpu_conditioning', {}).get('policy') == h.get('cpu_conditioning', {}).get('policy'),
                'CPU priming scope differs')
        for key in ('panel_version', 'cpu', 'repetitions', 'sampling', 'static_validation'):
            require(key in s and s[key] == h.get(key), f'Measurement settings differ for {key}')
        require({r['id'] for r in s['cases']} == {r['id'] for r in h['cases']}, 'Scenario sets differ')
    except (ValueError, KeyError, TypeError) as error:
        common_errors.append(str(error))
    rows = []
    for identity in ids:
        descriptor = next(r for report in reports.values() for r in report['cases'] if r['id'] == identity)
        row = {'id': identity, 'status': 'NOT_COMPARABLE', 'errors': list(common_errors),
               'metrics': {key: None for key in metrics_for(descriptor)}}
        if not common_errors:
            try:
                cases = [next(r for r in reports[b]['cases'] if r['id'] == identity) for b in BACKENDS]
                require(cases[0]['batch'] == cases[1]['batch'], 'Scenario types differ')
                evidence = [case_evidence(output / b, reports[b], case, quick) for b, case in zip(BACKENDS, cases)]
                require(evidence[0][0] == evidence[1][0], 'Input, Kernel or contract digest, or execution parameters differ')
                require(evidence[0][1] == evidence[1][1], 'Workload result, state, gas or instruction count differs')
                require(not set(evidence[0][2]) & set(evidence[1][2]), 'Both backends used the same process')
                row['metrics'] = {key: difference(cases[0][key], cases[1][key]) for key in metrics_for(cases[0])}
                row['status'] = 'PASS'
            except (ValueError, OSError, KeyError, TypeError) as error:
                row['errors'].append(str(error))
        rows.append(row)
    return {'schema': 'txplane.quick-perf-comparison.v1',
            'status': 'PASS' if rows and all(r['status'] == 'PASS' for r in rows) else 'NOT_COMPARABLE',
            'baseline': 'software-mmu', 'errors': common_errors,
            'formula': {'delta': 'H - S', 'host_over_software': 'H / S',
                        'change_percent': '(H / S - 1) * 100',
                        'direction': 'cold_ms/warm_ms: negative is faster; warm_tps: positive is faster'},
            'cases': rows}


def write_comparison(output, result, reports):
    from performance.quick_perf_report import source_commit_label

    (output / 'comparison.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    fields = ['id', 'status', *[f'{key}_{field}' for key in (*METRICS, *BUSINESS_METRICS) for field in
              ('software', 'host', 'delta', 'host_over_software', 'change_percent')], 'errors']
    with (output / 'comparison.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in result['cases']:
            writer.writerow({'id': row['id'], 'status': row['status'], 'errors': '; '.join(row['errors']),
                **{f'{key}_{field}': value for key, metric in row['metrics'].items()
                   for field, value in (metric or {}).items()}})
    lines = ['# Software and Host MMU comparison', '',
             'Software MMU (S) is the baseline. H is Host MMU. Delta = H − S; relative change = (H / S − 1) × 100%.',
             'Lower latency or higher TPS favors H. TPS includes gaps between calls and cannot be derived from reciprocal latency.',
             'The default interpreter loops differ. This serial survey includes loop optimizations and does not establish formal performance acceptance.', '']
    for backend in BACKENDS:
        report = reports.get(backend, {})
        lines.append(f"- {backend}: commit `{source_commit_label(report)}`; measured {report.get('created_at', 'N/A')}; "
                     f"CPU {report.get('cpu', 'N/A')}; {report.get('repetitions', 'N/A')} repeats; loop `{report.get('interpreter_loop', 'N/A')}`.")
    lines += ['', '| Scenario | Metric | S | H | H−S | H/S | Change |', '| --- | --- | ---: | ---: | ---: | ---: | ---: |']
    errors = []
    for row in result['cases']:
        labels = dict(zip((*METRICS, *BUSINESS_METRICS),
                         ('Cold service ms', 'Warm service ms', 'Warm service-window TPS', 'Cold full transaction ms', 'Warm full transaction ms', 'Warm full transaction TPS')))
        for key in row['metrics']:
            label = labels[key]
            m = row['metrics'][key]
            values = ('N/A | N/A | N/A | N/A | N/A' if m is None else
                      f"{m['software']:.4f} | {m['host']:.4f} | {m['delta']:+.4f} | {m['host_over_software']:.4f} | {m['change_percent']:+.2f}%")
            lines.append(f"| {row['id']} | {label} | {values} |")
        if row['errors']:
            errors.append(f"- {row['id']} cannot be compared: {'; '.join(row['errors'])}")
    if errors:
        lines += ['', *errors]
    if result['errors']:
        lines += ['', 'Cannot compare: ' + '; '.join(result['errors'])]
    if any('warm_transaction_tps' in r['metrics'] for r in result['cases']):
        lines += ['', '## Business transaction metrics', '',
                  'Native Coin workloads independently verify receipt, change, ownership, version, events, Gas and the fee pool. S and H must agree on outcomes, gas and Guest instructions. Legacy object workloads retain their original model.',
                  'The full transaction window includes object and fee version queries, request encoding, submission and run_next (execution, cleanup, effect commit and fee settlement). '
                  'It excludes deployment, final JSON, RPC, networking, consensus and persistence. Continuous TPS includes gaps between calls.',
                  'Single- and three-Coin payments show batch amortization. Split and merge payments combine amount handling with object creation and deletion. '
                  'Differences reflect entire workloads. Subtracting them cannot isolate a VM/MMU phase.',
                  'This compares S/H at the same revision. For each backend\'s charts and interpretation, see business-analysis.md. Code changes require a separate before/after comparison.']
    (output / 'summary.md').write_text('\n'.join(lines) + '\n')
