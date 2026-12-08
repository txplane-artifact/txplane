#!/usr/bin/env python3
"""Calibrate A/A noise on frozen executables without rebuilding or running A/B.
From the repository root (or use target/quick-perf-venv/bin/python):
    python3 -B scripts/diagnostics/mmu_aa_check.py measure --directory target/host-mmu-p2-candidate-01 --output target/aa-new --groups S,D-S,D-H,H --cells minimal --rounds 3 --cpu 4 --controller-cpu 0
    python3 -B scripts/diagnostics/mmu_aa_check.py report target/aa-new
Choose a new output directory and CPUs available on the host. --require-ready-environment checks fixed frequency, Boost and an idle physical core. It requires --controller-cpu and observes for three seconds by default (--preflight-seconds). A failed preflight returns ENV_BLOCKED with exit 2 before transactions run. Environment failures during sampling also block AA_READY.
By default all three rounds of seven pairs must pass with every sample retained. See summary.md/report.json. AA_READY applies only to the selected A/A calibration. INCONCLUSIVE exits with status 2.
Use --probe-library LIBRARY for DIAGNOSTIC_ONLY attribution and analyze the run with mmu_aa_diagnose.py. Optional CPU priming is disabled by default and may not reduce noise. The tool preserves frequency/Boost settings, restores controller affinity and leaves other tasks in place. Replays verify the full tool hash: use the matching tool version even after comment edits.
Tests: PYTHONPATH=scripts/tests python3 -B -m unittest test_mmu_aa_check
"""
import argparse
from contextlib import contextmanager
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diagnostics import host_mmu_p as p1
from diagnostics.host_mmu_p import POLICY, analyze, cohorts
from execution_protocol import execution_environment
from t6_scan import encoded, read, require, sha


def trace_windows(path, sequence):
    """Join exact Instant offsets to recorded monotonic timestamps, not guesses."""
    with path.open() as stream:
        info = dict(token.split('=') for token in stream.readline().removeprefix('# ').split())
        require(int(info['errors']) == 0 and 0 < int(info['total']) <= int(info['capacity']),
                'clock probe failed or overflowed')
        rows = [{key: int(value) for key, value in row.items()} for row in csv.DictReader(stream)]
    require(len(rows) == int(info['total']), 'incomplete clock trace')
    by_thread = {}
    for row in rows:
        by_thread.setdefault(row['tid'], {})[row['wall_ns']] = row
    transactions = sequence['transactions']
    offsets = {t[k] for t in transactions for k in ('service_start_ns', 'service_end_ns')}
    first = min(offsets)
    matches = [(records, wall - first) for records in by_thread.values() for wall in records
               if all(wall - first + offset in records for offset in offsets)]
    require(len(matches) == 1, 'cannot uniquely align all service windows to one thread')
    records, origin = matches[0]
    result = []
    for index, transaction in enumerate(transactions):
        a, b = [records[origin + transaction[k]] for k in ('service_start_ns', 'service_end_ns')]
        delta = {k: b[k] - a[k] for k in a if k != 'tid'}
        require(delta['cpu_ns'] >= 0, 'thread CPU clock moved backwards')
        result.append({'transaction': index, 'role': transaction['role'], **delta,
                       'wall_minus_cpu_ns': delta['wall_ns'] - delta['cpu_ns']})
    return result


@contextmanager
def controller_affinity(cpu, measurement_cpu):
    original = os.sched_getaffinity(0)
    require(measurement_cpu in original, 'measurement CPU outside allowed affinity')
    if cpu is not None:
        siblings = p1.environment_snapshot(measurement_cpu)['siblings']
        require(cpu in original and cpu not in {measurement_cpu, *siblings},
                'controller must use a different physical core in the allowed affinity')
        os.sched_setaffinity(0, {cpu})
    try:
        yield
    finally:
        os.sched_setaffinity(0, original)


def tool_hashes():
    paths = [Path(__file__), Path(__file__).with_name('mmu_aa_clock_probe.c'),
             p1.ROOT / 'scripts/diagnostics/host_mmu_p.py',
             *sorted(p1.SUPPORT.glob('*.py')),
             p1.ROOT / 'scripts/quick-perf.py', p1.ROOT / 'scripts/performance/quick_perf_driver.py']
    return {str(p.resolve()): sha(p.read_bytes()) for p in paths}


def warm_cpu(cpu, milliseconds):
    """Optional external CPU conditioning; no Guest/VM warmup or discarded calls."""
    if not milliseconds:
        return
    original = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, {cpu})
        until = time.monotonic() + milliseconds / 1000
        while time.monotonic() < until:
            pass
    finally:
        os.sched_setaffinity(0, original)


def recipe(quick, guests, case, group, repetition, name, diagnostic=False):
    backend = p1.GROUPS[group][1]
    bundle = Path(guests['bundles'][case['batch']]['path'])
    record = {**guests['bundles'][case['batch']]['record'], 'memory_backend': backend,
              'survey_fib': guests['fib'], 'survey_loop': p1.LOOPS[backend]}
    request, selected, cell = quick.make_request(case, bundle, record, repetition, name, diagnostic)
    return request, selected, cell, bundle


def capture(folder, quick, guests, driver, case, group, index, args):
    folder.mkdir(parents=True)
    request, selected, cell, bundle = recipe(quick, guests, case, group, index, folder.name,
                                            driver['diagnostic'])
    p1.write_json(folder / 'request.json', request)
    backend = p1.GROUPS[group][1]
    mode = 't6' if case['batch'] == 't6' else 'workload'
    argv = ['taskset', '--cpu-list', str(args.cpu), driver['path'], f'--{mode}-sequence',
            str(folder / 'request.json'), str(folder / 'sequence.json')]
    override = {'TXPLANE_MEMORY_BACKEND': backend}
    if args.probe_library and not driver['diagnostic']:
        override |= {'LD_PRELOAD': str(args.probe_library.resolve()),
                     'MMU_AA_DIAGNOSTIC_TRACE': str(folder / 'clock.csv')}
    command = {'argv': argv, 'environment_override': override}
    p1.write_json(folder / 'command.json', command)
    warm_cpu(args.cpu, args.cpu_warmup_ms)
    before, usage = p1.environment_snapshot(args.cpu), p1.environment_child_usage()
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        completed = subprocess.run(argv, cwd=p1.ROOT,
            env=execution_environment() | override, timeout=args.timeout, stdout=stdout, stderr=stderr)
    p1.write_json(folder / 'host-observation.json', p1.environment_observation(
        before, p1.environment_snapshot(args.cpu), usage, p1.environment_child_usage()))
    command['returncode'] = completed.returncode
    p1.write_json(folder / 'command.json', command)
    require(completed.returncode == 0, f'driver failed: {folder}')
    value = read(folder / 'sequence.json')
    p1.validate(quick, case, bundle, selected, cell, value, request, driver)
    result = {'status': 'PASS', 'sample': str(folder), 'group': group, 'loop': p1.LOOPS[backend],
              'process_instance_id': value['process_instance_id'], 'driver_sha256': driver['driver_sha256'],
              'input_sha256': p1.input_hash(request),
              'semantic_sha256': sha(encoded(quick.comparable_business(case, value))), 'cohorts': cohorts(value)}
    if args.probe_library and not driver['diagnostic']:
        result['windows'] = trace_windows(folder / 'clock.csv', value)
    result['files'] = p1.files_hashes(folder)
    p1.write_json(folder / 'capture.json', result)
    return result


def summarize(rows, instrumented):
    status = ('FAIL' if any(r['status'] == 'FAIL' for r in rows) else
              'AA_READY' if rows and all(r['status'] == 'PASS' for r in rows) else 'INCONCLUSIVE')
    return {'status': 'DIAGNOSTIC_ONLY' if instrumented and status != 'FAIL' else status,
            'native_aa_status': None if instrumented else status, 'comparisons': rows,
            'scope': 'A/A calibration only, not software equivalence or Host improvement admission; '
                     'all scheduled rounds and samples retained; probe runs are never admission evidence'}


def apply_environment_gate(result, assessments):
    """Preserve samples and workload outcomes when environment checks fail, even if A/A metrics pass."""
    blocked = {name: item['reasons'] for name, item in assessments.items()
               if item['status'] != 'READY_FOR_AA_CHECK'}
    result['environment_gate'] = {'status': 'ENV_BLOCKED' if blocked else 'PASS',
                                  'checked_windows': len(assessments), 'blocked': blocked,
                                  'scope': 'observed prerequisites, not proof of isolation'}
    if blocked and result['status'] == 'AA_READY':
        result.update(status='INCONCLUSIVE', native_aa_status='INCONCLUSIVE')
    return result


def checked_preflight(folder, metadata):
    require(metadata['environment_policy'] == p1.ENVIRONMENT_POLICY, 'environment policy changed')
    path = folder / 'environment-preflight.json'
    require(sha(path.read_bytes()) == metadata['preflight_sha256'], 'preflight evidence changed')
    record = read(path)
    require(record['cpu'] == metadata['cpu'] and record['controller_cpu'] == metadata['controller_cpu'],
            'preflight CPU identity changed')
    require(record['seconds'] == metadata['preflight_seconds'] and
            record['elapsed_seconds'] >= record['seconds'], 'incomplete preflight window')
    actual = p1.environment_assess(record['before'], record['after'], record['cpu'], record['controller_cpu'])
    require(actual == record['assessment'], 'preflight summary differs from raw evidence')
    return actual


def blocked_environment_report(folder, assessment):
    result = {'status': 'ENV_BLOCKED', 'native_aa_status': None, 'comparisons': [],
              'environment_gate': assessment,
              'scope': 'no transactions started; fix environment prerequisites before A/A calibration'}
    p1.write_json(folder / 'report.json', result)
    (folder / 'summary.md').write_text('# A/A environment preflight\n\nENV_BLOCKED\n\n' +
        result['scope'] + '\n\n' + '\n'.join('- ' + reason for reason in assessment['reasons']) + '\n')
    print('ENV_BLOCKED', folder / 'summary.md', flush=True)
    return result


def report(folder):
    metadata = read(folder / 'run.json')
    require(metadata['status'] in ('CAPTURED', 'ENV_BLOCKED') and metadata['policy'] == POLICY,
            'incomplete/changed A/A schedule')
    require(metadata['tools'] == tool_hashes(), 'A/A tools changed since capture')
    assessments = {}
    if metadata.get('require_ready_environment'):
        assessments['preflight'] = checked_preflight(folder, metadata)
    if metadata['status'] == 'ENV_BLOCKED':
        require(assessments.get('preflight', {}).get('status') == 'ENV_BLOCKED', 'missing blocked preflight')
        require(not list(folder.rglob('capture.json')), 'blocked preflight must not contain captures')
        return blocked_environment_report(folder, assessments['preflight'])
    reference = None
    if metadata.get('require_ready_environment'):
        require(assessments['preflight']['status'] == 'READY_FOR_AA_CHECK', 'capture started despite blocked preflight')
        reference = read(folder / 'environment-preflight.json')['after']
    root = Path(metadata['build_root'])
    for name, digest in metadata['inventories'].items():
        require(sha((root / name).read_bytes()) == digest, 'build inventory changed')
    guests, drivers = read(root / 'guests.json'), read(root / 'builds.json')
    p1.verify_build_evidence(root, drivers)
    p1.assert_inputs(guests, drivers)
    if metadata['probe_library']:
        require(sha(Path(metadata['probe_library']).read_bytes()) == metadata['probe_sha256'], 'probe changed')
    quick = p1.build_survey_module()
    identities, comparisons, oracles = set(), [], {}

    def checked(path, case, group, index, diagnostic=False):
        item = read(path / 'capture.json')
        require(item['files'] == {k: v for k, v in p1.files_hashes(path).items() if k != 'capture.json'},
                'raw capture changed')
        require(item['sample'] == str(path), 'capture path changed')
        request, selected, cell, bundle = recipe(quick, guests, case, group, index, path.name, diagnostic)
        require(read(path / 'request.json') == request, 'input recipe drift')
        config, backend = p1.GROUPS[group]
        driver = drivers['diagnostic' if diagnostic else 'B1'][config]
        mode = 't6' if case['batch'] == 't6' else 'workload'
        override = {'TXPLANE_MEMORY_BACKEND': backend}
        if metadata['probe_library'] and not diagnostic:
            override |= {'LD_PRELOAD': metadata['probe_library'], 'MMU_AA_DIAGNOSTIC_TRACE': str(path / 'clock.csv')}
        require(read(path / 'command.json') == {'argv': ['taskset', '--cpu-list', str(metadata['cpu']),
            driver['path'], f'--{mode}-sequence', str(path / 'request.json'), str(path / 'sequence.json')],
            'environment_override': override, 'returncode': 0}, 'command/artifact drift')
        value = read(path / 'sequence.json')
        p1.validate(quick, case, bundle, selected, cell, value, request, driver)
        expected = {'status': 'PASS', 'sample': str(path), 'group': group, 'loop': p1.LOOPS[backend],
                    'process_instance_id': value['process_instance_id'], 'driver_sha256': driver['driver_sha256'],
                    'input_sha256': p1.input_hash(request), 'cohorts': cohorts(value),
                    'semantic_sha256': sha(encoded(quick.comparable_business(case, value))), 'files': item['files']}
        if metadata['probe_library'] and not diagnostic:
            expected['windows'] = trace_windows(path / 'clock.csv', value)
        require(item == expected, 'capture summary differs from raw evidence')
        if metadata.get('require_ready_environment'):
            observation = read(path / 'host-observation.json')
            assessments[str(path.relative_to(folder))] = p1.environment_assess(
                observation['before'], observation['after'], metadata['cpu'],
                metadata['controller_cpu'], measuring=True, reference=reference)
        require(item['process_instance_id'] not in identities, 'reused process')
        identities.add(item['process_instance_id'])
        return item

    for group in metadata['groups']:
        for case in metadata['cases']:
            oracles[group, case['id']] = checked(folder / 'diagnostic' / group / case['id'], case, group, 0, True)
    for round_index in range(metadata['rounds']):
        for group in metadata['groups']:
            for case in metadata['cases']:
                pairs = []
                for index in range(metadata['pairs']):
                    pair = {'pair': index, 'order': ['A', 'B'] if index % 2 == 0 else ['B', 'A']}
                    for arm in pair['order']:
                        path = folder / f'round-{round_index}' / group / case['id'] / str(index) / arm
                        pair[arm] = checked(path, case, group, index)
                        require(pair[arm]['semantic_sha256'] == oracles[group, case['id']]['semantic_sha256'],
                                'business result differs from diagnostic oracle')
                    pairs.append(pair)
                result = analyze(pairs, metadata['pairs'], 'aa')
                comparisons.append({'round': round_index, 'group': group, 'case': case['id'], **result})
    result = summarize(comparisons, bool(metadata['probe_library']))
    if metadata.get('require_ready_environment'):
        apply_environment_gate(result, assessments)
    p1.write_json(folder / 'report.json', result)
    lines = ['# A/A calibration', '', result['status'], '', result['scope'], '']
    if 'environment_gate' in result:
        gate = result['environment_gate']
        lines += [f"Environment prerequisites: **{gate['status']}**; "
                  f"{len(gate['blocked'])}/{gate['checked_windows']} windows blocked; see report.json.", '']
    lines += [
             '| Round | Group | Case | Cold service % | Second service % | Steady service % | Maximum all metrics % |',
             '| --- | --- | --- | ---: | ---: | ---: | ---: |']
    for row in comparisons:
        values = [next(s['noise_envelope_percent'] for s in row['strata']
                       if s['cohort'] == cohort and s['metric'] == 'service_ns') for cohort in POLICY['cohorts']]
        maximum = max(s['noise_envelope_percent'] for s in row['strata'])
        lines.append(f"| {row['round'] + 1} | {row['group']} | {row['case']} | " +
                     ' | '.join(f'{v:.3f}' for v in [*values, maximum]) + ' |')
    (folder / 'summary.md').write_text('\n'.join(lines) + '\n')
    print(result['status'], folder / 'summary.md', flush=True)
    return result


def measure(args):
    root, output = args.directory.resolve(), args.output.resolve()
    require(args.rounds > 0 and args.pairs >= POLICY['minimum_independent_sequences'], 'insufficient schedule')
    require(0 <= args.cpu_warmup_ms <= 1000, 'CPU conditioning must be between 0 and 1000 ms')
    ready_environment = getattr(args, 'require_ready_environment', False)
    if ready_environment:
        require(args.controller_cpu is not None, 'environment gate requires --controller-cpu')
        require(not args.probe_library and args.cpu_warmup_ms == 0,
                'environment-gated native calibration cannot use probes or CPU conditioning')
    groups = args.groups.split(',')
    require(len(set(groups)) == len(groups) and set(groups) <= set(p1.GROUPS), 'invalid groups')
    quick = p1.build_survey_module()
    names = args.cells.split(',')
    cases = [c for c in quick.cases() if c['id'] in names]
    require(len(cases) == len(names), 'unknown/duplicate cases')
    guests, drivers = read(root / 'guests.json'), read(root / 'builds.json')
    output.mkdir(parents=True, exist_ok=False)
    metadata = {'status': 'RUNNING', 'policy': POLICY, 'build_root': str(root),
                'groups': groups, 'cases': cases, 'rounds': args.rounds, 'pairs': args.pairs,
                'cpu': args.cpu, 'controller_cpu': args.controller_cpu, 'tools': tool_hashes(),
                'cpu_warmup_ms': args.cpu_warmup_ms,
                'probe_library': str(args.probe_library.resolve()) if args.probe_library else None,
                'probe_sha256': sha(args.probe_library.read_bytes()) if args.probe_library else None,
                'inventories': {name: sha((root / name).read_bytes()) for name in
                                ('guests.json', 'builds.json', 'sources.json', 'toolchains.json')},
                'host_before': p1.environment_snapshot(args.cpu)}
    if ready_environment:
        metadata.update(require_ready_environment=True, environment_policy=p1.ENVIRONMENT_POLICY,
                        preflight_seconds=args.preflight_seconds)
    p1.write_json(output / 'run.json', metadata)
    try:
        with p1.exclusive(), p1.compiler_idle():
            p1.verify_build_evidence(root, drivers)
            p1.assert_inputs(guests, drivers)
            if ready_environment:
                preflight = p1.environment_preflight(args.cpu, args.controller_cpu, args.preflight_seconds)
                path = output / 'environment-preflight.json'
                p1.write_json(path, preflight)
                metadata['preflight_sha256'] = sha(path.read_bytes())
                if preflight['assessment']['status'] == 'ENV_BLOCKED':
                    metadata['status'] = 'ENV_BLOCKED'
                    return blocked_environment_report(output, preflight['assessment'])
            with controller_affinity(args.controller_cpu, args.cpu):
                for group in groups:
                    for case in cases:
                        capture(output / 'diagnostic' / group / case['id'], quick, guests,
                                drivers['diagnostic'][p1.GROUPS[group][0]], case, group, 0, args)
                for round_index in range(args.rounds):
                    for group in groups:
                        for case in cases:
                            print('A/A round', round_index + 1, group, case['id'], flush=True)
                            for index in range(args.pairs):
                                for arm in (['A', 'B'] if index % 2 == 0 else ['B', 'A']):
                                    capture(output / f'round-{round_index}' / group / case['id'] / str(index) / arm,
                                            quick, guests, drivers['B1'][p1.GROUPS[group][0]], case, group, index, args)
            p1.assert_inputs(guests, drivers)
        metadata['status'] = 'CAPTURED'
    except BaseException as error:
        metadata.update(status='FAILED', error=str(error))
        raise
    finally:
        metadata['host_after'] = p1.environment_snapshot(args.cpu)
        p1.write_json(output / 'run.json', metadata)
    return report(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('measure')
    run.add_argument('--directory', type=Path, required=True)
    run.add_argument('--output', type=Path, help='New output directory (default: Shanghai date under target/Txplane-perf-record/)')
    run.add_argument('--groups', default='S,D-S,D-H,H')
    run.add_argument('--cells', default='minimal')
    run.add_argument('--rounds', type=int, default=3)
    run.add_argument('--pairs', type=int, default=7)
    run.add_argument('--cpu', type=int, required=True)
    run.add_argument('--controller-cpu', type=int)
    run.add_argument('--require-ready-environment', action='store_true',
                     help='block before transactions unless frequency/Boost/physical-core prerequisites hold; validate observations on replay')
    run.add_argument('--preflight-seconds', type=float, default=3)
    run.add_argument('--cpu-warmup-ms', type=int, default=0,
                     help='external busy loop before each process; does not warm or skip Guest calls')
    run.add_argument('--timeout', type=int, default=180)
    run.add_argument('--probe-library', type=Path, help='diagnostic only; never A/A admission evidence')
    replay = sub.add_parser('report')
    replay.add_argument('directory', type=Path)
    args = parser.parse_args()
    if args.command == 'measure' and args.output is None:
        from performance.perf_record_paths import performance_output
        args.output = performance_output(p1.ROOT, 'mmu-aa')
    result = report(args.directory.resolve()) if args.command == 'report' else measure(args)
    # A zero exit status must never disguise an unmet native noise gate.
    return 0 if result['status'] in ('AA_READY', 'DIAGNOSTIC_ONLY') else 2


if __name__ == '__main__':
    sys.exit(main())
