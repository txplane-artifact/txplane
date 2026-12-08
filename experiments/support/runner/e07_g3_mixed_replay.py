"""Offline G3 mixed-v2 replay and CSV export; never runs or re-times a VM."""
import argparse
import csv
import json
from pathlib import Path
import statistics

from e05_comp import write
from e07_g3_matrix import PLACEMENTS, placement_order
from e07_g3_mixed import matrix, verify, request as expected_request
from e07_security import sha
from real_evidence import require


def read(path):
    return json.loads(Path(path).read_text())


def portable_inputs(value):
    """Rebase only artifact locations, not any semantic input or digest.

    Original request bytes remain sealed by their transcript hash. The current
    build's manifest and artifact bytes are checked separately, so moving an
    evidence tree never requires rewriting the historical request/transcript.
    """
    if isinstance(value, dict):
        artifact = set(value) == {'path', 'sha256'}
        security_manifest = (set(value) == {'path', 'sha256', 'security_abi'}
                             and type(value['security_abi']) is int and value['security_abi'] == 4)
        if artifact or security_manifest:
            return {**value, 'path': Path(value['path']).name}
        return {k: portable_inputs(v) for k, v in value.items()}
    if isinstance(value, list):
        return [portable_inputs(v) for v in value]
    return value


def replay(directory, output):
    directory, output = Path(directory).resolve(), Path(output).resolve()
    require(not output.exists(), 'replay output already exists')
    plan = read(directory / 'plan.json')
    revision=plan.get('sampling_revision',1)
    require(revision in (1,2) and plan['schema']==('txplane.e07.g3-mixed-plan.v3' if revision==2 else 'txplane.e07.g3-mixed-plan.v2'), 'wrong plan version')
    require(plan['profile'] in ('quick', 'paper'), 'unknown sampling profile')
    blocks, steady = (4, 10) if plan['profile'] == 'quick' else (12, 100 if revision==1 else 20)
    require((plan['blocks'], plan['steady']) == (blocks, steady), 'sampling bounds changed')
    catalog = {p['id']: p for p in matrix()}
    points = plan['points']
    require(points and len({p['id'] for p in points}) == len(points), 'duplicate/empty points')
    require(all(catalog.get(p['id']) == p for p in points), 'not the declared OFAT matrix')
    build = (directory / plan['build']).resolve()
    require(sha(build / 'resolved.json') == plan['build_sha256'], 'build manifest changed')
    for name, digest in read(build / 'resolved.json')['files'].items():
        require(sha(build / name) == digest, 'build artifact changed: ' + name)

    request_plans = set()
    raw_files = {}

    def check_cell(relative, roles, placement, point, block, steps):
        cell = directory / relative
        result = verify(cell)
        request = read(cell / 'request.json')
        request_plans.add(request['plan_sha256'])
        expected = expected_request(build, placement, point['S'], point['R'], point['N'], block, steps)
        # The current replay oracle may be stricter than the frozen generator;
        # all actual inputs/identities must still regenerate exactly.
        expected.pop('plan_sha256')
        actual = dict(request)
        actual.pop('plan_sha256')
        require(portable_inputs(actual) == portable_inputs(expected),
                'request no longer matches frozen point/seed/artifacts')
        require(request['vectors'][0]['probe'] == 'off', 'diagnostics in timing batch')
        rows = result['results']
        require([r['role'] for r in rows] == roles, 'sample window changed')
        require(all(r['allowed'] == (r['role'] != 'negative') for r in rows),
                'unexpected rejection counted as throughput / negative unexpectedly allowed')
        require(read(cell / 'verification.json') == result, 'recorded verification changed')
        raw_files[str(relative / 'raw.jsonl')] = result['raw_sha256']
        return rows

    for placement in PLACEMENTS:
        check_cell(Path('gates') / placement, ['negative', 'recovery'], placement,
                   dict(S=1024, R=1, N=4), 0, [('negative', 3), ('recovery', None)])
    records = []
    roles = ['cold', 'warmup', 'warmup'] + ['steady'] * steady
    for block in range(blocks):
        for point in points:
            for placement in placement_order(block):
                relative = Path(f'block-{block:02}') / point['id'] / placement
                rows = check_cell(relative, roles, placement, point, block, [(r, None) for r in roles])
                warm = rows[3:]
                records.append(dict(
                    point=point['id'], placement=placement, block=block,
                    directory=str(relative),
                    service_ns=statistics.median(r['service_ns'] for r in warm),
                    cpu_ns=statistics.median(r['cpu_ns'] for r in warm),
                    gas=statistics.median(r['gas'] for r in warm),
                    cold_ns=rows[0]['service_ns']))
    require(read(directory / 'progress.json') == records, 'block statistics changed')
    require(len(request_plans) == 1, 'generator changed within timing batch')

    scenarios = []
    for point in points:
        entry = dict(point)
        for placement in PLACEMENTS:
            samples = [r for r in records if r['point'] == point['id'] and r['placement'] == placement]
            ns = statistics.median(r['service_ns'] for r in samples)
            entry[placement] = dict(
                warm_ms=ns / 1e6, tps=1e9 / ns,
                gas=statistics.median(r['gas'] for r in samples),
                cold_ms=statistics.median(r['cold_ns'] for r in samples) / 1e6)
        scenarios.append(entry)
    summary = read(directory / 'summary.json')
    require(summary['status'] == 'PASS' and summary['scenarios'] == scenarios, 'summary changed')
    count = len(records) * (3 + steady) + 8
    require(summary['transaction_count'] == count, 'transaction denominator changed')
    output.mkdir(parents=True)
    with (output / 'matrix.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['point', 'axes', 'S_bytes', 'R_rounds', 'N_calls', 'placement',
                         'warm_ms', 'serial_tps', 'gas', 'cold_ms'])
        for point in scenarios:
            for placement in PLACEMENTS:
                row = point[placement]
                writer.writerow([point['id'], '/'.join(point['axes']), point['S'], point['R'],
                                 point['N'], placement, row['warm_ms'], row['tps'], row['gas'], row['cold_ms']])
    report = dict(status='PASS', scope='raw/state/rollback/aggregation replay; no VM rerun',
                  points=len(points), cells=len(records), timed_successful_transactions=count - 8,
                  gate_successes=4, gate_expected_rejections=4, transaction_count=count,
                  formal_timing_eligible=False, raw_files=raw_files,
                  plan_sha256=sha(directory / 'plan.json'), generator_sha256=request_plans.pop(),
                  replay_sha256=sha(Path(__file__)), oracle_sha256=sha(Path(__file__).with_name('e07_g3_mixed.py')),
                  matrix_sha256=sha(output / 'matrix.csv'))
    write(output / 'verification.json', report)
    return {k: v for k, v in report.items() if k != 'raw_files'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(replay(args.directory, args.output), indent=2))
