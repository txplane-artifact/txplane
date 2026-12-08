#!/usr/bin/env python3
"""Check resident process workers against serial execution on one authoritative ledger.

Uses real source-built RV32 guest inputs. This is correctness evidence, not a
throughput benchmark. Every command, result and failed attempt is retained.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CASES = {
    'object-update': {'--conflict-rate': '0'},
    'single-hotspot': {'--workload': 'object-update', '--conflict-rate': '1'},
    'shared-version': {'--workload': 'object-update', '--conflict-rate': '1',
                       '--version-mode': 'shared-version'},
    'shared-gas': {'--workload': 'object-update', '--shared-gas': 'true'},
    'create': {},
    'create-failure': {},
    'create-mixed': {},
    'ipc-forward': {},
    'callback-failure': {},
    'transfer': {},
    'transfer-failure': {},
    'foundation-bind': {},
    'foundation-delete': {},
}


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def invoke(binary, arguments, directory, label):
    command = [str(binary), *map(str, arguments)]
    with (directory / (label + '.log')).open('w') as log:
        process = subprocess.run(command, cwd=ROOT, env=os.environ | {
            'TXPLANE_VM_QUIET': '1', 'TXPLANE_REPORT_MEMORY_BACKEND': '1'},
            stdout=log, stderr=subprocess.STDOUT)
    save(directory / (label + '-command.json'), {
        'command': command, 'returncode': process.returncode})
    require(process.returncode == 0, f'{directory.name}/{label} failed; see retained log')


def observed_backend_pids(path, backend):
    pids = set()
    for line in path.read_text().splitlines():
        if not line.startswith('TXPLANE_MEMORY_BACKEND '):
            continue
        fields = dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
        require((fields.get('requested'), fields.get('actual'), fields.get('ready'))
                == (backend, backend, '1'), f'{path}: backend mismatch')
        require(fields.get('pid', '').isdigit() and int(fields['pid']) > 0,
                f'{path}: backend evidence lacks a valid process ID')
        pids.add(int(fields['pid']))
    return pids


def check_run(path, case, workers, count, backend_pids, *, reaped=None):
    result = json.loads(path.read_text())
    summary, manifest = result['summary'], result['manifest']
    require(summary['status'] == 'PASS', f'{path}: semantic verification failed')
    require(summary['effects_checked'] and summary['effects_match']
            and summary['receipt_match'] and summary['state_match'],
            f'{path}: missing full receipt/effect/state equivalence')
    require(summary['transactions'] == count, f'{path}: missing transactions')
    require(manifest['worker_model'] == 'processes', f'{path}: wrong worker model')
    pids = manifest['worker_pids']
    require(len(pids) == workers and len(set(pids)) == workers,
            f'{path}: workers do not have distinct processes')
    require(all(isinstance(pid, int) and pid > 0 and pid != manifest['coordinator_pid']
                for pid in pids), f'{path}: worker reused coordinator address space')
    # A detached replay must not query the replay host's unrelated /proc PIDs.
    # Its observer records absence immediately after the actual native run.
    require(all(not Path(f'/proc/{pid}').exists() for pid in pids) if reaped is None else
            all(reaped.get(str(pid)) is True for pid in pids),
            f'{path}: worker process was not reaped after the run')
    timings = result['timings']
    require(len(timings) == count and all(0 <= t['worker'] < workers for t in timings),
            f'{path}: invalid worker attribution')
    active_workers = {t['worker'] for t in timings if t['vm_start_ns'] is not None}
    required_pids = (set(pids) if manifest['warmup_transactions_per_worker'] > 0
                     else {pids[worker] for worker in active_workers})
    require(required_pids <= backend_pids,
            f'{path}: executed worker lacks verified backend evidence: '
            f'{sorted(required_pids - backend_pids)}')
    if case in ('single-hotspot', 'shared-gas'):
        require(summary['max_active_workers'] == 1,
                f'{path}: a shared write resource escaped serialization')
    outcomes = result['outcomes']
    if case in ('object-update', 'single-hotspot', 'shared-gas', 'create', 'ipc-forward'):
        require(summary['committed'] == count, f'{path}: intended success was rejected')
    if case == 'shared-version':
        require(summary['committed'] == 1 and summary['rejected'] == count - 1,
                f'{path}: stale object versions were not preserved')
    if case in ('create', 'create-mixed', 'foundation-bind'):
        created = [object_id for row in outcomes for object_id in row['created_objects']]
        require(created and len(created) == len(set(created)),
                f'{path}: CREATE did not produce globally unique IDs')
    if case == 'create-mixed':
        require(summary['committed'] > 0 and summary['rejected'] > 0,
                f'{path}: mixed CREATE did not exercise both success and failure')
    if case in ('create-failure', 'callback-failure', 'transfer-failure'):
        require(all(row['status'] == 'rejected' and row['fee_amount'] is not None
                    and not row['created_objects'] and not row['changed_objects']
                    and not row['deleted_objects'] for row in outcomes),
                f'{path}: failed execution did not roll back and settle fees')
    if case == 'transfer':
        require(any(len(row['changed_objects']) == 3 and row['status'] == 'committed'
                    for row in outcomes), f'{path}: no real three-object transfer')
    if case == 'foundation-delete':
        require(any(row['deleted_objects'] for row in outcomes),
                f'{path}: no persistent object was deleted')
    return {'workers': workers, 'worker_pids': pids,
            'backend_verified_worker_pids': sorted(set(pids) & backend_pids),
            'workers_without_vm_execution': sorted(set(pids) - required_pids),
            'committed': summary['committed'], 'rejected': summary['rejected'],
            'result': str(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path,
                        help='dual-backend correctness binary')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--kernel', type=Path, default=ROOT / 'kernel/kernel.elf')
    parser.add_argument('--count', type=int, default=12)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--soak-rounds', type=int, default=6)
    parser.add_argument('--case', action='append', choices=CASES,
                        help='explicit subset; omitted means the complete suite')
    args = parser.parse_args()
    require(args.count >= 6 and args.workers >= 2 and args.soak_rounds >= 6,
            'requires count >= 6, workers >= 2, soak-rounds >= 6')
    args.binary, args.output = args.binary.resolve(), args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    cases = args.case or list(CASES)
    results = []
    evidence = {
        'status': 'RUNNING', 'scope': 'real RV32 process/serial semantic equivalence',
        'worker_model': 'processes', 'cases': cases, 'complete_suite': cases == list(CASES),
        'binary': str(args.binary),
        'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'results': results,
    }
    save(args.output / 'summary.json', evidence)
    try:
        for case in cases:
            directory = args.output / case
            directory.mkdir()
            settings = {'--workload': case, '--count': str(args.count),
                        '--conflict-rate': '0.5', '--kernel': str(args.kernel.resolve())}
            settings.update(CASES[case])
            generate = ['generate', '--input', directory / 'input.json',
                        '--output', directory / 'generate.json']
            for key, value in settings.items():
                generate.extend([key, value])
            invoke(args.binary, generate, directory, 'generate')
            for backend in ('software-mmu', 'host-mmu'):
                for thermal in ('cold', 'warm'):
                    rounds = args.soak_rounds if case == 'object-update' and thermal == 'warm' else 1
                    label = f'{backend}-{thermal}'
                    output = directory / f'{label}.json'
                    invoke(args.binary, [
                        'verify', '--input', directory / 'input.json', '--output', output,
                        '--workers', args.workers, '--memory-backend', backend,
                        '--worker-model', 'processes', '--thermal-state', thermal,
                        '--rounds', rounds,
                    ], directory, label)
                    backend_evidence = json.loads(subprocess.check_output([
                        sys.executable, str(ROOT / 'vm/scripts/check-memory-backend-evidence.py'),
                        '--backend', backend, str(directory / f'{label}.log'),
                    ], text=True))
                    save(directory / f'{label}-backend.json', backend_evidence)
                    backend_pids = observed_backend_pids(directory / f'{label}.log', backend)
                    observations = []
                    for round_number in range(rounds):
                        for workers in (1, args.workers):
                            observations.append(check_run(
                                Path(f'{output}.round-{round_number}.parallel-{workers}.json'),
                                case, workers, args.count, backend_pids,
                            ))
                    results.append({'case': case, 'backend': backend, 'thermal_state': thermal,
                                    'status': 'PASS', 'rounds': rounds, 'runs': observations})
                    save(args.output / 'summary.json', evidence)
                    print(case, backend, thermal, 'PASS', flush=True)
        evidence['status'] = 'PASS'
    except BaseException as error:
        evidence.update(status='FAIL', error=str(error))
        raise
    finally:
        save(args.output / 'summary.json', evidence)


if __name__ == '__main__':
    main()
