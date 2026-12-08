#!/usr/bin/env python3
"""Real RV32 ENG-002 differential acceptance (requires source-built guest BPAs).

Run after building the timing binary and the five BPAs listed in README.md.
This is correctness/diagnostic evidence, never a performance measurement.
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
    'object-update': [],
    'single-hotspot': ['--workload', 'object-update', '--conflict-rate', '1'],
    'shared-version': ['--workload', 'object-update', '--version-mode', 'shared-version'],
    'shared-gas': ['--workload', 'object-update', '--shared-gas', 'true'],
    'scan-read': ['--conflict-rate', '1'],
    'rw-no-write': [],
    'create-mixed': [],
    'foundation': [],
    'foundation-bind': [],
    'foundation-delete': [],
    'foundation-callback': [],
    'ipc-forward': [],
    'callback-failure': [],
    'transfer': [],
    'transfer-failure': [],
    'fib10': [],
}


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def invoke(binary, arguments, directory, label):
    command = [str(binary), *map(str, arguments)]
    with (directory / (label + '.log')).open('w') as log:
        process = subprocess.run(command, cwd=ROOT, env=os.environ | {
            'TXPLANE_VM_QUIET': '1', 'TXPLANE_REPORT_MEMORY_BACKEND': '1'},
            stdout=log, stderr=subprocess.STDOUT)
    save(directory/(label+'-command.json'), {'command': command, 'returncode': process.returncode})
    if process.returncode:
        raise ValueError(f'{directory.name}/{label} failed; all diagnostics retained')


def overlap(timings):
    executing = [t for t in timings if t['vm_start_ns'] is not None]
    return any(a['worker'] != b['worker'] and a['vm_start_ns'] < b['vm_end_ns']
               and b['vm_start_ns'] < a['vm_end_ns']
               for index, a in enumerate(executing) for b in executing[index+1:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT/'target/eng002-timing/release/txplane-parallel-bench')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--count', type=int, default=12)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--soak-rounds', type=int, default=12)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    if args.count < 6 or args.workers < 2 or args.soak_rounds < 6:
        raise ValueError('acceptance requires >=6 transactions, >=2 workers, >=6 soak rounds')
    results = []
    evidence = {'status': 'RUNNING', 'scope': 'real RV32 correctness, not performance',
                'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(), 'results': results}
    try:
        for case, overrides in CASES.items():
            directory = args.output/case
            directory.mkdir()
            settings = {'--workload': case, '--count': str(args.count), '--conflict-rate': '0.5'}
            settings.update(dict(zip(overrides[::2], overrides[1::2])))
            generate = ['generate', '--input', directory/'input.json', '--output', directory/'generate.json']
            for k, v in settings.items(): generate += [k, v]
            invoke(args.binary, generate, directory, 'generate')
            for backend in ('software-mmu', 'host-mmu'):
                for temperature in ('cold', 'warm'):
                    label = f'{backend}-{temperature}'
                    rounds = args.soak_rounds if case == 'object-update' and temperature == 'warm' else 1
                    invoke(args.binary, ['verify', '--input', directory/'input.json', '--output', directory/(label+'.json'),
                                        '--workers', args.workers, '--memory-backend', backend, '--thermal-state', temperature,
                                        '--rounds', rounds], directory, label)
                    observed = json.loads(subprocess.check_output([sys.executable,
                        str(ROOT/'vm/scripts/check-memory-backend-evidence.py'), '--backend', backend,
                        str(directory/(label+'.log'))], text=True))
                    save(directory/(label+'-backend.json'), observed)
                    result = json.loads((directory/f'{label}.json.round-0.parallel-{args.workers}.json').read_text())
                    if result['summary']['status'] != 'PASS' or not result['summary']['effects_checked']:
                        raise ValueError('missing per-transaction effects comparison')
                    # Differential equality alone cannot prove lifecycle coverage:
                    # an incorrectly authorized input could reject on every path.
                    if case == 'transfer' and not any(len(r['changed_objects']) == 3 and r['status'] == 'committed' for r in result['outcomes']):
                        raise ValueError('three-object transfer never committed')
                    if case == 'foundation-delete' and not any(r['deleted_objects'] for r in result['outcomes']):
                        raise ValueError('bound lifecycle never deleted an object')
                    if case in ('transfer-failure', 'callback-failure') and not all(r['status'] == 'rejected' and r['fee_amount'] is not None for r in result['outcomes']):
                        raise ValueError('business rollback never reached charged execution')
                    if case == 'foundation-bind' and not any(r['created_objects'] for r in result['outcomes']):
                        raise ValueError('empty binding slot never received a created object')
                    if case == 'single-hotspot' and result['summary']['max_active_workers'] != 1:
                        raise ValueError('single write hotspot escaped serialization')
                    if case in ('object-update', 'scan-read') and not overlap(result['timings']):
                        raise ValueError('independent/shared-read real VM intervals did not overlap')
                    results.append({'case': case, 'backend': backend, 'temperature': temperature, 'status': 'PASS',
                                    'rounds': rounds, 'real_vm_overlap': overlap(result['timings'])})
                    save(args.output/'summary.json', evidence)
                    print(case, backend, temperature, 'PASS', flush=True)
        evidence['status'] = 'PASS'
    except Exception as error:
        evidence.update(status='FAIL', error=str(error))
        raise
    finally:
        save(args.output/'summary.json', evidence)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'ENG-002 acceptance failed: {error}', file=sys.stderr)
        sys.exit(1)
