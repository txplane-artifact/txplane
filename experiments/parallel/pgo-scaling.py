#!/usr/bin/env python3
"""Compare frozen PGO binaries and worker models within one physical-core budget."""
import argparse
import csv
import gzip
import hashlib
import json
import os
import signal
from pathlib import Path
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from performance_host import exclusive, topology, snapshot, check_snapshot


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def verify_worker_model(manifest, expected, explicit):
    # Legacy thread-only binaries lack both fields and reject --worker-model.
    # New binaries may default to auto, so never infer their actual model.
    if ('worker_model' not in manifest and 'worker_model_requested' not in manifest
            and not explicit and expected == 'threads'):
        return
    actual = manifest.get('worker_model')
    if actual != expected:
        raise ValueError(
            f'worker model mismatch: expected {expected}, result reports {actual!r}; '
            'pass --worker-model threads or --worker-model processes explicitly to '
            'pgo-scaling.py for binaries supporting worker selection '
            '(omitting it only supports legacy thread-only results)')


def verify_worker_backend_pids(log, pids):
    observed = set()
    for line in Path(log).read_text().splitlines():
        if line.startswith('TXPLANE_MEMORY_BACKEND '):
            fields = dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
            if fields.get('pid', '').isdigit():
                observed.add(int(fields['pid']))
    missing = set(pids) - observed
    if missing:
        raise ValueError(f'worker processes have no actual-backend evidence: {sorted(missing)}')
    return sorted(set(pids))


def run_command(command, log, timeout):
    # The process group contains only this benchmark and its own worker children.
    # On interruption/timeout, stop that group so no orphan can pollute later samples.
    with subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                          start_new_session=True,
                          env=os.environ | {'TXPLANE_VM_QUIET': '1',
                                            'TXPLANE_REPORT_MEMORY_BACKEND': '1'}) as process:
        try:
            return process.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise


def summarize(samples, builds, cores):
    summary = []
    for build in builds:
        one = statistics.median(s['tps'] for s in samples
                                if s['variant'] == build['variant'] and s['cores'] == 1)
        previous = None
        for n in sorted(cores):
            values = [s['tps'] for s in samples if s['variant'] == build['variant'] and s['cores'] == n]
            median = statistics.median(values)
            row = {'backend': build['backend'], 'variant': build['variant'],
                   'build_variant': build['build_variant'], 'worker_model': build['worker_model'],
                   'cores': n, 'rounds': len(values), 'median_tps': median,
                   'min_tps': min(values), 'max_tps': max(values),
                   'speedup': median / one, 'efficiency_pct': median / one / n * 100,
                   'change_from_1core_pct': (median / one - 1) * 100,
                   'previous_cores': previous['cores'] if previous else None,
                   'change_from_previous_pct': (median / previous['median_tps'] - 1) * 100
                   if previous else None}
            summary.append(row)
            previous = row
    return summary


def compare_models(summary):
    paired = {}
    for row in summary:
        paired.setdefault((row['build_variant'], row['backend'], row['cores']), {})[row['worker_model']] = row
    return [{'build_variant': build, 'backend': backend, 'cores': cores,
             'threads_tps': rows['threads']['median_tps'],
             'processes_tps': rows['processes']['median_tps'],
             'processes_vs_threads_pct':
                 (rows['processes']['median_tps'] / rows['threads']['median_tps'] - 1) * 100}
            for (build, backend, cores), rows in sorted(paired.items())
            if 'threads' in rows and 'processes' in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', action='append', required=True, type=Path)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--cores', default='1,4,8,12,16,20,32')
    parser.add_argument('--rounds', type=int, default=7)
    parser.add_argument('--worker-model', action='append', choices=('threads', 'processes'),
                        help='repeat to compare both models; omit only for legacy thread-only binaries '
                             '(reported actual model is still checked)')
    parser.add_argument('--timeout', type=float, default=600, help='maximum seconds per sample')
    args = parser.parse_args()
    cores = [int(n) for n in args.cores.split(',')]
    assert args.rounds > 0 and min(cores) > 0 and 1 in cores
    assert len(set(cores)) == len(cores) and args.timeout > 0
    models = args.worker_model or ['threads']
    assert len(set(models)) == len(models)
    physical = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        t = topology(cpu)
        assert t['cpu_package_id'] is not None and t['cpu_core_id'] is not None
        physical.setdefault((t['cpu_package_id'], t['cpu_core_id']), (cpu, t))
    selected = list(physical.values())
    selected = [entry for entry in selected if entry[1]['numa_nodes'] == selected[0][1]['numa_nodes']]
    assert len(selected) >= max(cores)
    builds = []
    for folder in args.build:
        folder = folder.resolve()
        m = json.loads((folder / 'manifest.json').read_text())
        assert m['status'] == 'PASS' and m['vm_pgo']['enabled']
        binary = folder / 'bin/txplane-parallel-bench'
        assert sha(binary) == m['binaries']['txplane-parallel-bench']['sha256']
        for model in models:
            builds.append({'backend': m['memory_backend'],
                           'variant': folder.name + '-' + model if args.worker_model else folder.name,
                           'build_variant': folder.name, 'worker_model': model, 'binary': str(binary),
                           'sha256': sha(binary), 'manifest': str(folder / 'manifest.json'),
                           'manifest_sha256': sha(folder / 'manifest.json')})
    assert len({b['variant'] for b in builds}) == len(builds)
    frozen = json.loads(args.input.read_text())
    assert frozen['manifest']['config']['conflict_rate'] == 0
    expected_count = len(frozen['ordered_transactions'])
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    input_path = args.input.resolve()
    protocol = {'cores': cores, 'rounds': args.rounds, 'builds': builds, 'worker_models': models,
                'input': str(input_path), 'input_sha256': sha(input_path),
                'physical_cpus': selected, 'script_sha256': sha(__file__),
                'budget': 'N physical cores total for coordinator, parent threads and child execution processes',
                'thermal_state': 'warm', 'window': 64, 'ledger_shards': 64,
                'limitation': 'cooperative lock; shared host, dynamic frequency'}
    save(out / 'protocol.json', protocol)
    samples = []
    try:
        with exclusive():
            for r in range(args.rounds):
                order = cores[r % len(cores):] + cores[:r % len(cores)]
                for n in order:
                    for b in builds[::1 if r % 2 == 0 else -1]:
                        folder = out / f"{b['variant']}-{n:02}-r{r+1:02}"
                        folder.mkdir()
                        cpus = [entry[0] for entry in selected[:n]]
                        before = {str(c): snapshot(c) for c in cpus}
                        assert sha(input_path) == protocol['input_sha256']
                        assert sha(b['binary']) == b['sha256']
                        command = ['taskset', '-c', ','.join(map(str, cpus)), b['binary'], 'run',
                                   '--input', str(input_path), '--output', str(folder / 'result.json'),
                                   '--mode', 'parallel', '--workers', str(n), '--memory-backend', b['backend'],
                                   '--cpus', ','.join(map(str, cpus)),
                                   '--thermal-state', 'warm', '--window-size', '64', '--ledger-shards', '64']
                        if args.worker_model:
                            command += ['--worker-model', b['worker_model']]
                        started = time.monotonic_ns()
                        with (folder / 'run.log').open('w') as log:
                            returncode = run_command(command, log, args.timeout)
                        save(folder / 'command.json', {'command': command, 'returncode': returncode,
                                                      'wall_ns': time.monotonic_ns()-started})
                        after = {str(c): snapshot(c) for c in cpus}
                        save(folder / 'host.json', {'before': before, 'after': after})
                        assert returncode == 0, folder
                        for c, t in selected[:n]:
                            check_snapshot(t, before[str(c)])
                            check_snapshot(t, after[str(c)])
                        evidence = subprocess.check_output([sys.executable, str(ROOT / 'vm/scripts/check-memory-backend-evidence.py'),
                            '--backend', b['backend'], str(folder / 'run.log')], text=True)
                        evidence = json.loads(evidence)
                        result = json.loads((folder / 'result.json').read_text())
                        s, m = result['summary'], result['manifest']
                        assert s['status'] == 'PASS' and s['rejected'] == 0
                        assert s['committed'] == expected_count
                        assert s['receipt_match'] and s['state_match'] and not m['diagnostic_build']
                        assert all(rate == 0 for rate in m['conflicts']['rates'].values())
                        verify_worker_model(m, b['worker_model'], bool(args.worker_model))
                        if b['worker_model'] == 'processes':
                            pids = m['worker_pids']
                            assert len(pids) == n and len(set(pids)) == n, 'one distinct process per worker required'
                            assert all(isinstance(pid, int) and pid > 0 for pid in pids)
                            assert m['coordinator_pid'] not in pids, 'execution ran in coordinator'
                            evidence['execution_worker_pids'] = verify_worker_backend_pids(folder / 'run.log', pids)
                        save(folder / 'backend.json', evidence)
                        save(folder / 'summary.json', {'manifest': m, 'summary': s})
                        with gzip.open(folder / 'result.json.gz', 'wb') as stream:
                            stream.write((folder / 'result.json').read_bytes())
                        (folder / 'result.json').unlink()
                        samples.append({'backend': b['backend'], 'variant': b['variant'],
                            'build_variant': b['build_variant'], 'worker_model': b['worker_model'],
                            'cores': n, 'round': r+1,
                            'tps': s['success_tps'], 'elapsed_ns': s['elapsed_ns'],
                            'committed': s['committed'], 'path': folder.name})
                        save(out / 'samples.json', samples)
                        print(b['variant'], n, r+1, round(s['success_tps'], 2), flush=True)
        summary = summarize(samples, builds, cores)
        save(out / 'summary.json', summary)
        with (out / 'summary.csv').open('w') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(summary[0]))
            writer.writeheader()
            writer.writerows(summary)
        save(out / 'model-comparison.json', compare_models(summary))
        save(out / 'status.json', {'status': 'PASS', 'samples': len(samples)})
    except BaseException as error:
        save(out / 'status.json', {'status': 'FAILED', 'error': str(error), 'samples': len(samples)})
        raise


if __name__ == '__main__':
    main()
