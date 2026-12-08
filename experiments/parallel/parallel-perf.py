#!/usr/bin/env python3
"""ENG-002 frozen-input real transaction performance driver.

All raw inputs/results are retained. No failed attempt is retried or dropped.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))
from performance_host import exclusive, topology, snapshot, check_snapshot
from storage import sha


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_manifest():
    paths = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=ROOT).split(b'\0')
    files = {}
    for raw in sorted(set(paths)):
        if not raw:
            continue
        path = ROOT / os.fsdecode(raw)
        if path.is_file():
            files[os.fsdecode(raw)] = sha(path)
    return {'head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            'files': files, 'sha256': hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()}


def build(out, diagnostic=False):
    out.mkdir(parents=True, exist_ok=True)
    before = source_manifest()
    features = 'software-mmu,host-mmu' + (',workload-measurement' if diagnostic else '')
    target = ROOT / 'target' / ('eng002-diagnostic' if diagnostic else 'eng002-timing')
    command = ['cargo', 'build', '--offline', '--locked', '--release', '--target-dir', str(target),
               '-p', 'txplane-chain', '--features', features, '--bin', 'txplane-parallel-bench']
    with (out / 'build.log').open('w') as log:
        subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    after = source_manifest()
    if before != after:
        raise ValueError('sources changed while building; preserve build.log and start a fresh run')
    binary = target / 'release/txplane-parallel-bench'
    manifest = {'source': before, 'binary_sha256': sha(binary), 'features': features, 'command': command,
                'rustc': subprocess.check_output(['rustc', '-Vv'], cwd=ROOT, text=True),
                'diagnostic': diagnostic, 'built_unix_ns': time.time_ns()}
    save(out / 'build-manifest.json', manifest)
    return binary, manifest


def run_command(binary, args, out, name):
    command = [str(binary)] + [str(x) for x in args]
    env = os.environ | {'TXPLANE_VM_QUIET': '1', 'TXPLANE_REPORT_MEMORY_BACKEND': '1'}
    started = time.monotonic_ns()
    with (out / f'{name}.log').open('w') as log:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    save(out / f'{name}-command.json', {'command': command, 'returncode': result.returncode, 'wall_ns': time.monotonic_ns()-started})
    if result.returncode:
        raise ValueError(f'{name} failed; inspect {out / (name + ".log")}')


def physical_cpus():
    selected = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        t = topology(cpu)
        if any(t[k] is None for k in ('cpu_core_id', 'cpu_package_id', 'thread_siblings')) or not t['numa_nodes']:
            raise ValueError(f'CPU {cpu} topology incomplete')
        selected.setdefault((t['cpu_package_id'], t['cpu_core_id']), (cpu, t))
    # A single NUMA node per comparison; other cores remain explicitly recorded.
    node = next(iter(selected.values()))[1]['numa_nodes']
    return [(cpu, t) for cpu, t in selected.values() if t['numa_nodes'] == node], list(selected.values())


def generate(binary, args, out, rate=None, hot=None):
    path = out / 'input.json'
    if path.exists():
        raise ValueError(f'input already exists: {path}; choose a new output directory')
    run_command(binary, ['generate', '--input', path, '--output', out/'generate.json', '--kernel', args.kernel, *(['--bpa', args.bpa] if args.bpa else []),
                         '--count', args.count, '--seed', args.seed, '--conflict-rate', args.conflict_rate if rate is None else rate,
                         '--hot-objects', args.hot_objects if hot is None else hot, '--version-mode', args.version_mode,
                         '--workload', args.workload, '--shared-gas', str(args.shared_gas).lower(),
                         '--object-bytes', args.object_bytes], out, 'generate')
    frozen = json.loads(path.read_text())
    save(out / 'input-manifest.json', frozen['manifest'])
    return path


def csv_rows(path, rows):
    if not rows:
        return
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, list(rows[0]))
        writer.writeheader()
        writer.writerows({k: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v
                          for k, v in row.items()} for row in rows)


def measure(binary, manifest, args, input_path, out, workers, mode, thermal):
    out.mkdir(parents=True, exist_ok=False)
    candidates, all_cores = physical_cpus()
    needed = workers + int(mode == 'parallel')
    if needed > len(candidates):
        save(out / 'skipped.json', {'status': 'SKIPPED', 'reason': 'insufficient distinct physical cores on one NUMA node including coordinator', 'required': needed, 'available': candidates})
        return None
    cpus = [c[0] for c in candidates[:workers]]
    control = candidates[workers][0] if mode == 'parallel' else None
    before = {str(c): snapshot(c) for c in cpus + ([] if control is None else [control])}
    options = ['run', '--input', input_path, '--output', out / 'result.json', '--mode', mode,
               '--memory-backend', args.memory_backend, '--workers', workers, '--window-size', args.window_size,
               '--ledger-shards', args.ledger_shards, '--thermal-state', thermal, '--cpus', ','.join(map(str, cpus))]
    if control is not None:
        options += ['--control-cpu', control]
    run_command(binary, options, out, 'run')
    backend_evidence = subprocess.check_output([sys.executable, str(ROOT/'vm/scripts/check-memory-backend-evidence.py'), '--backend', args.memory_backend, str(out/'run.log')], text=True)
    save(out/'backend.json', json.loads(backend_evidence))
    after = {c: snapshot(int(c)) for c in before}
    for cpu in before:
        check_snapshot(before[cpu], after[cpu])
    save(out / 'host.json', {'before': before, 'after': after, 'physical_cores': all_cores, 'selected': cpus,
                             'coordinator': control, 'background_candidate_threads': 0,
                             'limitation': 'cooperative lease; other processes and SMT siblings are observed, not isolated'})
    result = json.loads((out / 'result.json').read_text())
    if result['manifest']['diagnostic_build'] != args.diagnostic:
        raise ValueError('timing/diagnostic build mismatch')
    result['manifest']['build_sha256'] = manifest['binary_sha256']
    save(out / 'manifest.json', result['manifest'] | {'build_manifest': str(args.output/'build-manifest.json'), 'input': str(input_path), 'host': 'host.json'})
    save(out / 'summary.json', {'manifest': result['manifest'], 'summary': result['summary']})
    csv_rows(out / 'transactions.csv', [t | r | {'workload': result['manifest']['config']['workload'], 'service_ms': (t['terminal_ns']-t['entered_ns'])/1e6}
                                       for t, r in zip(result['timings'], result['outcomes'], strict=True)])
    save(out / 'schedule.json', result['timings'])
    if args.diagnostic:
        csv_rows(out / 'scheduler.csv', sorted(result['timings'], key=lambda t: t['terminal_ns']))
    save(out / 'state-comparison.json', {k: result['summary'][k] for k in ('status', 'receipt_match', 'effects_checked', 'effects_match', 'state_match')} |
         {'reference_input_sha256': result['manifest']['input_sha256'], 'actual_state': 'state.json'})
    state_bytes = (json.dumps(result['state'], sort_keys=True, separators=(',', ':')) + '\n').encode()
    state_hash = hashlib.sha256(state_bytes).hexdigest()
    state_file = args.output / 'states' / (state_hash + '.json')
    state_file.parent.mkdir(exist_ok=True)
    if state_file.exists():
        if sha(state_file) != state_hash: raise ValueError('state evidence hash collision or corruption')
    else:
        state_file.write_bytes(state_bytes)
    (out / 'state.json').symlink_to(os.path.relpath(state_file, out))
    result['state'] = {'artifact': 'state.json', 'sha256': state_hash}
    save(out / 'result.json', result)

    row = {'path': str(out), 'mode': mode, 'workers': workers, 'thermal': thermal,
           'backend': args.memory_backend, 'conflict_rate': result['manifest']['config']['conflict_rate'],
           'hot_objects': result['manifest']['config']['hot_objects'],
           'input_sha256': result['manifest']['input_sha256'], 'build_sha256': manifest['binary_sha256'],
           **{f'pair_conflict_{category}': rate for category, rate in result['manifest']['conflicts']['rates'].items()},
           **{f'phase_{phase}_ns': elapsed for phase, elapsed in result['summary']['aggregate_phase_service_ns'].items()},
           **result['summary']}
    csv_rows(out / 'summary.csv', [row])
    return row


def plot(root):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    summaries = sorted(root.glob('**/summary.json'))
    records = [json.loads(p.read_text()) for p in summaries]
    figures = []
    if not records:
        raise ValueError('no validated summary files')
    def write(fig, name):
        for suffix in ('png', 'svg'):
            path = root / f'{name}.{suffix}'
            fig.savefig(path, bbox_inches='tight', dpi=150)
            figures.append(path)
        plt.close(fig)
    fig, (ax, speed) = plt.subplots(1, 2, figsize=(13, 5))
    groups = {}
    serial = {}
    actual_rates = {}
    for r in records:
        m, s = r['manifest'], r['summary']
        actual_rates[m['config']['conflict_rate'], m['config']['hot_objects']] = m['conflicts']['rates']['any']
        if m['mode'] == 'serial' and m['thermal_state'] == 'warm':
            serial.setdefault((m['config']['conflict_rate'], m['config']['hot_objects']), []).append(s['success_tps'])
        if m['mode'] == 'parallel' and m['thermal_state'] == 'warm':
            groups.setdefault((m['config']['conflict_rate'], m['config']['hot_objects'], m['workers']), []).append(s['success_tps'])
    for rate, hot in sorted({k[:2] for k in groups}):
        xs = sorted(k[2] for k in groups if k[:2] == (rate, hot))
        ax.plot(xs, [statistics.median(groups[rate, hot, w]) for w in xs], marker='o', label=f'p={rate}, H={hot}')
        if (rate, hot) in serial:
            baseline = statistics.median(serial[rate, hot])
            speed.plot(xs, [statistics.median(groups[rate, hot, w])/baseline for w in xs], marker='o', label=f'p={rate}, H={hot}')
    ax.set(xlabel='Physical worker cores', ylabel='Successful transactions/s')
    speed.axhline(1, color='grey', linestyle='--')
    speed.set(xlabel='Physical worker cores', ylabel='Speedup over retained serial runner')
    fig.suptitle('In-memory chain execution and commit; excludes consensus, network and fsync')
    if groups: ax.legend(fontsize=7)
    write(fig, 'core-scaling')
    fig, axes = plt.subplots(1, 2, figsize=(14, 5), layout='constrained')
    medians = [statistics.median(values) for values in groups.values()]
    color_limits = {'vmin': min(medians), 'vmax': max(medians)} if medians else {}
    im = None
    rates = sorted({k[0] for k in groups})
    workers = sorted({k[2] for k in groups})
    for ax, hot in zip(axes, (1, 4)):
        if rates and workers:
            values = [[statistics.median(groups.get((p, hot, w), [float('nan')])) for w in workers] for p in rates]
            im = ax.imshow(values, aspect='auto', origin='lower', **color_limits)
            ax.set_xticks(range(len(workers)), workers); ax.set_yticks(range(len(rates)), [f'{actual_rates.get((p, hot), float("nan")):.4f} (p={p})' for p in rates])
        ax.set(title=f'H={hot}', xlabel='Physical workers')
    fig.supylabel('Actual pair conflict rate (target hotspot share p)')
    if im is not None:
        fig.colorbar(im, ax=axes, label='Successful transactions/s')
    write(fig, 'conflict-heatmap')
    fig, axes = plt.subplots(1, 3, figsize=(17, 5))
    latency = {}
    for r in records:
        m = r['manifest']; key = (m['mode'], m['workers'], m['thermal_state'])
        if m['config']['conflict_rate'] == 0 and m['config']['hot_objects'] == 1:
            latency.setdefault(key, []).append(r['summary'])
    keys = sorted(latency)
    for ax, percentile in zip(axes, ('p50', 'p95', 'p99')):
        if keys:
            ax.boxplot([[s[f'latency_{percentile}_ns']/1e6 for s in latency[k]] for k in keys], tick_labels=['/'.join(map(str, k)) for k in keys])
        ax.tick_params(axis='x', labelrotation=70); ax.set_ylabel(f'Sample {percentile} arrival-to-terminal latency (ms)')
    fig.suptitle('Cold / warm, p=0 H=1; per-run quantiles from individual transactions')
    write(fig, 'cold-warm-latency')
    candidates = sorted(root.glob('**/result.json'))
    def timeline_priority(path):
        m = json.loads((path.parent/'manifest.json').read_text())
        return (m['mode'] != 'parallel', -m['workers'], m['thermal_state'] != 'warm', m['config']['conflict_rate'])
    selected = min(candidates, key=timeline_priority)
    result = json.loads(selected.read_text())
    fig, ax = plt.subplots(figsize=(12, 5))
    for t in result['timings'][:100]:
        if t['vm_start_ns'] is not None:
            ax.broken_barh([(t['vm_start_ns']/1e6, (t['vm_end_ns']-t['vm_start_ns'])/1e6)], (t['worker']-.35, .3), facecolors='tab:blue')
        ax.broken_barh([(t['commit_start_ns']/1e6, (t['commit_end_ns']-t['commit_start_ns'])/1e6)], (t['commit_worker'], .3), facecolors='tab:orange')
    ax.set(xlabel='Time from batch admission (ms)', ylabel='Worker', title=f'Real transactions: VM (blue), commit (orange); {selected.parent.name}')
    write(fig, 'execution-commit-timeline')
    save(root/'plot-manifest.json', {'renderer_sha256': sha(__file__),
         'summaries': {str(p.relative_to(root)): sha(p) for p in summaries},
         'figures': {p.name: sha(p) for p in figures},
         'timeline_source': str(selected.relative_to(root)),
         'heatmap_scale': color_limits, 'rendered_unix_ns': time.time_ns()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['generate', 'run', 'verify', 'matrix', 'plot'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--kernel', type=Path, default=ROOT/'kernel/kernel.elf')
    parser.add_argument('--bpa', type=Path)
    parser.add_argument('--mode', choices=['serial', 'parallel'], default='serial')
    parser.add_argument('--memory-backend', choices=['software-mmu', 'host-mmu'], default='software-mmu')
    parser.add_argument('--count', type=int, default=2000)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--conflict-rate', type=float, default=0)
    parser.add_argument('--hot-objects', type=int, default=1)
    parser.add_argument('--version-mode', choices=['ordered-version', 'shared-version'], default='ordered-version')
    parser.add_argument('--shared-gas', action='store_true')
    parser.add_argument('--workload', default='object-update')
    parser.add_argument('--object-bytes', type=int, default=4096)
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--window-size', type=int, default=64)
    parser.add_argument('--ledger-shards', type=int, default=64)
    parser.add_argument('--thermal-state', choices=['cold', 'warm'], default='cold')
    parser.add_argument('--diagnostic', action='store_true')
    parser.add_argument('--repeats', type=int, default=5)
    args = parser.parse_args()
    args.output = args.output.resolve()
    if args.command == 'plot':
        plot(args.output); return
    with exclusive():
        binary, manifest = build(args.output, args.diagnostic)
        if args.command == 'generate':
            generate(binary, args, args.output)
        elif args.command == 'verify':
            if args.input is None: raise ValueError('--input is required')
            run_command(binary, ['verify', '--input', args.input.resolve(), '--output', args.output/'verification.json', '--memory-backend', args.memory_backend, '--workers', max(2,args.workers), '--thermal-state', args.thermal_state], args.output, 'verify')
        elif args.command == 'run':
            if args.input is None: raise ValueError('--input is required')
            measure(binary, manifest, args, args.input.resolve(), args.output/'run', args.workers if args.mode=='parallel' else 1, args.mode, args.thermal_state)
        else:
            rows = []
            for hot in (1, 4):
                for rate in (0, .25, .5, .75, 1):
                    case = args.output / f'p{rate}-h{hot}'; case.mkdir()
                    frozen = generate(binary, args, case, rate, hot)
                    for thermal in ('cold', 'warm'):
                        for mode, workers in [('serial',1)] + [('parallel',w) for w in (1,2,4,8)]:
                            for repeat in range(args.repeats):
                                row = measure(binary, manifest, args, frozen, case/f'{mode}-{workers}-{thermal}-{repeat}', workers, mode, thermal)
                                if row: rows.append(row)
                                csv_rows(args.output/'matrix.csv', rows)
            plot(args.output)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'ENG-002 FAILED: {error}', file=sys.stderr)
        sys.exit(1)
