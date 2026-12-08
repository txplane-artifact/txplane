#!/usr/bin/env python3
"""Attribute executed Guest instructions from Kernel startup through return and compare Fib-10 throughput on fixed S/H hosts. Record timings separately with uninstrumented binaries.
Prepare request-template.json, host/builds.json, diagnostic/builds.json and, for each arm, kernel.elf, symbols.elf, source-record.json and kernel-build.json (command, successful exit and source/Kernel/symbol hashes).
Build hosts with build --directory DIR --arm before --groups S,H --cargo-target CACHE. Add --diagnostic for the separate diagnostic binary and --source-record for its frozen source. Supply --builds, --request, --kernel or --symbols to override frozen paths.
Run from the repository root:
    python3 -B scripts/performance/guest_kernel_work.py diagnose --directory DIR --arm before --cpu 7
    python3 -B scripts/performance/guest_kernel_work.py diagnose --directory DIR --arm after --cpu 7
    python3 -B scripts/performance/guest_kernel_work.py compare --directory DIR --run quick-01 --cpu 7 --pairs 3
Regenerate with report --directory DIR --arm before or --run quick-01. Use new directories to preserve samples. Each backend alternates AB/BA, S before H. Each process runs eight calls and TPS uses the interval for calls 4–8. Both arms use the same Fib and host binary per backend. Kernel changes may alter instructions and gas. Verify matching same-arm results and actual fees. Save each arm's source, artifacts and build evidence separately. This comparison covers only the fixed-host Fib workload.
"""
import argparse
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from datetime import datetime
import fcntl
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from diagnostics import host_mmu_p as p
from e06_diagnostics import guest_cost, guest_lifecycle
from execution_protocol import configuration, select_loop
from performance_host import coordination_root, snapshot, topology
from txplane_build_cache.context import resolve_context
from workload_protocol import comparable, validate_sequence

GROUPS = {'S': 'software-mmu', 'H': 'host-mmu'}
ARMS = ('before', 'after')
STAGE_LABELS = {'startup': 'Startup and transaction input', 'profile': 'Profile validation and selection',
                'directory': 'Directory and entry metadata initialization', 'enter': 'Domain entry preparation',
                'user': 'User contract execution', 'service': 'Kernel services during contract execution',
                'return': 'Final successful effects and return'}


def digest(path):
    return p.sha(Path(path).read_bytes())


def path_name(value):
    if not value or Path(value).name != value or value in ('.', '..'):
        raise argparse.ArgumentTypeError('Expected a single directory name')
    return value


def pair_count(value):
    result = int(value)
    if not 1 <= result <= 31:
        raise argparse.ArgumentTypeError('Pair count must be between 1 and 31')
    return result


def record_file(path):
    path = Path(path).resolve()
    return {'path': str(path), 'sha256': digest(path)}


def checked_file(record):
    path = Path(record['path'])
    p.require(digest(path) == record['sha256'], 'Frozen file changed: ' + str(path))
    return path


def validate_source_manifest(location):
    """Use the contents of the frozen files to identify the source."""
    source = p.read(location)
    inventory = source['source_files']
    p.require(isinstance(inventory, dict) and 'Cargo.lock' in inventory
              and source['source_sha256'] == p.sha(p.encoded(inventory)), 'Source manifest digest mismatch')
    folder = Path(source['path']).resolve()
    for name, expected in inventory.items():
        path = folder / name
        p.require(not Path(name).is_absolute() and '..' not in Path(name).parts
                  and path.resolve().is_relative_to(folder) and digest(path) == expected,
                  'Frozen source changed: ' + name)
    return {'manifest': record_file(location), 'record': source}


def source_record(root, arm):
    return validate_source_manifest(root / arm / 'source-record.json')


def kernel_build_record(root, arm, source, kernel, symbols=None):
    """Bind the actual ELF and its symbols to the frozen source."""
    location = root / arm / 'kernel-build.json'
    build = p.read(location)
    symbols = symbols or root / arm / 'symbols.elf'
    p.require(type(build.get('exit_code')) is int and build['exit_code'] == 0,
              'Kernel build failed')
    p.require(isinstance(build.get('command'), (str, list)) and bool(build['command']),
              'Missing Kernel build command')
    p.require(build.get('source_sha256') == source['source_sha256'], 'Kernel build source mismatch')
    p.require(build.get('kernel_sha256') == digest(kernel), 'Kernel ELF differs from build evidence')
    p.require(build.get('symbols_sha256') == digest(symbols), 'Kernel symbols differ from build evidence')
    return {'manifest': record_file(location), 'record': build}


def verify_captured_kernel_build(root, arm, source, kernel, symbols=None, captured=None):
    checked_file(source['manifest'])
    p.require(p.read(source['manifest']['path']) == source['record'], 'Captured source manifest differs from the original record')
    validate_source_manifest(Path(source['manifest']['path']))
    checked_file(kernel)
    if symbols is not None:
        checked_file(symbols)
    actual = kernel_build_record(root, arm, source['record'], Path(kernel['path']),
                                 Path(symbols['path']) if symbols else None)
    if captured is not None:
        checked_file(captured['manifest'])
        p.require(actual == captured, 'Kernel build record changed after capture')
    return actual


def verify_driver(driver, group, diagnostic):
    p.require(driver['diagnostic'] is diagnostic and driver['profile'] == 'release', 'Diagnostic executable identity mismatch')
    p.require(digest(driver['path']) == driver['driver_sha256'], 'Executable contents changed')
    p.build_check_features(driver['features'], group, diagnostic)
    if not diagnostic:
        p.bb1_verify_product_driver(driver, group)
    else:
        folder = Path(driver['path']).parent
        p.require(p.read(folder / 'build.json') == driver, 'Diagnostic executable manifest changed')
        p.require(digest(folder / 'cargo.jsonl') == driver['cargo_messages_sha256'], 'Diagnostic Cargo evidence changed')
        actual = {}
        for line in (folder / 'cargo.jsonl').read_text().splitlines():
            item = json.loads(line)
            if item.get('reason') == 'compiler-artifact' and item['target']['name'] in driver['features']:
                actual[item['target']['name']] = item['features']
                p.require(item['profile']['opt_level'] == '3' and not item['profile']['test'], 'Expected a release build')
        p.require(actual == driver['features'], 'Actual diagnostic features differ')


@contextmanager
def activity_lease():
    """Open existing shared locks read-only in the same order as the production build and timing paths."""
    shared = Path(resolve_context(ROOT)['cache_root']) / 'locks/activity.lock'
    legacy = coordination_root(ROOT) / 'target/opt004-performance.lock'
    with ExitStack() as stack:
        for path, mode in ((shared, 'rb'), (legacy, 'a')):
            p.require(path.is_file() and not path.is_symlink(), 'Coordination lock missing or symlinked: ' + str(path))
            stream = stack.enter_context(path.open(mode))
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('Another build or measurement is active. Run serially') from None
        with p.compiler_idle(wait=True):
            yield


def prepare_request(template, group, kernel, *, diagnostic=False, symbols=None):
    request = deepcopy(template)
    p.require(request['cell_id'] == 'fib-10' and len(request['steps']) == 8,
              'Expected a Fib-10 request with eight calls')
    p.require(digest(request['bpa']) == request['bpa_sha256'], 'Fib artifact changed')
    request.update(kernel=str(kernel.resolve()), kernel_sha256=digest(kernel), diagnostic=diagnostic)
    config = configuration(request['execution']['configuration']['caller'], diagnostic,
                           instrumented=diagnostic, memory_backend=GROUPS[group])
    select_loop(config, 'host-bounded-segment' if group == 'H' else 'reference-with-step-quiet')
    if diagnostic:
        p.require(symbols is not None, 'Diagnostics require an unstripped symbol ELF from the same build')
        config['e06_diagnostics'] = {'host_path': 'sha256-v1',
                                  'kernel_symbols': record_file(symbols)}
    request['execution']['configuration'] = config
    return request


def capture(folder, request, driver, group, cpu, timeout):
    folder.mkdir(parents=True)
    p.write_json(folder / 'request.json', request)
    command = {'argv': ['taskset', '--cpu-list', str(cpu), driver['path'], '--workload-sequence',
                       str(folder / 'request.json'), str(folder / 'sequence.json')],
               'driver_sha256': driver['driver_sha256'], 'diagnostic': driver['diagnostic'],
               'environment_override': {'TXPLANE_MEMORY_BACKEND': GROUPS[group]},
               'started_at': datetime.now().astimezone().isoformat(), 'host_before': snapshot(cpu)}
    p.write_json(folder / 'command.json', command)
    with (folder / 'stdout.log').open('w') as out, (folder / 'stderr.log').open('w') as err:
        result = subprocess.run(command['argv'], cwd=ROOT,
                                env=p.execution_environment() | command['environment_override'],
                                stdout=out, stderr=err, timeout=timeout)
    command.update(returncode=result.returncode, host_after=snapshot(cpu))
    p.write_json(folder / 'command.json', command)
    p.require(result.returncode == 0, 'Execution failed. See ' + str(folder / 'stderr.log'))
    value = p.read(folder / 'sequence.json')
    validate_sequence(value, request, driver['driver_sha256'])
    p.require(value['configuration']['engine']['memory_backend'] == GROUPS[group], 'Actual backend differs')
    if not driver['diagnostic']:
        p.check_unobserved_sequence(value)
    p.write_json(folder / 'evidence.json', {name: record_file(folder / name)
                 for name in ('request.json', 'sequence.json', 'command.json', 'stdout.log', 'stderr.log')})
    return value


def read_capture(folder, driver):
    for record in p.read(folder / 'evidence.json').values():
        checked_file(record)
    request, value = p.read(folder / 'request.json'), p.read(folder / 'sequence.json')
    p.require(p.read(folder / 'command.json')['returncode'] == 0, 'A failed sample cannot be summarized as a success')
    validate_sequence(value, request, driver['driver_sha256'])
    return request, value


def diagnostic_summary(value):
    transactions = [tx for tx in value['transactions'] if tx['role'] != 'deploy']
    p.require(len(transactions) == 8, 'Diagnostic transaction count mismatch')
    guests = [guest_cost(tx) for tx in transactions]
    lifecycles, lifecycle_errors = [], []
    for tx in transactions:
        try:
            lifecycles.append(guest_lifecycle(tx))
        except ValueError as error:
            raw = tx['receipt']['workload_observation']['guest_cost'].get('lifecycle', {})
            lifecycle_errors.append({'transaction_id': tx['receipt']['transaction_id'],
                                     'error': str(error), 'producer_error': raw.get('error'),
                                     'missing_anchors': raw.get('missing_anchors')})
    regions = {}
    stages = {name: {'steps': 0, 'entries': 0, 'loads': 0, 'stores': 0} for name in STAGE_LABELS}
    if not lifecycle_errors:
        for life in lifecycles:
            for phase in life['phases']:
                for counter in ('steps', 'entries', 'loads', 'stores'):
                    stages[phase['stage']][counter] += phase[counter]
    for guest in guests:
        for region in guest['regions']:
            key = (region['start'], region['end'], region['symbol'])
            total = regions.setdefault(key, {**region, 'steps': 0, 'entries': 0, 'steps_by_stage': {}})
            total['steps'] += region['steps']
            total['entries'] += region.get('entries', 0)
            for stage, steps in region.get('steps_by_stage', {}).items():
                total['steps_by_stage'][stage] = total['steps_by_stage'].get(stage, 0) + steps
    return {'schema': 'txplane.guest-kernel-work.report.v1', 'transactions': len(guests),
            'kernel_steps': sum(g['kernel_steps'] for g in guests),
            'unclassified_steps': sum(g['unclassified_steps'] for g in guests),
            'user_steps': None if lifecycle_errors else sum(l['user_steps'] for l in lifecycles),
            'stages': None if lifecycle_errors else stages,
            'lifecycle_status': 'UNAVAILABLE' if lifecycle_errors else 'RECORDED',
            'lifecycle_errors': lifecycle_errors,
            'regions': sorted(regions.values(), key=lambda r: r['steps'], reverse=True),
            'transactions_detail': guests, 'lifecycles': lifecycles,
            'scope': 'exclusive instruction bodies; root lifecycle intervals include callees; not wall time',
            'limits': ['Stage entries count transitions between stages. Function entries are counted separately.',
                       'Final return starts at stage_root_success. Earlier terminating KCALL dispatch is attributed to service.',
                       'Instruction counts cannot be added to or converted into uninstrumented TPS.']}


def render_diagnostic(report, metadata):
    n = report['transactions']
    lines = ['# Guest Kernel attribution from startup to return', '',
             f"Generated: {datetime.now().astimezone().isoformat()}; arm {metadata['arm']}; "
             f"backend {metadata['group']}; CPU {metadata['cpu']}; {n} Fib-10 transactions.",
             f"Source commit: `{metadata['source']['record'].get('commit', 'not recorded; see frozen source manifest')}`; "
             f"Kernel SHA-256: `{metadata['kernel']['sha256']}`.",
             f"Source SHA-256: `{metadata['source']['record']['source_sha256']}`.",
             'Stage counts use executed PC boundaries and include callees. Function counts are exclusive. The two tables overlap.', '',
             '| Stage | Instructions/tx | Entries/tx | LOAD/tx | STORE/tx | Share of Guest instructions |', '|---|---:|---:|---:|---:|---:|']
    if report['lifecycle_status'] == 'RECORDED':
        total = report['kernel_steps'] + report['user_steps']
        for name, row in report['stages'].items():
            lines.append(f"| {name} / {STAGE_LABELS[name]} | {row['steps']/n:,.1f} | "
                         f"{row['entries']/n:.2f} | {row['loads']/n:,.1f} | {row['stores']/n:,.1f} | {100*row['steps']/total:.2f}% |")
    else:
        lines += ['', '**Stage attribution unavailable: missing boundaries or inconsistent counts. The full sample is required.**',
                  '', '```json', json.dumps(report['lifecycle_errors'], ensure_ascii=False, indent=2), '```']
    user = 'N/A' if report['user_steps'] is None else f"{report['user_steps']/n:,.1f}"
    lines += ['', f"Kernel: {report['kernel_steps']/n:,.1f} instructions/tx; USER: {user}; "
              f"unclassified Kernel: {report['unclassified_steps']/n:,.1f}.", '',
              '| Function by exclusive instructions | Instructions/tx | Entry hits/tx | Class | Stage distribution/tx |', '|---|---:|---:|---|---|']
    for row in report['regions'][:60]:
        phases = ('N/A' if report['lifecycle_status'] != 'RECORDED' else
                  '; '.join(f'{key}={steps/n:,.1f}' for key, steps in row.get('steps_by_stage', {}).items() if steps))
        lines.append(f"| `{row['symbol']}` | {row['steps']/n:,.1f} | {row['entries']/n:.2f} | {row['family']} | {phases} |")
    lines += ['', *report['limits'], 'Function entry hits count executions at the symbol start. Inlining and jumps affect this proxy for call count.',
              '', 'Original request.json, sequence.json, command.json and evidence digests are retained.']
    return '\n'.join(lines) + '\n'


def diagnose(args):
    root = args.directory.resolve()
    builds = p.read(args.builds or root / 'diagnostic/builds.json')
    driver = builds.get(args.backend, builds.get(args.backend + '-diagnostic'))
    p.require(driver is not None, 'Diagnostic manifest lacks the specified backend')
    verify_driver(driver, args.backend, True)
    source = source_record(root, args.arm)
    kernel, symbols = args.kernel or root / args.arm / 'kernel.elf', args.symbols or root / args.arm / 'symbols.elf'
    kernel_build = kernel_build_record(root, args.arm, source['record'], kernel, symbols)
    request = prepare_request(p.read(args.request or root / 'request-template.json'), args.backend,
                              kernel, diagnostic=True, symbols=symbols)
    folder = root / args.arm / ('diagnostic-' + args.backend)
    p.require(not folder.exists(), 'Diagnostic output already exists. Choose a new experiment directory')
    metadata = {'arm': args.arm, 'group': args.backend, 'cpu': args.cpu, 'source': source,
                'driver': driver, 'kernel': record_file(kernel), 'symbols': record_file(symbols),
                'kernel_build': kernel_build,
                'created_at': datetime.now().astimezone().isoformat(), 'tool': record_file(__file__)}
    with activity_lease():
        value = capture(folder, request, driver, args.backend, args.cpu, args.timeout)
        business_and_work(value)
        p.write_json(folder / 'parameters.json', metadata)
        source_record(root, args.arm)
        verify_captured_kernel_build(root, args.arm, source, metadata['kernel'], metadata['symbols'], kernel_build)
    result = diagnostic_summary(value)
    p.write_json(folder / 'functions.json', result)
    (folder / 'summary.md').write_text(render_diagnostic(result, metadata))
    print(folder / 'summary.md', flush=True)


def business_and_work(value):
    """Verify workload results and fees independently. Guest instructions and gas may fall while the same work is performed."""
    projection = deepcopy(comparable(value))
    projection.pop('activation')
    rows = value['transactions'][1:]
    p.require(len(rows) == 8 and value['objects_before'] == value['objects_after'] == [], 'Expected zero-object Fib with eight calls')
    work = []
    for row, projected in zip(rows, projection['transactions']):
        receipt = row['receipt']
        expected = b'Fibonacci 10 is 55\n'.hex()
        p.require(receipt['status'] == receipt['raw_status'] == 'Committed' and receipt['failure'] is None,
                  'Fib execution failed')
        p.require(receipt['returned_hex'] == '' and receipt['events_hex'] == [expected]
                  and len(receipt['events']) == 1 and receipt['events'][0]['payload_hex'] == expected,
                  'Fib result differs')
        p.require(all(receipt[k] == [] for k in ('changed_objects', 'created_objects', 'deleted_objects'))
                  and receipt['cross_domain_calls'] == 0, 'Fib object or call effects differ')
        p.require(row['fee_settlement'] == {'fee_amount': receipt['gas_consumed'],
                  'gas_object_id': value['gas_before']['id'], 'gas_used': receipt['gas_consumed']}, 'Fee settlement mismatch')
        work.append({k: projected['receipt'].pop(k) for k in ('native_instructions', 'gas_consumed')})
    before, after = value['gas_before'], value['gas_after']
    p.require({k:v for k,v in before.items() if k not in ('balance', 'version')}
              == {k:v for k,v in after.items() if k not in ('balance', 'version')}, 'Gas object identity changed')
    p.require(after['balance'] == before['balance'] - sum(r['gas_consumed'] for r in work)
              and after['version'] == before['version'] + 8, 'Gas object balance or version mismatch')
    return projection, work


def schedule(pairs):
    return [(group, pair + 1, arm) for group in GROUPS for pair in range(pairs)
            for arm in (ARMS if pair % 2 == 0 else ARMS[::-1])]


def compare_rows(rows, group, pairs):
    selected = {arm: sorted((r for r in rows if r['group'] == group and r['arm'] == arm),
                           key=lambda r: r['pair']) for arm in ARMS}
    p.require(all([r['pair'] for r in selected[a]] == list(range(1, pairs + 1)) for a in ARMS), 'Missing or duplicate samples')
    p.require(all(math.isfinite(r['warm_tps']) and r['warm_tps'] > 0 for rs in selected.values() for r in rs), 'Invalid TPS')
    before, after = (statistics.median(r['warm_tps'] for r in selected[arm]) for arm in ARMS)
    changes = [(b['warm_tps'] / a['warm_tps'] - 1) * 100 for a,b in zip(selected['before'], selected['after'])]
    return {'group': group, 'before_tps': before, 'after_tps': after,
            'tps_change_percent': (after / before - 1) * 100,
            'paired_tps_changes_percent': changes, 'positive_pairs': sum(v > 0 for v in changes),
            'pairs': pairs, 'before_instructions': selected['before'][0]['warm_instructions'],
            'after_instructions': selected['after'][0]['warm_instructions'],
            'before_gas': selected['before'][0]['warm_gas'], 'after_gas': selected['after'][0]['warm_gas']}


def compare(args):
    root = args.directory.resolve()
    p.require(args.run is not None, 'compare requires --run')
    output = root / args.run
    p.require(not output.exists(), 'Run directory exists. Choose a new --run')
    builds = p.read(args.builds or root / 'host/builds.json')
    p.require(set(builds) == set(GROUPS), 'Release builds must contain exactly S and H')
    for group, driver in builds.items():
        verify_driver(driver, group, False)
    sources = {arm: source_record(root, arm) for arm in ARMS}
    kernels = {arm: record_file(root / arm / 'kernel.elf') for arm in ARMS}
    kernel_builds = {arm: kernel_build_record(root, arm, sources[arm]['record'], Path(kernels[arm]['path']))
                    for arm in ARMS}
    p.require(kernels['before']['sha256'] != kernels['after']['sha256'], 'Before and after Kernels are identical')
    template = p.read(args.request or root / 'request-template.json')
    metadata = {'schema': 'txplane.guest-kernel-work.compare.v1', 'pairs': args.pairs, 'cpu': args.cpu,
                'created_at': datetime.now().astimezone().isoformat(), 'builds': builds, 'sources': sources,
                'kernels': kernels, 'bpa': record_file(template['bpa']), 'tool': record_file(__file__),
                'kernel_builds': kernel_builds,
                'topology': topology(args.cpu), 'status': 'RUNNING'}
    rows = []
    with activity_lease():
        output.mkdir()
        p.write_json(output / 'parameters.json', metadata)
        quick = p.build_survey_module()
        business_hash = None
        same_arm = {}
        try:
            for group, pair, arm in schedule(args.pairs):
                request = prepare_request(template, group, checked_file(kernels[arm]))
                request['repetition'] = pair - 1
                folder = output / 'raw' / group / str(pair) / arm
                value = capture(folder, request, builds[group], group, args.cpu, args.timeout)
                business, work = business_and_work(value)
                semantic = p.sha(p.encoded(business))
                p.require(business_hash is None or business_hash == semantic, 'Workload results differ across arms or backends')
                business_hash = semantic
                identity = {'work': work, 'comparable': comparable(value)}
                p.require(arm not in same_arm or same_arm[arm] == identity, 'Same-version repetitions or S/H backends differ in counts or semantics')
                same_arm[arm] = identity
                row = {'group': group, 'pair': pair, 'arm': arm, 'sample': str(folder),
                       'process_instance_id': value['process_instance_id'], 'business_sha256': semantic,
                       **quick.sequence_statistics(value)}
                rows.append(row)
                p.write_json(output / 'timings.json', rows)
                print(f"{group}/{pair}/{arm}: {row['warm_tps']:.4f} TPS", flush=True)
                if pair == args.pairs and arm == schedule(args.pairs)[2*args.pairs-1][2]:
                    result = compare_rows(rows, group, args.pairs)
                    print('RESULT', json.dumps(result, ensure_ascii=False), flush=True)
            p.require(len({r['process_instance_id'] for r in rows}) == len(rows), 'Measurement process reused')
            for arm in ARMS:
                verify_captured_kernel_build(root, arm, sources[arm], kernels[arm],
                                              captured=kernel_builds[arm])
            for group, driver in builds.items():
                verify_driver(driver, group, False)
            metadata['status'] = 'COMPLETED'
        except Exception as error:
            metadata.update(status='FAILED', error=str(error))
            raise
        finally:
            p.write_json(output / 'parameters.json', metadata)
    compare_report(output)


def compare_report(output):
    metadata = p.read(output / 'parameters.json')
    p.require(metadata['status'] == 'COMPLETED', 'Comparison incomplete. Partial samples cannot be aggregated')
    for arm in ARMS:
        verify_captured_kernel_build(output.parent, arm, metadata['sources'][arm], metadata['kernels'][arm],
                                      captured=metadata.get('kernel_builds', {}).get(arm))
    saved = p.read(output / 'timings.json')
    p.require([(r['group'], r['pair'], r['arm']) for r in saved] == schedule(metadata['pairs']), 'Sample order or count differs')
    quick = p.build_survey_module()
    rows, business_hash, same_arm = [], None, {}
    for item in saved:
        group, arm = item['group'], item['arm']
        driver = metadata['builds'][group]
        verify_driver(driver, group, False)
        folder = output / 'raw' / group / str(item['pair']) / arm
        request, value = read_capture(folder, driver)
        p.require(request['kernel_sha256'] == metadata['kernels'][arm]['sha256']
                  and request['bpa_sha256'] == metadata['bpa']['sha256'], 'Artifact identity differs')
        p.check_unobserved_sequence(value)
        business, work = business_and_work(value)
        semantic = p.sha(p.encoded(business))
        p.require(business_hash is None or business_hash == semantic, 'Workload result differs')
        business_hash = semantic
        identity = {'work': work, 'comparable': comparable(value)}
        p.require(arm not in same_arm or same_arm[arm] == identity, 'Same-version counts or semantics differ')
        same_arm[arm] = identity
        recomputed = {**item, **quick.sequence_statistics(value)}
        p.require(recomputed == item and item['process_instance_id'] == value['process_instance_id'], 'TPS recomputed from raw evidence differs')
        rows.append(recomputed)
    p.require(len({r['process_instance_id'] for r in rows}) == len(rows), 'Repeated measurement process')
    results = [compare_rows(rows, group, metadata['pairs']) for group in GROUPS]
    p.write_json(output / 'comparison.json', {'status': 'PASS', 'comparisons': results,
                 'same_host_per_backend': True, 'same_version_sh_agreement': True,
                 'full_functional_gate': 'NOT_RUN', 'performance_admission': 'NOT_RUN'})
    lines = ['# Uninstrumented Guest Kernel Fib-10 comparison', '',
             f"Run: {metadata['created_at']}; CPU {metadata['cpu']}; S then H, {metadata['pairs']} independent AB/BA process pairs per backend.",
             'Each process makes eight calls. TPS uses the full interval for calls 4–8 and is summarized by the median across rounds. Within each backend, only the Kernel changes.', '',
             '| Backend | Before TPS | After TPS | TPS change | Improved pairs | Guest instructions/tx (before → after) | Gas (before → after) |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for row in results:
        lines.append(f"| {row['group']} | {row['before_tps']:.4f} | {row['after_tps']:.4f} | "
                     f"{row['tps_change_percent']:+.2f}% | {row['positive_pairs']}/{row['pairs']} | "
                     f"{row['before_instructions']:.0f}→{row['after_instructions']:.0f} | "
                     f"{row['before_gas']:.0f}→{row['after_gas']:.0f} |")
    lines += ['', 'Workload results agree. Same-version S/H instructions, gas and comparable receipts agree. Fees were checked against actual gas.',
              'The comparison covers the Kernel on a fixed Host. Other Host changes, full T1–T10 acceptance and performance on other workloads need separate tests.',
              'raw/ contains requests, commands, receipts and content hashes. parameters.json records source, executable and Kernel identities.']
    lines += ['', '| Version | Commit | Frozen source SHA-256 | Kernel SHA-256 |', '|---|---|---|---|']
    for arm in ARMS:
        source = metadata['sources'][arm]['record']
        lines.append(f"| {arm} | `{source.get('commit', 'not recorded')}` | `{source['source_sha256']}` | "
                     f"`{metadata['kernels'][arm]['sha256']}` |")
    (output / 'summary.md').write_text('\n'.join(lines) + '\n')
    print(output / 'summary.md', flush=True)


def report(args):
    root = args.directory.resolve()
    if args.run:
        return compare_report(root / args.run)
    folder = root / args.arm / ('diagnostic-' + args.backend)
    metadata = p.read(folder / 'parameters.json')
    verify_captured_kernel_build(root, args.arm, metadata['source'], metadata['kernel'], metadata['symbols'],
                                  metadata.get('kernel_build'))
    _, value = read_capture(folder, metadata['driver'])
    result = diagnostic_summary(value)
    p.write_json(folder / 'functions.json', result)
    (folder / 'summary.md').write_text(render_diagnostic(result, metadata))
    print(folder / 'summary.md', flush=True)


def build(args):
    root = args.directory.resolve()
    source = validate_source_manifest(args.source_record or root / args.arm / 'source-record.json')
    groups = args.groups.split(',')
    p.require(groups and len(set(groups)) == len(groups) and set(groups) <= set(GROUPS), 'groups supports only S,H')
    folder = root / ('diagnostic' if args.diagnostic else 'host')
    folder.mkdir(parents=True, exist_ok=True)
    manifest = folder / 'builds.json'
    builds = p.read(manifest) if manifest.exists() else {}
    with activity_lease():
        for group in groups:
            if group in builds:
                p.require(builds[group]['source_sha256'] == source['record']['source_sha256'], 'Existing executable came from different source')
                verify_driver(builds[group], group, args.diagnostic)
                print('REUSED_VERIFIED', group, builds[group]['path'], flush=True)
                continue
            print('BUILD', group, 'diagnostic' if args.diagnostic else 'production', flush=True)
            driver = p.build_driver(folder, source['record'], group, args.diagnostic, cargo_target=args.cargo_target)
            validate_source_manifest(Path(source['manifest']['path']))
            builds[group] = driver
            p.write_json(manifest, builds)
            p.write_json(folder / 'source-record.json', source['record'])
    print(manifest, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('build', 'diagnose', 'compare', 'report'))
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--arm', choices=ARMS, default='before')
    parser.add_argument('--backend', choices=tuple(GROUPS), default='H')
    parser.add_argument('--cpu', type=int, default=7)
    parser.add_argument('--pairs', type=pair_count, default=3)
    parser.add_argument('--run', type=path_name)
    parser.add_argument('--builds', type=Path)
    parser.add_argument('--request', type=Path)
    parser.add_argument('--kernel', type=Path)
    parser.add_argument('--symbols', type=Path)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--groups', default='S,H')
    parser.add_argument('--diagnostic', action='store_true')
    parser.add_argument('--source-record', type=Path)
    parser.add_argument('--cargo-target', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command != 'report':
            p.require(args.cpu in os.sched_getaffinity(0) and args.timeout > 0, 'CPU unavailable or timeout must be positive')
        return {'build': build, 'diagnose': diagnose, 'compare': compare, 'report': report}[args.command](args) or 0
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f'guest-kernel-work: {error}\n')


if __name__ == '__main__':
    sys.exit(main())
