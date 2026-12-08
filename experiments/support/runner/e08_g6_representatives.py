"""R08 G6 representatives: real cache trace and same-cache rejection/recovery.

The transaction request accepts only successful calls. Malformed requests are
reported as pre-execution refusals; native tests separately exercise tampered
and unpublished material against the same Factory cache in every probe mode.
"""
import copy
import json
import shutil
from pathlib import Path

from e05_experiment import read, require, write
from e07_build import sha
from e07_r06_build import command, fixture
from e08_group_build import native
from e08_group_projection import sequence
from e08_group_run import relocate
from execution_protocol import execution_environment

MODES = ('bypass', 'reuse')
PROBES = ('off', 'count', 'trace')
TEST = ('vm::backends::txplane_rv32::interpreter::t10_readonly_artifact_cache_tests::'
        'g6_compiled_policy_alternation_clear_tamper_and_unpublished_material')


def features(mode, probe):
    require(mode in MODES and probe in PROBES, 'unregistered G6 representative')
    return ['software-mmu-only', 'e07-artifact-cache-' + mode] + (
        [] if probe == 'off' else ['e07-artifact-cache-' + probe])


def prepare(root, out):
    out.mkdir()
    fixture(out / 'fixture', 'contract-examples/txplane_perf_sensitive',
            ('bench', 'depth0', 'depth1', 'depth2', 'depth3'))
    for mode in MODES:
        for probe in PROBES:
            name = mode + '-' + probe
            native(root, out / 'drivers' / name, 'software-mmu', features(mode, probe))
            side = out / 'tests' / name
            side.mkdir(parents=True)
            command(side, 'build', ['cargo', 'test', '--offline', '--locked', '-p', 'txplane-chain',
                '--no-default-features', '--features', ','.join(features(mode, probe)),
                '--lib', '--no-run', '--message-format=json-render-diagnostics'], root=root,
                env=dict(CARGO_TARGET_DIR=str(root / 'experiments/results/compiler-cache/r08-cache-native')))
            artifacts = [json.loads(line) for line in (side / 'build.stdout').read_text().splitlines()
                         if line.startswith('{')]
            tests = [a for a in artifacts if a.get('reason') == 'compiler-artifact'
                     and a['target']['name'] == 'txplane_chain' and a['profile']['test']
                     and a.get('executable')]
            require(len(tests) == 1 and set(features(mode, probe)) <= set(tests[0]['features'])
                    and not any(f.startswith('host-mmu') for f in tests[0]['features']),
                    'G6 native test compiler selection differs')
            shutil.copy2(tests[0]['executable'], side / 'tests')
            write(side / 'producer.json', dict(sha256=sha(side / 'tests'), test=TEST,
                  requested=features(mode, probe), resolved=tests[0]['features']))


def request(build, mode):
    from e07_g6_closeout import request as minimal
    value = minimal(build / 'G6/fixture')
    value['steps'] = [dict(value['steps'][0], role='measure') for _ in range(8)]
    value['artifact_cache_experiment'] = dict(mode=mode, clear_before_steps=[4])
    value['sequence_id'] = value['execution']['logical_sequence_id'] = 'r08-g6-clear-rebuild'
    return value


def rejected(value, mode, name):
    result = copy.deepcopy(value)
    if name == 'wrong-mode':
        result['artifact_cache_experiment']['mode'] = 'reuse' if mode == 'bypass' else 'bypass'
    elif name == 'duplicate-clear':
        result['artifact_cache_experiment']['clear_before_steps'] = [1, 1]
    elif name == 'out-of-range-clear':
        result['artifact_cache_experiment']['clear_before_steps'] = [8]
    elif name == 'identity-shortcut':
        result['execution']['configuration']['static_validation'] = 'verified-arc-identity'
    else:
        raise ValueError('unregistered G6 rejection')
    return result


REFUSALS = ('wrong-mode', 'duplicate-clear', 'out-of-range-clear', 'identity-shortcut')


def execute(root, build, out, cpu):
    from process_budget import run
    out.mkdir()
    for mode in MODES:
        for probe in PROBES:
            side = out / (mode + '-' + probe)
            side.mkdir()
            req = request(build, mode)
            write(side / 'request.json', req)
            driver = build / 'G6/drivers' / (mode + '-' + probe) / 'driver'
            command(side, 'execute', ['taskset', '-c', str(cpu), driver, '--workload-sequence',
                    side / 'request.json', side / 'result.json'], root=root,
                    env=execution_environment(), inherit=False, timeout=180)
            tests = build / 'G6/tests' / (mode + '-' + probe) / 'tests'
            command(side, 'native', ['taskset', '-c', str(cpu), tests, TEST,
                    '--exact', '--nocapture', '--test-threads=1'], root=root,
                    env=execution_environment(), inherit=False, timeout=180)
            for name in REFUSALS:
                negative = side / 'refusals' / name
                negative.mkdir(parents=True)
                write(negative / 'request.json', rejected(req, mode, name))
                argv = list(map(str, ['taskset', '-c', cpu, driver, '--workload-sequence',
                                 negative / 'request.json', negative / 'result.json']))
                with (negative / 'stdout').open('x') as stdout, (negative / 'stderr').open('x') as stderr:
                    code, seconds, outcome = run(argv, cwd=root, env=execution_environment(),
                                                stdout=stdout, stderr=stderr, timeout=30)
                write(negative / 'attempt.json', dict(argv=argv, exit_code=code, outcome=outcome,
                      seconds=seconds, driver_sha256=sha(driver), request_sha256=sha(negative / 'request.json')))
    return verify(build, out, original_build=build)


def cache_oracle(raw, mode, probe):
    from e08_g6_trace import sequence as trace_sequence
    require(raw['terminal_status'] == 'completed' and raw['fallback_count'] == 0,
            'G6 representative terminated or fell back')
    require(raw['configuration']['engine']['memory_backend'] == 'software-mmu', 'G6 actual backend differs')
    experiment = raw['artifact_cache_experiment']
    rows, transactions = experiment['rows'], raw['transactions'][1:]
    require(experiment['mode'] == mode and experiment['probe'] == probe and
            len(rows) == len(transactions) == 8, 'G6 actual probe/mode/population differs')
    require(raw['transactions'][0]['receipt']['status'] == 'Committed' and
            raw['objects_before'] == raw['objects_after'] == [], 'G6 deployment or empty business state differs')
    counters = []
    for index, (row, tx) in enumerate(zip(rows, transactions)):
        a, b = row['before'], row['after']
        require(tx['role'] == 'measure' and tx['module'] == 'bench' and tx['function'] == 'minimal'
                and tx['entry_id'] == 0, 'G6 executed another operation')
        receipt = tx['receipt']
        require(receipt['status'] == 'Committed' and receipt['failure'] is None and
                not any(receipt[k] for k in ('returned_hex', 'events_hex', 'changed_objects',
                                            'created_objects', 'deleted_objects')), 'G6 minimal result differs')
        require(row['step'] == index and a['cleared'] == (index == 4) and not b['cleared']
                and not a['reuse_verified_identity'] and not b['reuse_verified_identity'],
                'G6 clear/identity policy differs')
        cold = mode == 'bypass' or index in (0, 4)
        require(a['entries'] == (0 if cold else 1) and b['entries'] == (0 if mode == 'bypass' else 1),
                'G6 residency does not follow clear/rebuild schedule')
        require(receipt['cache']['cache_hits'] == int(not cold) and
                receipt['cache']['cache_misses'] == int(cold), 'G6 cache result differs')
        if probe == 'off':
            require(a['counts'] is None and b['counts'] is None and 'trace' not in a and 'trace' not in b,
                    'G6 off contains observers')
        else:
            delta = {k: b['counts'][k] - a['counts'][k] for k in a['counts']}
            require(delta['lookups'] == 1 and delta['hits'] == int(not cold) and
                    delta['cold_constructions'] == int(cold), 'G6 cache counter schedule differs')
            counters.append(dict(before=a['counts'], after=b['counts']))
    trace = trace_sequence(raw, mode) if probe == 'trace' else None
    canonical = sequence(raw)
    total = 0
    for row in canonical[1:]:
        gas = row['receipt']['gas_consumed']
        require(0 < gas <= 5_000_000 and row['receipt']['fee'] ==
                dict(object_id=90, gas_used=gas, amount=gas) and row['fee_settlement'] ==
                dict(gas_object_id=90, gas_used=gas, fee_amount=gas), 'G6 canonical fee mismatch')
        total += gas
    before, after = raw['gas_before'], raw['gas_after']
    require(before['id'] == 90 and before['owner'] == 42 and
            after == dict(before, balance=before['balance']-total, version=before['version']+8),
            'G6 endpoint fee balance/version differs from canonical receipts')
    return counters if probe != 'off' else None, trace


def verify(build, out, *, original_build):
    from e08_g6_trace import snapshot
    results = []
    for mode in MODES:
        for probe in PROBES:
            side = out / (mode + '-' + probe)
            req = read(side / 'request.json')
            require(req == relocate(request(build, mode), build, original_build), 'G6 frozen request differs')
            raw = read(side / 'result.json')
            driver = build / 'G6/drivers' / (mode + '-' + probe) / 'driver'
            require(raw['driver_sha256'] == sha(driver) and raw['request_sha256'] == sha(side / 'request.json')
                    and all(raw[k + '_sha256'] == req[k + '_sha256'] for k in ('bpa', 'kernel')),
                    'G6 native/request/artifact identity differs')
            for name in ('execute', 'native'):
                attempt = read(side / (name + '.command.json'))
                require(attempt['exit_code'] == 0 and attempt['outcome'] == 'finished', 'G6 native attempt failed')
            tests = build / 'G6/tests' / (mode + '-' + probe)
            producer = read(tests / 'producer.json')
            require(sha(tests / 'tests') == producer['sha256'] and producer['test'] == TEST,
                    'G6 native test binary changed')
            log = (side / 'native.stdout').read_text()
            require(TEST in log and 'test result: ok. 1 passed; 0 failed;' in log,
                    'G6 tamper/unpublished/recovery native test did not execute')
            native_trace = None
            if probe == 'trace':
                marker = 'E08_G6_CACHE_TRACE '
                lines = [line.split(marker, 1)[1] for line in log.splitlines() if marker in line]
                require(len(lines) == 1, 'G6 native cache trace missing or duplicated')
                native_trace = snapshot(json.loads(lines[0]))
                require(any(e[0] == 'clear' for e in native_trace), 'G6 native clear not observed')
            counters, trace = cache_oracle(raw, mode, probe)
            for name in REFUSALS:
                negative = side / 'refusals' / name
                attempt = read(negative / 'attempt.json')
                require(read(negative / 'request.json') == rejected(req, mode, name) and
                        attempt['request_sha256'] == sha(negative / 'request.json') and
                        attempt['driver_sha256'] == sha(driver) and attempt['exit_code'] != 0 and
                        attempt['outcome'] == 'finished' and not (negative / 'result.json').exists() and
                        'invalid G6 mode, identity policy' in (negative / 'stderr').read_text(),
                        'G6 malformed request was not rejected before execution')
            canonical = sequence(raw)
            # These independently checked observations necessarily differ between
            # bypass and reuse. Keep every canonical business/Gas/fee field.
            for row in canonical:
                row['receipt']['trace'] = [line for line in row['receipt']['trace']
                    if not line.startswith('txplane-suite4-cache-v1;')]
            results.append(dict(mode=mode, probe=probe, canonical=canonical, counters=counters,
                                gas_before=raw['gas_before'], gas_after=raw['gas_after'],
                                trace=trace, native_trace=native_trace, raw_sha256=sha(side / 'result.json')))
    require(all(r['canonical'] == results[0]['canonical'] for r in results),
            'G6 cache mode/probe changed receipt, Gas, fees or business state')
    for mode in MODES:
        pair = [r['counters'] for r in results if r['mode'] == mode and r['probe'] != 'off']
        require(pair[0] == pair[1], 'G6 count/trace deterministic operations differ')
    return dict(status='PASS', sequences=6, calls=48, native_tests=6, request_refusals=24,
                failure_scope='same-cache tamper/unpublished native tests; request refusals are not transactions',
                rows=results, full_event='NOT_VERIFIED', formal_sampling=False)
