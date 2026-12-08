"""G3-E X5 paired sampler. Uses the existing control-sequence producer and oracles.

A prepared build is not semantic admission. `run` requires a separate hashed
admission document covering the exact artifact manifests and all required gates.
No samples are silently retried, dropped, or relabelled. `verify` can be rerun.
"""
import argparse
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict
import json
import hashlib
import math
import os
from pathlib import Path
import random
import statistics
import subprocess

from e05_comp import command, write
from e07_security import ROOT, sha
from e07_g3_matrix import PLACEMENTS, paper_matrix, r04_matrix, placement_order, synthetic_inputs, encode_synthetic_root
from e07_security_oracle import transcript
from real_evidence import require, returned

GATES = ('positive-equivalence', 'optional-rule-rejection', 'nonempty-rollback-recovery',
         'context-fail-closed', 'static-self-protection-and-unwired-counterfactual',
         'oracle-mutations', 'clean-isolation')


def protocol_version(config):
    value = config.get('protocol_version', 1)
    require(type(value) is int and value in (1, 2, 3, 4), 'unsupported G3 protocol version')
    return value


def comparisons(config):
    if config.get('mode') == 'unbound-calibration':
        pairs = [('kernel-module', 'kernel-unbound', 'calibration')]
    elif protocol_version(config) >= 2:
        pairs = [('kernel-builtin', 'host-reference', 'primary'),
                 ('kernel-module', 'kernel-builtin', 'primary'),
                 ('kernel-module', 'host-reference', 'primary'),
                 ('kernel-module', 'contract-static', 'secondary')]
    else:
        pairs = [('kernel-module', p, 'historical') for p in PLACEMENTS if p != 'kernel-module']
    return [dict(left=a, right=b, role=role) for a,b,role in pairs]


def validate_plan_protocol(plan):
    config = plan['config']
    version = protocol_version(config)
    require(plan['schema'] == f'txplane.e07.g3-x5-plan.v{version}', 'plan version/config mismatch')
    if version >= 2:
        require(plan.get('comparisons') == comparisons(config), 'wrong registered comparisons')
        require(plan.get('roles') == roles(config), 'wrong cold/warmup/steady schedule')
        require(plan.get('order') == [list(positions(config, b)) for b in range(12)], 'wrong paired position schedule')
        expected = [asdict(s) | {'axes': list(s.axes)} for s in selected_scenarios(config)]
        require(plan.get('matrix') == expected, 'wrong planned matrix')
    if version >= 3:
        require(plan.get('host_environment', {}).get('cpu') == plan.get('cpu') and
                plan.get('host_environment', {}).get('topology'), 'missing frozen measurement host')
        from e07_g3_execution import absolute_locator
        absolute_locator(plan.get('sampling_directory'))


def roles(config=None):
    # Missing revision identifies sealed historical/pilot records.
    revision = (config or {}).get('sampling_revision', 1)
    require(type(revision) is int and revision in (1, 2), 'unknown G3 sampling revision')
    return ['cold'] + ['warmup'] * 2 + ['steady'] * (100 if revision == 1 else 20)


def selected_scenarios(config):
    mode = config.get('mode', 'four-positions')
    require(mode in ('four-positions', 'unbound-calibration'), 'unknown sampling mode')
    catalog = r04_matrix(protocol_version(config)) if protocol_version(config) >= 3 else paper_matrix()
    from e07_g3_defined_capacity import POLICY as DEFINED_POLICY
    if config.get('capacity_policy') == DEFINED_POLICY:
        from e07_g3_matrix import Scenario
        catalog += tuple(Scenario(f'MIX-1024-1-{n}', 'MixedStateScanV2', k=5,
            s=1024, r=1, n=n, axes=('N',)) for n in (48,64))
    return tuple(s for s in catalog if mode == 'four-positions'
                 or s.rule == 'NoReentry' or s.id == 'GS-16x8')


def timing_scenarios(config):
    from e07_g3_capacity import excluded
    omitted = excluded(config)
    return tuple(s for s in selected_scenarios(config) if s.id not in omitted)


def capacity_rows(config):
    from e07_g3_capacity import excluded
    return [dict(scenario=asdict(s) | {'axes': list(s.axes)}, status='EXPECTED_CAPACITY_REJECTION',
                 placements=list(PLACEMENTS), successful_tps=None)
            for s in selected_scenarios(config) if s.id in excluded(config)]


def positions(config, block):
    if config.get('mode') == 'unbound-calibration':
        pair = ('kernel-module', 'kernel-unbound')
        return pair if block % 2 == 0 else pair[::-1]
    return placement_order(block)


def build_for(config, scenario):
    key = {'NoReentry': 'nr', 'GrantShapeGuard': 'gs', 'MixedStateScanV2': 'mixed',
           'SyntheticGuard': 'synthetic'}[scenario.rule]
    return Path(config['builds'][key][str(scenario.s)] if key == 'synthetic' else config['builds'][key]).resolve()


def driver_for(build, scenario, placement):
    tag = 'host' if placement == 'host-reference' else 'plain'
    return build / (tag + ('-driver' if scenario.rule == 'GrantShapeGuard' else '-off-driver'))


def request_for(build, scenario, placement, block, config=None):
    require(placement in (*PLACEMENTS, 'kernel-unbound') and 0 <= block < 12, 'invalid placement/block')
    unbound = placement == 'kernel-unbound'
    require(not unbound or scenario.rule in ('NoReentry', 'GrantShapeGuard'), 'unbound is only a real-rule calibration')
    actual_placement = placement
    if unbound:
        placement = 'kernel-module'
    if scenario.rule == 'MixedStateScanV2':
        from e07_g3_mixed import request as mixed_request
        req = mixed_request(build, placement, scenario.s, scenario.r, scenario.n,
                            block, [(role, None) for role in roles(config)], 'off')
        req.update(run_id=f'{scenario.id}-block-{block:02}-{placement}', seed=block,
                   plan_sha256=sha(Path(__file__)))
        return req
    elif scenario.rule == 'NoReentry':
        from e07_security_nr import make_request
        req = make_request(build, placement, scenario.n, scenario.contracts, 'off', 1)
    elif scenario.rule == 'GrantShapeGuard':
        from opt009_grant_shape import make_request
        req = make_request(build, [(scenario.k, scenario.n)], False)
        tag = dict(zip(PLACEMENTS, ('builtin', 'module', 'host', 'static')))[placement]
        def item(name):
            return dict(path=str(build / name), sha256=sha(build / name))
        req['artifacts'] = dict(kernel=item(tag + '.elf'), symbols=item(tag + '-symbols.txt'),
            guest_bpa=item('static.bpa' if tag == 'static' else 'bound.bpa'),
            security_modules=[dict(artifact_id=59023, input=item('grant_shape.txar'), error_codes=[77], kcall_ids=[], system_hooks=[])])
        from e07_g3_providers import is_v4, provider_artifacts
        if is_v4(json.loads((build / 'resolved.json').read_text())):
            req['artifacts'].update(provider_artifacts(build, placement, 'GrantShapeGuard'))
        # Config is immutable during a cell; state changes on every transaction.
        for obj in req['genesis']['objects']:
            if obj['type_id'] == 61448:
                obj['data_hex'] = (1 + (obj['id'] + block) % 3).to_bytes(4, 'little').hex()
    else:
        from e07_g3_synthetic import make_request
        req, _ = make_request(build, placement, scenario.r, scenario.n, block, 'off')
    if unbound:
        name = 'kernel-unbound.bpa' if scenario.rule == 'NoReentry' else 'unbound.bpa'
        req['artifacts']['guest_bpa'] = dict(path=str(build / name), sha256=sha(build / name))
        req['artifacts']['security_modules'] = []
        req['artifacts'].pop('security_builtins', None)
    placement = actual_placement
    vector = req['vectors'][0]
    template = vector['recipe']['steps'][0]
    steps = []
    for index, role in enumerate(roles(config)):
        step = dict(template, role=role, transaction_id=1000 + index)
        if scenario.rule == 'SyntheticGuard':
            calls = synthetic_inputs(scenario.s, scenario.r, scenario.n, transaction_index=index, seed=block)
            step['payload_hex'] = encode_synthetic_root(calls, bytes(24))[24:].hex()
        steps.append(step)
    vector.update(probe='off', setup='history')
    vector['recipe']['steps'] = steps
    req.update(run_id=f'{scenario.id}-block-{block:02}-{placement}', seed=block,
               plan_sha256=sha(Path(__file__)), vectors=[vector])
    return req


def source_files(build, manifest):
    if 'source' in manifest:
        return manifest['source']
    return json.loads((build / 'source.json').read_text())['files']


def freeze(config):
    """Verify source/artifacts and admission before any measured transaction."""
    if protocol_version(config) >= 3:
        require(set(config['builds']) == {'nr', 'gs', 'mixed'}, 'R04 requires all three build families')
        builds = sorted({Path(path).resolve() for path in config['builds'].values()})
    else:
        builds = sorted({build_for(config, s) for s in selected_scenarios(config)})
    identities, common_source = {}, None
    abi_versions = set()
    for build in builds:
        manifest = json.loads((build / 'resolved.json').read_text())
        require(not manifest.get('business_only',False), 'formal admission requires complete scope evidence for the measured build')
        from e07_g3_providers import is_v4
        abi_versions.add(4 if is_v4(manifest) else 3)
        if is_v4(manifest):
            require(manifest.get('compiled_probe') == 'off', 'formal timing requires a separate compiled probe-off V4 build')
        for name, digest in manifest['files'].items():
            require(sha(build / name) == digest, 'artifact changed: ' + str(build / name))
        if is_v4(manifest):
            from e07_g3_trace_build import audit_kernel_probes
            require('kernel-probe-audit.json' in manifest['files'],
                    'missing sealed Kernel diagnostic isolation audit')
            require(json.loads((build / 'kernel-probe-audit.json').read_text()) ==
                    audit_kernel_probes(build, 'off', write_output=False),
                    'Kernel probe-off audit does not match actual artifacts')
        source = source_files(build, manifest)
        require(source, 'missing source identity')
        if common_source is None:
            common_source = source
        require(source == common_source, 'builds do not share one exact source baseline')
        identities[str(build)] = sha(build / 'resolved.json')
    admission_path = Path(config['admission']['path']).resolve()
    require(sha(admission_path) == config['admission']['sha256'], 'admission changed')
    admission = json.loads(admission_path.read_text())
    require(len(abi_versions) == 1, 'mixed SECURITY invocation ABIs')
    r04_admission = None
    if protocol_version(config) >= 3:
        require(abi_versions == {4}, 'R04 requires the current borrowed SECURITY ABI')
        from e07_g3_r04_admission import verify_admission
        r04_admission = verify_admission(config, identities)
        require(r04_admission['sampling_eligible'], 'R04 semantic/resource admission incomplete')
        settings = r04_admission['common_settings']
    elif abi_versions == {4}:
        from e07_g3_v4_admission import check_provider, audit_matrix
        require(admission['schema'] == 'txplane.e07.g3-semantic-admission.v2' and admission.get('security_abi') == 4, 'V4 requires new provider semantic admission')
        require(set(admission.get('providers', {})) == set(PLACEMENTS), 'missing formal provider evidence')
        for placement, evidence in admission['providers'].items():
            check_provider(placement, evidence)
        audit_matrix(admission['profile'])
    else:
        require(admission['schema'] == 'txplane.e07.g3-semantic-admission.v1', 'wrong historical admission schema')
    if protocol_version(config) < 3:
        require(all(admission['builds'].get(path) == digest for path, digest in identities.items()), 'admission is not bound to the measured artifacts')
        require(admission['status'] == 'PASS' and all(admission['gates'].get(g) == 'PASS' for g in GATES), 'semantic admission incomplete')
        require(admission.get('evidence'), 'no semantic evidence')
        for item in admission['evidence']:
            require(sha(item['path']) == item['sha256'], 'semantic evidence changed')
        settings = admission['common_settings']
    require(settings['memory_backend'] == 'software-mmu' and settings['interpreter_loop'] == 'reference-with-step-quiet', 'wrong execution mode')
    require(all(settings.get(k) for k in ('toolchain', 'optimization', 'resource_budgets')), 'missing common build settings')
    toolchains = None
    for build in builds:
        actual = json.loads((build / 'toolchains.json').read_text())
        require(actual['status'] == 'PASS', 'toolchain validation failed')
        if toolchains is None:
            toolchains = actual['toolchains']
        require(actual['toolchains'] == toolchains, 'toolchains differ across builds')
        commands = json.loads((build / 'commands.json').read_text())
        from e07_g3_build_profile import ENV as common_profile
        profile_path = build / 'compile-profile.json'
        require('compile-profile.json' in json.loads((build / 'resolved.json').read_text())['files'],
                'compiler profile is not bound to artifacts')
        profile = json.loads(profile_path.read_text())
        require(profile['environment'] == common_profile, 'wrong frozen compiler profile')
        for name, digest in profile['files'].items():
            require(sha(build / name) == digest, 'generated compiler input changed: ' + name)
        compiled = [c for c in commands if c['argv'][0] in ('make', 'cargo')
                    and ('build' in c['argv'] or c['argv'][0] == 'make')]
        require(compiled, 'missing compiler commands')
        for built in compiled:
            require(all(built['environment'].get(k) == v for k, v in common_profile.items()),
                    'G3 compilation does not use the shared optimization profile')
        targets = list(build.glob('workspace*/.platform/riscv32im-unknown-linux-musl.json'))
        targets += list(build.glob('guard-workspace/.platform/riscv32im-unknown-linux-musl.json'))
        require(targets, 'missing generated RV32 targets')
        for target in targets:
            require(json.loads(target.read_text())['features'] == '+m,-a,-c,-f,-d',
                    'guest/module Rust code generation must enable the RV32 M extension')
        off_commands = [c for c in commands if 'txplane-control-driver' in c['argv']
                        and 'build' in c['argv'] and '--features' in c['argv']
                        and 'e07-sec-off' in c['argv'][c['argv'].index('--features') + 1].split(',')]
        require(len(off_commands) == 2, 'missing plain/Host probe-off build commands')
        for built in off_commands:
            require(built['exit_code'] == 0 and '--release' in built['argv'], 'driver build did not succeed in release mode')
            require(built['environment'].get('CARGO_PROFILE_RELEASE_LTO') == 'true'
                    and built['environment'].get('CARGO_PROFILE_RELEASE_CODEGEN_UNITS') == '1',
                    'driver optimization is not the common frozen LTO=true/codegen-units=1 profile')
    # Compare actual producer capabilities; future loop changes require an explicit revision.
    caps = {}
    for scenario in selected_scenarios(config):
        build = build_for(config, scenario)
        for placement in positions(config, 0):
            driver = driver_for(build, scenario, placement)
            if str(driver) in caps:
                continue
            from control_execution import driver_environment
            capability = json.loads(subprocess.check_output([driver, '--capabilities'], text=True, env=driver_environment()))
            require(capability['compiled_g3_probe'] == 'off' and capability['probes'] == ['off'], 'formal driver is not compiled probe-off')
            require(capability['interpreter_loop'] == settings['interpreter_loop'] and capability['fresh_factory_per_vector'] and not capability['history_restore_between_steps'], 'wrong producer lifecycle/loop')
            caps[str(driver)] = dict(sha256=sha(driver), capabilities=capability)
    result = dict(builds=identities, drivers=caps, admission=config['admission'], common_settings=settings, toolchains=toolchains)
    if r04_admission is not None:
        result['r04_admission'] = r04_admission
    return result


def verify_cell(directory, scenario, placement, expected_request=None, *, process=None, config=None):
    directory = Path(directory)
    rows, request = transcript(directory / 'raw.jsonl', directory / 'request.json')
    if expected_request is not None:
        require(request == expected_request, 'request differs from frozen experiment')
    process_proof = None
    if process is not None:
        from e07_g3_execution import verify_command
        process_proof = verify_command(directory, request, **process)
    require(rows[0]['capabilities']['compiled_g3_probe'] == 'off', 'not probe-off')
    require(len(rows) == 3 and rows[1]['completed'], 'incomplete cell')
    steps = request['vectors'][0]['recipe']['steps']
    records = rows[1]['executions']
    require([s['role'] for s in steps] == roles(config) and len(records) == len(roles(config)), 'wrong X5 sample cardinality')
    mixed = scenario.rule == 'MixedStateScanV2'
    types = {}
    if scenario.rule == 'GrantShapeGuard':
        from opt009_grant_shape_oracle import object_types
        types = object_types(rows[0].get('seed_deployment'), request['vectors'][0])
    if mixed:
        from e07_g3_mixed import verify as verify_mixed
        require(request['vectors'][0]['recipe']['parameters'] ==
                dict(S=scenario.s, R=scenario.r, N=scenario.n), 'mixed scenario/workload mismatch')
        require(verify_mixed(directory)['status'] == 'PASS', 'MixedStateScanV2 oracle failed')
    previous, previous_gas, previous_bindings, timings, gas = None, None, None, [], []
    for record, step in zip(records, steps):
        execution = record['execution']; receipt = execution['receipt']
        require(record['role'] == step['role'] and receipt['transaction'] == step['transaction_id'], 'transaction identity differs')
        require(receipt['status'] == 'Committed' and not receipt['failure'], 'failed transaction cannot be a formal success sample')
        require(all(not value for value in execution['observations'].values()), 'probe-off emitted observations')
        before, after = execution['before']['objects'], execution['after']['objects']
        if previous is not None:
            require(previous == before and previous_gas == execution['before']['gas'], 'Factory continuity differs')
            if mixed:
                require(previous_bindings == execution['before']['bindings'], 'Factory binding continuity differs')
        elif not mixed:
            expected_objects = {o['id']: o for o in request['genesis']['objects']}
            require(set(expected_objects) == {o['id'] for o in before}, 'wrong initial object set')
            for obj in before:
                expected = expected_objects[obj['id']]; value = obj['value']
                local_type = expected['type_id']
                require(value['bytes'] == list(bytes.fromhex(expected['data_hex'])) and value['version'] == expected['version'] and value['type'] == types.get(local_type, local_type) and value['owner'] == 'account:' + str(expected['owner']), 'wrong initial object')
        require(execution['before']['bindings'] == execution['after']['bindings'], 'unexpected binding effect')
        require(not any(receipt[k] for k in ('created', 'deleted', 'events')), 'unexpected effect')
        if scenario.rule == 'NoReentry':
            require(before == after and not receipt['changed'] and returned(execution) == list((7 * scenario.n).to_bytes(4, 'little')), 'NoReentry business mismatch')
        elif scenario.rule == 'GrantShapeGuard':
            from opt009_grant_shape_oracle import expected_transition
            expected, checksum, changed = expected_transition(before, scenario.k, scenario.n,
                                                             state_type=types[61447], config_type=types[61448])
            require({o['id']: o['value'] for o in after} == expected and receipt['changed'] == changed and returned(execution) == list(checksum.to_bytes(4, 'little')), 'GrantShape business mismatch')
        elif not mixed:
            from e07_g3_synthetic_oracle import verify_execution
            verified, _ = verify_execution(execution, step, before, 101)
            require(verified['status'] == 'COMMIT', 'SyntheticGuard oracle denied')
        bg, ag = execution['before']['gas'], execution['after']['gas']
        if mixed and previous is None:
            genesis_gas = request['genesis']['gas']
            require(bg['version'] == genesis_gas['version'] and bg['balance'] == genesis_gas['balance'],
                    'initial mixed gas state differs')
        require(receipt['gas'] > 0 and receipt['fee']['amount'] == receipt['gas'] and bg['balance'] - ag['balance'] == receipt['gas'] and ag['version'] == bg['version'] + 1, 'wrong gas settlement')
        previous, previous_gas, previous_bindings = after, ag, execution['after']['bindings']
        ns, cpu_ns = record['e07_service_ns'], record['g3_thread_cpu_ns']
        require(type(ns) is int and ns > 0 and type(cpu_ns) is int and cpu_ns > 0, 'invalid timing')
        timings.append(dict(role=step['role'], service_ns=ns, cpu_ns=cpu_ns)); gas.append(receipt['gas'])
    for key, field in (('clock_calibration_ns', 'service_ns'), ('cpu_calibration_ns', 'cpu_ns')):
        calibration = rows[0][key]
        require(len(calibration) == 128 and all(type(x) is int and x >= 0 for x in calibration), 'missing clock calibration')
        require(min(t[field] for t in timings[3:]) > 10 * statistics.median(calibration), 'measurement below clock noise threshold')
    steady = statistics.median(t['service_ns'] for t in timings[3:])
    result = dict(status='PASS', scenario=scenario.id, placement=placement, records=timings,
                cold_ms=timings[0]['service_ns'] / 1e6, steady_ms=steady / 1e6, successful_tps=1e9 / steady,
                preparation_ns=rows[0]['preparation_ns'], vector_preparation_ns=rows[1]['preparation_ns'], gas=gas,
                request_sha256=sha(directory / 'request.json'), raw_sha256=sha(directory / 'raw.jsonl'))
    if process_proof is not None:
        result['process'] = process_proof
    if mixed:
        result['workload'] = dict(rule=scenario.rule, S=scenario.s, R=scenario.r, N=scenario.n,
            objects=5, data_objects=4, semantic_scan_bytes=scenario.s * scenario.n,
            scalar_rounds=scenario.r * scenario.n,
            provenance='derived from frozen request and independent semantic oracle; not CPU memory counters')
    return result


def quantile(values, p):
    values = sorted(values); at = (len(values) - 1) * p
    lo = math.floor(at); hi = math.ceil(at)
    return values[lo] + (values[hi] - values[lo]) * (at - lo)


def paired_ci(left, right):
    require(len(left) == len(right) == 12, 'paired statistic requires 12 independent blocks')
    differences = [a - b for a, b in zip(left, right)]
    rng = random.Random(0)
    boot = [statistics.median([differences[rng.randrange(12)] for _ in range(12)]) for _ in range(10000)]
    return dict(estimate=statistics.median(differences), ci95=[quantile(boot, .025), quantile(boot, .975)],
                paired_differences=differences, bootstrap_samples=10000, bootstrap_seed=0,
                resampling_unit='independent paired block', method='percentile; interpolated quantiles')


def summarize(cells, config=None):
    config = config or {}
    version = protocol_version(config)
    expected_keys = {(s.id, p, b) for s in timing_scenarios(config)
                     for b in range(12) for p in positions(config, b)}
    actual_keys = [(c['scenario'], c['placement'], c['block']) for c in cells]
    require(len(actual_keys) == len(expected_keys) and set(actual_keys) == expected_keys,
            'incomplete/duplicate/extra sampling cells')
    require(all(type(c['steady_ms']) in (int, float) and math.isfinite(c['steady_ms']) and
                c['steady_ms'] > 0 for c in cells), 'invalid block timing')
    if version >= 3:
        require(all(c.get('status') == 'PASS' and len(c.get('records', [])) == len(roles(config)) and
                    [r['role'] for r in c['records']] == roles(config) and
                    type(c.get('cold_ms')) in (int, float) and
                    math.isfinite(c['cold_ms']) and c['cold_ms'] > 0 for c in cells),
                'R04 statistics require verified complete cold/warmup/steady cells')
    results = []
    for scenario in timing_scenarios(config):
        block_values, cold_values = {}, {}
        for placement in positions(config, 0):
            selected = sorted((c for c in cells if c['scenario'] == scenario.id and c['placement'] == placement), key=lambda c: c['block'])
            require([c['block'] for c in selected] == list(range(12)), 'missing/duplicate paired cell')
            block_values[placement] = [c['steady_ms'] for c in selected]
            if version >= 3:
                cold_values[placement] = [c['cold_ms'] for c in selected]
        contrasts = {}
        for pair in comparisons(config):
            left, right = pair['left'], pair['right']
            contrasts[left + ' minus ' + right] = paired_ci(block_values[left], block_values[right])
        result = dict(scenario=asdict(scenario) | {'axes': list(scenario.axes)}, block_steady_ms=block_values,
                            median_steady_ms={p: statistics.median(v) for p, v in block_values.items()},
                            median_successful_tps={p: statistics.median(1000 / x for x in v) for p, v in block_values.items()},
                            paired_differences_ms=contrasts)
        if version >= 3:
            result.update(block_cold_ms=cold_values,
                          median_cold_ms={p: statistics.median(v) for p, v in cold_values.items()},
                          non_improvements=[name for name, value in contrasts.items() if value['estimate'] >= 0])
        results.append(result)
    report = dict(**(dict(comparisons=comparisons(config)) if version >= 2 else {}), schema=f'txplane.e07.g3-x5-statistics.v{version}', status='PASS', mode=config.get('mode', 'four-positions'), scenario_count=len(timing_scenarios(config)), cell_count=len(cells),
                timing_window='submit_transaction + run_next', phase_attribution='not measured here; no total difference is labelled boundary cost', results=results)
    if version >= 3:
        report.update(steady_sample_count=len(cells) * roles(config).count('steady'), cold_sample_count=len(cells),
                      warmup_sample_count=len(cells) * 2,
                      confidence_scope='95% per comparison per point; not a simultaneous curve band; no adjusted crossing-point inference',
                      formal_timing_eligible=False,
                      acceptance=dict(status='INCOMPLETE', formal_timing_eligible=False,
                                      gaps=['admission and delivery evidence not evaluated by summarize']))
    if config.get('sampling_revision', 1) == 2:
        report['sampling_revision'] = 2
    from e07_g3_capacity import policy
    if policy(config) is not None:
        report.update(capacity_policy=policy(config), registered_scenario_count=len(selected_scenarios(config)),
                      capacity_scenarios=capacity_rows(config))
    return report


def finalize_statistics(cells, config, frozen):
    report = summarize(cells, config)
    if protocol_version(config) >= 3:
        from e07_g3_r04_admission import finalize
        acceptance = finalize(frozen['r04_admission'], report)
        report.update(acceptance=acceptance,
                      formal_timing_eligible=acceptance['formal_timing_eligible'])
    return report


def assigned_plan(plan, scenario, block):
    if 'intra' not in plan:
        return plan
    schedule=plan['intra']; index=schedule['units'].index(dict(scenario=scenario,block=block))
    cpu=schedule['cpus'][index]
    return dict(plan,cpu=cpu,host_environment=dict(cpu=cpu,topology=schedule['host'][str(cpu)]))


def verify_host_cell(directory, plan):
    """Recorded observations are outside the service window, never corrections."""
    if protocol_version(plan['config']) < 3:
        return
    from performance_host import check_attempt
    attempt = json.loads((Path(directory) / 'host.json').read_text())
    require(attempt.get('cpu') == plan['cpu'], 'measurement CPU differs from the frozen plan')
    require(type(attempt['host_before'].get('unix_ns')) is int and
            type(attempt['host_after'].get('unix_ns')) is int and
            attempt['host_before']['unix_ns'] <= attempt['host_after']['unix_ns'],
            'missing or reversed host observation interval')
    check_attempt(plan['host_environment'], attempt)


def verify_plan_cell(directory, scenario, placement, block, plan):
    """One current/historical cell verifier shared by replay, reports and gates."""
    plan=assigned_plan(plan,scenario.id,block)
    verify_host_cell(directory, plan)
    build = build_for(plan['config'], scenario)
    expected = request_for(build, scenario, placement, block, plan['config'])
    process = None
    if protocol_version(plan['config']) >= 3:
        original = Path(plan['sampling_directory']) / scenario.id / f'{block:02}' / placement
        process = dict(driver=driver_for(build, scenario, placement), original_directory=original,
                       expected_cpu=plan['cpu'])
    report = verify_cell(directory, scenario, placement, expected, process=process, config=plan['config'])
    report['block'] = block
    return report


def replay(out):
    """Recompute without rewriting frozen statistics or any raw evidence."""
    out = Path(out); plan = json.loads((out / 'plan.json').read_text()); cells = []
    validate_plan_protocol(plan)
    from intra_execution import read_plan, formal
    schedule=read_plan(out,'E07-G3')
    require(plan.get('intra')==schedule,'G3 intra plan binding differs')
    require(plan['runner_sha256'] == sha(Path(__file__)), 'verification runner changed; use archived source')
    frozen = freeze(plan['config'])
    require(frozen == plan['freeze'], 'build/admission changed')
    for scenario in timing_scenarios(plan['config']):
        for block in range(12):
            for placement in positions(plan['config'], block):
                directory = out / scenario.id / f'{block:02}' / placement
                cells.append(verify_plan_cell(directory, scenario, placement, block, plan))
    report = finalize_statistics(cells, plan['config'], frozen)
    if not formal(schedule):
        report['formal_timing_eligible']=False
        report['acceptance']=dict(status='CONTROL_ONLY',formal_timing_eligible=False)
    return report, cells, plan, frozen


def read_saved_result(path):
    from science_acceptance import stage_record
    value = json.loads(Path(path).read_text())
    if isinstance(value, dict) and 'acceptance' in value:
        value['acceptance'] = stage_record(value['acceptance'])
    return value


def verify(out, *, collect=False):
    out = Path(out)
    report, cells, _, _ = replay(out)
    missing = []
    for name, value in (('cells.json', cells), ('statistics.json', report)):
        path = out/name
        if path.exists():
            require(not path.is_symlink() and read_saved_result(path) == json.loads(json.dumps(value)),
                    name + ' differs from raw replay')
        else:
            require(collect, 'missing saved G3 ' + name)
            missing.append((path, value))
    for path, value in missing:
        write(path, value)
    return report


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode()).hexdigest()


def numerical_statistics(statistics):
    """Qualification may be delivered later; frozen numerical results cannot."""
    return {key: value for key, value in statistics.items()
            if key not in ('acceptance', 'formal_timing_eligible')}


def batch_binding(out, plan, statistics, cells):
    out = Path(out).resolve()
    require(protocol_version(plan['config']) >= 3, 'closeout requires an R04 v3 batch')
    require(json.loads((out / 'plan.json').read_text()) == plan, 'closeout plan identity changed')
    recorded = {}
    for record in cells:
        directory = Path(record['scenario']) / f"{record['block']:02}" / record['placement']
        require(not directory.is_absolute() and '..' not in directory.parts,
                'invalid sampling cell identity')
        process_files = record.get('process', {}).get('files', {})
        require('commands.json' in process_files and len(process_files) >= 2,
                'missing verified process completion evidence')
        for filename in ('request.json', 'raw.jsonl', 'host.json', *process_files):
            relative = directory / filename
            require(str(relative) not in recorded and not (out / relative).is_symlink() and
                    (out / relative).resolve().is_relative_to(out), 'duplicate/escaping sampling evidence')
            require(Path(filename).name == filename, 'invalid process evidence filename')
            recorded[str(relative)] = sha(out / relative)
            if filename in process_files:
                require(recorded[str(relative)] == process_files[filename], 'process evidence changed after replay')
    require(recorded, 'closeout requires actual sampling evidence')
    return dict(schema='txplane.e07.g3-r04-batch-binding.v1',
                plan_sha256=sha(out / 'plan.json'), raw_inventory=recorded,
                raw_inventory_sha256=canonical_digest(recorded),
                numerical_statistics_sha256=canonical_digest(numerical_statistics(statistics)),
                config=deepcopy(plan['config']))


def derived_closeout(out, delivery_input, plan, frozen, statistics, cells):
    from e07_g3_r04_admission import verify_delivery, finalize
    binding = batch_binding(out, plan, statistics, cells)
    merged = verify_delivery(delivery_input, binding, frozen['r04_admission'])
    return dict(schema='txplane.e07.g3-r04-closeout.v1', batch_binding=binding,
                delivery_input=delivery_input, acceptance=finalize(merged, statistics))


def closeout(out, delivery_input):
    """Publish complete delivery acceptance separately; never revise sampling.

    An incomplete attempt returns its derived gaps without occupying the final
    acceptance path, so later evidence can be supplied without overwriting it.
    """
    out = Path(out).resolve()
    require(not (out / 'acceptance.json').exists(), 'closeout already exists; preserve its evidence')
    statistics, cells, plan, frozen = replay(out)
    require(read_saved_result(out / 'statistics.json') == json.loads(json.dumps(statistics)),
            'frozen statistics do not reproduce before closeout')
    path = Path(delivery_input).resolve()
    item = dict(path=str(path), sha256=sha(path))
    report = derived_closeout(out, item, plan, frozen, statistics, cells)
    if not report['acceptance']['formal_timing_eligible']:
        return report
    with (out / 'acceptance.json').open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return report


def load_closeout(out, plan, frozen, statistics, cells):
    """Read-only revalidation for reports; a stored PASS is never sufficient."""
    out = Path(out).resolve()
    path = out / 'acceptance.json'
    if not path.exists():
        return None, None
    require(not path.is_symlink(), 'closeout cannot be a symlink')
    stored = read_saved_result(path)
    require(stored.get('schema') == 'txplane.e07.g3-r04-closeout.v1', 'wrong closeout schema')
    require(read_saved_result(out / 'statistics.json') == json.loads(json.dumps(statistics)),
            'frozen statistics do not reproduce while loading closeout')
    derived = derived_closeout(out, stored['delivery_input'], plan, frozen, statistics, cells)
    require(stored == json.loads(json.dumps(derived)), 'closeout does not reproduce from this batch and delivery evidence')
    identity = dict(path=str(path), sha256=sha(path), delivery_input=stored['delivery_input'],
                    batch_binding_sha256=canonical_digest(derived['batch_binding']))
    return derived['acceptance'], identity


def prepare_run_directory(config, out):
    """Only an untouched R04 registration can precede a run with the same ID."""
    out = Path(out).resolve()
    if out.exists():
        require(protocol_version(config) >= 3 and out.is_dir(), 'sampling destination already exists')
        registration = out / 'registration.json'
        require(set(out.iterdir()) == {registration} and registration.is_file() and
                not registration.is_symlink(), 'sampling destination contains prior execution evidence')
        from e07_g3_r04 import registration as expected_registration
        expected = json.loads(json.dumps(expected_registration(config)))
        require(json.loads(registration.read_text()) == expected, 'R04 registration changed before sampling')
    else:
        if protocol_version(config) == 4 and config.get('mode', 'four-positions') == 'four-positions':
            from e07_g3_r04 import initialize
            initialize(out, config)
        else:
            out.mkdir(parents=True, exist_ok=False)
    return out


def require_start_gates(config, frozen):
    """Current sampling cannot defer strict/calibration prerequisites to delivery.

    Calibration itself needs the semantic and clean-source checks, while the
    four-position matrix additionally needs the completed calibration. The
    archive is necessarily checked after sampling. Historical raw replay keeps
    using its frozen verifier and does not execute this entry check.
    """
    if protocol_version(config) < 4:
        return
    from e07_g3_r04_admission import SEMANTIC_GATES
    gates = frozen['r04_admission']['gates']
    required = (*SEMANTIC_GATES, 'clean-regression')
    if config.get('mode', 'four-positions') == 'four-positions':
        required += ('same-mechanism-calibration',)
    missing = [name for name in required if gates.get(name) != 'PASS']
    require(not missing, 'R04 sampling prerequisites incomplete: ' + ', '.join(missing))


def run(config, out):
    if protocol_version(config) == 4 and config.get('mode', 'four-positions') == 'four-positions':
        from e07_g3_r04 import check_sampling_config
        check_sampling_config(config)
    out = prepare_run_directory(config, out)
    cpu = config.get('cpu', min(os.sched_getaffinity(0)))
    require(cpu in os.sched_getaffinity(0), 'CPU outside allowed affinity')
    old_affinity = os.sched_getaffinity(0)
    with ExitStack() as stack:
        from performance_host import exclusive, snapshot, topology
        stack.enter_context(exclusive())
        stack.callback(os.sched_setaffinity, 0, old_affinity)
        try:
            frozen = freeze(config)
            require_start_gates(config, frozen)
        except Exception as error:
            write(out / 'preflight-verification.json', dict(status='FAIL', error=str(error),
                  config=config, formal_timing_eligible=False, measured_transactions=0))
            raise
        plan = dict(**(dict(comparisons=comparisons(config)) if protocol_version(config) >= 2 else {}), schema=f'txplane.e07.g3-x5-plan.v{protocol_version(config)}', config=config, freeze=frozen, cpu=cpu,
              runner_sha256=sha(Path(__file__)), matrix=[asdict(s) for s in selected_scenarios(config)],
              order=[positions(config, b) for b in range(12)], roles=roles(config),
              host_exclusivity='repository locks only; external workloads are not excluded')
        if protocol_version(config) >= 3:
            plan['host_environment'] = dict(cpu=cpu, topology=topology(cpu))
            plan['sampling_directory'] = str(out)
        from intra_execution import measurement_plan, measure
        scenarios={s.id:s for s in timing_scenarios(config)}
        units=[dict(scenario=s.id,block=b) for s in scenarios.values() for b in range(12)]
        schedule=measurement_plan('E07-G3',units,dict(frozen=frozen,runner=sha(__file__),
            protocol=protocol_version(config),roles=roles(config)),cpu,out,strata=[u['scenario'] for u in units])
        plan['intra']=schedule
        write(out / 'plan.json', plan)
        (out / 'runner-snapshot.py').write_bytes(Path(__file__).read_bytes())
        def run_block(index,unit,cpu):
            scenario=scenarios[unit['scenario']];block=unit['block']
            build=build_for(config,scenario);reports=[]
            for placement in positions(config, block):
                directory = out / scenario.id / f'{block:02}' / placement
                directory.mkdir(parents=True)
                request = request_for(build, scenario, placement, block, config)
                write(directory / 'request.json', request)
                try:
                    if protocol_version(config) >= 3:
                        before = snapshot(cpu)
                    try:
                        binding = ['taskset', '-c', str(cpu)] if protocol_version(config) >= 3 else []
                        command(['env', '-u', 'TXPLANE_CACHE_ROOT', *binding,
                                 driver_for(build, scenario, placement), '--control-sequence',
                                 directory / 'request.json', directory / 'raw.jsonl'], ROOT, directory, timeout=3600)
                    finally:
                        if protocol_version(config) >= 3:
                            write(directory / 'host.json', dict(cpu=cpu, host_before=before, host_after=snapshot(cpu)))
                    report = verify_plan_cell(directory, scenario, placement, block, plan)
                except Exception as error:
                    write(directory / 'verification.json', dict(status='FAIL', error=str(error)))
                    raise
                write(directory / 'verification.json', report)
                reports.append(dict(report, **(json.loads((directory/'host.json').read_text()) if (directory/'host.json').exists() else {})))
                print(scenario.id, block, placement, 'PASS', flush=True)
            return reports
        measure(schedule,run_block,out,metrics=lambda rows:{r['placement']:r['steady_ms'] for r in rows})
        return verify(out, collect=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'run', 'verify', 'closeout'))
    parser.add_argument('--protocol-version', type=int, choices=(1, 2, 3, 4), default=4,
                        help='plan protocol; run uses config protocol_version explicitly')
    parser.add_argument('--sampling-revision', type=int, choices=(1, 2), default=2)
    parser.add_argument('--config'); parser.add_argument('--output', required=True)
    parser.add_argument('--delivery-input', type=Path, help='post-sampling delivery evidence for closeout')
    parser.add_argument('--mode', choices=('four-positions', 'unbound-calibration'), default='four-positions', help='plan mode; run mode is read from frozen config')
    args = parser.parse_args()
    if args.action == 'plan':
        config = dict(mode=args.mode, protocol_version=args.protocol_version, sampling_revision=args.sampling_revision)
        if args.protocol_version == 4 and args.sampling_revision == 2 and args.mode == 'four-positions':
            from e07_g3_r04 import current_config
            config['capacity_policy'] = current_config()['capacity_policy']
        write(Path(args.output), dict(**config, comparisons=comparisons(config), matrix=[asdict(s) for s in selected_scenarios(config)], order=[positions(config, b) for b in range(12)], roles=roles(config), admission_gates=GATES, formal_timing_eligible=False))
    elif args.action == 'closeout':
        if args.delivery_input is None:
            parser.error('--delivery-input required for closeout')
        print(closeout(args.output, args.delivery_input)['acceptance']['status'])
    elif args.action == 'verify':
        print(verify(args.output)['status'])
    elif not args.config:
        parser.error('--config required for run')
    else:
        print(run(json.loads(Path(args.config).read_text()), args.output)['status'])
