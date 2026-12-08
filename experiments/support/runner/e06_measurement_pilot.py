"""Bind formal measurement pilots to sealed raw, not to a claimed PASS file.

A pilot contains complete same-plan A/A, off/count and off/trace runs. Raw is
validated once per reference in a preflight invocation. A process-local cache
only avoids a repeated scan of unchanged evidence; it is never a persisted
acceptance shortcut and never merges pilot samples into campaign statistics.
"""
from copy import deepcopy
from collections import defaultdict
from pathlib import Path

from e06_completeness import binding_from_run
from e06_processing import fingerprint, require_unchanged
from t6_scan import encoded, read, require, sha

SCHEMA = 'txplane.e06-measurement-pilot-reference.v1'
COMPARISONS = ('reference-aa', 'probe-count', 'probe-trace')
CONDITION_CONTROLS = tuple(c + '-count' for c in ('cold-rebuild', 'transport-reference', 'direct-copy', 'ipc-copy'))


def assess(runs, build, plan):
    from e06_admission import aa_check, probe_check
    from e06_campaign import sampling_check
    from e06_cost import CONFIG, POLICY, validate_clocks, SITES, tail
    from e06_mechanisms import observe, reconcile, TIMED_ARMS
    from formal_matrix import frozen
    from lifecycle_protocol import validate_observation
    from stage_stats import analyze, validate_stages
    policy = read(CONFIG / POLICY)
    reports, evidence, blockers, sampling, residuals = [], [], [], [], []
    from e06_mechanisms import MODE
    if not plan['cells'] or any(c.get('mechanism_proof') != MODE for c in plan['cells']):
        blockers.append('MECHANISM_SCOPE_UNFROZEN')
    processes = set()
    tail_clusters = defaultdict(lambda: defaultdict(list))
    for run in runs:
        population, binding, comparison = run['samples'], run['binding'], run['comparison']
        proof_population = []
        reports.append({'comparison': comparison, 'plan_sha256': sha(encoded(plan)),
            'run_id': run['run_id'], 'chart': analyze(population, comparison)})
        requests = {}
        for item in population:
            sequence, arm = item['sequence'], item['probe']
            process = sequence['process_instance_id']
            require(process not in processes, 'pilot reuses a process sequence')
            processes.add(process)
            request = binding['requests'].get(sequence.get('request_sha256'))
            require(isinstance(request, dict) and sha(encoded(request)) == sequence.get('request_sha256'),
                'pilot lacks frozen request binding')
            requests.setdefault(sequence['cell_id'], request)
            validate_clocks(sequence)
            for tx in sequence['transactions']:
                if tx['role'] in ('measure', 'recovery'):
                    key = (comparison, sequence['cell_id'], arm, tx['role'],
                           tx['receipt']['raw_status'], tx['lifecycle_phase'])
                    tail_clusters[key][process].append(tx['service_end_ns'] - tx['service_start_ns'])
            if validate_observation(sequence, request) is None:
                blockers.append('LIFECYCLE_UNOBSERVED')
            if arm in ('count', 'trace') or comparison in CONDITION_CONTROLS:
                proof_population.append(item)
            if arm in TIMED_ARMS:
                for tx, cost in zip(sequence['transactions'], validate_stages(sequence)):
                    wall = tx['service_end_ns'] - tx['service_start_ns']
                    remaining = wall - sum(ns for name, ns in cost.items() if name in SITES or name == 'guest.execute')
                    ratio = remaining / wall
                    residuals.append(ratio)
                    if ratio > policy['residual_explained_ratio'] or (
                        policy['residual_absolute_limit_ns'] is not None and remaining > policy['residual_absolute_limit_ns']):
                        blockers.append('RESIDUAL_LIMIT')
        require(set(requests) == {c['id'] for c in plan['cells']}, 'pilot cell selection differs')
        rows = sampling_check(plan, requests, frozen())
        sampling.append({'comparison': comparison, 'rows': rows})
        if any(row['blockers'] for row in rows): blockers.append('FORMAL_SAMPLING')
        if proof_population:
            evidence.extend({**item, 'comparison': comparison} for item in
                observe(proof_population, bindings=[binding] * len(proof_population)))
    if build.get('source_dirty') is not False or not build.get('source_commit'):
        blockers.append('UNCOMMITTED_BUILD')
    if build.get('host_build', {}).get('profile') != 'release': blockers.append('NON_RELEASE_BUILD')
    aa, probe = aa_check(reports, policy['aa_maximum_noise_percent']), probe_check(reports)
    if aa['status'] != 'PASS': blockers.append('AA_NOISE')
    if probe['status'] != 'PASS': blockers.append('PROBE_CONTROLS')
    tails = []
    for key, clusters in sorted(tail_clusters.items()):
        percentiles = {f'p{p}': tail(clusters, policy, p) for p in (95, 99)}
        if any(v['ns'] is None for v in percentiles.values()): blockers.append('TAIL_SAMPLING_OR_STABILITY')
        tails.append({'stratum': list(key), **percentiles})
    proof = reconcile(evidence, details=False)
    return {'status': 'NOT_ADMITTED' if blockers else 'PASS', 'blockers': sorted(set(blockers)),
        'aa': aa, 'probe': probe, 'sampling': sampling, 'tails': tails,
        'maximum_residual_ratio': max(residuals) if residuals else None,
        'mechanism_completeness': proof,
        'scope': 'same-plan measurement readiness; mechanism completeness is a separate gate'}


def verify_reference(reference, build, plan, environment, *, cache=None):
    from stage_experiment import collect
    require(isinstance(reference, dict) and set(reference) == {
        'schema', 'build_sha256', 'plan_sha256', 'environment_sha256', 'runs'}
        and reference['schema'] == SCHEMA, 'unknown pilot reference or claimed verdict')
    expected = {'build_sha256': sha(encoded(build)), 'plan_sha256': sha(encoded(plan)),
                'environment_sha256': sha(encoded(environment))}
    require(all(reference.get(k) == v for k, v in expected.items()), 'pilot build/plan/host binding differs')
    entries = reference['runs']
    require(isinstance(entries, list) and len(COMPARISONS) <= len(entries) <= len(COMPARISONS) + len(CONDITION_CONTROLS)
        and all(isinstance(r, dict) and set(r) == {'comparison', 'path', 'checksums_sha256'} for r in entries)
        and len({r['comparison'] for r in entries}) == len(entries)
        and set(COMPARISONS) <= {r['comparison'] for r in entries} <= set(COMPARISONS + CONDITION_CONTROLS),
        'pilot needs complete A/A and off/count/trace controls with unique known condition controls')
    roots, paths = [], []
    for item in entries:
        require(isinstance(item['path'], str) and Path(item['path']).is_absolute(), 'pilot path must be absolute')
        path = Path(item['path']); require(path.resolve() == path and path.is_dir(), 'pilot path is missing or redirected')
        require(sha((path / 'checksums.json').read_bytes()) == item['checksums_sha256'], 'pilot sealed manifest changed')
        choice = read(path / 'config/selection.json')
        require(choice.get('comparison') == item['comparison'] and choice.get('plan') == plan,
            'pilot frozen selection differs')
        require(read(path / 'prepare.json').get('environment') == environment, 'pilot host differs')
        paths.append(path)
        # Only evidence, not mutable report/output/lock files, participates.
        roots.extend(path / name for name in ('raw', 'config', 'prepare.json', 'checksums.json', 'run.json')
                     if (path / name).exists())
    require(len(set(paths)) == len(paths), 'pilot controls reuse a run directory')
    key = sha(encoded(reference))
    if cache is not None and key in cache:
        before, result = cache[key]
        require_unchanged(roots, before, 'pilot cache')
        return deepcopy(result)
    before = fingerprint(roots)
    runs = []
    for item, path in zip(entries, paths):
        metadata, actual_build, population = collect(path)
        require(actual_build == build and metadata.get('cost_measurement_policy') == 'e06-v1',
            'pilot captured another build or lacks E06 clocks')
        runs.append({'comparison': item['comparison'], 'run_id': metadata['run_id'],
                     'samples': population, 'binding': binding_from_run(path)})
    result = {'schema': 'txplane.e06-measurement-pilot-verification.v1', **expected,
        'reference_sha256': key, 'runs': deepcopy(entries), **assess(runs, build, plan),
        'sample_reuse': False, 'science_pass': False}
    require_unchanged(roots, before, 'pilot verification')
    if cache is not None: cache[key] = (before, deepcopy(result))
    return result


def reference(runs, build, plan, environment):
    """Construct then verify through verify_reference; construction is no verdict."""
    require(set(COMPARISONS) <= set(runs) <= set(COMPARISONS + CONDITION_CONTROLS), 'invalid pilot control selection')
    return {'schema': SCHEMA, 'build_sha256': sha(encoded(build)), 'plan_sha256': sha(encoded(plan)),
        'environment_sha256': sha(encoded(environment)), 'runs': [
            {'comparison': name, 'path': str(Path(runs[name]).resolve()),
             'checksums_sha256': sha((Path(runs[name]) / 'checksums.json').read_bytes())}
             for name in COMPARISONS + CONDITION_CONTROLS if name in runs]}


def main():
    import argparse
    from stage_experiment import select
    from t6_build import check_build
    from t6_scan import write_new
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', required=True, type=Path)
    parser.add_argument('--cells', nargs='*', default=[])
    for name in COMPARISONS: parser.add_argument('--' + name, required=True, type=Path)
    for name in CONDITION_CONTROLS: parser.add_argument('--' + name, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    require(not args.output.exists(), 'pilot output must be new')
    build = check_build(args.build)
    plan = select(read(args.build / 'handoff/plan.json'), args.cells)
    runs = {name: getattr(args, name.replace('-', '_')) for name in COMPARISONS}
    runs.update({name: getattr(args, name.replace('-', '_')) for name in CONDITION_CONTROLS
                 if getattr(args, name.replace('-', '_')) is not None})
    environment = read(runs['reference-aa'] / 'prepare.json')['environment']
    ref = reference(runs, build, plan, environment)
    require(all(not args.output.resolve().is_relative_to(root.resolve())
        for root in [args.build, *runs.values()]), 'pilot output must not modify frozen evidence')
    result = verify_reference(ref, build, plan, environment)
    args.output.mkdir(parents=True)
    write_new(args.output / 'reference.json', ref)
    write_new(args.output / 'verification.json', result)
    print(result['status'])
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__': raise SystemExit(main())
