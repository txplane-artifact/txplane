"""Source-bound completeness of observed paths, separate from residual admission.

The count arm supplies independent Host path multiplicities. The trace arm must
have the same paths, a closed direct Kernel partition, and no unclassified
interval before FULL can be claimed for the observed transaction. Absent paths
are never declared universally unnecessary. This is not proof of unexecuted
branches or future workloads; deployment alone cannot prove invocation paths.
"""
from collections import Counter

from e06_completeness import validate_deployment
from e06_cost import REQUIRED, SITES
from execution_symbol_timing import has_symbol_timing
from stage_stats import validate_counts, validate_stages
from t6_scan import encoded, require, sha

SOURCES = (
    'chain/txplane-chain/src/chain/runner.rs',
    'chain/txplane-chain/src/chain/execution_core.rs',
    'chain/txplane-chain/src/workload_stages.rs',
    'chain/txplane-chain/src/workload_stages/partition.rs',
    'vm/riscv32_vm/src/core/workload_stage.rs',
    'vm/riscv32_vm/src/core/workload_observation/guest.rs',
    'vm/riscv32_vm/src/core/workload_observation/guest/families.rs',
    'vm/riscv32_vm/src/core/workload_observation/guest/caller.rs',
    'kernel/src/entry_abi.rs', 'kernel/src/execution_profile_v4.rs',
    'kernel/src/hcall/context.rs', 'kernel/src/pmp/mod.rs',
    'common/txplane_abi/src/protocol/stable_v1/records/ledger/mod.rs',
    'common/txplane_abi/src/protocol/stable_v1/records/effect/mod.rs',
)


def _bound(sequence, binding):
    require(isinstance(binding, dict), 'mechanism proof requires external binding')
    build, sources, requests = (binding.get(k) for k in ('build', 'source_files', 'requests'))
    require(isinstance(build, dict) and isinstance(sources, dict) and isinstance(requests, dict)
        and all(isinstance(sources.get(name), str) and len(sources[name]) == 64
                and all(c in '0123456789abcdef' for c in sources[name]) for name in SOURCES)
        and sha(encoded(sources)) == build.get('source_files_sha256'), 'mechanism source inventory drift')
    require(all(sequence.get(k) == build.get(k) and isinstance(build.get(k), str)
        for k in ('driver_sha256', 'kernel_sha256')), 'mechanism executed build differs')
    request = requests.get(sequence.get('request_sha256'))
    require(isinstance(request, dict) and sha(encoded(request)) == sequence.get('request_sha256')
        and all(request.get(k) == sequence.get(k) for k in ('cell_id', 'sequence_id', 'kernel_sha256'))
        and encoded(request.get('execution')) == encoded(sequence.get('execution_request')),
        'mechanism request binding drift')
    config = request.get('execution', {}).get('configuration', {})
    require(config == sequence.get('configuration') and not has_symbol_timing(sequence)
        and not sequence.get('diagnostic', False), 'mechanism proof requires matching non-diagnostic configuration')
    symbols = config.get('e06_execution_partition', {}).get('kernel_symbols', {})
    if symbols:
        require(symbols.get('sha256') == build.get('files', {}).get('kernel-symbols.elf'),
            'mechanism Kernel symbol inventory differs from build')
    return build


def _key(sequence):
    return tuple(sequence[k] for k in ('cell_id', 'seed', 'repetition'))


MODE = 'observed-paths-v1'
TIMED_ARMS = ('trace', 'reference-a', 'reference-b', 'retained', 'cold-rebuild',
              'transport-reference', 'direct-copy', 'ipc-copy')


def observe(samples, *, bindings):
    """Compact evidence while raw is already materialized by the run analyzer.

    Intern identical path patterns; store no second copy of spans or timings.
    The returned data is derived evidence, verified again by archive replay.
    """
    require(len(samples) == len(bindings), 'missing/extra mechanism proof bindings')
    evidence = []
    for item, binding in zip(samples, bindings):
        arm, sequence = item['probe'], item['sequence']
        require(arm == 'count' or arm in TIMED_ARMS, 'mechanism proof requires count/timed controls')
        build = _bound(sequence, binding)
        if arm == 'count': validate_counts(sequence)
        costs = validate_stages(sequence) if arm != 'count' else [None] * len(sequence['transactions'])
        deployment = validate_deployment(sequence, binding=binding)
        deploys = {r['transaction_id']: r for r in (deployment or {}).get('transactions', [])}
        patterns, indices, transactions = [], {}, []
        for tx, record, cost in zip(sequence['transactions'], sequence['host_stages']['transactions'], costs):
            receipt = tx['receipt']
            paths = (Counter({r['name']: r['count'] for r in record['counts']}) if arm == 'count'
                     else Counter(span['name'] for span in record['spans']))
            if arm != 'count' and record.get('failure_boundary') is not None:
                paths[record['failure_boundary']['source']] += 1
            proof = deploys.get(receipt['transaction_id'])
            pattern = {'role': tx['role'], 'lifecycle': tx['lifecycle_phase'],
                'receipt': {name: receipt.get(name) for name in ('raw_status', 'native_instructions', 'gas_consumed')},
                'paths': dict(paths), 'deployment': proof['status'] if proof else None}
            if cost is not None:
                pattern.update(partitions=len(record.get('execution_partitions', [])),
                    kernel_unknown=any(r['name'] == 'kernel.unclassified'
                        for part in record.get('execution_partitions', []) for r in part['rows']),
                    unclassified_sites=sorted(name for name, ns in cost.items()
                        if name not in SITES and name != 'guest.execute' and ns > 0),
                    family_sources={name: sorted(site for site in cost if SITES.get(site) == name) for name in REQUIRED})
            digest = sha(encoded(pattern))
            if digest not in indices:
                indices[digest] = len(patterns); patterns.append(pattern)
            transactions.append([receipt['transaction_id'], indices[digest]])
        evidence.append({'schema': 'txplane.e06-mechanism-events.v1', 'key': list(_key(sequence)), 'arm': arm,
            'execution_condition_sha256': sha(encoded({k: v for k, v in sequence['configuration'].items()
                if k not in ('host_stage_probe', 'e06_execution_partition', 'e06_path_proof')})),
            'build_identity': [build.get(k) for k in ('driver_sha256', 'kernel_sha256', 'source_files_sha256')],
            'source_paths': list(SOURCES),
            'registry_sha256': sha(encoded({'sites': SITES, 'families': REQUIRED, 'source_paths': SOURCES})),
            'patterns': patterns, 'transactions': transactions})
    return evidence


def reconcile(evidence, *, details=True):
    """Join derived event summaries from already verified, same-plan runs.

    This is an internal analysis reduction, not an external PASS-file API.
    Every absence remains explicit; no statistical retry or best-pair choice.
    """
    require(evidence, 'missing mechanism evidence')
    pairs, identities, registry = {}, set(), None
    for record in evidence:
        require(record.get('schema') == 'txplane.e06-mechanism-events.v1', 'unknown mechanism events')
        identities.add(tuple(record['build_identity']))
        require(registry is None or registry == record['registry_sha256'], 'mechanism registry drift')
        registry = record['registry_sha256']
        key, arm = tuple(record['key']), (record.get('comparison'), record['arm'])
        require(arm not in pairs.setdefault(key, {}), 'duplicate mechanism proof pair')
        pairs[key][arm] = record
    require(len(identities) == 1, 'mechanism proof mixes builds or sources')
    rows, populations, blockers, invoked = [], {}, set(), False
    for key, pair in sorted(pairs.items()):
        timed = {a: p for a, p in pair.items() if a[1] in TIMED_ARMS}
        if not timed:
            blockers.add('MISSING_TRACE_PAIR'); continue
        counts = [p for a, p in pair.items() if a[1] == 'count']
        by_condition = {p['execution_condition_sha256']: p for p in counts}
        require(len(by_condition) == len(counts), 'duplicate count control for execution condition')
        for (comparison, arm), record in sorted(timed.items(), key=lambda r: str(r[0])):
            count = by_condition.get(record['execution_condition_sha256'])
            if count is not None:
                require(len(count['transactions']) == len(record['transactions']), 'mechanism pair transaction count differs')
            for index, (transaction_id, pattern_id) in enumerate(record['transactions']):
                pattern = record['patterns'][pattern_id]
                issues, actual = [], None
                expected = pattern['paths']
                if count is None:
                    issues.append('SAME_CONDITION_COUNT_UNAVAILABLE' if counts else 'MISSING_COUNT_PAIR')
                else:
                    other_id, other_pattern = count['transactions'][index]
                    other = count['patterns'][other_pattern]
                    require(transaction_id == other_id and all(pattern[k] == other[k] for k in ('role', 'lifecycle', 'receipt')),
                        'mechanism pair business identity differs')
                    actual = other['paths']
                    if actual != expected: issues.append('HOST_PATH_COUNTS_DIFFER')
                if pattern['role'] == 'deploy':
                    if pattern['deployment'] != 'FULL': issues.append('DEPLOYMENT_PATHS_INCOMPLETE')
                elif expected.get('vm.run_to_exit'):
                    invoked = True
                    if pattern['partitions'] != expected['vm.run_to_exit']: issues.append('KERNEL_PATHS_UNOBSERVED')
                    if pattern['kernel_unknown']: issues.append('KERNEL_PATHS_UNCLASSIFIED')
                else:
                    issues.append('INVOKE_EXECUTION_UNOBSERVED')
                if pattern['unclassified_sites']: issues.append('UNCLASSIFIED_INTERVALS')
                sources = pattern['family_sources']
                population_key = (key[0], comparison, arm, pattern['role'], pattern['lifecycle'])
                population = populations.setdefault(population_key, {'cell_id': key[0], 'comparison': comparison,
                    'arm': arm, 'role': pattern['role'], 'lifecycle': pattern['lifecycle'],
                    'transactions': 0, 'complete_transactions': 0, 'host_count_matches': 0,
                    'issues': Counter(), 'unclassified_sites': Counter()})
                population['transactions'] += 1
                population['complete_transactions'] += not issues
                population['host_count_matches'] += actual == expected
                population['issues'].update(issues)
                # Count affected transactions, not ns or another raw payload.
                # The existing per-transaction ledger owns residual durations.
                population['unclassified_sites'].update(pattern['unclassified_sites'])
                if details: rows.append({'cell_id': key[0], 'seed': key[1], 'repetition': key[2], 'arm': arm,
                    'transaction_id': transaction_id, 'role': pattern['role'], 'comparison': comparison,
                    'status': 'PARTIAL' if issues else 'FULL', 'issues': issues,
                    'host_count_match': actual == expected, 'expected_host_counts': expected,
                    'observed_host_counts': actual, 'deployment': pattern['deployment'],
                    'unclassified_sites': pattern['unclassified_sites'], 'family_sources': sources,
                    'applicability': {name: ('OBSERVED' if paths else
                        'NOT_EXERCISED_IN_CLOSED_TRACE' if not issues else 'UNPROVEN') for name, paths in sources.items()}})
    if not invoked: blockers.add('NO_INVOKE_EVIDENCE')
    full = bool(populations) and not blockers and all(
        r['transactions'] == r['complete_transactions'] for r in populations.values())
    return {'schema': 'txplane.e06-mechanism-completeness.v1', 'status': 'FULL' if full else 'PARTIAL',
        'scope': 'observed-source-bound-service-paths', 'all_mechanisms_complete': full,
        'build_identity': list(next(iter(identities))), 'source_paths': list(SOURCES),
        'registry_sha256': registry, 'populations': list(populations.values()),
        **({'transactions': rows} if details else {}), 'blockers': sorted(blockers),
        'limits': ['FULL applies only to these executed paths, never unexecuted branches',
                   'Unobserved families are not claimed universally inapplicable',
                   'Exact path completeness is separate from the unchanged statistical residual gate']}


def analyze(samples, *, bindings, details=True):
    return reconcile(observe(samples, bindings=bindings), details=details)


def apply_coverage(costs, reports):
    """Reduce the summaries during acceptance, without rereading any raw file."""
    groups = {}
    for report in reports:
        evidence = report['costs'].get('mechanism_evidence', [])
        if evidence:
            groups.setdefault(report['plan_sha256'], []).extend(
                {**item, 'comparison': report['comparison']} for item in evidence)
    if not groups:
        return
    proofs = []
    for plan_hash, evidence in sorted(groups.items()):
        proof = reconcile(evidence, details=False); proof['plan_sha256'] = plan_hash; proofs.append(proof)
        for report in reports:
            if report['plan_sha256'] != plan_hash or not report['costs'].get('mechanism_evidence'):
                continue
            for row in report['costs']['coverage_by_cell_arm']:
                population = [r for r in proof['populations'] if r['cell_id'] == row['cell_id'] and r['arm'] == row['arm'] and r['comparison'] == report['comparison']]
                full = bool(population) and not proof['blockers'] and all(
                    r['transactions'] == r['complete_transactions'] for r in population)
                row['completeness'] = 'PROVEN' if full else 'NOT_PROVEN'
                row['scope'] = proof['scope']
                if full:
                    row['status'] = 'FULL'
                    row['applicability'] = ('OBSERVED' if row['sources'] else 'NOT_EXERCISED_IN_CLOSED_TRACE')
            coverage = report['costs']['coverage_by_cell_arm']
            report['costs']['checks']['all_required_mechanisms_fully_attributed'] = bool(coverage) and all(r['status'] == 'FULL' for r in coverage)
            for row in report['costs']['coverage']:
                scopes = [r for r in coverage if r['stage'] == row['stage']]
                if scopes and all(r['status'] == 'FULL' for r in scopes):
                    row.update(status='FULL', scope=proof['scope'])
    costs['mechanism_completeness'] = proofs
    costs['coverage_by_cell_arm'] = [item for report in reports for item in report['costs']['coverage_by_cell_arm']]
    timed = [report for report in reports if report['comparison'] != 'probe-count']
    costs['checks']['all_required_mechanisms_fully_attributed'] = bool(timed) and all(
        report['costs']['checks']['all_required_mechanisms_fully_attributed']
        for report in timed) and any(
        report['costs'].get('mechanism_evidence') for report in reports)
