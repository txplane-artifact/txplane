"""Matched read-only T6 outcomes, NOT a domain-switch-only causal estimate.

Called after the frozen-build collector and independent T6 oracle. Keep the
native receipt differences; never normalize away Gas or security boundaries.
"""
from collections import defaultdict

from measurement import scan_input_type
from t6_scan import VARIANTS, encoded, integer, object_bytes, require, sha


def equal(a, b, message):
    require(encoded(a) == encoded(b), message)


def outcome(sequence, cell):
    """Independent, deliberately narrow oracle: immutable scan returns seven."""
    require(cell['variant'] in ('d1-separate', 'd2-partial'), 'unsupported domain baseline variant')
    fields = ('artifact', 'module', 'function', 'member_count', 'loaded_members', 'dependency_count', 'cross_domain_calls')
    equal([cell[k] for k in fields], VARIANTS[cell['variant']], 'domain baseline topology changed')
    require(cell['calls'] in (1, 8) and type(cell['calls']) is int, 'unsupported scan count')
    require(cell['object_sha256'] == sha(object_bytes(cell['object_bytes'])), 'wrong scan object')
    require(cell['payload_hex'] == cell['calls'].to_bytes(4, 'little').hex(), 'wrong scan payload')
    state = sequence['object_before']
    input_type = scan_input_type(sequence, cell)
    require(state['version'] == 0 and type(state['object_type_id']) is int
            and state['object_type_id'] == input_type and state['owner_account'] == 42
            and state['length'] == cell['object_bytes'] and state['sha256'] == cell['object_sha256'],
            'wrong domain baseline genesis')
    equal(state, sequence['object_after'], 'read-only scan mutated state')
    equal(state, sequence['measurement_start_state']['object'], 'warmup changed scan state')
    terminals = []
    for tx in sequence['transactions']:
        receipt = tx['receipt']
        require(receipt['raw_status'] == 'Committed' and receipt['status'] == 'Committed', 'baseline rejected')
        if tx['role'] == 'deploy':
            require(receipt['instruction_verification'] == 'passed', 'unverified deployment')
            continue
        equal([tx[k] for k in ('module', 'function', 'payload_hex')],
              [cell[k] for k in ('module', 'function', 'payload_hex')], 'wrong baseline target/input')
        require(receipt['returned_hex'] == '07000000' and receipt['failure'] is None, 'wrong scan terminal')
        for key in ('events', 'changed_objects', 'created_objects', 'deleted_objects'):
            equal(receipt[key], [], 'unexpected read-only effects')
        require(receipt['object_effect_count'] == 0, 'read-only object effect')
        equal(receipt['loaded_members'], cell['loaded_members'], 'wrong member closure')
        require(receipt['package_member_count'] == cell['member_count']
                and receipt['dependency_count'] == cell['dependency_count'], 'wrong member/dependency count')
        require(receipt['cross_domain_calls'] == (cell['calls'] if cell['variant'] == 'd1-separate' else 0),
                'actual domain path differs from declaration')
        require(integer(receipt['gas_consumed']) and integer(receipt['native_instructions'], 1), 'missing actual work')
        terminals.append({'role':tx['role'], 'lifecycle':tx['lifecycle_phase'],
            'transaction_id':receipt['transaction_id'], 'status':receipt['raw_status'],
            'returned_hex':receipt['returned_hex'], 'events':receipt['events'], 'failure':receipt['failure'],
            **{k:receipt[k] for k in ('changed_objects', 'created_objects', 'deleted_objects')}})
    require(terminals, 'no real scan invocation')
    return {'before':state, 'after':sequence['object_after'], 'terminals':terminals}


def analyze(samples, plan, policy):
    from e06_cost import cluster_ci, distribution
    require(plan and plan.get('schema') == 'txplane.t6-scan.plan.v1', 'T6 E06 requires its frozen plan')
    arms = sorted({s['probe'] for s in samples})
    expected = {(r['cell_id'], r['seed'], r['repetition'], arm) for r in plan['schedule'] for arm in arms}
    indexed, processes = {}, set()
    for sample in samples:
        seq = sample['sequence']
        require(seq.get('workload_id') == 'W-T6-SCAN', 'mixed E06 baseline workloads')
        key = (seq['cell_id'], seq['seed'], seq['repetition'], sample['probe'])
        require(key in expected and key not in indexed, 'unknown/duplicate domain sample')
        require(seq['process_instance_id'] not in processes, 'domain sequence process reused')
        processes.add(seq['process_instance_id'])
        sampling = plan['sampling']
        equal([tx['role'] for tx in seq['transactions']], ['deploy'] +
            ['warmup']*sampling['warmup_transactions'] + ['measure']*sampling['measured_transactions'],
            'domain sequence roles differ from frozen sampling')
        indexed[key] = seq
    require(set(indexed) == expected, 'missing domain sample')
    cells = {c['id']:c for c in plan['cells']}
    rows, pairs = [], []
    for cell in plan['cells']:
        if cell['variant'] != 'd2-partial':
            continue  # d2-full and d3-static are not this two-member call baseline.
        baseline = f"d1-separate-c{cell['calls']}-b{cell['object_bytes']}"
        require(baseline in cells, 'missing matched separate-domain baseline')
        for scheduled in (r for r in plan['schedule'] if r['cell_id'] == cell['id']):
            for arm in arms:
                key = (scheduled['seed'], scheduled['repetition'], arm)
                separate, same = indexed[(baseline, *key)], indexed[(cell['id'], *key)]
                require(separate['process_instance_id'] != same['process_instance_id'], 'baseline process reused')
                for field in ('configuration', 'kernel_sha256', 'driver_sha256', 'resource_limit', 'measurement_start_state'):
                    equal(separate[field], same[field], f'domain pair {field} differs')
                left, right = outcome(separate, cells[baseline]), outcome(same, cell)
                equal(left, right, 'domain pair read-only outcome differs')
                identity = {'separate_cell':baseline, 'same_cell':cell['id'], 'calls':cell['calls'],
                    'object_bytes':cell['object_bytes'], 'seed':key[0], 'repetition':key[1], 'probe':arm,
                    'separate_process':separate['process_instance_id'], 'same_process':same['process_instance_id']}
                pairs.append({**identity, 'outcome_sha256':sha(encoded(left)),
                    'separate_receipts_sha256':sha(encoded([t['receipt']['canonical_receipt_hex'] for t in separate['transactions']])),
                    'same_receipts_sha256':sha(encoded([t['receipt']['canonical_receipt_hex'] for t in same['transactions']])),
                    'separate_bpa_sha256':separate['bpa_sha256'], 'same_bpa_sha256':same['bpa_sha256'],
                    'outcome_equivalence':'full-for-read-only-scan', 'accounting_policy':'same',
                    'security_scope':'partial', 'single_factor_causal_pair':False,
                    'gas_charged_equal':all(a['receipt']['gas_consumed'] == b['receipt']['gas_consumed']
                        for a,b in zip(separate['transactions'][1:], same['transactions'][1:]))})
                for a, b in zip(separate['transactions'], same['transactions']):
                    if a['role'] == 'deploy': continue  # Different packages; do not normalize deployment.
                    row = {**identity, 'transaction_id':a['receipt']['transaction_id'], 'role':a['role'],
                        'lifecycle':a['lifecycle_phase']}
                    for prefix, tx, seq in (('separate', a, separate), ('same', b, same)):
                        cpu = seq['cost_measurement']['transactions']
                        clocks = {r['transaction_id']:r['thread_cpu_ns'] for r in cpu}
                        require(len(clocks) == len(cpu) and tx['receipt']['transaction_id'] in clocks, 'missing CPU clock')
                        row[prefix+'_wall_ns'] = tx['service_end_ns']-tx['service_start_ns']
                        row[prefix+'_cpu_ns'] = clocks[tx['receipt']['transaction_id']]
                        require(integer(row[prefix+'_wall_ns'], 1) and integer(row[prefix+'_cpu_ns']), 'invalid baseline clock')
                        for field in ('gas_consumed', 'native_instructions', 'cross_domain_calls', 'kcalls', 'hcalls'):
                            row[prefix+'_'+field] = tx['receipt'][field]
                    row['delta_wall_ns'] = row['same_wall_ns']-row['separate_wall_ns']
                    row['delta_cpu_ns'] = row['same_cpu_ns']-row['separate_cpu_ns']
                    rows.append(row)
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[k] for k in ('calls', 'object_bytes', 'probe', 'role', 'lifecycle'))].append(row)
    summaries = []
    for identity, population in sorted(groups.items()):
        clusters = defaultdict(list)
        for row in population:
            clusters[row['separate_process'], row['same_process']].append(row['delta_wall_ns'])
        summaries.append({**dict(zip(('calls', 'object_bytes', 'probe', 'role', 'lifecycle'), identity)),
            'independent_pairs':len(clusters), 'transaction_pairs':len(population),
            'delta_wall_ns':distribution([r['delta_wall_ns'] for r in population]),
            'mean_delta_wall_ci95_ns':cluster_ci(clusters, policy, ['domain-outcome', *identity]),
            'same_wall_ns':distribution([r['same_wall_ns'] for r in population]),
            'separate_wall_ns':distribution([r['separate_wall_ns'] for r in population]),
            'interpretation':'two native call paths; not isolated domain-switch cost'})
    return {'schema':'txplane.e06-domain-baselines.v1', 'status':'READ_ONLY_OUTCOMES_MATCHED' if pairs else 'NOT_SELECTED',
        'baseline_ids':['B-SEPARATE-DOMAIN', 'B-SAME-DOMAIN'], 'comparison_kind':'internal-paired',
        'equivalence_scope':'operation', 'semantic_equivalence':'partial', 'native_semantics_preserved':True,
        'equivalence_dimensions':{'outcome':'full-for-read-only-scan', 'accounting_policy':'same',
            'gas_charged':'actual per-side values, not normalized', 'security_scope':'different'},
        'single_factor_causal_pair':False, 'science_pass':False,
        'pairs':pairs, 'rows':rows, 'summary':summaries,
        'limits':['two BPAs and native entry/call paths differ; not same guest binary',
            'd2-partial group call vs d1-separate KCALL; frame/grant/hook and member counts differ',
            'only immutable scan is matched; failures, mutation and authority equivalence are untested',
            'deployment cost excluded from this matched table but retained in E06 transaction ledger',
            'delta is not pure domain-switch overhead, IPC-copy baseline, zero-copy benefit or security evidence',
            'same-process transactions are clustered by independent process pair; no tail admission here']}
