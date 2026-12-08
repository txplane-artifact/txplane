"""OPT-012 R05 preregistration. No build, artifact scan or transaction on import."""
from e07_mixed_compute import matrix

CASE = 'E07-SEMANTIC-PLACEMENT-FUNC'
PLACEMENTS = ('kernel-builtin', 'kernel-module', 'host-reference')
COMPARISONS = (('kernel-builtin', 'host-reference'),
               ('kernel-module', 'kernel-builtin'),
               ('kernel-module', 'host-reference'))
# Same frozen rotation as G4: A/C/B denote builtin/module/Host.
ORDERS = ('ACB', 'CBA', 'BAC', 'BCA', 'ABC', 'CAB', 'ACB', 'CBA', 'BAC', 'BCA')
ROUTES = dict(A=PLACEMENTS[0], C=PLACEMENTS[1], B=PLACEMENTS[2])
DIAGNOSTICS = ((64, 1, 1), (1024, 1, 1), (65536, 1, 1),
               (1048576, 1, 1), (1024, 4096, 1), (1024, 1, 64))


def coin_scenarios():
    base = [dict(id=f'COIN-{op}-{n}', family='coin', operation=op, N=n)
            for op in ('transfer', 'split', 'merge') for n in (1, 8, 64)]
    base.append(dict(id='COIN-fib-1', family='coin', operation='fib', N=1))
    return base + [dict(id=f'COIN-reuse-{topology}-{n}', family='coin',
                        operation='split-use-merge', topology=topology, N=n)
                   for topology in ('local', 'cross-domain') for n in (1, 8)]


def synthetic_scenarios():
    return [dict(point, id=point['id'].replace('MIX-', 'FUNCTION-'),
                 family='synthetic-function') for point in matrix()]


def roles(profile, sampling_revision=1):
    if profile not in ('quick', 'paper'):
        raise ValueError('R05 profile must be quick or full')
    if type(sampling_revision) is not int or sampling_revision not in (1, 2):
        raise ValueError('unknown G4 sampling revision')
    return ['cold'] + (['warmup'] * 2 if profile == 'paper' else []) + \
        ['measure'] * ((100 if sampling_revision == 1 else 20) if profile == 'paper' else 1)


def registration(profile='paper', sampling_revision=2):
    revision = sampling_revision if profile == 'paper' else 1
    role_list = roles(profile, revision)
    blocks = 10 if profile == 'paper' else 1
    coin, synthetic = coin_scenarios(), synthetic_scenarios()
    return dict(schema=f'txplane.e07.g4-r05-plan.v{revision}', case_id=CASE,
        **(dict(sampling_revision=2) if revision == 2 else {}),
        status='PLAN_NOT_MEASUREMENT', profile=profile,
        coin=coin, synthetic=synthetic, placements=PLACEMENTS,
        legacy_coin_cells=30, coin_sequence_cells=12, synthetic_cells=114,
        independent_blocks=blocks, roles=role_list,
        placement_order=[[ROUTES[c] for c in order] for order in ORDERS[:blocks]],
        comparisons=COMPARISONS, diagnostic_points=DIAGNOSTICS,
        bootstrap=dict(unit='independent rotation block', repetitions=10000, seed=0,
                       interval='pointwise paired 95%; not simultaneous curve coverage'),
        planned_timing_transactions=(len(coin)+len(synthetic))*3*blocks*len(role_list),
        capacity_policy='Retain every endpoint; runtime-proven capacity rejection is a separate table with null TPS. Never increase a single placement budget.',
        formal_prerequisites=['clean common source', 'same-source strict regression',
            'functional and capacity admission', 'off/trace agreement',
            'same-mechanism calibration', 'frozen configuration and artifacts'],
        formal_timing_eligible=False)
