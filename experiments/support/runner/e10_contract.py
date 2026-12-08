"""OPT-012 R10 strong-scaling protocol and paired independent-block statistics."""
from collections import defaultdict
import statistics

CORES = (1, 4, 8, 12, 16, 20, 32)
BACKENDS = {'software-mmu': 'threads', 'host-mmu': 'processes'}
CASES = ('E10-EQUIVALENCE', 'E10-SCALING', 'E10-CONTENTION')


def require(value, message):
    if not value: raise ValueError('E10: ' + message)


def cells(points=CORES):
    diagnostic = min(8, points[-1])
    require(diagnostic in points, 'contention and model controls need a matching scaling baseline')
    rows = []
    def add(kind, workload, backend, model, cores, rate=0):
        mode = 'serial' if kind == 'serial' else 'parallel'
        rows.append(dict(id=f'{workload}-{backend}-{mode}-{model}-n{cores:02}-p{rate:g}',
                         kind=kind, workload=workload, backend=backend, model=model,
                         cores=cores, mode=mode, conflict_rate=rate, hot_objects=4,
                         object_bytes=4096 if workload == 'object-update' else None))
    for workload in ('minimal', 'object-update'):
        for backend, model in BACKENDS.items():
            for cores in points: add('scaling', workload, backend, model, cores)
            add('serial', workload, backend, 'threads', 1)
    for backend, model in BACKENDS.items():
        for rate in (.25, .5, .75, 1): add('contention', 'object-update', backend, model, diagnostic, rate)
        add('model-diagnostic', 'object-update', backend, 'processes' if model == 'threads' else 'threads', diagnostic)
    require(len(rows) == len({r['id'] for r in rows}) == 4 * len(points) + 14, 'matrix denominator differs')
    return rows


def plan(profile, *, legacy=False, stable_restore=True, host=None):
    require(profile in ('quick', 'paper'), 'unsupported profile')
    blocks, count = (10, 2000) if profile == 'paper' else (1, 16)
    points = CORES
    if host is not None:
        from e10_topology import ADAPTIVE, profile as host_profile
        require(not legacy and stable_restore and host == host_profile(host['inventory']), 'invalid recorded host layout')
        points = host['points']
    matrix = cells(points)
    jobs = []
    for block in range(blocks):
        # Complete preregistered rotation; every cell appears exactly once.
        rotation = matrix[block % len(matrix):] + matrix[:block % len(matrix)]
        if block % 2: rotation = list(reversed(rotation))
        if not legacy:
            # Alternate which partition leads. Keep every paired cell in its own
            # registered block, with the original rotation inside each partition.
            rotation.sort(key=lambda cell: (cell['cores'] == points[-1]) != bool(block % 2))
        for ordinal, cell in enumerate(rotation):
            jobs.append(dict(block=block, ordinal=ordinal, cell=cell['id'], count=count))
    result = dict(schema='txplane.e10.protocol.v1', profile=profile, blocks=blocks,
        transactions_per_cell=count, cells=matrix, jobs=jobs, pgo=True,
        training=dict(workloads=['minimal','object-update'], models=['threads','processes'],
                      equal_workload_transactions=True, equal_model_rounds=True, seed=1847),
        measurement=dict(seed=42, thermal_state='warm', window_size=64, ledger_shards=64,
                         version_mode='ordered-version', independent_gas=True),
        cpu_budget='N distinct physical cores shared by coordinator and every execution worker',
        bootstrap=dict(draws=10000, seed=0, interval=.95, independent_unit='rotation-block'),
        limit='2000-transaction strong-scaling batch; not saturated node throughput')

    if not legacy:
        from e10_host_policy import NAME
        result.update(schema='txplane.e10.protocol.v2', host_policy=NAME)
        if stable_restore:
            result.update(schema='txplane.e10.protocol.v3', irq_restore='one-stable-irqbalance-interval')
    if host is not None:
        result.update(schema='txplane.e10.protocol.v4', host_policy=ADAPTIVE, host=host)
    return result


def native_plan(profile):
    from e10_topology import discover
    return plan(profile, host=discover())


def frozen_plan(protocol):
    if protocol.get('schema') == 'txplane.e10.protocol.v4':
        return plan(protocol['profile'], host=protocol['host'])
    return plan(protocol['profile'], legacy=protocol.get('schema') == 'txplane.e10.protocol.v1',
                stable_restore=protocol.get('schema') != 'txplane.e10.protocol.v2')


def summarize(protocol, rows):
    from e07_stats import paired
    require(protocol == frozen_plan(protocol), 'frozen protocol changed')
    jobs = {(j['block'],j['cell']):j for j in protocol['jobs']}
    require(len(rows) == len(jobs), 'missing/extra samples')
    observed = {}
    for row in rows:
        key = (row['block'], row['cell'])
        require(key in jobs and key not in observed, 'unknown/duplicate block cell')
        require(row['committed'] == jobs[key]['count'] and row['rejected'] == 0 and row['elapsed_ns'] > 0,
                'unsuccessful transactions cannot enter successful TPS')
        observed[key] = row['committed'] * 1e9 / row['elapsed_ns']
    paper = protocol['profile'] == 'paper'
    def values(cell): return [observed[(b,cell)] for b in range(protocol['blocks'])]
    estimates = []; comparisons = []
    for cell in protocol['cells']:
        identity = cell['id']; data = values(identity)
        estimates.append(dict(cell=identity, tps=paired(data, paper), block_tps=data))
        if cell['kind'] == 'serial': continue
        references = [r for r in protocol['cells'] if r['workload']==cell['workload']
                      and r['backend']==cell['backend'] and r['conflict_rate']==0 and
                      (r['kind']=='serial' or r['kind']=='scaling' and r['cores']==1)]
        if cell['kind']=='model-diagnostic':
            references = [r for r in protocol['cells'] if r['kind']=='scaling' and
                          r['workload']==cell['workload'] and r['backend']==cell['backend'] and r['cores']==cell['cores']]
        for reference in references:
            comparisons.append(dict(cell=identity, reference=reference['id'],
                ratio=paired([a/b for a,b in zip(data, values(reference['id']))], paper)))
    return dict(schema='txplane.e10.statistics.v1', status='PASS', samples=len(rows),
        formal_sampling=paper, cells=estimates, comparisons=comparisons,
        statistics=protocol['bootstrap'], publication_ready=False)
