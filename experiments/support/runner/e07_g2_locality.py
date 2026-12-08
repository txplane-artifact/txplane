"""Registered G2 write locality. The same business trace drives all three transports."""
from collections import Counter
from itertools import groupby

from e05_experiment import require

WORKLOAD = 'range-rmw-write-locality-v2'
FEATURE = 'g2-locality-v2'
PATTERN = 'cycle-windows'
ON_DEMAND = 'page-operations-on-crossings-v1'
BANK = 128 * 1024
PAGE = 4096
MIB = 1024 * 1024
MODES = ('copy', 'cow', 'handoff')
# Six consecutive blocks give every transport each ordering twice at every point.
ORDERS = (('copy','cow','handoff'), ('cow','handoff','copy'), ('handoff','copy','cow'),
          ('handoff','cow','copy'), ('copy','handoff','cow'), ('cow','copy','handoff'))
CELL = ('size', 'calls', 'write_bytes', 'distinct_windows')


def geometry(size, calls, width, windows, seed, transaction):
    bank = min(BANK, size)
    require(size in (65536, 262144, MIB) and calls in (1, 2, 4, 8, 16)
            and width >= PAGE and width % PAGE == 0 and 1 <= windows <= calls
            and calls % windows == 0 and width * windows <= bank
            and 1 <= seed <= 0xffffffff and transaction >= 1, 'invalid locality geometry')
    base = (((seed + transaction - 2) & 0xffffffff) % (size // bank)) * bank
    return base, base + width * windows, calls // windows


def series():
    # S sweep uses 8 KiB per call so even a 64 KiB object has eight fresh windows.
    return {
        'locality': [(MIB, 8, 16384, windows) for windows in (8, 4, 1)],
        'size': [(size, 8, 8192, 8) for size in (65536, 262144, MIB)],
        'calls': [(MIB, n, BANK // n, n) for n in (1, 2, 4, 8, 16)],
    }


def cells():
    return [dict(zip(CELL, key), pattern=PATTERN)
            for key in dict.fromkeys(k for line in series().values() for k in line)]


def key(row):
    return tuple(int(row[k]) for k in CELL)


def page_planning(probe):
    counts = probe['opt008']['counts']
    return {k:counts.get(k, 0) for k in ('prepare_calls','prepared_list_rebuilds','physical_preflight_pages')}


def verify_page_work(probe, mode, size):
    counts = probe['counts']
    planning = page_planning(probe)
    projected = counts['crossings'] * (size // PAGE)
    op_calls = 0 if mode in ('handoff','share') else counts['crossings']
    require(counts['transport_pages'] == projected
            and counts.get('transport_operation_pages') == op_calls * (size // PAGE)
            and planning['prepare_calls'] == op_calls, 'unnecessary or missing transport page plan')
    if mode in ('handoff','share'):
        require(planning['prepared_list_rebuilds'] == planning['physical_preflight_pages'] == 0,
                f'direct {mode} rebuilt or checked a transport page list')


def negative_cells():
    return [(65536, 8, 8192, 8, scenario) for scenario in
            ('user-fail', 'oog', 'fault', 'unauthorized', 'router-write')] + [
                (65536, 8, 8192, 4, 'user-fail'), (65536, 8, 8192, 1, 'user-fail')]


def validate_schedule(spec):
    """Reject one-sided sweeps, unpaired seeds/order and mixed fixtures before running or plotting."""
    require(spec['workload'] == WORKLOAD and spec['matrix'] == 'locality' and spec['semantic'] == 'rw',
            'wrong locality study')
    require(spec.get('transport_planning') == ON_DEMAND, 'current study requires on-demand transport plans')
    profiles = {'check': (1, 0, 1, 'count'), 'equivalence': (1, 0, 1, 'off'), 'quick': (6, 1, 3, 'off'), 'paper': (12, 2, 10, 'off')}
    blocks, warm, measured, probe = profiles[spec['profile']]
    require(set(spec['binaries']) == set(MODES) and
            all(b['expected_probe'] == probe and not b['phase_timing'] for b in spec['binaries'].values()),
            'unmatched transport or observer builds')
    required = {key(c) for c in cells()}
    jobs = spec['jobs']
    require(len({j['id'] for j in jobs}) == len(jobs) and
            all(j.get('pattern') == PATTERN and 'fixture_key' not in j for j in jobs), 'mixed guest or pattern')
    normal = [j for j in jobs if j['scenario'] == 'normal']
    require(len(normal) == len(required) * blocks * len(MODES), 'missing or extra counterfactual')
    seen = set()
    for (block, cell), group in groupby(normal, lambda j: (j['block'], key(j))):
        group = list(group)
        require(0 <= block < blocks and cell in required and (block, cell) not in seen, 'unexpected cell')
        require(tuple(j['variant'] for j in group) == ORDERS[block % len(ORDERS)], 'unbalanced transport order')
        require(all((j['seed'], j['warmup_transactions'], j['measured_transactions'])
                    == (1 + block % 3, warm, measured) for j in group), 'unmatched trial')
        seen.add((block, cell))
    actual = Counter((*key(j), j['scenario'], j['variant']) for j in jobs if j['scenario'] != 'normal')
    require(actual == Counter((*c, m) for c in negative_cells() for m in MODES), 'missing rollback or rights check')
    require(all((j['block'], j['seed'], j['warmup_transactions'], j['measured_transactions']) == (0,1,0,1)
                for j in jobs if j['scenario'] != 'normal'), 'unmatched failure/recovery')
