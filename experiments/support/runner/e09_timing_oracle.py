"""Production E09 admission against a separately executed full functional reference.

The existing three-probe oracles remain unchanged. No observations are invented
for production: exact business projections must match their validated reference.
"""
from copy import deepcopy
import hashlib
import json

from e09_oracle import canonical, exact, verify_data


def verify_reference(raw, case, spec, prices, manifest):
    exact(raw['case_id'], case, 'reference case')
    if case == 'E09-COIN-SPLIT-MERGE':
        from e09_coin_oracle import verify_data as verify_coin
        return verify_coin(raw, spec, prices, manifest)
    exact([v['probe'] for v in raw['variants']], ['off', 'count-only', 'trace'], 'full reference probes')
    if 'module' in spec:
        from e09_scenarios import verify_scenario
        verdict = verify_scenario(raw, spec, manifest)
    elif case == 'E09-COUNTER':
        from e09_counter_oracle import verify_data as verify_counter
        verdict = verify_counter(raw, spec, prices, manifest)
    else:
        verdict = verify_data(raw, spec, prices, manifest)
    return verdict


def verify(raw, case, spec, manifest, reference, backend):
    exact(raw['case_id'], case, 'case')
    exact([v['probe'] for v in raw['variants']], ['off'], 'production probe inventory')
    config = raw['configuration']
    for field, value in dict(schema='txplane.e09.service-timing.v1', memory_backend=backend,
                             diagnostics_compiled=False, backend_only=True, progress_logging=False,
                             backend_reporting='0', window='TransactionRunner::run_next',
                             formal_loop='host-bounded-segment' if backend == 'host-mmu' else 'reference-with-step-quiet').items():
        exact(config[field], value, 'production configuration: ' + field)
    v, expected = raw['variants'][0], reference['variants'][0]
    exact((v['observer_attached'], v['controller_attached']), (False, False), 'no attached observers')
    for key, filename in [('bpa_sha256', 'smoke.bpa'), ('kernel_sha256', 'kernel.elf')]:
        exact(v['deployment'][key], manifest['artifacts'][filename], 'deployed artifact')
    exact(v['deployment']['receipt']['status'], 'Committed', 'deployment')
    exact(v['deployment'].get('members'), expected['deployment'].get('members'), 'deployed member identities')
    exact(v['initial'], expected['initial'], 'initial ledger')
    exact(v['final'], expected['final'], 'final ledger')
    rows = v['transactions']
    exact([r['name'] for r in rows], [step['name'] for step in spec['steps']], 'complete business sequence')
    projection = [canonical(row) for row in rows]
    exact(projection, [canonical(row) for row in expected['transactions']], 'validated business, wire, Gas and rollback')
    exact([row.get('clock') for row in rows],
          [row.get('clock') for row in expected['transactions']], 'trusted clock sequence')
    for row in rows:
        exact(row['observation'], None, 'no trace')
        exact(row['probe_counts'], None, 'no count observer')
        if type(row['elapsed_ns']) is not int or row['elapsed_ns'] <= 0:
            raise ValueError('invalid service interval')
        if 'start_ns' in row:
            exact(row['end_ns']-row['start_ns'], row['elapsed_ns'], 'service interval arithmetic')
    return dict(semantic_sha256=hashlib.sha256(json.dumps(projection, sort_keys=True).encode()).hexdigest(),
                operations=[dict(operation=r['name'], status=r['receipt']['status'],
                                 gas=r['receipt']['gas'], elapsed_ns=r['elapsed_ns']) for r in rows])


def check_mutations(raw, *args):
    """Exercise admission with real production output; never publish mutated samples."""
    verify(raw, *args)
    changes = {
        'wrong-case': lambda x: x.__setitem__('case_id', 'E09-WRONG'),
        'observation-build': lambda x: x['configuration'].__setitem__('diagnostics_compiled', True),
        'backend': lambda x: x['configuration'].__setitem__('memory_backend', 'wrong'),
        'progress': lambda x: x['configuration'].__setitem__('progress_logging', True),
        'backend-log': lambda x: x['configuration'].__setitem__('backend_reporting', '1'),
        'wrong-window': lambda x: x['configuration'].__setitem__('window', 'whole-process'),
        'wrong-loop': lambda x: x['configuration'].__setitem__('formal_loop', 'formal-specialized-quiet'),
        'missing-step': lambda x: x['variants'][0]['transactions'].pop(),
        'extra-probe': lambda x: x['variants'].append(deepcopy(x['variants'][0])),
        'observer': lambda x: x['variants'][0].__setitem__('observer_attached', True),
        'artifact': lambda x: x['variants'][0]['deployment'].__setitem__('bpa_sha256', '0'*64),
        'gas': lambda x: x['variants'][0]['transactions'][0]['receipt'].__setitem__('gas', -1),
        'trace': lambda x: x['variants'][0]['transactions'][0].__setitem__('observation', {}),
        'count': lambda x: x['variants'][0]['transactions'][0].__setitem__('probe_counts', {}),
        'zero-time': lambda x: x['variants'][0]['transactions'][0].__setitem__('elapsed_ns', 0),
        'final-ledger': lambda x: x['variants'][0].__setitem__('final', {}),
    }
    if 'members' in raw['variants'][0]['deployment']:
        changes['member-identity'] = lambda x: x['variants'][0]['deployment'].__setitem__('members', {})
    if any('clock' in row for row in raw['variants'][0]['transactions']):
        changes['trusted-clock'] = lambda x: next(row for row in x['variants'][0]['transactions'] if 'clock' in row).__setitem__('clock', None)
    rejected = []
    for name, change in changes.items():
        value = deepcopy(raw)
        change(value)
        try:
            verify(value, *args)
        except (ValueError, KeyError, TypeError, IndexError):
            rejected.append(name)
        else:
            raise ValueError('production gate accepted mutation: ' + name)
    return dict(status='pass', count=len(rejected), rejected=rejected)
