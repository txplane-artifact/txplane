"""Mutate real raw evidence; synthetic observations never become business evidence."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import e09_cases
from e09_oracle import verify_data
from e08_adapter import artifacts_for


def check_run(run):
    config=json.loads((run/'config/effective.json').read_text())
    _,manifest=artifacts_for(run,config['e09'])
    inputs=run/'config/inputs'
    case = config['case']['id']
    if case in e09_cases.SCENARIOS:
        from e09_scenarios import check_mutations
        spec = json.loads((inputs/e09_cases.specification(case)).read_text())
        raw = json.loads(next((run/'raw').glob('*/result.json')).read_text())
        return check_mutations(raw, spec, manifest)
    if case=='E09-COIN-SPLIT-MERGE':
        from e09_coin_selftest import check
        return check(run,manifest,inputs)
    counter=config['case']['id']=='E09-COUNTER'
    name='counter' if counter else 'transfer'
    verifier=verify_data
    if counter:
        from e09_counter_oracle import verify_data as verifier
    from e09_sampling import for_run
    spec=for_run(run,config)
    prices=json.loads((inputs/'experiments/e01-functional/expected/w-smoke-v1.json').read_text())
    raw=json.loads(next((run/'raw').glob('*/result.json')).read_text())
    verifier(raw,spec,prices,manifest)
    changes = {
        'quantity':lambda v:v['variants'][0]['transactions'][0]['after']['objects'][0]['value']['bytes'].__setitem__(0,0),
        'owner':lambda v:v['variants'][0]['transactions'][0]['after']['objects'][0]['value'].__setitem__('owner','account:42'),
        'version':lambda v:v['variants'][0]['transactions'][0]['after']['objects'][0]['value'].__setitem__('version',0),
        'fee':lambda v:v['variants'][0]['transactions'][0]['receipt']['fee'].__setitem__('amount',0),
        'input-caller':lambda v:v['variants'][0]['transactions'][0]['transaction_bytes'].__setitem__(21,0),
        'missing-recovery':lambda v:v['variants'][0]['transactions'].pop(),
        'probe-off':lambda v:v['variants'][0].__setitem__('observer_attached',True),
        'steady-window':lambda v:v['variants'][0].__setitem__('steady_end_ns',0),
        'artifact':lambda v:v['variants'][0]['deployment'].__setitem__('bpa_sha256','0'*64),
        'partial-commit':lambda v:next(row for row,step in zip(v['variants'][0]['transactions'],spec['steps']) if step['expect']=='panic')['receipt'].__setitem__('changed',[101]),
    }
    changes.update({
        'timed-body-capture':lambda v:v['timed_sequence'].__setitem__('per_transaction_body_capture',True),
        'timed-service-clock':lambda v:v['timed_sequence']['transactions'][3].__setitem__('service_start_ns',0),
        'timed-fee-drift':lambda v:v['timed_sequence']['transactions'][3]['receipt']['fee'].__setitem__('amount',0),
        'timed-continuity':lambda v:v['timed_sequence']['final']['gas'][0].__setitem__('version',0),
    })
    if counter and spec.get('authorization_inputs'):
        positions={step['name']:i for i,step in enumerate(spec['steps'])}
        def attack_row(v,name):
            return v['variants'][0]['transactions'][positions[name]]
        changes.update({
            'foreign-state':lambda v:attack_row(v,'foreign-object')['after']['objects'][1]['value']['bytes'].__setitem__(8,0),
            'stale-input-version':lambda v:attack_row(v,'stale-input')['transaction_bytes'].__setitem__(-2,1),
            'early-fee':lambda v:attack_row(v,'direct-bound-state')['receipt'].__setitem__('gas',1),
            'authorization-recovery':lambda v:attack_row(v,'recovery-foreign-object')['after']['objects'][0]['value']['bytes'].__setitem__(8,0),
        })
    if 'count-only' in spec.get('probe_modes',[]):
        changes.update({
            'missing-count-mode':lambda v:v['variants'].pop(1),
            'count-observer':lambda v:v['variants'][1].__setitem__('observer_attached',True),
            'count-evidence':lambda v:v['variants'][1]['transactions'][0].__setitem__('probe_counts',None),
            'count-transaction':lambda v:v['variants'][1]['transactions'][0]['probe_counts']['transactions'][0].__setitem__('transaction_id',999),
            'trace-drift':lambda v:v['variants'][-1]['transactions'][0]['receipt'].__setitem__('gas',1),
        })
    rejected=[]
    for name,mutate in changes.items():
        value=deepcopy(raw);mutate(value)
        try: verifier(value,spec,prices,manifest)
        except (ValueError,KeyError,TypeError,IndexError): rejected.append(name)
        else: raise ValueError('business oracle accepted '+name)
    return dict(status='pass',count=len(rejected),tests=rejected)


if __name__=='__main__':
    print(json.dumps(check_run(Path(sys.argv[1]))))
