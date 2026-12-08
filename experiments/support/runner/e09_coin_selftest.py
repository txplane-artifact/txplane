"""Tamper with native Coin evidence; no synthetic record receives experiment credit."""
from copy import deepcopy
import json
from e09_coin_oracle import verify_data


def check(run, manifest, inputs):
    from e09_sampling import for_run
    spec=for_run(run)
    prices=json.loads((inputs/'experiments/e01-functional/expected/w-smoke-v1.json').read_text())
    raw=json.loads(next((run/'raw').glob('*/result.json')).read_text())
    verify_data(raw,spec,prices,manifest)
    def source(value):
        return value['scales'][0]['variants'][0]['transactions'][0]['after']['objects'][-1]['value']
    def failed(value):
        return next(row for row,step in zip(value['scales'][0]['variants'][0]['transactions'],spec['steps'])
                    if step['operation']==31)
    changes={
        'uid':lambda v:source(v)['bytes'].__setitem__(0,source(v)['bytes'][0]^1),
        'amount':lambda v:source(v)['bytes'].__setitem__(32,source(v)['bytes'][32]^1),
        'owner':lambda v:source(v).__setitem__('owner','account:43'),
        'partial-commit':lambda v:failed(v)['receipt'].__setitem__('changed',[10000]),
        'leaked-child':lambda v:v['scales'][0]['variants'][0]['transactions'][0]['receipt'].__setitem__('created',[10001]),
        'missing-recovery':lambda v:v['scales'][1]['variants'][0]['transactions'].pop(),
        'timed-capture':lambda v:v['scales'][0]['timed_sequence'].__setitem__('per_transaction_body_capture',True),
        'steady-clock':lambda v:v['scales'][1]['timed_sequence'].__setitem__('steady_end_ns',0),
    }
    rejected=[]
    for name, mutate in changes.items():
        value=deepcopy(raw);mutate(value)
        try:verify_data(value,spec,prices,manifest)
        except (ValueError,KeyError,TypeError,IndexError):rejected.append(name)
        else:raise ValueError('Coin oracle accepted '+name)
    return dict(status='pass',count=len(rejected),tests=rejected)
