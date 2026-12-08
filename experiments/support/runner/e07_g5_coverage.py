"""Index accepted G5 raw by actual payload/history; never rename historical raw."""
import argparse
import json
from pathlib import Path
from e07_g5_historical import frames
from e07_g5_p0 import ROOT, sha, write
from e07_g5_scenarios import validate_scene, coverage
from t6_scan import require

BASE=ROOT/'experiments/results/E07/quick'
PRIOR={
    'P0': [('baseline-reclaim',BASE/'e07-g5-20261022-p0-real-guest-v1')],
    'P1': [(p,BASE/'e07-g5-20261022-p1-small-guest-v2'/p) for p in ('retain','reclaim')],
    'P2': [(p,BASE/'e07-g5-20261022-p2-ancestor-guest-v3'/p) for p in ('retain','reclaim')],
}


def index(p3,p4=None):
    groups={**PRIOR,'P3':[(p+'-'+d,s) for p in ('retain','reclaim') for d in ('allow','deny')
                        for s in p3.glob('*-'+p+'-'+d)]}
    require(len(groups['P3'])==4,'missing P3 backing/decision matrix')
    result={}
    for phase,sides in groups.items():
        entries=[]
        for policy,path in sides:
            req=json.loads((path/'request.json').read_text());seq=json.loads((path/'output.json').read_text())
            require(seq['request_sha256']==sha(path/'request.json') and seq['terminal_status']=='completed',
                    'historical raw request/terminal differs')
            require(len(req['steps'])==len(seq['transactions'])-1,'historical transactions truncated')
            seen={}
            for i,(step,row) in enumerate(zip(req['steps'],seq['transactions'][1:])):
                require(row['payload_hex']==step['payload_hex'],'actual payload differs from request')
                identity=validate_scene(step,row['receipt'],frames(row['receipt']['workload_observation']))
                repeat=seen.get(identity['argument'],0);seen[identity['argument']]=repeat+1
                if phase=='P3':
                    purposes=json.loads((path/'scene-plan.json').read_text())['purposes'];purpose=purposes[i]
                else:
                    purpose=('historical same-process ledger/Factory continuity repeat; indexed from immutable raw'
                             if repeat else 'historical '+phase+' correctness/capacity admission; indexed from immutable raw')
                entries.append(dict(scene=identity,policy=policy,transaction_id=row['receipt']['transaction_id'],
                    repeat_index=repeat,purpose=purpose,raw=str(path.relative_to(ROOT)),
                    request_sha256=sha(path/'request.json'),output_sha256=sha(path/'output.json')))
        result[phase]=dict(coverage=coverage(entries),runs=entries,
            by_policy={p:coverage([r for r in entries if r['policy']==p]) for p,_ in sides})
    empty=coverage([])
    result['P4']=dict(coverage=empty,status='uncovered: terminal classes, two-side N64 and pressure/retry pending')
    if p4 is not None:
        verification=json.loads((p4/'verification.json').read_text())
        plan=json.loads((p4/'plan.json').read_text())
        require(verification['status']=='PASS' and plan['mode']=='quick' and len(plan['cells'])==10,'P4 full quick not accepted')
        entries=[]
        for name in plan['cells']:
            path=p4/name;req=json.loads((path/'request.json').read_text());seq=json.loads((path/'output.json').read_text())
            cell=json.loads((path/'cell-plan.json').read_text())
            require(seq['request_sha256']==sha(path/'request.json') and seq['terminal_status']=='completed','P4 request differs')
            for repeat,(step,row,purpose) in enumerate(zip(req['steps'],seq['transactions'][1:],cell['purposes'])):
                identity=validate_scene(step,row['receipt'],frames(row['receipt']['workload_observation']))
                require(identity==cell['scene'] and identity['slug'] in name,'P4 scene name differs from actual N/D')
                entries.append(dict(scene=identity,policy=cell['policy'],transaction_id=row['receipt']['transaction_id'],
                    repeat_index=repeat,purpose=purpose,raw=str(path.relative_to(ROOT)),request_sha256=sha(path/'request.json'),output_sha256=sha(path/'output.json')))
        result['P4']=dict(coverage=coverage(entries),runs=entries,
            by_policy={p:coverage([r for r in entries if r['policy']==p])for p in ('retain','reclaim')},
            status='full quick accepted; terminal/pressure/retry categories recorded separately in P4 acceptance')
    result['P5']=dict(coverage=empty,status='uncovered: probe equivalence and formal performance pending')
    return dict(schema='txplane.e07.g5.scene-coverage.v1',
        rule='identity derives from actual u32 payload plus receipt call count and complete Frame parent topology; immutable old names retained',
        phases=result,formal_performance_sampling=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--p3',type=Path,required=True);p.add_argument('--p4',type=Path);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();write(a.output,index(a.p3.resolve(),a.p4.resolve() if a.p4 else None))
