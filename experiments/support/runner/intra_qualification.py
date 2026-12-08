"""Native serial/concurrent controls for a frozen intra-experiment schedule.

Ten prospective pairs; every native group/arm must satisfy the existing ±1%
policy. No automatic retry or shortened paper protocol. Qualification is an
explicit preparation task and can be reused; normal execution never launches it.
"""
import argparse
import json
import math
import os
from pathlib import Path
import time

from calibration_policy import policy, decide
from component_reuse import sha, write
from e07_stats import paired
from performance_host import exclusive, lease_environment
from process_budget import run

SCHEMA = 'txplane.intra-qualification.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def windows(value):
    """Native invocation envelopes, never the enclosing build/collection time."""
    result = []
    if isinstance(value, dict):
        if 'host_before' in value and 'host_after' in value:
            a,b = value['host_before'].get('unix_ns'), value['host_after'].get('unix_ns')
            if type(a) is int and type(b) is int and a < b:
                result.append((a,b))
        for child in value.values():
            result.extend(windows(child))
    elif isinstance(value, list):
        for child in value:
            result.extend(windows(child))
    return result


def reference_path(ref, root=None):
    path = Path(ref["path"])
    if not path.is_absolute():
        require(root is not None and ".." not in path.parts, "relative control needs its sealed root")
        path = Path(root) / path
    return path


def evaluate(pairs, identity, *, cache=None, root=None):
    require(len(pairs)==10, 'exactly ten preregistered native control pairs required')
    cache = {} if cache is None else cache
    measurements = {}
    for pair in pairs:
        values = []
        for arm in ('serial','parallel'):
            ref = pair[arm]
            path = reference_path(ref, root)
            key = (str(path), ref['sha256'])
            if key not in cache:
                require(sha(path)==ref['sha256'], 'native control execution changed')
                record = json.loads(path.read_text())
                plan_path = path.parent/'plan.json'
                require(sha(plan_path)==record['plan_sha256'], 'native control plan changed')
                plan = json.loads(plan_path.read_text())
                from intra_execution import read_plan
                require(read_plan(path.parent.parent.parent, plan['name']) == plan, 'invalid control schedule')
                cache[key] = record, plan
            record, plan = cache[key]
            require(plan['identity']==identity and plan['mode']=='control-'+arm,
                    'different native workload/artifacts/CPU assignment in control')
            require(plan['concurrent'] == (arm == 'parallel'), 'wrong control execution mode')
            require(record['outcome']=='finished' and not record['failures'] and not record['uncompleted_indices'],
                    'incomplete native controls')
            require(not record.get('resumed_from'), 'resumed controls do not prove the frozen concurrent mix')
            require([r['index'] for r in record['results']]==list(range(len(plan['units']))),
                    'missing or duplicate native control unit')
            native = {}
            intervals=[]
            selected=record['results']
            if 'index' in ref:
                require(type(ref['index']) is int and 0<=ref['index']<len(selected),'invalid control unit index')
                selected=[selected[ref['index']]]
            for row in selected:
                actual=row['value']; cpu=plan['cpus'][row['index']]
                require(row['cpu']==actual['cpu']==cpu, 'control CPU differs')
                for name,value in actual['metrics'].items():
                    require(type(value) in (int,float) and math.isfinite(value) and value>0, 'invalid native metric')
                    native[(str(row['index'])+'/' if 'index' not in ref else '')+name]=value
                observed=windows(actual['value'])
                require(all(actual['started_ns']<=a<b<=actual['finished_ns'] for a,b in observed),
                        'native window is outside its scheduled unit')
                intervals.extend((cpu,a,b) for a,b in observed)
            require(native, 'no native service-window metrics in control')
            if arm=='parallel':
                others=[(r['cpu'],a,b) for r in record['results'] for a,b in windows(r['value']['value'])]
                require(any(c!=d and max(a,x)<min(b,y)
                    for c,a,b in intervals for d,x,y in others), 'native invocations did not overlap')
            values.append(native)
        require(values[0].keys()==values[1].keys(), 'native control metric population differs')
        if measurements:
            require(measurements.keys()==values[0].keys(), 'control coverage changed between pairs')
        for name in values[0]:
            measurements.setdefault(name,[]).append((values[1][name]/values[0][name]-1)*100)
    decisions={name:decide(paired(v,True,expected_blocks=10),policy()) for name,v in measurements.items()}
    return dict(status='PASS' if all(v['status']=='PASS' for v in decisions.values()) else 'NOT_EQUIVALENT',
                metrics=decisions, policy=policy())


def admission(path, identity):
    path = path.resolve(); saved=json.loads(path.read_text())
    require(saved['schema']==SCHEMA and saved['policy']==policy(), 'unknown qualification policy')
    matching=[r for r in saved['schedules'] if r['identity']==identity]
    if not matching:
        return dict(path=str(path), sha256=sha(path), identity=identity,
                    decision=dict(status='SERIAL',reason='no matching workload/artifacts/topology/schedule'))
    require(len(matching)==1, 'duplicate qualification identity')
    # Hash all originals and completed native command/replay records outside any
    # measurement window. A stored PASS is never sufficient.
    for name,expected in saved['evidence'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts, 'evidence path escaped qualification')
        require(sha(path.parent/name)==expected, 'qualification original changed: '+name)
    refs = (list(matching[0]['runs'].values()) if matching[0]['method']=='native-block-pairs'
            else [r for pair in matching[0]['pairs'] for r in pair.values()])
    for ref in refs:
        relative = reference_path(ref, path.parent).resolve().relative_to(path.parent).as_posix()
        require(saved['evidence'].get(relative)==ref['sha256'], 'control absent from sealed originals')
    decision=assess_schedule(matching[0], root=path.parent)
    return dict(path=str(path), sha256=sha(path), identity=identity, decision=decision)


def replay_admission(proof, identity):
    require(proof and proof['identity']==identity, 'qualification identity changed')
    # A moved archive may supply the *whole* sealed directory. Do not rewrite
    # any original plan, reference, hash or measured result to relocate it.
    relocated = os.environ.get('TXPLANE_INTRA_QUALIFICATION_ROOT')
    path = Path(relocated)/'qualification.json' if relocated else Path(proof['path'])
    require(sha(path)==proof['sha256'], 'qualification reference changed')
    checked=admission(path, identity)
    require(checked['decision']['status']=='PASS' and
            {k:v for k,v in checked.items() if k!='path'} ==
            {k:v for k,v in proof.items() if k!='path'}, 'parallel execution is not qualified')
    return proof


def assess_schedule(entry, *, root=None):
    if entry['method']=='whole-run-pairs':
        return evaluate(entry['pairs'],entry['identity'],root=root)
    require(entry['method']=='native-block-pairs','unknown control method')
    refs=entry['runs'];plans={}
    for arm in ('serial','parallel'):
        path=reference_path(refs[arm],root);record=json.loads(path.read_text())
        require(sha(path)==refs[arm]['sha256'],'native control changed')
        plans[arm]=json.loads((path.parent/'plan.json').read_text())
        require(plans[arm]['identity']==entry['identity'],'different control scope')
    require(plans['serial']['units']==plans['parallel']['units'] and
            plans['serial']['strata']==plans['parallel']['strata'],'control population differs')
    grouped={}
    for index,key in enumerate(plans['serial']['strata']):
        if key is not None:grouped.setdefault(key,[]).append(index)
    require(grouped and all(len(indices)>=10 for indices in grouped.values()),
            'need ten independent native blocks per declared stratum; no transaction pseudoreplication')
    decisions={};cache={}
    for key,indices in grouped.items():
        # The first ten frozen block indices, fixed before observing a result.
        pairs=[{arm:dict(refs[arm],index=i) for arm in ('serial','parallel')} for i in indices[:10]]
        decisions[key]=evaluate(pairs,entry['identity'],cache=cache,root=root)
    return dict(status='PASS' if all(v['status']=='PASS' for v in decisions.values()) else 'NOT_EQUIVALENT',
                strata=decisions,policy=policy(),selected_indices={k:v[:10] for k,v in grouped.items()})


def qualify(spec, out):
    """Run original native commands plus independent replay in fresh directories.

    Default: two native collections; their first ten *independent blocks* per
    registered condition form the controls. No full protocol is repeated ten
    times merely because it already contains twelve blocks. Short protocols can
    explicitly preregister whole-run-pairs (ten pairs); never expand adaptively.
    """
    out=Path(out).resolve()
    require(not out.exists(), 'preserve existing controls; choose a new output')
    require(spec.get('argv') and spec.get('verify_argv') and spec.get('schedules'), 'native run, replay and schedule paths required')
    require(all('{output}' in ' '.join(spec[k]) for k in ('argv','verify_argv')), 'native commands must use isolated outputs')
    require(all(not Path(p).is_absolute() and '..' not in Path(p).parts for p in spec['schedules']), 'schedule path escaped output')
    method=spec.get('method','native-block-pairs')
    require(method in ('native-block-pairs','whole-run-pairs'),'unknown control budget')
    count=1 if method=='native-block-pairs' else 10
    out.mkdir(parents=True); write(out/'spec.json',spec)
    write(out/'budget.json',dict(method=method,native_collections=2*count,
        independent_pairs_per_condition=10,automatic_expansion=False,
        order='serial then parallel' if count==1 else 'alternating AB/BA by pair',formal_sampling=False))
    schedules={}; evidence={}
    with exclusive() as lease:
        for repeat in range(count):
            for arm in (('serial','parallel') if repeat%2==0 else ('parallel','serial')):
                folder=out/f'pair-{repeat:02}'/arm; folder.mkdir(parents=True)
                target=folder/'native'
                overrides=spec.get('environment',{})
                if os.environ.get('TXPLANE_INTRA_CONTRACT'):
                    require(not any(k.startswith('TXPLANE_INTRA_') or k in ('CARGO_BUILD_JOBS','TXPLANE_BUILD_JOBS','TXPLANE_CONFIG_CLI')
                                    for k in overrides), 'control spec must inherit frozen campaign resources')
                env=os.environ | overrides | lease_environment(lease, sorted(os.sched_getaffinity(0)), out.name)
                env['TXPLANE_INTRA_MODE']='control-'+arm
                env['TXPLANE_ARTIFACT_POLICY']='reuse-only'
                env.pop('TXPLANE_INTRA_QUALIFICATION',None)
                for action in ('argv','verify_argv'):
                    argv=[v.replace('{output}',str(target)) for v in spec[action]]
                    before=time.time_ns()
                    with (folder/(action+'.stdout')).open('x') as stdout,(folder/(action+'.stderr')).open('x') as stderr:
                        code,seconds,outcome=run(argv,cwd=spec.get('cwd'),env=env,stdout=stdout,stderr=stderr,
                            timeout=spec.get('timeout_seconds',86400))
                    write(folder/(action+'.json'),dict(argv=argv,code=code,outcome=outcome,seconds=seconds,
                        started_ns=before,finished_ns=time.time_ns()))
                    require(code==0 and outcome=='finished','native control/replay failed; retained without retry')
                for relative in spec['schedules']:
                    path=target/relative
                    plan=json.loads((path.parent/'plan.json').read_text())
                    entry=schedules.setdefault(relative,dict(identity=plan['identity'],method=method,
                        **(dict(runs={}) if count==1 else dict(pairs=[{} for _ in range(10)]))))
                    require(entry['identity']==plan['identity'],'control input or allocation changed')
                    reference=dict(path=path.relative_to(out).as_posix(),sha256=sha(path))
                    if count==1:entry['runs'][arm]=reference
                    else:entry['pairs'][repeat][arm]=reference
                evidence.update({p.relative_to(out).as_posix():sha(p) for p in folder.rglob('*') if p.is_file() and not p.is_symlink()})
                write(out/'progress.json',dict(completed_pair=repeat,arm=arm))
    evidence.update({name:sha(out/name) for name in ('spec.json','budget.json')})
    record=dict(schema=SCHEMA,policy=policy(),schedules=list(schedules.values()),evidence=evidence,formal_sampling=False)
    for entry in record['schedules']:entry['decision']=assess_schedule(entry,root=out)
    write(out/'qualification.json',record)
    return record


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();qualify(json.loads(a.plan.read_text()),a.output)
