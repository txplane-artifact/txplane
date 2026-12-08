"""Independent existing-asset reference model; canonical probe comparison."""
from probe_counts import verify_counts
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from e01_oracle import check, meter, reset, sequence
from e01_build import sha
import e09_cases
from e08_adapter import artifacts_for


def exact(actual, expected, why):
    check(actual == expected, f'{why}: {actual!r} != {expected!r}')


def transaction_bytes(step, before, transaction_id):
    """Independent TXPL v8 encoding, from chain-types wire contract."""
    index = step['caller'] - 42
    version = before['objects'][0]['value']['version'] if step['version'] == 'current' else step['version']
    args = b'app_transfer\0run\0' + struct.pack('<II', step['recipient'], step['mode'])
    return (b'TXPL' + struct.pack('>HQQQBQIQBQII', 8, transaction_id, step['caller'], step['limit'],
            1, 90-index, 1, before['gas'][index]['version'], 1, 100, 0, len(args))
            + args + struct.pack('>IQQB', 1, 101, version, 3))


def canonical(row):
    rc = row['receipt']
    return {k:row[k] for k in ('name','before','after','transaction_bytes')} | {'receipt':{k:rc[k] for k in ('status','transaction','gas','fee','changed','created','deleted','failure','events')}}


# The adapter registers exactly one USER type before deployment: (code=100,
# local=61447). The fresh ledger assigns its first code-bound identity 0x80000000;
# the oracle predicts this identity independently of the observed object state.
def verify_data(raw, spec, prices, manifest):
    exact(raw['business_semantics'],'specified','business semantics')
    variants=raw['variants']
    modes=spec.get('probe_modes',['off','trace'])
    exact([v['probe'] for v in variants], modes, 'probe inventory')
    canonical_rows=[]
    for variant in variants:
        trace=variant['probe']=='trace'
        exact(variant['observer_attached'],trace,'probe attachment')
        if 'count-only' in modes:
            exact(variant['controller_attached'],trace,'controller attachment')
        d=variant['deployment']
        exact(d['suite'],7,'suite')
        exact(d['kernel_sha256'],manifest['artifacts']['kernel.elf'],'kernel')
        exact(d['bpa_sha256'],manifest['artifacts']['smoke.bpa'],'bpa')
        exact(d['receipt']['status'],'Committed','deployment')
        exact(d['input_type_binding'],spec['input_type_binding'],'registered input type')
        prior={'objects':[{'id':101,'value':{'owner':'account:42','version':0,'type':2147483648,'bytes':list(struct.pack('<QQ',1200,7))}}],
               'bindings':[[100,1,None]], 'gas':[{'id':90-i,'balance':spec['gas_balance'],'version':0,'owner':42+i} for i in range(2)]}
        exact(variant['initial'],prior,'initial ledger')
        rows=variant['transactions']; exact(len(rows),len(spec['steps']),'step coverage')
        last_end=variant['setup_ns']
        for ordinal,(step,row) in enumerate(zip(spec['steps'],rows)):
            exact(bytes(row['transaction_bytes']),transaction_bytes(step,prior,ordinal+2),'transaction inputs')
            exact(row['receipt']['transaction'],ordinal+2,'receipt transaction identity')
            exact(row['name'],step['name'],'step order')
            exact(row['before'],prior,'continuous committed state')
            check(last_end <= row['start_ns'] < row['end_ns'],'nonmonotonic timing')
            last_end=row['end_ns']
            receipt=row['receipt']; expectation=step['expect']
            exact(receipt['created'],[],'no issuance');exact(receipt['deleted'],[],'no destruction');exact(receipt['events'],[],'no application events')
            expected=deepcopy(prior)
            if expectation=='commit':
                exact(receipt['status'],'Committed','success status')
                exact(receipt['failure'],None,'unexpected failure')
                exact(receipt['changed'],[101],'transfer changed set')
                obj=expected['objects'][0]['value']
                obj['owner']='address:0x'+step['recipient'].to_bytes(32,'little').hex();obj['version']+=1
            else:
                status={'unauthorized':'Rejected(InvalidTransaction)','stale':'Rejected(ObjectVersionMismatch)',
                        'panic':'Rejected(InvalidEffect)','oog':'Rejected(ResourceExhausted)'}[expectation]
                exact(receipt['status'],status,'expected rejection stage')
                exact(receipt['changed'],[],'failed transfer leaked')
                if expectation=='panic':
                    check(receipt['failure'] is not None,'panic material absent')
                    exact(receipt['failure']['code'],905,'panic code')
                    exact(receipt['failure']['message'],list(b'payment rollback'),'panic message')
            index=step['caller']-42
            used=receipt['gas']
            check(type(used) is int and 0<=used<=step['limit'],'gas budget')
            early=expectation in ('unauthorized','stale')
            if early:
                exact(receipt['fee'],None,'pre-execution rejection fee');exact(used,0,'pre-execution gas')
            else:
                check(used>0,'guest execution gas absent')
                exact(receipt['fee'],{'object':90-index,'gas':used,'amount':used},'unit fee price')
                expected['gas'][index]['balance']-=used;expected['gas'][index]['version']+=1
            exact(row['after'],expected,'committed ownership/quantity/version/fee')
            if variant['probe']=='count-only':
                verify_counts(row['probe_counts'], ordinal+2, executed=not early)
            else:
                exact(row.get('probe_counts'),None,'unexpected count recorder')
            obs=row['observation']
            if not trace: exact(obs,None,'probe-off observation leak')
            elif early:
                exact(obs['termination'],[],'early rejection entered VM')
                exact(obs['meters'],[],'early rejection metered VM')
            else:
                exact(len(obs['termination']),1,'terminal count');exact(len(obs['meters']),1,'meter count')
                terminal=obs['termination'][0]
                exact(terminal['class'],{'commit':'Completed','panic':'UserError','oog':'OutOfGas'}[expectation],'terminal class')
                # Adapt shared system evidence names; fee ID is normalized only
                # after checking the actual payer and its ledger delta above.
                rc={'events':receipt['events'],'failure':receipt['failure'],'gas_consumed':used,
                    'fee':{'gas_object':90,'gas_used':used,'amount':used}}
                events=[dict(e,call_id=e['call'],reset_counts=e['reset'],old_views=e['ids'],revoked=e['bits'],
                             output_before=e['before'],output_after=e['output']) for e in obs['vm']]
                execution=dict(meter=obs['meters'][0],terminal={'class':terminal['class'],'gas_left':terminal['gas_left']},
                    receipt=rc,vm_events=events,host_events=obs['host'],effect_stages=obs['effects'],gas_limit=step['limit'],before={'gas':prior['gas'][index]},after={'gas':expected['gas'][index]})
                meter(execution,prices);reset(execution,prices)
                check(any(e['kind']=='UserToKernel' and e['call']==7 for e in obs['vm']),'transfer KCALL absent')
                if expectation=='commit':
                    sequence(execution,'GrantConverged','LedgerStage','CleanupBegin','CleanupFinish','ChainCommitBegin','ChainCommitFinish')
                    exact(len(obs['effects']),1,'effect stage count')
                    materials=obs['effects'][0]['objects'];exact(len(materials),1,'extra effect object')
                    material=materials[0]
                    exact([material['id'],material['operation'],material['type'],material['length'],material['data']],
                          [0,'Update',2147483648,16,prior['objects'][0]['value']['bytes']],'business effect')
                    exact(material['ownership']['recipient'],{'address':list(step['recipient'].to_bytes(32,'little'))},'effect recipient')
                else:
                    exact(obs['effects'],[],'failed transfer staged effects')
                    check(not any(e['kind']=='ChainCommitBegin' for e in obs['host']),'failed transfer entered commit')
            prior=expected
        exact(variant['final'],prior,'final ledger')
        exact(variant['steady_start_ns'],rows[spec['sampling']['cold']+spec['sampling']['warmup']]['start_ns'],'steady window start')
        exact(variant['steady_end_ns'],rows[sum(spec['sampling'].values())-1]['end_ns'],'steady window end')
        check(variant['total_ns']>=last_end,'unclosed final work')
        canonical_rows.append([canonical(row) for row in rows])
    for projection in canonical_rows[1:]:
        exact(canonical_rows[0],projection,'probe semantic drift')
    from e09_sequence_timing import verify as verify_timing
    perf=verify_timing(raw,spec)
    return dict(semantic_sha256=hashlib.sha256(json.dumps(canonical_rows[0],sort_keys=True).encode()).hexdigest(),performance=perf)


def main():
    try:
        run,sample=Path(os.environ['TXPLANE_RUN_DIR']),Path(os.environ['TXPLANE_SAMPLE_DIR'])
        config=json.loads((run/'config/effective.json').read_text())
        _,manifest=artifacts_for(run,config['e09'])
        inputs=run/'config/inputs'
        case = config['case']['id']
        scripts = ['e09_oracle.py', 'e09_cases.py', 'e09_adapter.py', 'e01_oracle.py']
        if case in e09_cases.SCENARIOS:
            scripts += ['e09_scenarios.py', 'probe_counts.py']
        else:
            scripts += ['e09_counter_oracle.py', 'e09_sequence_timing.py', 'e09_coin_oracle.py', 'e09_sampling.py']
        for name in scripts:
            path='experiments/support/runner/'+name
            exact(sha(inputs/path),manifest['source_files'][path],'source binding')
        if case in e09_cases.SCENARIOS:
            for source in [inputs/e09_cases.specification(case), *e09_cases.sources(inputs, case)]:
                path=source.relative_to(inputs).as_posix()
                exact(sha(source),manifest['source_files'][path],'scenario source binding')
        raw=json.loads((sample/'result.json').read_text())
        exact([raw['case_id'],raw['seed'],raw['iteration']],[config['case']['id'],int(os.environ['TXPLANE_SEED']),int(os.environ['TXPLANE_ITERATION'])],'sample identity')
        provenance=json.loads((sample/'provenance.json').read_text())
        exact(provenance['returncode'],0,'driver exit')
        exact(provenance['artifact_manifest_sha256'],config['e09']['artifact_manifest_sha256'],'artifact identity')
        exact(provenance['result_sha256'],sha(sample/'result.json'),'raw integrity')
        if case in e09_cases.SCENARIOS:
            from e09_scenarios import verify_scenario
            spec=json.loads((inputs/e09_cases.specification(case)).read_text())
            result=verify_scenario(raw, spec, manifest)
        else:
            from e09_sampling import for_run
            from e09_sequence_timing import verify_native_pair
            verify_native_pair(sample, manifest, provenance, raw)
            spec=for_run(run, config)
            exact(json.loads((sample/'input-spec.json').read_text()), spec, 'frozen input expansion')
            exact(provenance['input_spec_sha256'], sha(sample/'input-spec.json'), 'input integrity')
            prices=json.loads((inputs/'experiments/e01-functional/expected/w-smoke-v1.json').read_text())
            verifier = verify_data
            if case == 'E09-COIN-SPLIT-MERGE':
                from e09_coin_oracle import verify_data as verifier
            elif case == 'E09-COUNTER':
                from e09_counter_oracle import verify_data as verifier
            result = verifier(raw, spec, prices, manifest)
        print(json.dumps(dict(schema_version=1,status='pass',reason='application business and scoped off/trace consistency; engineering only',**result)))
    except (ValueError,KeyError,OSError,TypeError,IndexError) as error:
        print(json.dumps(dict(schema_version=1,status='semantic-fail',reason=str(error))))
        sys.exit(1)


if __name__=='__main__': main()
