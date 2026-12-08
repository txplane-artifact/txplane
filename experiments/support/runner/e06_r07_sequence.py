"""R07 bounded real sequence requests and detached business checks.

Stage-only requests deliberately exclude instruction diagnostics. G5 retains a
separate matched semantic sequence, with its original full independent oracle.
"""
from copy import deepcopy
from pathlib import Path

from e05_experiment import read,require,write
from e07_build import sha
from execution_protocol import configuration,validate_common
from e06_r07_diagnostics import analyze
from workload_protocol import validate_type_publication


def staged(request):
    value=deepcopy(request);value['diagnostic']=False
    config=configuration(diagnostic=False)
    config['engine'].update(interpreter_loop='reference-with-step-quiet',vm_logging='quiet')
    config.update(host_stage_probe='coarse-v1',cost_measurement='e06-clock-v1')
    value['execution']['configuration']=config
    return value


def minimal(build,identity):
    from e07_g6_closeout import request
    value=request(Path(build)/'minimal')
    value.update(sequence_id=identity,cell_id=identity)
    value['execution']['logical_sequence_id']=identity
    value['steps']=[dict(value['steps'][0],role=role) for role in ('warmup','measure','measure')]
    return staged(value)


def d1(build,identity):
    from t6_scan import VARIANTS,object_bytes,sha as digest
    fixture=Path(build)/'d1';fields=('artifact','module','function','member_count','loaded_members','dependency_count','cross_domain_calls')
    cell=dict(zip(fields,VARIANTS['d1-separate']),id='d1-separate-c8-b4096',variant='d1-separate',
        calls=8,object_bytes=4096,payload_hex='08000000',object_sha256=digest(object_bytes(4096)))
    value=dict(schema='txplane.t6-sequence.request.v2',sequence_id=identity,cell_id=cell['id'],seed=0,repetition=0,
        execution=dict(logical_sequence_id=identity,attempt_id=1),
        bpa=str(fixture/'guest.bpa'),bpa_sha256=sha(fixture/'guest.bpa'),
        kernel=str(fixture/'kernel.elf'),kernel_sha256=sha(fixture/'kernel.elf'),
        module=cell['module'],function=cell['function'],entry_id=read(fixture/'entry.json')['entry_id'],
        calls=8,object_bytes=4096,resource_limit=5000000,warmup_transactions=1,measured_transactions=2)
    return staged(value),cell


def coin(build):
    from e07_g4_run import coin_artifact_request
    directory=Path(build).resolve()/'g4'
    return coin_artifact_request(directory/'coin.bpa',directory/'coin-A.elf',None,20,8,'quick',True)


def g5(build,identity,*,instruction_diagnostic=False):
    from e07_g5_p0 import request,GAS_LIMIT
    from e07_g5_workload import configuration as g5_configuration
    from e06_r07_build import artifact
    build=Path(build);fixture=build/'g5'
    artifacts={name:artifact(fixture/file) for name,file in (('bpa','guest.bpa'),('kernel','kernel.elf'),('guard','allow.txar'))}
    value=request(artifacts,identity,[(64,GAS_LIMIT,role,'Committed') for role in ('warmup','measure')],diagnostic=True)
    value['execution']['configuration']=g5_configuration(True)
    return value if instruction_diagnostic else staged(value)


def fee_ledger(raw, *, per_transaction):
    from domain_oracle import canonical_receipt
    initial=dict(id=90,owner=42,type_id=7,balance=(1<<64)-1,version=0)
    require(raw['gas_before']==initial,'unexpected initial fee ledger')
    state=initial
    for row in raw['transactions'][1:]:
        receipt=row['receipt'];gas=receipt['gas_consumed']
        require(type(gas) is int and gas>0 and canonical_receipt(receipt)['fee']==dict(object_id=90,gas_used=gas,amount=gas),
            'canonical fee differs from frozen price/object')
        post=dict(state,version=state['version']+1,balance=state['balance']-gas)
        before,after=row['gas_before'],row['gas_after']
        if per_transaction or before is not None or after is not None:
            require(before==state and after==post,'observed fee state differs from the receipt')
        state=post
    require(raw['gas_after']==state,'sequence fee total or version differs from receipts')


def verify_minimal(raw,request):
    """Empty return and effects are defined by bench::minimal, not its reply."""
    from domain_oracle import deployment_receipt
    validate_common(raw,request=request)
    validate_type_publication(raw,request)
    require(raw['terminal_status']=='completed' and len(raw['transactions'])==4,'minimal population/termination differs')
    require(raw['objects_before']==raw['objects_after']==[],'minimal changed business objects')
    fee_ledger(raw,per_transaction=False)
    for index,row in enumerate(raw['transactions']):
        receipt=row['receipt']
        require(receipt['raw_status']=='Committed' and receipt['failure'] is None,'minimal/deployment failed')
        if index==0:
            deployment_receipt(receipt);continue
        require(row['module']=='bench' and row['function']=='minimal' and row['payload_hex']==''
            and row['role']==request['steps'][index-1]['role'],'minimal input/role differs')
        require(receipt['returned_hex']=='' and receipt['cross_domain_calls']==0,'minimal return/CALL count differs')
        require(not any(receipt[k] for k in ('changed_objects','created_objects','deleted_objects','events')),'minimal effects')
    return dict(status='PASS',transactions=3,expected_return_hex='',cross_domain_calls=0)


def verify_d1(raw,request,cell):
    from domain_oracle import canonical_receipt,deployment_receipt
    from e06_domain import outcome
    validate_common(raw,request=request)
    require(raw['terminal_status']=='completed' and [r['role'] for r in raw['transactions']]
        ==['deploy','warmup','measure','measure'],'D1 frozen sequence population differs')
    for row in raw['transactions']:
        if row['role']=='deploy':deployment_receipt(row['receipt']);continue
        decoded=canonical_receipt(row['receipt']);spent=decoded['gas_consumed']
        require(0<spent<=request['resource_limit'] and decoded['fee']==dict(object_id=90,gas_used=spent,amount=spent),
            'D1 canonical fee/resource budget differs')
    return dict(status='PASS',outcome=outcome(raw,cell),canonical_receipts_and_fees_verified=True)


def verify_g5(raw,request,fixture,*,instruction_diagnostic=False):
    from domain_oracle import deployment_receipt
    from e07_g5_oracle import verify,VALUE
    from e07_g5_p2 import verify_guards
    from e07_g5_p4 import reset_check,backing_check
    fixture=Path(fixture)
    validate_common(raw,request=request,diagnostic=instruction_diagnostic)
    validate_type_publication(raw,request)
    require(raw['terminal_status']=='completed' and len(raw['transactions'])==3,'G5 population/termination differs')
    require(raw['objects_before']==raw['objects_after']==[],'G5 unexpected business objects')
    deployment_receipt(raw['transactions'][0]['receipt'])
    fee_ledger(raw,per_transaction=instruction_diagnostic)
    for row,step in zip(raw['transactions'][1:],request['steps']):
        receipt=row['receipt']
        require(step['payload_hex']=='40000000' and row['payload_hex']==step['payload_hex'],'G5 N64 input differs')
        require(receipt['raw_status']=='Committed' and receipt['failure'] is None
            and receipt['returned_hex']==((VALUE*64)&0xffffffff).to_bytes(4,'little').hex()
            and receipt['cross_domain_calls']==64,'G5 actual calls/independent checksum differ')
        require(not any(receipt[k] for k in ('changed_objects','created_objects','deleted_objects','events')),'G5 business effects')
        if instruction_diagnostic:
            verify_guards(raw,row,64,read(fixture/'guard-ranges.json'))
            backing_check(raw,row,read(fixture/'guard-ranges.json'),'reclaim')
    if instruction_diagnostic:
        verify(raw,request,read(fixture/'data-ranges.json'),read(fixture/'budget.json'),backing_policy='reclaim',ancestor_resume=True)
        reset_check(raw,'reclaim')
    return dict(status='PASS',transactions=2,N=64,full_lineage_and_backing_verified=instruction_diagnostic)


def cache_observation(raw,policy):
    require(policy in ('reuse','bypass'),'unknown cache policy')
    stages=analyze(raw);counts=[]
    for tx,row in zip(raw['transactions'],raw['host_stages']['transactions']):
        if tx['role']=='deploy':continue
        names=[s['name'] for s in row['spans']]
        require('vm.domain_artifact' in names,'artifact construction not observed')
        counts.append(dict(parses=names.count('vm.domain_parse_verify'),lookups=names.count('vm.artifact_cache_lookup')))
    require(len(counts)==3,'cache sequence must contain three invocations')
    require(all(r['parses']>0 for r in counts) if policy=='bypass' else
        counts[0]['parses']>0 and all(r['parses']==0 and r['lookups']>0 for r in counts[1:]),
        'actual cache parse/reuse work differs from the compiled policy')
    return dict(status='PASS',policy=policy,per_invocation=counts,
        scope='actual same-process same-Factory spans; no cache-clear or experiment mode request')
