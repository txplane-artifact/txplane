"""Independent input/oracle arithmetic; no executor, build or subprocess import.

Expected results come from the seeded bytes and the frozen A -> B topology.
Never use a returned token, receipt or observed object as an expectation seed.
"""
import hashlib
import struct
from real_evidence import require
from e07_mixed_compute import compute, validate, MASK

INVALID = 90
DENIED_AFTER_WRITE = 91
AUTHORITY = 0x434f1002
NEGATIVES = {1: 'invalid-S', 2: 'invalid-R', 3: 'stale-previous',
             4: 'aliased-data', 5: 'readonly-destination', 6: 'deny-after-write',
             7: 'unknown-schema', 8: 'unknown-grant', 9: 'wrong-object-type',
             10: 'truncated-request', 11: 'oversized-request'}


def data_objects(s, seed):
    validate(s, 1, 1)
    # Exactly the G3 seeded word streams, not a precomputed expected answer.
    result = []
    for i in range(4):
        raw = hashlib.shake_256(b'G3-MixedStateScanV2' + struct.pack('<II', seed, i)).digest(s//4)
        result.append(struct.pack('<'+'I'*(s//16),
            *((w & 65535)+1 for (w,) in struct.iter_unpack('<I', raw))))
    return result


def tokens(data, rounds, n, nonce, initial):
    validate(sum(map(len, data)), rounds, n)
    if len(data) != 4 or len(set(map(len, data))) != 1:
        raise ValueError('four equal scan objects required')
    total = sum(word for body in data for (word,) in struct.iter_unpack('<I', body)) & MASK
    answer, previous = [], initial
    for index in range(n):
        # Logical FrameID 0 is root A; each sequential B call allocates a fresh
        # FrameID. The sorted two-member catalog gives B ContractHandle 1.
        previous = compute(total ^ ((nonce+index)&MASK) ^ previous ^ (index+1), rounds)
        answer.append(previous)
    return answer


def payload(data, rounds, n, seed, transaction_index=0, mode=0):
    if mode not in (0, *NEGATIVES):
        raise ValueError('unknown negative mode')
    s = sum(map(len, data))
    nonce = (0x10203040 + seed*65537 + transaction_index*257) & MASK
    initial = (0xa05f0001 + seed*17 + transaction_index) & MASK
    expected = tokens(data, rounds, n, nonce, initial)
    return struct.pack('<70I', s, rounds, n, nonce, mode, initial,
                       *expected, *([0]*(64-n)))


def expected_result(data, payload_bytes):
    if len(payload_bytes) != 280:
        raise ValueError('wrong root control size')
    s, r, n, nonce, mode, initial, *embedded = struct.unpack('<70I', payload_bytes)
    validate(s, r, n)
    if s != sum(map(len, data)) or mode not in (0, *NEGATIVES):
        raise ValueError('root control differs from input catalog')
    answer = tokens(data, r, n, nonce, initial)
    if embedded != answer+[0]*(64-n):
        raise ValueError('USER oracle tokens differ from independent arithmetic')
    return struct.pack('<4I', answer[-1], n, n, 1)


def negative_failure(mode,n):
    if mode not in NEGATIVES:raise ValueError('not a registered negative')
    # The negative request is made by the last B frame. Only oversized input
    # returns EINVAL to USER; the other cases terminate as semantic errors.
    return dict(kind=1 if mode==11 else 3,contract=1,frame=n,
        code=996 if mode==11 else DENIED_AFTER_WRITE if mode==6 else AUTHORITY if mode in (5,8) else INVALID,
        message=list(b'G4 SyntheticFunction') if mode==11 else [])


def resource_preflight(abi, s=1024, r=1, n=1):
    validate(s,r,n)
    needs = {'protocol.objects.grant_history_rows':5*(n+1),
        'protocol.execution.max_frame_history_rows':n+1,
        'protocol.execution.max_active_slots':2,
        'protocol.objects.max_distinct_objects_per_tx':5,
        # Initial A mapping, then B mapping + controlled WRITE + resumed A
        # mapping per round. Unlike G3, the FUNCTION adds a native WRITE row.
        'protocol.objects.max_write_epochs':1+3*n,
        'protocol.abi.max_call_bytes':400,
        'protocol.abi.max_return_bytes':16}
    checks={key:dict(required=value,available=abi[key],fits=value<=abi[key])
            for key,value in needs.items()}
    return dict(status='PASS' if all(x['fits'] for x in checks.values()) else 'CAPACITY_BOUNDARY',
        checks=checks, host_marshaled_bytes=s+156, function_request_bytes=48,
        function_result_bytes=16, runtime_required=True, successful_tps_eligible=False)


def coin_preflight(abi, operation, n):
    if operation not in ('transfer','split','merge') or n not in (1,8,64):
        raise ValueError('not a retained Coin matrix cell')
    business = n if operation=='transfer' else n+1
    # CoinSequence's frozen genesis includes registry object 9003. The normal
    # FUNCTION binding imports CURRENCY_REGISTRY_TYPE automatically through
    # ExecutionCore::resolve_object_inputs; fee gas remains outside ObjectImports.
    distinct = business+1
    imported = (1 if operation=='split' else business)+1
    return dict(status='PASS' if distinct<=abi['protocol.objects.max_distinct_objects_per_tx']
        else 'CAPACITY_BOUNDARY', distinct_objects=distinct, business_objects=business,
        initial_imported_objects=imported, frozen_system_imports=[9003],
        capacity=abi['protocol.objects.max_distinct_objects_per_tx'],
        runtime_required=True, successful_tps_eligible=False,
        note='Includes the frozen currency registry; additional Grant/WriteEpoch limits still require real execution.')


def verify_coin_import_capacity(raw):
    """Recognize the current VM's pre-execution object identity admission.

    This is a separate capacity class, not a successful legacy Coin run. Match
    the exact admission cause and independently reconstruct every input Coin.
    """
    cause='TxPlane bring-up failed: Failed to materialize the objects: imported object identity budget exceeded'
    rows=raw['transactions']
    if not any(row['receipt']['trace']==[cause] for row in rows):return False
    op,n=raw['operation'],raw['count']
    require(n==64 and op in (1,3) and len(rows)==1,'unexpected imported-object capacity case')
    row=rows[0];rec=row['receipt']
    require(row['batch']==0 and row['role']=='cold' and row['rollback_equal'] is True,
        'capacity rejection lacks the original rollback witness')
    require(rec['status']=='Rejected' and rec['raw_status']=='Rejected(VmExecutionFailed)'
        and rec['failure'] is None and rec['trace']==[cause] and rec['returned_hex']=='',
        'wrong imported-object rejection cause')
    require(all(not rec[key] for key in ('changed_objects','created_objects','deleted_objects','events','events_hex',
        'kcalls','hcalls','cross_domain_calls','native_instructions','gas_consumed','object_effect_count')),
        'pre-execution capacity rejection executed code or published effects')
    expected=[]
    for i in range(n+(op==3)):
        uid=b'E7G4'+bytes(4)+i.to_bytes(4,'little')+bytes(20)
        amount=1000 if op==1 or i==0 else 1
        expected.append(dict(id=10000+i,version=0,type=0x434f0001,owner='account:42',
            data_hex=(uid+amount.to_bytes(8,'little')).hex()))
    require(row['after']==expected,'input identity/amount/owner/version changed on capacity rejection')
    return True
