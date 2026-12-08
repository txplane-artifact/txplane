"""Independent oracle for G7's real A -> B split -> A -> C merge lifecycle.

This is acceptance evidence, never a replacement for the timed object matrix.
"""
from domain_oracle import canonical_receipt, deployment_receipt
from e05_experiment import require
from e07_g7_oracle import member_artifacts, normalize_semantic_trace

COIN_TYPE = 0x434f0001
FIRST_OBJECT = 70801
GAS = 50_000_000


def genesis_uid(index):
    return b'E07G7UID' + index.to_bytes(4, 'little') + bytes(20)


def member_ids(bpa_sha256):
    """Frozen A/B/C pack order and public BPA identity encoding, independent
    of the producer's member map and the Coin business implementation.
    """
    return member_artifacts(bpa_sha256, ('g7_lifecycle_a', 'g7_lifecycle_b', 'g7_lifecycle_c'))


def verify(raw, request):
    require(type(request['scenario']) is int and 0 <= request['scenario'] <= 12,
            'G7 invalid lifecycle scenario')
    guard = request.get('effect_guard')
    require(bool(guard) == (request['scenario'] == 10) and
            raw.get('effect_guard_sha256') == (guard['sha256'] if guard else None),
            'G7 final CHECK guard identity differs')
    call_guard = request.get('call_guard')
    require(bool(call_guard) == (request['scenario'] == 12) and
            raw.get('call_guard_sha256') == (call_guard['sha256'] if call_guard else None),
            'G7 CALL_ENTER guard identity differs')
    version = request.get('schema')
    require(version in ('txplane.execution-lifecycle.request.v1', 'txplane.execution-lifecycle.request.v2'),
            'unknown lifecycle request version')
    extended = version.endswith('.v2')
    if extended:
        backend = request.get('memory_backend')
        require(backend in ('software-mmu', 'host-mmu') and raw.get('memory_backend') == backend
                and raw['engine']['memory_backend'] == backend, 'lifecycle backend mismatch')
        module = request.get('coin_module')
        require(raw.get('coin_module_sha256') == (module['sha256'] if module else None),
                'lifecycle Coin module identity mismatch')
    else:
        require(request.get('memory_backend') is None and request.get('coin_module') is None,
                'V1 cannot reinterpret V2 backend/provider fields')
    require(raw['schema'] == ('txplane.execution-lifecycle.sequence.v2' if extended else 'txplane.execution-lifecycle.sequence.v1') and
            raw['terminal_status'] == 'completed' and raw['qualification'] == 'semantic-diagnostic-only',
            'G7 incomplete lifecycle acceptance sequence')
    for key in ('sequence_id', 'scenario', 'bpa_sha256', 'kernel_sha256'):
        require(raw[key] == request[key], 'G7 lifecycle input differs: ' + key)
    require(raw['member_artifact_ids'] == member_ids(request['bpa_sha256']),
            'G7 lifecycle member identities differ from the frozen BPA')
    # Kernel handles follow the ordered ArtifactID catalog, not A/B/C call order.
    # A fixture rebuild can reverse B and C without changing logical FrameIDs.
    members = member_ids(request['bpa_sha256'])
    catalog = sorted(members.values())
    handles = [catalog.index(members['g7_lifecycle_' + name]) for name in ('a', 'b', 'c')]
    require(raw['gas_budget'] == GAS and raw['cold_factory'] == 'new-after-deployment-ledger-snapshot'
            and raw['readonly_preparation'] == 'empty-factory-caches', 'G7 lifecycle control differs')
    roles = ['deploy', 'cold', 'failure' if request['scenario'] else 'measure', 'recovery']
    require([row['role'] for row in raw['transactions']] == roles, 'G7 lifecycle roles differ')
    previous = None
    receipts = []
    for ordinal, row in enumerate(raw['transactions']):
        receipt = deployment_receipt(row['receipt']) if ordinal == 0 else canonical_receipt(row['receipt'])
        require(receipt['transaction_id'] == ordinal+1, 'G7 lifecycle transaction identity differs')
        state = row['state']
        objects = {o['id']: o for o in state['objects']}
        require(len(objects) == len(state['objects']) and not state['gas_locks'], 'G7 duplicate object or leaked gas lock')
        if ordinal == 0:
            require(receipt['status'] == 'Committed', 'G7 lifecycle deployment failed')
            require(set(objects) == {91,92,93,94} | set(range(FIRST_OBJECT, FIRST_OBJECT+3)),
                    'G7 lifecycle genesis inventory differs')
            for index in range(3):
                require(objects[FIRST_OBJECT+index] == dict(id=FIRST_OBJECT+index, version=0,
                    owner='Account(42)', type=COIN_TYPE,
                    data=(genesis_uid(index)+(1000).to_bytes(8, 'little')).hex()),
                    'G7 lifecycle genesis differs')
        else:
            require(row['before'] == previous and row['gas_budget'] == GAS,
                    'G7 lifecycle ledger continuity differs')
            before = {o['id']: o for o in previous['objects']}
            original = FIRST_OBJECT+ordinal-1
            failure = row['role'] == 'failure'
            require(row['scenario'] == (request['scenario'] if failure else 0), 'G7 lifecycle scenario differs')
            require(row['service_ns'] == row['service_end_ns']-row['service_start_ns'] > 0,
                    'G7 lifecycle timing boundary differs')
            if failure:
                require(receipt['status'] == 'Rejected' and row['rollback_equal'] is True and objects == before,
                        'G7 lifecycle failure changed business state')
                require(not any(receipt[k] for k in ('changed_objects','created_objects','deleted_objects','events')),
                        'G7 lifecycle failure published effects')
                scenario = request['scenario']
                require(receipt['cross_domain_calls'] == (0 if scenario in (4,5) else
                        2 if scenario in (7,8,9,10,12) else 1), 'G7 lifecycle failure topology differs')
                detail = receipt['failure']
                if scenario not in (2,4,5):
                    # A denied candidate has a published logical identity even
                    # though no target USER context is ever activated.
                    origin = 2 if scenario == 12 else 0 if scenario in (7,8,9,10) else 1
                    require(detail and detail['source_frame_id'] == origin and
                            detail['source_contract_handle'] == handles[origin],
                            'G7 lifecycle failure source differs')
                if scenario in (1,8):
                    require(receipt['rejection_code'] == 13 and receipt['failure']['kind'] == 'UserPanic' and
                            receipt['failure']['error_code'] == (0xe781 if scenario == 1 else 0xe788),
                            'G7 lifecycle panic attribution differs')
                elif scenario == 2:
                    require(receipt['rejection_code'] == 14 and detail is None and receipt['gas_consumed'] == GAS,
                            'G7 lifecycle OOG attribution differs')
                elif scenario in (3,6,9,11):
                    require(receipt['rejection_code'] == 11 and detail['kind'] == 'UserTrap' and
                            detail['error_code'] == 0xfffffc13,
                            'G7 lifecycle fault attribution differs')
                elif scenario in (4,5):
                    require(receipt['rejection_code'] == 11 and detail is None and
                            receipt['gas_consumed'] == 0 and receipt['fee'] is None and any(
                                'KernelFault' in event and 'a0=0x00000023' in event and
                                'event=return_ref_invalid' in event and 'last_user_a1=48' in event
                                for event in receipt['trace']),
                            'G7 invalid return did not reach the selected Kernel fail-stop')
                elif scenario == 7:
                    require(receipt['rejection_code'] == 13 and detail['kind'] == 'SemanticError' and
                            detail['error_code'] == 0x434f1002,
                            'G7 consumed UID did not fail authority validation')
                elif scenario in (10,12):
                    require(receipt['rejection_code'] == 13 and detail['kind'] == 'SemanticError' and
                            detail['error_code'] == 77,
                            'G7 hook did not produce the frozen guard denial')
                else:
                    raise ValueError('G7 unknown lifecycle failure scenario')
            else:
                require(receipt['status'] == 'Committed' and receipt['failure'] is None and
                        receipt['cross_domain_calls'] == 2 and row['receipt']['returned_hex'] == 'e8030000',
                        'G7 lifecycle successful topology or return differs')
                require(receipt['deleted_objects'] == [original] and len(receipt['created_objects']) == 1,
                        'G7 lifecycle did not create and consume the expected objects')
                created = receipt['created_objects'][0]
                require(created == previous['next_object_id'] and state['next_object_id'] == created+1 and
                        created not in before and set(objects) == (set(before)-{original})|{created},
                        'G7 lifecycle object inventory differs')
                require(all(objects[k] == value for k,value in before.items() if k != original),
                        'G7 lifecycle changed an unrelated object')
                expected_uid = b'TxPlane/TXUID/v1' + (ordinal+1).to_bytes(8,'little') + (1).to_bytes(8,'little')
                require(objects[created]['version'] == 0 and objects[created]['type'] == COIN_TYPE and objects[created]['data'] ==
                        (expected_uid+(1000).to_bytes(8,'little')).hex() and
                        objects[created]['owner'] == f"Contract({raw['member_artifact_ids']['g7_lifecycle_b']})",
                        'G7 lifecycle UID, balance or ownership differs')
                require(not receipt['events'] and set(receipt['changed_objects']) <= {original,created},
                        'G7 lifecycle unexpected write or event')
            # Preserve catalog, bindings and all durable fields besides the
            # independently checked objects, allocation cursor and fee account.
            for key in state.keys()-{'objects','gas','next_object_id'}:
                require(state[key] == previous[key], 'G7 lifecycle durable metadata changed: '+key)
            if failure:
                require(state['next_object_id'] == previous['next_object_id'], 'G7 failed creation advanced allocator')
            fee = receipt['fee']
            require((fee is None) == (failure and request['scenario'] in (4,5)),
                    'G7 lifecycle missing or unexpected fee settlement')
            require(len(state['gas']) == len(previous['gas']) == 1, 'G7 fee inventory differs')
            g0,g1 = previous['gas'][0],state['gas'][0]
            require(all(g1[k] == g0[k] for k in ('id','owner','type')), 'G7 fee identity differs')
            if fee is None:
                require(failure and row['fee_settlement'] is None and g0 == g1,
                        'G7 lifecycle unexpected uncharged receipt')
            else:
                used = receipt['gas_consumed']
                require(0 < used <= GAS and fee == dict(object_id=90,gas_used=used,amount=used) and
                        row['fee_settlement'] == dict(gas_used=used,fee_amount=used) and
                        g1['version'] == g0['version']+1 and g1['balance'] == g0['balance']-used,
                        'G7 lifecycle gas settlement differs')
        receipts.append(receipt)
        previous = state
    return receipts


def semantic_projection(raw, request):
    receipts = verify(raw, request)
    for receipt in receipts:
        receipt['trace'] = normalize_semantic_trace(receipt['trace'])
    return dict(receipts=receipts, states=[{k: row[k] for k in
        ('role', 'before', 'state', 'fee_settlement', 'rollback_equal') if k in row}
        for row in raw['transactions']])
