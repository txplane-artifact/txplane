"""Independent G7 business oracle; no VM result is used to compute expected bytes."""
import re
from domain_oracle import canonical_receipt, deployment_receipt, frames, member_artifacts, observation
from e05_experiment import require
from e07_g7_contract import CAPACITY
from e07_r06_contract import grant_calls


BOUND_REQUEST = 'txplane.execution-organization.request.v2'
BOUND_SEQUENCE = 'txplane.execution-organization.sequence.v3'


def initial_bytes(size):
    data = bytearray([0x5a]) * size
    for page, offset in enumerate(range(0, size, 4096)):
        data[offset:offset + 4] = (0x11220000 + page).to_bytes(4, 'little')
    return bytes(data)


def checksum(data):
    value = 0
    for offset in range(0, len(data), 4096):
        rotated = ((value << 3) | (value >> 29)) & 0xffffffff
        value = rotated ^ int.from_bytes(data[offset:offset + 4], 'little')
    return value ^ int.from_bytes(data[-4:], 'little')


def request_schema(build):
    from e07_g7_build import RECIPE, REGISTERED_RECIPE
    return BOUND_REQUEST if build['schema'] in (REGISTERED_RECIPE,RECIPE) else 'txplane.execution-organization.request.v1'


def business_steps(request, role):
    small = request['scenario'].endswith('-reuse') and role != 'measure'
    return 1 if small else request['calls']


def invocation_counts(request, role):
    calls = business_steps(request, role)
    if request.get('schema') == BOUND_REQUEST and request['semantic'] == 'rw':
        calls *= 2
    small = request['scenario'].endswith('-reuse') and role != 'measure'
    grants = (16 if small else request['grant_boundary']) if request['grant_boundary'] else calls + 1
    return calls, grants


def reference(before, semantic, calls, write_pages):
    data = bytearray(before)
    result = 0
    for step in range(1, calls + 1):
        if semantic == 'rw':
            for page in range(write_pages):
                offset = page * 4096
                require(offset + 4 <= len(data), 'G7 write exceeds effective object length')
                data[offset:offset+4] = (0x47000000 + step*256 + page).to_bytes(4, 'little')
        result = (result + checksum(data)) & 0xffffffff
    return bytes(data), result


def verify_type_capacity(raw, request, *, required=False):
    registered = raw['schema'] == BOUND_SEQUENCE
    current = registered or raw['schema'] == 'txplane.execution-organization.sequence.v2'
    type_id = 7
    require(not required or current, 'G7 current typed-capacity evidence missing')
    if raw['schema'] == 'txplane.execution-organization.sequence.v1' and (
            'type_identity_scheme' in raw or 'write_semantics' in raw):
        # The clean master parent already registered local type 7 on a fresh ledger.
        # Its v1 envelope predates the v3 capacity witness and is used for read-only controls.
        require(request.get('schema') == 'txplane.execution-organization.request.v1'
                and request['semantic'] == 'ro' and request['scenario'] == 'normal'
                and request['write_pages'] == 0 and request['grant_boundary'] == 0
                and not request['diagnostics'], 'G7 historical registered control must be read-only')
        require(raw.get('type_identity_scheme') == 'code-local-v1'
                and raw.get('write_semantics') == 'defining-domain-callback-v2'
                and raw['bpa_sha256'] == request['bpa']['sha256']
                and raw['member_artifact_ids'] == member_artifacts(request['bpa']['sha256'], ('g7_a','g7_b','g7_c')),
                'G7 historical registered control identity differs')
        type_id = 0x80000000
    if registered:
        ids = member_artifacts(request['bpa']['sha256'], ('g7_a', 'g7_b', 'g7_c'))
        require(raw['member_artifact_ids'] == ids and raw['bpa_sha256'] == request['bpa']['sha256'],
                'G7 defining member identity differs from the requested BPA')
        binding = raw['type_binding']
        type_id = binding['deployed_type_id']
        require(type(type_id) is int and 0x80000000 <= type_id <= 0xffffffff and
                binding == dict(defining_artifact=ids['g7_a'], defining_member='g7_a',
                    local_type_id=7, deployed_type_id=type_id,
                    member_create_sets={'g7_a': [type_id], 'g7_b': [], 'g7_c': []}),
                'G7 deployed type or member write qualification differs')
    if current:
        capacity = max(4096, request['size'])
        require(raw.get('object_type_rule') == dict(object_type_id=type_id, layout_ref=9,
                max_logical_length=capacity, capacity_length=capacity),
                'G7 frozen object-type capacity differs')
        require(re.fullmatch(r'[1-9][0-9]*:[1-9][0-9]*', raw.get('process_instance_id', '')) is not None,
                'G7 process instance evidence missing')
    return type_id


def verify_writer_history(row, request, ids):
    observed = observation(row['receipt'])
    history = frames(observed)
    catalog = observed['contract_artifact_ids']
    handles = {name: catalog.index(artifact) for name, artifact in ids.items()}
    steps = business_steps(request, row['role'])
    expected = [(0xffffffff, handles['g7_a'], 1, 1)]
    epochs = [0]
    for step in range(1, steps + 1):
        forwarder = 'g7_c' if steps == 3 and step == 2 else 'g7_b'
        parent = len(expected)
        expected.extend([(0, handles[forwarder], 1, 1), (parent, handles['g7_a'], 6, 1)])
        epochs.extend((parent + 1, 0))
    diagnostic = row['diagnostics']
    require(history == expected and diagnostic['frame_history'] == list(map(list, history)) and
            diagnostic['frames'] == {'Ok': len(expected)} and diagnostic['grants'] == {'Ok': len(expected)},
            'G7 defining-member callback ancestry differs')
    require(diagnostic['epoch_sources'] == epochs and diagnostic['sealed_write_epochs'] == len(epochs),
            'G7 writable epoch source differs from defining domain')


def verify_business_sequence(raw, request, *, baseline_profile_version=None, require_type_capacity=False):
    require(baseline_profile_version in (None, 4), 'unknown G7 calibration protocol')
    # Historical v4 artifacts retain their original public budget.
    capacity = CAPACITY if baseline_profile_version is None else dict(frames=65, grants=512, profile_version=4)
    registered = raw['schema'] == BOUND_SEQUENCE
    require(registered == (request.get('schema') == BOUND_REQUEST), 'G7 request and result protocol differ')
    require(raw['schema'] in ('txplane.execution-organization.sequence.v1', 'txplane.execution-organization.sequence.v2', BOUND_SEQUENCE) and
            raw['terminal_status'] == 'completed', 'G7 incomplete business sequence')
    type_id = verify_type_capacity(raw, request, required=require_type_capacity)
    for field in ('sequence_id', 'semantic', 'size', 'calls', 'depth', 'write_pages', 'scenario', 'grant_boundary'):
        require(raw[field] == request[field], 'G7 input differs: ' + field)
    require(raw['gas_budget'] == 50_000_000, 'G7 gas budget changed')
    require(raw['public_capacity'] == capacity and raw['diagnostics_enabled'] == request['diagnostics'],
            'G7 public capacity or additional observer changed')
    require(raw['cold_factory'] == 'new-after-deployment-ledger-snapshot' and
            raw['readonly_preparation'] == 'empty-factory-caches', 'G7 cold preparation changed')
    roles = ['deploy', 'cold']
    roles += (['warmup']*request['warmup_transactions'] + ['measure']*request['measured_transactions']
              if request['scenario'] == 'normal' else
              ['measure', 'recovery'] if request['scenario'].endswith('-reuse') else ['failure', 'recovery'])
    require([r['role'] for r in raw['transactions']] == roles, 'G7 transaction roles differ')
    initial = initial_bytes(request['size'])
    require(raw['initial_data_hex'] == initial.hex(), 'G7 initial bytes differ')
    previous = None
    previous_objects = None
    boundary = request["grant_boundary"]
    normalized = []
    for ordinal, row in enumerate(raw['transactions']):
        receipt = row['receipt']
        decoded = deployment_receipt(receipt) if row['role'] == 'deploy' else canonical_receipt(receipt)
        require(decoded['transaction_id'] == ordinal + 1, 'G7 transaction identity differs')
        state = row['state']
        objects = row['objects']
        require(objects and objects[0] == state and len(objects) == (8 if boundary else 1),
                'G7 object inventory differs')
        require([o['id'] for o in objects] == list(range(70701, 70701 + len(objects))),
                'G7 object IDs differ')
        if previous_objects is not None:
            require(row['before_objects'] == previous_objects, 'G7 object inventory discontinuity')
        require(all(obj['object_type_id'] == type_id for obj in objects), 'G7 live object type differs from deployment')
        if boundary:
            require(all(o['data_hex'] == initial.hex() and o['version'] == 1 and
                        o['owner'] == objects[0]['owner'] for o in objects),
                    'G7 grant-boundary object changed')
        if row['role'] == 'deploy':
            require(receipt['status'] == 'Committed' and state['data_hex'] == initial.hex() and
                    state['version'] == 1, 'G7 deployment initial state differs')
        else:
            require(row['before'] == previous, 'G7 object state discontinuity')
            expected_gas = 50_000_000
            require(row['gas_budget'] == expected_gas, 'G7 invocation gas budget differs')
            require(state['id'] == 70701 and all(state[k] == previous[k] for k in
                    ('id', 'owner', 'object_type_id')), 'G7 object identity differs')
            require(row['service_ns'] == row['service_end_ns'] - row['service_start_ns'] > 0,
                    'G7 transaction timing boundary differs')
            if row['role'] == 'failure':
                require(receipt['status'] == 'Rejected' and state == previous and
                        not any(decoded[k] for k in ('changed_objects', 'created_objects', 'deleted_objects', 'events')),
                        'G7 failure committed partial effects')
                scenario = request['scenario']
                if registered and request['semantic'] == 'rw' and scenario == 'user-fail':
                    require(decoded['cross_domain_calls'] == 2 and decoded['failure'] and
                            decoded['failure']['source_frame_id'] == 1, 'G7 rollback attribution differs')
                if scenario == 'frame-limit':
                    code, event = '21', 'resource_frames'
                    # Preserve the production resource-limit fail-stop contract,
                    # including its lack of user failure material / fee settlement.
                    require(receipt['raw_status'] == 'Rejected(VmExecutionFailed)' and
                            decoded['failure'] is None and decoded['gas_consumed'] == 0 and
                            decoded['fee'] is None and any(
                                'KernelFault' in line and 'a0=0x000000' + code in line and
                                'event=' + event in line for line in receipt['trace']),
                            'G7 did not reach the selected capacity boundary')
                elif scenario == 'grant-limit':
                    # Reject overflow before target USER activation.
                    failure = decoded['failure']
                    candidate = grant_calls(capacity['grants'] + 1)
                    require(decoded['rejection_code'] == 13 and failure and
                            failure['kind'] == 'SemanticError' and
                            failure['error_code'] == 0xffffffff and
                            failure['source_frame_id'] == candidate and
                            decoded['cross_domain_calls'] == candidate,
                            'G7 Grant overflow did not fail at candidate admission')
                elif scenario == 'unauthorized':
                    require(decoded['cross_domain_calls'] == 0 and decoded['failure'] is None and
                            decoded['fee'] is None and decoded['gas_consumed'] == 0 and any(
                                'KernelFault' in line and 'a0=0x00000020' in line and
                                'event=entry_abi_object_slot' in line for line in receipt['trace']),
                            'G7 unauthorized input did not fail before child execution')
                elif scenario == 'oog':
                    require(decoded['rejection_code'] == 14, 'G7 OOG attribution differs')
                elif scenario in ('fault', 'ro-write'):
                    require(decoded['failure'] and decoded['failure']['kind'] == 'UserTrap', 'G7 fault attribution differs')
                else:
                    require(decoded['failure'] and decoded['failure']['kind'] == 'UserPanic' and
                            decoded['failure']['error_code'] == 0xe775, 'G7 deliberate failure attribution differs')
            else:
                calls, grants = invocation_counts(request, row['role'])
                data, result = reference(bytes.fromhex(previous['data_hex']), request['semantic'],
                                         business_steps(request, row['role']), request['write_pages'])
                if boundary:
                    result = (checksum(initial) * (grants - 8)) & 0xffffffff
                require(receipt['status'] == 'Committed' and decoded['failure'] is None and
                        state['data_hex'] == data.hex(), 'G7 latest object bytes differ')
                require(receipt['returned_hex'] == result.to_bytes(4, 'little').hex(), 'G7 independent checksum differs')
                require(decoded['cross_domain_calls'] == calls, 'G7 call topology differs')
                if registered and request['semantic'] == 'rw' and request['diagnostics']:
                    verify_writer_history(row, request, raw['member_artifact_ids'])
                require(not any(decoded[k] for k in ('created_objects', 'deleted_objects', 'events')),
                        'G7 unexpected effects')
                require(decoded['changed_objects'] in ([], [70701]) and
                        (request['semantic'] == 'rw' or not decoded['changed_objects']), 'G7 unexpected writes')
                require(state['version'] == previous['version'] + bool(decoded['changed_objects']),
                        'G7 object version differs')
            fail_stop = row['role'] == 'failure' and request['scenario'] in (
                'frame-limit', 'unauthorized')
            require((decoded['fee'] is None) == fail_stop, 'G7 missing/unexpected fee settlement')
            if not fail_stop:
                gas = decoded['gas_consumed']
                require(0 < gas <= expected_gas and
                        (request['scenario'] != 'oog' or row['role'] != 'failure' or gas == expected_gas) and
                        decoded['fee'] == dict(object_id=90, gas_used=gas, amount=gas) and
                        row['fee_settlement'] == dict(gas_used=gas, fee_amount=gas), 'G7 Gas/Fee differ')
            else:
                require(row['fee_settlement'] is None, 'G7 unexpected fee settlement')
        normalized.append(decoded)
        previous = state
        previous_objects = objects
    return normalized


def normalize_semantic_trace(trace):
    """Remove only Host cache clocks, retaining counters and event order."""
    result = []
    for event in trace:
        if event.startswith('txplane-suite4-cache-v1;'):
            match = re.fullmatch(r'(txplane-suite4-cache-v1;cache_hits=\d+;cache_misses=\d+);parse_ns=\d+;prelink_ns=\d+', event)
            require(match is not None, 'G7 unknown cache diagnostic encoding')
            event = match[1] + ';parse_ns=<diagnostic>;prelink_ns=<diagnostic>'
        result.append(event)
    return result


def semantic_projection(raw, request, *, baseline_profile_version=None, require_type_capacity=False):
    """Compare all canonical business fields and ordered events; normalize only
    the two explicitly named, nondeterministic Host cache clocks. Cache hit/miss
    counts remain comparable controls. Unknown diagnostic encodings fail closed.
    """
    receipts = verify_business_sequence(raw, request, baseline_profile_version=baseline_profile_version,
                                       require_type_capacity=require_type_capacity)
    for receipt in receipts:
        receipt['trace'] = normalize_semantic_trace(receipt['trace'])
    return dict(receipts=receipts, states=[{k: row[k] for k in
        ('role', 'before', 'state', 'before_objects', 'objects', 'fee_settlement') if k in row}
        for row in raw['transactions']])
