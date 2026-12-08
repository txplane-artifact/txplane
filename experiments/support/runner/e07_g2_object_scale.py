"""G2 object-scale-v2 protocol, independent byte oracle and bounded schedule.

Reuses existing artifacts, canonical receipt decoding and block statistics.
All arms select the same immutable-source policy at build time.
"""
import hashlib
import struct
from functools import lru_cache

try:
    import numpy as np  # Already required by the plotting environment; oracle only.
except ImportError:
    np = None

import e07_g2_locality as locality
from domain_oracle import canonical_receipt
from e05_experiment import require
from e07_oracle import projection

PROTOCOL = 'object-scale-v2'
SIZES = (4096, 16384, 65536, 262144, 1048576)
ORDERS = ('copy,cow,handoff', 'cow,handoff,copy', 'handoff,copy,cow',
          'handoff,cow,copy', 'copy,handoff,cow', 'cow,copy,handoff')
RESOURCE_LIMIT = 100_000_000
EFFECT_MATERIAL_LIMIT = 2 * 1024 * 1024  # Shared profile setting: body plus effect records and result.
SOURCE_POLICY = 'immutable-ledger-pages-lazy-private-v1'
MASK = (1 << 32) - 1
SCALE_WORKLOAD = 'full-read-prefix-rmw-consume-v2'
SCALE_FEATURE = 'g2-scale-light-v2'


def public_protocol():
    """Machine-readable G2 object-transport protocol sealed into each run."""
    return dict(schema='txplane.e07.g2.object-scale-v2.protocol.v1', protocol=PROTOCOL,
                sizes=list(SIZES), orders=list(ORDERS), resource_limit=RESOURCE_LIMIT,
                effect_material_limit=EFFECT_MATERIAL_LIMIT, source_policy=SOURCE_POLICY,
                scale_workload=SCALE_WORKLOAD, scale_feature=SCALE_FEATURE, cells=cells())


def fixture_workload(manifest):
    features = tuple(manifest.get('guest_features', []))
    workloads = {(SCALE_FEATURE,): SCALE_WORKLOAD, (locality.FEATURE,): locality.WORKLOAD}
    require(features in workloads, 'select exactly one registered G2 guest workload')
    expected = workloads[features]
    require(manifest.get('workload', expected) == expected, 'fixture workload/feature mismatch')
    return expected


def request_interval(request, transaction):
    require(request['pattern'] == locality.PATTERN, 'unknown write locality')
    return locality.geometry(request['size'], request['calls'], request['write_bytes'],
                             request['distinct_windows'], request['seed'], transaction)


def reference_fixed_work(before, request, transaction):
    """Evaluate the entire batch in one pass, independently of the guest's CALL loop."""
    seed = request['seed']
    start, end, updates = request_interval(dict(request, size=len(before)), transaction)
    increment = updates * (1 + (((17 * transaction) ^ seed) & 255))
    data = bytearray(before)
    if np is not None:
        words = np.frombuffer(data, dtype='<u4', count=(end-start)//4, offset=start)
        np.add(words, np.uint32(increment), out=words)
    else:
        for offset in range(start, end, 4):
            word = struct.unpack_from('<I', before, offset)[0]
            struct.pack_into('<I', data, offset, (word + increment) & MASK)
    return bytes(data), struct.unpack_from('<I', data, end-4)[0]


def cells():
    result = []
    for semantic, modes in (('ro', ['copy', 'share']), ('rw', ['copy', 'cow', 'handoff'])):
        for size in SIZES:
            result.append(dict(group='size', semantic=semantic, size=size, calls=8,
                               write_bytes=size if semantic == 'rw' else 0, modes=modes))
    for calls in (1, 2, 4, 16):
        result.append(dict(group='calls', semantic='rw', size=65536, calls=calls,
                           write_bytes=65536, modes=['copy', 'cow', 'handoff']))
    for amount in (0, 16384):
        result.append(dict(group='coverage', semantic='rw', size=65536, calls=8,
                           write_bytes=amount, modes=['copy', 'cow', 'handoff']))
    return result


@lru_cache(maxsize=15)
def initial_bytes(size, seed):
    require(size in SIZES and 0 < seed <= MASK, 'invalid initial object')
    state, data = seed, bytearray(size)
    for offset in range(0, size, 4):
        state ^= (state << 13) & MASK
        state ^= state >> 17
        state ^= (state << 5) & MASK
        struct.pack_into('<I', data, offset, state)
    return bytes(data)


def rotate(value):
    return ((value << 5) | (value >> 27)) & MASK


def checksum(data):
    if np is not None and len(data) and len(data)%128==0:
        return word_checksum(np.frombuffer(data,dtype='<u4'))
    result = 0
    for (word,) in struct.iter_unpack('<I', data):
        result = rotate(result) ^ word
    return result


def word_checksum(words):
    # h[n] = XOR_i rol(word[i], 5*(n-1-i) mod 32). XOR is linear;
    # reduce the 32 residue classes in native code, then rotate 32 scalars.
    # This is an independent oracle identity, never used by the measured guest.
    reduced=np.bitwise_xor.reduce(words.reshape(-1,32),axis=0)
    result=0
    for i,word in enumerate(reduced):
        shift=(5*(len(words)-1-i))%32;value=int(word)
        result^=((value<<shift)|(value>>(32-shift)))&MASK
    return result


def reference_consume(before, calls, write_bytes, seed, transaction):
    """Closed-form byte update plus A's observable post-return consumption.

    Independent of the guest's two loops/unrolling. Read-only and RW/0 share
    the same data algorithm; their declared permissions and effects stay distinct.
    """
    require(len(before) in SIZES and calls in (1,2,4,8,16) and transaction > 0 and
            0 <= write_bytes <= len(before) and write_bytes % 4 == 0, 'invalid light scale workload')
    def word(offset):return struct.unpack_from('<I', before, offset)[0]
    first, end = word(0), word(len(before)-4)
    boundary = word(write_bytes-4 if write_bytes else len(before)-4)
    total = aggregate = 0
    for step in range(1, calls+1):
        total = (total + 1 + ((((transaction*17+step*13)&MASK)^seed)&255)) & MASK
        returned = (end + (total if write_bytes == len(before) else 0)) & MASK
        first_after = (first + (total if write_bytes else 0)) & MASK
        boundary_after = (boundary + (total if write_bytes else 0)) & MASK
        mixed = ((rotate(aggregate)^returned)+first_after)&MASK
        aggregate = (((mixed<<1)|(mixed>>31))&MASK)^boundary_after
    if np is not None:
        words=np.frombuffer(before,dtype='<u4').copy()
        np.add(words[:write_bytes//4],np.uint32(total),out=words[:write_bytes//4])
        data=words.tobytes()
    else:
        data=b''.join(struct.pack('<I',(value+(total if i*4 < write_bytes else 0))&MASK)
                      for i,(value,) in enumerate(struct.iter_unpack('<I',before)))
    return data,aggregate


def verify(raw, request, *, request_bytes=None, workload=SCALE_WORKLOAD):
    require(workload in (SCALE_WORKLOAD, locality.WORKLOAD), 'unknown guest workload')
    fixed = workload == locality.WORKLOAD
    version = 'v5' if fixed else 'v3'
    protocol = 'object-write-locality-v2' if fixed else PROTOCOL
    require(raw['schema']=='txplane.ipc-object.sequence.'+version and raw['protocol']==protocol, 'wrong G2 protocol')
    if fixed:
        require(request['semantic'] == 'rw' and raw['pattern'] == request['pattern'], 'fixed-work pattern differs')
        if workload == locality.WORKLOAD:
            require(raw['pattern'] == locality.PATTERN and raw['distinct_windows'] == request['distinct_windows'],
                    'registered write locality differs')
        request_interval(request, 1)
    require(raw['terminal_status']=='completed' and raw['fixture_setup']=='guest-create-committed',
            'G2 real object preparation missing or sequence failed')
    require(request['schema']=='txplane.ipc-object.request.'+version, 'wrong request version')
    for key in ('sequence_id','semantic','size','calls','write_bytes','seed','scenario','resource_limit','max_effect_material_bytes'):
        require(raw[key]==request[key], 'G2 request mismatch: '+key)
    if request_bytes is not None:
        require(raw['request_sha256']==hashlib.sha256(request_bytes).hexdigest(), 'request hash differs')
    for name in ('bpa','kernel'):
        require(raw[name+'_sha256']==request[name]['sha256'], 'artifact identity differs')
    require(raw.get('source_policy')==SOURCE_POLICY, 'missing common immutable ledger source')
    require(raw['engine']['memory_backend']=='software-mmu', 'backend differs')
    rows=raw['transactions']
    if 'invocation_receipt_encoding' in raw:
        require(raw['invocation_receipt_encoding'] == 'after-final-service-v1'
                and 'state_readback_encoding' in raw, 'unknown G2 receipt encoding schedule')
    if 'state_readback_encoding' in raw or 'state_readback_bytes' in raw:
        snapshots = 1 + 2 * (len(rows) - 2)  # After prepare, then each invocation's before and after.
        require(raw.get('state_readback_encoding') == 'full-before-after-deferred-hex-v1'
                and raw.get('state_readback_bytes') == snapshots * request['size'],
                'incomplete deferred G2 object readback')
    expected=['deploy','prepare','cold']
    if request['scenario']=='normal':
        expected+=['warmup']*request['warmup_transactions']+['measure']*request['measured_transactions']
    else:
        expected+=['failure','recovery']
    require([r['role'] for r in rows]==expected, 'sequence is incomplete or reordered')
    size, seed = request['size'], request['seed']
    require(raw['object_type_rule']['capacity_length']==size and
            raw['object_type_rule']['max_logical_length']==size, 'object capacity was overallocated')
    prepared=rows[1]['state']
    require(prepared==raw['prepared_state'] and prepared['data_hex']==initial_bytes(size,seed).hex(),
            'guest did not fill complete pseudorandom object')
    # Formal TRANSFER uses the 32-byte address owner; newly created objects start at version zero.
    require(prepared['id']==raw['object_id'] and prepared['owner']=='Address('+str([42]+[0]*31)+')' and
            prepared['version']==0 and prepared['object_type_id']==raw['object_type_rule']['object_type_id'],
            'prepared identity differs')
    prepare=canonical_receipt(rows[1]['receipt'])
    require(rows[1]['receipt']['status']=='Committed' and prepare['created_objects']==[raw['object_id']],
            'fixture was not a real successful CREATE')
    require(rows[1]['receipt']['returned_hex']==checksum(bytes.fromhex(prepared['data_hex'])).to_bytes(4,'little').hex(),
            'preparation checksum differs')
    previous=prepared; normalized=[]
    for index,row in enumerate(rows[2:],1):
        receipt=row['receipt']; decoded=canonical_receipt(receipt); state=row['state']
        require(row['before']==previous and row['transaction_index']==index, 'state continuity differs')
        require(decoded['transaction_id']==index+2, 'transaction order differs')
        scenario = ({'user-fail':1,'oog':2,'fault':3,'unauthorized':4,'ro-write':5,'router-write':6}
                    [request['scenario']] if row['role']=='failure' else 0)
        first = request['distinct_windows'] if fixed else size
        require(row['arguments']==[first,request['calls'],request['write_bytes'],seed,index,scenario],
                'guest arguments differ')
        require(all(state[k]==previous[k] for k in ('id','owner','object_type_id')), 'object identity changed')
        if row['role']=='failure':
            require(receipt['status']=='Rejected' and state==previous and
                    not any(decoded[k] for k in ('changed_objects','created_objects','deleted_objects','events')),
                    'failure leaked partial state')
            if request['scenario']=='unauthorized':
                require(decoded['cross_domain_calls']==0, 'unauthorized child entered')
            elif request['scenario']=='oog':
                require(decoded['rejection_code']==14, 'wrong OOG failure')
            elif request['scenario'] in ('fault','ro-write','router-write'):
                require(decoded['failure'] and decoded['failure']['kind']=='UserTrap', 'wrong permission/fault rejection')
                if request['scenario']=='router-write':
                    require(decoded['cross_domain_calls']==1 and decoded['failure']['source_frame_id']==0,
                            'router rejection did not follow a completed child call')
            else:
                require(decoded['failure'] and decoded['failure']['kind']=='UserPanic' and
                        decoded['failure']['error_code']==0xe725, 'wrong deliberate failure')
                if fixed:
                    require(decoded['cross_domain_calls'] == request['calls'], 'failed before final range')
        else:
            before = bytes.fromhex(previous['data_hex'])
            if fixed:
                data, result = reference_fixed_work(before, request, index)
            else:
                data, result = reference_consume(before, request['calls'], request['write_bytes'], seed, index)
            require(receipt['status']=='Committed' and state['data_hex']==data.hex(), 'full object bytes differ')
            require(receipt['returned_hex']==result.to_bytes(4,'little').hex(), 'full-range return differs')
            require(decoded['cross_domain_calls']==request['calls'], 'call count differs')
            require(not any(decoded[k] for k in ('created_objects','deleted_objects','events')), 'unexpected effects')
            require(decoded['changed_objects']==([raw['object_id']] if request['write_bytes'] else []),
                    'write effect differs')
            require(state['version']==previous['version']+int(bool(decoded['changed_objects'])), 'version differs')
        require(row['service_ns']>0 and row['service_ns']==row['service_end_ns']-row['service_start_ns'],
                'service clock differs')
        if raw['compiled'].get('phase_timing',False):
            phase=row['probe']['phases']
            require(phase['schema']=='txplane.g2.boundary-phases.v1' and
                    not phase['user_interval_open'],'incomplete phase attribution')
            require(phase['root_user_ns']+phase['callee_user_ns']<=row['service_ns'],
                    'user spans exceed service window')
            if fixed and row['role'] != 'failure':
                calls = request['calls']
                lo, hi, _ = request_interval(request, index)
                first_writes = 0 if raw['compiled']['transport_mode']=='ipc-copy-buffer' else (hi-1)//4096-lo//4096+1
                require((phase['root_user_intervals'],phase['callee_user_intervals'],phase['transport_calls'])
                        == (calls+1,calls,2*calls+1), 'phase intervals miss a CALL or view activation')
                require(phase['source_materialize_pages']==first_writes and
                        phase['source_materialize_ns']<=phase['callee_user_ns'], 'first-write phase coverage differs')
                require(phase['root_user_ns']+phase['callee_user_ns']+phase['transport_ns']<=row['service_ns'],
                        'exclusive phase intervals overlap or exceed service time')
        elif raw['compiled']['probe_mode']=='off':
            require(row['probe'] is None, 'off contains observers')
        if decoded['fee'] is not None:
            require(decoded['fee']==dict(object_id=90,gas_used=decoded['gas_consumed'],amount=decoded['gas_consumed']) and
                    row['fee_settlement']==dict(gas_used=decoded['gas_consumed'],fee_amount=decoded['gas_consumed']),
                    'fee differs')
        else:
            require(row['fee_settlement'] is None, 'unexpected fee settlement')
        if raw['compiled']['probe_mode']!='off':
            verify_counts(row['probe'],request,row['role'],raw['compiled']['transport_mode'],workload=workload,transaction=index)
        normalized.append(dict(role=row['role'],state=state,semantics=projection(receipt,decoded)))
        previous=state
    return dict(status='PASS', protocol=protocol, workload=workload, transactions=len(normalized), normalized=normalized,
                scope='full business correctness, rollback and actual-copy/source counters when compiled')


def verify_counts(probe, request, role, mode, *, workload=SCALE_WORKLOAD, transaction=1):
    require(probe and probe['schema']=='txplane.e07.g2-probe.v1', 'missing G2 mechanism counters')
    c=probe['counts'];size=request['size'];calls=request['calls'];write=request['write_bytes']
    require(c['immutable_source_pages_changed']==0, 'committed source was modified')
    require(c['peak_writable_aliases']<=1, 'simultaneous writable aliases')
    require(probe['dropped_events']==0, 'trace lost events')
    fixed = workload == locality.WORKLOAD
    if role=='failure':
        if fixed:
            scenario = request['scenario']
            entered = calls if scenario == 'user-fail' else int(scenario != 'unauthorized')
            require(c['callee_write_bytes'] == entered * write, 'failed write set differs')
            if scenario == 'user-fail':
                require(c['ipc_completed_calls'] == calls - 1, 'rollback did not follow previous completed segments')
        return
    read_bytes = (write if fixed else size) * calls
    require(c['callee_read_bytes']==read_bytes and c['callee_write_bytes']==write*calls,
            'actual callee byte coverage differs')
    router_bytes = 4 if fixed else 8
    require(c['business_read_bytes']==read_bytes+router_bytes*calls and c['business_write_bytes']==write*calls,
            'router/callee actual byte traffic differs')
    require(c['crossings']==2*calls and c['ipc_completed_calls']==calls and not probe['ipc_incomplete'],
            'actual CALL/return topology differs')
    require(c['initial_clone_bytes']==0, 'eager copy survived the shared source policy')
    require(c['source_fork_pages']==(size//4096 if request['semantic']=='rw' else 0) and
            c['immutable_source_pages_checked']==c['source_fork_pages'], 'source-page proof incomplete')
    written_pages=(write+4095)//4096
    page_write_epochs = calls * written_pages
    if fixed:
        start, end, repetitions = request_interval(request, transaction)
        written_pages = (end-1)//4096 - start//4096 + 1
        page_write_epochs = repetitions * sum((pos+write-1)//4096 - pos//4096 + 1 for pos in range(start, end, write))
    require(c['dirty_pages']==written_pages, 'actual dirty page coverage differs')
    if mode=='ipc-copy-buffer':
        require(c['ipc_copy_bytes']==2*calls*size and c['return_copy_bytes']==calls*size,
                'copy did not transfer the complete object in both directions')
        require(c['source_transport_copy_bytes']==(size if request['semantic']=='rw' else 0) and
                c['source_first_write_bytes']==0, 'initial receiver copy was counted incorrectly')
    else:
        require(c['ipc_copy_bytes']==c['return_copy_bytes']==c['source_transport_copy_bytes']==0,
                'zero-copy/CoW path copied at a boundary')
        require(c['source_first_write_bytes']==written_pages*4096 and c['source_first_write_pages']==written_pages,
                'source private materialization differs from actual write set')
    if mode=='ipc-cow-rw':
        require(c['cow_split_pages']==written_pages and c['cow_unique_pages']==page_write_epochs-written_pages and
                c['cow_first_write_pages']==page_write_epochs, 'real split/unique reuse evidence differs')
        if 'cow_ownership_checks' in c:
            require(c['cow_ownership_checks']==page_write_epochs-written_pages,
                    'CoW repeated ownership checks after page privatization')
