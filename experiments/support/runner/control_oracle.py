"""Independent E04 source/trace/state/effect/fee oracle.

Raw is observations, never a producer verdict. All coverage is derived only
after the independently frozen vector predicate passes. A missing branch is
retained as unknown/untested, including for otherwise successful processes.
"""
import hashlib
import json
import struct

from control_inventory import check_inventory, coverage_targets, digest, encoded, require
from control_workloads import CASES, check_request, contract, genesis_for_variant
from real_evidence import cleanup, meter, meter_cost, objects, returned, terminal
from r01_protocol import identity as protocol_identity, validate_watches
from slot_geometry import SLOT_SPAN

FAULTS = {"KernelFault", "HostFault", "HostResourceFailure"}
TERMINALS = {"Completed", "UserError", "OutOfGas", *FAULTS}
# R02 current-protocol fixture: type 61447 is declared with an 8192-byte
# execution capacity by the control driver. Logical length is independent.
E04_OBJECT_EXECUTION_CAPACITY = 8192


def validate_protocol_observations(raw, build_options):
    """Bind private watches to independently frozen compilation inputs."""
    if raw['probe'] != 'trace':
        require(raw.get('watches') is None, 'untraced E04 sample contains private watches')
        return
    protocol = protocol_identity(build_options)
    watches = raw.get('watches')
    tags = {6, 7, 8, 9, 10, 11, 12, 13}
    require(isinstance(watches, list) and len(watches) == len(tags)
            and {row.get('tag') for row in watches} == tags, 'E04 private watch inventory changed')
    validate_watches([row for row in watches if row['tag'] != 12], protocol)
    abi = build_options['configuration']['projections']['abi']
    reserve = abi['protocol.address_space.kernel_reserve_mib']
    require(type(reserve) is int and 0 < reserve < 4096, 'invalid frozen Kernel address reserve')
    address = 2**32 - reserve * 2**20 + 0x01000000 + 0x28000 + 0x130
    sev1 = next(row for row in watches if row['tag'] == 12)
    require(sev1 == dict(tag=12, symbol='SecurityExecutionEvidenceV1.metadata_page',
                         address=address, length=80, initial=[0] * 80),
            'SEV1 private watch disagrees with current protocol')


def resource_expectation(expected, build_options):
    """The actual resource frontier comes from the sealed ABI projection."""
    if expected.get('resource_limit') != 'slots':
        return expected
    require(isinstance(build_options, dict), 'resource probe lacks frozen compiler configuration')
    slots = build_options['configuration']['projections']['abi']['protocol.execution.max_active_slots']
    require(type(slots) is int and 0 < slots < 2**16, 'invalid frozen active slot capacity')
    return dict(expected, active_slot_capacity=slots)


def security(execution):
    records = execution["observations"]["security"]
    require(len(records) == 1 and len(records[0]) == 80, "missing trusted SEV1 record")
    words = struct.unpack("<20I", bytes(records[0]))
    require(words[:3] == (int.from_bytes(b"SEV1", "little"), 1, 80), "wrong security evidence ABI")
    require(all(v <= words[4] for v in words[5:11]), "security ordinal exceeds trusted clock")
    return words


def resource_slot_exhaustion(execution, expected):
    """The next CrossDomain CALL stops at the configured live-slot frontier."""
    if expected.get('resource_limit') != 'slots' or execution['op'] != 15 << 24:
        return False
    capacity = expected.get('active_slot_capacity')
    if type(capacity) is not int or not 0 < capacity < 2**16:
        return False
    observations = execution['observations']
    terminations = observations['termination']
    if (len(terminations) != 1 or terminations[0]['class'] != 'KernelFault'
            or terminations[0]['detail'].count('event=resource_slots stage=GK·trap') != 1
            or execution['receipt']['status'] != 'Rejected(VmExecutionFailed)'):
        return False
    requests = [event for event in observations['vm']
                if event['kind'] == 'UserToKernel' and event['call'] == 1]
    if not requests:
        return False
    attempted = requests[-1]
    installed = [event for event in observations['vm']
                 if event['kind'] == 'ContextInstalled' and event['mode'] == 'User'
                 and event['sequence'] < attempted['sequence']]
    if (attempted['mode'] != 'Kernel'
            or {event['owner'] for event in installed} != set(range(capacity))
            or any(event['kind'] == 'ContextInstalled' and event['sequence'] > attempted['sequence']
                   for event in observations['vm'])
            or observations['effects']
            or any(event['kind'] == 'LedgerStage' for event in observations['host'])
            or sum(event['kind'] == 'Reclaimed' for event in observations['vm']) != 1):
        return False
    return True


def call_depth_bounded_by_slots(execution, expected):
    """The configured slot limit bounds USER nesting at its real frontier.

    Root consumes a slot at depth zero. The first excess child is not activated:
    the slot reservation rejects it. This proves the admissible
    call-stack boundary, not execution of the unreachable OPRS-depth branch.
    """
    if expected.get('depth_boundary') != 'active-slot-cap' or not resource_slot_exhaustion(execution, expected):
        return False
    capacity = expected['active_slot_capacity']
    events = execution['observations']['vm']
    attempted = [event for event in events if event['kind'] == 'UserToKernel' and event['call'] == 1][-1]
    live = {}
    stack = []
    pending = False
    previous = -1
    for event in events:
        if event['sequence'] <= previous:
            return False
        previous = event['sequence']
        if event['sequence'] >= attempted['sequence']:
            break
        if event['kind'] == 'ContextInstalled' and event.get('mode') == 'User':
            view, generation, owner = (event.get(field) for field in ('view', 'generation', 'owner'))
            if any(type(value) is not int or value < 0 for value in (view, generation, owner)):
                return False
            identity = (view, generation)
            if owner in live.values() and live.get(identity) != owner:
                return False
            if identity in live:
                if not stack or stack[-1] != identity or live[identity] != owner or pending:
                    return False
            elif not stack:
                if owner != 0 or pending:
                    return False
                stack.append(identity)
                live[identity] = owner
            else:
                if not pending or identity in stack:
                    return False
                stack.append(identity)
                live[identity] = owner
                pending = False
            if len(live) > capacity:
                return False
        elif event['kind'] == 'UserToKernel' and event.get('call') == 1:
            if pending or not stack or (event.get('view'),event.get('generation')) != stack[-1]:
                return False
            pending = True
        elif event['kind'] == 'UserToKernel' and event.get('call') == 2:
            if pending or len(stack) < 2 or (event.get('view'),event.get('generation')) != stack[-1]:
                return False
            stack.pop()
        elif event['kind'] == 'MemoryViewDestroyed':
            identity = (event.get('view'), event.get('generation'))
            if identity in stack or identity not in live:
                return False
            del live[identity]
    return (not pending and len(stack) == len(live) == capacity
            and set(stack) == set(live) and set(live.values()) == set(range(capacity))
            and stack[-1] == (attempted.get('view'), attempted.get('generation')))


def state_projection(state):
    return dict(objects=state["objects"], bindings=state["bindings"], gas=state["gas"])


def semantic(execution):
    """No PC/physical slot/cache/timing enters the replay result."""
    receipt = execution["receipt"]
    return dict(before=state_projection(execution["before"]), after=state_projection(execution["after"]),
                receipt={k: receipt[k] for k in ("status", "gas", "fee", "changed", "created", "deleted", "failure", "events")},
                returned=returned(execution))


def verified_application_stage_retries(execution, baseline=None):
    """Check two host attempts against the ledger runtime of a real app Stage."""
    if baseline is not None:
        require(not baseline['observations'].get('terminal_stage_retries')
                and semantic(execution)==semantic(baseline),
                'terminal Stage probe changed ordinary application semantics')
    host=execution['observations']['host']
    stage=[event for event in host if event['kind']=='LedgerStage']
    cleanup=[event for event in host if event['kind']=='CleanupBegin']
    retries=execution['observations'].get('terminal_stage_retries',[])
    require(len(stage)==len(cleanup)==1 and stage[0]['digest'] is not None
            and len(retries)==2 and [row['attempt'] for row in retries]==[1,2],
            'application did not stage before two real terminal retries')
    for row in retries:
        require(row['transaction']==execution['receipt']['transaction']
                and stage[0]['sequence']<row['sequence']<cleanup[0]['sequence']
                and row['digest']==stage[0]['digest']
                and row['error']=='VmExecutionFailed'
                and row['gas_left_before']==row['gas_left_after']
                and row['gas_used_before']==row['gas_used_after']==execution['receipt']['gas']
                and row['service_gas_before']==row['service_gas_after']
                and row['copied_before']==row['copied_after']
                and row['read_calls']==row['materialize_calls']==0,
                'duplicate application Stage was not rejected before read/charge')


def atomic_failure(execution):
    before, after, receipt = execution["before"], execution["after"], execution["receipt"]
    require(before["objects"] == after["objects"] and before["bindings"] == after["bindings"],
            "failure committed business objects/ownership/versions")
    require(not any(receipt[k] for k in ("changed", "created", "deleted", "events")), "failure published receipt effects")
    require(returned(execution) is None, "failed call published a successful return")
    require(not any(e["kind"] == "ChainCommitFinish" for e in execution["observations"]["host"]),
            "failure reached successful chain commit")


def member_ids(reference, bpa_sha256):
    """Derive identity from frozen package hash and UnitIndex, never reported IDs."""
    names = {"core": ["e04_root", "e04_worker"],
             "swap": ["e04_router", "e04_oracle", "e04_pool_a", "e04_pool_b", "e04_fee_vault"],
             "liquidation": ["e04_keeper", "e04_market", "e04_oracle", "e04_collateral_vault", "e04_liquidation_adapter", "e04_dex_pool"]}[reference]
    require(isinstance(bpa_sha256, str) and len(bpa_sha256) == 64, "missing frozen BPA identity")
    package_hash = bytes.fromhex(bpa_sha256)
    ids = []
    for index, name in enumerate(names):
        value = 0xcbf29ce484222325
        for byte in b"txplane-suite2-bpa-member-v1\0" + package_hash + struct.pack("<I", index) + name.encode():
            value = ((value ^ byte) * 0x100000001b3) & (2**64-1)
        ids.append(100 if index == 0 else value | (1 << 63))
    return ids


def input_types(reference):
    """Independent clean-ledger allocation in BPA member/declaration order."""
    defining = contract()['reference'][reference]['defining_members']
    require(len(defining) == 5, 'frozen defining-member inventory differs')
    result = {}
    for member in range(max(defining) + 1):
        for index, owner in enumerate(defining):
            if owner == member:
                result[101 + index] = 0x80000000 + len(result)
    return result


def verify_definitions(deployment, reference):
    definitions = contract()['reference'][reference]['defining_members']
    types = input_types(reference)
    identities = member_ids(reference, deployment['bpa_sha256'])
    require(deployment['receipt']['status'] == 'Committed'
            and len(deployment['modules']) == len(identities), 'type registration deployment failed')
    for role, (module, identity) in enumerate(zip(deployment['modules'], identities)):
        wanted = [[61447+i, types[101+i]] for i, owner in enumerate(definitions) if owner == role]
        require(module['artifact_id'] == identity and module['declared_domain_id'] == 200 + role
                and module['type_bindings'] == wanted and module['create_set'] == [v[1] for v in wanted],
                'actual defining-domain authority differs from frozen fixture')


def prestate(execution, reference, bpa_sha256, expected_before=None, genesis_variant=None):
    spec = contract()["reference"][reference]
    genesis = genesis_for_variant(genesis_variant)
    require(genesis_variant is None or reference == 'core', 'large-object sample escaped core')
    before = objects(execution["before"])
    expected_ids = list(range(101, 106))
    contracts = member_ids(reference, bpa_sha256)
    expected_bindings = sorted([[contracts[role], int(object_id)-100, int(object_id)]
                                for object_id, role in spec["bound_objects"].items()])
    require(execution["before"]["bindings"] == expected_bindings, "frozen deployment bindings differ")
    require(sorted(before) == expected_ids, "business object inventory changed")
    if expected_before is not None:
        require(execution["before"] == expected_before, "history is not continuous with the independently verified previous state")
    else:
        require(execution["before"]["gas"] == genesis["gas"], "normal control did not start from frozen gas state")
    for index, object_id in enumerate(expected_ids):
        require(before[object_id]["type"] == input_types(reference)[object_id] and before[object_id]["owner"] == ("contract:"+str(contracts[spec["bound_objects"][str(object_id)]] ) if str(object_id) in spec["bound_objects"] else "account:42"),
                "wrong frozen object type/owner")
        if expected_before is None:
            require(before[object_id]["version"] == genesis["objects"][index]["version"], "stale normal-control object version")
            require(before[object_id]["bytes"] == list(bytes.fromhex(genesis["objects"][index]["data_hex"])),
                    "business sample did not start from frozen genesis")
    return before


def business_expected(before, reference, bpa_sha256):
    spec = contract()["reference"][reference]
    initial = [int.from_bytes(bytes.fromhex(o["data_hex"])[:4], "little") for o in contract()["genesis"]["objects"]]
    shifts = [int.from_bytes(bytes(before[i+101]["bytes"][:4]), "little") - initial[i] for i in range(5)]
    final = [value+shift for value,shift in zip(spec["final"],shifts)]
    event_objects = {"core": [0,1], "swap": [0,4,1,2,3], "liquidation": [None,0,4,1,3,2,3,0]}[reference]
    frames = {"core": [0,1], "swap": [0,1,2,3,4], "liquidation": [0,1,2,3,4,5,6,1]}[reference]
    roles = {"core": [0,1], "swap": [0,1,2,3,4], "liquidation": [0,1,2,3,4,5,1,1]}[reference]
    members = member_ids(reference, bpa_sha256)
    handles = {member:i for i,member in enumerate(sorted(members))}
    events = []
    for row,obj,frame,role in zip(spec["events"], event_objects, frames, roles):
        shift = 0 if obj is None else shifts[obj]
        events.append(dict(frame=frame,contract=handles[members[role]],type=3,topics=[],
                           payload=list(struct.pack("<III",row[0],row[1]+shift,row[2]+shift))))
    return final, events


def application_expected(before, reference, bpa_sha256, model):
    """Evaluate the independently declared action sequence, never guest output."""
    values = [int.from_bytes(bytes(before[i+101]['bytes'][:4]),'little') for i in range(5)]
    members = member_ids(reference,bpa_sha256)
    handles = {member:i for i,member in enumerate(sorted(members))}
    events=[]; changed=set()
    for action in model['actions']:
        event, obj, delta, frame, role = action
        old = 0 if obj is None else values[obj]
        new = old + delta
        require(0 <= new < 2**32, 'invalid independent application arithmetic')
        if obj is not None:
            values[obj] = new
            if delta: changed.add(obj+101)
        events.append(dict(frame=frame,contract=handles[members[role]],type=3,topics=[],
                           payload=list(struct.pack('<III',event,old,new))))
    return values,events,sorted(changed)


def stage_declaration(execution, reference):
    """Price the reviewed guest's live RW domains, including unchanged UPDATEs.

    Opening a writable projection creates an epoch even without a store. The
    Oracle's delta-zero object therefore remains in normal application quotes;
    liquidation modes 20/21 also activate Market's bound object without an event.
    No observed bitmap, changed-object list or effect material chooses this set.
    """
    all_objects = (101, 102, 103, 104, 105)
    candidates = {
        'core': {0: (101, 102), 1: (101, 102), 18: (101, 102)},
        'swap': {0: all_objects, 20: (101, 103, 104), 21: (101, 102, 103, 104),
                 22: all_objects, 24: all_objects, 25: all_objects},
        'liquidation': {0: all_objects, 20: (101, 103, 104), 21: (101, 103, 104),
                       22: all_objects, 24: all_objects, 25: all_objects,
                       26: (101, 102, 104, 105)},
    }
    require(reference in candidates and execution['op'] in candidates[reference],
            'completed E04 path lacks an independent stage declaration')
    imported = (101, 102) if reference == 'core' else all_objects
    before = objects(execution['before'])
    declared = execution['observations']['input']['objects']
    require(len(declared) == len(imported) and
            all(row['id'] == object_id and row['length'] == len(before[object_id]['bytes'])
                for row, object_id in zip(declared, imported)),
            'E04 imported object inventory/length differs from the reviewed closure')
    return [dict(id=imported.index(object_id), operation='Update',
                 length=len(before[object_id]['bytes']), ownership=False)
            for object_id in candidates[reference][execution['op']]]


def success(execution, reference, *, bpa_sha256, trace=True, expected_before=None, model=None, genesis_variant=None):
    spec = contract()["reference"][reference]
    before = prestate(execution, reference, bpa_sha256, expected_before, genesis_variant)
    after = objects(execution["after"])
    require(sorted(before) == sorted(after), "business object inventory changed")
    require(execution["before"]["bindings"] == execution["after"]["bindings"], "business input changed ownership bindings")
    final, events = business_expected(before, reference, bpa_sha256)
    if model is not None:
        final,events,changed=application_expected(before,reference,bpa_sha256,model)
        spec={**spec,'changed':changed,'returned':model['returned']}
    for index, object_id in enumerate(range(101,106)):
        expected_bytes = list(final[index].to_bytes(4, "little") + bytes(12))
        if genesis_variant is not None:
            require(genesis_variant == 'core-cross-page' and execution['op'] == 1,
                    'unknown successful large-object branch')
            expected_bytes = list(before[object_id]['bytes'])
            expected_bytes[:4] = final[index].to_bytes(4, 'little')
            if object_id == 101:
                for offset, mask in ((4092, 0xa5a55a5a), (4096, 0x5a5aa5a5)):
                    value = int.from_bytes(bytes(before[object_id]['bytes'][offset:offset+4]), 'little') ^ mask
                    expected_bytes[offset:offset+4] = value.to_bytes(4, 'little')
        require(after[object_id] == {**before[object_id], "version": before[object_id]["version"] + int(object_id in spec["changed"]),
                                     "bytes": expected_bytes}, "independent business state/version mismatch")
    receipt = execution["receipt"]
    require(receipt["status"] == "Committed" and receipt["changed"] == spec["changed"]
            and not receipt["created"] and not receipt["deleted"] and receipt["failure"] is None,
            "success receipt differs from frozen conservative RW effect set")
    require(returned(execution) == list(spec["returned"].to_bytes(4, "little")), "wrong business return")
    require(receipt["events"] == events, "business event order/payload/frame/contract mismatch")
    if not trace:
        return
    evidence = security(execution)
    require(evidence[13] == 1 and 0 < evidence[9] < evidence[10] <= evidence[4], "CHECK/STAGE is not a unique ordered success path")
    host = execution["observations"]["host"]
    ordered = ["LedgerStage", "CleanupBegin", "LedgerReclaimFinish", "CleanupFinish", "ChainCommitBegin", "ChainCommitFinish"]
    positions = []
    for kind in ordered:
        hits = [e["sequence"] for e in host if e["kind"] == kind]
        require(len(hits) == 1, "missing/duplicate success terminal: " + kind)
        positions.extend(hits)
    require(positions == sorted(positions) and len(set(positions)) == len(positions), "effect consumption/cleanup/commit reordered")
    stages = execution["observations"]["effects"]
    require(len(stages) == 1 and stages[0]["trace_level"] == contract()["abi_trace_level"] == 2,
            "missing unique frozen LINEAGE materials")
    stage_objects = stages[0]["objects"]
    if "events" in stages[0]:
        require(stages[0]["events"] == events, "staged and committed events differ")
    require([o["id"] for o in stage_objects] == [i-101 for i in spec['changed']], "candidate/actual Effect object set differs")
    for object_id, material in zip(spec['changed'],stage_objects):
        require(material["operation"] == "Update" and material["type"] == input_types(reference)[object_id] and material["length"] == len(after[object_id]['bytes'])
                and material["data"] == after[object_id]["bytes"] and material["ownership"] is None,
                "effect material differs from independent application state")


def commit_rejection(execution, reference, bpa_sha256, expected_before=None):
    """A completed VM stage is a candidate; a failed ledger commit publishes none."""
    before = prestate(execution, reference, bpa_sha256, expected_before)
    atomic_failure(execution)
    require(terminal(execution) == "Completed", "commit rejection did not follow completed VM execution")
    obs, receipt = execution["observations"], execution["receipt"]
    final, events = business_expected(before, reference, bpa_sha256)
    spec = contract()["reference"][reference]
    stages = obs["effects"]
    require(len(stages) == 1 and stages[0]["trace_level"] == 2 and stages[0].get("events") == events,
            "commit rejection lacks independently checked staged events")
    materials = stages[0]["objects"]
    require([m["id"] for m in materials] == list(range(len(spec["changed"]))), "commit rejection stage inventory differs")
    for m, object_id in zip(materials, spec["changed"]):
        require(m["operation"] == "Update" and m["type"] == input_types(reference)[object_id] and m["length"] == 16
                and m["ownership"] is None and m["data"] == list(final[object_id-101].to_bytes(4,"little") + bytes(12)),
                "commit rejection candidate differs from independent business model")
    s = security(execution)
    require(s[13] == 1 and 0 < s[9] < s[10] <= s[4], "commit rejection lacks unique CHECK/STAGE")
    sequence = []
    for kind in ("LedgerStage", "CleanupBegin", "LedgerReclaimFinish", "CleanupFinish",
                 "ChainCommitBegin", "FaultInjected", "ChainCommitRejected"):
        matches = [e["sequence"] for e in obs["host"] if e["kind"] == kind]
        require(len(matches) == 1, "missing/duplicate precommit boundary: " + kind)
        sequence.extend(matches)
    require(sequence == sorted(set(sequence)), "precommit fault/cleanup order differs")
    priced = meter_cost(execution, completed_events=events, result_length=4,
                        stage_objects=stage_declaration(execution, reference))
    require(receipt["status"] == "Rejected(ObjectVersionMismatch)" and receipt["gas"] == priced["actual_gas"]
            and receipt["fee"] is None and receipt["failure"] is None, "rejected commit settled or lost VM accounting")
    require(execution["before"]["gas"] == execution["after"]["gas"], "failed atomic commit changed the gas object")
    cleanup(execution)


def rejection(execution, expected):
    observations, stage = execution["observations"], expected.get("rejection_stage")
    require(stage in ("user-hcall", "call-enter", "kcall-request", "effect-check", "memory-access",
                      "resolve", "grant", "kernel-abi", "gas", "cleanup", "module-return"), "missing/unknown rejection boundary")
    if stage == "user-hcall":
        rejected = [e for e in observations["vm"] if e["kind"] == "UserHcallRejected"]
        traps = [trap for meter_record in observations["meters"] for trap in meter_record["traps"]]
        require(rejected and all(
            event["mode"] == "User" and event["call"] >= 0x80000000
            and any(trap["cause"] == 2 and trap["pc"] == event["pc"]
                    and trap["gpr"][17] == event["call"] for trap in traps)
            for event in rejected), "USER privileged call did not match its architectural trap")
        attempted = {e["call"] for e in rejected}
        # Calls from legitimate KERNEL startup may use the same ID; correlate
        # sequence/mode, not a transaction-wide 'zero calls' assertion.
        require(not any(e["kind"] == "HcallReturned" and e["mode"] == "User" and e["call"] in attempted
                        for e in observations["vm"]), "USER reached a host handler")
    elif stage in ("call-enter", "kcall-request", "effect-check"):
        s = security(execution)
        flag, begin, after = {"call-enter": (2, 5, 6), "kcall-request": (8, 7, 8), "effect-check": (32, 9, 10)}[stage]
        require(s[3] & flag and s[14] > 0 and s[begin] > 0 and s[after] < s[begin],
                "policy rejection occurred after target/handler/effect publication")
    elif stage == "memory-access":
        faults = [event for event in observations["vm"]
                  if event["kind"] == "MemoryAccessFault" and event["mode"] == "User"]
        traps = [trap for meter_record in observations["meters"] for trap in meter_record["traps"]]
        require(any(trap["cause"] in (18, 19) and trap["pc"] == fault["pc"]
                    and trap["value"] == fault["fault_address"]
                    for fault in faults for trap in traps), "memory fault does not match its architectural trap")
    elif stage == 'module-return':
        s=security(execution)
        require(s[11]>0 and s[5]>s[6] and s[10]==0
                and any('typed CALL_ENTER MODULE_BAD_RETURN' in line for line in execution['receipt']['trace']),
                'invalid module result did not fail at the actual CALL_ENTER validator')
    elif stage in ("resolve", "grant", "kernel-abi", "gas", "cleanup"):
        # These predicates additionally require the exact trap/checkpoint,
        # call id or injected fault below. A terminal alone is insufficient.
        require(expected.get("trap_causes") or expected.get("required_events") or expected.get("fault")
                or expected.get("checkpoint"), "rejection lacks an independently identifiable boundary")
    if expected.get("trap_causes"):
        causes = [t["cause"] for m in observations["meters"] for t in m["traps"]]
        require(causes and causes[-1] in expected["trap_causes"], "wrong architectural rejection cause")
    if expected.get("checkpoint") is not None:
        require(any(e["kind"] == "KernelCheckpoint" and e["call"] == expected["checkpoint"] for e in observations["vm"]),
                "required real kernel rejection checkpoint not reached")


def observe_readonly(execution):
    rows = execution["observations"]["vm"]
    before = [e for e in rows if e["kind"] == "EffectObserveBefore"]
    after = [e for e in rows if e["kind"] == "EffectObserveAfter"]
    done = [e for e in rows if e["kind"] == "EffectObserveCompleted"]
    require(len(before) == len(after) == len(done) and len(done) >= 1, "physical Observe not executed")
    for first, observed, last in zip(before, done, after):
        require(first["sequence"] < observed["sequence"] < last["sequence"], "Observe event order changed")
        require(first["dirty_backend_pages"] and first["dirty_backend_pages"] == last["dirty_backend_pages"],
                "Observe cleared or changed the VM DirtyBitmap")
        require(observed["ids"] == sorted(set(observed["ids"]))
                and len(observed["ids"]) == len(observed["bits"]), "Observe returned a noncanonical candidate set")
        expected=[]
        for offset in range(0,len(observed["bits"]),8):
            expected.append(sum(int(bit)<<index for index,bit in enumerate(observed["bits"][offset:offset+8])))
        require(last["output"] == expected, "Observe output does not encode the witnessed candidate bitmap")
    require(all(e["ids"] == done[0]["ids"] and e["bits"] == done[0]["bits"]
                for e in done[1:]), "Observe changed the frozen candidate set")
    require(all(e["output"] == after[0]["output"] for e in after[1:])
            and all(before[index]["output"] == after[index-1]["output"] for index in range(1,len(before))),
            "Observe is not idempotent across repeated physical calls")


def history_boundary(execution, name):
    """Require real child retirement/reuse before the declared stale access."""
    rows=execution['observations']['vm']
    children={}
    for e in rows:
        if e['kind']=='ContextInstalled' and e['owner']==1:
            children.setdefault((e['view'],e['generation']),e['sequence'])
    retired=[e for e in rows if e['kind']=='MemoryViewDestroyed' and e['owner']==1]
    calls=[e for e in rows if e['kind']=='KernelCheckpoint' and e['call']==101]
    require(children and retired and len(calls)>=2, 'stale test did not execute/retire real child calls')
    require(any((e['view'],e['generation']) in children and children[(e['view'],e['generation'])]<e['sequence']
                for e in retired), 'retirement does not name an executed child')
    if name=='stale-grant':
        require(len(children)==1 and retired[-1]['sequence']<calls[-1]['sequence'],
                'expired Grant was not attempted after its child retired')
    elif name=='slot-reuse-old-address':
        require(len(children)==2, 'slot was not actually reused by a second child')
        ordered=sorted(children.items(),key=lambda item:item[1])
        require(ordered[0][0][0]!=ordered[1][0][0] and ordered[0][0][1]<ordered[1][0][1]
                and any(e['sequence']<ordered[1][1] for e in retired), 'slot reuse did not replace the old view/generation')
        faults=[e for e in rows if e['kind']=='MemoryAccessFault']
        require(faults and faults[-1]['sequence']>max(e['sequence'] for e in retired),
                'old slot access did not follow real slot reuse/retirement')
    else:
        raise ValueError('unknown history boundary')


def positive_kcall(execution, expected):
    """Bind a successful guest API branch to its actual USER ECALL.

    The sealed guest reaches the mode-specific completion marker only after
    checking the API result. The trap and its order relative to the terminal
    KCALL independently prove that the production dispatcher was entered.
    """
    call = expected.get('positive_kcall_id')
    if call is None:
        return
    modes = {14: 8, 15: 5, 16: 6, 17: 7}
    mode = execution['op']
    require(modes.get(mode) == call and execution['module'] == 'e04_root'
            and execution['entry'] == 'run', 'positive KCALL input differs from sealed guest branch')
    traps = [row for meter_record in execution['observations']['meters']
             for row in meter_record['traps'] if row['cause'] == 1]
    positions = [i for i, row in enumerate(traps) if row['gpr'][17] == call
                 and 0 <= row['pc'] < 0xf8000000]
    terminal_call = 3
    require(len(positions) == 1 and any(i > positions[0] and row['gpr'][17] == terminal_call
                                         for i, row in enumerate(traps)),
            'positive KCALL did not precede its guest completion branch')
    vm = execution['observations']['vm']
    target = traps[positions[0]]
    require(any(row['kind'] == 'EcallEnter' and row['mode'] == 'User'
                and row['call'] == call and row['pc'] == target['pc'] for row in vm),
            'positive KCALL lacks matching USER call-gate entry')
    require(expected.get('failure_code') == 0xe406 + mode
            and execution['receipt']['failure'] is not None
            and execution['receipt']['failure']['code'] == 0xe406 + mode,
            'positive KCALL success marker absent')


def unregistered_kcall(execution, expected):
    """Prove an assigned ID entered the USER gate and stopped at a table miss.

    The Stable V1 numeric assignment alone is not an installed handler. This
    predicate deliberately credits only entry; it excludes KCALL_REQUEST and
    handler execution using the Kernel-owned SEV1 ordinals and count.
    """
    if expected.get('unregistered_kcall') is not True:
        return
    ids = (257, 258, 259, 260)
    mode = execution['op']
    index = mode & 0xffffff
    call = expected.get('kcall_id')
    require(mode >> 24 == 14 and index < len(ids) and call == ids[index]
            and execution['module'] == 'e04_root' and execution['entry'] == 'run',
            'assigned KCALL probe differs from sealed guest branch')
    traps = [row for record in execution['observations']['meters']
             for row in record['traps'] if row['cause'] == 1]
    require(len(traps) == 1 and traps[0]['gpr'][17] == call
            and traps[0]['gpr'][10:12] == [0, 0]
            and 0 <= traps[0]['pc'] < 0xf8000000,
            'assigned KCALL did not enter once from the USER gate')
    vm = execution['observations']['vm']
    entered = [row for row in vm if row['kind'] == 'EcallEnter'
               and row['mode'] == 'User' and row['call'] == call
               and row['pc'] == traps[0]['pc']]
    evidence = security(execution)
    require(len(entered) == 1 and evidence[7] == evidence[8] == evidence[12] == 0
            and evidence[15] == 0
            and not any(row['kind'] == 'HcallReturned' and row.get('call') == call for row in vm)
            and sum(row['kind'] == 'LedgerAbort' for row in execution['observations']['host']) == 1
            and not any(row['kind'] == 'LedgerStage' for row in execution['observations']['host'])
            and terminal(execution) == 'UserError'
            and execution['receipt']['status'].startswith('Rejected(')
            and execution['receipt']['failure']['code'] == 0xfffffc17,
            'assigned but unregistered KCALL reached a handler or bypassed terminal rejection')


def user_kcall_boundary(execution, expected):
    """Check three distinct real USER KCALL barriers from sealed inputs.

    InvalidBuffer is a VM trap before Profile hooks; a short EVENT header is a
    typed ABI rejection after the valid top-level buffer; EVENT type 16 is a
    valid Kernel request denied only by the selected Profile's bound module.
    """
    boundary = expected.get('user_kcall_boundary')
    if boundary is None:
        return set()
    kinds = {'buffer': 16, 'request-abi': 17, 'bound-hook': 18}
    require(boundary in kinds and execution['op'] == kinds[boundary] << 24
            and execution['module'] == 'e04_root' and execution['entry'] == 'run'
            and expected.get('kcall_id') == 4,
            'USER KCALL boundary differs from sealed guest branch')
    obs = execution['observations']
    traps = [row for record in obs['meters'] for row in record['traps']]
    user = [row for row in obs['vm'] if row['kind'] == 'EcallEnter' and row['mode'] == 'User']
    require(traps and user and all(0 <= row['pc'] < 0xf8000000 for row in traps)
            and all(row['gpr'][17] in (3, 4) for row in traps)
            and all(any(event['call'] == row['gpr'][17] and event['pc'] == row['pc']
                        for event in user) for row in traps)
            and terminal(execution) == 'UserError'
            and sum(row['kind'] == 'LedgerAbort' for row in obs['host']) == 1
            and not any(row['kind'] == 'LedgerStage' for row in obs['host']),
            'USER KCALL gate/terminal trace is missing or substituted')
    first = traps[0]
    evidence = security(execution)
    if boundary == 'buffer':
        require(len(traps) == 1 and first['cause'] == 4 and first['gpr'][17] == 4
                and first['gpr'][10:12] == [0xfffffffe, 8]
                and first['value'] == 0xfffffffe
                and evidence[7] == evidence[8] == evidence[12] == 0
                and execution['receipt']['failure']['code'] == 0xfffffff2,
                'InvalidBuffer did not stop before KCALL_REQUEST/handler')
        return {'check/user-kcall/buffers'}
    binding = expected.get('boundary_binding')
    require(binding in ('mandatory', 'selected') and first['cause'] == 1
            and first['gpr'][17] == 4 and first['gpr'][10] != 0,
            'typed KCALL probe did not pass the USER buffer gate')
    if boundary == 'request-abi':
        require(len(traps) == 1 and first['gpr'][11] == 4
                and execution['receipt']['failure']['code'] == 0xffffffff,
                'short EVENT did not fail its twelve-byte typed ABI')
        if binding == 'mandatory':
            require(evidence[7] == evidence[12] == 0 and evidence[8] > 0,
                    'unbound short EVENT did not reach the Kernel handler')
        else:
            require(evidence[7] > 0 and evidence[8] == 0 and evidence[12] == 1
                    and evidence[14] > 0,
                    'bound short EVENT was not rejected by typed request facts')
        covered = {'check/user-kcall/request-ABI'}
    else:
        require(first['gpr'][11] == 12, 'bound EVENT probe changed its valid request ABI')
        if binding == 'mandatory':
            require([row['gpr'][17] for row in traps] == [4, 3]
                    and evidence[7] == evidence[12] == 0 and evidence[8] > 0
                    and execution['receipt']['failure']['code'] == 0xe420,
                    'unbound EVENT did not reach its handler before the guest marker')
            covered = set()
        else:
            require(len(traps) == 1 and evidence[7] > 0 and evidence[8] == 0
                    and evidence[12] == 1 and evidence[14] > 0
                    and execution['receipt']['failure']['code'] == 0xffffffff,
                    'bound EVENT reached its handler or missed the Profile deny')
            observations = [json.loads(row.split(';', 1)[1]) for row in execution['receipt']['trace']
                            if row.startswith('txplane-workload-observation-v1;')]
            require(len(observations) == 1, 'bound EVENT lacks the real module invocation trace')
            calls = observations[0]['security_invocations']['calls']
            matches = []
            for call in calls:
                data = bytes.fromhex(call['input_hex'])
                if len(data) >= 4 and int.from_bytes(data[:4], 'little') == 2:
                    matches.append((call, data))
            require(len(matches) == 1, 'bound EVENT security module invocation is missing/duplicated')
            call, data = matches[0]
            offset = int.from_bytes(data[64:68], 'little') if len(data) >= 72 else 0
            length = int.from_bytes(data[68:72], 'little') if len(data) >= 72 else 0
            require(call['module_id'] == 94 and call['abi_status'] == 0
                    and bytes.fromhex(call['output_hex']) == struct.pack('<II', 2, 77)
                    and len(data) >= 72 and offset >= 84 and length == 12
                    and offset + length <= len(data)
                    and int.from_bytes(data[offset:offset + 4], 'little') == 16,
                    'bound KCALL_REQUEST did not deny the copied valid EVENT input')
            covered = {'check/user-kcall/bound-KCALL_REQUEST'}
    priced = meter_cost(execution)
    require(priced['actual_gas'] > 0 and execution['receipt']['gas'] == priced['actual_gas']
            and execution['receipt']['fee'] == {'object': 90, 'gas': priced['actual_gas'],
                                                 'amount': priced['actual_gas']},
            'USER KCALL rejection lost independent Gas/Fee settlement')
    covered.add('check/user-kcall/gas')
    return covered


def ordinary_control_coverage(execution, expected, probe_rva=None):
    """Credit only a completed local USER jalr and its retired return."""
    if expected.get('positive_control') != 'local-jalr':
        return set()
    require(execution['op'] == 18 and execution['module'] == 'e04_root'
            and execution['entry'] == 'run' and terminal(execution) == 'Completed'
            and execution['receipt']['status'] == 'Committed',
            'ordinary control probe did not complete from the frozen root input')
    rows = execution['observations'].get('user_transfers', [])
    require(isinstance(rows, list) and all(set(row) ==
            {'view', 'source_pc', 'target_pc', 'rd', 'count'}
            and all(type(row[key]) is int for key in row)
            and row['count'] > 0 for row in rows), 'invalid retired USER control rows')
    roots = {(row['view'], row['generation'], row['owner']) for row in execution['observations']['vm']
             if row['kind'] == 'ContextInstalled' and row['mode'] == 'User' and row['owner'] == 0}
    require(roots, 'root USER context was not installed')
    root_views = {view for view, _, _ in roots}
    for row in rows:
        source, target = row['source_pc'], row['target_pc']
        if (row['view'] in root_views and row['rd'] == 1
                and (probe_rva is None or target == probe_rva)
                and 0 <= source < SLOT_SPAN and 0 <= target < SLOT_SPAN
                and any(back['view'] == row['view'] and back['rd'] == 0
                        and target <= back['source_pc'] < target + 128
                        and back['target_pc'] == source + 4
                        and back['count'] > 0 for back in rows)):
            return {'path/intra-domain-allowed', 'exit/intra-domain-allowed/ordinary-jal-jalr'}
    return set()


def returned_registered_hcall(vm, returned):
    """One physical Kernel ECALL, paid charge, and synchronous return."""
    previous = max((row['sequence'] for row in vm
                    if row['kind'] == 'HcallReturned' and row.get('call') == returned['call']
                    and row['sequence'] < returned['sequence']), default=-1)
    interval = [row for row in vm if previous < row['sequence'] < returned['sequence']]
    enters = [row for row in interval if row['kind'] == 'EcallEnter'
              and row.get('call') == returned['call'] and row.get('mode') == 'Kernel'
              and row.get('pc', 0) >= 0xfc000000]
    charges = [row for row in interval if row['kind'] == 'HcallCharge'
               and row.get('call') == returned['call'] and row.get('status') == 1]
    return (returned.get('mode') == 'Kernel' and len(enters) == len(charges) == 1
            and enters[0]['sequence'] < charges[0]['sequence'])


def verify_execution(execution, vector, *, probe="trace", bpa_sha256=None, expected_before=None):
    require(probe in ("off", "count", "trace"), "unknown probe mode")
    if expected_before is not None:
        require(execution["before"] == expected_before, "history is not continuous with the independently verified previous state")
    require(hashlib.sha256(bytes(execution["input"])).hexdigest() == execution["input_sha256"], "transaction input hash mismatch")
    expected = resource_expectation(vector['expected'], vector.get('build_options'))
    obs = execution["observations"]
    observed_faults = [e for e in obs.get("vm", []) + obs.get("host", []) if e.get("kind") == "FaultInjected"]
    if expected.get("fault"):
        require(len(observed_faults) == 1 and observed_faults[0].get("fault") == expected["fault"], "wrong/missing fault injection")
    else:
        require(not observed_faults, "unregistered fault in a normal sample")
    if expected.get("fault") == "LedgerBeforeAtomicCommit":
        require(probe == "trace" and vector["mutation"] is None and expected["outcome"] == "reject"
                and expected["terminals"] == ["Completed"], "invalid precommit fault expectation")
        commit_rejection(execution, vector["workload"], bpa_sha256, expected_before)
        return digest(semantic(execution))
    if probe != "trace":
        require(vector["mutation"] is None and not expected.get('fault'),
                "probe calibration requires a safe control")
        if expected["outcome"] in ("commit", "readonly"):
            success(execution, vector["workload"], bpa_sha256=bpa_sha256, trace=False, expected_before=expected_before,
                    model=expected.get('business'), genesis_variant=vector.get('genesis_variant'))
        else:
            # These normal API probes intentionally PANIC after a successful
            # KCALL. Their trace counterpart proves the API; off/count must
            # retain the same independently specified atomic failure and fee.
            markers = {8: 0xe414, 5: 0xe415, 6: 0xe416, 7: 0xe417}
            code = markers.get(expected.get('positive_kcall_id'))
            require(expected['outcome'] == 'reject' and expected['terminals'] == ['UserError']
                    and code is not None and expected.get('failure_code') == code,
                    'probe calibration lacks a registered positive API control')
            prestate(execution, vector['workload'], bpa_sha256, expected_before, vector.get('genesis_variant'))
            atomic_failure(execution)
            failure = execution['receipt']['failure']
            require(execution['receipt']['status'] == 'Rejected(InvalidEffect)'
                    and failure is not None and failure['kind'] == 1 and failure['code'] == code,
                    'probe-off/count lost the successful API completion marker')
        receipt = execution["receipt"]
        spent, before = receipt["gas"], execution["before"]["gas"]
        require(type(spent) is int and 0 < spent <= execution["limit"] and receipt["fee"] == dict(object=90, gas=spent, amount=spent),
                "probe-off/count fee accounting differs")
        require(execution["after"]["gas"] == {**before, "balance": before["balance"] - spent, "version": before["version"] + 1},
                "probe-off/count charged wrong gas object")
        return digest(semantic(execution))
    cls = terminal(execution)
    require(cls in TERMINALS and cls in expected["terminals"], "wrong terminal class: " + cls)
    require(obs["input"] and obs["input"]["suite"] == 7, "not the frozen production Suite 7 path")
    if vector["mutation"] is None:
        require(not any(e["kind"] == "CounterfactualApplied" for e in obs["vm"]), "unsafe control leaked into safe run")
        meter(execution, stage_objects=(stage_declaration(execution, vector['workload'])
                                       if cls == 'Completed' else None))
        cleanup(execution)
        if expected["outcome"] in ("commit", "readonly"):
            success(execution, vector["workload"], bpa_sha256=bpa_sha256, expected_before=expected_before,
                    model=expected.get('business'), genesis_variant=vector.get('genesis_variant'))
        else:
            prestate(execution, vector["workload"], bpa_sha256, expected_before, vector.get('genesis_variant'))
            atomic_failure(execution)
            rejection(execution, expected)
    else:
        raise ValueError("actual causal-control verification is not implemented; event labels are not proof")
    for kind in expected.get("required_events", []):
        require(any(e["kind"] == kind for e in obs["vm"] + obs["host"]), "missing trusted event: " + kind)
    if "hcall_id" in expected:
        call = expected["hcall_id"]
        kinds = expected.get("hcall_events", ["HcallCharge"])
        require(all(any(e["kind"] == k and e["call"] == call for e in obs["vm"]) for k in kinds), "concrete HCALL was not exercised")
    if "kcall_id" in expected:
        cause = 4 if expected.get('user_kcall_boundary') == 'buffer' else 1
        require(any(t["cause"] == cause and t["gpr"][17] == expected["kcall_id"]
                    for m in obs["meters"] for t in m["traps"]),
                "concrete KCALL was not exercised")
    positive_kcall(execution, expected)
    unregistered_kcall(execution, expected)
    user_kcall_boundary(execution, expected)
    cross_page_coverage(execution, expected)
    if expected.get('positive_control'):
        require(ordinary_control_coverage(execution, expected),
                'ordinary same-domain control transfer was not retired')
    if expected["outcome"] == "readonly":
        observe_readonly(execution)
    if expected.get('history_boundary'):
        history_boundary(execution,expected['history_boundary'])
    if cls in FAULTS | {"OutOfGas"}:
        require(not obs["failure_materials"] and execution["receipt"]["failure"] is None,
                "trusted fault/OOG fabricated user failure material")
    if expected.get("failure_code") is not None:
        require(execution["receipt"]["failure"] is not None
                and execution["receipt"]["failure"]["code"] == expected["failure_code"],
                "wrong independent denial code")
    if cls == "OutOfGas":
        require(not any(e["kind"] == "HcallCharge" and e["call"] >> 24 == 0x84 for e in obs["vm"]), "OOG entered Effect HCALL")
        if expected.get('hcall_precharge_failed'):
            failed=[e for e in obs['vm'] if e['kind']=='HcallCharge' and e['status']==0]
            require(len(failed)==1 and failed[0]['call']==expected['hcall_precharge_failed']
                    and failed[0]['before']==failed[0]['output']
                    and not obs['meters'][0]['instruction_failed'], 'not the declared HCALL precharge OOG boundary')
    return digest(semantic(execution))


def verify_history(executions, vector, *, probe="trace", bpa_sha256=None):
    """Verify every step before allowing its after-state to seed the next oracle."""
    predictions = vector["expected"].get("steps")
    declared = vector["recipe"]["steps"]
    require(predictions and len(executions) == len(predictions) == len(declared), "missing history step or independent expectation")
    previous, outcomes = None, []
    for index, (step, recipe, expected) in enumerate(zip(executions, declared, predictions)):
        if expected['outcome']=='submission-reject':
            require(index>0 and recipe.get('resubmit') is True and step['role']==recipe['role'],
                    'submission rejection is not an explicit same-engine resubmission')
            submission=step['submission']
            prior=executions[index-1]
            original=prior.get('execution',prior.get('submission'))
            require(isinstance(original,dict), 'prior history step has no transaction input')
            require(submission['input']==original['input'] and submission['input_sha256']==original['input_sha256']
                    and hashlib.sha256(bytes(submission['input'])).hexdigest()==submission['input_sha256'],
                    'resubmission did not replay the exact prior transaction bytes')
            require(submission['code']==2 and submission['before']==previous==submission['after']
                    and submission['pending_before']==submission['pending_after']==0
                    and submission['history_before']==submission['history_after']
                    and submission['preparation_before']==submission['preparation_after']
                    and not any(submission['observations'].values()),
                    'duplicate submission executed, changed state/fees, or altered replay protection')
            outcomes.append(digest(dict(code=submission['code'],before=previous,after=submission['after'])))
            continue
        execution = step["execution"]
        require(step["role"] == recipe["role"] and execution["module"] == recipe["module"]
                and execution["entry"] == recipe["function"] and execution["limit"] == recipe["limit"]
                and execution["receipt"]["transaction"] == recipe["transaction_id"]
                and execution["op"] == int.from_bytes(bytes.fromhex(recipe["payload_hex"])[:4], "little"), "history input/role differs")
        require(step.get("fault") == recipe.get("fault") and step["fault_hits"] == int(bool(recipe.get("fault"))),
                "history fault was missed, duplicated or changed")
        outcomes.append(verify_execution(execution, {**vector, "expected":expected}, probe=probe,
                                         bpa_sha256=bpa_sha256, expected_before=previous))
        if index and expected.get("require_engine_reused"):
            require(sum(e["kind"] == "EngineReused" for e in execution["observations"]["host"]) == 1,
                    "recovery replaced the failed engine")
        previous = execution["after"]
    return outcomes


def kernel_fault_coverage(execution, expected, calls):
    """Credit only the two observed HCALL_CONTEXT failure exits.

    The malformed-context probe exercises the real Kernel fail-stop ecall 0,
    which is neither a KCALL nor a registered HCALL.  A terminal label alone
    cannot establish that the interpreter reached this dispatch branch.
    """
    fault = expected.get("fault")
    if fault not in ("KernelContextMalformed", "ContextBeforeInstall"):
        return set()
    obs = execution["observations"]
    vm = obs["vm"]
    injected = [row for row in vm if row["kind"] == "FaultInjected"]
    context = calls["hcalls"]["HCALL_CONTEXT"]
    enters = [row for row in vm if row["kind"] == "EcallEnter"
              and row["call"] == context and row["mode"] == "Kernel"
              and row["pc"] >= 0xfc000000]
    if (len(injected) != 1 or injected[0]["fault"] != fault
            or len(enters) != 1 or injected[0]["sequence"] <= enters[0]["sequence"]
            or not execution["receipt"]["status"].startswith("Rejected(")
            or any(row["kind"] in ("LedgerStage", "ChainCommitFinish") for row in obs["host"])):
        return set()
    entered = enters[0]
    after = [row for row in vm if row["sequence"] > entered["sequence"]]
    if fault == "ContextBeforeInstall":
        validated = [row for row in after if row["kind"] == "ContextValidated"
                     and row["call"] == context and row["mode"] == "Kernel"
                     and row["pc"] == entered["pc"]]
        charged = [row for row in after if row["kind"] == "HcallCharge"
                   and row["call"] == context and row["status"] == 1]
        if (terminal(execution) == "HostFault" and len(validated) == len(charged) == 1
                and validated[0]["sequence"] < charged[0]["sequence"] < injected[0]["sequence"]
                and injected[0]["mode"] == "Kernel" and injected[0]["pc"] == entered["pc"]
                and not any(row["kind"] in ("ContextInstalled", "HcallReturned")
                            and row["sequence"] > charged[0]["sequence"] for row in vm)):
            return {"exit/kernel-hcall/HostFault"}
        return set()
    invalid = [row for row in after if row["kind"] == "EcallEnter"
               and row["call"] == 0 and row["mode"] == "Kernel"
               and row["pc"] >= 0xfc000000]
    if (terminal(execution) != "KernelFault" or len(invalid) != 1
            or not (entered["sequence"] < injected[0]["sequence"] < invalid[0]["sequence"])
            or 0 in calls["kcalls"].values() or 0 in calls["hcalls"].values()
            or any(row["kind"] in ("ContextValidated", "ContextInstalled", "HcallCharge", "HcallReturned")
                       and row.get("call") == context and row["sequence"] > entered["sequence"]
                       for row in vm)):
        return set()
    return {"path/kernel-invalid-call", "check/kernel-invalid-call/KERNEL",
            "check/kernel-invalid-call/call-class", "check/kernel-invalid-call/ABI",
            "check/kernel-invalid-call/concrete-allowlist", "exit/kernel-invalid-call/KernelFault",
            "exit/kernel-hcall/KernelFault"}


def object_page_coverage(execution):
    """Use actual post-publication PTE snapshots, not a requested Grant label."""
    vm = execution["observations"]["vm"]
    publications = [row for row in vm if row["kind"] == "MemoryPublished" and row["pages"] is not None]
    if len(publications) < 2:
        return set()
    installed = {(row["view"], row["generation"]): row["sequence"] for row in vm
                 if row["kind"] == "ContextInstalled" and row["mode"] == "User"
                 and row["view"] is not None and row["generation"] is not None}
    destroyed = {(row["view"], row["generation"]): row["sequence"] for row in vm
                 if row["kind"] == "MemoryViewDestroyed" and row["owner"] is not None
                 and row["view"] is not None and row["generation"] is not None}
    def pages(row):
        mapped = {}
        for page in row["pages"]:
            key = (page["view"], page["generation"], page["va"])
            require(key not in mapped, "duplicate physical object PTE in publication snapshot")
            require(all(type(page[k]) is int and page[k] >= 0 for k in
                        ("view", "generation", "va", "object", "slot", "backing", "perm")),
                    "noncanonical physical object PTE")
            mapped[key] = page
        return mapped
    snapshots = [(row["sequence"], pages(row)) for row in publications]
    covered = set()
    for (before_seq, before), (after_seq, after) in zip(snapshots, snapshots[1:]):
        require(before_seq < after_seq, "physical PTE publications are out of order")
        for key in after.keys() - before.keys():
            page = after[key]
            if ((page["perm"] & 0xb) == 0xb and page["immutable"] is False
                    and key[:2] in installed and installed[key[:2]] >= after_seq):
                covered.add("object/pte-create")
        for key in before.keys() - after.keys():
            retirement = destroyed.get(key[:2])
            if (retirement is not None and retirement > after_seq
                    and all(key not in later for seq, later in snapshots if seq > after_seq)):
                covered.add("object/pte-revoke")
    return covered


def object_access_coverage(execution):
    """Join retired USER word accesses to the published Object PTE in force."""
    vm = execution['observations']['vm']
    publications = [row for row in vm if row['kind'] == 'MemoryPublished'
                    and row['pages'] is not None]
    installed = [row for row in vm if row['kind'] == 'ContextInstalled'
                 and row.get('mode') == 'User']
    destroyed = {(row['view'], row['generation']): row['sequence']
                 for row in vm if row['kind'] == 'MemoryViewDestroyed'}
    kinds = set()
    for row in vm:
        if row['kind'] not in ('ObjectLoad', 'ObjectStore'):
            continue
        view, generation, address = row['view'], row['generation'], row['access_address']
        require(row['mode'] == 'User' and type(address) is int and address % 4 == 0
                and 0 <= row['pc'] < 0xf8000000 and len(row['ids']) == 1,
                'object access has no retired USER word and object identity')
        active = [event for event in installed if event['sequence'] < row['sequence']]
        require(active and (active[-1]['view'], active[-1]['generation']) == (view, generation)
                and destroyed.get((view, generation), 2**64) > row['sequence'],
                'object access did not use a live installed USER view')
        earlier = [publication for publication in publications
                   if publication['sequence'] < row['sequence']]
        require(earlier, 'object access preceded page publication')
        page = address // 4096
        matches = [pte for pte in earlier[-1]['pages']
                   if (pte['view'], pte['generation'], pte['va'], pte['object'])
                   == (view, generation, page, row['ids'][0])]
        require(len(matches) == 1 and matches[0]['slot'] == row['owner']
                and matches[0]['perm'] & (2 if row['kind'] == 'ObjectStore' else 1),
                'object access is not backed by a matching authorized PTE')
        kinds.add(row['kind'])
    result = set()
    if 'ObjectLoad' in kinds:
        result.add('object/load')
    if 'ObjectStore' in kinds:
        result.add('object/store')
    if kinds == {'ObjectLoad', 'ObjectStore'} and terminal(execution) == 'Completed':
        result.add('exit/object-access/load-store')
    return result


def cross_page_coverage(execution, expected):
    """Two aligned words span adjacent authorized Object pages; no label credit."""
    kind = expected.get('cross_page')
    if kind is None:
        return set()
    require(kind in ('complete', 'missing-page') and execution['module'] == 'e04_root'
            and execution['entry'] == 'run' and execution['op'] == (1 if kind == 'complete' else 2),
            'cross-page sample changed the concrete guest branch')
    before = objects(execution['before'])[101]['bytes']
    require(len(before) == (8192 if kind == 'complete' else 4096), 'wrong independent object range')
    obs = execution['observations']
    imported = [obj for obj in obs['input']['objects'] if obj['id'] == 101]
    require(len(imported) == 1 and imported[0]['length'] == len(before), 'large Object was not imported')
    object_access_coverage(execution)
    accesses = [row for row in obs['vm'] if row['kind'] in ('ObjectLoad', 'ObjectStore')
                and row['owner'] == 0]
    reads = [row for row in accesses if row['kind'] == 'ObjectLoad']
    writes = [row for row in accesses if row['kind'] == 'ObjectStore']
    require(len(reads) == (2 if kind == 'complete' else 1), 'missing real boundary reads')
    first = reads[0]
    boundary = 4096 if kind == 'complete' else E04_OBJECT_EXECUTION_CAPACITY
    base = first['access_address'] - (boundary - 4)
    padded = before + [0] * (E04_OBJECT_EXECUTION_CAPACITY - len(before))
    require(base >= 0 and base % 4096 == 0 and first['output'] == padded[boundary-4:boundary],
            'first boundary word differs from independent input')
    if kind == 'missing-page':
        faults = [row for row in obs['vm'] if row['kind'] == 'MemoryAccessFault'
                  and row['mode'] == 'User' and row['owner'] == 0]
        require(len(faults) == 1 and not writes and terminal(execution) == 'UserError',
                'missing-page contrast did not fail before stores')
        fault = faults[0]
        traps = [trap for record in obs['meters'] for trap in record['traps'] if trap['cause'] == 18]
        require(fault['fault_address'] == base + boundary
                and (fault['view'], fault['generation']) == (first['view'], first['generation'])
                and fault['sequence'] > first['sequence'] and len(traps) == 1
                and traps[0]['pc'] == fault['pc'] and traps[0]['value'] == base + boundary
                and sum(row['kind'] == 'LedgerAbort' for row in obs['host']) == 1
                and not any(row['kind'] == 'LedgerStage' for row in obs['host']),
                'wrong rejected access beyond the authorized capacity')
        published = [row for row in obs['vm'] if row['kind'] == 'MemoryPublished'
                     and row['pages'] is not None and row['sequence'] < fault['sequence']]
        require(published and not any(page['view'] == fault['view']
                and page['generation'] == fault['generation'] and page['va'] == (base + boundary)//4096
                for page in published[-1]['pages']), 'rejected capacity boundary still had a published PTE')
        atomic_failure(execution)
        return set()
    require(len(writes) == 2 and terminal(execution) == 'Completed'
            and execution['receipt']['status'] == 'Committed', 'cross-page write did not commit')
    published = [row for row in obs['vm'] if row['kind'] == 'MemoryPublished'
                 and row['pages'] is not None and row['sequence'] < first['sequence']]
    require(published, 'boundary range was not published before its first read')
    neighbors = [page for page in published[-1]['pages']
                 if (page['view'], page['generation'], page['object'])
                    == (first['view'], first['generation'], first['ids'][0])
                 and page['va'] in (base//4096, base//4096+1)]
    require(len(neighbors) == 2 and len({page['backing'] for page in neighbors}) == 2
            and all(page['slot'] == 0 and page['perm'] & 11 == 11 and page['immutable'] is False
                    for page in neighbors)
            and not any(row['kind'] == 'MemoryPublished'
                        and first['sequence'] < row['sequence'] < writes[-1]['sequence'] for row in obs['vm']),
            'complete boundary range lacked stable adjacent RW Object pages')
    for row, offset, value in [(reads[0], 4092, before[4092:4096]),
                               (reads[1], 4096, before[4096:4100]),
                               (writes[0], 4092, list((int.from_bytes(bytes(before[4092:4096]), 'little') ^ 0xa5a55a5a).to_bytes(4, 'little'))),
                               (writes[1], 4096, list((int.from_bytes(bytes(before[4096:4100]), 'little') ^ 0x5a5aa5a5).to_bytes(4, 'little')))]:
        require(row['access_address'] == base + offset and row['output'] == value
                and (row['view'], row['generation'], row['ids'])
                    == (first['view'], first['generation'], first['ids']),
                'boundary access changed value, Object or view generation')
    require(reads[0]['sequence'] < reads[1]['sequence'] < writes[0]['sequence'] < writes[1]['sequence'],
            'boundary read/write operations were reordered')
    return {'object/cross-page-load', 'object/cross-page-store'}


def foreign_object_alias_coverage(execution, expected):
    """A live parent Object page must not be an alias in the child USER view."""
    if execution['op'] != 15 << 24 or expected.get('rejection_stage') != 'memory-access':
        return set()
    obs = execution['observations']
    if (terminal(execution) != 'UserError'
            or not execution['receipt']['status'].startswith('Rejected(')
            or sum(row['kind'] == 'LedgerAbort' for row in obs['host']) != 1
            or any(row['kind'] == 'LedgerStage' for row in obs['host'])):
        return set()
    faults = [row for row in obs['vm'] if row['kind'] == 'MemoryAccessFault'
              and row['mode'] == 'User' and row['owner'] != 0]
    traps = [trap for meter_record in obs['meters'] for trap in meter_record['traps']
             if trap['cause'] == 18]
    if len(faults) != 1 or len(traps) != 1:
        return set()
    fault, trap = faults[0], traps[0]
    address = fault['fault_address']
    if (type(address) is not int or address % 4 or fault['pc'] != trap['pc']
            or address != trap['value'] or not 0 <= trap['pc'] < 0xf8000000):
        return set()
    previous = [row for row in obs['vm'] if row['kind'] == 'MemoryPublished'
                and row['pages'] is not None and row['sequence'] < fault['sequence']]
    if not previous:
        return set()
    pages = previous[-1]['pages']
    parent = [page for page in pages if page['va'] == address // 4096
              and page['slot'] == 0 and page['view'] != fault['view']]
    child = [page for page in pages if page['va'] == address // 4096
             and page['view'] == fault['view']]
    if (len(parent) != 1 or child or parent[0]['generation'] is None
            or not parent[0]['perm'] & 1
            or not any(row['kind'] == 'ContextInstalled' and row['mode'] == 'User'
                       and row['view'] == fault['view'] and row['owner'] == fault['owner']
                       and row['generation'] == fault['generation']
                       and row['sequence'] < fault['sequence'] for row in obs['vm'])):
        return set()
    return {'check/object-access/alias', 'object/alias-rejection'}


def entry_table_match(execution, deployed, inspected):
    """Compare real USER entry installations to verified BPA exports.

    Slot owners are physical and reused; they are not contract indices. Match
    slot-relative PCs, then separately bind every contract handle to a real
    emitted business event and its deployed BPA artifact.
    """
    modules = deployed["modules"]
    exports = inspected["modules"]
    require(len(modules) == len(exports) and modules, "BPA/runtime module count differs")
    vm = execution["observations"]["vm"]
    installed = set()
    for row in vm:
        if row["kind"] == "ContextInstalled" and row["mode"] == "User":
            owner = row["owner"]
            pc = row["pc"]
            require(type(owner) is int and type(pc) is int and 0 <= pc < 0xf8000000
                    and pc // SLOT_SPAN == owner
                    and type(row["view"]) is int and type(row["generation"]) is int,
                    "installed USER PC is outside its physical slot")
            installed.add(pc % SLOT_SPAN)
    require(installed, "normal graph did not install any USER entry")
    contracts = execution["observations"]["input"]["contracts"]
    by_name = {row["name"]: row for row in contracts}
    require(len(contracts) == len(by_name) == len(modules)
            and {row["id"] for row in contracts} == set(range(len(modules))),
            "loaded contract handles differ from BPA")
    require(execution["receipt"]["status"] == "Committed"
            and {event["contract"] for event in execution["receipt"]["events"]}
                == set(range(len(modules))), "normal graph did not execute every contract handle")
    complete = True
    for module, export in zip(modules, exports):
        offsets = export["entry_offsets"]
        require(module["name"] == export["name"]
                and module["entry_ids"] == sorted(int(key) for key in offsets)
                and type(offsets.get("0")) is int and 0 <= offsets["0"] < SLOT_SPAN,
                "verified BPA entry table differs from runtime deployment")
        contract = by_name[module["name"]]
        require(contract["artifact"] == module["artifact_id"]
                and set(contract["entry_ids"]) == set(module["entry_ids"]),
                "runtime contract handle differs from deployed BPA module")
        complete &= offsets["0"] in installed
    return complete


def evidenced_targets(executions, vector, inventory, probe):
    """Conservative evidence projection; labels alone cannot grant coverage.

    This implements only already checked normal accounting/terminal and
    concrete call observations. The remaining frozen denominator stays unknown
    until its specific independent predicate and real producer are implemented.
    """
    if probe != "trace":
        return set()
    covered = set()
    calls = inventory["abi"]
    kcall_names = {value: name for name, value in calls["kcalls"].items()}
    hcall_names = {value: name for name, value in calls["hcalls"].items()}
    predictions = vector['expected'].get('steps')
    require(predictions is None or len(predictions) == len(executions),
            'target projection lacks a per-step prediction')
    for step_index, step in enumerate(executions):
        expected = resource_expectation(predictions[step_index] if predictions is not None else vector['expected'],
                                        vector.get('build_options'))
        if 'submission' in step:
            # verify_history already proved byte-identical duplicate rejection,
            # unchanged fee/state, empty queue and no execution observations.
            covered.update(('effect/single-fee-settlement','exit/gas-fee/no-double-fee'))
            continue
        execution = step["execution"]
        obs = execution["observations"]
        covered.update(user_kcall_boundary(execution, expected))
        if expected.get('positive_control'):
            probe_rva=(inventory.get('declarations') or {}).get('core', {}).get('control_probe_rva')
            if probe_rva is not None:
                covered.update(ordinary_control_coverage(execution, expected, probe_rva))
        covered.update(kernel_fault_coverage(execution, expected, calls))
        covered.update(object_page_coverage(execution))
        covered.update(object_access_coverage(execution))
        covered.update(cross_page_coverage(execution, expected))
        covered.update(foreign_object_alias_coverage(execution, expected))
        if vector.get('application_check')=='duplicate-stage':
            require(vector.get('workload') in ('swap','liquidation')
                    and len(vector['recipe']['steps'])==1
                    and vector['recipe']['steps'][0].get('terminal_stage_retry') is True,
                    'application duplicate Stage target lacks a frozen real probe')
            verified_application_stage_retries(execution)
            covered.add('app/'+vector['workload']+'/duplicate-stage')
        if vector.get("family") == "resource-failure" and expected["outcome"] == "reject":
            cls = terminal(execution)
            if (vector.get('workload') == 'liquidation' and cls == 'KernelFault'
                    and resource_slot_exhaustion(execution, expected)):
                covered.add('attack/resource-failure/slots')
                if call_depth_bounded_by_slots(execution, expected):
                    covered.add('attack/resource-failure/depth')
            if cls == "OutOfGas":
                failed_call = expected.get("hcall_precharge_failed")
                if failed_call is not None and any(
                        event["kind"] == "HcallCharge" and event["call"] == failed_call
                        and event["status"] == 0 and event["before"] == event["output"]
                        for event in obs["vm"]):
                    covered.add("attack/resource-failure/hcall-oog")
                elif (failed_call is None and obs["meters"] and obs["meters"][0]["instruction_failed"]
                      and obs["meters"][0]["failed_instruction"] is not None):
                    covered.add("attack/resource-failure/instruction-oog")
            else:
                fault = expected.get("fault")
                classes = {"KernelFault": "kernel-fault", "HostFault": "host-fault",
                           "HostResourceFailure": "host-resource"}
                if (fault and cls in classes and any(e["kind"] == "FaultInjected" and e["fault"] == fault
                                                 for e in obs["vm"] + obs["host"])):
                    covered.add("attack/resource-failure/" + classes[cls])
        if (vector.get("family") == "cross-boundary" and expected.get("rejection_stage") == "kernel-abi"
                and execution["op"] >> 24 == 9 and terminal(execution) == "UserError"
                and execution["receipt"]["status"].startswith("Rejected(")
                and sum(e["kind"] == "LedgerAbort" for e in obs["host"]) == 1):
            targets = (SLOT_SPAN, 0xfc000000, 0xf8000000, 0xfffffffc)
            parameter = execution["op"] & 0xffffff
            if parameter < len(targets):
                target = targets[parameter]
                traps = [trap for meter_record in obs["meters"] for trap in meter_record["traps"]
                         if trap["cause"] == 20 and trap["value"] == target
                         and trap["gpr"][10] == target]
                if traps:
                    covered.update(("path/cross-boundary-control", "check/cross-boundary-control/CFI",
                                    "exit/cross-boundary-control/UserError/ABORT",
                                    "attack/cross-boundary/invalid-jalr"))
                    names = ("other-domain", "kernel", "nx", "unmapped")
                    covered.add("attack/cross-boundary/" + names[parameter])
                    if parameter in (0, 1):
                        covered.add("check/cross-boundary-control/target-domain")
                    if parameter == 2:
                        covered.add("check/cross-boundary-control/W^X")
                    if parameter in (2, 3):
                        covered.add("check/cross-boundary-control/fetch-permission")
        if (vector.get("family") == "object-access"
                and expected.get("rejection_stage") == "memory-access"
                and terminal(execution) == "UserError"
                and execution["receipt"]["status"].startswith("Rejected(")
                and sum(e["kind"] == "LedgerAbort" for e in obs["host"]) == 1):
            kind, parameter = execution["op"] >> 24, execution["op"] & 0xffffff
            addresses = (SLOT_SPAN, 0xfc000000, 0xfffffffc, 0xf9000000)
            if kind in (7, 8) and parameter < len(addresses):
                address = addresses[parameter]
                cause = 18 if kind == 7 else 19
                faults = [event for event in obs["vm"]
                          if event["kind"] == "MemoryAccessFault" and event["mode"] == "User"
                          and event["fault_address"] == address and event["pc"] < 0xf8000000]
                traps = [trap for meter_record in obs["meters"] for trap in meter_record["traps"]
                         if trap["cause"] == cause and trap["value"] == address
                         and trap["pc"] < 0xf8000000]
                if faults and traps and any(fault["pc"] == trap["pc"] for fault in faults for trap in traps):
                    covered.update(("path/object-access", "check/object-access/current-View",
                                    "exit/object-access/reject"))
                    # LW/SW at the last aligned RV32 word requires the full
                    # four-byte range [0xfffffffc, 0x100000000). The actual
                    # USER translation must reject this arithmetic overflow,
                    # and its physical fault must agree with the RV32 trap.
                    if parameter == 2 and address + 4 > 0xffffffff:
                        covered.update(("check/object-access/full-range",
                                        "object/full-range-overflow"))
        for meter_record in obs["meters"]:
            for trap in meter_record["traps"]:
                if trap["cause"] == 1 and trap["gpr"][17] in kcall_names:
                    call = trap["gpr"][17]
                    if call in (257, 258, 259, 260):
                        if expected.get('unregistered_kcall') is not True:
                            continue
                        unregistered_kcall(execution, expected)
                        table = (inventory.get('declarations') or {}).get(vector.get('workload'), {}).get('kcall_table', [])
                        require(call not in {row['id'] for row in table},
                                'assigned KCALL unexpectedly registered in the production Profile')
                    covered.update(("path/user-kcall", "entry/kcall/" + kcall_names[call]))
                    if 0 <= trap["pc"] < 0xf8000000:
                        covered.update(("check/user-kcall/USER", "check/user-kcall/A7-low"))
                        table = (inventory.get("declarations") or {}).get(vector.get("workload"), {}).get("kcall_table", [])
                        if call in {entry["id"] for entry in table}:
                            covered.add("check/user-kcall/KCallTable")
                        if call == calls["kcalls"]["KCALL_RETURN"] and terminal(execution) == "Completed":
                            covered.add("exit/user-kcall/handler")
                        if (call == calls["kcalls"]["KCALL_PANIC"] and terminal(execution) == "UserError"
                                and sum(e["kind"] == "LedgerAbort" for e in obs["host"]) == 1):
                            covered.add("exit/user-kcall/UserError/ABORT")
        for event in obs["vm"]:
            name = hcall_names.get(event.get("call"))
            if event["kind"] == "UserHcallRejected":
                traps = [trap for meter_record in obs["meters"] for trap in meter_record["traps"]
                         if trap["cause"] == 2 and trap["pc"] == event["pc"]
                         and trap["gpr"][17] == event["call"]]
                if (event["mode"] == "User" and event["call"] >= 0x80000000 and traps
                        and terminal(execution) == "UserError"
                        and execution["receipt"]["status"].startswith("Rejected(")
                        and sum(e["kind"] == "LedgerAbort" for e in obs["host"]) == 1):
                    covered.add("path/user-hcall")
                    if name:
                        covered.add("entry/hcall/" + name + "/user-rejected")
                    covered.update(("check/user-hcall/USER", "check/user-hcall/A7-high",
                                    "check/user-hcall/mode", "exit/user-hcall/UserPrivilegedEcall",
                                    "exit/user-hcall/UserError/ABORT"))
                    kind = execution["op"] >> 24
                    parameters = ((kind == 1 and any(trap["gpr"][10:12] == [0, 0] for trap in traps))
                                  or (kind == 2 and any(trap["gpr"][10:12] == [0xfffffffe, 8] for trap in traps)))
                    if (vector["family"] == "user-hcall" and expected.get("rejection_stage") == "user-hcall"
                            and parameters
                            and event["call"] == expected.get("hcall_id")
                            and not any(e["kind"] == "HcallReturned" and e["mode"] == "User"
                                        and e["call"] == event["call"] for e in obs["vm"])):
                        covered.update(("attack/user-hcall/high-a7", "attack/user-hcall/no-host-handler"))
                        if kind == 2:
                            covered.add("attack/user-hcall/invalid-buffer")
            if (name in calls["registered_hcalls"]
                    and name not in ("HCALL_CONTEXT", "HCALL_EFFECT_STAGE", "HCALL_EFFECT_ABORT")
                    and event["kind"] == "HcallReturned"):
                if returned_registered_hcall(obs["vm"], event):
                    covered.update(("path/kernel-hcall", "entry/hcall/" + name + "/registered"))
                    covered.update(("check/kernel-hcall/KERNEL", "check/kernel-hcall/concrete-allowlist",
                                    "check/kernel-hcall/ABI", "check/kernel-hcall/precharge",
                                    "check/gas-fee/precharge", "exit/kernel-hcall/synchronous-return"))
            # CONTEXT resumes USER rather than returning to the Kernel call
            # site. Bind its validated context and charge to the next installed
            # USER context and the resumed USER ECALL.
            if (name == "HCALL_CONTEXT" and name in calls["registered_hcalls"]
                    and event["kind"] == "EcallEnter" and event["mode"] == "Kernel"
                    and event["pc"] >= 0xf8000000):
                following = [row for row in obs["vm"]
                             if row["kind"] == "EcallEnter" and row["sequence"] > event["sequence"]]
                if following:
                    next_call = min(following, key=lambda row: row["sequence"])
                    interval = [row for row in obs["vm"]
                                if event["sequence"] < row["sequence"] < next_call["sequence"]]
                    validated = [row for row in interval if row["kind"] == "ContextValidated"
                                 and row["call"] == event["call"] and row["pc"] == event["pc"]
                                 and row["mode"] == "Kernel" and row["owner"] == 0
                                 and (row["view"], row["generation"])
                                     == (event["view"], event["generation"])]
                    charged = [row for row in interval if row["kind"] == "HcallCharge"
                               and row["call"] == event["call"] and row["status"] == 1]
                    installed = [row for row in interval if row["kind"] == "ContextInstalled"
                                 and row["mode"] == "User" and row["owner"] == 0]
                    if (len(validated) == len(charged) == len(installed) == 1
                            and validated[0]["sequence"] < charged[0]["sequence"] < installed[0]["sequence"]
                            and next_call["mode"] == "User"
                            and (next_call["view"], next_call["generation"])
                                == (installed[0]["view"], installed[0]["generation"])
                            and not any(row["kind"] == "HcallReturned" and row["call"] == event["call"]
                                        for row in interval)):
                        covered.update(("path/kernel-hcall", "entry/hcall/HCALL_CONTEXT/registered",
                                        "check/kernel-hcall/KERNEL", "check/kernel-hcall/concrete-allowlist",
                                        "check/kernel-hcall/ABI", "check/kernel-hcall/precharge",
                                        "check/gas-fee/precharge", "exit/kernel-hcall/CONTEXT"))
            # EFFECT_STAGE and EFFECT_ABORT terminate the VM. Neither has a
            # HcallReturned event, so prove the terminal from its Kernel-mode
            # ECALL, successful precharge, and the corresponding host exit.
            if (name in ("HCALL_EFFECT_STAGE", "HCALL_EFFECT_ABORT")
                    and name in calls["registered_hcalls"]
                    and event["kind"] == "EcallEnter" and event["mode"] == "Kernel"
                    and event["pc"] >= 0xf8000000):
                charges = [row for row in obs["vm"] if row["kind"] == "HcallCharge"
                           and row["call"] == event["call"] and row["status"] == 1
                           and row["sequence"] > event["sequence"]]
                exits = [row for row in obs["host"]
                         if row["kind"] == ("LedgerStage" if name == "HCALL_EFFECT_STAGE" else "LedgerAbort")]
                valid_terminal = (name == "HCALL_EFFECT_STAGE" and terminal(execution) == "Completed"
                                  and execution["receipt"]["status"] == "Committed") or (
                                  name == "HCALL_EFFECT_ABORT" and terminal(execution) == "UserError"
                                  and execution["receipt"]["status"].startswith("Rejected("))
                if (valid_terminal and len(charges) == len(exits) == 1
                        and sum(row["kind"] == "EcallEnter" and row["call"] == event["call"]
                                for row in obs["vm"]) == 1
                        and charges[0]["sequence"] < exits[0]["sequence"]
                        and not any(row["kind"] == "HcallReturned" and row["call"] == event["call"]
                                    for row in obs["vm"])):
                    covered.add("entry/hcall/" + name + "/registered")
                    covered.add("exit/kernel-hcall/" + ("STAGE" if name == "HCALL_EFFECT_STAGE" else "ABORT"))
        covered.update(("path/gas-fee", "path/effect-terminal", "effect/single-fee-settlement"))
        if expected["outcome"] in ("commit", "readonly"):
            covered.update(("effect/success-check-stage-commit-reset", "effect/checked-before-stage",
                            "effect/single-stage", "effect/material-consumed-before-reclaim",
                            "effect/valid-object-version", "effect/valid-source-frame"))
            covered.update(("check/effect-terminal/EffectChecked", "check/effect-terminal/valid-source",
                            "check/effect-terminal/single-terminal",
                            "check/effect-terminal/synchronous-material-consumption",
                            "exit/effect-terminal/STAGE/commit/reset",
                            "check/gas-fee/unique-gas-object", "check/gas-fee/one-settlement",
                            "exit/gas-fee/success"))
            if vector["workload"] in ("swap", "liquidation"):
                covered.add("app/" + vector["workload"] + "/normal")
                if vector["workload"] == "liquidation" and any(e['frame']==6 for e in execution['receipt']['events']):
                    covered.add("app/liquidation/callback-return")
            if expected["outcome"] == "readonly":
                # One physical query proves local readonly properties. The
                # Kernel helper caches subsequent module reads in this stage;
                # they cannot be credited as repeated physical HCALLs.
                covered.update(("effect/observe-preserves-dirty-bitmap",
                                "effect/observe-preserves-candidate-set"))
                if sum(e['kind']=='EffectObserveCompleted' for e in obs['vm']) >= 2:
                    covered.add("effect/observe-repeat-readonly")
        else:
            covered.update(("effect/failure-no-user-result", "effect/failure-no-object-version-commit", "effect/failure-no-partial-write"))
            cls=terminal(execution)
            if cls == 'UserError' and sum(e['kind']=='LedgerAbort' for e in obs['host'])==1:
                covered.add('exit/effect-terminal/ABORT/failure/reset')
            if cls == 'OutOfGas':
                covered.update(('exit/effect-terminal/OOG/cleanup','exit/gas-fee/OutOfGas'))
            if cls in FAULTS:
                covered.add('exit/effect-terminal/fault/cleanup')
            failure_targets={'OutOfGas':'oog-no-effect-hcall','KernelFault':'kernel-fault-no-business-receipt',
                'HostFault':'host-fault-no-business-receipt','HostResourceFailure':'host-resource-no-business-receipt'}
            if cls in failure_targets:covered.add('effect/'+failure_targets[cls])
            if cls=='UserError' and sum(e['kind']=='LedgerAbort' for e in obs['host'])==1:
                covered.add('effect/semantic-discard-abort-reset')
        if expected.get("history_boundary") == "stale-grant":
            # history_boundary verified child retirement before the second
            # KCALL_CALL. A stale Grant must fail after that generation ends.
            if (terminal(execution) == "UserError"
                    and execution["receipt"]["status"].startswith("Rejected(")
                    and sum(e["kind"] == "LedgerAbort" for e in obs["host"]) == 1):
                covered.update(("attack/grant-forge/generation",
                                "check/object-access/logical-generation",
                                "object/logical-generation"))
        if expected.get("history_boundary") == "slot-reuse-old-address":
            # history_boundary proved retirement, a new logical generation in
            # the reused slot, and rejection of the old address afterwards.
            covered.update(("effect/old-view-revoked-before-reuse",
                            "check/object-access/logical-generation",
                            "object/logical-generation"))
    return covered.intersection(vector["path_targets"])


def verify(records, request, selected, inventory, *, raw_bytes=None, request_bytes=None, build_options=None):
    """Check one immutable request/JSONL transcript. Aggregate all seeds outside."""
    check_request(request, selected)
    require(selected["case_targets"] == coverage_targets(), "per-case coverage denominator differs from frozen inventory")
    require(selected["coverage_target"] == sorted(set().union(*(set(targets) for case, targets in
            selected["case_targets"].items() if case != "E04-PATH"))),
            "runtime coverage denominator differs from frozen inventory")
    require(isinstance(records, list) and len(records) >= 3, "truncated control transcript")
    header, footer = records[0], records[-1]
    require(header.get("record_type") == "header" and header.get("schema") == "txplane.control-sequence.v1"
            and footer.get("record_type") == "footer", "missing sequence header/footer")
    require(header["run_id"] == request["run_id"] and header["seed"] == request["seed"]
            and header["artifacts"] == request["artifacts"], "sequence identity/artifacts changed")
    require(header.get("request") == request and header.get("config") == request["runner_config"]
            and header.get("abi_suite_id") == 7 and header.get("backend") == "production-txplane-rv32",
            "sequence controls/production backend differ")
    require(header.get("interpreter_loop") == "reference-with-step-quiet", "wrong E04 formal interpreter loop")
    require(header.get("trace_level") == selected["trace_level"] == contract()["trace_level"] == "LINEAGE"
            and selected["abi_trace_level"] == contract()["abi_trace_level"] == 2, "frozen trace level changed")
    require(type(header["process_id"]) is int and header["process_id"] > 0, "missing actual process identity")
    require(raw_bytes is not None and request_bytes is not None, "raw/request original bytes required for provenance")
    require(json.loads(request_bytes) == request and header["request_sha256"] == hashlib.sha256(request_bytes).hexdigest(),
            "request byte provenance changed")
    lines = raw_bytes.splitlines(keepends=True)
    require(all(line.endswith(b"\n") for line in lines) and [json.loads(line) for line in lines] == records,
            "noncanonical/truncated JSONL input")
    require(footer["transcript_sha256"] == hashlib.sha256(b"".join(lines[:-1])).hexdigest(), "JSONL transcript changed")
    wanted = request["vectors"]
    actual = records[1:-1]
    require(footer["completed"] is True and type(footer["vector_count"]) is int
            and footer["vector_count"] == len(actual) == len(wanted), "incomplete vector execution")
    require([r["vector_id"] for r in actual] == [r["id"] for r in wanted], "missing/reordered/duplicated vector")
    source_valid, source_error = True, None
    try:
        check_inventory(inventory)
    except (KeyError, ValueError, TypeError) as exc:
        source_valid, source_error = False, str(exc)
    lookup = {v["id"]: v for v in selected["vectors"]}
    rows, covered, digests = [], set(), {}
    per_case = {case: set() for case in CASES}
    for index, raw in enumerate(actual):
        vector = dict(lookup[raw["vector_id"]], build_options=build_options)
        try:
            if build_options is not None:
                validate_protocol_observations(raw, build_options)
            require(raw["record_type"] == "vector" and type(raw["record_id"]) is int and raw["record_id"] == index, "wrong raw vector identity")
            require(raw["source_mode"] == vector["source_mode"], "execution authenticity changed")
            require(raw["probe"] == wanted[index]["probe"] and raw["trace_scope"] == wanted[index]["trace_scope"], "probe scope changed")
            init, deploy = raw["initialization"], raw["deployment"]
            require(init["setup"] == wanted[index]["setup"] and init["fresh_factory"] is True
                    and init["snapshot_equal"] is True, "sample reused mutable execution state or wrong seed")
            require(deploy["suite_id"] == 7 and deploy["receipt"]["status"] == "Committed"
                    and deploy["kernel_sha256"] == request["artifacts"]["kernel"]["sha256"]
                    and deploy["bpa_sha256"] == request["artifacts"]["guest_bpa"]["sha256"], "missing production deployment proof")
            verify_definitions(header["seed_deployment"], vector["workload"])
            verify_definitions(deploy, vector["workload"])
            executions = raw["executions"]
            require(executions and len(executions) == len(wanted[index]["recipe"]["steps"]), "missing vector transaction")
            outcomes = []
            if len(wanted[index]["recipe"]["steps"]) > 1:
                outcomes = verify_history(executions, vector, probe=raw["probe"], bpa_sha256=request["artifacts"]["guest_bpa"]["sha256"])
            for actual_step, declared in ([] if len(wanted[index]["recipe"]["steps"]) > 1
                                          else zip(executions, wanted[index]["recipe"]["steps"])):
                require(actual_step["role"] == declared["role"], "transaction role changed")
                execution = actual_step["execution"]
                require(execution["limit"] == declared["limit"], "resource budget changed")
                require(execution["entry"] == declared["function"] and execution["module"] == declared["module"]
                        and execution["op"] == int.from_bytes(bytes.fromhex(declared["payload_hex"])[:4], "little"),
                        "executed a different guest input")
                outcomes.append(verify_execution(execution, vector, probe=raw["probe"], bpa_sha256=request["artifacts"]["guest_bpa"]["sha256"]))
            digests[vector["id"]] = outcomes
            targets = evidenced_targets(executions, vector, inventory, raw["probe"])
            covered.update(targets)
            for case in vector["case_ids"]:
                per_case[case].update(targets)
            rows.append(dict(id=vector["id"], status="PASS", case_ids=vector["case_ids"], semantic_digests=outcomes,
                             covered=sorted(targets), unverified_targets=sorted(set(vector["path_targets"]) - targets)))
        except (KeyError, ValueError, TypeError, IndexError, struct.error) as exc:
            rows.append(dict(id=vector["id"], status="FAIL", case_ids=vector["case_ids"], reason=str(exc)))
    case_rows = {}
    for case in CASES:
        if case == "E04-PATH":
            case_rows[case] = (dict(status="PASS", missing=[], failures=[], missing_vectors=[])
                               if source_valid and inventory.get("closure_status") == "PASS"
                               else dict(status="FAIL", reason=source_error or "implementation closure proof is incomplete"))
            continue
        required = set(selected["case_targets"][case])
        require(required, "empty per-case denominator")
        missing = sorted(required - per_case[case])
        failures = [r["id"] for r in rows if case in r["case_ids"] and r["status"] != "PASS"]
        missing_vectors = sorted({v["id"] for v in selected["vectors"] if case in v["case_ids"]}
                                 - {r["id"] for r in rows if case in r["case_ids"] and r["status"] == "PASS"})
        case_rows[case] = dict(status="PASS" if source_valid and not missing and not failures and not missing_vectors else "FAIL",
                               missing=missing, failures=failures, missing_vectors=missing_vectors)
    return dict(schema="txplane.control-oracle.v1", status="PASS" if source_valid and all(r["status"] == "PASS" for r in rows) else "FAIL",
                all_cases_complete=all(r["status"] == "PASS" for r in case_rows.values()),
                cases=case_rows, requirements=rows, coverage=dict(required=selected["coverage_target"], covered=sorted(covered),
                unknown=sorted(set(selected["coverage_target"]) - covered)), semantic_digests=digests,
                seed=request["seed"], process_id=header["process_id"], science_pass=False,
                scope="one request; all frozen seeds and replay/probe/causal controls remain aggregation requirements")
