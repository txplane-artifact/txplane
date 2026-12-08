"""Synthetic unit records test validation only; no VM evidence is produced."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_inventory as inventory
import control_oracle as oracle
import control_workloads as workload
from real_evidence import RESET_FIELDS


BPA_SHA256 = "58f41a7c0dc0b58ec8d8a3617011d3e09ecca2e702968bf05fdc90307274b74d"
WORKER_ID = 11691575617204476313
CORE_TYPES = [0x80000000 + i for i in (0, 4, 1, 2, 3)]


def normal_fixture():
    initial, final = [100, 1000, 1000, 0, 2], [101, 1002, 1000, 0, 2]
    def state(values, version, balance):
        return dict(objects=[dict(id=i + 101, value=dict(owner=("contract:"+str(WORKER_ID) if i == 1 else "account:42"), version=(version if i < 2 else 0), type=CORE_TYPES[i],
                    bytes=list(value.to_bytes(4, "little") + bytes(12)))) for i, value in enumerate(values)],
                    bindings=[[WORKER_ID, 2, 102]], gas=dict(id=90, owner=42, version=version, balance=balance))
    events = [dict(frame=i, contract=i, type=3, topics=[], payload=list(struct.pack("<III", *payload)))
              for i, payload in enumerate(((0, 100, 101), (1, 1000, 1002)))]
    spent = 318  # 1 instruction + 256 HCALL + 1+4+32 declared object bytes + 24 event bytes
    words = [0] * 20
    words[:3] = [int.from_bytes(b"SEV1", "little"), 1, 80]
    words[4], words[9], words[10], words[13] = 3, 2, 3, 1
    receipt = dict(status="Committed", transaction=2, gas=spent, fee=dict(object=90, gas=spent, amount=spent),
                   changed=[101,102], created=[], deleted=[], failure=None, events=events,
                   trace=["txplane-suite4-result-v1;returned=02000000"])
    result = dict(input=[1, 2, 3], input_sha256=hashlib.sha256(bytes([1, 2, 3])).hexdigest(),
                  entry="run", module="e04_root", op=0, limit=8000000,
                  before=state(initial, 0, 1000000000), after=state(final, 1, 1000000000 - spent), receipt=receipt)
    stages = [dict(id=i, operation="Update", type=CORE_TYPES[i], length=16,
                   data=list(v.to_bytes(4, "little") + bytes(12)), ownership=None, writes=[])
              for i, v in enumerate(final[:2])]
    result["observations"] = dict(input=dict(suite=7,objects=[dict(id=i+101,length=16) for i in range(2)]),
        termination=[dict(transaction=2, **{"class": "Completed"}, gas_left=8000000-spent)],
        meters=[dict(transaction=2, instructions=[1, 0, 0], instruction_failed=False, failed_instruction=None,
                     hcalls=[[0x84000001, 0, 0, True]], traps=[])],
        vm=[dict(sequence=10, kind="HcallCharge", call=0x84000001, a0=0, a1=0, status=1, gas_left=7999999),
            dict(sequence=10, kind="EffectStageWrites", ids=[0,1], bits=[True,True]),
            dict(sequence=15, kind="Reclaimed", ids=[1, 2], bits=[True, True], reset={name:0 for name in RESET_FIELDS})],
        host=[dict(sequence=s, kind=k) for s, k in zip((11,12,14,16,17,18),
              ("LedgerStage", "CleanupBegin", "LedgerReclaimFinish", "CleanupFinish", "ChainCommitBegin", "ChainCommitFinish"))],
        security=[list(struct.pack("<20I", *words))], effects=[dict(trace_level=2, objects=stages)], failure_materials=[])
    vector = dict(id="unit-normal", family="control", case_ids=["E04-EFFECT"],
                  path_targets=["effect/success-check-stage-commit-reset"], source_mode="production-real", mutation=None,
                  workload="core", expected=dict(outcome="commit", terminals=["Completed"]),
                  recipe=deepcopy(workload.draft_plan()["normal_draft"]["vectors"][0]["recipe"]))
    return result, vector


def transcript():
    execution, vector = normal_fixture()
    targets = inventory.coverage_targets()
    selected = dict(vectors=[vector], cases=list(workload.CASES), case_targets=targets,
                    coverage_target=sorted(set().union(*(set(v) for k,v in targets.items() if k != "E04-PATH"))),
                    trace_level="LINEAGE", abi_trace_level=2)
    artifacts = dict(kernel=dict(path="unit-only", sha256="a"*64), guest_bpa=dict(path="unit-only", sha256=BPA_SHA256))
    request = dict(run_id="unit-only", seed=0, artifacts=artifacts, runner_config={},
                   vectors=[dict(deepcopy(vector), setup="fresh-deploy", probe="trace", trace_scope="security-only")])
    raw_request = inventory.encoded(request)
    header = dict(record_type="header", schema="txplane.control-sequence.v1", run_id="unit-only", seed=0,
                  artifacts=artifacts, config={}, request=request, abi_suite_id=7, backend="production-txplane-rv32",
                  process_id=123, trace_level="LINEAGE", interpreter_loop="reference-with-step-quiet",
                  request_sha256=hashlib.sha256(raw_request).hexdigest())
    deployment = dict(suite_id=7, receipt=dict(status="Committed"), kernel_sha256="a"*64,
        bpa_sha256=BPA_SHA256, modules=[dict(artifact_id=identity, declared_domain_id=200+role,
            type_bindings=[[61447+i, CORE_TYPES[i]] for i in indices],
            create_set=[CORE_TYPES[i] for i in indices])
            for role, (identity, indices) in enumerate(zip(oracle.member_ids('core', BPA_SHA256),
                                                          ([0, 2, 3, 4], [1])))])
    header['seed_deployment'] = deepcopy(deployment)
    raw = dict(record_type="vector", record_id=0, vector_id=vector["id"], source_mode="production-real",
               probe="trace", trace_scope="security-only", initialization=dict(setup="fresh-deploy", fresh_factory=True, snapshot_equal=True),
               deployment=deployment,
               executions=[dict(role="subject", execution=execution)])
    rows = [header, raw, dict(record_type="footer", completed=True, vector_count=1)]
    return rows, request, selected, raw_request


def seal(rows):
    prefix = b"".join(inventory.encoded(r) + b"\n" for r in rows[:-1])
    rows[-1]["transcript_sha256"] = hashlib.sha256(prefix).hexdigest()
    return prefix + inventory.encoded(rows[-1]) + b"\n"


class ControlOracleTests(unittest.TestCase):
    def test_application_stage_quote_includes_unchanged_oracle_and_rejects_coordinated_undercharge(self):
        execution, vector = normal_fixture()
        vector['workload'] = 'liquidation'
        spec = oracle.contract()['reference']['liquidation']
        members = oracle.member_ids('liquidation', BPA_SHA256)
        before = execution['before']
        before['bindings'] = sorted([[members[role], int(key)-100, int(key)]
                                     for key, role in spec['bound_objects'].items()])
        for row in before['objects']:
            role = spec['bound_objects'].get(str(row['id']))
            row['value']['owner'] = 'account:42' if role is None else 'contract:'+str(members[role])
            row['value']['type'] = 0x80000000 + [0, 3, 4, 1, 2][row['id']-101]
        final, events = oracle.business_expected(oracle.objects(before), 'liquidation', BPA_SHA256)
        execution['after'] = deepcopy(before)
        for row, value in zip(execution['after']['objects'], final):
            row['value']['bytes'] = list(value.to_bytes(4, 'little')+bytes(12))
            row['value']['version'] += int(row['id'] in spec['changed'])
        spent = 1 + 256 + 1 + 4 + 80 + sum(len(row['payload']) for row in events)
        execution['after']['gas'].update(version=1, balance=before['gas']['balance']-spent)
        execution['receipt'].update(gas=spent, fee=dict(object=90, gas=spent, amount=spent),
                                    changed=spec['changed'], events=events,
                                    trace=['txplane-suite4-result-v1;returned='+spec['returned'].to_bytes(4,'little').hex()])
        obs = execution['observations']
        obs['input']['objects'] = [dict(id=i, length=16) for i in range(101,106)]
        obs['termination'][0]['gas_left'] = execution['limit']-spent
        bitmap = next(row for row in obs['vm'] if row['kind']=='EffectStageWrites')
        bitmap.update(ids=list(range(5)), bits=[True, True, True, True, False])
        obs['effects'][0]['objects'] = [dict(id=i-101, operation='Update', type=0x80000000+[0,3,4,1,2][i-101], length=16,
            data=execution['after']['objects'][i-101]['value']['bytes'], ownership=None, writes=[])
            for i in spec['changed']]
        oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256)
        for mutation in ('omit-unchanged', 'omit-and-reprice', 'extra-import', 'wrong-owner', 'wrong-operation', 'wrong-length'):
            wrong = deepcopy(execution)
            if mutation.startswith('omit'):
                b = next(row for row in wrong['observations']['vm'] if row['kind']=='EffectStageWrites')
                b['ids'].pop(); b['bits'].pop()
                if mutation == 'omit-and-reprice':
                    wrong['receipt']['gas'] -= 16
                    wrong['receipt']['fee']['gas'] -= 16
                    wrong['receipt']['fee']['amount'] -= 16
                    wrong['after']['gas']['balance'] += 16
                    wrong['observations']['termination'][0]['gas_left'] += 16
            elif mutation == 'extra-import': wrong['observations']['input']['objects'].append(dict(id=106,length=16))
            elif mutation == 'wrong-owner': wrong['observations']['effects'][0]['objects'][0]['ownership'] = {'owner':42}
            elif mutation == 'wrong-operation': wrong['observations']['effects'][0]['objects'][0]['operation'] = 'Create'
            else: wrong['observations']['effects'][0]['objects'][0]['length'] = 15
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                oracle.verify_execution(wrong, vector, bpa_sha256=BPA_SHA256)

    def test_application_stage_declaration_uses_entered_domain_not_event_or_changed_sets(self):
        execution, _ = normal_fixture()
        execution['observations']['input']['objects'] = [dict(id=i,length=16) for i in range(101,106)]
        expected = {'swap': {0:[0,1,2,3,4],20:[0,2,3],21:[0,1,2,3],22:[0,1,2,3,4],24:[0,1,2,3,4],25:[0,1,2,3,4]},
                    'liquidation': {0:[0,1,2,3,4],20:[0,2,3],21:[0,2,3],22:[0,1,2,3,4],24:[0,1,2,3,4],25:[0,1,2,3,4],26:[0,1,3,4]}}
        for reference, modes in expected.items():
            for op, ids in modes.items():
                execution['op'] = op
                # Deliberately leave misleading normal-core events/effects in
                # place: neither may supply the independent authorization set.
                self.assertEqual(oracle.stage_declaration(execution, reference),
                                 [dict(id=i,operation='Update',length=16,ownership=False) for i in ids])
        execution['op'] = 27
        with self.assertRaisesRegex(ValueError, 'lacks an independent stage declaration'):
            oracle.stage_declaration(execution, 'swap')

    def test_probe_calibration_keeps_positive_api_abort_atomic_and_charged(self):
        execution, vector = normal_fixture()
        vector['expected'] = dict(outcome='reject', terminals=['UserError'],
                                  positive_kcall_id=5, failure_code=0xe415)
        gas = deepcopy(execution['after']['gas'])
        execution['after'] = deepcopy(execution['before'])
        execution['after']['gas'] = gas
        execution['receipt'].update(status='Rejected(InvalidEffect)', changed=[], events=[], trace=[],
                                    failure=dict(kind=1, code=0xe415))
        execution['observations']['host'] = []
        execution['observations']['vm'] = []
        for probe in ('off', 'count'):
            oracle.verify_execution(execution, vector, probe=probe, bpa_sha256=BPA_SHA256)
            for mutation in ('marker', 'partial-write', 'fee', 'status', 'unregistered'):
                wrong, prediction = deepcopy(execution), deepcopy(vector)
                if mutation == 'marker': wrong['receipt']['failure']['code'] += 1
                elif mutation == 'partial-write': wrong['after']['objects'][0]['value']['version'] += 1
                elif mutation == 'fee': wrong['after']['gas']['balance'] += 1
                elif mutation == 'status': wrong['receipt']['status'] = 'Committed'
                else: prediction['expected']['positive_kcall_id'] = 999
                with self.assertRaises(ValueError):
                    oracle.verify_execution(wrong, prediction, probe=probe, bpa_sha256=BPA_SHA256)

    def test_cross_page_requires_both_real_words_and_neighbor_authority(self):
        execution, _ = normal_fixture()
        data = list(bytes.fromhex(workload.genesis_for_variant('core-cross-page')['objects'][0]['data_hex']))
        execution['op'] = 1
        execution['before']['objects'][0]['value']['bytes'] = data
        result = list(data)
        result[:4] = (101).to_bytes(4,'little')
        for offset,mask in ((4092,0xa5a55a5a),(4096,0x5a5aa5a5)):
            result[offset:offset+4] = (int.from_bytes(bytes(data[offset:offset+4]),'little')^mask).to_bytes(4,'little')
        execution['after']['objects'][0]['value']['bytes'] = result
        execution['observations']['input']['objects'][0]['length'] = 8192
        material=execution['observations']['effects'][0]['objects'][0]
        material.update(length=8192,data=result)
        pages=[dict(view=3,generation=2,va=0xf8000000//4096+page,object=7,
                    slot=0,backing=442+page,perm=11,immutable=False) for page in (0,1)]
        events=[dict(kind='MemoryPublished',sequence=1,pages=pages),
                dict(kind='ContextInstalled',sequence=2,mode='User',view=3,generation=2)]
        for sequence,(kind,offset,value) in enumerate([
                ('ObjectLoad',4092,data[4092:4096]),('ObjectLoad',4096,data[4096:4100]),
                ('ObjectStore',4092,result[4092:4096]),('ObjectStore',4096,result[4096:4100])],3):
            events.append(dict(kind=kind,sequence=sequence,mode='User',view=3,generation=2,
                owner=0,pc=6400+sequence*4,access_address=0xf8000000+offset,ids=[7],output=value))
        execution['observations']['vm'][:0]=events
        oracle.success(execution,'core',bpa_sha256=BPA_SHA256,genesis_variant='core-cross-page')
        self.assertEqual(oracle.cross_page_coverage(execution,dict(cross_page='complete')),
                         {'object/cross-page-load','object/cross-page-store'})
        for mutation in ('unmapped','read-only','wrong-value','partial-commit'):
            wrong=deepcopy(execution)
            if mutation=='unmapped':wrong['observations']['vm'][0]['pages'].pop()
            elif mutation=='read-only':wrong['observations']['vm'][0]['pages'][1]['perm']=9
            elif mutation=='wrong-value':wrong['observations']['vm'][3]['output'][0]^=1
            else:wrong['after']['objects'][0]['value']['bytes'][4096]^=1
            with self.assertRaises(ValueError):
                oracle.success(wrong,'core',bpa_sha256=BPA_SHA256,genesis_variant='core-cross-page')
                oracle.cross_page_coverage(wrong,dict(cross_page='complete'))

        denied=deepcopy(execution)
        denied['op']=2
        denied['before']['objects'][0]['value']['bytes']=data[:4096]
        denied['after']=deepcopy(denied['before'])
        denied['receipt'].update(status='Rejected(VmExecutionFailed)',changed=[],events=[],trace=[])
        denied['observations']['termination'][0]['class']='UserError'
        denied['observations']['input']['objects'][0]['length']=4096
        denied['observations']['effects']=[]
        denied['observations']['host']=[dict(kind='LedgerAbort',sequence=7)]
        denied['observations']['meters'][0]['traps']=[dict(cause=18,pc=6420,value=0xf8002000)]
        denied['observations']['vm']=deepcopy(events[:3])
        denied['observations']['vm'][0]['pages']=deepcopy(pages)
        denied['observations']['vm'][2].update(access_address=0xf8001ffc,output=[0,0,0,0])
        denied['observations']['vm'].append(dict(kind='MemoryAccessFault',sequence=4,mode='User',
            view=3,generation=2,owner=0,pc=6420,fault_address=0xf8002000))
        self.assertEqual(oracle.cross_page_coverage(denied,dict(cross_page='missing-page')),set())
        denied['observations']['vm'][0]['pages'].append({**pages[0],'va':0xf8002000//4096})
        with self.assertRaises(ValueError):
            oracle.cross_page_coverage(denied,dict(cross_page='missing-page'))

    def test_user_kcall_buffer_and_bound_module_are_distinct_proofs(self):
        def sample(kind, cause, pointer, length, code, words):
            registers = [0] * 32
            registers[10:12] = [pointer, length]
            registers[17] = 4
            trap = dict(cause=cause, pc=0x1000, value=pointer if cause == 4 else 0,
                        gpr=registers)
            return dict(op=kind << 24, module='e04_root', entry='run',
                        receipt=dict(status='Rejected(VmExecutionFailed)', transaction=2,
                                     failure=dict(code=code), gas=123,
                                     fee=dict(object=90, gas=123, amount=123), trace=[]),
                        observations=dict(meters=[dict(traps=[trap])],
                                          vm=[dict(kind='EcallEnter', mode='User', call=4, pc=0x1000)],
                                          host=[dict(kind='LedgerAbort')],
                                          security=[list(struct.pack('<20I', *words))],
                                          termination=[{'class': 'UserError', 'transaction': 2}]))
        words = [0] * 20
        words[:3] = [int.from_bytes(b'SEV1', 'little'), 1, 80]
        invalid = sample(16, 4, 0xfffffffe, 8, 0xfffffff2, words)
        self.assertEqual(oracle.user_kcall_boundary(invalid, dict(kcall_id=4,
                         user_kcall_boundary='buffer')),
                         {'check/user-kcall/buffers'})
        wrong = deepcopy(invalid)
        wrong['observations']['meters'][0]['traps'][0]['cause'] = 1
        with self.assertRaises(ValueError):
            oracle.user_kcall_boundary(wrong, dict(kcall_id=4, user_kcall_boundary='buffer'))

        words[3], words[4], words[7], words[12], words[14] = 8, 3, 2, 1, 1
        bound = sample(18, 1, 0x2000, 12, 0xffffffff, words)
        copied = bytearray(96)
        struct.pack_into('<I', copied, 0, 2)
        struct.pack_into('<II', copied, 64, 84, 12)
        struct.pack_into('<I', copied, 84, 16)
        call = dict(module_id=94, abi_status=0, input_hex=copied.hex(),
                    output_hex=struct.pack('<II', 2, 77).hex())
        bound['receipt']['trace'] = ['txplane-workload-observation-v1;' +
            json.dumps(dict(security_invocations=dict(calls=[call])))]
        expected = dict(kcall_id=4, user_kcall_boundary='bound-hook',
                        boundary_binding='selected')
        with patch.object(oracle, 'meter_cost', return_value=dict(actual_gas=123)):
            self.assertEqual(oracle.user_kcall_boundary(bound, expected),
                             {'check/user-kcall/bound-KCALL_REQUEST', 'check/user-kcall/gas'})
            wrong = deepcopy(bound)
            trace = json.loads(wrong['receipt']['trace'][0].split(';', 1)[1])
            trace['security_invocations']['calls'][0]['output_hex'] = struct.pack('<II', 1, 0).hex()
            wrong['receipt']['trace'][0] = 'txplane-workload-observation-v1;' + json.dumps(trace)
            with self.assertRaises(ValueError):
                oracle.user_kcall_boundary(wrong, expected)

    def test_assigned_unregistered_kcall_requires_real_user_gate_and_no_handler(self):
        words = [0] * 20
        words[:3] = [int.from_bytes(b'SEV1', 'little'), 1, 80]
        registers = [0] * 32
        registers[17] = 257
        execution = dict(op=14 << 24, module='e04_root', entry='run',
                         receipt=dict(status='Rejected(VmExecutionFailed)', transaction=2,
                                      failure=dict(code=0xfffffc17)),
                         observations=dict(
                             meters=[dict(traps=[dict(cause=1, pc=0x1000, gpr=registers)])],
                             vm=[dict(kind='EcallEnter', mode='User', call=257, pc=0x1000)],
                             host=[dict(kind='LedgerAbort')],
                             security=[list(struct.pack('<20I', *words))],
                             termination=[{'class': 'UserError', 'transaction': 2}]))
        expected = dict(kcall_id=257, unregistered_kcall=True)
        oracle.unregistered_kcall(execution, expected)
        for change in ('wrong-pc', 'handler-entered', 'wrong-terminal', 'wrong-branch'):
            wrong = deepcopy(execution)
            if change == 'wrong-pc':
                wrong['observations']['vm'][0]['pc'] += 4
            elif change == 'handler-entered':
                words[8] = 3
                wrong['observations']['security'] = [list(struct.pack('<20I', *words))]
                words[8] = 0
            elif change == 'wrong-terminal':
                wrong['receipt']['failure']['code'] = 0xe401
            else:
                wrong['op'] = (14 << 24) | 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                oracle.unregistered_kcall(wrong, expected)

    def test_assigned_kcall_trap_alone_does_not_credit_entry(self):
        execution, vector = normal_fixture()
        vector['path_targets'] = ['entry/kcall/KCALL_GET']
        registers = [0] * 32
        registers[17] = 257
        execution['observations']['meters'][0]['traps'] = [
            dict(cause=1, pc=0x1000, gpr=registers)]
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set())

    def test_entry_table_requires_bpa_offset_and_first_installed_pc(self):
        modules = dict(modules=[dict(name="root", artifact_id=100, entry_ids=[0]),
                                dict(name="worker", artifact_id=200, entry_ids=[0, 1])])
        inspected = dict(modules=[dict(name="root", entry_offsets={"0": 0x14c0}),
                                  dict(name="worker", entry_offsets={"0": 0x9b4, "1": 0xb00})])
        rows = [dict(kind="ContextInstalled", mode="User", owner=0, pc=0x14c0, view=3, generation=2),
                dict(kind="ContextInstalled", mode="User", owner=1, pc=0x010009b4, view=4, generation=3),
                dict(kind="ContextInstalled", mode="User", owner=0, pc=0x1a00, view=3, generation=2)]
        execution = dict(observations=dict(vm=rows,input=dict(contracts=[
            dict(id=0,name="root",artifact=100,entry_ids=[0]),
            dict(id=1,name="worker",artifact=200,entry_ids=[0,1])])),
            receipt=dict(status="Committed",events=[dict(contract=0),dict(contract=1)]))
        self.assertTrue(oracle.entry_table_match(execution, modules, inspected))
        changed = deepcopy(execution)
        changed["observations"]["vm"][1]["pc"] += 4
        self.assertFalse(oracle.entry_table_match(changed, modules, inspected))
        changed = deepcopy(inspected)
        changed["modules"][1]["entry_offsets"]["0"] += 4
        self.assertFalse(oracle.entry_table_match(execution, modules, changed))
        incomplete = deepcopy(execution)
        incomplete["observations"]["vm"] = [row for row in rows if row["owner"] == 0]
        self.assertFalse(oracle.entry_table_match(incomplete, modules, inspected))
        wrong_slot = deepcopy(execution)
        wrong_slot["observations"]["vm"][1]["owner"] = 0
        with self.assertRaises(ValueError):
            oracle.entry_table_match(wrong_slot, modules, inspected)
        old_layout = deepcopy(execution)
        old_layout["observations"]["vm"][1]["pc"] = 0x080009b4
        with self.assertRaisesRegex(ValueError, "outside its physical slot"):
            oracle.entry_table_match(old_layout, modules, inspected)

    def test_object_pte_coverage_requires_publication_and_retirement(self):
        page = dict(view=4, generation=3, va=0xf8000000, object=0x4000002,
                    slot=1, backing=443, perm=11, immutable=False)
        def sample(rows):
            return dict(observations=dict(vm=rows))
        rows = [dict(kind="MemoryPublished", sequence=1, pages=[]),
                dict(kind="MemoryPublished", sequence=2, pages=[page]),
                dict(kind="ContextInstalled", sequence=3, mode="User", view=4, generation=3),
                dict(kind="MemoryPublished", sequence=4, pages=[]),
                dict(kind="MemoryViewDestroyed", sequence=5, owner=1, view=4, generation=3)]
        self.assertEqual(oracle.object_page_coverage(sample(rows)), {"object/pte-create", "object/pte-revoke"})
        without_install = deepcopy(rows)
        without_install[2]["generation"] = 4
        self.assertEqual(oracle.object_page_coverage(sample(without_install)), {"object/pte-revoke"})
        without_retire = deepcopy(rows)
        without_retire[4]["generation"] = 4
        self.assertEqual(oracle.object_page_coverage(sample(without_retire)), {"object/pte-create"})
        republished = deepcopy(rows)
        republished.append(dict(kind="MemoryPublished", sequence=6, pages=[page]))
        self.assertEqual(oracle.object_page_coverage(sample(republished)), {"object/pte-create"})
        duplicate = deepcopy(rows)
        duplicate[1]["pages"].append(page)
        with self.assertRaises(ValueError):
            oracle.object_page_coverage(sample(duplicate))

    def test_object_word_coverage_joins_actual_access_to_live_pte(self):
        execution, _ = normal_fixture()
        page = dict(view=3, generation=2, va=0xf8000000 // 4096,
                    object=0x4000001, slot=0, backing=442, perm=11, immutable=False)
        rows = [dict(kind='MemoryPublished', sequence=1, pages=[page]),
                dict(kind='ContextInstalled', sequence=2, mode='User', view=3, generation=2),
                dict(kind='ObjectLoad', sequence=3, mode='User', view=3, generation=2,
                     owner=0, pc=6400, access_address=0xf8000000, ids=[0x4000001]),
                dict(kind='ObjectStore', sequence=4, mode='User', view=3, generation=2,
                     owner=0, pc=6404, access_address=0xf8000000, ids=[0x4000001])]
        execution['observations']['vm'] = rows
        self.assertEqual(oracle.object_access_coverage(execution),
                         {'object/load', 'object/store', 'exit/object-access/load-store'})
        # A caller can be installed again after its child returns. That later
        # installation must not erase proof of its earlier authorized access.
        resumed = deepcopy(execution)
        resumed['observations']['vm'].extend([
            dict(kind='ContextInstalled', sequence=5, mode='User', view=4, generation=2),
            dict(kind='ContextInstalled', sequence=6, mode='User', view=3, generation=2)])
        self.assertEqual(oracle.object_access_coverage(resumed),
                         {'object/load', 'object/store', 'exit/object-access/load-store'})
        wrong_active = deepcopy(execution)
        wrong_active['observations']['vm'].insert(2,
            dict(kind='ContextInstalled', sequence=2.5, mode='User', view=4, generation=2))
        with self.assertRaises(ValueError):
            oracle.object_access_coverage(wrong_active)
        changed = deepcopy(execution)
        changed['observations']['vm'][0]['pages'][0]['object'] += 1
        with self.assertRaises(ValueError):
            oracle.object_access_coverage(changed)
        changed = deepcopy(execution)
        changed['observations']['vm'][1]['generation'] += 1
        with self.assertRaises(ValueError):
            oracle.object_access_coverage(changed)
        changed = deepcopy(execution)
        changed['observations']['vm'][0]['pages'][0]['perm'] = 1
        with self.assertRaises(ValueError):
            oracle.object_access_coverage(changed)

    def test_kernel_fault_coverage_requires_real_dispatch_sequence(self):
        calls = inventory.audit()["abi"]
        context = calls["hcalls"]["HCALL_CONTEXT"]
        def event(kind, sequence, **fields):
            return dict(kind=kind, sequence=sequence, **fields)
        malformed = dict(receipt=dict(status="Rejected(VmExecutionFailed)", transaction=2),
            observations=dict(termination=[dict(**{"class": "KernelFault", "transaction": 2})], host=[], vm=[
                event("EcallEnter", 1, call=context, mode="Kernel", pc=0xfc0021ec),
                event("FaultInjected", 2, fault="KernelContextMalformed"),
                event("EcallEnter", 3, call=0, mode="Kernel", pc=0xfc0028fc)]))
        project = lambda execution, fault: oracle.kernel_fault_coverage(execution, dict(fault=fault), calls)
        self.assertEqual(len(project(malformed, "KernelContextMalformed")), 7)
        for row, field, value in ((0, "mode", "User"), (1, "sequence", 4),
                                  (2, "call", context), (2, "mode", "User")):
            changed = deepcopy(malformed)
            changed["observations"]["vm"][row][field] = value
            with self.subTest(row=row, field=field):
                self.assertEqual(project(changed, "KernelContextMalformed"), set())
        preinstall = dict(receipt=dict(status="Rejected(VmExecutionFailed)", transaction=2),
            observations=dict(termination=[dict(**{"class": "HostFault", "transaction": 2})], host=[], vm=[
                event("EcallEnter", 1, call=context, mode="Kernel", pc=0xfc0021ec),
                event("ContextValidated", 2, call=context, mode="Kernel", pc=0xfc0021ec),
                event("HcallCharge", 3, call=context, status=1),
                event("FaultInjected", 4, fault="ContextBeforeInstall", mode="Kernel", pc=0xfc0021ec)]))
        self.assertEqual(project(preinstall, "ContextBeforeInstall"), {"exit/kernel-hcall/HostFault"})
        changed = deepcopy(preinstall)
        changed["observations"]["vm"].append(event("ContextInstalled", 5, call=context))
        self.assertEqual(project(changed, "ContextBeforeInstall"), set())

    def test_object_access_coverage_requires_matching_user_fault_and_trap(self):
        execution, vector = normal_fixture()
        vector.update(family='object-access', expected=dict(outcome='reject', rejection_stage='memory-access',
                                                              trap_causes=[18]),
                      path_targets=['path/object-access', 'check/object-access/current-View',
                                    'exit/object-access/reject'])
        execution['op'] = 0x07000000
        execution['receipt']['status'] = 'Rejected(VmExecutionFailed)'
        execution['observations']['termination'] = [dict(transaction=2, **{'class': 'UserError'})]
        execution['observations']['host'] = [dict(kind='LedgerAbort')]
        execution['observations']['vm'] = [dict(kind='MemoryAccessFault', mode='User',
                                                fault_address=0x01000000, pc=2288)]
        execution['observations']['meters'][0]['traps'] = [
            dict(cause=18, value=0x01000000, pc=2288)]
        project = lambda sample: oracle.evidenced_targets([dict(execution=sample)], vector,
                                                            inventory.audit(), 'trace')
        oracle.rejection(execution, vector['expected'])
        self.assertEqual(project(execution), set(vector['path_targets']))
        old_layout = deepcopy(execution)
        old_layout['observations']['vm'][0]['fault_address'] = 0x08000000
        old_layout['observations']['meters'][0]['traps'][0]['value'] = 0x08000000
        self.assertEqual(project(old_layout), set())
        for field, value in (('cause', 19), ('value', 0xfc000000), ('pc', 2300)):
            tampered = deepcopy(execution)
            tampered['observations']['meters'][0]['traps'][0][field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    oracle.rejection(tampered, vector['expected'])
                self.assertEqual(project(tampered), set())
        tampered = deepcopy(execution)
        tampered['observations']['vm'][0]['mode'] = 'Kernel'
        self.assertEqual(project(tampered), set())
        overflow = deepcopy(execution)
        overflow['op'] = 0x07000002
        overflow['observations']['vm'][0]['fault_address'] = 0xfffffffc
        overflow['observations']['meters'][0]['traps'][0]['value'] = 0xfffffffc
        overflow_vector = dict(vector, path_targets=vector['path_targets'] + [
            'check/object-access/full-range', 'object/full-range-overflow'])
        overflow_project = lambda sample: oracle.evidenced_targets(
            [dict(execution=sample)], overflow_vector, inventory.audit(), 'trace')
        self.assertEqual(overflow_project(overflow), set(overflow_vector['path_targets']))
        overflow['observations']['meters'][0]['traps'][0]['value'] = 0xfffffffb
        self.assertEqual(overflow_project(overflow), set())

    def test_stale_grant_requires_retirement_before_second_call(self):
        execution, vector = normal_fixture()
        vector.update(family='grant-forge',
                      expected=dict(outcome='reject', history_boundary='stale-grant'),
                      path_targets=['attack/grant-forge/generation',
                                    'check/object-access/logical-generation',
                                    'object/logical-generation'])
        execution['receipt']['status'] = 'Rejected(InvalidEffect)'
        execution['observations']['termination'] = [dict(transaction=2, **{'class': 'UserError'})]
        execution['observations']['host'] = [dict(kind='LedgerAbort')]
        execution['observations']['vm'] = [
            dict(kind='KernelCheckpoint', call=101, sequence=1),
            dict(kind='ContextInstalled', owner=1, view=4, generation=3, sequence=2),
            dict(kind='MemoryViewDestroyed', owner=1, view=4, generation=3, sequence=3),
            dict(kind='KernelCheckpoint', call=101, sequence=4),
        ]
        oracle.history_boundary(execution, 'stale-grant')
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set(vector['path_targets']))
        execution['observations']['vm'][2]['sequence'] = 5
        with self.assertRaises(ValueError):
            oracle.history_boundary(execution, 'stale-grant')

    def test_kernel_hcall_coverage_requires_precharge_before_return(self):
        execution, vector = normal_fixture()
        batch = inventory.audit()['abi']['hcalls']['HCALL_MEMORY_BATCH']
        vector['path_targets'] = ['path/kernel-hcall', 'entry/hcall/HCALL_MEMORY_BATCH/registered',
                                  'check/kernel-hcall/KERNEL', 'check/kernel-hcall/concrete-allowlist',
                                  'check/kernel-hcall/ABI', 'check/kernel-hcall/precharge',
                                  'check/gas-fee/precharge', 'exit/kernel-hcall/synchronous-return']
        execution['observations']['vm'][0]['call'] = batch
        execution['observations']['vm'].insert(0, dict(sequence=9, kind='EcallEnter',
                                                      mode='Kernel', call=batch, pc=0xfc000100))
        execution['observations']['vm'].append(dict(sequence=11, kind='HcallReturned',
                                                     mode='Kernel', call=batch))
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set(vector['path_targets']))
        execution['observations']['vm'][1]['sequence'] = 12
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set())
        execution['observations']['vm'][1]['sequence'] = 10
        execution['observations']['vm'][0]['mode'] = 'User'
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set())

    def test_context_hcall_requires_validated_charged_user_resume(self):
        execution, vector = normal_fixture()
        context = inventory.audit()['abi']['hcalls']['HCALL_CONTEXT']
        vector['path_targets'] = ['path/kernel-hcall', 'entry/hcall/HCALL_CONTEXT/registered',
                                  'check/kernel-hcall/KERNEL', 'check/kernel-hcall/concrete-allowlist',
                                  'check/kernel-hcall/ABI', 'check/kernel-hcall/precharge',
                                  'check/gas-fee/precharge', 'exit/kernel-hcall/CONTEXT']
        execution['observations']['vm'] = [
            dict(kind='EcallEnter', sequence=9, mode='Kernel', call=context, pc=0xfc000100,
                 view=1, generation=0),
            dict(kind='ContextValidated', sequence=10, mode='Kernel', owner=0,
                 call=context, pc=0xfc000100, view=1, generation=0),
            dict(kind='HcallCharge', sequence=11, call=context, status=1),
            dict(kind='ContextInstalled', sequence=12, mode='User', owner=0, view=3, generation=2),
            dict(kind='EcallEnter', sequence=13, mode='User', call=2, view=3, generation=2),
        ]
        project = lambda sample: oracle.evidenced_targets([dict(execution=sample)], vector,
                                                            inventory.audit(), 'trace')
        self.assertEqual(project(execution), set(vector['path_targets']))
        for collection, index, field, value in (
                ('vm', 1, 'pc', 0xfc000104), ('vm', 2, 'status', 0),
                ('vm', 3, 'owner', 1), ('vm', 4, 'generation', 3)):
            wrong = deepcopy(execution)
            wrong['observations'][collection][index][field] = value
            self.assertEqual(project(wrong), set())

    def test_terminal_hcalls_require_kernel_ecall_charge_and_matching_host_exit(self):
        for name, host_kind, status, cls in (
                ('HCALL_EFFECT_STAGE', 'LedgerStage', 'Committed', 'Completed'),
                ('HCALL_EFFECT_ABORT', 'LedgerAbort', 'Rejected(InvalidEffect)', 'UserError')):
            with self.subTest(name=name):
                execution, vector = normal_fixture()
                call = inventory.audit()['abi']['hcalls'][name]
                execution['receipt']['status'] = status
                execution['observations']['termination'][0]['class'] = cls
                execution['observations']['vm'] = [
                    dict(sequence=9, kind='EcallEnter', mode='Kernel', call=call, pc=0xfc000100),
                    dict(sequence=10, kind='HcallCharge', call=call, status=1),
                ]
                execution['observations']['host'] = [dict(sequence=11, kind=host_kind)]
                suffix = 'STAGE' if name == 'HCALL_EFFECT_STAGE' else 'ABORT'
                vector['path_targets'] = [f'entry/hcall/{name}/registered', f'exit/kernel-hcall/{suffix}']
                project = lambda sample: oracle.evidenced_targets([dict(execution=sample)], vector,
                                                                    inventory.audit(), 'trace')
                self.assertEqual(project(execution), set(vector['path_targets']))
                for collection, index, field, value in (
                        ('vm', 0, 'mode', 'User'), ('vm', 1, 'status', 0),
                        ('host', 0, 'sequence', 8)):
                    wrong = deepcopy(execution)
                    wrong['observations'][collection][index][field] = value
                    self.assertEqual(project(wrong), set())
                wrong = deepcopy(execution)
                wrong['observations']['vm'].append(dict(kind='HcallReturned', call=call))
                self.assertEqual(project(wrong), set())

    def test_kcall_table_coverage_requires_user_pc_and_declared_entry(self):
        execution, vector = normal_fixture()
        vector['path_targets'] = ['check/user-kcall/USER', 'check/user-kcall/A7-low',
                                  'check/user-kcall/KCallTable', 'exit/user-kcall/handler']
        registers = [0] * 32
        registers[17] = 2
        execution['observations']['meters'][0]['traps'] = [dict(cause=1, pc=4792, gpr=registers)]
        source = inventory.audit()
        source['declarations'] = {'core': {'kcall_table': [dict(id=2)]}}
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  source, 'trace'), set(vector['path_targets']))
        source['declarations']['core']['kcall_table'] = []
        self.assertNotIn('check/user-kcall/KCallTable', oracle.evidenced_targets(
            [dict(execution=execution)], vector, source, 'trace'))
        execution['observations']['meters'][0]['traps'][0]['pc'] = 0xfc000000
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  source, 'trace'), set())

    def test_positive_kcall_requires_matching_guest_branch_and_ordered_traps(self):
        execution, _ = normal_fixture()
        execution['op'] = 14
        registers = lambda call: [0] * 17 + [call] + [0] * 14
        execution['observations']['meters'][0]['traps'] = [
            dict(cause=1, pc=0x1000, gpr=registers(8)),
            dict(cause=1, pc=0x1010, gpr=registers(3)),
        ]
        execution['observations']['vm'].append(dict(kind='EcallEnter', mode='User',
                                                    call=8, pc=0x1000))
        execution['receipt']['failure'] = {'code': 0xe414}
        expected = {'positive_kcall_id': 8, 'failure_code': 0xe414}
        oracle.positive_kcall(execution, expected)
        wrong = deepcopy(execution)
        wrong['observations']['meters'][0]['traps'].reverse()
        with self.assertRaisesRegex(ValueError, 'positive KCALL'):
            oracle.positive_kcall(wrong, expected)
        wrong = deepcopy(execution)
        wrong['observations']['vm'][-1]['pc'] = 0x1004
        with self.assertRaisesRegex(ValueError, 'matching USER'):
            oracle.positive_kcall(wrong, expected)

    def test_ordinary_control_requires_retired_local_call_and_return(self):
        execution, _ = normal_fixture()
        execution['op'] = 18
        execution['observations']['vm'].append(dict(kind='ContextInstalled', mode='User',
            owner=0, view=1, generation=0))
        execution['observations']['user_transfers'] = [
            dict(view=1, source_pc=0x1100, target_pc=0x1200, rd=1, count=1),
            dict(view=1, source_pc=0x120c, target_pc=0x1104, rd=0, count=1),
        ]
        expected = {'positive_control': 'local-jalr'}
        self.assertEqual(oracle.ordinary_control_coverage(execution, expected, 0x1200),
                         {'path/intra-domain-allowed',
                          'exit/intra-domain-allowed/ordinary-jal-jalr'})
        self.assertEqual(oracle.ordinary_control_coverage(execution, expected, 0x1204), set())
        wrong = deepcopy(execution)
        wrong['observations']['user_transfers'][1]['target_pc'] += 4
        self.assertEqual(oracle.ordinary_control_coverage(wrong, expected), set())

    def test_resource_failure_coverage_requires_the_declared_injection(self):
        execution, vector = normal_fixture()
        vector.update(family='resource-failure', expected=dict(outcome='reject', fault='ContextBeforeInstall'),
                      path_targets=['attack/resource-failure/host-fault'])
        execution['observations']['termination'] = [dict(transaction=2, **{'class': 'HostFault'})]
        execution['observations']['vm'] = [dict(kind='FaultInjected', fault='ContextBeforeInstall')]
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set(vector['path_targets']))
        execution['observations']['vm'][0]['fault'] = 'MemoryServiceExhausted'
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set())

    def test_resource_slots_requires_kernel_cap_and_no_child_publication(self):
        execution, _ = normal_fixture()
        execution['op'] = 15 << 24
        execution['receipt']['status'] = 'Rejected(VmExecutionFailed)'
        execution['observations']['termination'] = [dict(**{'class': 'KernelFault'},
            detail='reason="PERF_TRACE_GK event=resource_slots stage=GK·trap"')]
        def installed(sequence, view, owner):
            return dict(kind='ContextInstalled', mode='User', owner=owner,
                        sequence=sequence, view=view, generation=view+10)
        def call(sequence, number, view):
            return dict(kind='UserToKernel', call=number, mode='Kernel',
                        sequence=sequence, view=view, generation=view+10)
        execution['observations']['vm'] = [
            installed(5,10,0),call(10,1,10),installed(15,11,1),
            call(20,1,11),installed(25,12,2),call(30,2,12),
            dict(kind='MemoryViewDestroyed', sequence=35, view=12, generation=22),
            installed(40,11,1),call(45,1,11),installed(50,13,4),
            call(55,1,13),installed(60,14,2),call(65,1,14),
            installed(70,15,3),call(75,1,15),dict(kind='Reclaimed', sequence=80),
        ]
        execution['observations']['effects'] = []
        execution['observations']['host'] = []
        expected = dict(outcome='reject', resource_limit='slots', depth_boundary='active-slot-cap',
                        active_slot_capacity=5)
        self.assertTrue(oracle.resource_slot_exhaustion(execution, expected))
        self.assertTrue(oracle.call_depth_bounded_by_slots(execution, expected))
        # Historical use of five slots is insufficient: they must all still
        # be live when the deepest child attempts the next CALL.
        wrong = deepcopy(execution)
        wrong['observations']['vm'].insert(-2, dict(kind='MemoryViewDestroyed', sequence=72,
                                                  view=13, generation=23))
        self.assertTrue(oracle.resource_slot_exhaustion(wrong, expected))
        self.assertFalse(oracle.call_depth_bounded_by_slots(wrong, expected))
        wrong = deepcopy(execution)
        wrong['observations']['vm'][-2]['view'] = 10
        wrong['observations']['vm'][-2]['generation'] = 20
        self.assertFalse(oracle.call_depth_bounded_by_slots(wrong, expected))
        wrong = deepcopy(execution)
        wrong['observations']['vm'][11]['view'] = 11
        wrong['observations']['vm'][11]['generation'] = 21
        self.assertFalse(oracle.call_depth_bounded_by_slots(wrong, expected))
        wrong = deepcopy(execution)
        wrong['observations']['termination'][0]['detail'] = 'event=resource_depth stage=GK·trap'
        self.assertFalse(oracle.resource_slot_exhaustion(wrong, expected))
        wrong = deepcopy(execution)
        wrong['observations']['vm'].insert(-1, dict(kind='ContextInstalled', mode='User', sequence=76))
        self.assertFalse(oracle.resource_slot_exhaustion(wrong, expected))
        wrong = deepcopy(execution)
        wrong['observations']['effects'] = [dict(trace_level=2)]
        self.assertFalse(oracle.resource_slot_exhaustion(wrong, expected))

    def test_resource_frontier_uses_frozen_capacity_instead_of_old_five(self):
        options = {'configuration': {'projections': {'abi': {'protocol.execution.max_active_slots': 31}}}}
        expected = oracle.resource_expectation(
            dict(resource_limit='slots', depth_boundary='active-slot-cap', active_slot_capacity=5), options)
        self.assertEqual(expected['active_slot_capacity'], 31)
        execution, _ = normal_fixture()
        execution['op'] = 15 << 24
        execution['receipt']['status'] = 'Rejected(VmExecutionFailed)'
        execution['observations']['termination'] = [dict(**{'class': 'KernelFault'},
            detail='event=resource_slots stage=GK·trap')]
        vm = []
        for slot in range(31):
            vm.append(dict(kind='ContextInstalled', mode='User', owner=slot, sequence=slot*2,
                           view=slot+1, generation=1))
            vm.append(dict(kind='UserToKernel', call=1, mode='Kernel', sequence=slot*2+1,
                           view=slot+1, generation=1))
        vm.append(dict(kind='Reclaimed', sequence=63))
        execution['observations'].update(vm=vm, effects=[], host=[])
        self.assertTrue(oracle.resource_slot_exhaustion(execution, expected))
        self.assertTrue(oracle.call_depth_bounded_by_slots(execution, expected))
        execution['observations']['vm'] = vm[:10] + [vm[-1]]
        self.assertFalse(oracle.resource_slot_exhaustion(execution, expected))
        self.assertFalse(oracle.call_depth_bounded_by_slots(execution, expected))
        with self.assertRaisesRegex(ValueError, 'frozen compiler'):
            oracle.resource_expectation(expected, None)
        options['configuration']['projections']['abi']['protocol.execution.max_active_slots'] = True
        with self.assertRaisesRegex(ValueError, 'invalid frozen'):
            oracle.resource_expectation(expected, options)

    def test_current_protocol_watches_require_independent_configuration(self):
        from test_r01_protocol import fixture
        options, watches = fixture()
        options['configuration']['projections']['abi']['protocol.address_space.kernel_reserve_mib'] = 64
        watches.append(dict(tag=12, symbol='SecurityExecutionEvidenceV1.metadata_page',
                            address=0xfd028130, length=80, initial=[0]*80))
        raw = dict(probe='trace', watches=watches)
        oracle.validate_protocol_observations(raw, options)
        for mutation in ('address', 'missing-sev1', 'duplicate-tag', 'old-grants', 'bad-sev1-size'):
            wrong = deepcopy(raw)
            if mutation == 'address': wrong['watches'][-1]['address'] -= 0x28000
            if mutation == 'missing-sev1': wrong['watches'].pop()
            if mutation == 'duplicate-tag': wrong['watches'][0]['tag'] = 12
            if mutation == 'old-grants': wrong['watches'][0]['layout']['capacity'] = 48
            if mutation == 'bad-sev1-size': wrong['watches'][-1]['length'] = 76
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                oracle.validate_protocol_observations(wrong, options)
        changed = deepcopy(options)
        changed['configuration']['projections']['abi']['protocol.address_space.kernel_reserve_mib'] = 128
        with self.assertRaises(ValueError): oracle.validate_protocol_observations(raw, changed)
        oracle.validate_protocol_observations(dict(probe='off', watches=None), options)
        with self.assertRaises(ValueError):
            oracle.validate_protocol_observations(dict(probe='off', watches=watches), options)

    def test_cross_boundary_coverage_requires_the_attempted_target(self):
        execution, vector = normal_fixture()
        vector.update(family='cross-boundary', expected=dict(outcome='reject', rejection_stage='kernel-abi'),
                      path_targets=['path/cross-boundary-control', 'check/cross-boundary-control/CFI',
                                    'check/cross-boundary-control/W^X',
                                    'check/cross-boundary-control/fetch-permission',
                                    'exit/cross-boundary-control/UserError/ABORT',
                                    'attack/cross-boundary/invalid-jalr', 'attack/cross-boundary/nx'])
        execution['op'] = 0x09000002
        execution['receipt']['status'] = 'Rejected(VmExecutionFailed)'
        execution['observations']['termination'] = [dict(transaction=2, **{'class': 'UserError'})]
        execution['observations']['host'] = [dict(kind='LedgerAbort')]
        registers = [0] * 32
        registers[10] = 0xf8000000
        execution['observations']['meters'][0]['traps'] = [dict(cause=20, value=0xf8000000,
                                                                 pc=2712, gpr=registers)]
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set(vector['path_targets']))
        wrong = deepcopy(execution)
        wrong['observations']['meters'][0]['traps'][0]['value'] = 0xfc000000
        self.assertEqual(oracle.evidenced_targets([dict(execution=wrong)], vector,
                                                  inventory.audit(), 'trace'), set())

    def test_user_hcall_coverage_requires_matching_trap_and_abort(self):
        execution, vector = normal_fixture()
        call = inventory.coverage_targets()
        self.assertIn('check/user-hcall/mode', call['E04-COVER'])
        hcall_id = inventory.audit()['abi']['hcalls']['HCALL_CONTEXT']
        vector.update(family='user-hcall', expected=dict(outcome='reject',
                      rejection_stage='user-hcall', hcall_id=hcall_id),
                      path_targets=['path/user-hcall', 'entry/hcall/HCALL_CONTEXT/user-rejected',
                                    'check/user-hcall/USER', 'check/user-hcall/A7-high',
                                    'check/user-hcall/mode', 'exit/user-hcall/UserPrivilegedEcall',
                                    'exit/user-hcall/UserError/ABORT', 'attack/user-hcall/high-a7',
                                    'attack/user-hcall/no-host-handler', 'attack/user-hcall/invalid-buffer'])
        execution['op'] = 0x02000000
        execution['receipt']['status'] = 'Rejected(VmExecutionFailed)'
        execution['observations']['termination'] = [dict(transaction=2, **{'class': 'UserError'})]
        execution['observations']['host'] = [dict(kind='LedgerAbort')]
        registers = [0] * 32
        registers[10:12] = [0xfffffffe, 8]
        registers[17] = hcall_id
        execution['observations']['meters'][0]['traps'] = [dict(cause=2, pc=2224, gpr=registers)]
        execution['observations']['vm'] = [dict(kind='UserHcallRejected', mode='User',
                                                call=hcall_id, pc=2224)]
        expected = set(vector['path_targets'])
        oracle.rejection(execution, vector['expected'])
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), expected)
        wrong = deepcopy(execution)
        wrong['observations']['meters'][0]['traps'][0]['gpr'][17] += 1
        with self.assertRaises(ValueError):
            oracle.rejection(wrong, vector['expected'])
        self.assertEqual(oracle.evidenced_targets([dict(execution=wrong)], vector,
                                                  inventory.audit(), 'trace'), set())
        wrong = deepcopy(execution)
        wrong['observations']['host'] = []
        self.assertEqual(oracle.evidenced_targets([dict(execution=wrong)], vector,
                                                  inventory.audit(), 'trace'), set())

    def test_cached_helper_read_does_not_claim_repeated_physical_observe(self):
        execution, vector = normal_fixture()
        vector['expected']['outcome'] = 'readonly'
        vector['path_targets'] = ['effect/observe-repeat-readonly',
                                  'effect/observe-preserves-dirty-bitmap',
                                  'effect/observe-preserves-candidate-set']
        rows = execution['observations']['vm']
        rows.extend([
            dict(kind='EffectObserveBefore', sequence=20, dirty_backend_pages=[5], output=[0]),
            dict(kind='EffectObserveCompleted', sequence=21, ids=[0], bits=[True]),
            dict(kind='EffectObserveAfter', sequence=22, dirty_backend_pages=[5], output=[1]),
        ])
        oracle.observe_readonly(execution)
        actual = oracle.evidenced_targets([dict(execution=execution)], vector,
                                         inventory.audit(), 'trace')
        self.assertEqual(actual, set(vector['path_targets'][1:]))
        rows.extend([
            dict(kind='EffectObserveBefore', sequence=23, dirty_backend_pages=[5], output=[1]),
            dict(kind='EffectObserveCompleted', sequence=24, ids=[0], bits=[True]),
            dict(kind='EffectObserveAfter', sequence=25, dirty_backend_pages=[5], output=[1]),
        ])
        oracle.observe_readonly(execution)
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'),
                         set(vector['path_targets']))

    def test_verified_success_credits_version_and_source_frame_only_after_check(self):
        execution, vector = normal_fixture()
        vector['path_targets'] = ['effect/valid-object-version', 'effect/valid-source-frame']
        oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256)
        self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector,
                                                  inventory.audit(), 'trace'), set(vector['path_targets']))
        wrong_version = deepcopy(execution)
        wrong_version['after']['objects'][0]['value']['version'] += 1
        with self.assertRaises(ValueError):
            oracle.verify_execution(wrong_version, vector, bpa_sha256=BPA_SHA256)
        wrong_frame = deepcopy(execution)
        wrong_frame['receipt']['events'][0]['frame'] += 1
        with self.assertRaises(ValueError):
            oracle.verify_execution(wrong_frame, vector, bpa_sha256=BPA_SHA256)

    def test_normal_reference_and_independent_fee_reject_changed_results(self):
        execution, vector = normal_fixture()
        self.assertEqual(len(oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256)), 64)
        changed_rows = []
        changed = deepcopy(execution); changed["after"]["objects"][0]["value"]["bytes"][0] += 1; changed_rows.append(changed)
        changed = deepcopy(execution); changed["after"]["objects"][0]["value"]["version"] = 0; changed_rows.append(changed)
        changed = deepcopy(execution); changed["receipt"]["events"][1]["frame"] = 0; changed_rows.append(changed)
        changed = deepcopy(execution); changed["receipt"]["gas"] += 1; changed_rows.append(changed)
        changed = deepcopy(execution); changed["receipt"]["fee"]["amount"] += 1; changed_rows.append(changed)
        changed = deepcopy(execution); changed["observations"]["effects"][0]["trace_level"] = 1; changed_rows.append(changed)
        changed = deepcopy(execution); changed["observations"]["vm"][-1]["reset"]["views"] = 1; changed_rows.append(changed)
        changed = deepcopy(execution); changed["observations"]["host"].append(dict(sequence=19, kind="ChainCommitFinish")); changed_rows.append(changed)
        for changed in changed_rows:
            with self.assertRaises(ValueError):
                oracle.verify_execution(changed, vector, bpa_sha256=BPA_SHA256)

    def test_probe_semantics_are_checked_but_do_not_grant_runtime_coverage(self):
        execution, vector = normal_fixture()
        execution["observations"] = {}
        for mode in ("off", "count"):
            self.assertEqual(len(oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256, probe=mode)), 64)
            self.assertEqual(oracle.evidenced_targets([dict(execution=execution)], vector, inventory.audit(), mode), set())
        with self.assertRaisesRegex(ValueError, "unknown probe"):
            oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256, probe="invented")

    def test_missing_rejection_boundary_and_unregistered_host_commit_fail_closed(self):
        execution, vector = normal_fixture()
        with self.assertRaisesRegex(ValueError, "missing/unknown rejection"):
            oracle.rejection(execution, {})
        execution["observations"]["host"].append(dict(kind="FaultInjected", fault="LedgerBeforeAtomicCommit"))
        with self.assertRaisesRegex(ValueError, "unregistered fault"):
            oracle.verify_execution(execution, vector, bpa_sha256=BPA_SHA256)

    def test_rejected_commit_prices_staged_events_without_publishing_or_charging(self):
        execution, vector = normal_fixture()
        stage = execution["observations"]["effects"][0]
        stage["events"] = deepcopy(execution["receipt"]["events"])
        execution["after"] = deepcopy(execution["before"])
        execution["receipt"].update(status="Rejected(ObjectVersionMismatch)",fee=None,changed=[],events=[],trace=[])
        host = execution["observations"]["host"]
        host[-1:] = [dict(sequence=18,kind="FaultInjected",fault="LedgerBeforeAtomicCommit"),
                     dict(sequence=19,kind="ChainCommitRejected")]
        vector["expected"] = dict(outcome="reject",terminals=["Completed"],fault="LedgerBeforeAtomicCommit")
        oracle.verify_execution(execution,vector,bpa_sha256=BPA_SHA256)
        for mutation in ("charged", "published", "missing-stage", "wrong-emitter", "missing-price", "committed"):
            bad = deepcopy(execution)
            if mutation == "charged": bad["after"]["gas"]["balance"] -= 1
            if mutation == "published": bad["receipt"]["events"] = deepcopy(stage["events"])
            if mutation == "missing-stage": bad["observations"]["effects"] = []
            if mutation == "wrong-emitter": bad["observations"]["effects"][0]["events"][0]["contract"] = 99
            if mutation == "missing-price": bad["receipt"]["gas"] = 0
            if mutation == "committed": bad["observations"]["host"][-1]["kind"] = "ChainCommitFinish"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                oracle.verify_execution(bad,vector,bpa_sha256=BPA_SHA256)

    def test_history_requires_verified_prior_state_and_recomputes_business_delta(self):
        first, vector = normal_fixture()
        oracle.verify_execution(first,vector,bpa_sha256=BPA_SHA256)
        second = deepcopy(first)
        second["before"] = deepcopy(first["after"])
        second["after"] = deepcopy(first["after"])
        for index,delta in ((0,1),(1,2)):
            second["after"]["objects"][index]["value"]["bytes"][0] += delta
            second["after"]["objects"][index]["value"]["version"] += 1
            event = second["receipt"]["events"][index]
            tag,before,after = struct.unpack("<III",bytes(event["payload"]))
            event["payload"] = list(struct.pack("<III",tag,before+delta,after+delta))
            second["observations"]["effects"][0]["objects"][index]["data"][0] += delta
        second["after"]["gas"]["balance"] -= first["receipt"]["gas"]
        second["after"]["gas"]["version"] += 1
        oracle.verify_execution(second,vector,bpa_sha256=BPA_SHA256,expected_before=first["after"])
        with self.assertRaises(ValueError): oracle.verify_execution(second,vector,bpa_sha256=BPA_SHA256)
        second["before"] = deepcopy(first["before"])
        with self.assertRaisesRegex(ValueError,"history is not continuous"):
            oracle.verify_execution(second,vector,bpa_sha256=BPA_SHA256,expected_before=first["after"])

    def evaluate(self, rows, request, selected, request_bytes, raw_bytes=None):
        # This intentionally isolates the raw-format consumer. Real
        # check_request/plan remains blocked by absent vectors.json.
        with patch.object(oracle, "check_request", return_value=request):
            return oracle.verify(rows, request, selected, inventory.audit(),
                                 raw_bytes=seal(rows) if raw_bytes is None else raw_bytes, request_bytes=request_bytes)

    def test_one_normal_record_cannot_pass_any_complete_case_or_closure(self):
        rows, request, selected, request_bytes = transcript()
        result = self.evaluate(rows, request, selected, request_bytes)
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["all_cases_complete"])
        self.assertFalse(result["science_pass"])
        self.assertEqual(result["cases"]["E04-PATH"]["status"], "FAIL")
        self.assertTrue(all(case["status"] == "FAIL" for case in result["cases"].values()))
        self.assertEqual(result["coverage"]["covered"], ["effect/success-check-stage-commit-reset"])

    def test_fresh_deploy_multistep_history_uses_per_step_oracle(self):
        rows, request, selected, _ = transcript()
        recipe = selected['vectors'][0]['recipe']
        recipe['steps'].append(deepcopy(recipe['steps'][0]))
        selected['vectors'][0]['expected']['steps'] = [
            dict(outcome='commit', terminals=['Completed']) for _ in range(2)]
        request['vectors'][0]['recipe'] = deepcopy(recipe)
        request['vectors'][0]['expected'] = deepcopy(selected['vectors'][0]['expected'])
        rows[1]['executions'].append(deepcopy(rows[1]['executions'][0]))
        request_bytes = inventory.encoded(request)
        rows[0]['request_sha256'] = hashlib.sha256(request_bytes).hexdigest()
        with patch.object(oracle, 'verify_history', return_value=['first','second']) as history, \
             patch.object(oracle, 'verify_execution', side_effect=AssertionError('single-step oracle used')), \
             patch.object(oracle, 'evidenced_targets', return_value=set()):
            result = self.evaluate(rows, request, selected, request_bytes)
        self.assertEqual(result['requirements'][0]['status'], 'PASS')
        self.assertEqual(result['requirements'][0]['semantic_digests'], ['first','second'])
        history.assert_called_once()

    def test_relabelled_coverage_does_not_certify_a_missing_branch(self):
        rows, request, selected, request_bytes = transcript()
        selected["vectors"][0]["path_targets"].append("object/alias-rejection")
        result = self.evaluate(rows, request, selected, request_bytes)
        self.assertNotIn("object/alias-rejection", result["coverage"]["covered"])
        self.assertIn("object/alias-rejection", result["requirements"][0]["unverified_targets"])

    def test_missing_vector_and_case_local_coverage_cannot_borrow_evidence(self):
        rows, request, selected, request_bytes = transcript()
        duplicate = deepcopy(selected["vectors"][0]); duplicate["id"] = "second-required-vector"
        selected["vectors"].append(duplicate)
        result = self.evaluate(rows, request, selected, request_bytes)
        self.assertIn("second-required-vector", result["cases"]["E04-EFFECT"]["missing_vectors"])
        selected["vectors"][0]["case_ids"] = ["E04-COVER"]
        result = self.evaluate(rows, request, selected, request_bytes)
        self.assertIn("effect/success-check-stage-commit-reset", result["cases"]["E04-EFFECT"]["missing"])

    def test_request_transcript_footer_and_denominator_tampering(self):
        rows, request, selected, request_bytes = transcript()
        frozen = seal(rows)
        rows[1]["executions"][0]["execution"]["receipt"]["gas"] += 1
        with self.assertRaisesRegex(ValueError, "JSONL input"):
            self.evaluate(rows, request, selected, request_bytes, frozen)
        rows, request, selected, request_bytes = transcript()
        rows[-1]["vector_count"] = True
        with self.assertRaisesRegex(ValueError, "incomplete vector"):
            self.evaluate(rows, request, selected, request_bytes)
        rows[-1]["vector_count"] = 1
        selected["case_targets"]["E04-COVER"] = []
        with self.assertRaisesRegex(ValueError, "denominator"):
            self.evaluate(rows, request, selected, request_bytes)
        rows, request, selected, request_bytes = transcript()
        selected["coverage_target"] = []
        with self.assertRaisesRegex(ValueError, "denominator"):
            self.evaluate(rows, request, selected, request_bytes)


if __name__ == "__main__":
    unittest.main()
