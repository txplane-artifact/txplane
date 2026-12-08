"""Small counterexamples for the offline FUNCTION oracle; no VM/model execution."""
import copy
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e05_func as oracle


class FunctionEvidenceTests(unittest.TestCase):
    def test_portable_oracle_kcall_requirement_matches_stable_wire_manifest(self):
        root = Path(__file__).resolve().parents[4]
        manifest = root / 'common/txplane_abi/releases/stable-v1/wire-manifest.txt'
        family, = (int(line.split('=', 1)[1]) for line in manifest.read_text().splitlines()
                   if line.startswith('kcall.family='))
        self.assertEqual(oracle.KCALL_REQUIREMENT, (1 << 16) | family)

    def test_phase_binds_canonical_wire_height_and_transaction(self):
        for phase in oracle.PHASES:
            height,_,_,tx,*_=oracle.phase_inputs(phase)
            wire=oracle.transaction_wire(phase)
            self.assertEqual(bytes.fromhex(wire)[:6],b'TXPL\x00\x08')
            row=dict(phase=phase,height=height,transaction_hex=wire,
                transaction_sha256=oracle.digest(bytes.fromhex(wire)))
            receipt=dict(transaction_id=tx)
            oracle.transaction_identity(row,receipt)
            for version in (0,6,7,9,65535):
                raw=bytes.fromhex(wire)
                wrong=raw[:4]+struct.pack('>H',version)+raw[6:]
                with self.subTest(phase=phase,wire_version=version),self.assertRaisesRegex(ValueError,'canonical phase inputs'):
                    oracle.transaction_identity(row|dict(transaction_hex=wrong.hex(),transaction_sha256=oracle.digest(wrong)),receipt)
            for change in ({"height":height+1},{"transaction_hex":"00","transaction_sha256":oracle.digest(b"\0")}):
                with self.subTest(phase=phase,change=change),self.assertRaises(ValueError):
                    oracle.transaction_identity(row|change,receipt)
            with self.subTest(phase=phase),self.assertRaises(ValueError):
                oracle.transaction_identity(row,dict(transaction_id=tx+1))
        # These probes return the same error but must use distinct capability/proposal inputs.
        row.update(phase="governance-unauthorized",height=1,
            transaction_hex=oracle.transaction_wire("governance-duplicate-id"))
        row["transaction_sha256"]=oracle.digest(bytes.fromhex(row["transaction_hex"]))
        with self.assertRaises(ValueError): oracle.transaction_identity(row,dict(transaction_id=100))

    def test_fixed_profile_rejects_resigned_artifact_and_cost_references(self):
        for height,governed in ((1,False),(1,True),(10,True)):
            value=dict(height=height,active_function_count=int(height==10),active_kernel_artifact=1)
            for key,raw in (("root",oracle.PROFILES[governed]),("active_config",oracle.PROFILES[height==10])):
                value[key+"_hex"]=raw.hex();value[key+"_sha256"]=oracle.digest(raw)
            oracle.state(value,height=height,governed=governed)
            for offset in (20,36,44,52,60,68,76,84,92,384,2688,2696,3072,4416):
                changed=copy.deepcopy(value)
                raw=bytearray.fromhex(changed["root_hex"]);raw[offset]^=1
                changed.update(root_hex=raw.hex(),root_sha256=oracle.digest(raw))
                with self.subTest(height=height,governed=governed,offset=offset),self.assertRaises(ValueError):
                    oracle.state(changed,height=height,governed=governed)

    def test_actual_proposals_required_and_exact(self):
        with self.assertRaises(ValueError): oracle.proposals({})
        oracle.proposals({},legacy=True)
        proposals=[dict(object_id=id,version=0,owner="Account(42)",object_type_id=0xffffff09,
            bytes_hex=oracle.proposal_bytes(id).hex()) for id in (110,111,112,113)]
        oracle.proposals(dict(proposals=proposals))
        # GOV4 duplicate-id must actually contain both bindings, with activation at 10.
        raw=bytes.fromhex(proposals[1]["bytes_hex"])
        self.assertEqual(struct.unpack_from("<Q",raw,32),(10,))
        self.assertEqual(struct.unpack_from("<I",raw,40),(2,))
        self.assertEqual(raw[64:80],struct.pack("<4I",100,0,100,0))
        for key,value in (("object_id",110),("version",1),("owner","Account(7)"),
                          ("object_type_id",0),("bytes_hex",proposals[0]["bytes_hex"])):
            changed=copy.deepcopy(proposals);changed[1][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                oracle.proposals(dict(proposals=changed),legacy=True)

    def test_gas_reconciles_vm_including_coordinated_overcharge(self):
        row=dict(phase="new-active",gas_before=dict(version=1,balance=10000),
            gas_after=dict(version=2,balance=9900),
            vm_terminations=[dict(class_="Completed",transaction_id=500,gas_left=7_999_900)])
        row["vm_terminations"][0]["class"]=row["vm_terminations"][0].pop("class_")
        receipt=dict(status="Committed",gas_consumed=100,fee=dict(object_id=90,gas_used=100,amount=100))
        oracle.gas_accounting(row,receipt)
        changed=copy.deepcopy(row);changed["gas_after"]["balance"]-=1
        overcharge=dict(status="Committed",gas_consumed=101,fee=dict(object_id=90,gas_used=101,amount=101))
        with self.assertRaisesRegex(ValueError,"authoritative VM"): oracle.gas_accounting(changed,overcharge)
        wrong=copy.deepcopy(receipt);wrong["fee"]["object_id"]=91
        with self.assertRaisesRegex(ValueError,"fee object"): oracle.gas_accounting(row,wrong)
        for field,value in (("transaction_id",100),("gas_left",True),("class","OutOfGas")):
            changed=copy.deepcopy(row);changed["vm_terminations"][0][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError): oracle.gas_accounting(changed,receipt)

    def test_replay_semantics_include_complete_decoded_fee(self):
        names=("raw_status","returned_hex","changed_objects","created_objects","deleted_objects",
            "events","events_hex","failure","gas_consumed","native_instructions","kcalls","hcalls",
            "cross_domain_calls","copied_bytes","peak_memory_bytes")
        row=dict(receipt=dict.fromkeys(names,None))
        original=dict(object_id=90,gas_used=100,amount=100)
        for key in original:
            changed=original|{key:original[key]+1}
            with self.subTest(key=key),patch.object(oracle,"canonical_receipt",side_effect=[dict(fee=original),dict(fee=changed)]):
                self.assertNotEqual(oracle.semantics(row),oracle.semantics(row))

    def test_actual_function_identity_arguments_and_result(self):
        pair=bytes.fromhex("11"*32+"22"*32);root=oracle.digest(pair)
        valid=dict(module_id=32,kcall_id=100,entry_pc=0xfd012000,request_hex=pair.hex()+root,status=0,value=1,result_hex="01",
            sha256=[dict(hcall_id=0x83000001,input_hex=pair.hex(),output_hex=root)])
        def receipt(call):
            return dict(trace=["txplane-workload-observation-v1;"+json.dumps(dict(
                schema="txplane.workload.observation.v1",function_invocations=dict(error=None,calls=[call])))])
        oracle.function_calls("new-active",receipt(valid))
        for field,value in (("module_id",33),("kcall_id",101),("entry_pc",0),("request_hex","00"),
                            ("status",1),("value",0),("result_hex","00"),("sha256",[])):
            with self.subTest(field=field),self.assertRaises(ValueError):
                oracle.function_calls("new-active",receipt(valid|{field:value}))
        failure=valid|dict(request_hex=valid["request_hex"][:-2],status=1,value=0x8301,result_hex="",sha256=[])
        oracle.function_calls("module-error",receipt(failure))
        with self.assertRaises(ValueError): oracle.function_calls("module-error",receipt(failure|dict(module_id=33)))
        with self.assertRaises(ValueError): oracle.function_calls("old-active",receipt(valid))

    def test_fault_requires_actual_function_entry_without_success_return(self):
        request="11"*32+"22"*32+oracle.digest(bytes.fromhex("11"*32+"22"*32))
        for phase,prefix in (("handler-fault","fd"),("illegal-hcall","fc")):
            call=dict(module_id=32,kcall_id=100,entry_pc=0xfd012000,request_hex=prefix+request[2:],
                status=None,value=None,result_hex=None,sha256=[])
            terminal=dict(schema="txplane.vm-terminal-workload.v1",native_instructions=100,
                function_invocations=dict(schema="txplane.function-invocations.v1",error=None,calls=[call]))
            row=dict(phase=phase,vm_terminal_workloads=[terminal],receipt=dict(trace=[]))
            self.assertEqual(oracle.terminal_workload(row),terminal)
            oracle.function_calls(phase,row["receipt"],terminal)
            for field,value in (("request_hex",request),("status",0),("module_id",33)):
                changed=copy.deepcopy(terminal);changed["function_invocations"]["calls"][0][field]=value
                with self.subTest(phase=phase,field=field),self.assertRaises(ValueError):
                    oracle.function_calls(phase,row["receipt"],changed)
        with self.assertRaises(ValueError): oracle.terminal_workload({})
        self.assertIsNone(oracle.terminal_workload({},legacy=True))


if __name__=="__main__": unittest.main()
