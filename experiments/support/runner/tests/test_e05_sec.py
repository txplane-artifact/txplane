"""Small wire-level counterexamples for the SEC history/module/meter oracle."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e05_sec import configuration, execution_evidence, profile_bytes, receipt, security_calls, transaction_wire, validate


def seal_receipt(row):
    r=row['receipt']; number=lambda n,w:int(n).to_bytes(w,'big')
    blob=lambda b:number(len(b),4)+b
    wire=b'RCPT\0\1'+number(r['transaction_id'],8)+number(1 if r['status']=='Committed' else 2,1)
    if r['status']=='Rejected': wire+=number(11,2)
    wire+=b'\x03'+b'\0'*20+b'\0'
    fee=r.pop('_fee',None)
    wire+=b'\0' if fee is None else b'\1'+struct.pack('>QQQ',90,fee,fee)
    wire+=b'\x03'+b''.join(number(r[n],8) for n in ('native_instructions','gas_consumed','kcalls','hcalls',
        'copied_bytes','cross_domain_calls','peak_memory_bytes'))
    wire+=number(len(r['trace']),4)+b''.join(blob(t.encode()) for t in r['trace'])
    r['canonical_receipt_hex']=wire.hex()
    return row


def transaction(gas=100,fault=False,call=None):
    trace=['KernelFault MODULE_BAD_RETURN'] if fault else []
    invocations=dict(schema='txplane.security-invocations.v1',error=None,calls=[] if call is None else [copy.deepcopy(call)])
    if not fault:
        trace.append('txplane-workload-observation-v1;'+json.dumps(dict(security_invocations=invocations)))
    terminal=copy.deepcopy(invocations)
    for c in terminal['calls']:c['candidate_present']=c.pop('candidate') is not None
    r=dict(transaction_id=1,status='Rejected' if fault else 'Committed',
        raw_status='Rejected(VmExecutionFailed)' if fault else 'Committed',
        object_effect_count=0,changed_objects=[],created_objects=[],deleted_objects=[],events_hex=[],events=[],failure=None,
        native_instructions=0 if fault else 100,gas_consumed=0 if fault else gas,
        kcalls=0,hcalls=0,copied_bytes=0,cross_domain_calls=0,peak_memory_bytes=0,trace=trace)
    if not fault:r['_fee']=gas
    row=dict(receipt=r,transaction_hex='00',transaction_sha256=hashlib.sha256(b'\0').hexdigest(),
        gas_before=dict(version=1,balance=1000000),gas_after=dict(version=1 if fault else 2,balance=1000000 if fault else 1000000-gas),
        vm_terminations=[dict(status='VmExitStatus { class: '+('KernelFault' if fault else 'Completed')+', detail: "'+
            ('MODULE_BAD_RETURN' if fault else 'materials staged')+'", kernel_fail_stop: None }',gas_remaining=8000000-gas)],
        vm_terminal_workloads=[dict(schema='txplane.vm-terminal-workload.v1',native_instructions=3 if fault else 100,
            security_invocations=terminal)],
        vm_meter=dict(transaction_id=1,instruction_classes=[1,2,0] if fault else [100,0,0],
            instruction_charge_failed=False,failed_instruction=None,hcall_charges=[]))
    return seal_receipt(row)


def call(value=10):
    args=b'fib\0fib_boot_with_params\0'+struct.pack('<I',value)
    h=[1,1,0,0xffffffff,44,64,0xfc04ba9c,0,0,108+len(args),0]
    p=[0xffffffff,0,0xffffffff,0,2,1,4,32,108,len(args),0,0,0,0,1,36]
    return dict(module_id=2501,image_start=0xfd012000,entry_pc=0xfd012000,
        config_hex='',config_byte_reads=[],candidate=None,abi_status=0,output_hex='0100000000000000',
        input_hex=(struct.pack('<27I',*(h+p))+args).hex())


def history(governed=False,height=1):
    raw=profile_bytes(governed)
    digest=hashlib.sha256(raw).hexdigest()
    return dict(height=height,root_hex=raw.hex(),active_config_hex=raw.hex(),root_sha256=digest,active_config_sha256=digest,
        config_object_version=2 if governed else 1,security_module_count=int(governed),system_hook_count=int(governed))


class SecurityOracle(unittest.TestCase):
    def test_transaction_wire_keeps_exact_current_header_and_object_fields(self):
        row=dict(receipt=dict(transaction_id=2),gas_before=dict(version=3))
        raw=bytes.fromhex(transaction_wire(row,100,b'abc',[(101,4)]))
        self.assertEqual(raw,bytes.fromhex(
            '5458504c0008'  # magic and current version
            '0000000000000002' '000000000000002a' '00000000007a1200'
            '01' '000000000000005a' '00000001' '0000000000000003'
            '01' '0000000000000064' '00000000' '00000003' '616263'
            '00000001' '0000000000000065' '0000000000000004' '01'))

    def test_consistent_receipt_and_ledger_inflation_does_not_change_vm_meter(self):
        good=transaction();receipt(good)
        bad=transaction(gas=101)
        bad['vm_terminations']=good['vm_terminations']
        with self.assertRaisesRegex(ValueError,'authoritative VM gas'):receipt(bad)

    def test_each_profile_must_reference_the_governed_artifact(self):
        initial,final=history(),history(True,10)
        configuration(final,10,initial,final,True,True)
        bad=copy.deepcopy(final)
        for key in ('root','active_config'):
            raw=bytearray.fromhex(bad[key+'_hex']);struct.pack_into('<I',raw,3712,81)
            bad[key+'_hex']=raw.hex();bad[key+'_sha256']=hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError,'governed artifact'):configuration(bad,10,initial,final,True,True)
        for key in ('height','config_object_version'):
            bad=copy.deepcopy(final);bad[key]+=1
            with self.assertRaisesRegex(ValueError,'height/object version'):configuration(bad,10,initial,final,True,True)

    def test_actual_security_identity_input_config_and_output_are_not_labels(self):
        original=call();security_calls(transaction(call=original),10,True,'range')
        for key,value in (('module_id',2502),('entry_pc',0xfd012004),('config_hex','00'),
                          ('output_hex','0200000001000000')):
            with self.subTest(field=key):
                bad=copy.deepcopy(original);bad[key]=value
                with self.assertRaises(ValueError):security_calls(transaction(call=bad),10,True,'range')
        for offset in (0,4,8,28,44,48,52,56,60,80,92,108,133):
            with self.subTest(offset=offset):
                bad=copy.deepcopy(original);blob=bytearray.fromhex(bad['input_hex']);blob[offset]^=1;bad['input_hex']=blob.hex()
                with self.assertRaises(ValueError):security_calls(transaction(call=bad),10,True,'range')

    def test_v2_flat_terminal_and_canonical_security_evidence(self):
        for borrowed in (None,{'invocation_abi':4}):
            row=transaction(call=call());terminal=row['vm_terminal_workloads'][0]['security_invocations']
            terminal['schema']='txplane.security-invocations.v2'
            for actual in terminal['calls']:actual['borrowed']=borrowed
            prefix='txplane-workload-observation-v1;'
            for index,line in enumerate(row['receipt']['trace']):
                if line.startswith(prefix):
                    value=json.loads(line[len(prefix):]);evidence=value['security_invocations'];evidence['schema']='txplane.security-invocations.v2'
                    for actual in evidence['calls']:actual['borrowed']=borrowed
                    row['receipt']['trace'][index]=prefix+json.dumps(value)
            row['receipt']['_fee']=100;seal_receipt(row)
            if borrowed is None:security_calls(row,10,True,'range')
            else:
                with self.assertRaises(ValueError):security_calls(row,10,True,'range')

    def test_missing_or_duplicate_actual_invocation_fails(self):
        with self.assertRaisesRegex(ValueError,'invocation count'):security_calls(transaction(),10,True,'range')
        with self.assertRaisesRegex(ValueError,'invocation count'):security_calls(transaction(call=call()),10,False,'range')
        row=transaction(call=call());row['vm_terminal_workloads']*=2
        with self.assertRaisesRegex(ValueError,'duplicate'):security_calls(row,10,True,'range')

    def test_bad_return_keeps_zero_settlement_and_records_real_instruction_cost(self):
        row=transaction(gas=7,fault=True)
        evidence=execution_evidence(row)
        self.assertEqual((evidence['vm_gas_consumed'],evidence['charged_instructions']),(7,3))
        bad=copy.deepcopy(row);bad['vm_meter']['instruction_classes'][0]+=1
        with self.assertRaisesRegex(ValueError,'actual instruction/HCALL cost'):execution_evidence(bad)
        bad=copy.deepcopy(row);bad['gas_after']['balance']-=1
        with self.assertRaisesRegex(ValueError,'fee-free rejection'):execution_evidence(bad)

    def test_bad_return_module_output_survives_missing_canonical_workload_trace(self):
        c=call();c['output_hex']='0200000000000000'
        row=transaction(gas=7,fault=True,call=c)
        security_calls(row,10,True,'invalid-decision')
        row['vm_terminal_workloads'][0]['security_invocations']['calls'][0]['output_hex']='0100000000000000'
        with self.assertRaisesRegex(ValueError,'actual SECURITY output'):security_calls(row,10,True,'invalid-decision')

    def test_default_validation_cannot_downgrade_to_legacy_missing_observation(self):
        with self.assertRaisesRegex(ValueError,'evidence version 2'):
            validate(dict(scenario=dict(variant='range')),dict())


if __name__=='__main__':unittest.main()
