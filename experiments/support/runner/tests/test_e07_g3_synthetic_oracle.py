"""Mutated receipt models exercise oracle checks; these are not VM results."""
import copy
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g3_matrix import pack_root, synthetic_inputs
from e07_g3_synthetic_oracle import decode_root, verify_execution, verify_trace


def fixture(n=8, reject=False, state=10, version=1):
    calls = synthetic_inputs(1024, 64, n)
    if reject: calls[-1]['expected_token'] ^= 1
    step = dict(payload_hex=pack_root(calls).hex(), objects=[dict(id=101, access='write')],
                transaction_id=1001, module='e07_a', function='run')
    before = [dict(id=101, value=dict(bytes=list(state.to_bytes(4, 'little')), version=version,
                                    owner='account:42', type=61447))]
    after = copy.deepcopy(before)
    if not reject: after[0]['value'].update(bytes=list((state + n).to_bytes(4, 'little')), version=version + 1)
    receipt = dict(transaction=1001, status='Rejected(InvalidEffect)' if reject else 'Committed',
                   failure=dict(code=77) if reject else None, changed=[] if reject else [101],
                   created=[], deleted=[], events=[], gas=100, fee=dict(amount=100),
                   trace=['txplane-suite4-result-v1;returned=' + ('-' if reject else (state + n).to_bytes(4, 'little').hex())])
    execution = dict(module='e07_a', entry='run', receipt=receipt,
                     before=dict(objects=before, gas=dict(balance=1000, version=1)),
                     after=dict(objects=after, gas=dict(balance=900, version=2)))
    return execution, step, before


class SyntheticReceiptOracleTests(unittest.TestCase):
    def test_decodes_exact_wire(self):
        e, step, _ = fixture()
        decoded = decode_root(step['payload_hex'])
        self.assertEqual((decoded['S'], decoded['R'], decoded['N']), (1024, 64, 8))
        self.assertTrue(all(c['allow'] for c in decoded['calls']))
        with self.assertRaises(ValueError): decode_root(step['payload_hex'][:-2])

    def test_success_and_mutated_effects(self):
        e, step, before = fixture()
        result, after = verify_execution(e, step, before, 101)
        self.assertEqual(result['status'], 'COMMIT')
        for mutation in ('no-write', 'version', 'return', 'grant-object', 'fee', 'extra-effect'):
            bad = copy.deepcopy(e); request = copy.deepcopy(step)
            if mutation == 'no-write': bad['after']['objects'] = before
            elif mutation == 'version': bad['after']['objects'][0]['value']['version'] += 1
            elif mutation == 'return': bad['receipt']['trace'] = ['txplane-suite4-result-v1;returned=01000000']
            elif mutation == 'grant-object': request['objects'][0]['id'] = 102
            elif mutation == 'fee': bad['after']['gas']['balance'] += 1
            else: bad['receipt']['created'] = [999]
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError): verify_execution(bad, request, before, 101)

    def test_reject_rollback_and_recovery(self):
        e, step, before = fixture(reject=True)
        result, after = verify_execution(e, step, before, 101)
        self.assertEqual(result['expected_rule_calls'], 8)
        self.assertEqual(after, before)
        bad = copy.deepcopy(e)
        bad['after']['objects'][0]['value']['bytes'] = list((17).to_bytes(4, 'little'))
        with self.assertRaises(ValueError): verify_execution(bad, step, before, 101)
        good, recovery, _ = fixture()
        self.assertEqual(verify_execution(good, recovery, after, 101)[0]['status'], 'COMMIT')
        bad = copy.deepcopy(e); bad['receipt']['failure']['code'] = 2
        with self.assertRaises(ValueError): verify_execution(bad, step, before, 101)


class SyntheticTraceOracleTests(unittest.TestCase):
    def test_four_positions_and_trace_mutations(self):
        for placement in ('kernel-builtin', 'kernel-module', 'host-reference', 'contract-static'):
            execution, step, _ = fixture(reject=True)
            calls = [dict(module_id=94,input_hex="")] * 8 if placement == 'kernel-module' else []
            execution['receipt']['trace'].append('txplane-workload-observation-v1;' + json.dumps(dict(security_invocations=dict(schema="txplane.security-invocations.v1",error=None,calls=calls))))
            vm = [dict(kind='MemoryPublished', pages=[dict(object=99, view=2, slot=1, va=10)])]
            for i in range(8):
                if placement in ('host-reference', 'contract-static'):
                    vm.append(dict(kind='EcallEnter', call=0x85000703 if placement == 'host-reference' else 0x709, sequence=2*i+1))
                if i < 7:
                    vm.append(dict(kind='ObjectStore', ids=[99], view=2, owner=1, access_address=40960,
                                   sequence=2*i+2, output=list((11+i).to_bytes(4, 'little'))))
            execution['observations'] = dict(vm=vm, input=dict(objects=[dict(id=101)]),
                meters=[dict(hcalls=[[0x85000703, 1048, 0, True]] * 8 if placement == 'host-reference' else [])])
            decoded = decode_root(step['payload_hex'])
            result = verify_trace(execution, placement, decoded)
            self.assertTrue(result['nonempty_writes_before_rejection'])
            for mutation in ('drop-store', 'wrong-module', 'wrong-boundary', 'wrong-bytes', 'capture-error', 'unknown-schema'):
                if mutation == 'wrong-bytes' and placement != 'host-reference':
                    continue
                bad = copy.deepcopy(execution)
                if mutation == 'drop-store':
                    bad['observations']['vm'] = [v for v in vm if v['kind'] != 'ObjectStore']
                elif mutation == 'wrong-module':
                    bad['receipt']['trace'][-1] = 'txplane-workload-observation-v1;' + json.dumps(dict(security_invocations=dict(schema="txplane.security-invocations.v1",error=None,calls=[dict(module_id=99,input_hex="")])))
                elif mutation == 'wrong-boundary':
                    bad['observations']['vm'].append(dict(kind='EcallEnter', call=0x709, sequence=999))
                elif mutation == 'capture-error':
                    bad['receipt']['trace'][-1] = 'txplane-workload-observation-v1;' + json.dumps(dict(security_invocations=dict(schema='txplane.security-invocations.v1',error='capture failed',calls=calls)))
                elif mutation == 'unknown-schema':
                    bad['receipt']['trace'][-1] = 'txplane-workload-observation-v1;' + json.dumps(dict(security_invocations=dict(schema='txplane.security-invocations.v0',error=None,calls=calls)))
                else:
                    bad['observations']['meters'][0]['hcalls'][0][1] = 1024
                with self.subTest(placement=placement, mutation=mutation):
                    with self.assertRaises(ValueError):
                        verify_trace(bad, placement, decoded)


class BorrowedSnapshotOracleTests(unittest.TestCase):
    def test_actual_argument_bytes_and_span_geometry(self):
        import struct
        from e07_g3_synthetic_oracle import verify_borrowed_call
        _,step,_=fixture()
        decoded=decode_root(step['payload_hex']);expected=decoded['calls'][0]
        raw=bytes(24)+struct.pack('<6I',1,1024,64,expected['seed'],expected['expected_token'],0)+bytes.fromhex(expected['payload_hex'])
        descriptor=struct.pack('<12I',4,48,1,1,1,0,1,1000,88,0,0,0)
        facts=struct.pack('<22I',0,1,0,1,0,0,0,0,2000,len(raw),4000,1,8,1,0,0,0,0,0,0,0,0)
        ranges=[dict(kind=k,address=a,bytes_hex=b.hex()) for k,a,b in (
            ('facts_descriptor',1000,facts),('arguments_raw',2000,raw),('argument_masks',4000,struct.pack('<2I',0,24)))]
        call=dict(input_hex=None,borrowed=dict(invocation_abi=4,descriptor_hex=descriptor.hex(),ranges=ranges))
        verify_borrowed_call(call,decoded,0)
        for mutation in ('byte','missing-span','wrong-address','mask','version','v3-input'):
            bad=copy.deepcopy(call);rows=bad['borrowed']['ranges']
            if mutation=='byte': rows[1]['bytes_hex']=(raw[:-1]+bytes([raw[-1]^1])).hex()
            elif mutation=='missing-span':rows.pop()
            elif mutation=='wrong-address':rows[0]['address']+=4
            elif mutation=='mask':rows[2]['bytes_hex']=struct.pack('<2I',0,20).hex()
            elif mutation=='version':bad['borrowed']['invocation_abi']=3
            else:bad['input_hex']=''
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):verify_borrowed_call(bad,decoded,0)


if __name__ == '__main__': unittest.main()
