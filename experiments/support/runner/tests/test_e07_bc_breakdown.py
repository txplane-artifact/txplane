"""Observer-equivalence unit checks with explicit local diagnostic inputs."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e07_bc_breakdown as bc


def diagnostic_inputs():
    """Small unit inputs; never attributed to a historical or measured run."""
    observation = dict(
        instruction_mix=dict(kernel_steps=3, user_steps_by_view={'100': 2}),
        host_work=dict(error=None, memory_ops=[dict(committed_ops=1)]))
    transaction = dict(receipt=dict(
        gas_consumed=7, native_instructions=5,
        changed_objects=[dict(id='unit-object', version=1)],
        returned_hex='38000000',
        cache=dict(parse_ns=100, parsed_items=1),
        trace=['txplane-workload-observation-v1;' + json.dumps(observation)]))
    profile = dict(steps=3, inclusive_ns=150,
                   pcs=[[0x1000, 2, 100], [0x1004, 1, 40]])
    return transaction, profile


class MeasurementIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tx, self.profile = diagnostic_inputs()

    def test_semantic_and_execution_mutations_are_detected(self):
        expected=bc.receipt_signature(self.tx)
        for field in ('gas_consumed','native_instructions','changed_objects','returned_hex'):
            with self.subTest(field=field):
                tx=copy.deepcopy(self.tx)
                if field in ('gas_consumed','native_instructions'):tx['receipt'][field]+=1
                elif field=='changed_objects':tx['receipt'][field]=[]
                else:tx['receipt'][field]='00000000'
                self.assertNotEqual(expected,bc.receipt_signature(tx))
        for kind in ('instruction_mix','memory_ops'):
            with self.subTest(field=kind):
                tx=copy.deepcopy(self.tx);trace=tx['receipt']['trace']
                index=next(i for i,s in enumerate(trace) if s.startswith('txplane-workload-observation-v1;'))
                prefix,body=trace[index].split(';',1);o=json.loads(body)
                if kind=='instruction_mix':o[kind]['kernel_steps']+=1
                else:o['host_work'][kind][0]['committed_ops']+=1
                trace[index]=prefix+';'+json.dumps(o)
                self.assertNotEqual(expected,bc.receipt_signature(tx))

    def test_diagnostic_time_change_is_accepted(self):
        tx=copy.deepcopy(self.tx);tx['receipt']['cache']['parse_ns']+=1000
        self.assertEqual(bc.receipt_signature(self.tx),bc.receipt_signature(tx))

    def test_equal_total_steps_do_not_hide_wrong_pc(self):
        profile=self.profile
        self.assertEqual(bc.pc_signature([profile]), {0x1000: 2, 0x1004: 1})
        changed=copy.deepcopy(profile);changed['pcs'][0][0]=0x12345678
        self.assertEqual(profile['steps'],changed['steps'])
        self.assertNotEqual(bc.pc_signature([profile]),bc.pc_signature([changed]))

    def test_missing_pc_steps_are_rejected(self):
        with self.assertRaisesRegex(AssertionError,'incomplete PC histogram'):
            bc.pc_signature([dict(steps=2,pcs=[[4096,1,100]])])


if __name__=='__main__':unittest.main()
