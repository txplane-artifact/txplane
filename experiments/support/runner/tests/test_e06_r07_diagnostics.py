"""Hand-defined diagnostic spans are oracle tests, never measured samples."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e06_r07_diagnostics import analyze,catalog


def example():
    spans=[(None,'chain.transaction',10,90),(0,'chain.vm_execute',20,70),
           (1,'vm.run_to_exit',25,65),(0,'chain.vm_cleanup',70,80)]
    row=dict(role='measure',receipt=dict(transaction_id=2,native_instructions=9,raw_status='Committed'),
             service_start_ns=0,service_end_ns=100)
    record=dict(transaction_id=2,service_start_ns=0,service_end_ns=100,error=None,
        spans=[dict(span_id=i,parent_span_id=p,name=n,start_ns=a,end_ns=b) for i,(p,n,a,b) in enumerate(spans)])
    return dict(transactions=[row],host_stages=dict(schema='txplane.host-stages.v2',span_capacity=512,
        count_capacity=256,probe='coarse-v1',thread_id='synthetic-test-thread',background='not-observed',
        clock='sequence-relative std::time::Instant nanoseconds',transactions=[record]))


class RepresentativeTests(unittest.TestCase):
    def test_catalog_keeps_exact_seven_predeclared_representatives(self):
        rows=catalog();self.assertEqual(len(rows),7)
        self.assertEqual({r['family'] for r in rows},{'sensitive','t6','G3','G4','G5','G6'})
        self.assertEqual({r['cache'] for r in rows if r['family']=='G6'},{'bypass','reuse'})
        self.assertEqual(next(r for r in rows if r['family']=='G5')['N'],64)

    def test_raw_intervals_have_independent_exclusive_costs_and_missing_windows_stay_null(self):
        result=analyze(example());row,=result['rows']
        self.assertEqual(row['exclusive_ns'],{'chain.transaction':20,'chain.vm_execute':10,
            'vm.run_to_exit':40,'chain.vm_cleanup':10,'service.residual':20})
        self.assertTrue(all(v is None for v in row['observed_windows'].values()))
        self.assertEqual(row['unpartitioned_run_to_exit_exclusive_ns'],40)
        self.assertFalse(result['complete_e06']);self.assertFalse(result['formal_timing_eligible'])

    def test_nested_transport_is_not_added_twice(self):
        value=example();spans=value['host_stages']['transactions'][0]['spans']
        cleanup=spans.pop();cleanup['span_id']=4
        spans.extend([dict(span_id=3,parent_span_id=2,name='vm.transport_install',start_ns=30,end_ns=50),cleanup])
        row,=analyze(value)['rows']
        self.assertEqual(row['exclusive_ns']['vm.run_to_exit'],20)
        self.assertEqual(row['observed_windows']['transport_install_inclusive_ns'],20)
        self.assertEqual(sum(row['exclusive_ns'].values()),100)
        self.assertFalse(row['windows_additive'])

    def test_errors_or_overlapping_serial_windows_cannot_be_reported(self):
        value=example();value['host_stages']['transactions'][0]['error']='overflow'
        with self.assertRaises(ValueError):analyze(value)
        value=example();value['transactions']*=2;value['host_stages']['transactions']*=2
        with self.assertRaises(ValueError):analyze(value)

    def test_coin_requires_real_envelope_and_deployment_receipt(self):
        raw=example();raw['diagnostic']=True
        raw['diagnostic_stages']=deepcopy(raw['host_stages']['transactions'])
        with self.assertRaisesRegex(ValueError,'deployment'):analyze(raw,coin=True)
        raw.pop('host_stages')
        with self.assertRaisesRegex(ValueError,'envelope'):analyze(raw,coin=True)


if __name__=='__main__':unittest.main()
