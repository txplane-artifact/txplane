"""Request/observation regressions; handcrafted spans are not measurement data."""
from pathlib import Path
from unittest.mock import patch
import copy
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e06_r07_sequence import minimal,g5,coin,fee_ledger,cache_observation
from e06_r07_run import request_projection
from execution_protocol import configuration


def cache_sequence(policy):
    rows=[];records=[]
    for index in range(3):
        base=index*100
        spans=[(None,'chain.transaction',base+5,base+95),(0,'chain.vm_prepare',base+10,base+60),
               (1,'vm.domain_artifact',base+20,base+50),(2,'vm.artifact_cache_lookup',base+25,base+30)]
        if policy=='bypass' or index==0:spans.append((2,'vm.domain_parse_verify',base+35,base+45))
        execution=len(spans)
        spans.extend([(0,'chain.vm_execute',base+60,base+80),(execution,'vm.run_to_exit',base+65,base+75),
                      (0,'chain.vm_cleanup',base+80,base+90)])
        rows.append(dict(role='measure',service_start_ns=base,service_end_ns=base+100,
            receipt=dict(transaction_id=index+2,native_instructions=9,raw_status='Committed')))
        records.append(dict(transaction_id=index+2,service_start_ns=base,service_end_ns=base+100,error=None,
            spans=[dict(span_id=i,parent_span_id=p,name=n,start_ns=s,end_ns=e) for i,(p,n,s,e) in enumerate(spans)]))
    return dict(transactions=rows,host_stages=dict(schema='txplane.host-stages.v2',span_capacity=512,count_capacity=256,
        probe='coarse-v1',thread_id='synthetic-unit-test',clock='sequence-relative std::time::Instant nanoseconds',
        background='not-observed',transactions=records))


class SequenceTests(unittest.TestCase):
    def test_timed_fee_ledger_uses_endpoint_balances_and_each_canonical_fee(self):
        before=dict(id=90,owner=42,type_id=7,balance=(1<<64)-1,version=0)
        after=dict(before,balance=before['balance']-11,version=1)
        receipt=dict(gas_consumed=11)
        row=dict(receipt=receipt,gas_before=None,gas_after=None)
        raw=dict(gas_before=before,gas_after=after,transactions=[{},row])
        with patch('domain_oracle.canonical_receipt',return_value=dict(fee=dict(object_id=90,gas_used=11,amount=11))):
            fee_ledger(raw,per_transaction=False)
            with self.assertRaises(ValueError):fee_ledger(raw,per_transaction=True)
            row.update(gas_before=before,gas_after=after)
            fee_ledger(raw,per_transaction=True)
            raw['gas_after']=dict(after,version=0)
            with self.assertRaises(ValueError):fee_ledger(raw,per_transaction=False)

    def test_coin_diagnostic_binds_only_the_registered_loop_and_artifacts(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);fixture=root/'g4';fixture.mkdir()
            (fixture/'coin.bpa').write_bytes(b'business guest')
            (fixture/'coin-A.elf').write_bytes(b'builtin kernel')
            request=coin(root)
        self.assertEqual((request['operation'],request['count'],request['diagnostic']),(20,8,True))
        self.assertEqual(request['measured_transactions'],1)
        self.assertIsNone(request['coin_module'])
        self.assertEqual(request['kernel_sha256'],sha256(b'builtin kernel').hexdigest())
        self.assertEqual(request['bpa_sha256'],sha256(b'business guest').hexdigest())

    def test_relocation_preserves_nested_artifact_hashes_and_business_inputs(self):
        original=dict(kernel=dict(path='/original/kernel.elf',sha256='a'*64),
            bpa='/original/guest.bpa',bpa_sha256='b'*64,resource_limit=50_000_000,
            steps=[dict(payload_hex='40000000')])
        moved=copy.deepcopy(original)
        moved['kernel']['path']='/relocated/kernel.elf';moved['bpa']='/relocated/guest.bpa'
        self.assertEqual(request_projection(original),request_projection(moved))
        for field in ('kernel','limit','payload'):
            bad=copy.deepcopy(moved)
            if field=='kernel':bad['kernel']['sha256']='c'*64
            elif field=='limit':bad['resource_limit']+=1
            else:bad['steps'][0]['payload_hex']='08000000'
            self.assertNotEqual(request_projection(original),request_projection(bad))

    def test_g5_stage_and_instruction_requests_keep_the_same_business_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);fixture=root/'g5';fixture.mkdir()
            for name in ('guest.bpa','kernel.elf','allow.txar'):(fixture/name).write_bytes(name.encode())
            timed=g5(root,'g5-n64');diagnostic=g5(root,'g5-n64-semantic',instruction_diagnostic=True)
        self.assertEqual(timed['steps'],diagnostic['steps'])
        self.assertEqual([s['payload_hex'] for s in timed['steps']],['40000000']*2)
        self.assertFalse(timed['diagnostic']);self.assertTrue(diagnostic['diagnostic'])
        self.assertEqual(timed['module_input'],diagnostic['module_input'])
        self.assertEqual(timed['execution']['configuration']['host_stage_probe'],'coarse-v1')
        self.assertNotIn('host_stage_probe',diagnostic['execution']['configuration'])
        self.assertNotIn('cost_measurement',diagnostic['execution']['configuration'])

    def test_minimal_keeps_same_factory_request_without_experiment_clear_or_mode_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);fixture=root/'minimal';fixture.mkdir()
            for name in ('guest.bpa','kernel.elf'):(fixture/name).write_bytes(name.encode())
            value=minimal(root,'g6-reuse')
        self.assertEqual(len(value['steps']),3)
        self.assertTrue(all(s['payload_hex']=='' and s['module']=='bench' and s['function']=='minimal' for s in value['steps']))
        self.assertFalse(value['diagnostic']);self.assertNotIn('artifact_cache_experiment',value)
        self.assertEqual(value['execution']['configuration']['engine']['interpreter_loop'],'reference-with-step-quiet')

    def test_cache_work_requires_actual_parse_or_lookup_observations(self):
        for policy,counts in (('bypass',[1,1,1]),('reuse',[1,0,0])):
            raw=cache_sequence(policy)
            result=cache_observation(raw,policy)
            self.assertEqual([r['parses'] for r in result['per_invocation']],counts)
            with self.assertRaises(ValueError):cache_observation(raw,'reuse' if policy=='bypass' else 'bypass')
        raw=cache_sequence('reuse')
        for record in raw['host_stages']['transactions']:
            record['spans']=record['spans'][:2]
        with self.assertRaises(ValueError):cache_observation(raw,'reuse')

    def test_truncated_capture_cannot_claim_cache_work(self):
        raw=cache_sequence('reuse');raw['host_stages']['transactions'][1]['error']='capacity'
        with self.assertRaises(ValueError):cache_observation(raw,'reuse')


if __name__=='__main__':unittest.main()
