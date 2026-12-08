"""The application TPS denominator is a whole native batch, not service inverse."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e09_sequence_timing import verify


class TimingTests(unittest.TestCase):
    def fixture(self):
        rows=[]
        for i in range(11):
            rows.append(dict(name=str(i),before=dict(version=i),after=dict(version=i+1),transaction_bytes=[i],
                receipt=dict(status='Committed',transaction=i,gas=10,fee=dict(amount=10),changed=[101],created=[],deleted=[],failure=None,events=[]),
                observation=None,probe_counts=None,start_ns=100+10*i,service_start_ns=102+10*i,end_ns=107+10*i))
        reference=dict(initial=dict(version=0),transactions=copy.deepcopy(rows),deployment=dict(artifact='fixture'))
        for row in rows:row['before']=row['after']=None
        timed=dict(timed=True,probe='off',per_transaction_body_capture=False,observer_attached=False,controller_attached=False,
            setup_ns=50,initial=dict(version=0),final=dict(version=11),deployment=dict(artifact='fixture'),
            transactions=rows,steady_start_ns=130,steady_end_ns=207,total_ns=210,json_assembly_after_sequence_ns=210)
        return dict(timed_sequence=timed,variants=[reference]),dict(sampling=dict(cold=1,warmup=2,steady=8),steps=[dict(expect='commit')]*11)

    def test_cannot_substitute_diagnostic_output_for_quiet_process(self):
        from e09_adapter import combine
        timed = dict(case_id='E09-COIN-SPLIT-MERGE', seed=7, scales=[
            dict(rounds=n, timed_sequence={'n': n}) for n in (1,8)])
        detail = dict(case_id=timed['case_id'], seed=7, scales=[
            dict(rounds=n, variants=[{'n': n}]) for n in (1,8)])
        self.assertEqual([s['timed_sequence']['n'] for s in combine(timed, detail)['scales']], [1,8])
        for mutate in (lambda d: d.update(seed=8), lambda d: d['scales'].reverse(),
                       lambda d: d['scales'][0].update(timed_sequence={})):
            altered = copy.deepcopy(detail)
            mutate(altered)
            with self.assertRaises(ValueError):
                combine(timed, altered)

    def test_quiet_launch_retains_output_and_refuses_timing(self):
        import os, tempfile
        from e09_adapter import launch
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            binary = folder/'txplane-e09-quiet'
            binary.write_text('#!/bin/sh\nprintf stray-log\nprintf "{}" > "$5"\n')
            binary.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'produced output'):
                launch(folder, folder, 'timing', folder/'input-spec.json', os.environ.copy())
            self.assertEqual((folder/'timing.stdout').read_text(), 'stray-log')
            self.assertTrue((folder/'timing-process.json').is_file())

    def test_service_and_batch_throughput_are_distinct(self):
        raw,spec=self.fixture();report=verify(raw,spec)
        self.assertEqual(report['service_median_ns'],5)
        self.assertAlmostEqual(report['success_tps'],8e9/77)
        self.assertNotEqual(report['success_tps'],1e9/report['service_median_ns'])
        self.assertEqual(report['rejected'],0)

    def test_rejects_contamination_bad_clock_and_receipt_drift(self):
        raw,spec=self.fixture()
        changes=[lambda t:t.__setitem__('per_transaction_body_capture',True),
                 lambda t:t.__setitem__('steady_end_ns',999),
                 lambda t:t.__setitem__('json_assembly_after_sequence_ns',0),
                 lambda t:t['transactions'][3].__setitem__('service_start_ns',999),
                 lambda t:t['transactions'][3]['receipt'].__setitem__('gas',11),
                 lambda t:t['final'].__setitem__('version',10)]
        for mutate in changes:
            value=copy.deepcopy(raw);mutate(value['timed_sequence'])
            with self.assertRaises(ValueError):verify(value,spec)

    def test_rejects_negative_or_incomplete_success_population(self):
        raw,spec=self.fixture();spec['steps'][4]=dict(expect='panic')
        with self.assertRaisesRegex(ValueError,'population'):verify(raw,spec)
        raw,spec=self.fixture();raw['timed_sequence']['transactions'].pop()
        with self.assertRaisesRegex(ValueError,'population'):verify(raw,spec)


if __name__=='__main__':unittest.main()
