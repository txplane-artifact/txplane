"""Pure R10 protocol/admission counterexamples, no native build or execution."""
import copy
import unittest
from e10_contract import cells, plan, summarize
from e10_oracle import conflicts
from e10_resources import verify, cpu_list
from e10_directed import passed_tests, compiler_executables


class E10Contract(unittest.TestCase):
    def test_test_artifact_identity_cannot_be_an_ordinary_driver(self):
        import json
        row=dict(reason='compiler-artifact',executable='/work/target/test',target=dict(name='core'),
                 profile=dict(test=True),features=['host-mmu-only'])
        self.assertEqual(compiler_executables(json.dumps(row))[0]['target'],'core')
        for changed in ('ordinary','absent','duplicate-test'):
            bad=copy.deepcopy(row)
            if changed=='ordinary':bad['profile']['test']=False
            if changed=='absent':bad['executable']=None
            text=json.dumps(bad)
            if changed=='duplicate-test':
                bad['executable']='/work/target/second';text+='\n'+json.dumps(bad)
            with self.assertRaises(ValueError):compiler_executables(text)


    def test_filtered_or_ignored_directed_tests_do_not_satisfy_admission(self):
        valid='test scheduler::reservation ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n'
        self.assertEqual(passed_tests(valid,['reservation']),['reservation'])
        for changed in (valid.replace('1 passed','0 passed'),valid.replace('... ok','... ignored'),
                        valid.replace('reservation','different'),valid.replace('0 failed','1 failed')):
            with self.assertRaises(ValueError):passed_tests(changed,['reservation'])

    def test_fixed_denominator_and_host_one_core_processes(self):
        matrix=cells()
        self.assertEqual(len(matrix),42)
        self.assertEqual(sum(c['kind']=='scaling' for c in matrix),28)
        self.assertEqual(sum(c['kind']=='contention' for c in matrix),8)
        self.assertEqual(sum(c['kind']=='serial' for c in matrix),4)
        self.assertEqual(sum(c['kind']=='model-diagnostic' for c in matrix),2)
        self.assertTrue(all(c['model']=='processes' for c in matrix if c['backend']=='host-mmu' and c['kind']=='scaling'))
        paper=plan('paper')
        self.assertEqual(len(paper['jobs']),420)
        self.assertEqual({j['count'] for j in paper['jobs']},{2000})
        self.assertEqual(len({(j['block'],j['cell']) for j in paper['jobs']}),420)

    def test_missing_duplicate_and_failed_cells_rejected(self):
        protocol=plan('quick')
        rows=[dict(block=j['block'],cell=j['cell'],committed=j['count'],rejected=0,elapsed_ns=10000000) for j in protocol['jobs']]
        self.assertEqual(summarize(protocol,rows)['status'],'PASS')
        self.assertFalse(summarize(protocol,rows)['formal_sampling'])
        for changed in (rows[:-1],rows[:-1]+[rows[0]],copy.deepcopy(rows)):
            if changed==rows: changed[0]['rejected']=1
            with self.assertRaises(ValueError): summarize(protocol,changed)

    def test_conflict_fraction_is_pairwise_and_deduplicated(self):
        plans=[dict(business=[['A','Read'],['A','Read']],gas=[],binding=[],allocator=[]),
               dict(business=[['A','Read']],gas=[],binding=[],allocator=[]),
               dict(business=[['A','Write'],['A','Write']],gas=[],binding=[],allocator=[])]
        result=conflicts(plans)
        self.assertEqual(result['pairs'],3)
        self.assertEqual(result['counts']['any'],2)
        self.assertEqual(result['rates']['business'],2/3)

    def test_pool_budget_covers_coordinator_and_all_children(self):
        row=dict(parent_pid=10,sampler_affinity=[8],rss_scope='shared counted twice',samples=[dict(
            started_ns=0,finished_ns=10,pool_rss_kib=90,pool_pss_kib=60,processes=[
                dict(pid=10,start_ticks=1,affinity=[0,2],rss_kib=60,pss_kib=40),
                dict(pid=11,start_ticks=2,affinity=[0],rss_kib=30,pss_kib=20)])])
        self.assertEqual(verify(row,10,[11],[0,2])['peak_sampled_pool_rss_kib'],90)
        with self.assertRaises(ValueError):verify(row,10,[12],[0,2])
        wrong=copy.deepcopy(row);wrong['samples'][0]['processes'][0]['affinity']=[0,2,8]
        with self.assertRaises(ValueError):verify(wrong,10,[11],[0,2])
        wrong=copy.deepcopy(row)
        wrong['samples'][0]['processes'][0]['task_affinities']=[dict(tid=12,affinity=[0,2,8])]
        with self.assertRaises(ValueError):verify(wrong,10,[11],[0,2])
        self.assertEqual(cpu_list('0-2,5'),[0,1,2,5])

    def test_memory_totals_are_recomputed_and_partial_pss_is_not_qualified(self):
        sample=dict(started_ns=0,finished_ns=10,pool_rss_kib=90,pool_pss_kib=60,processes=[
            dict(pid=10,start_ticks=1,affinity=[0],rss_kib=60,pss_kib=40),
            dict(pid=11,start_ticks=2,affinity=[0],rss_kib=30,pss_kib=20)])
        record=dict(parent_pid=10,sampler_affinity=[8],rss_scope='whole pool',samples=[sample])
        for field in ('pool_rss_kib','pool_pss_kib'):
            bad=copy.deepcopy(record);bad['samples'][0][field]+=1
            with self.assertRaises(ValueError):verify(bad,10,[11],[0])
        partial=copy.deepcopy(sample);partial.update(started_ns=20,finished_ns=30,pool_pss_kib=None)
        partial['processes'][1]['pss_kib']=None
        record['samples'].append(partial)
        result=verify(record,10,[11],[0])
        self.assertIsNone(result['peak_sampled_pool_pss_kib'])
        self.assertEqual(result['peak_sampled_pool_rss_kib'],90)
        self.assertEqual(result['partial_observed_peaks_kib']['pss_kib'],60)
        self.assertEqual(result['incomplete_memory_fields'],['pss_kib'])


if __name__=='__main__':unittest.main()
