"""Counter evidence and report regressions; fixtures are not execution evidence."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from probe_counts import verify_counts
from test_case_reports import fixture
import case_reports


def counts(transaction=2, executed=True):
    rows=[dict(name='chain.transaction',count=1)]
    if executed: rows.append(dict(name='chain.vm_execute',count=1))
    return dict(schema='txplane.named-counts.v1',transactions=[dict(transaction_id=transaction,
        error=None,spans=[],failure_boundary=None,service_start_ns=0,service_end_ns=10,counts=rows)])


class ProbeTests(unittest.TestCase):
    def test_counts_require_identity_real_sites_and_no_trace(self):
        self.assertEqual(verify_counts(counts(),2,executed=True)['chain.vm_execute'],1)
        self.assertNotIn('chain.vm_execute',verify_counts(counts(executed=False),2,executed=False))
        for mutate in (
            lambda r:r.update(transaction_id=3),lambda r:r.update(error='overflow'),
            lambda r:r.update(spans=[{}]),lambda r:r.update(failure_boundary={}),
            lambda r:r.update(counts=[]),lambda r:r['counts'].append(r['counts'][0]),
            lambda r:r['counts'][0].update(count=True),lambda r:r['counts'][0].update(count=-1),
            lambda r:r['counts'][1].update(count=2),lambda r:r.update(service_end_ns=-1)):
            value=counts();mutate(value['transactions'][0])
            with self.assertRaises(ValueError):verify_counts(value,2,executed=True)
        with self.assertRaises(ValueError):verify_counts(counts(),2,executed=False)

    def application(self):
        raw,spec=fixture()
        value=copy.deepcopy(raw['variants'][0]);value.update(probe='count-only',controller_attached=False)
        for row in value['transactions']:row['probe_counts']=counts(row['receipt']['transaction'])
        raw['variants'].insert(1,value);spec['probe_modes']=['off','count-only','trace']
        return raw,spec

    def test_three_modes_have_consistent_rows_and_off_only_tps(self):
        raw,spec=self.application()
        rows=case_reports.application_consistency(raw,spec,'fixture')
        self.assertTrue(all(r['named_site_counts']['chain.vm_execute']==1 for r in rows))
        operations,windows,probes=case_reports.application(raw,spec,'fixture')
        self.assertEqual(len(operations),3*len(spec['steps']))
        self.assertEqual([r['probe'] for r in windows if r['success_tps'] is not None],['off'])
        self.assertTrue(all(p['count_over_off']==1 for p in probes))

    def test_count_semantic_and_observer_drift_and_downgrade_rejected(self):
        raw,spec=self.application()
        for mutate in (lambda r:r['variants'].pop(1),
            lambda r:r['variants'][1].update(controller_attached=True),
            lambda r:r['variants'][1]['transactions'][0]['receipt'].update(gas=8),
            lambda r:r['variants'][1]['transactions'][0].update(probe_counts=None),
            lambda r:r['variants'][1]['transactions'][0].update(observation={}),
            lambda r:r['variants'][1]['transactions'][0].update(transaction_bytes=[255])):
            value=copy.deepcopy(raw);mutate(value)
            with self.assertRaises(ValueError):case_reports.application_consistency(value,spec,'fixture')

    def test_legacy_two_modes_do_not_gain_count_coverage(self):
        raw,spec=fixture()
        self.assertTrue(all('named_site_counts' not in r for r in case_reports.application_consistency(raw,spec,'fixture')))


if __name__=='__main__': unittest.main()
