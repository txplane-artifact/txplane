import copy
import unittest
from e08_group_contract import plan,matched
from e08_g6_trace import snapshot


class RepresentativeAdmission(unittest.TestCase):
    def rows(self):
        return [dict(job=j,status='PASS',inputs=dict(argument=j['parameters']),
            canonical=[dict(receipt=dict(gas=7,fee=7))],business=[dict(result='checked')],
            metering=[dict(gas=7)]) for j in plan()['jobs']]

    def test_missing_duplicate_and_changed_backend_input_rejected(self):
        rows=self.rows();matched(rows)
        for mutated in (rows[:-1],rows+[rows[0]]):
            with self.assertRaises(ValueError):matched(mutated)
        changed=copy.deepcopy(rows);changed[0]['inputs']['nonce']=99
        with self.assertRaisesRegex(ValueError,'different business inputs'):matched(changed)

    def test_gas_fee_difference_is_not_a_permitted_backend_observation(self):
        rows=self.rows();rows[0]['canonical'][0]['receipt']['fee']=8
        with self.assertRaisesRegex(ValueError,'receipt/Gas/fee'):matched(rows)

    def test_probe_change_to_business_is_rejected(self):
        rows=self.rows()
        # Change the same probe on both backends, so backend equality alone
        # would pass. The independently grouped probe comparison must fail.
        for row in rows:
            if row['job']['scenario']==0 and row['job']['probe']=='count':row['business']=[dict(result='corrupt')]
        with self.assertRaisesRegex(ValueError,'probes changed business'):matched(rows)

    def test_g6_trace_cannot_be_a_count_label_or_truncated_history(self):
        value=dict(probe='trace',counts=dict(lookups=1,hits=0,cold_constructions=1,
            publication_candidates=1,materialized_pending_templates=1),
            trace=dict(schema='txplane.g6-cache-events.v1',capacity=65536,overflow=False,
                clock='Factory-relative std::time::Instant nanoseconds',
                events=[['lookup',1,1,0],['construct',2,1,0],['publish',3,1,1]]))
        self.assertEqual(len(snapshot(value)),3)
        for change in ('overflow','missing-event','backward-clock','wrong-counter'):
            bad=copy.deepcopy(value)
            if change=='overflow':bad['trace']['overflow']=True
            if change=='missing-event':bad['trace']['events'].pop()
            if change=='backward-clock':bad['trace']['events'][1][1]=0
            if change=='wrong-counter':bad['counts']['hits']=1
            with self.assertRaises(ValueError):snapshot(bad)


if __name__=='__main__':unittest.main()
