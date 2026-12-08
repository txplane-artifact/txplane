"""The frozen JSON plan must survive round trips and reject semantic mutations."""
from copy import deepcopy
from dataclasses import asdict
import json,unittest
import branch_g3
from e07_g3_matrix import Scenario

class RealProtocolTests(unittest.TestCase):
    def setUp(self):
        self.scenarios=[Scenario('NR-2-1','NoReentry',contracts=2,n=1),
                        Scenario('GS-16x8','GrantShapeGuard',k=16,n=8)]
        self.plan=json.loads(json.dumps(dict(real_scenarios=[asdict(s) for s in self.scenarios],
            real_blocks=1,real_roles=branch_g3.sampling.roles())))

    def test_frozen_json_round_trip(self):
        branch_g3.validate_real_protocol(self.plan,self.scenarios)

    def test_changed_semantics_and_axes_are_rejected(self):
        for field,value in [('id','other'),('rule','other'),('contracts',3),('n',9),
                            ('k',2),('r',4),('s',1024),('axes',['S'])]:
            with self.subTest(field=field):
                changed=deepcopy(self.plan);changed['real_scenarios'][0][field]=value
                with self.assertRaises(ValueError):branch_g3.validate_real_protocol(changed,self.scenarios)

    def test_missing_or_reordered_catalog_is_rejected(self):
        for rows in [self.plan['real_scenarios'][:1],list(reversed(self.plan['real_scenarios']))]:
            changed=deepcopy(self.plan);changed['real_scenarios']=rows
            with self.assertRaises(ValueError):branch_g3.validate_real_protocol(changed,self.scenarios)

    def test_block_count_and_exact_role_schedule_are_preserved(self):
        for field,value in [('real_blocks',2),('real_roles',['steady']*103),
                            ('real_roles',self.plan['real_roles'][:-1])]:
            changed=deepcopy(self.plan);changed[field]=value
            with self.assertRaises(ValueError):branch_g3.validate_real_protocol(changed,self.scenarios)

if __name__=='__main__':unittest.main()
