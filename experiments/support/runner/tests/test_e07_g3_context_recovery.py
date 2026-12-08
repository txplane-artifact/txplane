"""Context recovery binds declared types and computes state independently."""
from copy import deepcopy
import unittest

from domain_oracle import member_artifacts
from e07_g3_context_faults import verify_gs_recovery


def fixture(registered=True):
    types=(0x80000000,0x80000001) if registered else (61447,61448)
    def object_value(object_id, value, object_type, version=1):
        return dict(id=object_id,value=dict(bytes=list(value.to_bytes(4,'little')),
            type=object_type,version=version,owner='account:42'))
    before=[object_value(101,10,types[0]),object_value(102,11,types[0]),
            object_value(201,1,types[1]),object_value(202,2,types[1])]
    # Independently stated one-step outputs: 10+1, 11+2; checksum 11+1+13+2.
    after=[object_value(101,11,types[0],2),object_value(102,13,types[0],2),
           object_value(201,1,types[1]),object_value(202,2,types[1])]
    execution=dict(before=dict(objects=before),after=dict(objects=after),
        receipt=dict(status='Committed',changed=[101,102],
                     trace=['txplane-suite4-result-v1;returned=1b000000']))
    digest='ab'*32
    ids=member_artifacts(digest,('e07_a','e07_b1'))
    deployment=dict(bpa_sha256=digest,modules=[
        dict(name='e07_a',artifact_id=ids['e07_a'],declared_domain_id=100,
             type_bindings=[],create_set=[]),
        dict(name='e07_b1',artifact_id=ids['e07_b1'],declared_domain_id=101,
             type_bindings=[[61447,types[0]],[61448,types[1]]],create_set=list(types))])
    vector=dict(family='e07-g03-grant-shape-defined-writer' if registered else 'e07-g03-grant-shape')
    return execution,deployment,vector


class ContextRecoveryTests(unittest.TestCase):
    def test_registered_current_and_historical_protocols(self):
        for registered in (True,False):
            with self.subTest(registered=registered):
                verify_gs_recovery(*fixture(registered))

    def test_consistent_but_undeclared_object_type_is_rejected(self):
        execution,deployment,vector=fixture()
        for phase in ('before','after'):
            execution[phase]['objects'][0]['value']['type']=61447
        with self.assertRaises(AssertionError):
            verify_gs_recovery(execution,deployment,vector)

    def test_declared_binding_and_family_are_verified(self):
        execution,deployment,vector=fixture()
        bad=deepcopy(deployment);bad['modules'][1]['type_bindings'][0][1]+=3
        with self.assertRaises(ValueError):verify_gs_recovery(execution,bad,vector)
        with self.assertRaises(ValueError):verify_gs_recovery(execution,deployment,dict(family='unknown'))

    def test_recovery_state_is_not_accepted_from_executor_output(self):
        execution,deployment,vector=fixture()
        execution['after']['objects'][0]['value']['bytes'][0]+=1
        with self.assertRaisesRegex(ValueError,'business differs'):
            verify_gs_recovery(execution,deployment,vector)

    def test_recovery_return_and_effects_must_both_match(self):
        for field,value in [('changed',[101]),('trace',['txplane-suite4-result-v1;returned=1c000000'])]:
            execution,deployment,vector=fixture();execution['receipt'][field]=value
            with self.assertRaisesRegex(ValueError,'effects differ'):
                verify_gs_recovery(execution,deployment,vector)


if __name__=='__main__':unittest.main()
