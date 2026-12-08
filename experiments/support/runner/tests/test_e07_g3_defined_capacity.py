import copy
import struct
import unittest

from e07_g3_capacity import policy
from e07_g3_defined_capacity import POLICY, normalize_fault, verify_history
from e07_g3_mixed import resource_preflight, data_objects, root_payload, compute
from e07_g3_sampling import selected_scenarios, timing_scenarios, capacity_rows
from e07_g3_r04_admission import capacity_points, diagnostic_points


class DefinedCapacity(unittest.TestCase):
    def test_capacity_recovery_requires_recorded_history_without_restore(self):
        rows = [dict(capabilities=dict(history_restore_between_steps=False)),
                dict(initialization=dict(setup='history'), executions=[
                    dict(role='capacity-rejection'), dict(role='recovery')])]
        verify_history(rows)
        for change in ('outer-setup-only', 'fresh', 'restored', 'missing-capability', 'reversed'):
            bad = copy.deepcopy(rows)
            if change == 'outer-setup-only':
                bad[1]['setup'] = bad[1].pop('initialization')['setup']
            elif change == 'fresh':
                bad[1]['initialization']['setup'] = 'fresh'
            elif change == 'restored':
                bad[0]['capabilities']['history_restore_between_steps'] = True
            elif change == 'missing-capability':
                bad[0]['capabilities'].clear()
            else:
                bad[1]['executions'].reverse()
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_history(bad)

    def test_endpoints_remain_registered_without_success_tps(self):
        config=dict(protocol_version=4,mode='four-positions',capacity_policy=POLICY)
        self.assertEqual(len(selected_scenarios(config)),45)
        self.assertEqual(len(timing_scenarios(config)),43)
        excluded=capacity_rows(config)
        self.assertEqual([r['scenario']['n'] for r in excluded],[48,64])
        self.assertTrue(all(r['successful_tps'] is None and len(r['placements'])==4 for r in excluded))
        self.assertEqual(len(capacity_points(POLICY)),5)
        self.assertEqual(len(diagnostic_points(POLICY)),6)
        self.assertEqual(diagnostic_points(POLICY)[-1],(1024,1,64))
        self.assertEqual(len(selected_scenarios(dict(protocol_version=4))),43)

    def test_budget_boundary_is_frames_not_a_larger_private_budget(self):
        abi={'protocol.execution.max_frame_history_rows':65,'protocol.objects.grant_history_rows':256,
             'protocol.execution.max_active_slots':31,'protocol.objects.max_distinct_objects_per_tx':64,
             'protocol.objects.max_write_epochs':256}
        options=dict(configuration=dict(projections=dict(abi=abi)))
        self.assertEqual(resource_preflight(options,1024,1,32)['status'],'PASS')
        for n in (33,48,64):
            result=resource_preflight(options,1024,1,n)
            self.assertEqual(result['status'],'CAPACITY_BOUNDARY')
            self.assertFalse(result['checks']['protocol.execution.max_frame_history_rows']['fits'])
        for key,value in (('frame_budget',129),('scenarios',['MIX-1024-1-64']),('actual_calls_per_protected_step',1)):
            bad=copy.deepcopy(POLICY);bad[key]=value
            with self.assertRaises(ValueError):policy(dict(protocol_version=4,capacity_policy=bad))
        with self.assertRaises(ValueError):policy(dict(protocol_version=3,capacity_policy=POLICY))

    def test_full_endpoint_payload_has_independent_rule_tokens(self):
        data=data_objects(1024,0)
        base=sum(word for body in data for word, in struct.iter_unpack('<I',body))&0xffffffff
        words=struct.unpack('<68I',bytes.fromhex(root_payload(data,1,64,0)))
        self.assertEqual(words[:3],(1024,1,64))
        self.assertEqual(list(words[4:]),[compute(base^((words[3]+i)&0xffffffff),1) for i in range(64)])

    def test_fault_normalization_preserves_reason_and_rejects_other_failures(self):
        event='KernelFault a0=0x00000021, a1=0xFC123456, event=resource_frames stage=GK (at PC=0xFC002CC4)'
        normalized=normalize_fault(event)
        self.assertEqual(normalized,normalize_fault(event.replace('FC123456','FC999999').replace('FC002CC4','FC888888')))
        self.assertIn('a0=0x00000021',normalized);self.assertIn('event=resource_frames ',normalized)
        with self.assertRaises(ValueError):normalize_fault(event.replace('00000021','00000023'))
        with self.assertRaises(ValueError):normalize_fault(event.replace('resource_frames','resource_slots'))
