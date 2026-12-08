"""P4 reset/storage negatives from reduced actual N8 (N=8, D=2) evidence."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
import struct
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g5_p4 import backing_check,reset_check,cell_names,check_terminal_frames
from e07_g5_scenarios import scene,validate_view_scene
from e07_g5_historical import frames
from sensitive_evidence import decode


class G5P4Tests(unittest.TestCase):
    def setUp(self):
        self.f=json.loads((Path(__file__).parent/'fixtures/e07_g5_p4_N8-N8-D2.json').read_text())

    def check(self):
        return backing_check(self.f['sequence'],self.f['row'],self.f['symbols'],'retain')

    def storage(self):
        return self.f['row']['receipt']['workload_observation']['authority_diagnostics']['frame_storage']

    def test_actual_retained_business_pages_and_reset(self):
        self.assertEqual(self.check()['history_backings'],7)
        reset_check(self.f['reset_sequence'],'retain')

    def test_old_history_cannot_be_silently_dropped(self):
        self.storage()['history'].pop()
        with self.assertRaisesRegex(ValueError,'activation missing|watermark differs'):self.check()

    def test_aliasing_two_backings_fails_even_with_equal_values(self):
        store=self.storage();a=next(b for b in store['current']if b['pages']);b=store['history'][0]
        b['pages'][0]['page']=a['pages'][0]['page']
        with self.assertRaisesRegex(ValueError,'ownership overlaps'):self.check()

    def test_old_page_content_must_survive_until_termination(self):
        next(p for p in self.storage()['history'][0]['pages'] if 0xa5000000<=p['word']<0xa5000010)['word']^=1
        with self.assertRaisesRegex(ValueError,'business bytes lost'):self.check()

    def test_retired_watermark_cannot_accumulate_past_actual_resident_pages(self):
        self.storage()['retired_resident_bytes']+=4096
        with self.assertRaisesRegex(ValueError,'watermark differs'):self.check()

    def test_no_leases_or_history_may_survive_reclaim(self):
        for counter in ('g5_store_active_lease','lifetime_history'):
            with self.subTest(counter=counter):
                f=deepcopy(self.f['reset_sequence'])
                counts=f['e06_reset_observation']['transactions'][0]['counts']
                next(c for c in counts if c['name']==counter)['value']=1
                with self.assertRaisesRegex(ValueError,'leaked'):reset_check(f,'retain')

    def test_missing_counters_or_transaction_snapshots_are_not_zero(self):
        for kind in ('counter','transaction'):
            with self.subTest(kind=kind):
                f=deepcopy(self.f['reset_sequence']);rows=f['e06_reset_observation']['transactions']
                if kind=='counter':rows[0]['counts']=[c for c in rows[0]['counts']if c['name']!='g5_store_active_lease']
                else:rows.pop()
                with self.assertRaises(ValueError):reset_check(f,'retain')

    def test_full_matrix_is_exactly_two_sides_and_five_actual_scenes(self):
        names=cell_names('quick');self.assertEqual(len(names),10)
        for arg in (1,8,64,3,4):
            identity=scene(arg.to_bytes(4,'little').hex())
            self.assertEqual(sum(identity['slug']+'-'in n for n in names),2)
        self.assertEqual(len(cell_names('terminals')),8)
        with self.assertRaises(ValueError):cell_names('partial')

    def test_real_user_fault_keeps_only_root_active_after_all_calls(self):
        history=frames(self.f['user_trap_observation'],physical_trap=True)
        check_terminal_frames(history,'UserTrap')
        for expected in ('Committed','UserPanic77','Deny77'):
            with self.subTest(expected=expected),self.assertRaises(ValueError):check_terminal_frames(history,expected)

    def test_incomplete_child_cannot_hide_behind_physical_stop(self):
        history=frames(self.f['user_trap_observation'],physical_trap=True)
        history[1]=(*history[1][:3],0)
        with self.assertRaises(ValueError):check_terminal_frames(history,'UserTrap')

    def test_real_oog_view_graph_confirms_n3_d2_without_fabricating_frame_rows(self):
        identity,parents=validate_view_scene({'payload_hex':'03000000'},{'cross_domain_calls':3},self.f['oog_view_evidence'])
        self.assertEqual(identity['name'],'Depth2 (N=3, D=2)')
        self.assertEqual(parents,[0xffffffff,0,0,0])

    def test_missing_ancestor_return_changes_actual_graph_and_fails(self):
        user=deepcopy(self.f['oog_view_evidence']);rows=decode(user);rows.pop(2)
        user['row_count']=len(rows);user['memory_zlib_hex']=zlib.compress(b''.join(struct.pack('<7I',*r)for r in rows)).hex()
        with self.assertRaises(ValueError):validate_view_scene({'payload_hex':'03000000'},{'cross_domain_calls':3},user)

    def test_same_oog_view_trace_cannot_be_relabeled_depth4_or_n64(self):
        for arg in (4,64):
            with self.subTest(arg=arg),self.assertRaises(ValueError):
                validate_view_scene({'payload_hex':arg.to_bytes(4,'little').hex()},{'cross_domain_calls':3},self.f['oog_view_evidence'])


if __name__=='__main__':unittest.main()
