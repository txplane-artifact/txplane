"""Master65 authority checks reject relabelled historical or oversized evidence."""
from copy import deepcopy
import struct
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g5_master65 import check_wire, IDENTITIES
from e07_g5_scenarios import validate_scene
from domain_oracle import frames
from e07_g5_historical import frames as historical_frames


def snapshot(capacity=65,version=1,count=65):
    rows=[(0xffffffff,0,0,1)]+[(0,1,0,1)]*(count-1)
    data=struct.pack('<6I',0x484d5246,version,count,count,0,0)
    data+=b''.join(struct.pack('<4I',*r) for r in rows+[(0xffffffff,0,0,0)]*(capacity-count))
    data+=struct.pack('<11I',*([0xffffffff]*11))
    return {'frame_history_hex':data.hex()}


class Master65AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.budget=dict(frame_history_capacity=65,frame_history_version=1,grant_snapshot_version=1,dirty_set_snapshot_version=2)

    def test_real_n64_requires_full_capacity_and_actual_parent_graph(self):
        history=check_wire(snapshot(),self.budget)
        ident=validate_scene({'payload_hex':'40000000'},{'cross_domain_calls':64},history)
        self.assertEqual((ident['name'],len(history)),('N64 (N=64, D=2)',65))
        for payload in ('08000000','04000000'):
            with self.subTest(payload=payload),self.assertRaises(ValueError):
                validate_scene({'payload_hex':payload},{'cross_domain_calls':64},history)

    def test_current_reader_rejects_old_wire_but_historical_replay_is_explicit(self):
        old=snapshot(capacity=80,version=2,count=2)
        with self.assertRaises(ValueError):frames(old)
        with self.assertRaisesRegex(ValueError,'master65 frame history wire'):check_wire(old,self.budget)
        self.assertEqual(len(historical_frames(old)),2)

    def test_capacity_cannot_be_silently_extended_or_header_relabelled(self):
        for cap,ver,count in ((66,1,66),(65,2,65),(16,1,2)):
            with self.subTest(capacity=cap,version=ver),self.assertRaises(ValueError):
                check_wire(snapshot(capacity=cap,version=ver,count=count),self.budget)

    def test_old_or_partial_budget_cannot_qualify_current_wire(self):
        for key,value in [('frame_history_capacity',80),('frame_history_version',2),('grant_snapshot_version',2),('dirty_set_snapshot_version',3)]:
            b=deepcopy(self.budget);b[key]=value
            with self.subTest(field=key),self.assertRaisesRegex(ValueError,'master65 ABI'):check_wire(snapshot(),b)

    def test_five_scenes_are_generated_from_actual_full_payloads(self):
        self.assertEqual([(x['argument'],x['N'],x['D']) for x in IDENTITIES],[(1,1,2),(8,8,2),(64,64,2),(3,3,2),(4,3,4)])

    def test_unpublished_rows_and_stale_slot_bindings_do_not_pass(self):
        for offset,value in ((24+2*16,0),(24+65*16+4,0)):
            raw=bytearray.fromhex(snapshot(count=2)['frame_history_hex']);struct.pack_into('<I',raw,offset,value)
            with self.subTest(offset=offset),self.assertRaises(ValueError):check_wire({'frame_history_hex':raw.hex()},self.budget)


if __name__=='__main__':unittest.main()
