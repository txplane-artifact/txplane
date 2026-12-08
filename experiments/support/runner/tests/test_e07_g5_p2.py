"""Mutate a reduced real RV32 Depth4 trace; results alone cannot prove resume."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g5_p2 import verify_guards
from sensitive_evidence import decode


class G5P2AncestorOracleTests(unittest.TestCase):
    def setUp(self):
        self.f=json.loads((Path(__file__).parent/'fixtures/e07_g5_p2_depth4.json').read_text())

    def check(self,fixture):
        return verify_guards(fixture['sequence'],fixture['row'],4,fixture['guard_ranges'])

    def mutated(self,kind):
        f=deepcopy(self.f)
        observation=f['row']['receipt']['workload_observation']
        user=observation['user_execution']
        rows=list(decode(user))
        root=min(user['views'],key=lambda v:v['epoch'])
        data=root['members'][0]['image_base']+f['guard_ranges']['root_a']['data']['rva']
        index=next(i for i,r in enumerate(rows) if r[0]==root['id'] and r[2]==data and not r[4] and r[5]==0xdb710040)
        if kind=='read-before-child':
            row=rows.pop(index)
            before=next(i for i,r in enumerate(rows) if r[0]!=root['id'])
            rows.insert(before,row)
        elif kind=='missing-read':
            rows.pop(index)
        else:
            row=list(rows[index])
            row[5 if kind=='wrong-value' else 6]^=4096
            rows[index]=tuple(row)
        user['row_count']=len(rows)
        user['memory_zlib_hex']=zlib.compress(b''.join(struct.pack('<7I',*r) for r in rows)).hex()
        return f

    def test_actual_depth4_resumes_three_ancestors_and_checks_four_frames(self):
        result=self.check(self.f)
        self.assertEqual((result['resumed_ancestors'],result['guard_words'],len(result['views'])),(3,96,4))

    def test_parent_read_must_follow_descendant_execution(self):
        with self.assertRaisesRegex(ValueError,'before descendant returned'):
            self.check(self.mutated('read-before-child'))

    def test_missing_or_corrupt_canary_reads_fail(self):
        for kind in ('missing-read','wrong-value'):
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'baseline or restore mismatch'):
                self.check(self.mutated(kind))

    def test_equal_value_through_different_physical_page_fails(self):
        with self.assertRaisesRegex(ValueError,'physical backing changed'):
            self.check(self.mutated('wrong-physical'))

    def test_missing_ancestor_view_cannot_be_replaced_by_checksum(self):
        fixture=deepcopy(self.f)
        fixture['row']['receipt']['workload_observation']['user_execution']['views'].pop(1)
        with self.assertRaisesRegex(ValueError,'guard/frame observations missing|malformed retired access'):
            self.check(fixture)


if __name__=='__main__':unittest.main()
