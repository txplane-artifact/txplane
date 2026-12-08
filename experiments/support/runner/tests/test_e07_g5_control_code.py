"""Static control admission rejects dead arithmetic and unbound ABI entries."""
from copy import deepcopy
import os
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g5_control_code import audit, call_path, edges
from t6_scan import manifest_from_abi


class ControlCodeTests(unittest.TestCase):
    def test_auipc_jalr_resolves_instruction_words_not_symbol_comments(self):
        words={0x100:0x00000097,0x104:0x100080e7,0x200:0x00008067}
        self.assertEqual(call_path(words,0x100,0x200),[dict(pc=0x104,target=0x200)])
        words[0x104]=0x00008067
        with self.assertRaisesRegex(ValueError,'not reachable'):call_path(words,0x100,0x200)

    def test_signed_targets_and_returns(self):
        self.assertEqual(edges({0x340:0x00000097,0x344:0x0d8080e7},0x344),[(0x418,'call')])
        self.assertEqual(edges({0x410:0x00000097,0x414:0xf0c080e7},0x414),[(0x31c,'call')])
        self.assertEqual(edges({0x434:0xfe0518e3},0x434),[(0x438,'next'),(0x424,'branch')])

    def test_noreturn_loop_does_not_create_a_fallthrough_call(self):
        words={0x100:0x00000097,0x104:0x100080e7,0x108:0x00000097,
               0x10c:0x1f8080e7,0x200:0x0000006f,0x300:0x00008067}
        with self.assertRaisesRegex(ValueError,'not reachable'):call_path(words,0x100,0x300)
        words[0x200]=0x00008067
        self.assertEqual(call_path(words,0x100,0x300)[-1],dict(pc=0x10c,target=0x300))

    def test_unresolved_indirect_edge_cannot_claim_known_arithmetic(self):
        with self.assertRaisesRegex(ValueError,'not reachable'):
            call_path({0x100:0x000500e7,0x200:0x00008067},0x100,0x200)

    def test_actual_current_elf_uses_bound_dispatcher_and_rejects_loop_removal(self):
        directory=os.environ.get('TXPLANE_TEST_R06_G5_CONTROLS')
        if not directory:self.skipTest('supply current retained G5 control ELF and ABI')
        directory=Path(directory);elf=(directory/'root_a.so').read_bytes()
        metadata=manifest_from_abi(directory/'work/modules/root_a/out/package.abi')
        result=audit(elf,metadata)
        self.assertEqual(result['entry']['rva_symbol'],'__txplane_domain_entry')
        self.assertEqual(result['expected'],55)
        bad=deepcopy(metadata);next(e for e in bad['entries'] if e['name']=='fib10')['entry_id']=0
        with self.assertRaisesRegex(ValueError,'ABI changed'):audit(elf,bad)
        # Remove the actual backward branch, not the verifier's saved verdict.
        data=bytearray(elf);offset=struct.unpack_from('<I',elf,28)[0]
        stride,count=struct.unpack_from('<HH',elf,42)
        for pc in result['backward_branches']:
            for i in range(count):
                p=struct.unpack_from('<8I',elf,offset+i*stride)
                if p[0]==1 and p[6]&1 and p[2]<=pc<p[2]+p[4]:
                    struct.pack_into('<I',data,p[1]+pc-p[2],0x00000013)
        with self.assertRaisesRegex(ValueError,'loop/add/decrement'):audit(bytes(data),metadata)


if __name__=='__main__':unittest.main()
