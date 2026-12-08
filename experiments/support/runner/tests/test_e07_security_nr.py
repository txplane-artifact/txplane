import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_security import NR_POSITIONS,VARIANTS
from e07_security_nr import opcode,make_request
class NoReentryFourPositionTests(unittest.TestCase):
    def test_legacy_matrix_unchanged(self):
        self.assertEqual(VARIANTS,('kernel-bound','kernel-unbound','host-reference','contract-static'))
        self.assertEqual(NR_POSITIONS,('kernel-builtin','kernel-module','host-reference','contract-static'))
    def test_adjustable_ranges(self):
        for n in range(1,13):self.assertEqual(opcode(n,2),1000+n)
        for n in range(4,13):self.assertEqual(opcode(n,5),2000+n)
        for n,c in ((0,2),(13,2),(1,5),(8,3)):
            with self.assertRaises(ValueError):opcode(n,c)
    def test_artifacts_and_semantic_steps(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in ('kernel.elf','kernel-symbols.txt','builtin.elf','builtin-symbols.txt','host.elf','host-symbols.txt','static.elf','static-symbols.txt','kernel-bound.bpa','host-reference.bpa','contract-static.bpa','no_reentry.txar'):(root/name).write_bytes(name.encode())
            (root/'workspace-plain').mkdir();(root/'workspace-plain/guest.rs').write_text('fixture')
            for location in NR_POSITIONS:
                req=make_request(root,location,8,5)
                self.assertEqual(Path(req['artifacts']['kernel']['path']).name,{'kernel-builtin':'builtin.elf','kernel-module':'kernel.elf','host-reference':'host.elf','contract-static':'static.elf'}[location])
                steps=req['vectors'][0]['recipe']['steps']
                self.assertEqual([int.from_bytes(bytes.fromhex(s['payload_hex']),'little') for s in steps],[2008,2008,100,2008])
                self.assertEqual([s['role'] for s in steps],['cold','sample','negative','recovery'])
                self.assertEqual(len(req['artifacts']['security_modules']),0 if location=='contract-static' else 1)
if __name__=='__main__':unittest.main()
