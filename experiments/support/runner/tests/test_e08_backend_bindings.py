import unittest
from e07_g7_contract import features,compiled,verify_build_selection
from e07_g7_oracle import request_schema,BOUND_REQUEST

class BackendBinding(unittest.TestCase):
    def test_host_only_graph_cannot_relabel_software_or_dual(self):
        fs=features('F','trace',backend='host-mmu')
        self.assertIn('host-mmu-only',fs);self.assertNotIn('software-mmu-only',fs)
        common=set(fs)|{'host-mmu','e07-reference-paths','e07-cleanup-dirty-pages','e07-execution'}
        graph={'txplane_chain':sorted(common|{'riscv32-vm'}),'riscv32_vm':sorted(common|{'e07-execution-boundaries'})}
        verify_build_selection(graph,'F','trace',backend='host-mmu',split_boundaries=True)
        with self.assertRaises(ValueError):verify_build_selection(graph,'F','trace',backend='software-mmu',split_boundaries=True)
        graph['riscv32_vm'].append('software-mmu')
        with self.assertRaises(ValueError):verify_build_selection(graph,'F','trace',backend='host-mmu',split_boundaries=True)
    def test_only_known_backend_is_admitted(self):
        with self.assertRaises(ValueError):features('T','off',backend='automatic')
        self.assertEqual(compiled('H','count',backend='host-mmu')['memory_backend'],'host-mmu')
    def test_registered_v6_inputs_remain_registered_after_v7(self):
        for version in (6,7):self.assertEqual(request_schema({'schema':f'txplane.e07.g7.build.v{version}'}),BOUND_REQUEST)
        self.assertTrue(request_schema({'schema':'txplane.e07.g7.build.v5'}).endswith('.v1'))
