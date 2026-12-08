"""Independent H0/dual-backend fixture authority checks; no native execution."""
import importlib.util
from pathlib import Path
import sys
import unittest

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))


class DefinedWriterTests(unittest.TestCase):
    def test_only_root_defines_and_writes_the_shared_object_type(self):
        for workload, root, worker in [('w-transaction-v2', 'exp_root', 'exp_worker'),
                                      ('w-smoke-v1', 'e01_root', 'e01_worker')]:
            base = ROOT / 'experiments/workloads' / workload / 'modules'
            def manifest(member):
                return tomllib.loads((base / member / 'Cargo.toml').read_text())['package']['metadata']['txplane']['contract_manifest']
            parent, child = manifest(root), manifest(worker)
            self.assertEqual(parent['creatable_object_types'], [61447])
            self.assertFalse(child.get('creatable_object_types'))
            self.assertEqual(child['object_type_imports'], [dict(local_type_id=61447,
                defining_contract='self::' + root, defining_type_id=61447)])
            self.assertEqual(parent['entries'][0]['object_slots'][0]['policy_id'], 2)
            self.assertEqual(child['entries'][0]['object_slots'][0]['policy_id'], 1)
            self.assertEqual(parent['call_imports'][0]['object_slots'], child['entries'][0]['object_slots'])
            self.assertNotEqual(parent['domain_id'], child['domain_id'])

    def test_h0_oracle_rejects_wrong_definition_before_using_execution(self):
        spec = importlib.util.spec_from_file_location('h0_defined_writer_oracle', ROOT / 'experiments/e01-functional/oracle.py')
        oracle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(oracle)
        correct = dict(defining_contract=100, local_type_id=61447, deployed_type_id=0x80000000)
        for field, value in [('defining_contract', 101), ('local_type_id', 61448), ('deployed_type_id', 61447)]:
            row = dict(variant={}, execution={}, deployment=dict(input_type_binding=correct | {field: value}))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'defined by the root'):
                oracle.verify_row(row)


if __name__ == '__main__':
    unittest.main()
