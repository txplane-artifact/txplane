"""Resource probes reach the production boundary without prerequisite guards."""
import importlib.util
from pathlib import Path
import re
import tempfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
import unittest
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_oracle import E04_OBJECT_EXECUTION_CAPACITY

ROOT=Path(__file__).resolve().parents[4]
SPEC=importlib.util.spec_from_file_location('resource_guests',ROOT/'contract-examples/txplane_control_security/generate.py')
guests=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guests)


class ResourceProbeTests(unittest.TestCase):
    def test_guest_capacity_boundary_matches_independent_driver_type_declaration(self):
        guest=(ROOT/'contract-examples/txplane_control_security/business.rs').read_text()
        driver=(ROOT/'experiments/support/transaction-driver/src/control.rs').read_text()
        guest_capacity=int(re.search(r'const E04_OBJECT_EXECUTION_CAPACITY: u32 = (\d+);',guest)[1])
        declaration=re.search(r'fn object_type_max_length\(type_id: u32\) -> u32 \{(.*?)\n\}',driver,re.S)
        self.assertIsNotNone(declaration)
        self.assertIn('type_id == 61450',declaration[1])
        # E04 type 61447 uses the ordinary capacity, including a one-page
        # logical value. A fixture change must update the independent probe.
        ordinary=re.search(r'else\s*\{\s*(\d+)\s*\}',declaration[1])
        self.assertIsNotNone(ordinary)
        self.assertEqual(guest_capacity,int(ordinary[1]))
        self.assertEqual(guest_capacity,8192)
        self.assertEqual(E04_OBJECT_EXECUTION_CAPACITY,guest_capacity)

    def test_resource_cycle_uses_distinct_domains_and_no_object_arguments(self):
        with tempfile.TemporaryDirectory() as temporary:
            members=guests.materialize(ROOT,Path(temporary)/'guests','liquidation')
            manifests={member.name:tomllib.loads((member/'Cargo.toml').read_text())['package']['metadata']['txplane']['contract_manifest']
                       for member in members}
            self.assertEqual(len(members),6)
            market=manifests['e04_market']
            start=next(row for row in market['call_imports'] if row['import_id']==3)
            self.assertEqual((start['target_contract'],start['target_entry_id']),('self::e04_oracle',1))
            for name,target in (('e04_oracle','e04_collateral_vault'),('e04_collateral_vault','e04_oracle')):
                manifest=manifests[name]
                normal,probe=manifest['entries']
                self.assertEqual(normal['name'],'run')
                self.assertTrue(normal['object_slots'])
                self.assertEqual((probe['name'],probe['entry_id']),('resource_probe',1))
                self.assertEqual(probe.get('object_slots',[]),[])
                self.assertEqual(probe.get('security_bindings',[]),[])
                call=manifest['call_imports'][0]
                self.assertEqual((call['target_contract'],call['target_entry_id']),('self::'+target,1))
                self.assertEqual(call.get('object_slots',[]),[])
                self.assertNotEqual(manifest['domain_id'],manifests[target]['domain_id'])

    def test_normal_path_imports_and_object_slots_keep_the_original_contract(self):
        self.assertEqual(guests.call_targets('liquidation',1)[:3],[(2,0),(3,0),(4,0)])
        self.assertEqual(guests.entry_slots('liquidation',2),[(4,True)])
        self.assertEqual(guests.entry_slots('liquidation',3),[(1,True)])
        self.assertEqual(guests.entry_slots('liquidation',1,1),[(0,True),(3,True)])


if __name__=='__main__':
    unittest.main()
