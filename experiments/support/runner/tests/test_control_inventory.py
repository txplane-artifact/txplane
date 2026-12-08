"""Freeze-denominator, wire-registry and bounded-model counterexamples."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_inventory as inventory


class ControlInventoryTests(unittest.TestCase):
    def test_all_wire_ids_include_unregistered_and_extensions(self):
        record = inventory.audit()
        self.assertEqual(record["unknown"], [])
        self.assertEqual(record["source_index_status"], "PASS")
        self.assertEqual(record["status"], "INCOMPLETE")
        self.assertEqual(record["closure_status"], "INCOMPLETE")
        self.assertIs(inventory.check_inventory(record), record)
        self.assertEqual(len(record["abi"]["hcalls"]), 21)
        self.assertEqual(len(record['observed_abi']['hcalls']), 22)
        self.assertEqual(record['observed_abi']['hcalls']['HCALL_COIN_NATIVE'], 0x85000001)
        self.assertEqual(record['current_protocol_status'], 'INCOMPLETE')
        self.assertEqual(record['pending'], inventory.CURRENT_PROTOCOL_OBLIGATIONS)
        self.assertEqual(len(record["abi"]["kcalls"]), 12)
        self.assertEqual(len(record["abi"]["registered_kcalls"]), 8)
        self.assertEqual(set(record["abi"]["kcalls"]) - set(record["abi"]["registered_kcalls"]),
                         {"KCALL_GET", "KCALL_PUT", "KCALL_ALLOC", "KCALL_SERVICE"})
        self.assertEqual(len(inventory.coverage_targets()["E04-COVER"]), 144)
        self.assertEqual(set(record["abi"]["hcalls"]) - set(record["abi"]["registered_hcalls"]),
                         {"HCALL_COMPUTE_BLAKE2S_256", "HCALL_COMPUTE_BLS12381_G2_VERIFY", "HCALL_CONTEXT_GET_GAS_LEFT"})
        self.assertNotIn("HCALL_EFFECT_FAMILY_BEGIN", record["abi"]["hcalls"])

    def test_registry_new_id_duplicate_id_and_family_sentinel(self):
        self.assertEqual(inventory.constants("pub const HCALL_NEW: u32 = 0x8500_0001;\n"
                                           "pub const HCALL_X_FAMILY_BEGIN: u32 = 0x8500_0000;", "HCALL_"),
                         {"HCALL_NEW": 0x85000001})
        with self.assertRaisesRegex(ValueError, "duplicate concrete"):
            inventory.constants("pub const KCALL_A: u32 = 0x1;\npub const KCALL_B: u32 = 0x1;", "KCALL_")
        with self.assertRaisesRegex(ValueError, "duplicate/empty"):
            inventory.registered_hcalls("pub const FIXED_HCALL_IDS_V1: &[u32] = &[HCALL_A, HCALL_A];")
        with self.assertRaisesRegex(ValueError, "duplicate/empty"):
            inventory.registered_kcalls("pub static STABLE_V1_KCALL_TABLE: KCallTable = KCallTable {"
                                        " entries: &[KCallEntry { id: KCALL_A, }, KCallEntry { id: KCALL_A, }], };")
        self.assertEqual(inventory.constants("pub const KCALL_NEW: u32 = 4097;", "KCALL_"), {"KCALL_NEW": 4097})
        with self.assertRaisesRegex(ValueError, "nonliteral ABI"):
            inventory.constants("pub const HCALL_NEW: u32 = SOME_BASE + 1;", "HCALL_")

    def test_bounded_model_and_each_check_removal_expose_witness(self):
        checked = inventory.model()
        self.assertEqual(checked["status"], "PASS")
        self.assertGreater(checked["states"], 10)
        self.assertTrue(checked["edges"])
        for mutation in inventory.audit()["specification"]["counterfactuals"]:
            counterexample = inventory.model(mutation)
            self.assertEqual(counterexample["status"], "COUNTEREXAMPLE", mutation)
            self.assertTrue(counterexample["counterexamples"][0]["trace"])
        with self.assertRaisesRegex(ValueError, "unknown"):
            inventory.model("turn-off-everything")

    def test_sealed_source_audit_cannot_shrink_or_rename_requirements(self):
        valid = inventory.audit()
        mutations = []
        changed = deepcopy(valid)
        changed["specification"]["paths"].pop()
        changed["paths"] = changed["specification"]["paths"]
        changed["specification_sha256"] = inventory.digest(changed["specification"])
        mutations.append(changed)
        changed = deepcopy(valid); changed["source_files"].pop(inventory.HCALL_SOURCE); mutations.append(changed)
        changed = deepcopy(valid); changed["source_files"].pop(inventory.KCALL_TABLE_SOURCE); mutations.append(changed)
        changed = deepcopy(valid); changed["source_locations"][0]["lines"] = []; mutations.append(changed)
        changed = deepcopy(valid); changed["unknown"] = ["new native entry"]; mutations.append(changed)
        changed = deepcopy(valid); changed["runtime_required"] = False; mutations.append(changed)
        changed = deepcopy(valid); changed['observed_abi']['hcalls']['HCALL_COIN_NATIVE'] += 1; mutations.append(changed)
        changed = deepcopy(valid); changed['observed_abi']['hcalls']['HCALL_NEW'] = 0x85000002; mutations.append(changed)
        changed = deepcopy(valid); changed['pending'] = []; mutations.append(changed)
        changed = deepcopy(valid); changed['current_protocol_status'] = 'PASS'; mutations.append(changed)
        changed = deepcopy(valid); changed['current_protocol_obligations'] = []; mutations.append(changed)
        changed = deepcopy(valid); changed['protocol_adapter'] = 'unreviewed'; mutations.append(changed)
        changed = deepcopy(valid); changed['source_files'].pop(inventory.COIN_SOURCE); mutations.append(changed)
        changed = deepcopy(valid); changed['source_locations'].pop(); mutations.append(changed)
        changed = deepcopy(valid); changed["model"]["states"] -= 1; mutations.append(changed)
        changed = deepcopy(valid); changed["status"] = "PASS"; changed["closure_status"] = "PASS"; mutations.append(changed)
        for changed in mutations:
            with self.assertRaises(ValueError):
                inventory.check_inventory(changed)

    def test_source_adapter_preserves_contract_and_binds_split_commit(self):
        record = inventory.audit()
        original = {row['id']: row for row in record['specification']['anchors']}
        actual = {row['id']: row for row in record['source_locations']}
        self.assertEqual(original['invoke']['file'], 'chain/txplane-chain/src/chain/runner.rs')
        self.assertEqual(actual['invoke']['file'], inventory.EXECUTION_SOURCE)
        self.assertIn('execute_session', actual['invoke']['text'])
        self.assertIn('commit_pending', actual['invoke-commit']['text'])
        self.assertTrue(all(len(actual[name]['lines']) == 1 for name in ('invoke', 'invoke-commit', 'deploy')))
        self.assertEqual({name: len(rows) for name, rows in inventory.coverage_targets().items()}, {
            'E04-PATH': 151, 'E04-COVER': 144, 'E04-ATTACK': 51, 'E04-EFFECT': 20,
            'E04-ATTACK-APP-SWAP': 15, 'E04-ATTACK-APP-LIQUIDATION': 18})


if __name__ == "__main__":
    unittest.main()
