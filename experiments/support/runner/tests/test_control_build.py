"""Guest manifest admission checks, independent of predicted receipts."""
import importlib.util
from pathlib import Path
import tempfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT/"experiments/support/runner"))
import control_build
SPEC = importlib.util.spec_from_file_location("control_guests", ROOT/"contract-examples/txplane_control_security/generate.py")
guests = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guests)


class ControlGuestTests(unittest.TestCase):
    def test_selected_profile_binds_event_hook_within_existing_guard_slots(self):
        names = ['kernel.elf', 'kernel-symbols.txt', 'core-selected.bpa',
                 'core-mandatory.bpa', 'core-without_effect.bpa']
        names += [name + '.txar' for name, *_ in control_build.GUARDS]
        record = {'files': {name: 'a' * 64 for name in names}}
        with patch.object(control_build, 'check_cache', return_value=record):
            selected = control_build.request_artifacts(ROOT, 'core', 'selected')
            mandatory = control_build.request_artifacts(ROOT, 'core', 'mandatory')
            without_effect = control_build.request_artifacts(ROOT, 'core', 'without_effect')
        self.assertEqual(len(selected['security_modules']), 4)
        self.assertEqual([module['kcall_ids'] for module in selected['security_modules']],
                         [[], [], [], [4]])
        self.assertEqual(mandatory['security_modules'], [])
        self.assertFalse(any(module['kcall_ids'] for module in without_effect['security_modules']))

    def test_real_manifest_signatures(self):
        with tempfile.TemporaryDirectory() as temporary:
            for flavor in guests.GRAPHS:
                members = guests.materialize(ROOT, Path(temporary)/flavor, flavor)
                manifests = {member.name: tomllib.loads((member/"Cargo.toml").read_text())["package"]["metadata"]["txplane"]["contract_manifest"] for member in members}
                owners = {'core': [0,1,0,0,0], 'swap': [0,2,3,4,1],
                          'liquidation': [1,3,5,1,2]}[flavor]
                for role, manifest in enumerate(manifests.values()):
                    self.assertEqual(manifest['creatable_object_types'],
                                     [61447+i for i, owner in enumerate(owners) if owner == role])
                for manifest in manifests.values():
                    for entry in manifest["entries"]:
                        self.assertLessEqual(len(entry["parameters"])+len(entry.get("object_slots",[])),4)
                    for call in manifest.get("call_imports",[]):
                        target = manifests[call["target_contract"].removeprefix("self::")]
                        self.assertNotEqual(manifest['domain_id'], target['domain_id'])
                        entry = next(e for e in target["entries"] if e["entry_id"]==call["target_entry_id"])
                        self.assertEqual(call.get("object_slots",[]),entry.get("object_slots",[]))
                        self.assertEqual(call["parameters"],entry["parameters"])
                # Imports deliberately include attack cycles. Actual live slot
                # limits are verified on each executed route, not by treating
                # this deployment graph as a DAG.


if __name__ == "__main__":
    unittest.main()
