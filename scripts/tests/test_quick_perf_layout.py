"""Survey/comparison ELF provenance stays attached to the actual executed driver."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

import script_test_paths

from build_tools.native_build_policy import native_policy
from build_tools.native_link_layout import build_evidence
from test_native_link_layout import elf_image

spec = importlib.util.spec_from_file_location("quick_layout", (script_test_paths.SCRIPTS / "quick-perf.py"))
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)


class QuickPerfLayoutTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)

    def driver(self, name, *, declared=False, offset=0):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(elf_image(function_offset=offset))
        record = {"path": str(path), "driver_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        if declared:
            record.update(native_build_policy=native_policy(),
                          native_link_layout=build_evidence(path, native_policy()))
        return path, record

    def test_actual_bundle_diagnostic_does_not_inherit_timing_policy(self):
        _, timing = self.driver("timing", declared=True)
        diagnostic, record = self.driver("bundle/driver", offset=16)
        # The component receipt identifies a cache origin; execution uses its
        # validated copy inside the bundle even when the origin is unavailable.
        record["path"] = str(self.root / "unavailable-component/driver")
        builds = {"batch": {"timing_driver": timing, "diagnostic_provenance": record}}
        layouts = quick.prepare_survey_layout(builds, {"batch": diagnostic.parent})
        self.assertEqual(layouts["batch"]["timing"]["provenance"], "declared-policy")
        self.assertEqual(layouts["batch"]["diagnostic"]["provenance"], "legacy-elf")
        self.assertIsNone(layouts["batch"]["diagnostic"]["policy"])
        self.assertFalse(layouts["batch"]["diagnostic"]["vm_functions"]["all_aligned"])
        diagnostic.write_bytes(elf_image())
        with self.assertRaisesRegex(ValueError, "digest differs"):
            quick.prepare_survey_layout(builds, {"batch": diagnostic.parent})

    def test_copied_driver_and_explicit_override_have_separate_provenance(self):
        original, record = self.driver("original", declared=True)
        copied = self.root / "copied"
        shutil.copy2(original, copied)
        self.assertEqual(quick.driver_layout(copied, record), record["native_link_layout"])
        copied.write_bytes(elf_image(function_offset=16))
        with self.assertRaisesRegex(ValueError, "digest differs"):
            quick.driver_layout(copied, record)
        observed = quick.driver_layout(copied, record, explicit_override=True)
        self.assertEqual(observed["sha256"], hashlib.sha256(copied.read_bytes()).hexdigest())
        self.assertEqual(observed["provenance"], "legacy-elf")
        self.assertIsNone(observed["policy"])
        self.assertNotEqual(observed["sha256"], record["driver_sha256"])

    def test_reused_path_cannot_hide_a_conflicting_policy_receipt(self):
        path, record = self.driver("driver", declared=True)
        invalid = copy.deepcopy(record)
        del invalid["native_link_layout"]
        builds = {"a": {"timing_driver": record, "diagnostic_driver": record},
                  "b": {"timing_driver": record, "diagnostic_driver": invalid}}
        with self.assertRaisesRegex(ValueError, "incomplete"):
            quick.prepare_survey_layout(builds, {"a": path.parent, "b": path.parent})


if __name__ == "__main__":
    unittest.main()
