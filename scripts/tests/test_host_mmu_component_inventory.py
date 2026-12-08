#!/usr/bin/env python3
"""Exercise the real component inventory gate with a fake Cargo, without builds."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import script_test_paths

SCRIPTS = script_test_paths.SCRIPTS / "made_script"
SCHEDULER = (SCRIPTS / "verify.sh").read_text()
FUNCTION = re.search(r"^run_nonzero_cargo_tests\(\) \{\n.*?^\}", SCHEDULER, re.M | re.S).group()
CONSTANTS = "\n".join(line for line in SCHEDULER.splitlines() if line.startswith("HOST_MMU_COMPACT_"))


class CompactComponentInventoryTests(unittest.TestCase):
    def gate(self, kind, change=None, summary=None, wrong_digest=False, list_exit=0):
        names = (SCRIPTS / f"host-mmu-compact-{kind}-tests.txt").read_text().splitlines()
        inventory = list(names)
        if change:
            change(inventory)
        with tempfile.TemporaryDirectory(prefix="txplane-component-inventory-") as directory:
            root = Path(directory)
            (root / "list").write_text("".join(name + ": test\n" for name in inventory))
            (root / "summary").write_text(summary or f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
            # The gate invokes Cargo through the configured build entry.
            (root / "scripts").mkdir()
            (root / "scripts/txplane-build.py").write_text("""\
import os, sys
from pathlib import Path
assert sys.argv[1:3] == ["run", "cargo"], sys.argv
root = Path(os.environ["TEST_RUN_DIR"])
if sys.argv[-1] == "--list":
    print((root / "list").read_text(), end="")
    sys.exit(int(os.environ["TEST_LIST_EXIT"]))
(root / "test-invoked").touch()
print((root / "summary").read_text(), end="")
""")
            script = """set -uo pipefail
SCRIPT_DIR="$TEST_SCRIPT_DIR"
RUN_DIR="$TEST_RUN_DIR"
TEST_REPO="$TEST_RUN_DIR"
PROFILE=debug
""" + CONSTANTS + "\n" + FUNCTION + """
declare -A HOST_MMU_REQUIRED_TEST HOST_MMU_COMPONENT_SEEN
label="host-compact-$TEST_KIND"
HOST_MMU_REQUIRED_TEST["$label"]="$TEST_ANCHOR"
if [[ "$TEST_WRONG_DIGEST" == 1 ]]; then
  printf -v "HOST_MMU_COMPACT_${TEST_KIND^^}_SHA256" '%s' invalid
fi
run_nonzero_cargo_tests "$label" test --lib
"""
            env = dict(os.environ, TEST_SCRIPT_DIR=str(SCRIPTS), TEST_RUN_DIR=directory,
                       TEST_KIND=kind, TEST_ANCHOR=names[0], TEST_WRONG_DIGEST=str(int(wrong_digest)),
                       TEST_LIST_EXIT=str(list_exit))
            result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            return result, (root / "test-invoked").exists()

    def test_exact_fetch_and_data_inventories_pass(self):
        for kind in ("fetch", "data"):
            with self.subTest(kind=kind):
                result, invoked = self.gate(kind)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(invoked)

    def test_missing_extra_duplicate_or_renamed_test_rejected_before_execution(self):
        mutations = [lambda n: n.pop(), lambda n: n.append(n[-1] + "_extra"),
                     lambda n: n.__setitem__(-1, n[-2]), lambda n: n.__setitem__(-1, n[-1] + "_renamed")]
        for kind in ("fetch", "data"):
            for index, mutation in enumerate(mutations):
                with self.subTest(kind=kind, mutation=index):
                    result, invoked = self.gate(kind, change=mutation)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(invoked)

    def test_wrong_expected_digest_rejected_before_execution(self):
        for kind in ("fetch", "data"):
            with self.subTest(kind=kind):
                result, invoked = self.gate(kind, wrong_digest=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(invoked)

    def test_ignored_failed_or_missing_pass_counts_are_rejected(self):
        for kind in ("fetch", "data"):
            for counts in ("11 passed; 0 failed; 1 ignored;", "11 passed; 1 failed; 0 ignored;", "11 passed; 0 failed; 0 ignored;"):
                with self.subTest(kind=kind, counts=counts):
                    result, invoked = self.gate(kind, summary="test result: ok. " + counts + "\n")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(invoked)

    def test_inventory_process_failure_rejected_before_execution(self):
        result, invoked = self.gate("data", list_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(invoked)

    def test_missing_test_summary_rejected(self):
        result, invoked = self.gate("data", summary="no final test summary\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(invoked)


if __name__ == "__main__":
    unittest.main()
