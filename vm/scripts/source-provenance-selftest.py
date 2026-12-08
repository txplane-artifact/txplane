#!/usr/bin/env python3
"""Exercise native source guards against real Git changes and generated outputs."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
GUARDS = (
    "e2e-txplane-9.sh",
    "e2e-txplane-t10.sh",
    "build-stable-t10-artifacts.sh",
)


class SourceProvenanceTest(unittest.TestCase):
    def test_generated_mirrors_do_not_hide_source_changes(self):
        with tempfile.TemporaryDirectory(prefix="txplane-source-guard-") as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", directory], check=True)
            policy = Path("experiments/support/runner/workspace_paths.py")
            (root / policy).parent.mkdir(parents=True)
            shutil.copy2(SCRIPTS.parents[1] / policy, root / policy)
            maintenance = (root / "experiments/publication/.gitignore", root / "release/content-exceptions.tsv")
            for path in maintenance:
                path.parent.mkdir(parents=True)
                path.write_text("# published fixture\n")
            mirror = root / "contract-examples/txplane_object_market/modules"
            for module in ("market_front", "settlement_hub"):
                for artifact in ("package.abi", "modules/object"):
                    path = mirror / module / "deps/0x1" / artifact
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("committed generated ABI\n")
            source = root / "kernel/src/hcall/current_design.rs"
            source.parent.mkdir(parents=True)
            source.write_text("original source\n")
            subprocess.run(["git", "-C", directory, "add", "."], check=True)
            subprocess.run([
                "git", "-C", directory, "-c", "user.name=Source guard test",
                "-c", "user.email=test@localhost", "commit", "--quiet", "-m", "baseline",
            ], check=True)
            for path in mirror.rglob("*"):
                if path.is_file():
                    path.write_text("rebuilt generated ABI\n")

            def changes(script):
                match = re.search(r"^source_changes\(\) \{\n.*?^\}",
                                  (SCRIPTS / script).read_text(), re.M | re.S)
                self.assertIsNotNone(match, script)
                return subprocess.check_output(
                    ["bash", "-eu", "-o", "pipefail", "-c",
                     match[0] + '\nsource_changes "$REPO_ROOT"'],
                    env={**os.environ, "REPO_ROOT": directory}, text=True,
                )

            for path in maintenance:
                path.write_text("# pending release update\n")
            subprocess.run(["git", "-C", directory, "add", str(maintenance[0])], check=True)
            for script in GUARDS:
                with self.subTest(script=script, state="generated mirrors and release maintenance only"):
                    status = changes(script)
                    # The shared policy protects tracked inputs even in
                    # generated directories, across every native guard.
                    expected = {" M " + path.relative_to(root).as_posix()
                                for path in mirror.rglob("*") if path.is_file()}
                    self.assertEqual(set(status.splitlines()), expected)
            source.write_text("modified source\n")
            for staged in (False, True):
                if staged:
                    subprocess.run(["git", "-C", directory, "add", str(source)], check=True)
                for script in GUARDS:
                    with self.subTest(script=script, staged=staged):
                        status = changes(script)
                        self.assertIn("kernel/src/hcall/current_design.rs", status)
                        self.assertNotIn("content-exceptions.tsv", status)
                        self.assertNotIn(".gitignore", status)
            unknown = mirror / "market_front/deps/0x2/package.abi"
            unknown.parent.mkdir(parents=True)
            unknown.write_text("unrecognized dependency\n")
            for script in GUARDS:
                with self.subTest(script=script, state="unknown dependency"):
                    self.assertIn("deps/0x2/package.abi", changes(script))


if __name__ == "__main__":
    unittest.main()
