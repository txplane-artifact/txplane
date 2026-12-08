"""Boundary tests for the stage1 repacker; real-package checks run separately."""

import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import script_test_paths


SCRIPT = script_test_paths.ROOT / "sdk-and-tools/tools/scripts/repack-stage1-toolchain.py"
SPEC = importlib.util.spec_from_file_location("repack_stage1", SCRIPT)
REPACK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPACK)


class RepackTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="stage1-repack-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def archive(self, entries):
        path = self.root / "input.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for entry, data in entries:
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data) if entry.isfile() else None)
        return path

    def test_rejects_traversal_and_link_parents_before_extraction(self):
        for kind in ("traversal", "absolute-link", "parent-link"):
            with self.subTest(kind=kind):
                entry = tarfile.TarInfo("stage1/link")
                if kind == "traversal":
                    entry.name = "stage1/../../escaped"
                    entries = [(entry, b"outside")]
                else:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = "/tmp" if kind == "absolute-link" else "bin"
                    entries = [(entry, b"")]
                    if kind == "parent-link":
                        entries.append((tarfile.TarInfo("stage1/link/file"), b"payload"))
                destination = self.root / kind
                destination.mkdir()
                with self.assertRaises(ValueError):
                    REPACK.extract(self.archive(entries), destination)
                self.assertEqual(list(destination.iterdir()), [])

    def test_extracts_forward_hardlink_and_relative_symlink(self):
        link = tarfile.TarInfo("stage1/bin/alias")
        link.type, link.linkname = tarfile.LNKTYPE, "stage1/bin/tool with space"
        symlink = tarfile.TarInfo("stage1/bin/symlink")
        symlink.type, symlink.linkname = tarfile.SYMTYPE, "tool with space"
        source = self.archive([(link, b""), (symlink, b""),
                               (tarfile.TarInfo("stage1/bin/tool with space"), b"tool")])
        REPACK.extract(source, self.root)
        tool = self.root / "stage1/bin/tool with space"
        self.assertEqual(tool.stat().st_ino, (tool.parent / "alias").stat().st_ino)
        self.assertEqual((tool.parent / "symlink").read_bytes(), b"tool")

    def test_existing_output_is_never_replaced(self):
        source = self.archive([(tarfile.TarInfo("stage1/file"), b"input")])
        output = self.root / "existing.tar.xz"
        output.write_bytes(b"keep-existing")
        result = subprocess.run([str(SCRIPT), "--input", str(source), "--output", str(output),
                                 "--expected-source-sha256", REPACK.sha256(source)],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(output.read_bytes(), b"keep-existing")
        self.assertFalse(Path(str(output) + ".manifest.json").exists())

    def test_wrong_input_checksum_does_not_create_output_directory(self):
        source = self.archive([(tarfile.TarInfo("stage1/file"), b"input")])
        output = self.root / "absent/output.tar.xz"
        result = subprocess.run([str(SCRIPT), "--input", str(source), "--output", str(output),
                                 "--expected-source-sha256", "0" * 64],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertFalse(output.parent.exists())

    @unittest.skipUnless(shutil.which("cc") and shutil.which("strip"), "requires C compiler and GNU strip")
    def test_strip_preserves_loaded_contents_and_hardlink_alias(self):
        root = self.root / "stage1"
        root.mkdir()
        source, binary = self.root / "smoke.c", root / "program"
        source.write_text("int main(void) { return 0; }\n")
        subprocess.run(["cc", "-g", str(source), "-o", str(binary)], check=True)
        alias = root / "alias"
        os.link(binary, alias)
        original = REPACK.allocated_sections(binary)
        old_sha = REPACK.sha256(binary)
        records = REPACK.strip_files(root, "strip")
        self.assertEqual(len(records), 2)
        self.assertNotEqual(REPACK.sha256(binary), old_sha)
        self.assertEqual(binary.read_bytes(), alias.read_bytes())
        self.assertEqual(REPACK.allocated_sections(binary), original)
        self.assertTrue(all(row["before_sha256"] == old_sha for row in records))


if __name__ == "__main__":
    unittest.main()
