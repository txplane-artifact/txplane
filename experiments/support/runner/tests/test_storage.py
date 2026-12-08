import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_storage import checkout_commands, prebuilt_payload, prune_compiler_outputs
from storage import maintenance_lock, prune_verified, restore, verify_image


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.results = self.root / "experiments/results"
        self.store = self.results / ".storage"
        self.store.mkdir(parents=True)
        self.history = self.results / "E01/quick/history"
        self.history.mkdir(parents=True)
        (self.history / "raw.json").write_bytes(b'{"value":42}\n')
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def image(self):
        if not shutil.which("mksquashfs") or not shutil.which("unsquashfs"):
            self.skipTest("SquashFS tools are needed only for cold archive operations")
        image = self.store / "archive.squashfs"
        subprocess.run(["mksquashfs", str(self.results), str(image), "-noappend", "-no-progress",
                        "-processors", "2", "-mem", "64M", "-comp", "zstd", "-e", ".storage"],
                       check=True, stdout=subprocess.DEVNULL)
        return image

    def plan(self, paths=("E01/quick/history",)):
        path = self.store / "plan.json"
        path.write_text(json.dumps({"remove": list(paths)}))
        return path

    def test_archive_roundtrip_preserves_raw_links_and_unrelated_evidence(self):
        (self.history / "a b").write_text("content")
        (self.history / "duplicate").write_text("content")
        (self.history / 'quote"x').write_text("quoted")
        (self.history / "empty").touch()
        (self.history / "link").symlink_to("a b")
        os.link(self.history / "a b", self.history / "hard link")
        other = self.results / "E02/paper/latest"
        other.mkdir(parents=True)
        (other / "proof.json").write_text("keep")
        image = self.image()
        proof = prune_verified(self.root, image, self.plan())
        self.assertEqual(proof["status"], "BYTE_IDENTICAL")
        self.assertFalse(self.history.exists())
        self.assertEqual((other / "proof.json").read_text(), "keep")
        restore(self.root, image, "E01/quick/history")
        self.assertEqual((self.history / "raw.json").read_bytes(), b'{"value":42}\n')
        self.assertEqual(os.readlink(self.history / "link"), "a b")
        self.assertEqual((self.history / 'quote"x').read_text(), "quoted")
        self.assertEqual((self.history / "duplicate").read_text(), "content")
        self.assertNotEqual((self.history / "duplicate").stat().st_ino, (self.history / "a b").stat().st_ino)
        with self.assertRaises(ValueError):
            restore(self.root, image, "E01/quick/history")

    def test_mismatch_never_prunes_or_publishes_verification(self):
        image = self.image()
        (self.history / "raw.json").write_bytes(b'{"value":43}\n')
        with self.assertRaises(ValueError):
            prune_verified(self.root, image, self.plan())
        self.assertTrue(self.history.is_dir())
        self.assertFalse(image.with_name(image.name + ".verified.json").exists())

    def test_missing_or_extra_entries_are_rejected(self):
        image = self.image()
        raw = self.history / "raw.json"
        saved = raw.read_bytes()
        raw.unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            verify_image(image, self.results)
        raw.write_bytes(saved)
        (self.history / "extra").touch()
        with self.assertRaises(ValueError):
            verify_image(image, self.results)

    def test_broad_escaping_overlapping_and_tracked_removals_are_rejected(self):
        for names in (("E01",), ("../source",), ("E01/quick", "E01/quick/history")):
            with self.subTest(names=names), self.assertRaises(ValueError):
                prune_verified(self.root, self.store / "absent", self.plan(names))
        (self.results / "E02").symlink_to("E01", target_is_directory=True)
        with self.assertRaises(ValueError):
            prune_verified(self.root, self.store / "absent", self.plan(("E02/quick/history",)))
        subprocess.run(["git", "-C", str(self.root), "add", "experiments/results/E01"], check=True)
        with self.assertRaises(ValueError):
            prune_verified(self.root, self.store / "absent", self.plan())
        self.assertTrue(self.history.is_dir())

    def test_active_maintenance_excludes_runs_and_other_maintenance(self):
        with maintenance_lock(self.root, exclusive=True):
            with self.assertRaises(ValueError), maintenance_lock(self.root):
                pass
        with maintenance_lock(self.root), maintenance_lock(self.root):
            with self.assertRaises(ValueError), maintenance_lock(self.root, exclusive=True):
                pass

    def test_sparse_source_keeps_installer_and_isolates_source_bytes(self):
        tools = self.root / "sdk-and-tools/prebuilt-tools"
        tools.mkdir(parents=True)
        (tools / "install-riscv32g-musl.sh").write_text("installer")
        (tools / "payload.tar.gz").write_text("large archive")
        (tools / "stage1").mkdir()
        (tools / "stage1/compiler").write_text("installed compiler copy")
        (self.root / "source.rs").write_text("original")
        subprocess.run(["git", "-C", str(self.root), "add", "source.rs", "sdk-and-tools"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Storage test", "-c",
                        "user.email=test@invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "source"], check=True)
        copy = self.root / "copy"
        subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", str(self.root), str(copy)], check=True)
        for command in checkout_commands(copy):
            subprocess.run(command, check=True)
        self.assertTrue((copy / "sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh").is_file())
        self.assertFalse((copy / "sdk-and-tools/prebuilt-tools/payload.tar.gz").exists())
        self.assertFalse((copy / "sdk-and-tools/prebuilt-tools/stage1").exists())
        (self.root / "source.rs").write_text("changed workspace")
        self.assertEqual((copy / "source.rs").read_text(), "original")

    def test_prune_preserves_target_evidence_and_sealed_outputs(self):
        target = self.root / "target"
        (target / "release/deps").mkdir(parents=True)
        (target / ".rustc_info.json").write_text("{}")
        (target / "release/deps/intermediate").write_text("cache")
        (target / "suite4-policy").mkdir()
        (target / "suite4-policy/policy.elf").write_text("sealed")
        (target / "t10-e2e").mkdir()
        (target / "t10-e2e/summary.json").write_text("evidence")
        prune_compiler_outputs(self.root)
        self.assertFalse((target / "release").exists())
        self.assertEqual((target / "suite4-policy/policy.elf").read_text(), "sealed")
        self.assertEqual((target / "t10-e2e/summary.json").read_text(), "evidence")
        self.assertFalse(prebuilt_payload("sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh"))


if __name__ == "__main__":
    unittest.main()
