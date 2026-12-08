#!/usr/bin/env python3
"""Exercise the same resolver used by installers, with small pinned assets."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from environment import toolchain_assets as assets


class AssetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "version-1"
        self.cache = self.root / "cache"
        self.source.mkdir()
        self.row = {"id": "musl"}
        for key, file, data in (("archive", "kit.tar.gz", b"fixture"),
                                ("notices", "kit.notices.tgz", b"license")):
            self.row[key] = "bundled/" + file
            self.row[key + "_bytes"] = len(data)
            self.row[key + "_sha256"] = hashlib.sha256(data).hexdigest()
            (self.source / file).write_bytes(data)
        register = self.root / "register.json"
        register.write_text(json.dumps([self.row]))
        for key, value in (("ROOT", self.root), ("REGISTER", register)):
            mock = patch.object(assets, key, value)
            mock.start()
            self.addCleanup(mock.stop)

    def resolve(self):
        return assets.resolve("musl", base=self.source.as_uri(), cache=self.cache)

    def register_source(self, tool, pieces, entry):
        relative = f"sdk-and-tools/third_party/toolchains/{tool}"
        directory = self.root / relative
        directory.mkdir(parents=True)
        files, checksums = [], []
        for name, data in pieces:
            (directory / name).write_bytes(data)
            files.append(name)
            checksums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        (directory / "SHA256SUMS").write_text("".join(checksums))
        self.row.update(id=tool, source_bundle={"directory": relative, "files": files, "entry": entry,
                                               "checksum_file": "SHA256SUMS"})
        assets.REGISTER.write_text(json.dumps([self.row]))
        return directory

    def test_download_and_offline_cache_hit(self):
        archive = self.resolve()
        self.assertEqual(archive, self.cache / "kit.tar.gz")
        self.source.rename(self.root / "unavailable")
        self.assertEqual(self.resolve(), archive)
        self.assertEqual(assets.resolve("musl", cache=self.cache), archive)

    def test_bad_or_missing_download_never_publishes_invalid_bytes(self):
        (self.source / "kit.tar.gz").unlink()
        with self.assertRaises(OSError):
            self.resolve()
        for bad in (b"", b"fixtur", b"changed", b"fixture!!"):
            (self.source / "kit.tar.gz").write_bytes(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.resolve()
            self.assertFalse((self.cache / "kit.tar.gz").exists())
            self.assertFalse(list(self.cache.glob(".toolchain-*")))

    def test_notices_are_required_and_verified_even_with_local_archive(self):
        notice = self.source / "kit.notices.tgz"
        archive = self.source / "kit.tar.gz"
        self.assertEqual(assets.resolve("musl", archive=archive), archive)
        notice.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            assets.resolve("musl", archive=archive)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.resolve()
        self.assertFalse((self.cache / "kit.tar.gz").exists())
        notice.unlink()
        with self.assertRaises(OSError):
            assets.resolve("musl", archive=archive)

    def test_corrupted_cache_is_revalidated_and_can_be_repaired(self):
        archive = self.resolve()
        archive.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            assets.resolve("musl", cache=self.cache)
        self.resolve()
        self.assertEqual(archive.read_bytes(), b"fixture")

    def test_updated_bundled_release_supersedes_outdated_offline_cache(self):
        self.resolve()
        self.source.rename(self.root / "bundled")
        for kind in ("notices", "archive"):
            (self.cache / Path(self.row[kind]).name).write_bytes(b"old release")
        archive = assets.resolve("musl", cache=self.cache)
        self.assertEqual(archive, self.root / self.row["archive"])
        archive.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            assets.resolve("musl", cache=self.cache)

    def test_missing_source_bundle_fails_without_fetching(self):
        with patch.object(assets.urllib.request, "urlopen") as fetch:
            with self.assertRaisesRegex(ValueError, "source bundle"):
                assets.resolve("musl", source_only=True, base=self.source.as_uri(), cache=self.cache)
            fetch.assert_not_called()

    def test_disallowed_url_never_fetches(self):
        for url in ("http://site.invalid/release", "file://other/server", "ssh://example/repo"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "fixed HTTPS"):
                assets.resolve("musl", base=url, cache=self.cache)

    def test_musl_uses_checked_source_directory_and_requires_every_component(self):
        files = [("base.tar.xz", b"base"), ("gcc.tar.xz", b"gcc"), ("binutils.tar.gz", b"binutils")]
        directory = self.register_source("musl", files, "directory")
        options = dict(base=self.source.as_uri(), cache=self.cache, source_only=True)
        with patch.object(assets.urllib.request, "urlopen") as fetch:
            self.assertEqual(assets.resolve("musl", **options), directory)
            self.assertFalse(self.cache.exists())
            supplied = self.root / "supplied"
            supplied.mkdir()
            for name, _ in files:
                (directory / name).rename(supplied / name)
            self.assertEqual(assets.resolve("musl", archive=supplied, **options), supplied)
            with self.assertRaisesRegex(ValueError, "missing or invalid"):
                assets.resolve("musl", **options)
            with self.assertRaisesRegex(ValueError, "supply a directory"):
                assets.resolve("musl", archive=supplied / files[0][0], **options)
            member = supplied / files[-1][0]
            member.unlink()
            with self.assertRaisesRegex(ValueError, "missing or invalid"):
                assets.resolve("musl", archive=supplied, **options)
            outside = self.root / "outside.gz"
            outside.write_bytes(files[-1][1])
            member.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "invalid regular source bundle member"):
                assets.resolve("musl", archive=supplied, **options)
            member.unlink()
            member.write_bytes(b"wrongxxx")
            # The supplied directory cannot vouch for its own altered binaries.
            (supplied / "SHA256SUMS").write_text(f"{hashlib.sha256(member.read_bytes()).hexdigest()}  {member.name}\n")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                assets.resolve("musl", archive=supplied, **options)
            fetch.assert_not_called()

    def test_stage1_bundle_checks_single_file_against_checkout_checksum(self):
        name = "stage1-source.tar.xz"
        source = self.register_source("stage1", [(name, b"rust sources")], name) / name
        options = dict(base=self.source.as_uri(), cache=self.cache)
        self.assertEqual(assets.resolve("stage1", source_only=True, **options), source)
        # The upstream owner can replace the source release and update its
        # checksum without changing the independent binary/notice catalog.
        catalog = assets.REGISTER.read_bytes()
        source.write_bytes(b"updated upstream source package")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            assets.resolve("stage1", source_only=True, **options)
        (source.parent / "SHA256SUMS").write_text(f"{hashlib.sha256(source.read_bytes()).hexdigest()} *{name}\n")
        self.assertEqual(assets.resolve("stage1", source_only=True, **options), source)
        self.assertEqual(assets.REGISTER.read_bytes(), catalog)
        supplied = source.rename(self.root / "supplied.tar.xz")
        self.assertEqual(assets.resolve("stage1", archive=supplied, source_only=True, **options), supplied)
        supplied.write_bytes(b"wrong source contents")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            assets.resolve("stage1", archive=supplied, source_only=True, **options)

    def test_invalid_source_bundle_names_and_entry_fail_before_verification(self):
        directory = self.register_source("stage1", [("source.tar", b"source")], "source.tar")
        original = self.row["source_bundle"]
        file = original["files"][0]
        for bad in (dict(original, directory="../third_party"),
                    dict(original, entry="other.tar"), dict(original, files=[]),
                    dict(original, files=[file, file]),
                    dict(original, files=["../outside.tar"]),
                    dict(original, checksum_file="../SHA256SUMS"),
                    dict(original, files=["SHA256SUMS"])):
            with self.subTest(bundle=bad), patch.object(assets, "verify") as check:
                with self.assertRaises(ValueError):
                    assets.verify_source_bundle(bad, directory)
                check.assert_not_called()

    def test_trusted_manifest_requires_exact_members_digests_and_checkout_location(self):
        directory = self.register_source("musl", [("gcc.xz", b"gcc"), ("binutils.gz", b"binutils")], "directory")
        manifest = directory / "SHA256SUMS"
        gcc, binutils = manifest.read_text().splitlines(keepends=True)
        for bad in (gcc, gcc + gcc, gcc + binutils + gcc.replace("gcc.xz", "extra"),
                    gcc + binutils.replace("binutils.gz", "../outside"), "bad  gcc.xz\n" + binutils):
            manifest.write_text(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                assets.resolve("musl", source_only=True)
        manifest.write_text(gcc + binutils)
        external = manifest.rename(self.root / "external-sha256")
        manifest.symlink_to(external)
        with self.assertRaisesRegex(ValueError, "invalid regular"):
            assets.resolve("musl", source_only=True, archive=directory)


class GitStageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "remote"
        self.repo.mkdir()
        self.git("init", "--quiet", "--object-format=sha1")
        self.version = "assets-fixture.1"
        self.ref = "refs/tags/" + self.version
        self.files = {}
        rows = []
        for tool in ("musl", "stage1"):
            row = {"id": tool}
            for kind in ("archive", "notices"):
                name = f"{tool}-{kind}.tgz"
                data = name.encode()
                self.files[name] = data
                row.update({kind: "bundled/" + name, kind + "_bytes": len(data),
                            kind + "_sha256": hashlib.sha256(data).hexdigest()})
            rows.append(row)
        plot = "paper-inputs.tar.gz"
        self.files[plot] = b"plot fixture"
        for name, data in self.files.items():
            (self.repo / name).write_bytes(data)
        self.prebuilt = self.root / "sdk-and-tools/prebuilt-tools"
        self.prebuilt.mkdir(parents=True)
        (self.prebuilt / "toolchain-notices.json").write_text(json.dumps(rows))
        self.batch = {"version": self.version, "git_tree": self.update_tag(),
                      "plot_inputs": {"name": plot, "bytes": len(self.files[plot]),
                                      "sha256": hashlib.sha256(self.files[plot]).hexdigest()}}
        self.script = self.root / "scripts/environment/toolchain_assets.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(assets.__file__, self.script)
        self.output = self.root / "verified assets"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def update_tag(self):
        self.git("add", "-A")
        tree = self.git("write-tree")
        self.git("update-ref", self.ref, tree)
        return tree

    def stage(self):
        (self.prebuilt / "asset-batch.json").write_text(json.dumps(self.batch))
        return subprocess.run([sys.executable, self.script, "stage-git", "--remote", self.repo.as_uri(),
                               "--output", self.output], capture_output=True, text=True)

    def assert_stage_fails(self, message):
        result = self.stage()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".toolchain-stage-*")))

    def prepare_master(self):
        plot = self.repo / self.batch["plot_inputs"]["name"]
        sample = "experiments/publication/fixture/values.tsv"
        data = b"sample\t4\n"
        plot.unlink()
        assets.write_plot_archive(plot, [(sample, len(data), io.BytesIO(data))])
        self.files[plot.name] = plot.read_bytes()
        self.batch = {
            "toolchain_ref": "refs/heads/master", "attachment_tree": self.update_tag(),
            "plot_inputs": {"name": plot.name, "bytes": plot.stat().st_size,
                            "sha256": hashlib.sha256(self.files[plot.name]).hexdigest()},
        }
        self.git("update-ref", "-d", self.ref)
        self.git("symbolic-ref", "HEAD", "refs/heads/master")
        plot.unlink()
        (self.repo / "bundled").mkdir()
        for name in self.files.keys() - {plot.name}:
            (self.repo / name).rename(self.repo / "bundled" / name)
        (self.repo / sample).parent.mkdir(parents=True)
        (self.repo / sample).write_bytes(data)
        (self.repo / "release").mkdir()
        (self.repo / "release/baseline.json").write_text(json.dumps({
            "redraw_inputs": {sample: hashlib.sha256(data).hexdigest()}
        }))
        self.commit_master()

    def commit_master(self):
        self.git("add", "-A")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "-m", "fixture")

    def test_master_rebuilds_registered_bundle_without_a_release_tag(self):
        self.prepare_master()
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in self.output.iterdir()}, self.files)
        shutil.rmtree(self.output)
        self.batch["attachment_tree"] = "0" * 40
        self.assert_stage_fails("assembled attachments differ from the pinned tree")

    def test_master_rejects_changed_archive_and_plot_input(self):
        self.prepare_master()
        file = self.repo / "bundled/musl-archive.tgz"
        file.write_bytes(b"X" * len(self.files[file.name]))
        self.commit_master()
        self.assert_stage_fails("SHA-256 mismatch")
        file.write_bytes(self.files[file.name])
        (self.repo / "experiments/publication/fixture/values.tsv").write_bytes(b"sample\t5\n")
        self.commit_master()
        self.assert_stage_fails("SHA-256 mismatch for plot input")

    def test_master_requires_current_redraw_inputs(self):
        self.prepare_master()
        manifest = self.repo / "release/baseline.json"
        baseline = json.loads(manifest.read_text())
        baseline["previous_redraw_inputs"] = baseline.pop("redraw_inputs")
        manifest.write_text(json.dumps(baseline))
        self.commit_master()
        self.assert_stage_fails("missing registered plot input identities")

    def test_verified_uri_and_existing_output(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.output.as_uri() + "\n")
        self.assertEqual({p.name: p.read_bytes() for p in self.output.iterdir()}, self.files)
        resolve = subprocess.run([sys.executable, self.script, "resolve", "stage1", "--base-url",
                                  result.stdout.strip(), "--cache-dir", self.root / "cache"],
                                 capture_output=True, text=True)
        self.assertEqual(resolve.returncode, 0, resolve.stderr)
        self.assertEqual(Path(resolve.stdout.strip()).read_bytes(), self.files["stage1-archive.tgz"])
        (self.output / "musl-archive.tgz").write_bytes(b"user-owned")
        self.assertIn("already exists", self.stage().stderr)
        self.assertEqual((self.output / "musl-archive.tgz").read_bytes(), b"user-owned")

    def test_tag_drift_and_wrong_tree_members(self):
        (self.repo / "paper-inputs.tar.gz").rename(self.repo / "unexpected.tgz")
        changed = self.update_tag()
        self.assert_stage_fails("pinned tree")
        self.batch["git_tree"] = changed
        self.assert_stage_fails("unexpected entry")
        (self.repo / "unexpected.tgz").unlink()
        self.batch["git_tree"] = self.update_tag()
        self.assert_stage_fails("missing registered assets")

    def test_tag_must_name_a_tree_directly(self):
        blob = self.git("rev-parse", self.ref + ":paper-inputs.tar.gz")
        self.git("update-ref", self.ref, blob)
        self.batch["git_tree"] = blob
        self.assert_stage_fails("does not point directly to the pinned tree")

    def test_invalid_content_never_publishes_partial_batch(self):
        (self.repo / "musl-notices.tgz").write_bytes(b"X" * len(self.files["musl-notices.tgz"]))
        self.batch["git_tree"] = self.update_tag()
        self.assert_stage_fails("SHA-256 mismatch")
        self.batch["plot_inputs"]["name"] = "../escape"
        self.assert_stage_fails("invalid release asset identity")


if __name__ == "__main__":
    unittest.main()
