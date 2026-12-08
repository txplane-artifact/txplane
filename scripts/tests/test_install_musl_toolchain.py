#!/usr/bin/env python3
"""Exercise staged musl installation with an isolated release and a small kit."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

import script_test_paths

SCRIPTS = script_test_paths.SCRIPTS
WRAPPER = Path("sdk-and-tools/prebuilt-tools/install-riscv32g-musl.sh")


class MuslTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.root = root
        self.checkout = root / "source tree"
        (self.checkout / "scripts/environment").mkdir(parents=True)
        for name in ("environment/install_musl_toolchain.py", "environment/toolchain_assets.py"):
            shutil.copy(SCRIPTS / name, self.checkout / "scripts" / name)
        self.installer = self.checkout / WRAPPER
        self.installer.parent.mkdir(parents=True)
        shutil.copy(SCRIPTS.parent / WRAPPER, self.installer)
        kit = root / "kit"
        (kit / "bin").mkdir(parents=True)
        manifest = {"files": {}, "symlinks": {"bin/cc": "riscv32-linux-musl-gcc"}}
        for name in ("gcc", "strip", "objcopy"):
            path = kit / ("bin/riscv32-linux-musl-" + name)
            data = b"#!/bin/sh\nexit 0\n"
            path.write_bytes(data)
            path.chmod(0o755)
            digest = hashlib.sha256(data).hexdigest()
            manifest["files"][str(path.relative_to(kit))] = {
                "bytes": len(data), "source_bytes": len(data),
                "sha256": digest, "source_sha256": digest}
        (kit / "bin/cc").symlink_to("riscv32-linux-musl-gcc")
        manifest_path = self.checkout / "sdk-and-tools/prebuilt-tools/musl-link-kit.json"
        manifest_path.write_text(json.dumps(manifest))
        shutil.copyfile(manifest_path, kit / "txplane-link-kit.json")
        self.source = root / "release-1"
        self.source.mkdir()
        archive = self.source / "kit.tar.gz"
        with tarfile.open(archive, "w:gz") as stream:
            stream.add(kit, arcname="kit")
        notice = self.source / "kit.notices.tgz"
        notice.write_bytes(b"fixture")
        row = {"id": "musl", "installed_manifest": "sdk-and-tools/prebuilt-tools/musl-link-kit.json"}
        for key, file in (("archive", archive), ("notices", notice)):
            row[key] = "sdk-and-tools/prebuilt-tools/" + file.name
            row[key + "_bytes"] = file.stat().st_size
            row[key + "_sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
        (self.checkout / "sdk-and-tools/prebuilt-tools/toolchain-notices.json").write_text(json.dumps([row]))
        self.dest = root / "install" / "kit"
        self.env = dict(os.environ, RISCV_TOOLCHAIN=str(self.dest),
                        TXPLANE_TOOLCHAIN_BASE_URL=self.source.as_uri(),
                        TXPLANE_TOOLCHAIN_CACHE=str(root / "cache"))
        self.env.pop("RISCV_TOOLCHAIN_ARCHIVE", None)

    def run_install(self, action="ensure"):
        return subprocess.run(["sh", self.installer, action], cwd=self.root, env=self.env,
                              capture_output=True, text=True)

    def test_install_reuse_and_refuse_unrecognized_existing_tree(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.env["RISCV_TOOLCHAIN_ARCHIVE"] = str(self.root / "missing.tar.gz")
        self.assertNotEqual(self.run_install("install").returncode, 0)
        self.env.pop("RISCV_TOOLCHAIN_ARCHIVE")
        self.source.rename(self.root / "offline")
        self.assertEqual(self.run_install("check").returncode, 0)
        self.assertEqual(self.run_install().returncode, 0)
        path = self.dest / "bin/cc"
        path.unlink()
        path.symlink_to("riscv32-linux-musl-strip")
        failed = self.run_install()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("existing toolchain does not match", failed.stderr)
        self.assertEqual(os.readlink(path), "riscv32-linux-musl-strip")

    def test_permission_error_does_not_invoke_sudo(self):
        self.env["RISCV_TOOLCHAIN"] = "/proc/txplane-no-install/kit"
        failed = self.run_install()
        self.assertNotEqual(failed.returncode, 0)

    def test_interrupted_extraction_leaves_destination_untouched_and_can_retry(self):
        fakebin = self.root / "fake-bin"
        fakebin.mkdir()
        tar = fakebin / "tar"
        tar.write_text('#!/bin/sh\n"' + shutil.which("tar") + '" "$@" || exit 1\n'
                       'touch "$TAR_READY"\nexec sleep 60\n')
        tar.chmod(0o755)
        ready = self.root / "ready"
        env = dict(self.env, PATH=str(fakebin) + os.pathsep + self.env["PATH"],
                   TAR_READY=str(ready))
        with subprocess.Popen(["sh", self.installer, "install"], cwd=self.root, env=env,
                              start_new_session=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                os.killpg(process.pid, signal.SIGTERM)
                process.communicate(timeout=5)
                self.assertNotEqual(process.returncode, 0)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.dest.parent.glob(".install-musl-*")), [])
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
