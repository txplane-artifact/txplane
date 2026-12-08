#!/usr/bin/env python3
"""Check or install the pinned RISC-V musl tools in RISCV_TOOLCHAIN.

RISCV_TOOLCHAIN_ARCHIVE selects a local archive with its notices alongside.
For an external release use TXPLANE_TOOLCHAIN_BASE_URL and TXPLANE_TOOLCHAIN_CACHE.
The destination must be writable for installation; no implicit sudo is used.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from environment.toolchain_assets import ROOT, package, resolve, verify

DEFAULT_DIR = "/opt/riscv32g-musl-new"


def check_tree(root, manifest):
    # Full installations from the original upstream output contain unstripped cc1
    # and may store aliases as identical regular files. The slim kit has exact links.
    slim = (root / "txplane-link-kit.json").is_file()
    for name, entry in manifest["files"].items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or unexpected toolchain file: {path}")
        if slim:
            verify(path, entry["bytes"], entry["sha256"])
        else:
            verify(path, entry["source_bytes"], entry["source_sha256"])
    for name, target in manifest["symlinks"].items():
        alias = root / name
        if alias.is_symlink():
            if os.readlink(alias) != target:
                raise ValueError(f"unexpected toolchain symlink: {alias}")
        elif not slim:
            original = (alias.parent / target).resolve().relative_to(root.resolve()).as_posix()
            entry = manifest["files"][original]
            verify(alias, entry["source_bytes"], entry["source_sha256"])
        else:
            raise ValueError(f"missing toolchain symlink: {alias}")
    for name in ("gcc", "strip", "objcopy"):
        if not os.access(root / "bin" / ("riscv32-linux-musl-" + name), os.X_OK):
            raise ValueError(f"toolchain program is not executable: {name}")
    subprocess.run([root / "bin/riscv32-linux-musl-gcc", "--version"], check=True,
                   stdout=subprocess.DEVNULL)


def installed(root, manifest):
    if not root.exists():
        return False
    if root.is_dir() and not any(root.iterdir()):
        return False
    try:
        check_tree(root, manifest)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        raise ValueError(f"existing toolchain does not match at {root}; choose a new "
                         f"RISCV_TOOLCHAIN directory. {err}") from err
    return True


def install(action):
    root = Path(os.environ.get("RISCV_TOOLCHAIN", DEFAULT_DIR)).absolute()
    manifest = json.loads((ROOT / package("musl")["installed_manifest"]).read_text())
    existing = installed(root, manifest)
    if existing and action != "install":
        print(f"ready: {root}")
        return
    if action == "check":
        raise ValueError(f"toolchain is missing: {root}")
    archive = resolve("musl", os.environ.get("RISCV_TOOLCHAIN_ARCHIVE"),
                      os.environ.get("TXPLANE_TOOLCHAIN_BASE_URL"),
                      os.environ.get("TXPLANE_TOOLCHAIN_CACHE"))
    if existing:
        print(f"verified archive: {archive}; ready: {root}")
        return
    if root.is_symlink():
        raise ValueError(f"choose a real installation directory: {root}")
    root.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if installed(root, manifest):
            print(f"ready: {root}")
            return
        with tempfile.TemporaryDirectory(prefix=".install-musl-", dir=root.parent) as tmp:
            staged = Path(tmp) / "toolchain"
            staged.mkdir()
            subprocess.run(["tar", "-xzf", archive, "--strip-components=1", "--no-same-owner",
                            "-C", staged], check=True)
            check_tree(staged, manifest)
            os.rename(staged, root)
    finally:
        os.close(fd)
    print(f"installed: {root}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "ensure", "install"))
    args = parser.parse_args()
    def terminate(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminate)
    try:
        install(args.action)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"musl installer: {err}\n")


if __name__ == "__main__":
    main()
