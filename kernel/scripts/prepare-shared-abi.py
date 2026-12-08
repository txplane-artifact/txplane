"""Prepare an ABI build mirror so Cargo crate identities exclude absolute paths outside the workspace."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


def file_hashes(source, *, exclude_build=False):
    """Hash the complete file inventory, including otherwise ignored files."""
    return {
        path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in source.rglob("*") if path.is_file()
        and not (exclude_build and {"target", ".git"}.intersection(path.relative_to(source).parts))
    }


def prepare(repo, output=None):
    repo = Path(repo).resolve()
    source = repo / "common/txplane_abi"
    workspace = (repo / "Cargo.toml").read_text()
    manifest = (source / "Cargo.toml").read_text()
    # Pin inheritance to the copied root manifest, not Kernel's version/license.
    manifest = manifest.replace('[package]\n', '[package]\nworkspace = "../.."\n', 1)
    root = Path(output) if output is not None else repo / "kernel/target/shared-source"
    if root.is_symlink():
        raise ValueError("shared ABI output must not be a symlink")
    root = root.resolve()
    if source.is_relative_to(root) or root.is_relative_to(source):
        raise ValueError("shared ABI output overlaps source inputs")
    target = root / "common/txplane_abi"
    runtime_path = Path(os.path.relpath(repo / "kernel/gkostd", target)).as_posix()
    manifest = manifest.replace('path = "../../kernel/gkostd"', f'path = {json.dumps(runtime_path)}')
    marker = root / ".txplane-abi-source.sha256"
    expected = {"common/txplane_abi/" + name: digest for name, digest in file_hashes(source, exclude_build=True).items()}
    coin_source = repo / "common/txplane_coin"
    coin_manifest = None
    if coin_source.is_dir():
        coin_manifest = (coin_source / "Cargo.toml").read_text().replace('[package]\n', '[package]\nworkspace = "../.."\n', 1)
        expected.update({"common/txplane_coin/" + name: digest for name, digest in file_hashes(coin_source, exclude_build=True).items()})
        expected["common/txplane_coin/Cargo.toml"] = hashlib.sha256(coin_manifest.encode()).hexdigest()
    expected["Cargo.toml"] = hashlib.sha256(workspace.encode()).hexdigest()
    expected["common/txplane_abi/Cargo.toml"] = hashlib.sha256(manifest.encode()).hexdigest()
    # The Make recipe binds TXPLANE_CONFIG_SOURCE_ROOT to the original project.
    # Copy generator code for the build bridge, not node-local source bytes:
    # a worker/cache override must not replace a mirror being read by Cargo.
    configuration_files = [repo / "scripts/configure.py", repo / "scripts/txplane-build.py",
                           *sorted((repo / "scripts/txplane_config").glob("*.py")),
                           repo / "scripts/txplane_config/build.rs"]
    for path in configuration_files:
        expected[path.relative_to(repo).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    expected_digest = hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
    expected[marker.name] = hashlib.sha256((expected_digest + "\n").encode()).hexdigest()

    # T8 builds two kernels using distinct Cargo targets but a shared source
    # mirror. Recreating an identical mirror can remove files while the other
    # Cargo build reads them. Serialize rebuilds and reuse matching content.
    root.parent.mkdir(parents=True, exist_ok=True)
    lock_path = root.parent / ".prepare-shared-abi.lock"
    with lock_path.open("w") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if root.exists() and not marker.is_file() and any(root.iterdir()):
            raise ValueError("refusing to replace an unrelated shared ABI output directory")
        if (target.exists() and marker.is_file() and marker.read_text().strip() == expected_digest
                and not any(path.is_symlink() for path in root.rglob("*"))
                and file_hashes(root, exclude_build=True) == expected):
            return target

        staging = Path(tempfile.mkdtemp(prefix=".shared-source-", dir=root.parent))
        try:
            staging_target = staging / "common/txplane_abi"
            shutil.copytree(source, staging_target, ignore=shutil.ignore_patterns("target", ".git"))
            if coin_manifest is not None:
                coin_target = staging / "common/txplane_coin"
                shutil.copytree(coin_source, coin_target, ignore=shutil.ignore_patterns("target", ".git"))
                (coin_target / "Cargo.toml").write_text(coin_manifest)
            (staging / "Cargo.toml").write_text(workspace)
            (staging_target / "Cargo.toml").write_text(manifest)
            for path in configuration_files:
                destination = staging / path.relative_to(repo)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)
            (staging / ".txplane-abi-source.sha256").write_text(expected_digest + "\n")
            if root.exists():
                shutil.rmtree(root)
            staging.replace(root)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
    return target


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
