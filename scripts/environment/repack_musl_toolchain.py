#!/usr/bin/env python3
"""Reproduce the pinned slim RV32 musl link kit from its matching full installation."""
import argparse
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from environment.install_musl_toolchain import check_tree
from environment.toolchain_assets import ROOT, package, verify


def repack(full, output):
    row = package("musl")
    metadata = ROOT / row["installed_manifest"]
    manifest = json.loads(metadata.read_text())
    full, output = full.resolve(strict=True), output.absolute()
    if (full / "txplane-link-kit.json").exists() or output.resolve().is_relative_to(full):
        raise ValueError("use a full installation as input and an independent output directory")
    if output.exists() or output.is_symlink():
        raise ValueError(f"output already exists: {output}")
    check_tree(full, manifest)
    files = {name: full / name for name in manifest["files"]}
    links = manifest["symlinks"]
    files["txplane-link-kit.json"] = metadata
    dirs = {str(parent) for name in (*files, *links) for parent in Path(name).parents}
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".repack-musl-", dir=output.parent) as tmp:
        for name, entry in manifest["files"].items():
            if "transformation" in entry:
                if name != "libexec/gcc/riscv32-linux-musl/14.2.0/cc1" or entry["transformation"] != "host strip --strip-debug":
                    raise ValueError(f"unrecognized transformation: {name}")
                stripped = Path(tmp) / "cc1"
                subprocess.run(["strip", "--strip-debug", "-o", stripped, files[name]], check=True)
                files[name] = stripped
            verify(files[name], entry["bytes"], entry["sha256"])
        pending = Path(tmp) / "archive"
        with pending.open("wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", compresslevel=9, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as stream:
                for name in sorted(dirs | files.keys() | links.keys()):
                    path = Path(row["install_root"]) / name
                    item = tarfile.TarInfo(path.as_posix())
                    if name in dirs:
                        item.type, item.mode = tarfile.DIRTYPE, 0o775
                        stream.addfile(item)
                    elif name in links:
                        item.type, item.mode, item.linkname = tarfile.SYMTYPE, 0o777, links[name]
                        stream.addfile(item)
                    else:
                        if name == "txplane-link-kit.json":
                            item.mode = 0o664
                        else:
                            item.mode = 0o755 if name.startswith(("bin/", "libexec/")) else 0o644
                        item.size = files[name].stat().st_size
                        with files[name].open("rb") as content:
                            stream.addfile(item, content)
        verify(pending, row["archive_bytes"], row["archive_sha256"])
        os.link(pending, output)
    print(f"{len(manifest['files'])} pinned files, {len(links)} links; archive {row['archive_bytes']} bytes")
    print(f"{row['archive_sha256']}  {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full-root", type=Path, required=True, help="complete make install output")
    parser.add_argument("--output", type=Path, required=True, help="new .tar.gz path outside the input tree")
    args = parser.parse_args()
    try:
        repack(args.full_root, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"musl repack: {err}\n")


if __name__ == "__main__":
    main()
