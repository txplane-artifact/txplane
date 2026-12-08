#!/usr/bin/env python3
"""Repack a checksum-pinned Linux/x86-64 stage1 for TxPlane metadata collection."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(command, **kwargs):
    return subprocess.check_output(command, stderr=subprocess.PIPE, **kwargs)


def extract(source, destination):
    """Validate the complete namespace before creating files or links."""
    with tarfile.open(source, "r:gz") as archive:
        entries = {}
        for entry in archive.getmembers():
            name = entry.name.removeprefix("./").rstrip("/")
            parts = PurePosixPath(name).parts
            if (not parts or parts[0] != "stage1" or ".." in parts
                    or name.startswith("/") or name in entries
                    or not (entry.isdir() or entry.isfile() or entry.issym() or entry.islnk())):
                raise ValueError(f"unsupported archive entry: {entry.name}")
            entries[name] = entry
        links = {name for name, entry in entries.items() if entry.issym() or entry.islnk()}
        for name, entry in entries.items():
            if any(str(parent) in links for parent in PurePosixPath(name).parents):
                raise ValueError(f"archive entry has a link parent: {name}")
            if entry.issym() or entry.islnk():
                target = entry.linkname
                if entry.issym():
                    target = posixpath.join(posixpath.dirname(name), target)
                target = posixpath.normpath(target.removeprefix("./"))
                if entry.linkname.startswith("/") or not target.startswith("stage1/"):
                    raise ValueError(f"archive link escapes stage1: {name}")
        directories = []
        hardlinks = {}
        for name, entry in entries.items():
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if entry.isdir():
                path.mkdir(exist_ok=True)
                directories.append((path, entry.mode))
            elif entry.isfile():
                with archive.extractfile(entry) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                path.chmod(entry.mode & 0o777)
            elif entry.islnk():
                hardlinks[path] = destination / posixpath.normpath(entry.linkname)
        while hardlinks:
            resolved = [path for path, target in hardlinks.items() if target.is_file()]
            if not resolved:
                raise ValueError("unresolved archive hard links")
            for path in resolved:
                os.link(hardlinks.pop(path), path)
        for name, entry in entries.items():
            if entry.issym():
                (destination / name).symlink_to(entry.linkname)
        for path, mode in reversed(directories):
            path.chmod(mode & 0o777)


def prune(root):
    removed = []
    patterns = [
        "bin/llvm-*", "bin/opt", "bin/llc", "bin/rust-objcopy",
        "lib/rustlib/*/bin/llvm-*", "lib/rustlib/*/bin/opt",
        "lib/rustlib/*/bin/llc", "lib/rustlib/*/bin/rust-objcopy",
        "lib/rustlib/*/bin/gcc-ld/ld64.lld", "lib/rustlib/*/bin/gcc-ld/lld-link",
        "lib/rustlib/*/bin/gcc-ld/wasm-ld",
        "lib/rustlib/riscv32i-unknown-none-elf",
        "lib/rustlib/src/rust/library/stdarch/intrinsics_data/arm_intrinsics.json",
        "lib/rustlib/src/rust/library/stdarch/intrinsics_data/x86-intel.xml",
    ]
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            if path.is_dir() and not path.is_symlink():
                removed.extend(p.relative_to(root).as_posix() for p in path.rglob("*")
                               if p.is_file() or p.is_symlink())
                shutil.rmtree(path)
            else:
                removed.append(path.relative_to(root).as_posix())
                path.unlink()
    reference_data = root / "lib/rustlib/src/rust/library/stdarch/intrinsics_data"
    if reference_data.is_dir() and not any(reference_data.iterdir()):
        reference_data.rmdir()
    return sorted(set(removed))


def allocated_sections(path):
    """Hash SHF_ALLOC contents, ignoring non-loaded section-header relocation."""
    with path.open("rb") as stream:
        ident = stream.read(16)
        if ident[:4] != b"\x7fELF" or ident[4] != 2 or ident[5] != 1:
            raise ValueError(f"expected a little-endian ELF64: {path}")
        header = struct.unpack("<HHIQQQIHHHHHH", stream.read(48))
        if header[1] != 62:
            raise ValueError(f"expected an x86-64 ELF: {path}")
        offset, size, count, strings_index = header[5], header[10], header[11], header[12]
        if size != 64 or not 0 < strings_index < count:
            raise ValueError(f"unsupported ELF section table: {path}")
        stream.seek(offset)
        sections = [struct.unpack("<IIQQQQIIQQ", stream.read(64)) for _ in range(count)]
        strings = sections[strings_index]
        stream.seek(strings[4])
        names = stream.read(strings[5])
        result = {}
        for section in sections:
            name, kind, flags, address, start, length, _, _, alignment, _ = section
            if not flags & 2:
                continue
            label = names[name:names.index(b"\0", name)].decode()
            digest = hashlib.sha256()
            if kind != 8:  # SHT_NOBITS has no file contents.
                stream.seek(start)
                remaining = length
                while remaining:
                    block = stream.read(min(remaining, 1024 * 1024))
                    if not block:
                        raise ValueError(f"truncated ELF section: {path}")
                    digest.update(block)
                    remaining -= len(block)
            # GNU strip can normalize .init_array's section-header entsize from
            # zero to the pointer width. It does not change its loaded contents.
            result[label] = [kind, flags, address, length, alignment, digest.hexdigest()]
        return result


def strip_files(root, tool):
    records = []
    candidates = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    candidates.append(path)
    # Capture all original identities before mutating any shared inode.
    before = {p: (p.stat().st_size, sha256(p), allocated_sections(p)) for p in candidates}
    processed = set()
    for path in candidates:
        inode = (path.stat().st_dev, path.stat().st_ino)
        if inode not in processed:
            run([tool, "--strip-debug", str(path)])
            run([tool, "--strip-unneeded", str(path)])
            processed.add(inode)
        size, digest, sections = before[path]
        if allocated_sections(path) != sections:
            raise ValueError(f"strip changed allocated ELF sections: {path.relative_to(root)}")
        records.append(dict(path=path.relative_to(root).as_posix(), before_bytes=size,
                            after_bytes=path.stat().st_size, before_sha256=digest,
                            after_sha256=sha256(path), allocated_sections_unchanged=True))
    return records


def tree_identity(root):
    digest = hashlib.sha256()
    for folder in ("bin", "lib"):
        for path in sorted((root / folder).rglob("*")):
            if path.is_symlink():
                if not path.resolve().is_relative_to(root.resolve()) or not path.exists():
                    raise ValueError(f"external or dangling symlink: {path}")
                if path.is_dir():
                    raise ValueError(f"symlinked directory cannot be fingerprinted: {path}")
            if path.is_file():
                digest.update(path.relative_to(root).as_posix().encode() + b"\0")
                digest.update(sha256(path).encode() + b"\n")
    return digest.hexdigest()


def metadata_and_smoke(root, work):
    for path in (root / "bin/rustc", root / "bin/cargo",
                 root / "lib/rustlib/src/rust/library/core/Cargo.toml"):
        if not path.is_file():
            raise ValueError(f"required toolchain file missing: {path}")
    identity = {}
    for name in ("rustc", "cargo"):
        output = run([str(root / "bin" / name), "-vV"], text=True)
        identity[name] = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    if identity["rustc"].get("host") != "x86_64-unknown-linux-gnu":
        raise ValueError("this repack profile requires x86_64-unknown-linux-gnu")
    source = work / "smoke.rs"
    executable = work / "smoke"
    source.write_text('fn main() { println!("txplane-stage1-repack-ok"); }\n')
    run([str(root / "bin/rustc"), str(source), "-o", str(executable)])
    if run([str(executable)], text=True).strip() != "txplane-stage1-repack-ok":
        raise ValueError("host compile/link/run smoke failed")
    record = dict(
        toolchain="rustc_contract_meta",
        host=identity["rustc"]["host"],
        rustc_commit=identity["rustc"].get("commit-hash", "unknown"),
        cargo_commit=identity["cargo"].get("commit-hash", "unknown"),
        cargo_sha256=sha256(root / "bin/cargo"),
        tree_sha256=tree_identity(root),
    )
    if "unknown" in (record["rustc_commit"], record["cargo_commit"]):
        record.update(rustc_release=identity["rustc"]["release"], cargo_release=identity["cargo"]["release"])
    return record


def pack(root, output):
    with output.open("xb") as stream:
        tar = subprocess.Popen(["tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0",
                                "--numeric-owner", "-C", str(root.parent), "-cf", "-", "stage1"],
                               stdout=subprocess.PIPE)
        try:
            xz = subprocess.run(["xz", "-T2", "-9", "-c"], stdin=tar.stdout, stdout=stream)
        finally:
            tar.stdout.close()
        if tar.wait() or xz.returncode:
            raise ValueError("tar/xz failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="original stage1 .tar.gz")
    parser.add_argument("--output", type=Path, required=True, help="NEW .tar.xz, never overwritten")
    check = parser.add_mutually_exclusive_group(required=True)
    check.add_argument("--reference-manifest", type=Path, help="pin input and require identical output tree")
    check.add_argument("--expected-source-sha256", help="pin a new input; no historical results inherited")
    parser.add_argument("--strip", default="strip", help="GNU strip executable")
    args = parser.parse_args()
    source, output = args.input.resolve(), args.output.absolute()
    if not str(output).endswith(".tar.xz"):
        parser.error("--output must end with .tar.xz")
    reference = json.loads(args.reference_manifest.read_text()) if args.reference_manifest else None
    expected = reference["source_archive_sha256"] if reference else args.expected_source_sha256
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        parser.error("expected source SHA-256 must be 64 lowercase hex digits")
    if sha256(source) != expected:
        raise ValueError("input SHA-256 mismatch; use the pinned archive, not just the same filename")
    destinations = [output, Path(str(output) + ".manifest.json"), Path(str(output) + ".sha256")]
    if any(os.path.lexists(path) for path in destinations):
        raise ValueError("output or sidecar already exists; choose a new output name")
    for name in (args.strip, "tar", "xz"):
        if not shutil.which(name):
            raise ValueError(f"required executable missing: {name}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="stage1-repack-", dir=output.parent) as temporary:
        work = Path(temporary)
        extract(source, work)
        if sha256(source) != expected:
            raise ValueError("input changed during extraction; nothing published")
        root = work / "stage1"
        removed = prune(root)
        stripped = strip_files(root, args.strip)
        identity = metadata_and_smoke(root, work)
        if reference and identity != reference["metadata_identity"]:
            raise ValueError("output toolchain identity/tree differs from reference; nothing published")
        packed = work / output.name
        pack(root, packed)
        manifest = dict(schema=1, source_archive=source.name, source_archive_sha256=expected,
                        archive=output.name, archive_sha256=sha256(packed), archive_bytes=packed.stat().st_size,
                        removed_files=removed, stripped_files=stripped, metadata_identity=identity,
                        compression="xz -T2 -9; sorted tar, mtime=0, uid/gid=0",
                        tools={"strip": run([args.strip, "--version"], text=True).splitlines()[0]},
                        validation=dict(elf_allocated_sections_unchanged=True, host_compile_link_run="PASS",
                                        metadata_collection="NOT_RUN", full_regression_run=False))
        if reference:
            manifest["reference_check"] = dict(toolchain_tree_equal=True,
                archive_bytes_equal=manifest["archive_sha256"] == reference["archive_sha256"])
            if "source_provenance" in reference:
                manifest["source_provenance"] = reference["source_provenance"]
        sidecar = work / (output.name + ".manifest.json")
        sidecar.write_text(json.dumps(manifest, indent=2) + "\n")
        checksum = work / (output.name + ".sha256")
        checksum.write_text(f'{manifest["archive_sha256"]}  {output.name}\n')
        published = []
        try:
            for src, dst in zip((packed, sidecar, checksum), destinations):
                os.link(src, dst)  # Exclusive publication, including against concurrent writers.
                published.append(dst)
        except BaseException:
            for path in published:
                path.unlink()
            raise
    print(json.dumps({"archive": str(output), "sha256": manifest["archive_sha256"],
                      "bytes": manifest["archive_bytes"], "metadata_identity": identity}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
