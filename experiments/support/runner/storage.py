#!/usr/bin/env python3
"""Lossless local cold storage. Never prune until the image matches every byte."""
from contextlib import contextmanager, ExitStack
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]


@contextmanager
def maintenance_lock(root, exclusive=False):
    experiments = Path(root) / "experiments"
    store = experiments / "results/.storage"
    if store.is_symlink():
        raise ValueError("storage directory must not be a symlink")
    if exclusive:
        store.mkdir(parents=True, exist_ok=True)
    # An invalid run must not create results/. Coordinate in the already-present
    # experiments directory, and honor the lock used by the initial migration.
    paths = [experiments / ".storage.lock"]
    if (store / "maintenance.lock").exists():
        paths.append(store / "maintenance.lock")
    with ExitStack() as stack:
        for path in paths:
            if path.is_symlink():
                raise ValueError("storage lock must not be a symlink")
            handle = stack.enter_context(path.open("a"))
            try:
                fcntl.flock(handle, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("experiment storage is in use; retry after the active run/maintenance finishes") from error
        yield store


@contextmanager
def quiescent(root):
    with maintenance_lock(root, exclusive=True) as store, ExitStack() as stack:
        paths = [Path(root) / "target/acceptance-build-cache/compiler.lock"]
        # Cooperate with archived/older runners, which predate maintenance_lock.
        for base, dirs, files in os.walk(Path(root) / "experiments/results"):
            dirs[:] = [d for d in dirs if d not in {
                ".git", ".storage", "target", "prebuilt-tools", "raw", "config", "derived", "compiler-cache"}]
            paths.extend(Path(base) / name for name in (".lock", "execution.lock") if name in files)
        for path in paths:
            if path.is_file():
                handle = stack.enter_context(path.open("a"))
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield store


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024**2), b""):
            h.update(block)
    return h.hexdigest()


def safe_relative(name):
    path = Path(name)
    if not name or path.is_absolute() or ".." in path.parts or path == Path("."):
        raise ValueError(f"unsafe archive path: {name}")
    return path


def inventory(root):
    result = {"."}
    for base, dirs, files in os.walk(root, followlinks=False):
        if Path(base) == root:
            dirs[:] = [d for d in dirs if d != ".storage"]
        result.update(str((Path(base) / n).relative_to(root)) for n in dirs + files)
    return result


def verify_image(image, source):
    """Stream unsquashfs' pseudo-file output; compare data without a second 381G copy.

    SquashFS deduplicates data blocks without sharing writable checkout inodes.
    Unknown pseudo-file records fail closed, leaving all originals intact.
    """
    if not Path(image).is_file():
        raise ValueError(f"archive image is missing: {image}")
    source = Path(source).resolve()
    seen, data, hardlinks = set(), [], []
    decode = lambda s: re.sub(r"\\(.)", r"\1", s)
    proc = subprocess.Popen(["unsquashfs", "-quiet", "-no-progress", "-processors", "4",
                             "-pf", "/dev/stdout", str(image)], stdout=subprocess.PIPE)
    total = 0
    try:
        while True:
            raw = proc.stdout.readline()
            if raw == b"#\n":
                if proc.stdout.readline() != b"# START OF DATA - DO NOT MODIFY\n" or proc.stdout.readline() != b"#\n":
                    raise ValueError("invalid archive data marker")
                break
            if not raw:
                raise ValueError("truncated archive metadata")
            line = raw.decode().rstrip("\n")
            link = re.fullmatch(r"(.*?) L (.*)", line)
            row = re.fullmatch(r"(.*?) ([DRS]) (\d+) ([0-7]+) (\d+) (\d+)(?: (.*))?", line)
            if link:
                name, target = map(decode, link.groups())
                safe_relative(name); safe_relative(target)
                hardlinks.append((name, target))
            elif row:
                name, kind, mtime, mode, uid, gid, tail = row.groups()
                name = "." if name == "/" else str(safe_relative(decode(name)))
                path = source / name
                info = path.lstat()
                if stat.S_IMODE(info.st_mode) != int(mode, 8):
                    raise ValueError(f"archive mode differs: {name}")
                if int(info.st_mtime) != int(mtime):
                    raise ValueError(f"archive timestamp differs: {name}")
                if kind == "D" and not stat.S_ISDIR(info.st_mode):
                    raise ValueError(f"archive directory differs: {name}")
                if kind == "S" and (not stat.S_ISLNK(info.st_mode) or os.readlink(path) != tail):
                    raise ValueError(f"archive symlink differs: {name}")
                if kind == "R":
                    size, offset = map(int, tail.split())
                    if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                        raise ValueError(f"archive file differs: {name}")
                    data.append((offset, size, name))
            else:
                raise ValueError(f"unsupported archive record: {line[:160]}")
            if name in seen:
                raise ValueError(f"duplicate archive name: {name}")
            seen.add(name)
        if seen != inventory(source):
            raise ValueError("archive file/directory inventory differs from source")
        for name, target in hardlinks:
            left, right = (source / name).stat(), (source / target).stat()
            if (left.st_dev, left.st_ino) != (right.st_dev, right.st_ino):
                raise ValueError(f"archive hardlink differs: {name}")
        last_notice = time.monotonic()
        for offset, size, name in sorted(data):
            if offset != total:
                raise ValueError(f"archive data offset differs: {name}")
            with (source / name).open("rb") as original:
                remaining = size
                while remaining:
                    chunk = proc.stdout.read(min(4 * 1024**2, remaining))
                    if not chunk or original.read(len(chunk)) != chunk:
                        raise ValueError(f"archive bytes differ: {name}")
                    total += len(chunk)
                    remaining -= len(chunk)
            if time.monotonic() - last_notice > 30:
                print(f"Verified {total / 1024**3:.1f} GiB against originals", flush=True)
                last_notice = time.monotonic()
        if proc.stdout.read(1) or proc.wait() != 0:
            raise ValueError("archive decoder failed or has trailing data")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()
    return {"status": "BYTE_IDENTICAL", "entries": len(seen), "data_bytes": total,
            "archive_sha256": sha(image), "archive_bytes": Path(image).stat().st_size}


def prune_verified(root, image, plan_path):
    root = Path(root).resolve()
    source = root / "experiments/results"
    plan = json.loads(Path(plan_path).read_text())
    paths = [safe_relative(name) for name in plan["remove"]]
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate removal paths")
    tracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).split(b"\0")
    tracked = [os.fsdecode(n) for n in tracked if n]
    for rel in paths:
        path = source / rel
        if rel.parts[0] not in {f"E{i:02}" for i in range(1, 9)} or len(rel.parts) < 2:
            raise ValueError(f"refuse broad removal: {rel}")
        if path.resolve() != path or not path.is_dir():
            raise ValueError(f"unsafe/missing removal directory: {rel}")
        prefix = str(path.relative_to(root)) + "/"
        if any(n.startswith(prefix) for n in tracked):
            raise ValueError(f"refuse tracked source removal: {rel}")
        if any(parent in paths for parent in rel.parents):
            raise ValueError(f"overlapping removal directory: {rel}")
    with quiescent(root) as store:
        proof = verify_image(image, source)
        proof.update(image=str(Path(image).resolve()), source=str(source), remove=plan["remove"])
        report = store / (Path(image).name + ".verified.json")
        if report.exists():
            raise ValueError("verification report already exists; do not replace history")
        report.write_text(json.dumps(proof, indent=2) + "\n")
        with report.open("rb") as handle:
            os.fsync(handle.fileno())
        with Path(image).open("rb") as handle:
            os.fsync(handle.fileno())
        journal = store / (Path(image).name + ".pruned.jsonl")
        with journal.open("x") as log:
            for rel in paths:
                shutil.rmtree(source / rel)
                log.write(json.dumps({"removed": str(rel), "image": str(image)}) + "\n")
                log.flush(); os.fsync(log.fileno())
        return proof


def verified_image(image):
    image = Path(image).resolve()
    proof = json.loads(image.with_name(image.name + ".verified.json").read_text())
    if proof["status"] != "BYTE_IDENTICAL" or sha(image) != proof["archive_sha256"]:
        raise ValueError("archive integrity check failed")
    return proof


def restore(root, image, relative):
    root, image = Path(root).resolve(), Path(image).resolve()
    relative = safe_relative(relative)
    results = root / "experiments/results"
    proof = verified_image(image)
    if proof["source"] != str(results):
        raise ValueError("restore must use the original results root")
    destination = results / relative
    if destination.exists() or destination.is_symlink() or destination.resolve() != destination:
        raise ValueError("restore requires an absent path inside results; never overwrite evidence")
    with quiescent(root) as store:
        staging = Path(tempfile.mkdtemp(prefix=".restore-", dir=store))
        unpacked = staging / "results"
        subprocess.run(["unsquashfs", "-no-progress", "-no-wildcards", "-processors", "4", "-d", str(unpacked),
                        str(image), str(relative)], check=True)
        if not (unpacked / relative).exists():
            raise ValueError("requested path absent from archive")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            raise ValueError("restore destination appeared; keep staging for inspection")
        (unpacked / relative).rename(destination)
        shutil.rmtree(staging)
    if not destination.exists():
        raise ValueError("requested path absent from archive")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("archive", "verify", "prune", "restore"))
    p.add_argument("--image", type=Path, required=True)
    p.add_argument("--plan", type=Path, help="JSON with explicitly reviewed results-relative removal directories")
    p.add_argument("--path", help="results-relative directory to restore")
    a = p.parse_args()
    results = ROOT / "experiments/results"
    if a.action == "archive":
        with quiescent(ROOT) as store:
            if a.image.exists() or a.image.resolve().parent != store.resolve():
                raise ValueError("new archive must be inside results/.storage")
            subprocess.run(["mksquashfs", str(results), str(a.image), "-comp", "zstd", "-Xcompression-level", "3",
                            "-b", "1M", "-processors", "4", "-mem", "512M", "-noappend", "-no-progress",
                            "-one-file-system", "-e", ".storage"], check=True)
    elif a.action == "verify":
        with quiescent(ROOT):
            if a.image.with_name(a.image.name + ".verified.json").exists():
                proof = verified_image(a.image)
                print(json.dumps({"status": "ARCHIVE_CHECKSUM_VALID", "archive_sha256": proof["archive_sha256"]}))
            else:
                print(json.dumps(verify_image(a.image, results), indent=2))
    elif a.action == "prune":
        if not a.plan:
            p.error("prune requires --plan; every removal must be explicit")
        print(json.dumps(prune_verified(ROOT, a.image, a.plan), indent=2))
    else:
        if not a.path:
            p.error("restore requires --path")
        restore(ROOT, a.image, a.path)


if __name__ == "__main__":
    main()
