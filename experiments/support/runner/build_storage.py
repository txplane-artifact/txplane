"""Read-only source provenance and atomic artifact caches; never cache verdicts.

The older checkout/pruning helpers remain for reading and maintaining historical
experiments. New E01/E02/E03 builds use the live sources and isolated outputs.
"""
from contextlib import contextmanager
from functools import lru_cache
import fcntl
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
import subprocess
import tempfile

from workspace_paths import GENERATED_EXCLUDES, RELEASE_MAINTENANCE, check_index_flags


def _sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _source_name(name):
    return not {"out", "target", "__pycache__"}.intersection(Path(name).parts) and not prebuilt_payload(name)


@lru_cache(maxsize=8)
def git_source_inventory(root, commit, paths=None):
    """Read Git file hashes and modes, including the content behind symlinks."""
    git = ["git", "-C", str(root)]
    rows = subprocess.check_output([*git, "ls-tree", "-rz", "--full-tree", commit])
    entries = {}
    for row in rows.split(b"\0"):
        if row:
            identity, name = row.split(b"\t", 1)
            mode, kind, oid = identity.decode().split()
            if kind == "blob":
                entries[os.fsdecode(name)] = (mode, oid)
    names = [name for name in (entries if paths is None else paths) if name in entries and _source_name(name)]
    ids = sorted({entries[name][1] for name in names})
    raw = subprocess.check_output([*git, "cat-file", "--batch"], input=b"".join(oid.encode() + b"\n" for oid in ids))
    blobs = {}
    offset = 0
    for oid in ids:
        end = raw.index(b"\n", offset)
        header = raw[offset:end].split()
        if len(header) != 3 or header[:2] != [oid.encode(), b"blob"]:
            raise ValueError("invalid Git blob response")
        start = end + 1
        offset = start + int(header[2])
        if raw[offset:offset+1] != b"\n":
            raise ValueError("truncated Git blob")
        blobs[oid] = raw[start:offset]
        offset += 1

    def contents(name, seen=()):
        if name not in entries or name in seen:
            raise ValueError("missing or cyclic source link")
        mode, oid = entries[name]
        if oid not in blobs:
            blobs[oid] = subprocess.check_output([*git, "cat-file", "blob", oid])
        data = blobs[oid]
        if mode != "120000":
            return data
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), os.fsdecode(data)))
        if resolved.startswith(("/", "../")) or resolved == "..":
            raise ValueError("external source link")
        return contents(resolved, (*seen, name))

    files, layout = {}, {}
    for name in names:
        mode, oid = entries[name]
        files[name] = hashlib.sha256(contents(name)).hexdigest()
        layout[name] = dict(mode=mode, target=os.fsdecode(blobs[oid]) if mode == "120000" else None)
    return files, layout


def _maintenance_at_head(root):
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "-q", "HEAD"],
                          stdout=subprocess.PIPE, text=True)
    if head.returncode == 1:  # A new repository has no committed maintenance entries yet.
        return {}, {}
    head.check_returncode()
    return git_source_inventory(str(root), head.stdout.strip(), RELEASE_MAINTENANCE)


def source_identity(root):
    root = Path(root).resolve()
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "--cached", "--others",
                                     "--exclude-standard", *GENERATED_EXCLUDES, "-z"])
    # Retain the committed maintenance entries so clean, archived source maps
    # keep the same format and compare exactly with the immutable Git tree.
    committed, _ = _maintenance_at_head(root)
    result = committed.copy()
    directories = tuple(name + "/" for name in committed if (root / name).is_dir() and not (root / name).is_symlink())
    for name in sorted({os.fsdecode(n) for n in names.split(b"\0") if n} - set(RELEASE_MAINTENANCE)):
        if directories and name.startswith(directories):
            raise ValueError(f"source path conflicts with a committed release-maintenance file: {name}")
        path = root / name
        if _source_name(name) and path.is_symlink() and not path.is_file():
            raise ValueError(f"source symlink must name an existing file: {name}")
        if _source_name(name) and path.is_file():
            if not path.resolve().is_relative_to(root):
                raise ValueError(f"external source symlink: {name}")
            result[name] = _sha(path)
    return result


def source_layout(root, files=None):
    """Bind modes and links for a file mapping or an iterable of source names."""
    root = Path(root).resolve()
    names = set(source_identity(root) if files is None else files)
    maintenance = names.intersection(RELEASE_MAINTENANCE)
    committed = _maintenance_at_head(root)[1] if maintenance else {}
    result = {name: committed[name] for name in maintenance & committed.keys()}
    for name in sorted(names - result.keys()):
        path = root / name
        if Path(name).is_absolute() or ".." in Path(name).parts or not path.resolve().is_relative_to(root):
            raise ValueError(f"invalid source layout path: {name}")
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            if not path.is_file():
                raise ValueError(f"source link is not a file: {name}")
            result[name] = dict(mode="120000", target=os.readlink(path))
        elif stat.S_ISREG(mode):
            result[name] = dict(mode="100755" if mode & stat.S_IXUSR else "100644", target=None)
        else:
            raise ValueError(f"unsupported source type: {name}")
    return result


def tracked_patch(root, names):
    """Produce a replayable patch for exactly these tracked paths."""
    chunks = []
    # Archives contain tens of thousands of files. Limit argv even when all of
    # them changed. Git already returned the names in diff order.
    start = 0
    while start < len(names):
        end, size = start, 0
        while end < len(names) and size < 64 * 1024:
            size += len(os.fsencode(names[end])) + 16
            end += 1
        chunks.append(subprocess.check_output(["git", "-C", str(root), "--literal-pathspecs", "diff", "--binary",
                                         "--no-ext-diff", "--no-renames", "HEAD", "--", *names[start:end]]))
        start = end
    return b"".join(chunks)


def record_source(root, destination, files=None):
    """Record HEAD plus an applicable binary patch, including untracked sources.

    git diff compares HEAD to the working tree, including staged modifications;
    it does not update the user's index or create a private Git commit.
    """
    root, destination = Path(root).resolve(), Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    check_index_flags(root)
    files = source_identity(root) if files is None else files
    layout = source_layout(root, files)
    base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    tracked = {os.fsdecode(n) for n in subprocess.check_output(
        ["git", "-C", str(root), "ls-tree", "-r", "--name-only", "-z", "HEAD"]).split(b"\0") if n}
    changed = subprocess.check_output(["git", "-C", str(root), "diff", "--name-only", "--no-renames",
                                       "--no-ext-diff", "-z", "HEAD"]).split(b"\0")
    names = [name for raw in changed if raw and (name := os.fsdecode(raw)) in tracked
             and name not in RELEASE_MAINTENANCE and _source_name(name)]
    # Literal pathspecs handle source names containing glob/pathspec characters.
    # Staging must not change source identity. Compare HEAD paths without
    # rename detection, then append every HEAD-new path in the same order,
    # whether Git currently regards that file as staged or untracked.
    chunks = [tracked_patch(root, names)]
    for name in sorted(set(files) - tracked):
        diff = subprocess.run(["git", "diff", "--no-index", "--binary", "--no-ext-diff", "--", "/dev/null", name],
                              cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if diff.returncode not in (0, 1):
            raise ValueError(f"cannot record untracked source patch: {name}")
        chunks.append(diff.stdout)
    patch = b"".join(chunks)
    if source_identity(root) != files or source_layout(root, files) != layout or subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() != base:
        raise ValueError("source changed while recording provenance")
    record = dict(schema="txplane.source-provenance.v1", files=files, layout=layout, base_commit=base,
                  dirty=bool(patch), patch_sha256=hashlib.sha256(patch).hexdigest())
    with (destination / "source.patch").open("xb") as stream:
        stream.write(patch)
    with (destination / "source.json").open("x") as stream:
        json.dump(record, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
    return record


def verify_provenance(destination):
    destination = Path(destination)
    record = json.loads((destination / "source.json").read_text())
    if record.get("schema") != "txplane.source-provenance.v1" or not record.get("files"):
        raise ValueError("invalid source provenance")
    if _sha(destination / "source.patch") != record.get("patch_sha256"):
        raise ValueError("source patch changed")
    for name, checksum in record["files"].items():
        if Path(name).is_absolute() or ".." in Path(name).parts or not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError("invalid source inventory")
    layout = record.get("layout")
    if not isinstance(layout, dict) or layout.keys() != record["files"].keys():
        raise ValueError("source layout inventory differs")
    for entry in layout.values():
        if not isinstance(entry, dict) or set(entry) != {"mode", "target"} or entry["mode"] not in {"100644", "100755", "120000"}:
            raise ValueError("invalid source layout")
        if entry["mode"] == "120000":
            if not isinstance(entry["target"], str) or not entry["target"] or "\0" in entry["target"]:
                raise ValueError("invalid source symlink target")
        elif entry["target"] is not None:
            raise ValueError("regular source file has a link target")
    return record


def seal_inputs(root, destination, names, files):
    root, destination = Path(root).resolve(), Path(destination)
    result = {}
    for name in sorted(set(names)):
        if name not in files or Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError(f"unregistered validation input: {name}")
        original, target = root / name, destination / name
        if not original.resolve().is_relative_to(root):
            raise ValueError(f"external validation input: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream, original.open("rb") as source:
            shutil.copyfileobj(source, stream)
        if _sha(target) != files[name]:
            raise ValueError(f"validation input changed while sealing: {name}")
        result[name] = files[name]
    verify_inputs(destination, result)
    return result


def verify_inputs(destination, expected):
    destination = Path(destination)
    paths = list(destination.rglob("*"))
    if any(path.is_symlink() for path in paths):
        raise ValueError("validation inputs may not contain symlinks")
    actual = {path.relative_to(destination).as_posix(): _sha(path) for path in paths if path.is_file()}
    if actual != expected:
        raise ValueError("validation input inventory changed")


def tool_identity(report):
    report = json.loads(json.dumps(report))
    for tool in report["toolchains"].values():
        tool.get("config", {}).pop("path", None)
    return {key: report[key] for key in ("toolchains", "linker")}


def cache_key(recipe, inputs, tools, options, source_layout=None):
    value = dict(recipe=recipe, inputs=inputs, tools=tools, options=options)
    if source_layout is not None:
        value["source_layout"] = source_layout
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@contextmanager
def artifact_cache(path, validate, *, reuse=None, recover_corrupt=True):
    """Publish a complete verified cache atomically; failed builds cannot hit.

    Experiment preparation can quarantine a corrupt entry and rebuild it.
    Immutable consumers and measurement windows surface the original error.
    The lock serializes builders of the same key.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    from experiment_timing import stage as timing_stage
    with timing_stage('Artifact search, verification, and preparation',str(path),paths=[path],recursive=True) as timing:
        with path.with_name(path.name + ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if path.exists() or path.is_symlink():
                try:
                    if path.is_symlink() or not path.is_dir():
                        raise ValueError("invalid artifact cache directory")
                    validate(path)
                except (ValueError, KeyError, FileNotFoundError, AssertionError):
                    if not recover_corrupt or os.environ.get('TXPLANE_ARTIFACT_POLICY') == 'reuse-only':
                        raise
                    # Keep a broken build for inspection without reusing its bytes.
                    import uuid
                    path.rename(path.with_name("." + path.name + ".invalid-" + uuid.uuid4().hex))
                else:
                    timing["status"] = "HIT: inputs/products verified"
                    yield path, True
                    return
            with tempfile.TemporaryDirectory(prefix="." + path.name + "-", dir=path.parent) as temporary:
                stage = Path(temporary) / "artifacts"
                stage.mkdir()
                imported = bool(reuse and reuse(stage))
                if not imported and os.environ.get('TXPLANE_ARTIFACT_POLICY') == 'reuse-only':
                    raise ValueError('artifact missing before measurement; prepare it before concurrent sampling: '+str(path))
                timing["status"] = "HIT: verified legacy compiler inputs/products" if imported else "MISS: build required"
                yield stage, imported
                validate(stage)
                stage.rename(path)


def prebuilt_payload(name):
    path = Path(name)
    base = Path("sdk-and-tools/prebuilt-tools")
    return path.is_relative_to(base) and (
        path.is_relative_to(base / "stage1") or path.name.endswith(".tar.gz")
    )


def checkout_commands(source):
    # Preflight verifies the installed compilers/linker before any build. Keep
    # the installer script, not another copy of its archives and unused sysroot.
    prefix = ["git", "-C", str(source)]
    return [prefix + ["sparse-checkout", "set", "--no-cone", "/*",
                      "!/sdk-and-tools/prebuilt-tools/stage1/",
                      "!/sdk-and-tools/prebuilt-tools/*.tar.gz"],
            prefix + ["checkout", "--quiet", "HEAD"]]


def prune_compiler_outputs(source):
    """Preserve source, out/, evidence under target/, and standalone artifacts.

    Only Cargo profile directories in a marked Cargo cache are disposable.
    In particular, deleting every directory named target would erase gate logs.
    Call after copying and sealing the actual driver/ELF/BPA artifacts.
    """
    source = Path(source).resolve()
    tracked = [os.fsdecode(n) for n in subprocess.check_output(
        ["git", "-C", str(source), "ls-files", "-z"]).split(b"\0") if n]
    removed = []
    profiles = {"debug", "release", "release-lto"}
    for base, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = [d for d in dirs if d not in {".git", "prebuilt-tools", "out"}
                   and not (Path(base) / d).is_symlink()]
        cache = Path(base)
        if ".rustc_info.json" not in files and "CACHEDIR.TAG" not in files:
            continue
        candidates = [cache / d for d in dirs if d in profiles]
        for d in dirs:
            if d.startswith(("riscv32", "riscv64", "x86_64", "aarch64")):
                candidates.extend(cache / d / p for p in profiles
                                  if (cache / d / p).is_dir())
        for path in candidates:
            if path.is_symlink() or not path.resolve().is_relative_to(source):
                raise ValueError(f"compiler cache path escaped: {path}")
            relative = str(path.relative_to(source))
            if any(n == relative or n.startswith(relative + "/") for n in tracked):
                raise ValueError(f"refuse to prune tracked files: {path}")
            shutil.rmtree(path)
            removed.append(relative)
        dirs[:] = [d for d in dirs if (cache / d).exists()]
    return removed
