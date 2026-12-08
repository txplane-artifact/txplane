#!/usr/bin/env python3
"""Resolve a pinned toolchain and its accompanying notices before installation."""
import argparse
import ctypes
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
REGISTER = ROOT / "sdk-and-tools/prebuilt-tools/toolchain-notices.json"


def package(tool):
    matches = [row for row in json.loads(REGISTER.read_text()) if row.get("id") == tool]
    if len(matches) != 1:
        raise ValueError(f"expected one {tool} entry in {REGISTER}")
    return matches[0]


def verify(path, size, digest):
    if size is not None:
        actual_size = path.stat().st_size
        if actual_size != size:
            raise ValueError(f"size mismatch: {path} (expected {size} bytes, got {actual_size})")
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    actual_digest = hasher.hexdigest()
    if actual_digest != digest:
        raise ValueError(f"SHA-256 mismatch: {path} (expected {digest}, got {actual_digest})")
    return path.resolve()


def fetch(base, dest, size, digest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = base.rstrip("/") + "/" + urllib.parse.quote(dest.name)
    with tempfile.TemporaryDirectory(prefix=".toolchain-", dir=dest.parent) as tmp:
        pending = Path(tmp) / dest.name
        with urllib.request.urlopen(url, timeout=90) as response, pending.open("wb") as output:
            if urllib.parse.urlsplit(response.geturl()).scheme != urllib.parse.urlsplit(base).scheme:
                raise ValueError(f"unexpected protocol on redirect for {dest.name}")
            remaining = size
            while remaining:
                block = response.read(min(1024 * 1024, remaining))
                if not block:
                    break
                output.write(block)
                remaining -= len(block)
            if response.read(1):
                raise ValueError(f"size mismatch: {dest.name} exceeds {size} bytes")
        verify(pending, size, digest)
        os.replace(pending, dest)
    return dest.resolve()


def resolve_assets(tool, archive=None, base=None, cache=None, *, kinds=("notices", "archive")):
    row = package(tool)
    if base:
        source = urllib.parse.urlsplit(base)
        if (source.scheme not in ("https", "file") or source.query or source.fragment
                or source.username or source.password
                or (source.scheme == "https" and not source.hostname)
                or (source.scheme == "file" and
                    (source.netloc not in ("", "localhost") or not source.path.startswith("/")))):
            raise ValueError("asset source must be a fixed HTTPS directory or an absolute local file:// directory")
    default_cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "txplane/toolchains"
    cache_dir = Path(cache) if cache else default_cache

    def locate(kind):
        if not all(row.get(field) for field in (kind, kind + "_bytes", kind + "_sha256")):
            raise ValueError(f"missing {tool} {kind} identity in the release register")
        relative = Path(row[kind])
        size, checksum = row[kind + "_bytes"], row[kind + "_sha256"]
        if archive is not None:
            local = Path(archive)
            if kind == "notices" and "archive" in kinds:
                local = local.with_name(relative.name)
            return verify(local, size, checksum)
        bundled = ROOT / relative
        bundled_available = not base and bundled.is_file()
        if bundled_available and not cache:
            return verify(bundled, size, checksum)
        cached = cache_dir / relative.name
        if cached.exists():
            try:
                return verify(cached, size, checksum)
            except ValueError:
                if not base and not bundled_available:
                    raise
        if bundled_available:
            return verify(bundled, size, checksum)
        if not base:
            raise ValueError(f"missing {relative.name}; set TXPLANE_TOOLCHAIN_BASE_URL to a fixed "
                             f"asset directory or provide the matching files in {cache_dir}")
        return fetch(base, cached, size, checksum)

    return {kind: locate(kind) for kind in kinds}


def source_member(directory, name):
    member = (directory / name).resolve()
    if not member.is_relative_to(directory) or not member.is_file():
        raise ValueError(f"missing or invalid regular source bundle member: {name}")
    return member


def verify_source_bundle(bundle, local=None):
    """Verify the source files shipped together in the release checkout."""
    if not isinstance(bundle, dict):
        raise ValueError("invalid source bundle")
    directory_name = bundle.get("directory")
    if not isinstance(directory_name, str) or not directory_name:
        raise ValueError("missing source bundle directory")
    directory = (ROOT / directory_name).resolve()
    if (Path(directory_name).is_absolute() or ".." in Path(directory_name).parts
            or not directory.is_relative_to(ROOT.resolve())):
        raise ValueError("invalid source bundle directory")
    members, entry = bundle.get("files"), bundle.get("entry")
    if not isinstance(members, list) or not members:
        raise ValueError("empty source bundle")
    checksum_file = bundle.get("checksum_file")
    names = set()
    for name in [checksum_file, *members]:
        if (not isinstance(name, str) or not name or name in (".", "..") or "/" in name
                or "\\" in name or not name.isprintable() or name in names):
            raise ValueError(f"invalid or duplicate source bundle filename: {name!r}")
        names.add(name)
    if not isinstance(entry, str) or (entry != "directory" and entry not in members):
        raise ValueError("source bundle entry must be the directory or a registered file")
    # Only the checksum manifest from this checkout supplies expected digests,
    # including when the caller provides a directory or file from elsewhere.
    manifest = source_member(directory, checksum_file)
    digests = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not match:
            raise ValueError(f"invalid SHA-256 line in {manifest}")
        digest, name = match.groups()
        if name not in members or name in digests:
            raise ValueError(f"unexpected or duplicate source member in {manifest}: {name!r}")
        digests[name] = digest.lower()
    if digests.keys() != set(members):
        raise ValueError(f"missing registered source member in {manifest}")
    if local is not None:
        directory = Path(local)
        if directory.is_file():
            if entry == "directory" or len(members) != 1:
                raise ValueError("supply a directory containing all registered source files")
            return verify(directory, size=None, digest=digests[entry])
    if not directory.is_dir():
        raise FileNotFoundError(f"missing source bundle directory: {directory}")
    directory = directory.resolve()
    for name, digest in digests.items():
        verify(source_member(directory, name), size=None, digest=digest)
    return (directory if entry == "directory" else directory / entry).resolve()


def resolve(tool, archive=None, base=None, cache=None, *, source_only=False):
    if source_only:
        return verify_source_bundle(package(tool).get("source_bundle"), archive)
    return resolve_assets(tool, archive, base, cache)["archive"]


def asset_blobs(git, tree, paths, *, entire_tree=False):
    """Look up regular files at their exact registered paths in a Git tree."""
    args = [*git, "ls-tree", "-z", tree]
    if not entire_tree:
        args.extend(["--", *paths])
    members = {}
    for line in subprocess.check_output(args).split(b"\0")[:-1]:
        header, raw_path = line.split(b"\t", 1)
        mode, kind, oid = header.split()
        path = os.fsdecode(raw_path)
        if mode not in (b"100644", b"100755") or kind != b"blob" or path not in paths:
            raise ValueError(f"unexpected entry in release tree: {path!r}")
        members[path] = oid.decode("ascii")
    if members.keys() != set(paths):
        raise ValueError(f"missing registered assets in release tree {tree}")
    return members


def write_plot_archive(destination, entries):
    """Use the same deterministic tar and gzip headers for local and Git inputs."""
    with (
        destination.open("xb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for name, size, stream in entries:
            member = tarfile.TarInfo(name)
            member.size = size
            tar.addfile(member, stream)


def git_plot_inputs(git, ref):
    manifest = "release/baseline.json"
    manifest_oid = asset_blobs(git, ref, {manifest})[manifest]
    baseline = json.loads(subprocess.check_output([*git, "cat-file", "blob", manifest_oid]))
    inputs = baseline.get("redraw_inputs")
    if not isinstance(inputs, dict) or not inputs:
        raise ValueError("missing registered plot input identities")
    for name in inputs:
        path = Path(name)
        if path.as_posix() != name or path.parts[:1] != ("experiments",) or ".." in path.parts:
            raise ValueError(f"invalid plot input path: {name!r}")
    blobs = asset_blobs(git, ref, inputs)
    for name in sorted(inputs, key=Path):
        data = subprocess.check_output([*git, "cat-file", "blob", blobs[name]])
        if hashlib.sha256(data).hexdigest() != inputs[name]:
            raise ValueError(f"SHA-256 mismatch for plot input: {name}")
        yield name, len(data), io.BytesIO(data)


def asset_ref(batch):
    if not isinstance(batch, dict):
        raise ValueError("invalid asset manifest")
    if "toolchain_ref" in batch:
        ref = batch["toolchain_ref"]
        if not isinstance(ref, str) or not ref.startswith("refs/heads/") or ref == "refs/heads/":
            raise ValueError("invalid toolchain branch ref")
        return ref
    version = batch.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", version):
        raise ValueError("invalid release tag")
    return f"refs/tags/{version}"


def stage_git(remote, output):
    """Fetch the registered Git inputs and publish the five digest-verified files together."""
    batch = json.loads((ROOT / "sdk-and-tools/prebuilt-tools/asset-batch.json").read_text())
    ref = asset_ref(batch)
    from_branch = ref.startswith("refs/heads/")
    if from_branch and subprocess.run(["git", "check-ref-format", ref]).returncode:
        raise ValueError("invalid toolchain branch ref")
    tree = batch.get("attachment_tree" if from_branch else "git_tree")
    if not isinstance(tree, str) or not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise ValueError("invalid pinned asset tree")
    entries = [batch["plot_inputs"]]
    tool_paths = {}
    for tool in ("stage1", "musl"):
        row = package(tool)
        for kind in ("archive", "notices"):
            name = Path(row[kind]).name
            tool_paths[row[kind]] = name
            entries.append({"name": name, "bytes": row[kind + "_bytes"],
                            "sha256": row[kind + "_sha256"]})
    expected = {}
    for entry in entries:
        name = entry["name"]
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) or name in expected
                or type(entry["bytes"]) is not int or entry["bytes"] <= 0
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise ValueError(f"invalid release asset identity: {name!r}")
        expected[name] = entry

    output = Path(output).absolute()
    if os.path.lexists(output):
        raise FileExistsError(f"output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".toolchain-stage-") as tmp:
        repo = Path(tmp) / "objects.git"
        subprocess.run(["git", "init", "--bare", "--quiet", "--object-format=sha1", repo],
                       stdout=sys.stderr, check=True)
        git = ["git", "--git-dir", str(repo), "--literal-pathspecs"]
        subprocess.run([*git, "remote", "add", "--", "assets", remote], check=True)
        subprocess.run([*git, "fetch", "--no-tags", "--depth=1", "--filter=blob:none", "assets", ref],
                       stdout=sys.stderr, check=True)
        fetched = subprocess.check_output([*git, "rev-parse", "FETCH_HEAD"], text=True).strip()
        if not from_branch:
            if fetched != tree or subprocess.check_output([*git, "cat-file", "-t", fetched]) != b"tree\n":
                raise ValueError(f"{ref} does not point directly to the pinned tree {tree}")
            members = asset_blobs(git, tree, expected, entire_tree=True)
        else:
            blobs = asset_blobs(git, fetched, tool_paths)
            members = {tool_paths[path]: oid for path, oid in blobs.items()}
        pending = Path(tmp) / "assets"
        pending.mkdir()
        for name, oid in members.items():
            with (pending / name).open("xb") as file:
                subprocess.run([*git, "cat-file", "blob", oid], stdout=file, check=True)
        if from_branch:
            plot = pending / batch["plot_inputs"]["name"]
            write_plot_archive(plot, git_plot_inputs(git, fetched))
            members[plot.name] = subprocess.check_output([*git, "hash-object", "-w", "--", plot], text=True).strip()
        for name, entry in expected.items():
            verify(pending / name, entry["bytes"], entry["sha256"])
        if from_branch:
            listing = "".join(f"100644 blob {oid}\t{name}\n" for name, oid in sorted(members.items()))
            actual_tree = subprocess.check_output([*git, "mktree"], input=listing, text=True).strip()
            if actual_tree != tree:
                raise ValueError(f"assembled attachments differ from the pinned tree {tree}")

        # Linux renameat2(RENAME_NOREPLACE) also protects a concurrently created empty output directory.
        libc = ctypes.CDLL(None, use_errno=True)
        if not hasattr(libc, "renameat2"):
            raise OSError("atomic staging requires Linux renameat2")
        if libc.renameat2(-100, os.fsencode(pending), -100, os.fsencode(output), 1) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(output))
    return output.resolve().as_uri()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    name = commands.add_parser("name", help="print the registered archive filename")
    name.add_argument("tool", choices=("stage1", "musl"))
    stage = commands.add_parser("stage-git", help="stage the five registered assets from Git")
    stage.add_argument("--remote", required=True, help="Git repository containing the registered asset refs")
    stage.add_argument("--output", required=True, type=Path, help="new directory for the verified files")
    for command, help_text in (("resolve", "verify the archive and companion notices"),
                               ("resolve-source", "verify the checked-in toolchain source release"),
                               ("resolve-notices", "verify only the companion notices")):
        get = commands.add_parser(command, help=help_text)
        get.add_argument("tool", choices=("stage1", "musl"))
        get.add_argument("--archive", type=Path, help="local file or source release directory; binaries need adjacent notices")
        get.add_argument("--base-url", default=os.environ.get("TXPLANE_TOOLCHAIN_BASE_URL"))
        get.add_argument("--cache-dir", type=Path, default=os.environ.get("TXPLANE_TOOLCHAIN_CACHE"))
    args = parser.parse_args()
    try:
        if args.command == "stage-git":
            print(stage_git(args.remote, args.output))
            return
        if args.command == "name":
            print(Path(package(args.tool)["archive"]).name)
            return
        if args.command == "resolve-notices":
            path = resolve_assets(args.tool, args.archive, args.base_url, args.cache_dir,
                                  kinds=("notices",))["notices"]
        else:
            path = resolve(args.tool, args.archive, args.base_url, args.cache_dir,
                           source_only=args.command == "resolve-source")
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"toolchain assets: Git exited with status {error.returncode}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"toolchain assets: {error}\n")
    print(path)


if __name__ == "__main__":
    main()
