"""Small generated Cargo workspaces; original guest sources remain read-only.

The installed metadata compiler resolves out/ and deps/ beside Cargo.toml.
Only those manifests/configuration are materialized in the build directory;
Rust sources and build scripts are references to the current checkout.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


_PATH = re.compile(r'''\bpath\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')''')


def _manifest(source, destination, members):
    section = ""
    lines = []
    for line in source.read_text().splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("["):
            section = stripped.split("#", 1)[0].strip().strip("[]")
        if any(part in section.split(".") for part in ("dependencies", "dev-dependencies", "build-dependencies", "patch", "replace")):
            def relocate(match):
                original = tomllib.loads("path = " + match[1])["path"]
                resolved = (source.parent / original).resolve(strict=True)
                return "path = " + json.dumps(str(members.get(resolved, resolved)))
            line = _PATH.sub(relocate, line)
        lines.append(line)
    text = "".join(lines)
    tomllib.loads(text)
    destination.write_text(text)


def prepare_guest(root, guest, destination):
    """Create an output workspace for explicit Cargo members in E01/E02.

    Return its absolute root. Pass that root as WORKSPACE_ROOT to the shared
    module Makefile; SDK_ROOT continues to point at the original checkout.
    Cargo --locked uses a copied lockfile and never rewrites the source lock.
    """
    root, guest, destination = map(lambda p: Path(p).resolve(), (root, guest, destination))
    if not guest.is_relative_to(root) or destination.is_relative_to(guest) or guest.is_relative_to(destination):
        raise ValueError("guest inputs and build workspace must be separate")
    abi = "sdk-and-tools/crates/abi-deps/0x1/package.abi"
    tracked = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", abi],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if not tracked or not (root / abi).is_file():
        raise ValueError("tracked runtime ABI is required; ignored runtime/out fallback is not an experiment input")
    workspace = tomllib.loads((guest / "Cargo.toml").read_text())["workspace"]
    names = workspace["members"]
    if not names or len(set(names)) != len(names):
        raise ValueError("guest workspace must have unique explicit members")
    members = {}
    for name in names:
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or any(c in name for c in "*?["):
            raise ValueError("guest workspace requires explicit relative member paths")
        original = (guest / name).resolve(strict=True)
        if not original.is_relative_to(guest) or not (original / "Cargo.toml").is_file():
            raise ValueError("guest workspace member escapes source inputs")
        members[original] = destination / name
    template = root / "contract-examples/txplane_foundation_acceptance"
    names = (os.fsdecode(name) for name in subprocess.check_output([
        "git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
        str(guest.relative_to(root)), str(template.relative_to(root)),
    ]).split(b"\0") if name)
    recorded = {root / name for name in names if (root / name).is_file()}
    destination.mkdir(parents=True, exist_ok=False)
    _manifest(guest / "Cargo.toml", destination / "Cargo.toml", members)
    shutil.copyfile(guest / "Cargo.lock", destination / "Cargo.lock")
    for name in (".cargo", ".platform", "rust-toolchain.toml"):
        source = guest / name
        selected = {path for path in recorded if path == source or path.is_relative_to(source)}
        if not selected:
            source = template / name
            selected = {path for path in recorded if path == source or path.is_relative_to(source)}
        if not selected:
            raise ValueError(f"missing recorded guest build configuration: {name}")
        for path in selected:
            target = destination / name / path.relative_to(source) if source.is_dir() else destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    excluded = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".git", ".cargo", ".platform", "out", "target", "target-gen-meta", "deps", "__pycache__"}
    for original, target in members.items():
        target.mkdir(parents=True, exist_ok=True)
        _manifest(original / "Cargo.toml", target / "Cargo.toml", members)
    # Link individual recorded inputs. Linking src/ wholesale would expose
    # ignored generated files to Cargo without including them in provenance.
    # Shared include!("../../../guest.rs") inputs retain the same relative path.
    for path in sorted(recorded):
        if not path.is_relative_to(guest):
            continue
        relative = path.relative_to(guest)
        if excluded.intersection(relative.parts):
            continue
        if not path.resolve().is_relative_to(root):
            raise ValueError(f"guest input symlink escapes checkout: {path}")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(path)
    return destination
