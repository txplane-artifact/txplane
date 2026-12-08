"""Build Fib with workspace-relative Cargo identities for its local dependencies."""

import fcntl
import os
from pathlib import Path
import subprocess
import sys

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


MODULE = Path(__file__).resolve().parent
EXAMPLE = MODULE.parents[1]
REPO = EXAMPLE.parents[1]


def update(path, contents):
    if not path.is_file() or path.read_text() != contents:
        path.write_text(contents)


def link(path, source):
    target = os.path.relpath(source, path.parent)
    if not path.is_symlink():
        path.symlink_to(target)
    elif os.readlink(path) != target:
        raise RuntimeError(f"Unexpected build link {path}")


def manifests(view, member):
    workspace = (EXAMPLE / "Cargo.toml").read_text()
    expected = tomllib.loads(workspace)
    expected["workspace"].setdefault("exclude", []).append("repo")
    workspace = workspace.replace("[workspace]", '[workspace]\nexclude = ["repo"]', 1)
    if tomllib.loads(workspace) != expected:
        raise ValueError("Cannot isolate Fib's dependency workspaces")

    manifest = (MODULE / "Cargo.toml").read_text()
    expected = tomllib.loads(manifest)
    # Change only local dependency declarations, including target-specific
    # ones. Verify the parsed result so an unfamiliar TOML spelling fails closed.
    for table in (expected, *expected.get("target", {}).values()):
        for kind in ("dependencies", "build-dependencies", "dev-dependencies"):
            for dep in table.get(kind, {}).values():
                if not isinstance(dep, dict) or "path" not in dep:
                    continue
                old = dep["path"]
                source = (MODULE / old).resolve(strict=True).relative_to(REPO)
                dep["path"] = os.path.relpath(view / "repo" / source, member)
                for quote in ('"', "'"):
                    manifest = manifest.replace(quote + old + quote, quote + dep["path"] + quote)
    if tomllib.loads(manifest) != expected:
        raise ValueError("Cannot rebase Fib's local dependency paths")
    update(view / "Cargo.toml", workspace)
    update(member / "Cargo.toml", manifest)


def main():
    # Cargo hashes absolute paths for local crates outside the workspace. A
    # private build view keeps their package identities below one root while
    # the editable workspace and its dependency workspaces stay intact.
    view = EXAMPLE / ".make/fib-cargo"
    member = view / "modules/fib"
    member.mkdir(parents=True, exist_ok=True)
    with (view / "build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        link(view / "repo", REPO)
        link(view / ".platform", EXAMPLE / ".platform")
        link(view / "Cargo.lock", EXAMPLE / "Cargo.lock")
        # Preserve the ordinary default target directory and any Cargo config
        # overrides. Run from the caller's directory so its flags still work.
        if not os.environ.get("CARGO_TARGET_DIR"):
            (EXAMPLE / "target").mkdir(exist_ok=True)
        link(view / "target", EXAMPLE / "target")
        for name in ("src", "build.rs", "deps", "out"):
            link(member / name, MODULE / name)

        manifests(view, member)
        driver = REPO / "sdk-and-tools/crates/txplane-build/scripts/cargo_module.py"
        args = sys.argv[1:] + ["--manifest-path", str(member / "Cargo.toml")]
        if "--locked" not in args:
            args.append("--locked")
        return subprocess.run([sys.executable, str(driver), *args]).returncode


if __name__ == "__main__":
    sys.exit(main())
