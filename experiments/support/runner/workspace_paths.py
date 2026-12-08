"""Locate the checkout and distinguish release housekeeping from experiment inputs."""
import argparse
from pathlib import Path
import os
import hashlib
import stat
import subprocess
import sys


# These files are consumed by release maintenance only. In particular the
# toolchain catalog, ABI locks, workloads and archived data are not exclusions.
RELEASE_MAINTENANCE = (
    "experiments/publication/.gitignore",
    "release/README.md",
    "release/check-content.py",
    "release/content-exceptions.tsv",
)


# Git applies --exclude only to untracked entries in ls-files. Tracked edits,
# including edits at these paths, remain visible to status and diff.
GENERATED_EXCLUDES = (
    "--exclude=/target/",
    "--exclude=/contract-examples/**/target/",
    "--exclude=/contract-examples/**/target-gen-meta/",
    "--exclude=/contract-examples/**/deps/0x1/",
    # Bundle/module outputs and the dependency fragments written by Make.
    "--exclude=/contract-examples/*/out/",
    "--exclude=/contract-examples/*/modules/*/out/",
    "--exclude=/contract-examples/*/.make/module-deps.*.mk",
    "--exclude=**/__pycache__/*.pyc",
)


# Additional outputs written by the native acceptance scripts. Keep these
# separate from the experiment policy; both policies exclude untracked files
# only. Every acceptance status/content/snapshot check uses this same list.
ACCEPTANCE_GENERATED_EXCLUDES = (
    "--exclude=/kernel/kernel.elf",
    # This exception names a file, not a directory containing source inputs.
    "--exclude=!/kernel/kernel.elf/",
    "--exclude=/contract-examples/txplane_t7_entryprobe/security-modules/out/",
)


def filter_status(status, separator):
    # Read complete records. An exclusion also used as a directory name must
    # never hide a new file below it. Git quotes newlines in line-based output.
    return b"".join(row + separator for row in status.split(separator)
                    if row and os.fsdecode(row[3:]) not in RELEASE_MAINTENANCE)


def check_index_flags(root):
    git = ["git", "-C", str(root)]
    entries = subprocess.check_output([*git, "ls-files", "--stage", "-v", "-z"])
    for entry in entries.split(b"\0"):
        if not entry or not (entry[:1].islower() or entry.startswith(b"S ")):
            continue
        header, raw_name = entry.split(b"\t", 1)
        _, mode, oid, stage = header.split()
        name = os.fsdecode(raw_name)
        if name in RELEASE_MAINTENANCE:
            continue
        path = Path(root) / name
        try:
            bits = path.lstat().st_mode
            if stat.S_ISLNK(bits):
                data = os.fsencode(os.readlink(path))
                actual_mode = b"120000"
            elif stat.S_ISREG(bits):
                data = path.read_bytes()
                actual_mode = b"100755" if bits & stat.S_IXUSR else b"100644"
            else:
                raise ValueError("unsupported file type with hidden index flags: " + name)
        except FileNotFoundError as error:
            raise ValueError("missing file with hidden index flags: " + name) from error
        algorithm = "sha256" if len(oid) == 64 else "sha1"
        blob = hashlib.new(algorithm, b"blob " + str(len(data)).encode() + b"\0")
        blob.update(data)
        if stage != b"0" or actual_mode != mode or blob.hexdigest().encode() != oid:
            raise ValueError("source differs from index with hidden index flags: " + name)


def untracked_source_files(root, *, nul=False, acceptance=False):
    excludes = GENERATED_EXCLUDES + (ACCEPTANCE_GENERATED_EXCLUDES if acceptance else ())
    return subprocess.check_output([
        "git", "--no-optional-locks", "-C", str(root), "ls-files", "--others",
        "--exclude-standard", *excludes, *(["-z"] if nul else [])])


def changed_source_paths(root, *, acceptance=False):
    """Working-tree content relative to HEAD, independent of index staging."""
    check_index_flags(root)
    tracked = subprocess.check_output([
        "git", "--no-optional-locks", "-C", str(root), "diff", "--no-ext-diff",
        "--no-renames", "--name-only", "-z", "HEAD", "--"])
    untracked = untracked_source_files(root, nul=True, acceptance=acceptance)
    return sorted({os.fsdecode(name) for name in (tracked + untracked).split(b"\0")
                   if name and os.fsdecode(name) not in RELEASE_MAINTENANCE})


def experiment_status(root, *, nul=False, acceptance=False):
    """Disable rename detection so each protected side is reported separately."""
    check_index_flags(root)
    options = ["-z"] if nul else []
    git = ["git", "--no-optional-locks", "-C", str(root)]
    tracked = subprocess.check_output([*git, "status", "--porcelain=v1", "--no-renames",
                                       "--untracked-files=no", *options])
    untracked = untracked_source_files(root, nul=nul, acceptance=acceptance)
    separator = b"\0" if nul else b"\n"
    entries = b"".join(b"?? " + name + separator for name in untracked.split(separator) if name)
    return filter_status(tracked + entries, separator)


def repository_root(script):
    return next((p for p in Path(script).resolve().parents
                 if (p/"Cargo.toml").is_file() and (p/"chain/txplane-chain/Cargo.toml").is_file()), None)


def require_root(script):
    root = repository_root(script)
    # Stage-0 synthetic fixture tests intentionally copy only experiments/,
    # without a chain checkout. Keep that exact source layout supported;
    # production perf still requires the real repository cooperative lock.
    path = Path(script).resolve()
    if root is None and path.parent.parts[-3:] == ("experiments", "support", "runner"):
        return path.parents[3]
    if root is None:
        raise ValueError("run inside a TxPlane checkout; archived tools do not imply a private repository")
    return root


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", type=Path, metavar="ROOT",
                        help="inspect a checkout using the shared generated-output and index checks")
    parser.add_argument("--acceptance", action="store_true",
                        help="include the native acceptance scripts' generated outputs")
    args = parser.parse_args()
    if args.acceptance and args.status is None:
        parser.error("--acceptance requires --status")
    try:
        # No arguments retains the maintenance-only stdin filter used by
        # existing shell consumers. --status uses the same policy as Python.
        status = (experiment_status(args.status, acceptance=args.acceptance) if args.status is not None else
                  filter_status(sys.stdin.buffer.read(), b"\n"))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("source status check failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
    sys.stdout.buffer.write(status)
