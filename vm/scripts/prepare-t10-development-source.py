#!/usr/bin/env python3
"""Capture tracked edits/deletions and untracked source in a private Git commit.

The caller's HEAD, index and worktree are never changed. Untracked generated
outputs are not copied; tracked edits are always included, even at output paths.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'experiments/support/runner'))
from workspace_paths import changed_source_paths


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])


def changes(root):
    result = {}
    for relative in changed_source_paths(root, acceptance=True):
        path = root / relative
        if path.is_symlink():
            value = ['symlink', os.readlink(path)]
        elif path.is_file():
            value = ['file', path.stat().st_mode & 0o777, hashlib.sha256(path.read_bytes()).hexdigest()]
        elif not path.exists():
            value = ['deleted']
        else:
            raise ValueError('unsupported source path: ' + relative)
        result[relative] = value
    return result


def checkout(root, destination, commit):
    """Refresh only a helper-owned checkout, retaining ignored Cargo targets."""
    marker = destination / '.git/txplane-checkout-owner'
    if destination.exists():
        if not marker.is_file() or marker.read_text() != str(root.resolve()):
            raise ValueError('refusing to reuse an unowned checkout: ' + str(destination))
    else:
        subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(root), str(destination)], check=True)
        marker.write_text(str(root.resolve()))
    # Shared clone objects remain available through the source's alternate.
    git(destination, 'checkout', '--quiet', '--force', '--detach', commit)


def snapshot(root, destination, reuse=False):
    parent = git(root, 'rev-parse', 'HEAD').decode().strip()
    before = changes(root)
    saved = destination / '.git/txplane-development-inputs.json'
    if destination.exists() and not reuse:
        raise ValueError('snapshot destination already exists')
    if reuse and saved.is_file():
        previous = json.loads(saved.read_text())
        owner = destination / '.git/txplane-checkout-owner'
        if (owner.is_file() and owner.read_text() == str(root.resolve())
                and previous['source_head'] == parent and previous['changes'] == before
                and git(destination, 'rev-parse', 'HEAD').decode().strip() == previous['snapshot_commit']
                and not changes(destination)):
            return previous | {'reused': True}
    checkout(root, destination, parent)
    for relative, value in before.items():
        source, target = root / relative, destination / relative
        # Do not follow a tracked directory symlink into the caller's tree.
        if not target.parent.resolve().is_relative_to(destination.resolve()):
            raise ValueError('source path escapes snapshot: ' + relative)
        if target.is_symlink() or target.is_file():
            target.unlink()
        if value[0] == 'deleted':
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if value[0] == 'symlink':
            target.symlink_to(value[1])
        else:
            shutil.copy2(source, target)
    if changes(root) != before or git(root, 'rev-parse', 'HEAD').decode().strip() != parent:
        raise ValueError('source changed while preparing development snapshot; retry')
    if changes(destination) != before:
        raise ValueError('development snapshot content does not match captured inputs')
    # Reused checkouts can retain untracked build outputs. Stage only captured
    # inputs, including deletions, rather than accidentally committing caches.
    if before:
        git(destination, '--literal-pathspecs', 'add', '-A', '--', *before)
    git(destination, '-c', 'user.name=TxPlane development snapshot',
        '-c', 'user.email=txplane-snapshot@example.invalid', '-c', 'commit.gpgsign=false',
        '-c', 'core.hooksPath=/dev/null', 'commit', '--quiet', '--allow-empty',
        '-m', 'Private T10 development source snapshot')
    report = dict(source_root=str(root), source_head=parent,
                snapshot_commit=git(destination, 'rev-parse', 'HEAD').decode().strip(),
                source_dirty=int(bool(before)), changes=before, reused=False)
    saved.write_text(json.dumps(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--reuse', action='store_true')
    parser.add_argument('--checkout-commit')
    args = parser.parse_args()
    if args.checkout_commit:
        checkout(args.source_root.resolve(), args.destination.resolve(), args.checkout_commit)
        return
    if not args.report:
        parser.error('--report is required for a development snapshot')
    report = snapshot(args.source_root.resolve(), args.destination.resolve(), args.reuse)
    args.report.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
