"""Fingerprint working-tree changes relative to HEAD, independently of staging."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments/support/runner"))
from workspace_paths import changed_source_paths


def snapshot(root):
    records = {}
    for name in changed_source_paths(root, acceptance=True):
        path = root / name
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            records[name] = {"kind": "missing"}
            continue
        if stat.S_ISLNK(mode):
            records[name] = {"kind": "symlink", "target": os.readlink(path)}
        elif stat.S_ISREG(mode):
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            records[name] = {"kind": "file", "executable": bool(mode & 0o111),
                             "sha256": digest.hexdigest()}
        else:
            raise ValueError(f"unsupported source file type: {path}")
    return records


if __name__ == "__main__":
    print(json.dumps(snapshot(Path(sys.argv[1])), sort_keys=True, indent=2))
