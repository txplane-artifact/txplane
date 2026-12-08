#!/usr/bin/env python3
"""Check observed backends, independently of the existing semantic gates.

Every supplied file/directory must contain execution evidence. Directories are
per-run log roots, never shared historical results or compiler caches.
"""
import argparse
import json
import re
from pathlib import Path


def check(backend, paths, kind="vm"):
    prefix = "TXPLANE_MEMORY_BACKEND " if kind == "vm" else "TXPLANE_LOADGEN_RESULT "
    sources = []
    for root in map(Path, paths):
        files = sorted(root.rglob("*.log")) if root.is_dir() else [root]
        count = 0
        for path in files:
            for line in path.read_text(errors="replace").splitlines(keepends=True):
                # Direct stderr writes can interrupt stdout at any byte, even
                # inside a test name or after its status. Inspect every record.
                marker = re.search(re.escape(prefix.rstrip()) + r"(?=\s|$)", line)
                if marker is None:
                    continue
                line = line[marker.start():]
                if not line.startswith(prefix) or not line.endswith("\n"):
                    raise ValueError(f"{path}: incomplete backend evidence: {line!r}")
                fields = {}
                for word in line[len(prefix):].split():
                    if "=" not in word:
                        raise ValueError(f"{path}: malformed backend evidence field {word}")
                    key, value = word.split("=", 1)
                    if not key or not value or key in fields:
                        raise ValueError(f"{path}: invalid or duplicate backend evidence field {key}")
                    fields[key] = value
                if kind == "vm":
                    if (fields.get("requested"), fields.get("actual"), fields.get("ready")) != (backend, backend, "1"):
                        raise ValueError(f"{path}: backend mismatch/not ready: {line}")
                elif (fields.get("status") != "PASS" or fields.get("memory_backend") != backend
                      or fields.get("fallback_count") != "0" or int(fields.get("native_instructions", "0")) <= 0):
                    raise ValueError(f"{path}: unverified loadgen backend: {line}")
                count += 1
        if count == 0 or (kind == "loadgen" and count != 1):
            raise ValueError(f"{root}: expected {'one' if kind == 'loadgen' else 'nonzero'} backend evidence, got {count}")
        sources.append({"path": str(root), "records": count})
    if not sources:
        raise ValueError("no evidence sources")
    return {"status": "PASS", "memory_backend": backend, "kind": kind, "sources": sources}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", required=True, choices=("software-mmu", "host-mmu"))
    parser.add_argument("--kind", default="vm", choices=("vm", "loadgen"))
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        result = check(args.backend, args.paths, args.kind)
    except (ValueError, OSError) as error:
        print(json.dumps({"status": "FAIL", "memory_backend": args.backend, "error": str(error)}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
