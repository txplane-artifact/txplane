#!/usr/bin/env python3
"""Durable local archive publication, full offline check and append-only catalog.

Explicit storage only; no cron activation, remote upload or history pruning.
Failed copies/checks remain .pending-* and never appear as verified archives.
fsync is local durability, NOT off-machine backup or a reproducible rebuild.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from delivery_archive import export
from long_run import file_sha
from process_budget import run
from t6_scan import read, require, write_new


def sync_tree(root):
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "durable archive rejects symlinks")
        if path.is_file():
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
    for path in [*sorted((p for p in root.rglob("*") if p.is_dir()), reverse=True), root]:
        sync_directory(path)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(suite, store, name, timeout):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,100}", name), "safe archive name required")
    require(timeout > 0, "positive verifier deadline required")
    require(not store.is_symlink(), "archive store symlink")
    store.mkdir(parents=True, exist_ok=True)
    lock = store/".publish.lock"
    require(not lock.is_symlink(), "archive lock symlink")
    with lock.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        destination = store/name
        require(not destination.exists() and not destination.is_symlink(), "archive name already used")
        pending = Path(tempfile.mkdtemp(prefix=".pending-"+name+"-", dir=store))
        write_new(pending/"registration.json", {"suite": str(suite), "timeout_seconds": timeout,
            "started_unix_ns": time.time_ns(), "publication": "only after full relocated verification"})
        export(suite, pending/"evidence")
        tool = pending/"evidence/tools/coordinator/delivery_archive.py"
        with (pending/"verify.stdout").open("x") as stdout, (pending/"verify.stderr").open("x") as stderr:
            code, elapsed, outcome = run([sys.executable, "-B", str(tool), "verify", "--directory", str(pending/"evidence")],
                timeout=timeout, cwd=store, stdout=stdout, stderr=stderr,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        write_new(pending/"verification-process.json", {"exit_code": code, "elapsed_seconds": elapsed, "outcome": outcome})
        require(code == 0 and outcome == "finished", "archive verification failed; retained "+str(pending))
        verification = json.loads((pending/"verify.stdout").read_text())
        require(verification["status"] == "OFFLINE_EVIDENCE_REPRODUCED", "incomplete migration")
        result = read(suite/"result.json")
        record = {"schema": "txplane.archive-catalog-entry.v1", "archive": name,
            "archive_seal_sha256": file_sha(pending/"evidence/archive-seal.json"),
            "source_suite": str(suite), "published_unix_ns": time.time_ns(),
            "build_identity": result.get("build_identity"), "business_status": result["business_status"],
            "measurement_status": result.get("measurement_status", "VALIDATED"),
            "performance_admission": result["performance_admission"], "migration": verification,
            "reproduce": f"python3 -B {name}/evidence/tools/coordinator/delivery_archive.py verify --directory {name}/evidence",
            "scope": "local durable copy, not remote backup; historical results remain historical"}
        write_new(pending/"catalog-entry.json", record)
        sync_tree(pending)
        require(not destination.exists(), "archive destination appeared during publication")
        pending.rename(destination)
        sync_directory(store)
        return record


def index(store):
    entries = []
    for path in sorted(store.iterdir()):
        if path.name.startswith(".") or not path.is_dir():
            continue
        require(not path.is_symlink(), "catalog rejects archive symlink")
        record = read(path/"catalog-entry.json")
        require(record["archive"] == path.name and record["archive_seal_sha256"] == file_sha(path/"evidence/archive-seal.json"),
                "catalog identity/seal changed")
        entries.append(record)
    return {"schema": "txplane.archive-index.v1", "archives": entries,
        "interrupted_publications": sorted(p.name for p in store.glob(".pending-*")),
        "scope": "catalog integrity only; use each reproduction command for full raw verification"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("publish", "index"))
    p.add_argument("--store", type=Path, required=True)
    p.add_argument("--suite", type=Path)
    p.add_argument("--name")
    p.add_argument("--timeout-seconds", type=int, default=21600)
    a = p.parse_args()
    value = publish(a.suite.resolve(), a.store.absolute(), a.name, a.timeout_seconds) if a.command == "publish" else index(a.store.resolve())
    print(json.dumps(value, indent=2, ensure_ascii=False))
