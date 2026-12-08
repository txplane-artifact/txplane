#!/usr/bin/env python3
"""Append-only OPT-012 evidence index; integrity is not scientific acceptance."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile

from result_layout import release_directory
from workspace_paths import require_root

POLICY = "experiments/manifests/release-policy.json"
PENDING_ARCHIVE = {"status": "pending_configuration", "uri": None}
LOCAL_ARCHIVE = {"status": "configured", "uri": "experiments/test-result"}
ROLES = ("source", "design", "configuration", "toolchain", "host", "kernel", "bpa",
         "txar", "pgo", "inputs", "oracle", "statistics", "acceptance")
REQUIRED_ROLES = {"source", "design", "configuration", "toolchain", "inputs", "oracle", "acceptance"}
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
ENTRY_KEYS = {"experiment_id", "case_id", "profile", "run_id", "run_dir", "origin",
              "source", "design_version", "contract_version", "configuration", "toolchain",
              "pgo", "oracle_version", "statistics_version", "local_acceptance",
              "external_gates", "evidence", "raw"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def keys(value, expected, label):
    require(isinstance(value, dict) and set(value) == set(expected), "invalid fields: " + label)


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def parse(text):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON key: " + key)
            value[key] = item
        return value
    return json.loads(text, object_pairs_hook=unique)


def read(path):
    return parse(Path(path).read_text())


def sha(path, cache=None):
    path = Path(path)
    before = path.stat()
    def signature(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    identity = (str(path), *signature(before))
    if cache is not None and identity in cache:
        return cache[identity]
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    require(signature(path.stat()) == signature(before), "evidence changed while hashing: " + str(path))
    result = digest.hexdigest()
    if cache is not None:
        cache[identity] = result
    return result


def relative(value):
    require(nonempty(value) and "\\" not in value, "path must be a nonempty POSIX relative path")
    path = PurePosixPath(value)
    require(not path.is_absolute() and ".." not in path.parts and str(path) == value and value != ".",
            "path must be normalized and relative: " + value)
    return path


def contained(root, name):
    root = Path(root).resolve()
    rel = relative(name)
    path = root / rel
    results = root / "experiments/results"
    boundary = results.resolve() if rel.is_relative_to(PurePosixPath("experiments/results")) else root
    require(path.resolve().is_relative_to(boundary), "path escapes root: " + name)
    # Links are not portable evidence. A result-root mount itself is fine, but
    # every path component inside the supplied package must be an ordinary entry.
    current = root
    for part in rel.parts:
        current /= part
        require(current == results or not current.is_symlink(), "symlink in evidence path: " + name)
    return path


def inventory(root, directory, cache=None):
    """Snapshot a caller-selected raw tree, without inferring sample completeness."""
    base = contained(root, directory)
    require(base.is_dir(), "raw directory is absent: " + directory)
    files = {}
    for path in sorted(base.rglob("*")):
        require(not path.is_symlink(), "symlink in raw directory: " + str(path))
        mode = path.stat().st_mode
        require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), "non-regular raw entry: " + str(path))
        if stat.S_ISREG(mode):
            files[path.relative_to(base).as_posix()] = sha(path, cache)
    require(files, "raw directory is empty: " + directory)
    return {"state": "recorded", "path": directory, "files": files}


def check_reference(root, reference, verify_bytes=True, cache=None):
    keys(reference, ("path", "sha256"), "file reference")
    require(isinstance(reference["sha256"], str) and SHA.fullmatch(reference["sha256"]), "invalid expected SHA256")
    path = contained(root, reference["path"])
    if verify_bytes:
        require(path.is_file(), "referenced file is absent: " + reference["path"])
        require(sha(path, cache) == reference["sha256"], "file checksum mismatch: " + reference["path"])


def check_role(root, role, value, verify_bytes=True, cache=None):
    require(isinstance(value, dict), "invalid evidence role: " + role)
    state = value.get("state")
    if state == "recorded":
        keys(value, ("state", "files"), role)
        require(isinstance(value["files"], list) and value["files"], "empty evidence role: " + role)
        for reference in value["files"]:
            check_reference(root, reference, verify_bytes, cache)
        names = [r["path"] for r in value["files"]]
        require(len(names) == len(set(names)), "duplicate evidence reference: " + role)
    else:
        keys(value, ("state", "reason"), role)
        require(state in ("missing", "not_applicable") and nonempty(value["reason"]), "missing evidence reason: " + role)
        require(state != "not_applicable" or role not in REQUIRED_ROLES, "required role cannot be not_applicable: " + role)
    return state != "missing"


def unknown(value, evidence, role, label):
    require(value is not None or evidence[role]["state"] == "missing", "unknown identity needs missing evidence: " + label)


def check_entry(root, entry, verify_bytes=True, cache=None):
    keys(entry, ENTRY_KEYS, "entry")
    eid, profile, run_id = (entry[k] for k in ("experiment_id", "profile", "run_id"))
    require(isinstance(eid, str) and re.fullmatch(r"E(?:0[1-9]|10)", eid), "invalid experiment ID")
    require(all(isinstance(v, str) and TOKEN.fullmatch(v) for v in (profile, run_id, entry["case_id"])), "invalid case/profile/run ID")
    require(entry["case_id"].startswith(eid + "-"), "case does not belong to experiment")
    require(entry["origin"] in ("current", "historical"), "invalid origin")
    relative(entry["run_dir"])
    contained(root, entry["run_dir"])
    if entry["origin"] == "current":
        allowed = {f"experiments/results/{eid}/{profile}/{run_id}"}
        if eid in ("E01", "E02", "E08", "E09"):
            allowed.add(f"experiments/results/{eid}/{profile}/batches/{run_id}")
        require(entry["run_dir"] in allowed and run_id != "batches", "current result must use the canonical run/batch directory")
    keys(entry["evidence"], ROLES, "evidence roles")
    missing = [role for role in ROLES if not check_role(root, role, entry["evidence"][role], verify_bytes, cache)]
    evidence = entry["evidence"]
    source = entry["source"]
    keys(source, ("commit", "dirty"), "source")
    require(source["commit"] is None or isinstance(source["commit"], str) and COMMIT.fullmatch(source["commit"]), "invalid source commit")
    require(source["dirty"] is None or type(source["dirty"]) is bool, "invalid source dirty flag")
    unknown(source["commit"], evidence, "source", "source commit")
    unknown(source["dirty"], evidence, "source", "source dirty flag")
    for field, role in (("design_version", "design"), ("contract_version", "design"),
                        ("oracle_version", "oracle"), ("statistics_version", "statistics")):
        require(entry[field] is None or nonempty(entry[field]), "invalid version: " + field)
        if not (field == "statistics_version" and evidence[role]["state"] == "not_applicable"):
            unknown(entry[field], evidence, role, field)
    config = entry["configuration"]
    keys(config, ("sha256", "flags", "features"), "configuration")
    require(config["sha256"] is None or isinstance(config["sha256"], str) and SHA.fullmatch(config["sha256"]), "invalid configuration digest")
    for field in ("flags", "features"):
        require(config[field] is None or isinstance(config[field], list) and all(isinstance(v, str) for v in config[field]), "invalid configuration " + field)
        unknown(config[field], evidence, "configuration", "configuration " + field)
    unknown(config["sha256"], evidence, "configuration", "configuration digest")
    if evidence["configuration"]["state"] == "recorded":
        require(config["sha256"] in {r["sha256"] for r in evidence["configuration"]["files"]}, "configuration digest is not bound to its evidence")
    toolchain = entry["toolchain"]
    require(toolchain is None or isinstance(toolchain, dict) and toolchain and all(nonempty(k) and nonempty(v) for k, v in toolchain.items()), "invalid toolchain versions")
    unknown(toolchain, evidence, "toolchain", "toolchain")
    pgo = entry["pgo"]
    keys(pgo, ("mode", "profile_id"), "PGO")
    require(pgo["mode"] in ("on", "off", "unknown", "not_applicable"), "invalid PGO mode")
    require(pgo["profile_id"] is None or nonempty(pgo["profile_id"]), "invalid PGO profile identity")
    if pgo["mode"] == "unknown":
        require(evidence["pgo"]["state"] == "missing", "unknown PGO needs missing evidence")
    if pgo["mode"] == "on":
        unknown(pgo["profile_id"], evidence, "pgo", "PGO profile")
        require(evidence["pgo"]["state"] != "not_applicable", "PGO-on requires training evidence")
    acceptance = entry["local_acceptance"]
    keys(acceptance, ("status", "scope"), "local acceptance")
    require(acceptance["status"] in ("pass", "fail", "incomplete", "not_run", "unknown") and nonempty(acceptance["scope"]), "invalid local acceptance")
    gates = entry["external_gates"]
    require(isinstance(gates, list), "invalid external gates")
    for gate in gates:
        keys(gate, ("id", "status", "reason"), "external gate")
        require(nonempty(gate["id"]) and gate["status"] in ("pending", "missing", "fail", "unknown") and nonempty(gate["reason"]), "invalid unresolved external gate")
    require(len({g["id"] for g in gates}) == len(gates), "duplicate external gate")
    raw = entry["raw"]
    require(isinstance(raw, dict), "invalid raw inventory")
    if raw.get("state") == "missing":
        keys(raw, ("state", "reason"), "raw")
        require(nonempty(raw["reason"]), "missing raw reason")
        missing.append("raw")
    else:
        keys(raw, ("state", "path", "files"), "raw")
        require(raw["state"] == "recorded" and isinstance(raw["files"], dict) and raw["files"], "empty raw inventory")
        raw_path = relative(raw["path"])
        require(raw_path.is_relative_to(relative(entry["run_dir"])), "raw must belong to its run directory")
        for name, digest in raw["files"].items():
            relative(name)
            require(isinstance(digest, str) and SHA.fullmatch(digest), "invalid expected raw SHA256")
        if verify_bytes:
            require(inventory(root, raw["path"], cache) == raw, "raw inventory mismatch (missing, added, or changed files)")
    return {"case_id": entry["case_id"], "run_id": run_id, "missing_roles": missing,
            "evidence_complete": not missing, "reported_local_acceptance": acceptance["status"]}


def check_policy(policy):
    require(isinstance(policy, dict) and policy.get("schema") == "txplane.release-policy.v1", "invalid release policy")
    expected = {"results_root": "experiments/results", "run_directory": "<experiment>/<profile>/<run-id>",
                "batch_directory": "<experiment>/<profile>/batches/<batch-id>",
                "batch_experiments": ["E01", "E02", "E08", "E09"], "release_index": "releases/<release-id>/index.json",
                }
    require(all(policy.get(k) == v for k, v in expected.items()), "unsupported release policy layout/archive")
    require(policy.get("long_term_archive") in (PENDING_ARCHIVE, LOCAL_ARCHIVE), "unsupported archive destination")


def archive_identity(document):
    """Bind entries and their policy without a circular receipt/index digest."""
    return {"release_id": document["release_id"], "paper_base": document["paper_base"],
            "policy_sha256": document["policy"]["sha256"], "entry_sha256": document["entry_sha256"]}


def verify_archive(root, document, archive, verify_bytes=True):
    """Verify an actual local archive, separate retrieval and sealed contents.

    This is transport integrity only. The experiment's frozen numerical replay
    remains separate, and publication_ready is never inferred here.
    """
    if archive == PENDING_ARCHIVE or archive == {"status": "not_archived", "uri": LOCAL_ARCHIVE["uri"]}:
        return False
    require(isinstance(archive, dict) and archive.get("status") == "retrieval_verified",
            "archive pending configuration/verification; a flag cannot certify retrieval")
    keys(archive, ("status", "uri", "receipt"), "archive")
    require(archive["uri"] == LOCAL_ARCHIVE["uri"], "unsupported archive destination")
    check_reference(root, archive["receipt"], verify_bytes)
    if not verify_bytes:
        return False
    receipt = read(contained(root, archive["receipt"]["path"]))
    keys(receipt, ("schema", "index_identity", "archive", "retrieved_archive", "format",
                   "retrieval_root", "delivery_seal", "checkout", "replay"), "archive receipt")
    require(receipt["schema"] == "txplane.release-retrieval.v1" and
            receipt["index_identity"] == archive_identity(document), "archive receipt names different release entries")
    for name in ("archive", "retrieved_archive", "delivery_seal", "replay"):
        check_reference(root, receipt[name])
    original = contained(root, receipt["archive"]["path"])
    retrieved = contained(root, receipt["retrieved_archive"]["path"])
    require(relative(receipt["archive"]["path"]).is_relative_to(relative(archive["uri"])),
            "archive is outside configured destination")
    require(original != retrieved and (original.stat().st_dev, original.stat().st_ino) !=
            (retrieved.stat().st_dev, retrieved.stat().st_ino), "retrieval must be an independent file copy")
    require(receipt["archive"]["sha256"] == receipt["retrieved_archive"]["sha256"], "retrieved archive differs")
    base = contained(root, receipt["retrieval_root"])
    seal_path = contained(root, receipt["delivery_seal"]["path"])
    require(seal_path == base / "delivery-seal.json", "unexpected delivery seal location")
    require(receipt["format"] in ("tar", "tar.zst"), "unsupported archive format")
    seal = read(seal_path)
    require(isinstance(seal.get("files"), dict) and seal["files"] and isinstance(seal.get("members"), list),
            "empty or invalid delivery inventory")
    # Stream every archived file without extracting untrusted paths. Checking
    # only the manifest would not prove it describes the tar's actual bytes.
    import subprocess
    import tarfile
    decompressor = None
    try:
        if receipt["format"] == "tar.zst":
            decompressor = subprocess.Popen(["zstd", "-dc", "--", str(retrieved)], stdout=subprocess.PIPE)
            stream = decompressor.stdout
        else:
            stream = retrieved.open("rb")
        seen = set()
        with stream, tarfile.open(fileobj=stream, mode="r|") as bundle:
            for item in bundle:
                name = str(relative(item.name.rstrip("/")))
                if item.isdir():
                    continue
                require(name not in seen, "duplicate archived member")
                seen.add(name)
                if name == "delivery-seal.json":
                    require(item.isfile(), "archive manifest is not a regular file")
                    expected = {"kind": "file", "bytes": seal_path.stat().st_size,
                                "mode": stat.S_IMODE(seal_path.stat().st_mode), "sha256": receipt["delivery_seal"]["sha256"]}
                else:
                    require(name in seal["files"], "unregistered file in archive: " + name)
                    expected = seal["files"][name]
                if expected.get("kind") == "symlink":
                    require(item.issym() and item.linkname == expected["target"], "archived link differs")
                else:
                    require(expected.get("kind") == "file" and item.isfile() and item.size == expected["bytes"] and
                            item.mode == expected["mode"], "archived member type/size/mode differs")
                    digest = hashlib.sha256()
                    with bundle.extractfile(item) as source:
                        for block in iter(lambda: source.read(1024 * 1024), b""):
                            digest.update(block)
                    require(digest.hexdigest() == expected["sha256"], "archived file checksum differs: " + name)
        require(seen == set(seal["files"]) | {"delivery-seal.json"}, "archive is missing a sealed member")
        if decompressor:
            require(decompressor.wait(timeout=30) == 0, "archive decompression failed")
    finally:
        if decompressor and decompressor.poll() is None:
            decompressor.kill()
            decompressor.wait()
    actual = set()
    for member in seal["members"]:
        member = relative(member)
        directory = base / member
        require(directory.exists() and not directory.is_symlink(), "missing/linked delivery member")
        for path in directory.rglob("*") if directory.is_dir() else [directory]:
            if path.is_file() or path.is_symlink():
                actual.add(path.relative_to(base).as_posix())
            else:
                require(path.is_dir(), "special entry in retrieved package")
    require(actual == set(seal["files"]), "retrieved file inventory differs")
    for name, record in seal["files"].items():
        path = base / relative(name)
        require(path.resolve().is_relative_to(base.resolve()), "retrieved member escapes package")
        info = path.lstat()
        if record.get("kind") == "symlink":
            require(stat.S_ISLNK(info.st_mode) and os.readlink(path) == record["target"], "retrieved source link differs")
        else:
            require(record.get("kind") == "file" and stat.S_ISREG(info.st_mode) and
                    info.st_size == record["bytes"] and stat.S_IMODE(info.st_mode) == record["mode"] and
                    sha(path) == record["sha256"], "retrieved file checksum/mode differs: " + name)
    checkout = contained(root, receipt["checkout"])
    require(checkout.is_relative_to(base), "retrieved checkout is outside extraction")
    copied_path = index_path(checkout, document["release_id"])
    copied = read(copied_path)
    require(archive_identity(copied) == archive_identity(document), "retrieved index identity differs")
    require(copied["archive"].get("status") != "retrieval_verified", "archive receipt cannot recursively certify itself")
    check_index(checkout, document["release_id"], copied)
    # A restored checkout can also contain local files. Every byte named by the
    # index must have come from the archive, including raw outside its main case.
    indexed_files = {copied_path.relative_to(checkout)}
    for entry in copied["entries"]:
        for role in entry["evidence"].values():
            indexed_files.update(Path(ref["path"]) for ref in role.get("files", []))
        raw = entry["raw"]
        if raw["state"] == "recorded":
            indexed_files.update(Path(raw["path"]) / name for name in raw["files"])
    checkout_prefix = checkout.relative_to(base)
    for path in sorted(indexed_files):
        require((checkout_prefix / path).as_posix() in seal["files"],
                "indexed file absent from archive: " + str(path))
    replay = read(contained(root, receipt["replay"]["path"]))
    # A branch reproduction can be archived before the final PAPER_BASE is selected.
    # Bind its replay to a single recorded source, including when the baseline is unset.
    commit = replay.get("source_commit")
    current = {entry["source"]["commit"] for entry in document["entries"] if entry["origin"] == "current"}
    # A historical-only preservation package has no current branch entry.
    # Bind it to its single producer source without inventing a PAPER_BASE or
    # changing any failed acceptance. Mixed historical sources still fail.
    recorded = current or {entry["source"]["commit"] for entry in document["entries"]}
    expected = {document["paper_base"]} if document["paper_base"] is not None else recorded
    require(isinstance(commit, str) and COMMIT.fullmatch(commit) and expected == {commit}
            and replay.get("status") == "PASS",
            "retrieved experiment replay is absent or names another source")
    return True


def record_archive(root, release_id, receipt):
    root = Path(root).resolve()
    policy = read(contained(root, POLICY))
    check_policy(policy)
    require(policy["long_term_archive"] == LOCAL_ARCHIVE, "configure the archive destination first")
    path = index_path(root, release_id)
    with locked(path):
        document = read(path)
        report = check_index(root, release_id, document)
        require(report["evidence_complete"], "cannot archive an incomplete index")
        descriptor = {"status": "retrieval_verified", "uri": LOCAL_ARCHIVE["uri"], "receipt": receipt}
        require(document["archive"].get("status") != "retrieval_verified" or document["archive"] == descriptor,
                "archive receipt already frozen; use a new release identity")
        verify_archive(root, document, descriptor)
        document["archive"] = descriptor
        write(path, document)
    return {"status": "archive_registered", "release_id": release_id, "archive": descriptor,
            "publication_ready": False, "scientific_qualification": "not_evaluated"}


def index_path(root, release_id):
    return release_directory(Path(root) / "experiments/results", release_id) / "index.json"


@contextmanager
def locked(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(".index.lock")
    require(not lock.is_symlink(), "index lock cannot be a symlink")
    with lock.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def write(path, value):
    descriptor, temporary = tempfile.mkstemp(prefix=".index-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def check_index(root, release_id, document, verify_bytes=True):
    keys(document, ("schema_version", "release_id", "paper_base", "policy", "archive", "entries", "entry_sha256"), "release index")
    require(type(document["schema_version"]) is int and document["schema_version"] == 1 and document["release_id"] == release_id, "release index identity mismatch")
    require(document["paper_base"] is None or isinstance(document["paper_base"], str) and COMMIT.fullmatch(document["paper_base"]), "invalid PAPER_BASE")
    archive_verified = verify_archive(root, document, document["archive"], verify_bytes)
    policy = document["policy"]
    keys(policy, ("path", "sha256", "content"), "policy snapshot")
    require(policy["path"] == POLICY and isinstance(policy["content"], str), "invalid policy snapshot")
    require(hashlib.sha256(policy["content"].encode()).hexdigest() == policy["sha256"], "policy snapshot checksum mismatch")
    check_policy(parse(policy["content"]))
    require(isinstance(document["entries"], list), "invalid entries")
    cache = {}
    entries = [check_entry(root, entry, verify_bytes, cache) for entry in document["entries"]]
    if document["paper_base"] is not None:
        for entry in document["entries"]:
            if entry["origin"] == "current":
                require(entry["source"] == {"commit": document["paper_base"], "dirty": False},
                        "current result does not bind the clean PAPER_BASE")
    identities = [tuple(e[k] for k in ("experiment_id", "case_id", "profile", "run_id")) for e in document["entries"]]
    require(len(identities) == len(set(identities)), "duplicate indexed case/run")
    require(document["entry_sha256"] == {"/".join(identity): hashlib.sha256(encoded(entry)).hexdigest()
            for identity, entry in zip(identities, document["entries"])}, "indexed entry checksum mismatch")
    return {"status": "integrity_verified" if verify_bytes else "index_structure_verified", "release_id": release_id, "entry_count": len(entries),
            "integrity_scope": "all_entries" if verify_bytes else "index_structure",
            "evidence_complete": bool(entries) and all(e["evidence_complete"] for e in entries),
            "entries": entries, "paper_base": document["paper_base"], "archive": document["archive"],
            "archive_verified": archive_verified, "publication_ready": False, "scientific_qualification": "not_evaluated"}


def init(root, release_id, *, paper_base=None):
    root = Path(root).resolve()
    path = index_path(root, release_id)
    require(paper_base is None or isinstance(paper_base, str) and COMMIT.fullmatch(paper_base),
            "PAPER_BASE requires an explicit full commit SHA")
    policy_text = contained(root, POLICY).read_text()
    check_policy(parse(policy_text))
    document = {"schema_version": 1, "release_id": release_id, "paper_base": paper_base,
                "policy": {"path": POLICY, "sha256": hashlib.sha256(policy_text.encode()).hexdigest(), "content": policy_text},
                "archive": (deepcopy(PENDING_ARCHIVE) if parse(policy_text)["long_term_archive"] == PENDING_ARCHIVE
                            else {"status": "not_archived", "uri": LOCAL_ARCHIVE["uri"]}), "entries": [], "entry_sha256": {}}
    with locked(path):
        require(not path.is_symlink(), "release index cannot be a symlink")
        if path.exists():
            existing = check_index(root, release_id, read(path), verify_bytes=False)
            require(paper_base is None or existing["paper_base"] == paper_base,
                    "existing release has a different PAPER_BASE; create a new release ID")
            return existing
        write(path, document)
    return check_index(root, release_id, document)


def add(root, release_id, entry):
    root = Path(root).resolve()
    path = index_path(root, release_id)
    require(path.is_file() and not path.is_symlink(), "initialize the release index first")
    with locked(path):
        document = read(path)
        check_index(root, release_id, document, verify_bytes=False)
        check_entry(root, entry, cache={})
        identity = tuple(entry[k] for k in ("experiment_id", "case_id", "profile", "run_id"))
        existing = [e for e in document["entries"] if tuple(e[k] for k in ("experiment_id", "case_id", "profile", "run_id")) == identity]
        if existing:
            require(existing == [entry], "case/run already indexed; preserve it in this release and use a new release ID or run ID")
        else:
            require(document["archive"].get("status") != "retrieval_verified", "archived release is sealed; use a new release ID")
            document["entries"].append(deepcopy(entry))
            document["entry_sha256"]["/".join(identity)] = hashlib.sha256(encoded(entry)).hexdigest()
            check_index(root, release_id, document, verify_bytes=False)
            write(path, document)
    result = check_index(root, release_id, document, verify_bytes=False)
    result["status"] = "entry_registered"
    result["new_entry_integrity_verified"] = True
    return result


def verify(root, release_id, require_archived=False, require_complete=False):
    root = Path(root).resolve()
    path = index_path(root, release_id)
    require(path.is_file() and not path.is_symlink(), "release index is absent or is a symlink")
    report = check_index(root, release_id, read(path))
    require(not require_complete or report["evidence_complete"], "release evidence is incomplete (empty index or missing roles)")
    require(not require_archived or report["archive_verified"], "long-term archive is pending_configuration or not_archived; retrieval has not been verified")
    return report


def template(experiment, case, profile, run_id, run_dir, origin="current"):
    missing = {"state": "missing", "reason": "not supplied; bind the original frozen evidence before release"}
    return {"experiment_id": experiment, "case_id": case, "profile": profile, "run_id": run_id,
            "run_dir": run_dir, "origin": origin, "source": {"commit": None, "dirty": None},
            "design_version": None, "contract_version": None,
            "configuration": {"sha256": None, "flags": None, "features": None}, "toolchain": None,
            "pgo": {"mode": "unknown", "profile_id": None}, "oracle_version": None, "statistics_version": None,
            "local_acceptance": {"status": "unknown", "scope": "not evaluated by the release index"},
            "external_gates": [{"id": "scope-review", "status": "pending", "reason": "enumerate unresolved gates from the experiment's declared scope"}],
            "evidence": {role: deepcopy(missing) for role in ROLES}, "raw": deepcopy(missing)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help="repository or relocated package root")
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "add", "verify", "record-archive"):
        command = commands.add_parser(name)
        command.add_argument("release_id")
        if name == "init":
            command.add_argument("--paper-base", help="bind this new release to the approved full clean source SHA")
        if name == "add":
            command.add_argument("--entry", type=Path, required=True)
        if name == "record-archive":
            command.add_argument("--receipt", required=True, help="verified retrieval receipt relative to --root")
        if name == "verify":
            command.add_argument("--require-archived", action="store_true")
            command.add_argument("--require-complete", action="store_true")
    draft = commands.add_parser("template", help="emit a draft with explicit unknown identities; never substitute current HEAD")
    for name in ("experiment", "case", "profile", "run-id", "run-dir"):
        draft.add_argument("--" + name, required=True)
    draft.add_argument("--origin", choices=("current", "historical"), default="current")
    raw = commands.add_parser("inventory", help="snapshot raw file hashes; does not verify the experiment's sample schedule")
    raw.add_argument("--directory", required=True, help="path relative to --root")
    args = parser.parse_args(argv)
    try:
        if args.root is None and args.action != "template":
            args.root = require_root(__file__)
        if args.action == "init":
            result = init(args.root, args.release_id, paper_base=args.paper_base)
        elif args.action == "add":
            result = add(args.root, args.release_id, read(args.entry))
        elif args.action == "verify":
            result = verify(args.root, args.release_id, args.require_archived, args.require_complete)
        elif args.action == "record-archive":
            receipt = {"path": args.receipt, "sha256": sha(contained(args.root, args.receipt))}
            result = record_archive(args.root, args.release_id, receipt)
        elif args.action == "inventory":
            result = inventory(args.root, args.directory)
        else:
            result = template(args.experiment, args.case, args.profile, args.run_id, args.run_dir, args.origin)
        print(encoded(result).decode(), end="")
        return 0
    except (ValueError, OSError, TypeError, KeyError) as error:
        print("release index: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
