"""The E06/E08 paired artifacts are frozen; the target is only an input source, and the running process cannot read from variable sources."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat


# Fix the roles to keep arbitrary paths or shell fragments out of experiment commands.
ROLES = {name: 64 * 1024 * 1024 for name in (
    "reference", "candidate", "kernel", "bpa", "reference_patch", "candidate_patch",
    "source_manifest", "toolchain", "head",
)}
EXECUTABLES = {"reference", "candidate"}
OPTIONAL_ROLES = {"security_txar": 16 * 1024 * 1024}
ROLE_LIMITS = ROLES | OPTIONAL_ROLES
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "JSON contains duplicate fields")
        result[key] = value
    return result


def validate_roles(artifacts):
    require(isinstance(artifacts, dict) and set(ROLES) <= set(artifacts)
            and set(artifacts) <= set(ROLE_LIMITS), "Missing or redundant artifact roles")


def load_manifest(path: Path):
    require(path.stat().st_size <= 65536, "The list of artifacts exceeds the budgeted size")
    value = json.loads(path.read_text(), object_pairs_hook=unique_object)
    require(isinstance(value, dict) and set(value) == {"schema_version", "artifacts"}, "The structure of the list is incorrect")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1, "List version error")
    artifacts = value["artifacts"]
    validate_roles(artifacts)
    for record in artifacts.values():
        require(isinstance(record, dict) and set(record) == {"path", "sha256"}, "There is an error in the structure of the artifact records")
        require(isinstance(record["path"], str) and record["path"] and not Path(record["path"]).is_absolute(), "The artifact must use a relative path to the repository")
        require(isinstance(record["sha256"], str) and SHA256.fullmatch(record["sha256"]), "The artifact hash is invalid")
    return value


def transfer(source: Path, expected: str, limit: int, destination: Path | None = None):
    """Compare the hash with the budget based on the actual bytes read; failed replicas will be retained, and no runnable list will be published."""
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as incoming:
        metadata = os.fstat(incoming.fileno())
        require(stat.S_ISREG(metadata.st_mode) and 0 < metadata.st_size <= limit, "The artifact is not a non-empty ordinary file within the budget")
        outgoing = destination.open("xb") if destination is not None else None
        try:
            while chunk := incoming.read(1024 * 1024):
                size += len(chunk)
                require(size <= limit, "The artifact exceeded the budget during the reading process")
                digest.update(chunk)
                if outgoing is not None:
                    outgoing.write(chunk)
        finally:
            if outgoing is not None:
                outgoing.close()
    require(digest.hexdigest() == expected, "The byte of the artifact does not match the declared hash value")
    return size


def freeze(root: Path, manifest_path: Path, destination: Path):
    manifest = load_manifest(manifest_path)
    sources = {}
    for role, record in manifest["artifacts"].items():
        path = (root / record["path"]).resolve()
        require(path.is_relative_to(root.resolve()), "The source of the artifact exceeds the warehouse’s limits")
        require(path.is_file(), "The source of the artifact is not an ordinary file")
        transfer(path, record["sha256"], ROLE_LIMITS[role])
        sources[role] = path
    destination.mkdir(parents=True, exist_ok=False)
    records = {}
    for role, record in manifest["artifacts"].items():
        target = destination / role
        size = transfer(sources[role], record["sha256"], ROLE_LIMITS[role], target)
        target.chmod(0o500 if role in EXECUTABLES else 0o400)
        records[role] = {"source_path": record["path"], "sha256": record["sha256"], "size_bytes": size}
    # Publish the manifest last so a partial copy cannot appear complete.
    with (destination / "artifacts.json").open("x") as output:
        json.dump({"schema_version": 1, "artifacts": records}, output, sort_keys=True, indent=2)
        output.write("\n")
    return records


def verify_frozen(destination: Path):
    manifest = json.loads((destination / "artifacts.json").read_text(), object_pairs_hook=unique_object)
    require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == 1, "Error in the version of the freeze list")
    validate_roles(manifest["artifacts"])
    for role, record in manifest["artifacts"].items():
        path = destination / role
        require(not path.is_symlink() and path.is_file(), "The frozen artifact has been replaced with a link or is missing")
        require(transfer(path, record["sha256"], ROLE_LIMITS[role]) == record["size_bytes"], "The frozen artifact size does not match")
    return manifest["artifacts"]
