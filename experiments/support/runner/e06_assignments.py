"""Durable whole-workload ownership for opt-in parallel-v2 campaigns.

The single coordinator holds the collection locks. Claims are published before
starting a worker and cannot be reassigned, including after a failed capture.
"""
from collections import deque
import os
from pathlib import Path
import tempfile
import time

from t6_scan import encoded, read, require, sha

SCHEMA = "txplane.e06-group-assignment.v1"


def dynamic(campaign):
    return campaign.get("execution", {}).get("mode") == "parallel-v2"


def group(entry):
    return sha(encoded({k: entry[k] for k in ("build_sha256", "plan_sha256")}))


def groups(campaign):
    result = {}
    for index, entry in enumerate(campaign["entries"]):
        result.setdefault(group(entry), []).append(index)
    return result


def cpu(campaign, index, record=None):
    policy = campaign["execution"]
    require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid assignment entry")
    if not dynamic(campaign):
        require(record is None, "unexpected group assignment for legacy campaign")
        return policy["entry_cpus"][index]
    require(isinstance(record, dict) and set(record) == {
        "schema", "campaign_sha256", "group", "entries", "cpu", "claimed_unix_ns"}, "missing/invalid group assignment")
    identity = group(campaign["entries"][index])
    require(record["schema"] == SCHEMA and record["campaign_sha256"] == sha(encoded(campaign))
            and record["group"] == identity and record["entries"] == groups(campaign)[identity],
            "group assignment campaign/entries differ")
    require(type(record["cpu"]) is int and record["cpu"] in policy["cpus"], "unallocated assignment CPU")
    require(type(record["claimed_unix_ns"]) is int
            and record["claimed_unix_ns"] > campaign["created_unix_ns"], "assignment predates campaign")
    return record["cpu"]


def load(root, campaign):
    folder = Path(root) / "assignments"
    require(not folder.is_symlink(), "assignment directory is a symlink")
    records = {}
    for path in sorted(folder.glob("*.json")):
        require(dynamic(campaign) and path.is_file() and not path.is_symlink(), "unexpected assignment file")
        record = read(path)
        require(isinstance(record.get("entries"), list) and record["entries"], "empty group assignment")
        cpu(campaign, record["entries"][0], record)
        require(path.name == record["group"] + ".json" and record["group"] not in records,
                "duplicate/misnamed group assignment")
        records[record["group"]] = record
    return records


def for_entry(root, campaign, index):
    require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid assignment entry")
    if not dynamic(campaign):
        return None
    path = Path(root) / "assignments" / (group(campaign["entries"][index]) + ".json")
    require(path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),
            "missing group assignment")
    record = read(path)
    cpu(campaign, index, record)
    return record


def _publish(path, record):
    """Atomic no-replace publication with durable file and directory contents."""
    path.parent.mkdir(parents=True, exist_ok=True)
    parent = os.open(path.parent.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    fd, temporary = tempfile.mkstemp(prefix=".claim-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded(record))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)  # Never overwrite an existing claim.
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temporary)


def claim(root, campaign, index, owner):
    require(dynamic(campaign), "legacy campaign cannot claim groups dynamically")
    require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid assignment entry")
    identity = group(campaign["entries"][index])
    path = Path(root) / "assignments" / (identity + ".json")
    if path.exists():
        record = for_entry(root, campaign, index)
        require(record["cpu"] == owner, "group owner cannot change")
        return record
    indices = groups(campaign)[identity]
    require(not any(list((Path(root) / folder).glob(f"{i:03}-*.json"))
                    for i in indices for folder in ("starts", "attempts")),
            "cannot claim an already started group")
    record = {"schema": SCHEMA, "campaign_sha256": sha(encoded(campaign)), "group": identity,
              "entries": indices, "cpu": owner, "claimed_unix_ns": time.time_ns()}
    cpu(campaign, index, record)
    require(not path.parent.is_symlink(), "assignment directory is a symlink")
    _publish(path, record)
    return record


def fields(record):
    return {"assignment_sha256": sha(encoded(record))} if record is not None else {}


def from_run(root, campaign, metadata):
    path = Path(root) / "config/campaign-assignment.json"
    if not dynamic(campaign):
        require(not path.exists() and metadata.get("campaign_assignment_sha256") is None,
                "unexpected assignment in legacy run")
        return None
    require(path.is_file() and not path.is_symlink(), "run assignment missing")
    record = read(path)
    owner = cpu(campaign, metadata["campaign_execution"]["entry"], record)
    require(metadata["campaign_execution"]["cpu"] == owner
            and metadata.get("campaign_assignment_sha256") == sha(encoded(record)), "run assignment digest/CPU differs")
    for attempt in (Path(root) / "raw").glob("*/attempt.json"):
        require(read(attempt)["host_before"]["unix_ns"] >= record["claimed_unix_ns"],
                "assignment published after raw capture")
    return record


def snapshot(root, campaign):
    from storage import sha as file_sha
    return {"assignments/" + g + ".json": file_sha(Path(root)/"assignments"/(g+".json"))
            for g in load(root, campaign)}


def verify_snapshot(root, campaign, retained, rows):
    from storage import sha as file_sha
    require(isinstance(retained, dict), "missing assignment snapshot")
    records = load(root, campaign)
    permitted = {"assignments/"+g+".json" for g in records}
    required = {"assignments/"+group(campaign["entries"][r["entry"]])+".json" for r in rows}
    require(required <= retained.keys() <= permitted, "assignment snapshot omits worker ownership")
    for name, checksum in retained.items():
        require(file_sha(Path(root)/name) == checksum, "retained assignment changed")


def check_attempt(root, campaign, row):
    require(isinstance(row, dict) and type(row.get("entry")) is int
            and type(row.get("cpu")) is int, "invalid assignment attempt")
    record = for_entry(root, campaign, row["entry"])
    require(row["cpu"] == cpu(campaign, row["entry"], record), "attempt group owner differs")
    if record is not None:
        require(row.get("assignment_sha256") == sha(encoded(record)), "attempt assignment digest differs")
        require(type(row.get("started_unix_ns")) is int and
                row["started_unix_ns"] >= record["claimed_unix_ns"], "assignment published after worker start")
    else:
        require("assignment_sha256" not in row, "legacy attempt has dynamic assignment")
    return record


def queues(campaign, records):
    """Reconstruct effective lanes; a claim without any start is still binding."""
    policy = campaign["execution"]
    result = {c: deque() for c in policy["cpus"]}
    from e06_work_queue import enabled, POOL
    pooled = enabled(policy)
    grouped = list(groups(campaign).items())
    if pooled:
        result[POOL] = deque()
        weights = policy["scheduling"]["entries"]
        grouped.sort(key=lambda item: -sum(weights[i]["weight"] for i in item[1]))
    for identity, indices in grouped:
        owner = (records[identity]["cpu"] if identity in records else
                 POOL if pooled else policy["entry_cpus"][indices[0]])
        result[owner].extend(sorted(indices, key=lambda i: campaign["entries"][i]["comparison"] != "reference-aa"))
    return {c: list(q) for c, q in result.items()}


def offers(campaign, pending, records, active, retries):
    """Preview transfers without claiming or removing any budget-blocked work."""
    from e06_work_queue import enabled, POOL
    if enabled(campaign["execution"]):
        preview = {c: deque(pending[c]) for c in campaign["execution"]["cpus"]}
        pool = deque(pending[POOL])
        transfers = {}
        grouped = groups(campaign)
        for target in preview:
            if preview[target] or target in active or target in retries or not pool:
                continue
            identity = group(campaign["entries"][pool[0]])
            require(identity not in records, "claimed group remains in shared pool")
            indices = [i for i in pool if group(campaign["entries"][i]) == identity]
            require(set(indices) == set(grouped[identity]), "unclaimed group has missing queued entries")
            pool = deque(i for i in pool if i not in indices)
            preview[target].extend(indices)
            transfers[target] = (POOL, indices)
        return preview, transfers
    preview = {c: deque(q) for c, q in pending.items()}
    transfers = {}
    for target in preview:
        if preview[target] or target in active or target in retries:
            continue
        for donor in sorted(preview, key=lambda c: -len(preview[c])):
            if donor in transfers:
                continue
            candidates = list(dict.fromkeys(group(campaign["entries"][i]) for i in preview[donor]))
            # An idle donor must retain its own queue head until its launch
            # decision; speculative transfers must not reorder that candidate.
            eligible = candidates if donor in active else candidates[1:]
            identity = next((g for g in eligible if g not in records), None)
            if identity is None:
                continue
            indices = [i for i in preview[donor] if group(campaign["entries"][i]) == identity]
            # Whole, untouched groups only; no partial transfer after a crash.
            require(set(indices) == set(groups(campaign)[identity]), "unclaimed group has missing queued entries")
            preview[donor] = deque(i for i in preview[donor] if i not in indices)
            preview[target].extend(indices)
            transfers[target] = (donor, indices)
            break
    return preview, transfers
