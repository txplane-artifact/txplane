"""Auditable, whole-unstarted-group handoffs for a frozen parallel-v1 run.

The parent campaign and old captures never change. A delegated group uses a
derived, still-v1 campaign with the same workload/build/policy and reordered
already-authorized CPU lanes. The original measurement worker validates it.
"""
import copy
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time

from t6_scan import encoded, read, require, sha, write_new
from storage import sha as file_sha

SCHEMA = "txplane.e06-unstarted-group-handoff.v1"


def read_request(path, checksum):
    data = Path(path).read_bytes()
    require(sha(data) == checksum, "handoff request changed")
    return json.loads(data)


def identity(entry):
    return sha(encoded({k: entry[k] for k in ("build_sha256", "plan_sha256")}))


def indices(campaign, index):
    require(type(index) is int and 0 <= index < len(campaign["entries"]), "invalid handoff entry")
    group = identity(campaign["entries"][index])
    return [i for i, e in enumerate(campaign["entries"]) if identity(e) == group]


def derive(campaign, index, target, created):
    from e06_parallel import validate, execution_config
    policy = validate(campaign)
    require(policy is not None and policy["mode"] == "parallel-v1", "handoff requires frozen parallel-v1")
    old = policy["entry_cpus"][index]
    require(type(target) is int and target in policy["cpus"] and target != old,
            "handoff target must be a different authorized CPU")
    require(type(created) is int and created > campaign["created_unix_ns"], "handoff predates campaign")
    child = copy.deepcopy(campaign)
    a, b = policy["cpus"].index(old), policy["cpus"].index(target)
    cpus = child["spec"]["execution"]["cpus"]
    cpus[a], cpus[b] = cpus[b], cpus[a]
    environments = copy.deepcopy(policy["environments"])
    environments[a], environments[b] = environments[b], environments[a]
    child["execution"] = execution_config(child["spec"]["execution"], child["entries"], environments)
    child["created_unix_ns"] = created
    return child


def _stopped(root):
    prior = sorted((root/"continuations").glob("*-start.json"))
    return (root/"continuations"/prior[-1].name.replace("-start.json", "-stop.json")
            if prior else root/"interrupted.json")


def _premises(root, campaign, before, stop, members, target, created, records):
    require(before.get("active") == [] and before.get("status") == "STOPPED_NOT_ADMITTED",
            "handoff needs a quiescent stop snapshot")
    rows = before["results"]
    require(isinstance(rows, list) and read(stop)["attempts"] == rows,
            "handoff snapshot differs from retained stop")
    require(all(r["entry"] not in members for r in rows), "handoff group had already started")
    keys = {(r["entry"], r["attempt"]) for r in rows}
    require(len(keys) == len(rows), "duplicate handoff prior result")
    earlier = {p.name for p in (root/"starts").glob("*.json")
               if read(p)["started_unix_ns"] < created}
    require(earlier == {f"{i:03}-{a:02}.json" for i, a in keys},
            "handoff snapshot omits a prior worker start")
    done = {r["entry"] for r in rows if r["capture"] == "COMPLETE"}
    from e06_parallel import retry_needed
    for i in range(len(campaign["entries"])):
        owner = resolve(root, campaign, i, records)["execution"]["entry_cpus"][i]
        require(owner != target or i in done, "handoff destination still has assigned work")
        if owner == target:
            latest = max((r for r in rows if r["entry"] == i), key=lambda r: r["attempt"])
            require(not retry_needed(campaign["execution"], latest, latest["attempt"]),
                    "handoff destination still has an outstanding retry")
    return rows


def _record(root, campaign, folder, records):
    require(folder.is_dir() and not folder.is_symlink(), "invalid handoff directory")
    record = read(folder/"handoff.json")
    require(set(record) == {"schema", "parent_sha256", "group", "entries", "from_cpu", "to_cpu",
                            "created_unix_ns", "authorization", "child_sha256", "retained_files",
                            "before_sha256", "stop"}, "invalid handoff fields")
    entries = record["entries"]
    require(isinstance(entries, list) and entries and all(type(i) is int for i in entries),
            "invalid handoff entries")
    require(entries == indices(campaign, entries[0]) and
            record["group"] == identity(campaign["entries"][entries[0]]) == folder.name,
            "handoff must contain the complete original group")
    require(record["schema"] == SCHEMA and record["parent_sha256"] == sha(encoded(campaign)),
            "handoff parent changed")
    require(record["from_cpu"] == campaign["execution"]["entry_cpus"][entries[0]] and
            isinstance(record["authorization"], str) and record["authorization"].strip(),
            "handoff source/authorization missing")
    child = derive(campaign, entries[0], record["to_cpu"], record["created_unix_ns"])
    require(read(folder/"campaign.json") == child and record["child_sha256"] == sha(encoded(child)),
            "handoff changed workload/build/policy beyond CPU placement")
    before = read(folder/"before.json")
    require(sha(encoded(before)) == record["before_sha256"], "handoff snapshot changed")
    require(record["stop"] == "interrupted.json" or
            re.fullmatch(r"continuations/[0-9]{3,}-stop\.json", record["stop"]), "invalid handoff stop path")
    rows = _premises(root, campaign, before, root/record["stop"], entries,
                     record["to_cpu"], record["created_unix_ns"], records)
    names = {"campaign.json", record["stop"]}
    for row in rows:
        name = f"{row['entry']:03}-{row['attempt']:02}.json"
        names.update((f"starts/{name}", f"attempts/{name}"))
        require(row["finished_unix_ns"] < record["created_unix_ns"], "handoff precedes old result")
        require(read(root/"attempts"/name) == row, "handoff prior result changed")
        start = read(root/"starts"/name)
        require(all(start[k] == row[k] for k in ("entry", "attempt", "cpu")), "handoff start/result differs")
        check_attempt(root, campaign, row, records)
        check_attempt(root, campaign, start, records)
    require(set(record["retained_files"]) == names, "handoff retained history differs")
    for name, checksum in record["retained_files"].items():
        require(name in ("campaign.json", record["stop"]) or re.fullmatch(r"(starts|attempts)/[0-9]{3,}-[0-9]{2,}\.json", name),
                "invalid handoff retained path")
        path = root/name
        require(path.is_file() and not path.is_symlink() and file_sha(path) == checksum,
                "handoff retained evidence changed")
    require(read(root/"campaign.json") == campaign, "handoff original campaign changed")
    return record


def load(root, campaign):
    root = Path(root); base = root/"handoffs"
    require(not base.is_symlink(), "handoff directory is a symlink")
    records = {}
    folders = list(base.glob("*"))
    require(all(p.is_dir() and not p.is_symlink() and not p.name.startswith(".") for p in folders),
            "invalid/unfinished handoff publication")
    for folder in sorted(folders, key=lambda p: read(p/"handoff.json")["created_unix_ns"]):
        require(not folder.name.startswith("."), "unfinished handoff publication")
        record = _record(root, campaign, folder, records)
        require(record["group"] not in records, "duplicate handoff")
        records[record["group"]] = record
    return records


def resolve(root, campaign, index, records=None):
    indices(campaign, index)
    records = load(root, campaign) if records is None else records
    record = records.get(identity(campaign["entries"][index]))
    return (derive(campaign, index, record["to_cpu"], record["created_unix_ns"])
            if record is not None else campaign)


def campaign_path(root, campaign, index, records=None):
    records = load(root, campaign) if records is None else records
    group = identity(campaign["entries"][index])
    return Path(root)/"handoffs"/group/"campaign.json" if group in records else Path(root)/"campaign.json"


def check_attempt(root, campaign, row, records=None):
    from e06_assignments import check_attempt as check_assignment
    require(isinstance(row, dict) and type(row.get("entry")) is int, "invalid handoff attempt")
    records = load(root, campaign) if records is None else records
    actual = resolve(root, campaign, row["entry"], records)
    check_assignment(root, actual, row)
    # Start records historically omit a campaign digest; raw attempt results do not.
    if "campaign_sha256" in row:
        require(row["campaign_sha256"] == sha(encoded(actual)), "handoff attempt campaign differs")
    record = records.get(identity(campaign["entries"][row["entry"]]))
    if record:
        require(type(row.get("started_unix_ns")) is int and
                row["started_unix_ns"] >= record["created_unix_ns"], "handoff published after worker start")
    return actual


def snapshot(root, campaign):
    root = Path(root)
    return {str(path.relative_to(root)): file_sha(path)
            for group in load(root, campaign)
            for path in (root/"handoffs"/group).iterdir() if path.is_file()}


def verify_snapshot(root, campaign, retained, *, before_ns=None, rows=()):
    require(isinstance(retained, dict), "missing handoff snapshot")
    current = snapshot(root, campaign)
    require(retained.items() <= current.items(), "handoff snapshot changed")
    records = load(root, campaign)
    required_groups = {identity(campaign["entries"][row["entry"]]) for row in rows} & records.keys()
    if before_ns is not None:
        required_groups.update(g for g, r in records.items() if r["created_unix_ns"] < before_ns)
    required_files = {name for name in current if name.split("/")[1] in required_groups}
    require(required_files <= retained.keys(), "handoff snapshot omits an effective group")


def prepare(root, campaign, index, target, *, authorization):
    """Called only with both collection locks held, after workers have drained."""
    root = Path(root)
    records = load(root, campaign)
    members = indices(campaign, index)
    group = identity(campaign["entries"][index])
    if group in records:
        record = records[group]
        require(record["to_cpu"] == target and record["authorization"] == authorization, "handoff owner cannot change")
        return record
    created = time.time_ns()
    child = derive(campaign, index, target, created)
    require(isinstance(authorization, str) and authorization.strip(), "handoff authorization required")
    require(read(root/"campaign.json") == campaign and not (root/"completed.json").exists(),
            "wrong/completed handoff campaign")
    before = read(root/"progress.json")
    require(before.get("status") == "STOPPED_NOT_ADMITTED" and before.get("active") == [],
            "handoff requires drained workers")
    starts = {p.name: read(p) for p in (root/"starts").glob("*.json")}
    attempts = {p.name: read(p) for p in (root/"attempts").glob("*.json")}
    require(starts.keys() == attempts.keys(), "unreconciled worker start at handoff")
    require(sorted(attempts.values(), key=lambda r: (r["entry"], r["attempt"])) ==
            sorted(before["results"], key=lambda r: (r["entry"], r["attempt"])), "handoff progress differs")
    stop = _stopped(root)
    _premises(root, campaign, before, stop, members, target, created, records)
    require(not any(r["entry"] in members for r in starts.values()), "group has already started")
    from e06_parallel import destination
    require(not any(destination(root, i, campaign["entries"][i], a).exists()
                    for i in members for a in range(campaign["execution"]["maximum_attempts"])),
            "unstarted group contains previous raw evidence")
    done = {r["entry"] for r in attempts.values() if r["capture"] == "COMPLETE"}
    for i in range(len(campaign["entries"])):
        owner = resolve(root, campaign, i, records)["execution"]["entry_cpus"][i]
        require(owner != target or i in done, "handoff destination still has assigned work")
    for name, row in attempts.items():
        require({k: starts[name][k] for k in ("entry", "attempt", "cpu")} ==
                {k: row[k] for k in ("entry", "attempt", "cpu")}, "handoff start/result differs")
        check_attempt(root, campaign, row, records)
    stop_name = str(stop.relative_to(root))
    names = {"campaign.json", stop_name, *(f"{folder}/{name}" for folder in ("starts", "attempts") for name in attempts)}
    record = {"schema": SCHEMA, "parent_sha256": sha(encoded(campaign)), "group": group,
              "entries": members, "from_cpu": campaign["execution"]["entry_cpus"][index], "to_cpu": target,
              "created_unix_ns": created, "authorization": authorization, "child_sha256": sha(encoded(child)),
              "before_sha256": sha(encoded(before)), "stop": stop_name,
              "retained_files": {name: file_sha(root/name) for name in sorted(names)}}
    base = root/"handoffs"; base.mkdir(exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".prepare-", dir=base))
    try:
        for name, value in (("campaign.json", child), ("before.json", before), ("handoff.json", record)):
            write_new(temporary/name, value)
            with (temporary/name).open("rb") as stream: os.fsync(stream.fileno())
        fd = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        temporary.rename(base/group)
        for directory in (base, root):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
    finally:
        if temporary.exists(): shutil.rmtree(temporary)
    return load(root, campaign)[group]


def select_request(root, campaign, request):
    """Read-only selection, safe while the old coordinator is still running."""
    require(set(request) == {"schema", "parent_sha256", "candidates", "authorization", "science_pass"}
            and request["schema"] == "txplane.e06-unstarted-group-request.v1"
            and request["parent_sha256"] == sha(encoded(campaign)) and request["science_pass"] is False,
            "invalid handoff request")
    require(isinstance(request["authorization"], str) and request["authorization"].strip(),
            "handoff request lacks authority")
    candidates = request["candidates"]
    require(isinstance(candidates, list) and candidates, "handoff candidates missing")
    root = Path(root); records = load(root, campaign)
    starts = [read(p) for p in (root/"starts").glob("*.json")]
    rows = [read(p) for p in (root/"attempts").glob("*.json")]
    started = {r["entry"] for r in starts}
    done = {r["entry"] for r in rows if r["capture"] == "COMPLETE"}
    from e06_parallel import destination, retry_needed
    options = []
    for candidate in candidates:
        require(set(candidate) == {"entry", "entries", "group", "from_cpu", "to_cpu"}, "invalid handoff candidate")
        i, target = candidate["entry"], candidate["to_cpu"]
        members = indices(campaign, i)
        require(candidate["entries"] == members and candidate["group"] == identity(campaign["entries"][i])
                and candidate["from_cpu"] == campaign["execution"]["entry_cpus"][i], "handoff request scope changed")
        derive(campaign, i, target, campaign["created_unix_ns"]+1)
        if candidate["group"] in records:
            require(records[candidate["group"]]["to_cpu"] == target and
                    records[candidate["group"]]["authorization"] == request["authorization"], "request differs from published handoff")
            return candidate
        if any(j in started or any(destination(root, j, campaign["entries"][j], a).exists()
                                  for a in range(campaign["execution"]["maximum_attempts"])) for j in members):
            continue
        target_entries = [j for j in range(len(campaign["entries"]))
                          if resolve(root, campaign, j, records)["execution"]["entry_cpus"][j] == target]
        if any(j not in done for j in target_entries):
            continue
        if any(retry_needed(campaign["execution"], last, last["attempt"])
               for j in target_entries for last in [max((r for r in rows if r["entry"] == j), key=lambda r: r["attempt"])]):
            continue
        options.append(candidate)
    return options[0] if options else None


def apply_request(root, campaign, request):
    """Caller holds both locks. Publish at most one whole eligible group."""
    candidate = select_request(root, campaign, request)
    record = (prepare(root, campaign, candidate["entry"], candidate["to_cpu"],
                      authorization=request["authorization"]) if candidate is not None else None)
    result = {"schema": "txplane.e06-unstarted-group-request-result.v1",
              "request": request, "request_sha256": sha(encoded(request)),
              "status": "APPLIED" if record else "SKIPPED_NO_ELIGIBLE_GROUP",
              "handoff_sha256": sha(encoded(record)) if record else None, "science_pass": False}
    path = Path(root)/"operations"/f"handoff-request-{sha(encoded(request))}.json"
    if path.exists():
        require(read(path) == result, "handoff request outcome changed")
    else:
        write_new(path, result)
    return result
