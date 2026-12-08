"""Independent checks for the finite A -> B (loan) -> A (owner callback) workload."""
from oracle import evidence, expect, failure, failure_reference, returned, watched_rows


def identity(event):
    fields = tuple(event.get(key) for key in ("view", "generation"))
    evidence(all(type(value) is int for value in fields), "missing view identity")
    return fields


def family_timeline(case, execution):
    """Identify the resumed borrower by the CALL/RETURN trace, including its generation."""
    obs = execution["observations"]
    events = obs["vm"]
    tx = execution["receipt"]["transaction"]
    evidence(all(row["transaction"] == tx for row in events), "foreign VM event")
    evidence(all(a["sequence"] < b["sequence"] for a, b in zip(events, events[1:])),
             "VM events are not strictly ordered")
    calls = [row for row in events if row["kind"] == "UserToKernel"]
    op = case["op"]
    nested = op == 30
    expected = [1, 1, 1, 2, 2, 8, 7, 2, 2] if nested else [1, 1, 7, 2, 8] + ([1] if op == 31 else [2, 2])
    expect([row["call"] for row in calls] == expected, "unexpected owner/borrower call path")
    root, borrower, callback = map(identity, calls[:3])
    evidence(len({root, borrower, callback}) == 3, "callback did not enter a distinct frame view")
    if nested:
        successor_view = identity(calls[3])
        evidence(successor_view not in (root, borrower, callback), "missing nested successor frame")
        path = [root, borrower, callback, successor_view, callback, borrower, borrower, borrower, root]
    else:
        path = [root, borrower, callback, callback, borrower] + ([borrower] if op == 31 else [borrower, root])
    expect([identity(row) for row in calls] == path, "KCALL owner/view/generation order differs")
    callback_return, lookup = calls[4:6] if nested else calls[3:5]
    expect(identity(callback_return) == callback and identity(lookup) == borrower,
           "callback returned to another borrower")
    def installed_between(first, last):
        rows = [row for row in events if first["sequence"] < row["sequence"] < last["sequence"]
                and row["kind"] == "ContextInstalled" and row["mode"] == "User"]
        evidence(len(rows) == 1 and identity(rows[0]) == borrower and type(rows[0]["owner"]) is int,
                 "borrower USER installation missing or ambiguous")
        return rows[0]

    entered = installed_between(calls[0], calls[1])
    resumed = installed_between(callback_return, lookup)
    expect(resumed["owner"] == entered["owner"], "borrower resumed in another slot")
    published = [row for row in events if row["kind"] == "MemoryPublished"
                 and row["sequence"] < resumed["sequence"] and isinstance(row["pages"], list)]
    handle = execution["source_pages"][0]["handle"]

    def pages_at(publication):
        return [page for page in publication["pages"] if page["object"] == handle
                and (page["view"], page["generation"]) == borrower and page["slot"] == entered["owner"]]

    before = [row for row in published if calls[0]["sequence"] < row["sequence"] < entered["sequence"]]
    evidence(before and pages_at(before[-1]), "read loan was never mapped in borrower view")
    initial = pages_at(before[-1])
    expect(all(page["perm"] == 9 for page in initial), "initial borrower mapping is not read-only")
    evidence(published[-1]["sequence"] > callback_return["sequence"], "borrower restored without a fresh publication")
    pages = pages_at(published[-1])
    if nested:
        expect(sorted(p["va"] for p in initial) == sorted(p["va"] for p in pages)
               and all(p["perm"] == 11 and not p["immutable"] for p in pages),
               "successor did not receive writable coverage for the same object")
    else:
        expect(not pages, "old loan mapping survived borrower restoration")
    return calls, resumed


def evaluate_family(case, execution, deployment, model):
    """Check the roots, issued loan, resumed authority, final effect and writer independently."""
    evidence(deployment.get("trace_level") == 2, "deployment did not install LINEAGE")
    calls, resume = family_timeline(case, execution)
    obs = execution["observations"]
    op = case["op"]
    root, loan = 0, 1
    # Sample issuance before ENTERing the owner callback. A private row can
    # remain locally active after family closure; use the published status for revocation.
    issued = watched_rows(obs, deployment, 6, 13, calls[1]["sequence"])
    expect(len(issued) == 2 and issued[root][1:4] == (0, 2, 0)
           and issued[loan][:4] == (root, 0, 1, 1) and issued[loan][6:9] == (1, 1, 0),
           "borrower loan has the wrong parent, subject, object or rights")
    proof = dict(root=root, loan=loan, resumed_view=list(identity(resume)), slot=resume["owner"],
                 resume_sequence=resume["sequence"], trace_level="lineage")
    receipt = execution["receipt"]
    expect(not receipt["events"], "unexpected business event in family transaction")
    if op == 31:
        expect(failure(execution) == failure_reference(case) and not obs["effects"]
               and returned(execution) is None, "former read loan did not fail at the borrower CALL")
        return proof
    expect(receipt["status"] == "Committed" and receipt["failure"] is None
           and returned(execution) == list(op.to_bytes(4, "little")), "family transition did not commit")
    evidence(len(obs["grant_snapshots"]) == len(obs["effects"]) == 1, "unique Grant/effect snapshot missing")
    snapshot, stage = obs["grant_snapshots"][0], obs["effects"][0]
    evidence(snapshot["transaction"] == receipt["transaction"] and stage["trace_level"] == 2,
             "LINEAGE evidence missing for this transaction")
    grants, frames = snapshot["records"]["Ok"], snapshot["frames"]["Ok"]
    frame_shape = [(f["contract"], f["parent"]) for f in frames]
    expect(frame_shape == [(0, 0xffffffff), (1, 0), (0, 1)] + ([(1, 2)] if op == 30 else []),
           "owner callback/borrower frame ancestry differs")
    expect(grants[root]["status"] == 3 and grants[loan]["status"] == 4
           and grants[loan]["parent"] == root and grants[loan]["object"] == 0
           and (grants[loan]["subject_kind"], grants[loan]["subject"], grants[loan]["rights"]) == (2, 1, 1),
           "old owner or its live read loan has the wrong final status")
    evidence(len(stage["objects"]) == 1 and not stage["events"], "unexpected number of staged objects/events")
    item = stage["objects"][0]
    source = 2 if op == 30 else root
    frame = 1 if op == 30 else 2
    expect(item["id"] == 0 and item["type"] == case["type"] and item["operation"] == "Update"
           and item["length"] == case["length"] and item["data"] == model["objects"][0]["value"]["bytes"]
           and item["ownership"] == dict(grant=source, frame=frame, contract=frames[frame]["contract"],
                                         status=3, key=0, recipient=dict(address=[77]+[0]*31)),
           "staged ownership, source or data differs from the declared transition")
    if op == 30:
        private = watched_rows(obs, deployment, 6, 13, snapshot["sequence"])
        expect(len(grants) == len(private) == 3 and private[source][8] == 2
               and grants[source]["subject_kind"] == 1 and grants[source]["status"] == 3
               and grants[source]["parent"] == root and grants[source]["object"] == 0
               and grants[source]["subject"] == 1 and grants[source]["rights"] == 3,
               "successor lacks its own domain owner grant")
        expect(dict(grant=source, frame=frame) in item["writes"]
               and all(write["grant"] == source and write["frame"] in (1, 3) for write in item["writes"]),
               "write epoch does not identify the successor and its frames")
        dirty = snapshot["dirty"]["Ok"]
        expect(any((d["object"], d["grant"], d["frame"]) == (0, source, frame) for d in dirty),
               "resumed successor's store is missing from dirty provenance")
        proof["writer"] = dict(object=0, grant=source, frame=frame, defining_contract=frames[frame]["contract"])
    else:
        expect(len(grants) == 2 and not item["writes"], "address handoff created a writer")
    return proof
