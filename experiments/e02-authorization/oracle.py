"""Independent E02 reference model. No production state transition code imported."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

from contract import CONTRACT, SOURCES, GAS_POLICY

# These generic independent meter/reset decoders also serve E01; no old E02
# driver, oracle, case inventory or expected-result flag is used.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from real_evidence import meter, cleanup, failure, differences, returned


class EvidenceError(ValueError):
    """Missing/invalid observations are not a scientific counterexample."""


def evidence(ok, text):
    if not ok:
        raise EvidenceError(text)


def expect(ok, text):
    if not ok:
        raise AssertionError(text)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def reference(case, before, child_id):
    """Transition over a frozen logical object graph, independently of receipts."""
    after = copy.deepcopy(before)
    objects = {r["id"]: r["value"] for r in after["objects"]}
    expect(len(objects) == 1 and 101 in objects, "unexpected initial business object set")
    obj = objects[101]
    decl = SOURCES[case["entry"]]
    if case["boundary"] != "ledger-snapshot":
        expect(obj == dict(owner=decl["owner"], version=0, type=0x80000001,
                           bytes=[7] + [0] * (case["length"] - 1)), "unregistered prestate change")
    transition = case["transition"]
    created, deleted, changed = [], [], []
    if transition != "rollback":
        acquired = case["entry"] == "owned"
        if acquired:
            obj["owner"] = "contract:100"
            obj["version"] += 1
            changed.append(101)
            for binding in after["bindings"]:
                if binding[:2] == [100, 1]:
                    binding[2] = 101
        if transition == "write":
            obj["bytes"][0] = 42
            if 101 not in changed:
                obj["version"] += 1
                changed.append(101)
        if transition in ("move", "address"):
            obj["owner"] = f"contract:{child_id}" if transition == "move" else "address:0x" + (bytes([77]) + bytes(31)).hex()
            obj["version"] = 1
            changed = [101]
            for b in after["bindings"]:
                if b[2] == 101:
                    b[2] = None
                if transition == "move" and b[:2] == [child_id, 2]:
                    b[2] = 101
        if case["op"] == 30:
            obj["bytes"][0] = 42
        if transition == "create":
            objects[102] = dict(owner="contract:100", version=0, type=0x80000000, bytes=[55]+[0]*15)
            created = [102]
        if transition == "delete":
            objects[101] = None
            changed = []
            deleted = [101]
            for b in after["bindings"]:
                if b[2] == 101:
                    b[2] = None
        if case.get("settle"):
            expect(transition not in ("move", "address", "delete"), "invalid paired settlement")
            obj["owner"] = "address:0x" + (bytes([77]) + bytes(31)).hex()
            obj["version"] = 1
            changed = sorted(set(changed+[101]))
            for binding in after["bindings"]:
                if binding[2] == 101:
                    binding[2] = None
    after["objects"] = [{"id": k, "value": v} for k, v in sorted(objects.items())]
    # Receipt changed_objects is the union of UPDATE/CREATE/DELETE IDs, not an
    # UPDATE-only list. Keep independent operation sets for the effect oracle.
    return after, dict(changed=sorted(set(changed+created+deleted)), created=created, deleted=deleted)


def declaration(case, execution):
    inp = execution["observations"]["input"]
    evidence(inp and inp["suite"] == 7, "missing stable execution input")
    d = SOURCES[case["entry"]]
    expect(inp["root_entry"] == d["entry"], "wrong root entry")
    data = bytes(inp["entry_metadata"])
    evidence(len(data) >= 32, "missing entry metadata")
    header = struct.unpack_from("<8I", data)
    evidence(header[0]==32 and header[1] == len(data), "truncated entry metadata")
    evidence(header[2]==32 and 0<header[3] and header[2]+header[3]*48<=len(data), "entry table outside metadata")
    evidence(header[4:]==(0,0,0,0),"unexpected E02 security/caller metadata")
    payload_start=header[2]+header[3]*48
    selected=[]
    # Current metadata is a transaction-scoped entry subset, not an array
    # indexed by EntryID. Compact EAC2 repeats the qualified entry identity.
    for i in range(header[3]):
        offset=header[2]+i*48
        entry=struct.unpack_from("<12I",data,offset)
        evidence(entry[6]>=8 and payload_start<=entry[5]<=len(data)-entry[6],"business ABI outside metadata")
        if struct.unpack_from("<2I",data,entry[5])==(0,d["entry"]):
            selected.append((offset,entry))
    evidence(len(selected)==1,"missing/duplicate qualified root entry")
    offset,entry=selected[0]
    evidence(entry[0]==d["entry"] and entry[2:5]==(1,0,0) and entry[9:]==(0,0,0),"wrong root entry record")
    evidence(entry[6]==60 and entry[8]==68 and payload_start<=entry[7]<=len(data)-entry[8],"wrong compact business ABI record")
    abi=struct.unpack_from("<15I",data,entry[5])
    plan=struct.unpack_from("<17I",data,entry[7])
    # The workload declares OBJECT,u32 -> u32 and one complete object binding.
    # These expected words come from EntryAbi V5/EAC2/EAP2 and the workload
    # declarations, never from successful execution output.
    binding=(d["policy"],d["source"],d["key"],1,0,0)
    expect(abi==(0,d["entry"],int.from_bytes(b"EAC2","little"),2,1,1,2,1,1,*binding),
           "unregistered compact source declaration")
    expect(plan==(0,d["entry"],int.from_bytes(b"EAP2","little"),28,0,4,4,1,0,1,0,*binding),
           "access plan differs from declared object ABI")
    # Two ingress layouts select different roots in the compact subset. Only
    # the already validated selected identity/source binding is projected out;
    # all other metadata bytes, code entry offsets and budgets stay exact.
    controls=bytearray(data)
    for at in (offset,entry[5]+4,entry[7]+4):struct.pack_into("<I",controls,at,0)
    for at in (entry[5]+9*4,entry[7]+11*4):struct.pack_into("<3I",controls,at,0,0,0)
    expect(len(inp["objects"]) == 1 and inp["objects"][0] == dict(id=101, version=0, type=0x80000001, layout=1, length=case["length"]), "changed object control")
    expect(execution["limit"] == case["limit"] == 8000000, "changed Gas budget")
    expect(execution["before"]["gas"] == dict(id=90,owner=42,balance=1000000000,version=0), "changed fee controls")
    return {**{k: inp[k] for k in ("suite", "profile_sha256", "config_sha256", "environment", "objects")},
            "entry_metadata":list(controls),
            "op":case["op"],"settle":case.get("settle",False),"limit":execution["limit"],
            "gas":execution["before"]["gas"],"accounting_policy":GAS_POLICY}


def grant_watches(deployment):
    """Decode the versioned private ABI, never infer a row layout from its size.

    The pipeline additionally binds capacities to its frozen build configuration.
    Historical batches must retain their old decoder instead of relabelling the
    old fixed 48-row observation as evidence from this adapter.
    """
    found={}
    for tag,row_bytes,counted in ((6,52,True),(8,4,False)):
        rows=[w for w in deployment["watches"] if w["tag"]==tag]
        evidence(len(rows)==1,"missing/duplicate same-build Grant/key observer")
        watch=rows[0];layout=watch.get("layout",{})
        capacity=layout.get("capacity")
        evidence(layout.get("schema")=="txplane-private-watch-v3" and
                 type(capacity) is int and 1<=capacity<=65536 and
                 layout.get("row_bytes")==row_bytes,"unsupported Grant/key observer layout")
        count_offset=capacity*row_bytes if counted else None
        length=capacity*row_bytes+(4 if counted else 0)
        evidence(layout.get("count_offset")==count_offset and watch.get("length")==length and
                 len(watch["initial"])==length,"truncated or inconsistent Grant/key observer")
        found[tag]=watch
    evidence(found[6]["layout"]["capacity"]==found[8]["layout"]["capacity"],
             "Grant/key observer capacity differs")
    return found


def grant_history(observations, deployment):
    table=grant_watches(deployment)[6]
    layout=table["layout"]
    memory = bytearray(table["initial"])
    histories = {}
    for event in observations["vm"]:
        write = event.get("write")
        if not write or write["tag"] != 6:
            continue
        offset, payload = write["offset"], bytes(write["bytes"])
        evidence(0 <= offset <= len(memory)-len(payload), "Grant observation outside table")
        memory[offset:offset+len(payload)] = payload
        count, = struct.unpack_from("<I", memory, layout["count_offset"])
        evidence(count <= layout["capacity"], "invalid Grant count")
        for i in range(count):
            row = list(struct.unpack_from("<13I", memory, i*52))
            if not histories.get(i) or histories[i][-1] != row:
                histories.setdefault(i, []).append(row)
    return histories


def physical(case, x, deployment):
    obs = x["observations"]
    histories = grant_history(obs, deployment)
    all_rows = [row for history in histories.values() for row in history]
    if case["entry"] not in ("policy_deny","policy_escalate"):
        evidence(all_rows, "no actual Grant transitions")
    sources=x["source_pages"]
    evidence(len(sources)==1 and sources[0]["object"]==0,"input object to VM backing mapping absent")
    source=sources[0]
    body=bytes([7])+bytes(case["length"]-1)
    padded=body+bytes((-len(body))%4096)
    hashes=[hashlib.sha256(padded[i:i+4096]).hexdigest() for i in range(0,len(padded),4096)]
    expect(source["before"]==source["after"]==hashes,"immutable canonical source changed")
    pages = [p for e in obs["vm"] for p in e.get("pages") or [] if p["object"] == source["handle"]]
    obligations = set(case["obligations"])
    calls=[e["call"] for e in obs["vm"] if e["kind"]=="EcallEnter" and e["mode"]=="User"]
    for obligation,kcall in (("create",5),("delete",6),("lookup",8),("recipient",7),("atomic",3)):
        if obligation in obligations:
            evidence(kcall in calls,f"registered {obligation} action never executed")
    if "live-child" in obligations:
        evidence(calls.count(1)>=2,"live-derived-delete did not reach reentrant call")
    if "ro-share" in obligations:
        ro = [p for p in pages if p["perm"] & 1 and not p["perm"] & 2]
        expect(any(a["backing"] == b["backing"] and a["view"] != b["view"] for a in ro for b in pages), "read-only child did not share real backing")
        first_call = next((i for i,e in enumerate(obs["vm"])
                           if e["kind"] == "EcallEnter" and e["mode"] == "User" and e["call"] == 1), None)
        evidence(first_call is not None, "read-only borrow never entered child call")
        expect(not any(e["copy_bytes"] for e in obs["vm"][first_call:]),
               "compatible read-only child copied object bytes")
        if case["entry"] == "read":
            expect(not any(e["copy_bytes"] for e in obs["vm"]),
                   "compatible read-only import copied object bytes")
    if "private-clone" in obligations:
        expect(any(p["perm"] & 2 and not p["immutable"] for p in pages), "no private writable projection")
        expect(any(e["copy_bytes"] > 0 for e in obs["vm"]), "private materialization has no real copy evidence")
    expect(not any(p["immutable"] and p["perm"] & 2 for p in pages), "immutable ledger backing made writable")
    if "suspend" in obligations:
        expect(any(2 in [r[7] for r in rows] for rows in histories.values()), "parent never suspended")
    if "resume" in obligations:
        expect(any(any(a[7] == 2 and b[7] == 1 for a,b in zip(rows,rows[1:])) for rows in histories.values()), "suspended parent not resumed")
    if "revoke" in obligations:
        # Same-build Kernel-private GrantRow: FRAME=1, DOMAIN=2 (not the host
        # ledger wire's subject tags). See kernel_abi/src/gate/ledger_runtime.rs.
        expect(any(any(r[2] == 1 and r[3] != 0 and r[7] == 3 for r in rows) for rows in histories.values()), "child frame grant not consumed")
    if "linear" in obligations:
        expect(any(r[7] == 3 for r in all_rows), "linear source not consumed")
    if "trap" in obligations:
        evidence(obs["meters"] and obs["meters"][0]["traps"], "forbidden access never trapped")
        expect(obs["meters"][0]["traps"][-1]["cause"]==(19 if case["op"] in (10,28) else 18),"wrong memory violation")
    if case["op"]==27:
        cross_object_target(obs,source["handle"],histories)
    pc_tags = sorted({e["call"] for e in obs["vm"] if e["kind"] == "KernelCheckpoint"})
    if case["op"] in (0,1,9) and case["terminal"]=="Completed":
        evidence({101,102,103,104,105}<=set(pc_tags),"common Grant/View/Effect execution path missing")
    if case["entry"]=="policy_allow":
        expect(any(row[9]==16 for row in all_rows),"allow POLICY did not issue the real root Grant")
    return dict(grants=len(histories), page_observations=len(pages), pc_tags=pc_tags)


def cross_object_target(obs,source_handle,histories):
    """Prove the denied read targeted the live second object's written page."""
    faults=[e for e in obs["vm"] if e["kind"]=="MemoryAccessFault"]
    evidence(len(faults)==1,"cross-object read has no unique actual memory fault")
    fault=faults[0];target=fault["fault_address"]
    expect(fault["owner"]==1 and target==obs["meters"][0]["traps"][-1]["value"],
           "cross-object read did not fail in the borrowed child")
    evidence(type(target) is int and target%4096==0,"cross-object target is not an object page")
    vpn=target//4096
    # The root creates exactly one additional object and writes marker 55 to
    # its first byte. Observe that actual page before entering the child; an
    # arbitrary unmapped address or an imported-object padding page cannot pass.
    calls=[e for e in obs["vm"] if e["kind"]=="EcallEnter" and e["mode"]=="User"]
    evidence([e["call"] for e in calls]==[4,5,4,1,4],"cross-object workload did not reach CREATE/child read")
    child=calls[3]["sequence"]
    root_words=[w for e in obs["vm"] if e.get("sequence",0)<child for w in e.get("object_words",[])
                if w["va"]==vpn and w["word"]==55 and w["object"]!=source_handle]
    evidence(root_words,"fault target was not the root's live created object marker")
    before=[p for e in obs["vm"] if e.get("sequence",0)<child for p in e.get("pages") or []]
    expect(any(p["va"]==vpn and p["slot"]==0 and p["perm"]&2 and not p["immutable"] and
               p["object"]!=source_handle and any(w["backing"]==p["backing"] for w in root_words)
               for p in before),"fault target lacked a distinct writable root mapping")
    expect(not any(p["va"]==vpn and p["slot"]==1 and p["perm"]&1
                   for e in obs["vm"] for p in e.get("pages") or []),"created object leaked into child mapping")
    expect(any(r[1]==0 and r[2]==1 and r[3]==1 for rows in histories.values() for r in rows) and
           not any(r[1]!=0 and r[2]==1 and r[3]==1 for rows in histories.values() for r in rows),
           "child authority did not remain confined to the input object")


def canonical(x):
    # Physical pointers and measurements are not semantic. Ownership, versions,
    # ordered effects, errors and actual Gas/Fee are deliberately NOT erased.
    inp = x["observations"]["input"]
    mapping = {c["artifact"]: f"code-{i}" for i,c in enumerate(inp["contracts"])} if inp else {}
    after = copy.deepcopy(x["after"])
    for row in after["objects"]:
        if row["value"] and row["value"]["owner"].startswith("contract:"):
            code = int(row["value"]["owner"].split(":")[1])
            row["value"]["owner"] = mapping.get(code, f"contract:{code}")
    after["bindings"] = [[mapping.get(c,c),k,o] for c,k,o in after["bindings"]]
    r = x["receipt"]
    # Same-layout replay retains actual logical write Grant/Frame IDs. Equality
    # checks determinism only; it does not establish their authorization lineage.
    effects=copy.deepcopy(x["observations"]["effects"])
    return dict(state=after, result=returned(x), effects=effects,
                events=r["events"], status=r["status"], failure=r["failure"], gas=r["gas"], fee=r["fee"])


def root_authority(case, x, deployment, *, registered_writer=False, object_type=None):
    """Read the actual same-build Grant/key tables BEFORE the first user KCALL."""
    inp=x["observations"]["input"]
    expected_bound=[dict(contract=0,key=1,object=0,rights=7)] if case["layout"]=="bind" else []
    expected_args=[dict(object=0,path=0,rights=7)] if case["layout"]=="object" else []
    expect(inp["bound"]==expected_bound and inp["arguments"]==expected_args,"paired ingress rights differ")
    watches=grant_watches(deployment)
    memories={tag:bytearray(w["initial"]) for tag,w in watches.items()}
    entered=False
    for event in x["observations"]["vm"]:
        if event["kind"]=="EcallEnter" and event["mode"]=="User":
            entered=True;break
        write=event.get("write")
        if write and write["tag"] in memories:
            data=memories[write["tag"]];offset=write["offset"];payload=bytes(write["bytes"])
            evidence(0<=offset<=len(data)-len(payload),"root observer write outside table")
            data[offset:offset+len(payload)]=payload
    evidence(entered,"paired root never reached user code")
    row=list(struct.unpack_from("<13I",memories[6]))
    expect(struct.unpack_from("<I",memories[6],watches[6]["layout"]["count_offset"])[0]==1,"paired root has extra authority")
    mapping = 1 if registered_writer else 3
    expect(row==[0xffffffff,0,2,0,0,0,3,1,0xffffffff,0xffffffff,0,0,mapping],"paired root authority differs from the declared ingress protocol")
    expect(struct.unpack_from("<I",memories[8])[0]==1,"paired root binding key differs")
    return dict(object="input:0",subject="domain:root",rights=3,mapping_rights=mapping,
                status="active",parent=None,key=1,type=object_type if object_type is not None else (0x80000000 if registered_writer else 61447),length=case["length"])


def stage_declaration(case):
    """Unfiltered STAGE body quote from the finite workload specification.

    Open writable epochs may quote an unchanged UPDATE which the VM bitmap
    later removes. Acquired/transferred ownership, CREATE and DELETE remain
    explicit materials. No expected descriptor is copied from executor output.
    """
    result=[]
    if case["transition"]=="delete":
        result.append(dict(id=0,operation="Delete",length=0,ownership=False))
    elif case["entry"]=="owned" or case["transition"] in ("write","move","address") or case.get("settle"):
        owned=case["entry"]=="owned" or case["transition"] in ("move","address") or case.get("settle",False)
        result.append(dict(id=0,operation="Update",length=case["length"],ownership=owned))
    if case["transition"]=="create":
        result.append(dict(id=1,operation="Create",length=16,ownership=True))
    return result


def accounting(x,case=None):
    priced=meter(x,stage_objects=stage_declaration(case) if case else None)
    hcalls=x["observations"]["meters"][0]["hcalls"]
    def price(call,a,b):
        if call==0x84000003:
            evidence(a%4==0,"EFFECT_OBSERVE input is not an ObjectID array")
            objects=a//4;observe=GAS_POLICY["effect_observe"]
            return observe["base"]+objects*observe["per_object"]+((objects+7)//8)*observe["per_bitmap_byte"]
        return GAS_POLICY["hcall_family_prices"][f"{call>>24:02x}"]+(a+3)//4+(b+3)//4
    host=sum(price(call,a,b) for call,a,b,paid in hcalls if paid)
    return {**priced,"hcall_cost":host,"terminal_cost":priced["priced_gas"]-priced["instruction_cost"]-host,
            "hcall_count":len(hcalls)}


def effect_reference(case, model, effects):
    rows = {r["id"]:r["value"] for r in model["objects"]}
    result = []
    for ident in effects["changed"]:
        value = rows[ident]
        op = "Delete" if ident in effects["deleted"] else "Create" if ident in effects["created"] else "Update"
        owner = None
        if op == "Create":
            owner = dict(grant=1,frame=0,contract=0,status=1,key=0,recipient=dict(contract=0))
        elif op == "Update":
            if case.get("settle") or case["transition"] == "address":
                owner = dict(grant=0,frame=0,contract=0,status=3,key=0,recipient=dict(address=[77]+[0]*31))
            elif case["transition"] == "move":
                owner = dict(grant=0,frame=0,contract=0,status=3,key=2,recipient=dict(contract=1))
            elif case["entry"] == "owned":
                owner = dict(grant=0,frame=0,contract=0,status=1,key=1,recipient=dict(contract=0))
        result.append(dict(id=ident-101,operation=op,type=0x80000000 if op=="Create" else 0x80000001,length=len(value["bytes"]) if value else 0,
                           data=value["bytes"] if value else [],ownership=owner))
    return result


def watched_rows(observations, deployment, tag, words, sequence):
    watches = [watch for watch in deployment["watches"] if watch["tag"] == tag]
    evidence(len(watches) == 1, "missing unique lineage table watch")
    watch = watches[0]
    layout = watch["layout"]
    row_bytes = words * 4
    count_at = layout["capacity"] * row_bytes
    evidence(layout["schema"] == "txplane-private-watch-v3" and
             layout["row_bytes"] == row_bytes and layout["count_offset"] == count_at,
             "unexpected lineage watch layout")
    memory = bytearray(watch["initial"])
    evidence(len(memory) == count_at + (12 if tag == 9 else 4), "truncated lineage watch")
    for event in observations["vm"]:
        change = event.get("write")
        if event["sequence"] > sequence or not change or change["tag"] != tag:
            continue
        offset, data = change["offset"], bytes(change["bytes"])
        evidence(0 <= offset <= len(memory) - len(data), "lineage watch outside table")
        memory[offset:offset + len(data)] = data
    count, = struct.unpack_from("<I", memory, count_at)
    evidence(count <= layout["capacity"], "lineage watch count exceeds capacity")
    return list(struct.iter_unpack(f"<{words}I", memory[:count * row_bytes]))


def write_lineage(case, obs, deployment, staged):
    """Finite W-LIFECYCLE-2 effect epochs, checked against the transaction's own tables."""
    snapshots = obs["grant_snapshots"]
    evidence(len(snapshots) == 1, "missing unique final lineage snapshot")
    snapshot = snapshots[0]
    stage_calls = [event for event in obs["vm"] if event["kind"] == "EcallEnter"
                   and event["call"] == 0x84000001]
    evidence(len(stage_calls) == 1 and stage_calls[0]["transaction"] == snapshot["transaction"]
             and stage_calls[0]["sequence"] < snapshot["sequence"], "lineage snapshot outside STAGE")
    frames = snapshot["frames"].get("Ok")
    grants = snapshot["records"].get("Ok")
    evidence(isinstance(frames, list) and frames and isinstance(grants, list),
             "incomplete final frame/grant snapshot")
    private = watched_rows(obs, deployment, 6, 13, snapshot["sequence"])
    objects = watched_rows(obs, deployment, 9, 15, snapshot["sequence"])
    none = 0xffffffff
    witnesses = []
    for obj in staged:
        ident = obj["id"]
        created = obj["operation"] == "Create"
        evidence(0 <= ident < len(objects), "lineage object absent")
        objrow = objects[ident]
        expect(objrow[:3] == (ident, obj["type"], int(created)), "object origin/type mismatch")
        if created:
            # Owned retains the creating Grant and Frame through later transfers.
            # The fixture creates with Grant 1 in root Frame 0 and no bound key.
            expect(objrow[3] == 1 and objrow[6:10] == (ident, 0, 1, 0),
                   "created object's ownership source mismatches root call")
        if obj["operation"] == "Delete":
            expected = []
        elif created:
            expected = [(1, 0)]
        elif case["op"] in (1, 9):
            expected = [(1, 1)]  # imported bytes are written only by their defining child
        elif case["op"] == 3:
            expected = [(1, 1)]  # defining child receives the linear owner grant
        else:
            expected = []  # parent metadata authority does not create a byte-write epoch
        expect(obj["writes"] == [dict(grant=g, frame=f) for g, f in expected],
               "effect write epochs differ from workload authority transitions")
        for gid, fid in expected:
            evidence(gid < len(grants) and gid < len(private) and fid < len(frames),
                     "write lineage references absent Grant/Frame")
            row, grant, frame = private[gid], grants[gid], frames[fid]
            # EFFECT clears the ancestry of a consumed frame loan. Check the
            # original active loan before retirement as well as its canonical
            # final row; do not infer issuance authority from the final row.
            borrowed = not created and case["op"] in (1, 9)
            parent = 0 if fid == 1 and not borrowed else none
            # The CALL issuer is the parent. Only a direct CREATE is issued by its writer.
            issuer = fid if created else frame["parent"]
            if borrowed:
                issued = (0, ident, 1, fid, 0, 0, 3, 1, issuer, 2, 2, 0, 3)
                history = [watched_rows(obs, deployment, 6, 13, event["sequence"])
                           for event in obs["vm"]
                           if event["sequence"] < stage_calls[0]["sequence"]
                           and (event.get("write") or {}).get("tag") == 6]
                expect(any(gid < len(rows) and rows[gid] == issued for rows in history),
                       "borrowed write Grant lacks its original parent/issuer/rights witness")
                expect(row[7] == grant["status"] == 3 and row[10] == 0,
                       "EFFECT loan retirement did not clear ancestry canonically")
            expect(frame["parent"] == (0 if fid else none) and frame["contract"] == fid and
                   frame["domain"] == fid and frame["state"] == 1, "write Frame ancestry mismatch")
            # Private GrantRow uses FRAME=1/DOMAIN=2. Published v4 encodes the reverse.
            expect(row[2] in (1, 2) and grant["subject_kind"] == 3 - row[2] and
                   grant["subject"] == row[3] == fid, "write Grant subject mismatch")
            expect(row[0:2] == (parent, ident) and (grant["parent"], grant["object"]) == (parent, ident)
                   and row[8] == issuer and row[6] == grant["rights"] == 3
                   and row[7] == grant["status"] and grant["status"] in (1, 2, 3),
                   "write Grant parent, issuer, object or rights mismatch")
            witnesses.append(dict(object=ident, origin="created" if created else "imported",
                                  grant=gid, parent_grant=parent, issued_parent_grant=0 if borrowed else parent,
                                  frame=fid, issued_by_frame=issuer))
    return witnesses


def failure_reference(case):
    """Stable V1 gate_error dispositions and the registered guest call graph."""
    op = case["op"]
    kind, code, frame, contract, message = 2, 0xffffffff, 0, 0, []
    if case["entry"] in ("policy_deny", "policy_escalate"):
        kind, frame, contract = 3, 0xffffffff, 0xffffffff  # before root Frame
    elif op == 22:
        kind, code, message = 1, 122, list(b"w-lifecycle-2")
    elif op == 31:
        kind, frame, contract = 3, 1, 1
    elif op in (14, 24, 25):
        kind = 3  # CALL policy/safety-bound denial
    elif op in (8, 10, 11, 27, 28):
        code = (-1005) & 0xffffffff  # physical load/store trap
        if op in (10, 11, 27):
            frame = contract = 1
    elif op in (13, 23):
        frame = contract = 1  # forbidden operation in borrowed child
    elif op == 26:
        frame = 2  # child calls back into root with a live derived grant
    else:
        expect(op in (12, 15, 16, 17, 18, 21), "unregistered failure model")
    return dict(kind=kind,code=code,frame=frame,contract=contract,message=message)


def rejection_reference(case):
    name = case["mutation"]
    code, number = "VmExecutionFailed", None
    if case["terminal"] == "NativeReject":
        code, number = ("ObjectVersionMismatch", 7) if name == "stale_version" else ("InvalidTransaction", 1)
    elif name in ("duplicate_binding", "zero_key", "rights", "wrong_contract"):
        code, number = "InvalidAbi", 19
    failure = None if number is None else dict(kind=3,code=number,frame=0xffffffff,contract=0xffffffff,message=[])
    return f"Rejected({code})", failure


def equivalence(case, x, authority):
    """V2 projection; full native snapshots and fees remain in canonical/raw."""
    result=canonical(x)
    result.pop("gas");result.pop("fee");result["state"].pop("gas")
    # V2 compares common business effects across the two ingress layouts.
    # Their different authority histories remain in the full native canonical.
    for stage in result["effects"]:
        for row in stage["objects"]:
            row.pop("writes",None)
    if case["comparison"]=="rollback":
        # Compare the rollback relation, not two different native source owners.
        # Equality of all actual owner/version/body/binding fields is checked here
        # AND by the independent native model. No changed field is normalized away.
        expect(x["after"]["objects"]==x["before"]["objects"] and
               x["after"]["bindings"]==x["before"]["bindings"],"paired failure did not restore exact native prestate")
        result["state"]={"restored_to_native_prestate":True}
    else:
        expect(case["comparison"]=="final-state","unregistered comparison scope")
    return dict(scope=case["comparison"],authority=authority,**result)


def evaluate(case, raw, deployment):
    evidence(raw["contract"] == CONTRACT and raw["case"] == case and raw["suite"] == 7, "case/contract substitution")
    x = raw["execution"]
    evidence(hashlib.sha256(bytes(x["input"])).hexdigest() == x["input_sha256"], "transaction hash mismatch")
    evidence(deployment["receipt"]["status"] == "Committed", "no normal deployment")
    evidence(isinstance(deployment.get("child_id"), int), "missing defining child identity")
    evidence(deployment.get("registered_types")==dict(input=0x80000001,created=0x80000000,input_definer=deployment["child_id"],created_definer=100),"registered type definition/source binding differs")
    evidence(raw["deployment_sha256"] == digest(deployment), "wrong deployment prestate")
    if case["boundary"] != "none":
        change = raw["mutation"]
        evidence(change and change["hit_count"] == 1 and change["name"] == case["mutation"] and change["boundary"] == case["boundary"], "mutation did not hit registered boundary")
        evidence(change["before"] != change["after"] or case["boundary"] == "configuration", "no actual mutation")
    errors, metrics, comparable = [], {}, None
    try:
        obs, r = x["observations"], x["receipt"]
        if case["terminal"] in ("NativeReject", "BoundaryReject"):
            status, expected_failure = rejection_reference(case)
            expect(r["status"] == status and r["failure"] == expected_failure, "wrong authority rejection kind/code/source")
            expect(r["gas"] == 0 and r["fee"] is None, "authority rejection charged a fee")
            expect(not obs["effects"], "rejected authority staged business effects")
            expect(not any(e["kind"]=="EcallEnter" and e["mode"]=="User" for e in obs["vm"]),"corrupted authority reached guest execution")
            expect(x["before"] == x["after"], "authority rejection changed state/fee")
            expect(not any(r[k] for k in ("events", "created", "changed", "deleted")), "rejection published effects")
            text = " ".join(r["trace"])
            expect("gas object" not in text.lower() and "fee terms" not in text.lower(), "unrelated fee rejection")
            if case["terminal"] == "BoundaryReject":
                if obs["termination"]:
                    evidence(len(obs["termination"])==1,"ambiguous boundary rejection")
                    expect(obs["termination"][0]["class"]=="KernelFault","wrong trusted-input rejection class")
                    metrics["fees"]=accounting(x);metrics["reset"]=cleanup(x)
                    metrics["rejection_stage"]="kernel-before-user"
                else:
                    expect(raw["mutation"]["rejection"],"mutation was not caught by the real validator")
                    metrics["rejection_stage"]="host-factory"
            else:
                expect(not obs["termination"],"invalid native root reached Kernel")
                metrics["rejection_stage"]="chain-admission"
        else:
            evidence(len(obs["termination"]) == len(obs["meters"]) == 1, "missing terminal/meter")
            expect(obs["termination"][0]["class"] == case["terminal"], "wrong termination")
            for check,fn in (("controls",lambda:declaration(case,x)),("fees",lambda:accounting(x,case)),("reset",lambda:cleanup(x)),("physical",lambda:physical(case,x,deployment))):
                try:
                    metrics[check]=fn()
                except (AssertionError,ValueError) as exc:
                    if isinstance(exc,EvidenceError):raise
                    errors.append(check+": "+str(exc))
            if case["op"] in (4, 6, 18, 21):
                # In a USER KCALL a7 is the selector and a1 is the actual request length.
                lengths = [t["gpr"][11] for t in obs["meters"][0]["traps"]
                           if t["cause"] == 1 and t["gpr"][17] == 5]
                expect(lengths == [12 if case["op"] == 21 else 8],
                       "CREATE did not present the registered wire format")
                metrics["create_request_bytes"] = lengths[0]
            model, effects = reference(case, x["before"], deployment["child_id"])
            expect(x["after"]["objects"] == model["objects"] and x["after"]["bindings"] == model["bindings"], "state/ownership/version differs from reference model")
            expect(all(r[k] == v for k,v in effects.items()), "receipt effects differ from reference model")
            if case.get("unit") == "E02-FAMILY":
                from family import evaluate_family
                metrics["grant_family"] = evaluate_family(case, x, deployment, model)
            elif case["terminal"] == "UserError":
                expect(failure(x) == failure_reference(case), "wrong failure kind/code/source/message")
                expect(not r["events"] and not obs["effects"], "failed transaction published business effects")
            else:
                expect(r["failure"] is None, "successful receipt retained a failure")
                expect(returned(x) == list(case["op"].to_bytes(4,"little")), "wrong guest result")
                child = case["op"] in (0,1,3,9)
                tags = [1,1,2] if child else [1]
                if case["op"] == 9:
                    tags.append(4)
                tags.append(3)
                expect([e["type"] for e in r["events"]] == tags, "extra/missing/reordered events")
                expect(all(bytes(e["topics"]) == b"w-lifecycle-2" for e in r["events"]), "wrong event topic")
                for event in r["events"]:
                    expected_value=7 if event["type"]==1 else 42 if event["type"]==4 else case["op"]
                    expect(event["payload"]==list(expected_value.to_bytes(4,"little")),"wrong event payload")
                expect(r["events"][0]["frame"]==r["events"][-1]["frame"]==0,"wrong root event frame")
                if child:
                    expect(r["events"][1]["frame"]==r["events"][2]["frame"]==1,"wrong child event frame")
                sources = [0,1,1] if child else [0]
                if case["op"] == 9:
                    sources.append(0)
                sources.append(0)
                expect([e["frame"] for e in r["events"]] == sources and
                       [e["contract"] for e in r["events"]] == sources, "wrong event source")
                expect(len(obs["effects"]) == 1 and obs["effects"][0]["trace_level"] == (2 if case.get("trace_level") == "lineage" else 1), "missing stage at the selected trace level")
                staged = obs["effects"][0]["objects"]
                expect([{k:v for k,v in item.items() if k!="writes"} for item in staged] == effect_reference(case,model,effects),
                       "staged identity/type/ownership/body differs from independent model")
                if staged:
                    metrics["write_lineage"] = write_lineage(case, obs, deployment, staged)
            if case.get("pair"):
                metrics["root_authority"]=root_authority(case,x,deployment,registered_writer=True,object_type=0x80000001)
                comparable=equivalence(case,x,metrics["root_authority"])
        if case["boundary"] == "configuration":
            expect(bool(raw["mutation"]["rejection"]), "unauthorized configuration replacement accepted")
            expect(raw["mutation"]["before"] == raw["mutation"]["after"], "denied update changed configuration")
        if case["boundary"] == "transport":
            t = raw["mutation"]["transport"]
            evidence(t["source_offset"] != 0 and t["copied_pages"] == (case["length"]+4095)//4096, "incompatible transport not physically copied")
            expect(t["input_hash"] == hashlib.sha256(bytes([7])+bytes(case["length"]-1)).hexdigest(), "transport copied wrong data")
            expect(t["pages"] == x["source_pages"][0]["before"], "transport output is not the actual imported backing")
    except (AssertionError, ValueError) as exc:
        if isinstance(exc,EvidenceError):
            raise
        errors.append(str(exc))
    return dict(status="counterexample" if errors else "pass", errors=errors, metrics=metrics,
                canonical=canonical(x), canonical_sha256=digest(canonical(x)),
                equivalence=comparable, equivalence_sha256=digest(comparable) if comparable else None)
