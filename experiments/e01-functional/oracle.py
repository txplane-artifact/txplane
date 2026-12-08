#!/usr/bin/env python3
"""H0 only: reference state, independent fees, real terminal and per-path reset."""
from pathlib import Path
import json
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from real_evidence import (canonical, cleanup, dependencies, digest, execution_controls, failure, inventory, load_sample,
                           meter, no_business_commit, objects, report, require, returned, terminal)


def success(execution):
    require(terminal(execution) == "Completed" and execution["receipt"]["status"] == "Committed", "success did not commit")
    require(returned(execution) == [0,0,0,0], "wrong real root result")
    before_objects, after_objects = objects(execution["before"]), objects(execution["after"])
    require(set(before_objects) == set(after_objects) == {101}, "success changed object inventory")
    before, after = before_objects[101], after_objects[101]
    require(after == {**before, "version": before["version"] + 1, "bytes": [34] + before["bytes"][1:]}, "success state differs from independent model")
    require(execution["before"]["bindings"] == execution["after"]["bindings"], "borrow changed ownership/bindings")
    receipt = execution["receipt"]
    require(receipt["changed"] == [101] and not receipt["created"] and not receipt["deleted"] and
            receipt["failure"] is None, "success receipt effects differ from model")
    events = execution["receipt"]["events"]
    require([e["type"] for e in events] == [1, 1, 2, 3], "event ordering")
    require([e["payload"] for e in events] == [list(before["bytes"][:1]) + [0,0,0], [17,0,0,0], [0,0,0,0], [0,0,0,0]], "event content")
    require(all(bytes(e["topics"]) == b"experiment-v2" for e in events), "event topics")
    require(events[0]["frame"] == events[-1]["frame"] != events[1]["frame"] == events[2]["frame"], "root/child source frames")
    require([e["contract"] for e in events] == [0,1,1,0] and [e["frame"] for e in events] == [0,1,1,0], "wrong event source")
    effects = execution["observations"]["effects"]
    require(len(effects) == 1 and effects[0]["trace_level"] == 1, "missing Effect stage")
    staged = [{k:v for k,v in o.items() if k != "writes"} for o in effects[0]["objects"]]
    require(staged == [dict(id=0,operation="Update",type=0x80000000,length=len(after["bytes"]),
                           data=after["bytes"],ownership=None)], "staged effects differ from model")
    require(any(any(e["bits"]) for e in execution["observations"]["vm"] if e["kind"] == "EffectStageWrites"), "missing actual write watch")
    obs = execution["observations"]
    # Clean current Kernels intentionally omit SEV1 diagnostic writes. Observe
    # the real CHECK function and the continuation reachable only after Ok;
    # load_sample binds these PCs to the frozen Kernel ELF symbol inventory.
    checkpoints = []
    for tag in (106, 107):
        hits = [e for e in obs["vm"] if e["kind"] == "KernelCheckpoint" and e["call"] == tag]
        require(len(hits) == 1 and hits[0]["mode"] == "Kernel", "missing/duplicate CHECK checkpoint")
        checkpoints.append(hits[0]["sequence"])
    stages = [e for e in obs["vm"] if e["kind"] == "HcallCharge" and e["call"] == 0x84000001]
    require(len(stages) == 1 and stages[0]["status"] == 1, "missing/duplicate successful STAGE")
    require(checkpoints[0] < checkpoints[1] < stages[0]["sequence"], "CHECK did not precede STAGE exactly once")
    ordered = ["LedgerStage","CleanupBegin","LedgerReclaimFinish","CleanupFinish","ChainCommitBegin","ChainCommitFinish"]
    sequence = []
    for kind in ordered:
        matches = [e["sequence"] for e in obs["host"] if e["kind"] == kind]
        require(len(matches) == 1, f"missing/duplicate {kind}")
        sequence.append(matches[0])
    require(sequence == sorted(set(sequence)), "material/cleanup/atomic commit order changed")
    require(stages[0]["sequence"] < sequence[0], "STAGE charge did not precede material publication")
    return digest(canonical(execution))


def trigger(row):
    v, x = row["variant"], row["execution"]
    require(x["entry"] == v["entry"] and x["op"] == v["op"], "wrong workload trigger")
    if v["budget"] == "fixed":
        require(x["limit"] == 8000000 and row["calibration"] is None, "changed fixed budget")
    else:
        require(v["budget"] == "hcall-oog" and row["calibration"] is not None, "missing OOG calibration")
        calibration = row["calibration"]
        require(calibration["before"] == x["before"] and calibration["limit"] == 8000000,
                "calibration controls differ")
        success(calibration); meter(calibration); cleanup(calibration)
        charge = next((e for e in calibration["observations"]["vm"]
                       if e["kind"] == "HcallCharge" and e["call"] == 0x82000001), None)
        require(charge is not None, "missing calibrated HCALL")
        cost = 256 + (charge["a0"]+3)//4 + (charge["a1"]+3)//4
        require(x["limit"] == 8000000-charge["gas_left"]+cost-1, "wrong HCALL boundary budget")
    if v["terminal"] == "OutOfGas":
        m = x["observations"]["meters"][0]
        failed = [c for c in m["hcalls"] if not c[3]]
        if v["budget"] == "hcall-oog":
            require(not m["instruction_failed"] and len(failed) == 1 and failed[0][0] == 0x82000001,
                    "OOG did not hit the registered HCALL precharge")
        else:
            require(m["instruction_failed"] and m["failed_instruction"] is not None and not failed,
                    "OOG did not hit instruction precharge")


def verify_row(row):
    v, x = row["variant"], row["execution"]
    require(row["deployment"].get("input_type_binding") ==
            dict(defining_contract=100, local_type_id=61447, deployed_type_id=0x80000000),
            "input type is not defined by the root deployment")
    require(terminal(x) == v["terminal"], f"wrong termination: {terminal(x)} != {v['terminal']}")
    require(objects(x["before"]) == {101:dict(owner="account:42",version=0,type=0x80000000,
                                            bytes=[7]+[0]*(v["length"]-1))}, "wrong initial state")
    require(x["before"]["gas"] == dict(id=90,owner=42,balance=1000000000,version=0), "changed fee controls")
    trigger(row)
    metrics = meter(x)
    if v["terminal"] == "Completed":
        success(x)
    else:
        no_business_commit(x)
        require(returned(x) is None, "failure returned a success value")
    obs = x["observations"]
    if v["case"] == "E01-PANIC":
        r = failure(x, 101 if v["op"] == 1 else 102)
        require(r["kind"] == 1 and r["frame"] == r["contract"] == (0 if v["op"] == 1 else 1),
                "wrong panic kind/source")
    if v["case"] == "E01-USER-TRAP":
        r = failure(x)
        expected_cause = {3:16, 4:18, 5:17, 6:20, 7:4}[v["op"]]
        require(r["kind"] == 2 and r["contract"] == r["frame"] == 1, "wrong trap source")
        require(obs["meters"][0]["traps"][-1]["cause"] == expected_cause, "wrong actual trap cause")
        require(r["code"] == ((-14 if v["op"] == 7 else -1005) & 0xffffffff), "wrong normalized trap status")
        require(not any(e["type"] == 2 for e in x["receipt"]["events"]), "parent continued after trap")
    if v["case"] == "E01-HCALL-STATUS":
        service_returns = [e for e in obs["vm"] if e["kind"] == "HcallReturned" and e["status"] == 5]
        code = re.search(r"with a0=0x([0-9A-Fa-f]+)", obs["termination"][0]["detail"])
        require(service_returns and all(e["a0"] == 5 for e in service_returns) and code is not None and int(code.group(1),16) == 29, "missing RESOURCE_EXHAUSTED -> Memory fail-stop mapping")
        require(all(e["call"] >> 24 == 0x81 for e in service_returns), "wrong logical service")
    if v["terminal"] in ("OutOfGas", "KernelFault", "HostFault", "HostResourceFailure"):
        require(not obs["failure_materials"] and not x["receipt"]["failure"], "fail-stop/OOG created a user failure")
    if v["terminal"] == "OutOfGas":
        require(not any(e["kind"] == "HcallCharge" and e["call"] >> 24 == 0x84 for e in obs["vm"]), "OOG entered effect HCALL")
    reset = cleanup(x)
    follow, cold = row["followup"], row["cold"]
    require(follow["before"] == cold["before"] == x["after"], "reset comparison starts from different ledger")
    success(follow); success(cold)
    meter(follow); meter(cold)
    cleanup(follow); cleanup(cold)
    require(sum(e["kind"] == "EngineReused" for e in follow["observations"]["host"]) == 1 and
            not any(e["kind"] == "EngineReused" for e in cold["observations"]["host"]), "reset lacks actual warm/cold engine evidence")
    require(canonical(follow) == canonical(cold), "reused engine leaks prior transaction state")
    return {"meter": metrics, "reset": reset, "next_digest": digest(canonical(follow))}


def evaluate(plan, raw):
    rows = []
    for row in inventory(plan, raw):
        try:
            evidence = verify_row(row)
            rows.append({"id": row["variant"]["id"], "status": "pass", "evidence": evidence})
        except ValueError as exc:
            rows.append({"id": row["variant"]["id"], "status": "semantic-fail", "reason": str(exc)})
    return rows


def main():
    _, plan, raw = load_sample()
    if raw["case_id"] == "E01-RESET":
        rows = []
        expected = {v["case"] for v in plan["variants"]}
        baseline = None
        for child in dependencies(raw, expected):
            rows.extend(evaluate(plan, child))
            for run in child["runs"]:
                current = execution_controls(run["execution"])
                if baseline is None:
                    baseline = current
                require(current == baseline, "E01 cases changed more than their registered trigger/budget")
        rows.append({"id":"cross-case-controls","status":"pass","digest":digest(baseline)})
    else:
        rows = evaluate(plan, raw)
    return report(rows)


if __name__ == "__main__":
    sys.exit(main())
