import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from authorization_workloads import validate, seal, check_seal, report, execution, read_result, stratum
from execution_protocol import CAPABILITIES, SCHEMA, configuration, execution_request
from policy_artifacts import manifest
from t6_scan import encoded, sha, write_new


def fixture(kind="policy", route="root", outcome="allow"):
    request = {"schema":"txplane.authorization.request.v1", "samples":2,
               "execution":execution("unit"), "scenario":{"kind":kind,"route":route,"outcome":outcome}}
    phases = ["first","steady"] if kind == "policy" else [
        "before-function","governance-function","scheduled-not-active","function-first",
        "function-steady","function-steady","governance-kernel","before-kernel","kernel-first","kernel-steady","kernel-steady"]
    result = {"schema":SCHEMA, "configuration":request["execution"]["configuration"], "execution_request":request["execution"],
        "backend":"TxPlaneRv32","fallback_count":0,"process_id":1,
        "request_sha256":sha(encoded(request)), "capabilities":CAPABILITIES[:7]+["policy-and-governance-sequence-v1"],
        "timing_policy":{"service":"run_next-only","aggregation":"per-phase-independent-process-means",
            "excluded":["deployment","historical-replay"],"activation":"separate-height-barrier","process_wall_time":"diagnostic-only"},
        "terminal_status":"completed","fees_verified":True,"state_unchanged":True,
        "workload":kind,"route":route,"outcome":outcome,"transactions":[],
        "history_status":"EXACT_WIRE_REPLAY_VALIDATED",
        "activation_policy":"ordinary-governance-transactions-then-height-barrier",
        "kernel_before_sha256":"a","kernel_after_sha256":"b",
        "activations":[{"height":h,"switch_ns":1,"prepare_ns":1,"overlap_ns":0,"exposed_ns":1,"wait_ns":0,
                        "configuration":{"active_kernel_artifact":k}} for h,k in ((10,20),(20,82))]}
    for i,phase in enumerate(phases):
        reject = phase in ("before-function","scheduled-not-active") or outcome in ("deny","escalate")
        governance = phase.startswith("governance-")
        wire = bytes([i])
        row = {"phase":phase,"service_start_ns":2*i+1,"service_end_ns":2*i+2,"service_ns":1,
            "transaction_hex":wire.hex(),"transaction_sha256":sha(wire),"semantic_sha256":"s",
            "gas_after":{"version":i+1,"balance":100-i},"configuration":{"height":1},
            "logical_operation_id":f"unit:tx:{i}","attempt_id":1,
            "receipt":{"transaction_id":i+1,"status":"Rejected" if reject else "Committed","native_instructions":100,
                "cross_domain_calls":int(route=="child"),"created_objects":[],"deleted_objects":[],
                "changed_objects":[91] if governance else [],"events_hex":["01"] if governance else [],
                "failure":None if not reject else {"kind":"SemanticError" if kind=="policy" else "UserTrap",
                    "error_code":0xffffffff if kind=="policy" else (-1001 & 0xffffffff)}}}
        result["transactions"].append(row)
    result["replay"]=[dict(copy.deepcopy(row), original_phase=row["phase"]) for row in result["transactions"]]
    return request,result


class AuthorizationTests(unittest.TestCase):
    def test_stream_segment_integrity_and_no_partial(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            value = {"transactions": [], "replay": [], "stream": {"schema": "txplane.governance-stream.v1",
                "stop_reason": "workload-complete", "transactions": 1, "limits": {"segment_transactions": 2}}}
            write_new(root/"result.json", value)
            for side in ("primary", "replay"):
                folder = root/"result.segments"/side; folder.mkdir(parents=True)
                row = {"receipt": {"transaction_id": 1}}
                raw = (json.dumps({"row": row} if side == "primary" else row)+"\n").encode()
                (folder/"segment-00000000.jsonl").write_bytes(raw)
                (folder/"segments.jsonl").write_text(json.dumps({"file": "segment-00000000.jsonl", "rows": 1,
                    "first_transaction_id": 1, "last_transaction_id": 1, "sha256": sha(raw)})+"\n")
            self.assertEqual(len(read_result(root/"result.json")["transactions"]), 1)
            path = root/"result.segments/primary/segment-00000000.jsonl"
            path.write_bytes(path.read_bytes()+b" ")
            with self.assertRaises(ValueError): read_result(root/"result.json")

    def test_first_calls_from_different_cycles_never_pool(self):
        self.assertNotEqual(stratum({"phase": "kernel-repeat-first", "cycle": 0}),
                            stratum({"phase": "kernel-repeat-first", "cycle": 1}))
        self.assertEqual(execution("stream", True)["configuration"]["engine"]["vm_logging"], "quiet")

    def test_root_child_builtin_custom_are_separate_bindings(self):
        root = manifest("policy_root",0,16,16,False)
        child = manifest("policy_root",0,1,16,True)
        builtin = manifest("policy_root",0,1,1,True)
        self.assertEqual(root["entries"][0]["object_slots"][0]["policy_id"],16)
        self.assertEqual(child["entries"][0]["object_slots"][0]["policy_id"],1)
        self.assertEqual(child["call_imports"][0]["object_slots"][0]["policy_id"],16)
        self.assertEqual(builtin["call_imports"][0]["object_slots"][0]["policy_id"],1)

    def test_policy_all_routes_and_outcomes(self):
        for route in ("root","child"):
            for outcome in ("builtin","allow","deny","escalate"):
                validate(*fixture(route=route,outcome=outcome))

    def test_missing_wrong_denial_and_routing_fail_closed(self):
        request,good=fixture(route="child",outcome="deny")
        for mutate in (lambda r:r["transactions"].pop(),
                       lambda r:r["transactions"][0]["receipt"].update(failure=None),
                       lambda r:r["transactions"][0]["receipt"].update(cross_domain_calls=0),
                       lambda r:r["transactions"][0]["receipt"]["failure"].update(error_code=11),
                       lambda r:r["transactions"][0].update(transaction_hex="abcd"),
                       lambda r:r.update(request_sha256="old")):
            bad=copy.deepcopy(good); mutate(bad)
            with self.assertRaises(ValueError): validate(request,bad)

    def test_governance_and_exact_historical_bytes(self):
        request,good=fixture(kind="governance")
        validate(request,good)
        for mutate in (lambda r:r.update(activation_policy="host-setup-before-clock"),
                       lambda r:r["replay"][0].update(transaction_hex="bad"),
                       lambda r:r["replay"][0].update(configuration={"height":20}),
                       lambda r:r["replay"].pop(),
                       lambda r:r["activations"][0].update(height=20),
                       lambda r:r["transactions"][1]["receipt"].update(changed_objects=[100]),
                       lambda r:r["transactions"][3].update(phase="function-steady")):
            bad=copy.deepcopy(good); mutate(bad)
            with self.assertRaises(ValueError): validate(request,bad)

    def test_output_protection_and_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            write_new(root/"plan.json",{"schema":"unit"})
            seal(root); check_seal(root)
            with self.assertRaises(FileExistsError): seal(root)
            (root/"extra").write_text("bad")
            with self.assertRaises(ValueError): check_seal(root)

    def test_report_rejects_incomplete_repetition_matrix(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); plan=root/"plan"; out=root/"run"; out.mkdir()
            write_new(plan/"plan.json",{"repetitions":7,"requests":{"policy":{}}}); seal(plan)
            (out/"00-policy").mkdir()
            with self.assertRaises(ValueError): report(plan,out)

    def test_relocated_report_uses_raw_records_and_rejects_driver_or_process_reuse(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); plan=root/"relocated-plan"; out=root/"relocated-run"; out.mkdir()
            request,result=fixture()
            template={k:v for k,v in request.items() if k!="execution"}
            write_new(plan/"plan.json",{"profile":"perf","repetitions":2,"requests":{"policy":template},
                "driver_sha256":"driver", "build":"/no-longer-mounted/build"}); seal(plan)
            for repetition in range(2):
                directory=out/f"{repetition:02}-policy"; directory.mkdir()
                req=template | {"execution":execution(f"authorization:policy:{repetition}")}
                res=copy.deepcopy(result)
                res.update(execution_request=req["execution"], request_sha256=sha(encoded(req)),
                           driver_sha256="driver", process_id=repetition+1)
                for i,row in enumerate(res["transactions"]):
                    row["logical_operation_id"]=req["execution"]["logical_sequence_id"]+f":tx:{i}"
                write_new(directory/"request.json",req); write_new(directory/"result.json",res)
                write_new(directory/"attempt.json",{"exit_code":0,"outcome":"finished"})
            result=report(plan,out)
            self.assertEqual(result["status"],"SEMANTICS_VALIDATED")
            self.assertEqual(result["performance_admission"],"NOT_EVALUATED")
            self.assertEqual(len(result["independent_process_means"]["policy/first"]),2)
            import json
            path=out/"01-policy/result.json"
            original=json.loads(path.read_text())
            for fields in ({"driver_sha256":"old"},{"process_id":1}):
                path.write_text(json.dumps(original | fields))
                with self.assertRaises(ValueError): report(plan,out)


if __name__ == "__main__": unittest.main()
