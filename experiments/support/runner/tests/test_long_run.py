import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from long_run import verify_raw
from t6_scan import encoded, sha


class StreamingEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.request = {"workload": "minimal", "max_transactions": 2, "max_duration_ms": 1000,
                        "max_history_ids": 3, "max_output_bytes": 1048576, "segment_transactions": 2,
                        "execution": {"configuration": {}}}
        self.rows = []
        for tx in range(1, 4):
            self.rows.append({"transaction_id": tx, "role": "deploy" if tx == 1 else "measure",
                "preparing_ns": tx*10, "service_start_ns": tx*10+1, "service_end_ns": tx*10+5,
                "runner_history_counts_before_archive": [(tx-1)%2+1, tx], "process_rss_kib": 100,
                "stages": None, "imports": [], "receipt": {"transaction_id": tx, "status": "Committed",
                "native_instructions": 5, "returned_hex": "", "changed_objects": [], "created_objects": [],
                "deleted_objects": [], "events": [], "events_hex": []}})
        self.summary = {"schema": "txplane.long-run.result.v1", "driver_sha256": "driver",
            "request_sha256": sha(encoded(self.request)), "segments": 2, "completed_invocations": 2,
            "service_ns": 8, "history_counts": [0, 3], "peak_sampled_process_rss_kib": 100,
            "elapsed_ns": 40, "stop_reason": "transaction-limit", "terminal_status": "completed"}
        self.save()

    def save(self):
        (self.root / "request.json").write_bytes(encoded(self.request))
        manifest = []
        for i, start in enumerate(range(0,len(self.rows),2)):
            rows=self.rows[start:start+2]
            data = b"".join(json.dumps(r).encode()+b"\n" for r in rows)
            name = f"segment-{i:08}.jsonl"
            (self.root/name).write_bytes(data)
            manifest.append({"file": name, "sha256": sha(data), "rows": len(rows),
                             "first_transaction_id": rows[0]["transaction_id"], "last_transaction_id": rows[-1]["transaction_id"]})
        (self.root / "segments.jsonl").write_bytes(b"".join(json.dumps(s).encode()+b"\n" for s in manifest))
        (self.root / "summary.json").write_bytes(encoded(self.summary))

    def test_valid_stream_and_no_tail_claim(self):
        result = verify_raw(self.root, self.request, "driver")
        self.assertEqual(result["status"], "MEASUREMENTS_VALIDATED")
        self.assertFalse(result["science_pass"])

    def test_interrupted_and_tampered_segments_rejected(self):
        (self.root / "segment-00000002.partial").write_bytes(b"partial")
        with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")
        (self.root / "segment-00000002.partial").unlink()
        with (self.root / "segment-00000000.jsonl").open("ab") as handle: handle.write(b"{}\n")
        with self.assertRaises((ValueError, KeyError)): verify_raw(self.root, self.request, "driver")

    def test_history_reset_wrong_result_and_missing_stages_rejected(self):
        original = copy.deepcopy(self.rows)
        for key, value in (("runner_history_counts_before_archive", [1, 1]), ("transaction_id", 9)):
            self.rows = copy.deepcopy(original)
            self.rows[2][key] = value
            self.save()
            with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")
        self.rows = original
        self.rows[2]["receipt"]["returned_hex"] = "0000"
        self.save()
        with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")

    def test_resource_stop_is_not_pass_and_wrong_completion_rejected(self):
        self.summary.update(stop_reason="history-budget", terminal_status="stopped")
        self.save()
        self.assertEqual(verify_raw(self.root, self.request, "driver")["status"], "NOT_ADMITTED")
        self.summary["terminal_status"] = "completed"
        self.save()
        with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")

    def test_output_history_budgets_and_extra_segments(self):
        for key, value in (("max_output_bytes", 1), ("max_history_ids", 2)):
            old = self.request[key]
            self.request[key] = value
            self.summary["request_sha256"] = sha(encoded(self.request))
            self.save()
            with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")
            self.request[key] = old
        self.summary["request_sha256"] = sha(encoded(self.request))
        self.save()
        (self.root / "segment-00000009.jsonl").write_text("{}\n")
        with self.assertRaises(ValueError): verify_raw(self.root, self.request, "driver")

    def test_mixture_rejections_do_not_advance_state_and_recovery_is_checked(self):
        self.request["mix"]={"pattern":["update","early","update"],"mode":"mixed","recovery_window":4}
        self.request["workload"]="persistent-update"
        self.rows.append(copy.deepcopy(self.rows[-1]))
        self.request.update(max_transactions=3,max_history_ids=4)
        successes=0
        for tx,row in enumerate(self.rows,1):
            row.update(transaction_id=tx,preparing_ns=tx*10,service_start_ns=tx*10+1,service_end_ns=tx*10+5,
                       runner_history_counts_before_archive=[(tx-1)%2+1,tx])
            row["receipt"]["transaction_id"]=tx
            if tx==1: continue
            failure=tx==3
            row.update(scheduled_kind="early" if failure else "update",operation="early" if failure else "update",
                       recovery_position=1 if tx==4 else None,imports=[{"id":97,"version":successes}])
            row["receipt"].update(status="Rejected" if failure else "Committed",raw_status="Rejected(InvalidEffect)" if failure else "Committed",
                failure={"error_code":77} if failure else None,changed_objects=[] if failure else [97],
                returned_hex="" if failure else ((successes+1)*1024).to_bytes(4,"little").hex())
            if not failure: successes+=1
        self.summary.update(request_sha256=sha(encoded(self.request)),completed_invocations=3,service_ns=12,
            history_counts=[0,4],elapsed_ns=50,successful_invocations=2,rejected_invocations=1,
            final_object={"id":97,"version":2,"data_hex":((2).to_bytes(4,"little")*1024).hex(),"valid":True})
        self.save()
        result=verify_raw(self.root,self.request,"driver")
        self.assertEqual((result["successful"],result["rejected"]),(2,1))
        self.rows[-1]["recovery_position"]=2;self.save()
        with self.assertRaises(ValueError): verify_raw(self.root,self.request,"driver")
        self.rows[-1]["recovery_position"]=1;self.rows[2]["receipt"]["failure"]["error_code"]=78;self.save()
        with self.assertRaises(ValueError): verify_raw(self.root,self.request,"driver")


if __name__ == "__main__":
    unittest.main()
