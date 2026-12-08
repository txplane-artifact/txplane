import sys
from pathlib import Path
import unittest
import copy
import json
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from residency_run import CacheOracle, validate_spec, verify_raw
from t6_scan import encoded, sha


class ResidencyChecks(unittest.TestCase):
    def observation(self,events,keys,builds):
        return {"events":[{"kind":kind,"key":[key]*32,"hit":hit} for kind,key,hit in events],
                "capacity_entries":1,"resident_entries":len(keys),"keys":[[key]*32 for key in keys],"builds":builds}

    def test_actual_hit_eviction_and_rebuild(self):
        oracle=CacheOracle(1)
        oracle.accept(self.observation([("lookup",1,False),("build",1,False)],[1],1))
        self.assertEqual(oracle.accept(self.observation([("lookup",1,True)],[1],1))["hits"],1)
        oracle.accept(self.observation([("lookup",2,False),("build",2,False),("evict",1,False)],[2],2))
        delta=oracle.accept(self.observation([("lookup",1,False),("build",1,False),("evict",2,False)],[1],3))
        self.assertEqual(delta["rebuilds"],1)
        self.assertEqual(oracle.totals["evictions"],2)

    def test_guessed_hits_clears_and_overflow_rejected(self):
        for observation in (self.observation([("lookup",1,True)],[],0),
                            self.observation([("build",1,False)],[1],1),
                            self.observation([("overflow",1,False)],[],0)):
            with self.assertRaises(ValueError): CacheOracle(1).accept(observation)

    def test_complete_frozen_sequence_required(self):
        request={"workload":"cache-activation","max_transactions":24,"residency":{
            "cache_entries":2,"access_cycle":["bench","state","depth3"],"before_cycles":2,"after_cycles":5}}
        validate_spec(request)
        request["max_transactions"]=25
        with self.assertRaises(ValueError): validate_spec(request)
        request["max_transactions"]=24
        request["mix"]={"mode":"mixed"}
        with self.assertRaises(ValueError): validate_spec(request)


class ActivationEvidence(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.request={"workload":"cache-activation","max_transactions":5,"max_history_ids":7,
            "max_output_bytes":1000000,"segment_transactions":8,"execution":{"configuration":{}},
            "residency":{"cache_entries":2,"access_cycle":["state"],"before_cycles":1,"after_cycles":1}}
        self.rows=[]
        roles=["deploy","deploy","before","governance","scheduled-before-activation","activation-first","post-activation-first-normal"]
        for tx,role in enumerate(roles,1):
            denied=tx==6
            module="" if tx<=2 else "kernel_governance" if tx==4 else "state"
            events=[]
            if tx in (3,4):
                key=tx-2
                events=[{"kind":"lookup","key":[key]*32,"hit":False},{"kind":"build","key":[key]*32,"hit":False}]
            elif tx>4: events=[{"kind":"lookup","key":[1]*32,"hit":True}]
            writes=0 if tx<=2 else 1 if tx<=4 else 2 if tx<=6 else 3
            state_write=tx in (3,5,7)
            receipt={"transaction_id":tx,"status":"Rejected" if denied else "Committed",
                "raw_status":"Rejected(InvalidEffect)" if denied else "Committed","failure":{"error_code":77},
                "native_instructions":1,"returned_hex":(writes*1024).to_bytes(4,"little").hex() if state_write else "",
                "changed_objects":[91] if tx==4 else [97] if state_write else [],
                "created_objects":[],"deleted_objects":[],"events":[8] if tx==4 else [],"events_hex":[]}
            self.rows.append({"transaction_id":tx,"role":role,"module":module,
                "function":"" if tx<=2 else "extend_security_module" if tx==4 else "update" if tx in (5,6) else "scan",
                "runner_history_counts_before_archive":[tx,tx],"preparing_ns":tx*100,"service_start_ns":tx*100+30,"service_end_ns":tx*100+40,
                "config_version":1+int(tx>=4),"frozen_config_sha256":"old" if tx<6 else "new",
                "activation":{"height":2,"start_ns":610,"end_ns":620} if denied else None,"stages":None,
                "object_version":writes,"process_rss_kib":100,"receipt":receipt,
                "imports":[] if tx<=2 else [{"id":81,"version":1},{"id":95,"version":0},{"id":111,"version":0}] if tx==4 else [{"id":97,"version":writes-int(state_write)}],
                "cache":{"capacity_entries":2,"resident_entries":min(2,max(0,tx-2)),"builds":min(2,max(0,tx-2)),
                         "keys":[[k]*32 for k in range(1,min(2,max(0,tx-2))+1)],"events":events}})
        self.summary={"schema":"txplane.long-run.result.v1","driver_sha256":"driver","request_sha256":sha(encoded(self.request)),
            "completed_invocations":5,"segments":1,"service_ns":50,"history_counts":[0,7],"elapsed_ns":750,
            "final_object":{"id":97,"version":3,"data_hex":(b'\x03\0\0\0'*1024).hex(),"valid":True},
            "terminal_status":"completed","stop_reason":"transaction-limit","activation":self.rows[5]["activation"]}

    def verify(self):
        data=b"".join(json.dumps(row).encode()+b"\n" for row in self.rows)
        (self.root/"request.json").write_bytes(encoded(self.request))
        (self.root/"summary.json").write_bytes(encoded(self.summary))
        (self.root/"segment-00000000.jsonl").write_bytes(data)
        (self.root/"segments.jsonl").write_bytes(json.dumps({"file":"segment-00000000.jsonl","first_transaction_id":1,"last_transaction_id":7,"rows":7,"sha256":sha(data)}).encode()+b"\n")
        return verify_raw(self.root,self.request,"driver")

    def test_real_governance_barrier_and_state_are_required(self):
        self.assertEqual(self.verify()["status"],"MEASUREMENTS_VALIDATED")
        original=copy.deepcopy(self.rows)
        for index,key,value in ((3,"config_version",1),(4,"frozen_config_sha256","new"),
                                (5,"frozen_config_sha256","old"),(6,"object_version",2),
                                (3,"imports",[]),(5,"activation",{"height":1,"start_ns":610,"end_ns":620})):
            self.rows=copy.deepcopy(original)
            self.rows[index][key]=value
            with self.assertRaises(ValueError): self.verify()

    def test_wrong_deny_and_incomplete_sequence_rejected(self):
        self.rows[5]["receipt"]["failure"]["error_code"]=78
        with self.assertRaises(ValueError): self.verify()
        self.rows[5]["receipt"]["failure"]["error_code"]=77
        self.summary["completed_invocations"]=4
        with self.assertRaises(ValueError): self.verify()
