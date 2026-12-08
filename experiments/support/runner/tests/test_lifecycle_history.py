import copy
from pathlib import Path
import sys
import tempfile
import unittest
from xml.etree import ElementTree

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lifecycle_history import Envelope, history_points, condition, render_g5, build_history, observed_positions
from t6_scan import write_new


class HistoryTests(unittest.TestCase):
    def test_duration_run_uses_observed_range_not_safety_cap(self):
        summary = {"completed_invocations":37757}
        request = {"max_transactions":1000000}
        self.assertEqual(observed_positions(summary, request), 37758)
        self.assertEqual(observed_positions(summary, request | {"residency":{"cache_entries":2}}), 37759)

    def record(self,identifier,time=1,value=10):
        return {"id":identifier,"valid":True,"version":identifier,"started_unix_ns":time,"ended_unix_ns":time+1,
            "metrics":{"test/mean_ns":{"value":value,"samples":100}},"condition":{
                "host":["Linux","node"],"cpu":0,"topology":{"numa":"0"},"host_build":{"lto":True},
                "toolchains_sha256":"toolchain","recipe":{"workload":"normal"}}}

    def test_versions_connect_without_cherry_picking(self):
        records=[self.record("v1",1,10),self.record("v2-r1",3,15),self.record("v2-r2",5,20)]
        points=history_points(records,records[0],"test/mean_ns")
        self.assertEqual([p["value"] for p in points],[10,15,20])
        self.assertEqual([p["connect_previous"] for p in points],[False,True,True])
        self.assertEqual(points[2]["relative_to_baseline_percent"],100)

    def test_workload_host_budget_and_missing_provenance_break(self):
        base=self.record("base")
        for key,value in (("host",["other"]),("cpu",2),("recipe",{"cache_entries":2}),
                          ("host_build",{"lto":False}),("toolchains_sha256",None)):
            changed=self.record("changed",3)
            changed["condition"][key]=value
            point=history_points([base,changed],base,"test/mean_ns")[1]
            self.assertFalse(point["connect_previous"])
            self.assertIsNone(point["relative_to_baseline_percent"])
            self.assertTrue(point["break_reasons"])

    def test_missing_stratum_and_failed_runs_never_bridge(self):
        base=self.record("base")
        gap={"id":"gap","valid":False,"started_unix_ns":3,"missing_reason":"not measured"}
        last=self.record("last",5)
        points=history_points([base,gap,last],base,"test/mean_ns")
        self.assertIsNone(points[1]["value"])
        self.assertFalse(points[2]["connect_previous"])
        missing=self.record("missing",3); missing["metrics"]={}
        self.assertFalse(history_points([base,missing,last],base,"test/mean_ns")[2]["connect_previous"])

    def test_zero_baseline_sample_count_and_overlap(self):
        base=self.record("base",1,0)
        candidate=self.record("next",1,20)
        candidate["metrics"]["test/mean_ns"]["samples"]=50
        point=history_points([base,candidate],base,"test/mean_ns")[1]
        self.assertIsNone(point["relative_to_baseline_percent"])
        self.assertIn("zero-baseline",point["baseline_reasons"])
        self.assertIn("overlapping-runs",point["break_reasons"])
        self.assertIn("sample-count-differs",point["break_reasons"])

    def test_spikes_events_and_uncollected_cache_are_not_erased(self):
        e=Envelope(10000,bins=10)
        for tx in range(1,10001):
            e.add(tx,{"service_ns":1000000 if tx==5555 else 1,"rss_kib":42,"resident_domains":None},
                  ["failure:late","activation-barrier"] if tx==5555 else [])
        self.assertEqual(len(e.bins),10)
        self.assertEqual(e.bins[5]["metrics"]["service_ns"],[1,1000000])
        self.assertEqual(e.bins[5]["events"]["failure:late"],1)
        with tempfile.TemporaryDirectory() as temp:
            render_g5(Path(temp),e,"test")
            svg=(Path(temp)/"g5.svg").read_text()
            ElementTree.fromstring(svg)
            self.assertIn("1000000",svg)
            self.assertIn("failure:late",svg)
            self.assertIn("not collected",svg)

    def test_artifact_paths_not_semantics_but_hashes_are(self):
        p={"host":[],"topology":{},"cpu":0}
        r={"schema":"schema","execution":{"configuration":{}},"bpa":"a","bpa_sha256":"a",
           "mix":{"mode":"mixed","early_txar":"a","early_sha256":"digest"}}
        first=condition(p,r,{})
        r["bpa"]="elsewhere"; r["mix"]["early_txar"]="elsewhere"
        self.assertEqual(first,condition(p,r,{}))
        r["bpa_sha256"]="changed"
        self.assertNotEqual(first,condition(p,r,{}))

    def test_output_cannot_replace_evidence_or_existing_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); evidence=root/"evidence"; evidence.mkdir()
            manifest=root/"history.json"
            write_new(manifest,{"schema":"txplane.lifecycle.history.v1","baseline":"a",
                "records":[{"id":"a","plan":str(evidence),"run":str(evidence)}]})
            for target in (evidence,evidence/"report",root):
                with self.assertRaises(ValueError): build_history(manifest,target)
            self.assertEqual(list(evidence.iterdir()),[])
