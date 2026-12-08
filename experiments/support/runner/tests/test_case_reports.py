"""Reporting regressions: denominators, failure separation and archive integrity."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SUPPORT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SUPPORT))
import case_reports
import evidence_archive

spec = importlib.util.spec_from_file_location("report_test_runner", SUPPORT / "main.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def fixture(iteration=0, scale=1):
    steps = [dict(name="first", mode=0, expect="commit"),
             *[dict(name=f"steady-{i}", mode=0, expect="commit") for i in range(8)],
             dict(name="read-final", mode=1, expect="commit"), dict(name="oog", mode=3, expect="oog"),
             dict(name="recovery", mode=0, expect="commit")]
    variants = []
    for probe, factor in (("off", 1), ("trace", 2)):
        rows = []
        for index, step in enumerate(steps):
            rows.append(dict(name=step["name"], start_ns=(10+index*10)*scale*factor,
                before={'value':index}, after={'value':index+1}, transaction_bytes=[index],
                service_start_ns=(11+index*10)*scale*factor, end_ns=(15+index*10)*scale*factor,
                probe_counts=None,
                receipt=dict(status="Committed" if step["expect"] == "commit" else "Rejected(ResourceExhausted)",
                             gas=7, fee={"amount":7}, transaction=index, changed=[], created=[], deleted=[], failure=None, events=[]),
                observation=dict(meters=[dict(instructions=[3,2,1])]) if probe == "trace" else None))
        variants.append(dict(probe=probe, observer_attached=probe=='trace', initial={'value':0},
                             deployment={'artifact':'fixture'}, transactions=rows, setup_ns=5*scale*factor,
                             steady_start_ns=rows[1]["start_ns"], steady_end_ns=rows[8]["end_ns"], total_ns=130*scale*factor))
    plain=variants[0]
    timed=copy.deepcopy(plain)
    timed.update(timed=True,per_transaction_body_capture=False,controller_attached=False,
                 final=plain['transactions'][8]['after'],transactions=copy.deepcopy(plain['transactions'][:9]),
                 total_ns=100*scale,json_assembly_after_sequence_ns=100*scale)
    for row in timed['transactions']:row['before']=row['after']=None
    return dict(case_id="E09-COUNTER", seed=0, iteration=iteration, variants=variants,timed_sequence=timed), dict(
        steps=steps,sampling=dict(cold=1,warmup=0,steady=8))


class ReportTests(unittest.TestCase):
    def test_application_archive_gate_requires_both_cases_and_bound_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            evidence_archive.write(root/'archive.json',{})
            evidence_archive.write(root/'replay.json',{'status':'pass'})
            entries=[]
            for case,operations in [('E09-TRANSFER',['transfer']),('E09-COUNTER',['read','increment'])]:
                run='runs/'+case
                path=root/run/'tables/application-consistency.json'
                pairs=[dict(iteration=0,operation=op,status='Committed',expected='commit',name='recovery') for op in operations]
                pairs.append(dict(iteration=0,operation=operations[0],status='Rejected',expected='panic',name='rollback'))
                evidence_archive.write(path,dict(status='scoped-pass',case=case,pairs=pairs,modes=['off','trace']))
                entries.append(dict(case=case,run=run,verification_sha256='fixture',tables={path.name:evidence_archive.sha(path)}))
            with self.assertRaisesRegex(ValueError,'requires TRANSFER and COUNTER'):
                evidence_archive.application_gate(root,{'runs':entries[:1]})
            gate=evidence_archive.application_gate(root,{'runs':entries})
            self.assertEqual(gate['status'],'scoped-pass')
            self.assertFalse(gate['full_gate_pass'])
            self.assertEqual(gate['coverage']['E09-COUNTER'],['increment','read'])
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'table changed'):
                evidence_archive.application_gate(root,{'runs':entries})

    def test_application_gate_rejects_probe_drift_and_duplicate_modes(self):
        raw, spec = fixture()
        pairs=case_reports.application_consistency(raw,spec,'raw/sample')
        self.assertEqual({p['operation'] for p in pairs},{'read','increment'})
        self.assertTrue(all(p['off_instructions'] is None for p in pairs))
        for mutate in (
            lambda v:v['variants'][1].__setitem__('probe','off'),
            lambda v:v['variants'][1]['transactions'][0]['receipt'].__setitem__('gas',8),
            lambda v:v['variants'][1]['transactions'][0]['after'].__setitem__('value',999),
            lambda v:v['variants'][1]['deployment'].__setitem__('artifact','other'),
            lambda v:v['variants'][0].__setitem__('observer_attached',True),
            lambda v:v['variants'][1]['transactions'].pop(),
        ):
            changed=copy.deepcopy(raw);mutate(changed)
            with self.assertRaises(ValueError):case_reports.application_consistency(changed,spec,'raw/sample')

    def test_read_rejection_and_recovery_do_not_inflate_steady_tps(self):
        raw, spec = fixture()
        tx, windows, probes = case_reports.application(raw, spec, "raw/sample")
        self.assertEqual([x["phase"] for x in tx[:12]], ["first"]+["steady"]*8+["read", "negative", "recovery"])
        self.assertEqual([x["operation"] for x in tx[:12]], ["increment"]*9+["read", "increment", "increment"])
        self.assertEqual(windows[0]["committed"], 8)
        self.assertEqual(windows[0]["total_committed"], 11)
        self.assertEqual(windows[0]["rejected"], 1)
        self.assertIsNone(windows[0]["success_tps"])
        self.assertIsNone(windows[1]["success_tps"])
        self.assertEqual(windows[2]['window_kind'],'timed')
        self.assertEqual(windows[2]['committed'],8)
        self.assertEqual(windows[2]['success_tps'],8e9/75)
        self.assertIsNone(tx[0]["instructions"])
        self.assertEqual(tx[12]["instructions"], 6)
        self.assertEqual(probes[0]["trace_over_off"], 2)

    def test_steady_rejection_and_wrong_window_fail_closed(self):
        raw, spec = fixture()
        for mutate in (lambda v: v["variants"][0].__setitem__("steady_end_ns", 1000),
                       lambda v: v["variants"][0]["transactions"][1]["receipt"].__setitem__("status", "Rejected")):
            changed = copy.deepcopy(raw); mutate(changed)
            with self.assertRaises(ValueError):
                case_reports.application(changed, spec, "raw/sample")

    def test_pooled_tps_uses_windows_and_excludes_warmup(self):
        samples = []
        for iteration, scale in ((-1, 100), (0, 1), (1, 3)):
            raw, spec = fixture(iteration, scale)
            samples.append((dict(sample=f"raw/s{iteration}", performance={k: 1 for k in
                ("attempts", "committed", "steady_seconds", "success_tps", "first_ns", "setup_ns", "total_ns")}), raw))
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            r.write(run / "config/effective.json", {"case":{"id":"E09-COUNTER"},"profile":{"name":"quick"}})
            r.write(run / "config/inputs/experiments/e09-application/expected/counter-v1.json", spec)
            r.write(run / "derived/verification.json", {})
            with patch.object(case_reports, "verified_samples", return_value=({"raw_checksums_sha256":"raw", "samples_sha256":"samples"}, samples)):
                case_reports.export(run, r)
            report = r.read(run / "tables/engineering.json")
            self.assertEqual(report["measured_repetitions"], 2)
            self.assertEqual(report["committed"], 16)
            self.assertEqual(report["steady_ns"], 300)
            self.assertEqual(report["pooled_success_tps"], 16e9/300)
            self.assertEqual(len(r.read(run / "tables/application.json")["samples"]), 2)

    def test_archive_rejects_modified_or_escaping_files_and_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence_archive.write(root / "raw.json", {"value":1})
            evidence_archive.write(root / "archive.json", dict(schema_version=1, runs=[{}], files={"raw.json":evidence_archive.sha(root/"raw.json")}))
            evidence_archive.check_inventory(root)
            (root/"raw.json").write_text("changed")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                evidence_archive.check_inventory(root)
            with self.assertRaisesRegex(ValueError, "escapes"):
                evidence_archive.inside(root, "../outside")
            with self.assertRaises(FileExistsError):
                evidence_archive.create([], root)


if __name__ == "__main__":
    unittest.main()
