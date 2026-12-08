from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from continuous_suite import build_identity, phase4_identity, check_sampling, prepare, TOOLS, required
from main import profile_config
from stage_matrix import canonical_plan, BATCHES
from application_workloads import plan as application_plan
from t6_scan import read, write_new, sha
from activation_replay import validate


class PeriodicTests(unittest.TestCase):
    def test_frozen_orchestration_aa_before_candidates_and_reuses_shape_scale(self):
        for tier in ("daily", "periodic"):
            with self.subTest(tier=tier), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                baseline = root/"baseline.json"
                write_new(baseline, {"created_unix_ns": 1, "batches": {}})
                identity = dict(source_files_sha256="s", driver_sha256="d", kernel_sha256="k", host_build={})
                builds = {}
                for kind in required(tier):
                    path = root/kind
                    path.mkdir()
                    write_new(path/"build.json", {**identity, "workload": kind})
                    write_new(path/"source-files.json", {"experiments/support/runner/"+p.name: sha(p.read_bytes()) for p in TOOLS.glob("*.py")})
                    (path/"handoff").mkdir()
                    plan = application_plan(profile_config("perf")) if kind == "application" else canonical_plan(kind)
                    write_new(path/"handoff/plan.json", plan)
                    builds[kind] = path
                args = SimpleNamespace(directory=root/"suite", prefix="unit-only", tier=tier,
                    baseline=baseline, build=[k+"="+str(v) for k,v in builds.items()],
                    phase4=root/"campaign" if tier == "periodic" else None,
                    noise_policy=None, t6_pilot=root/"pilot", step_timeout_seconds=86400)
                with patch("continuous_suite.regression_gate.check", side_effect=lambda r: r), \
                     patch("continuous_suite.regression_gate.compatible_build"), \
                     patch("continuous_suite.check_build", side_effect=lambda p: read(p/"build.json")), \
                     patch("continuous_suite.phase4_identity"), patch("continuous_suite.file_sha", side_effect=lambda p: sha(p.read_bytes()) if p.is_file() else "campaign"):
                    prepare(args)
                suite = read(root/"suite/suite.json")
                jobs = suite["jobs"] + suite["matrix_jobs"]
                seen = set()
                paths = [j["run"] for j in jobs]
                self.assertEqual(len(paths), len(set(paths)))
                for job in jobs:
                    if job["id"] == "application": continue
                    if job.get("comparison") == "formal-loop":
                        self.assertEqual(seen, set(BATCHES))
                        self.assertIn("--noise-reference", job["argv"])
                    elif job.get("comparison") == "reference-aa" or job["id"] in ("shape", "scale"):
                        seen.add(job.get("kind", job["id"]))
                self.assertEqual(len(suite["matrix_jobs"]), 5 if tier == "daily" else 8)
                self.assertEqual(suite["profile"], "perf")
                self.assertEqual(set(suite["candidate_runs"]), set(required(tier)))

    def test_normal_without_sampling_field_uses_complete_explicit_schedule(self):
        plan = {"cells": [{"id": "one"}], "schedule": [dict(cell_id="one", seed=0, repetition=r) for r in range(7)]}
        check_sampling(plan, "perf")
        for bad in (plan["schedule"][:-1], plan["schedule"]+plan["schedule"][:1],
                    plan["schedule"][:-1]+[dict(cell_id="other", seed=0, repetition=6)]):
            with self.assertRaises(ValueError): check_sampling({**plan, "schedule": bad}, "perf")

    def test_build_comparison_is_bytes_not_just_commit(self):
        a = dict(source_files_sha256="s", driver_sha256="d", kernel_sha256="k", host_build={})
        self.assertNotEqual(build_identity(a), build_identity(a | {"driver_sha256": "other"}))

    def test_completed_campaign_cannot_fill_current_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); (root/"runs/old").mkdir(parents=True)
            with patch("phase4_campaign.check", return_value={"cases": [{"id": "test"}]}):
                with self.assertRaisesRegex(ValueError, "fresh"):
                    phase4_identity(root, {})

    def test_replay_requires_exact_semantic_digests_and_upgrade(self):
        text = ("TXPLANE_KERNEL_UPGRADE_RESULT status=PASS compatibility_checked=1 incompatible_rejected=1 "
                "historical_replay=1 before_workload=Committed after_workload=Committed "
                + " ".join(k+"="+"a"*64 for k in ("before_result_digest", "after_result_digest", "replay_result_digest"))
                + " kernel_before_sha256=v1 kernel_after_sha256=v2")
        validate("historical", text)
        for bad in (text.replace("replay_result_digest=a", "replay_result_digest=b"), text.replace("v2", "v1"),
                    text.replace("historical_replay=1", "historical_replay=0"), text+"\n"+text):
            with self.assertRaises(ValueError): validate("historical", bad)


if __name__ == "__main__": unittest.main()
