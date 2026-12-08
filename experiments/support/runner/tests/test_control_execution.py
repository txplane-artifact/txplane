"""Synthetic scheduler/cost tests are not E04 production evidence."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_execution import assign_workers, deployment_key, driver_environment, execution_union, host_budget, project_cost
from control_normal import group_specs, producer_vectors, worker
from control_workloads import contract, draft_plan, genesis_for_variant


class ControlExecutionTests(unittest.TestCase):
    def test_driver_environment_removes_only_parent_launch_settings(self):
        original={'TXPLANE_CACHE_ROOT':'/tmp/cache','TXPLANE_FAULT_INJECTION':'on',
                  'TXPLANE_ACTIVITY_LOCK':'/shared/activity.lock','TXPLANE_PERF_CPU':'4',
                  'TXPLANE_CONFIG_PYTHON':'/bin/python','TXPLANE_DESIGN_DOCS':'/design',
                  'TXPLANE_EXPERIMENT_PYTHON':'/venv/python',
                  'RISCV_ITEXT':'unsafe','PATH':'/test/bin','HOME':'/test/home'}
        with patch.dict(os.environ,original,clear=True):
            self.assertEqual(driver_environment(),{'TXPLANE_FAULT_INJECTION':'on',
                'RISCV_ITEXT':'unsafe','PATH':'/test/bin','HOME':'/test/home'})
            self.assertEqual(dict(os.environ),original)

    def test_shared_driver_worker_preserves_semantic_override_rejection(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ,{'TXPLANE_CACHE_ROOT':'/tmp/cache','TXPLANE_BACKEND':'bad'},clear=True), \
                patch('control_normal.run',return_value=(1,0.001,'finished')) as run:
            result=worker(('attempt',directory,'/tmp/driver',0))
            self.assertEqual(run.call_args.kwargs['env'],{'TXPLANE_BACKEND':'bad'})
            self.assertEqual(result['outcome'][0],1)

    def test_sharded_selected_attack_keeps_each_fresh_snapshot_pair(self):
        plan=draft_plan()
        groups=group_specs(plan,'attack')
        selected=[g for g in groups if g['binding']=='selected']
        self.assertTrue(selected)
        for workload,variant in {(g['workload'],g.get('genesis_variant')) for g in selected}:
            original,_=producer_vectors(plan,workload,'attack','selected',variant)
            self.assertEqual([v['id'] for g in selected if (g['workload'],g.get('genesis_variant'))==(workload,variant)
                              for v in g['vectors']], [v['id'] for v in original])
        for group in selected:
            self.assertTrue(group['vectors'])
            self.assertEqual(len(group['vectors']) % 2, 0)
            for first,second in zip(group['vectors'][::2],group['vectors'][1::2]):
                self.assertEqual(first['id'].removesuffix('-ledger-snapshot-trace'),
                                 second['id'].removesuffix('-fresh-deploy-trace'))

    def test_large_object_sample_has_its_own_genesis_and_full_probe_pairing(self):
        groups=group_specs(draft_plan(),'normal')
        large=[g for g in groups if g.get('genesis_variant')=='core-cross-page']
        self.assertEqual({g['binding'] for g in large},{'mandatory','selected'})
        for group in large:
            self.assertEqual(len(group['vectors']),4)
            self.assertEqual({v['recipe']['steps'][0]['payload_hex'] for v in group['vectors']},{'01000000'})
        ordinary=genesis_for_variant()
        self.assertEqual(ordinary,contract()['genesis'])
        expanded=genesis_for_variant('core-cross-page')
        self.assertEqual(len(bytes.fromhex(expanded['objects'][0]['data_hex'])),8192)
        self.assertEqual(expanded['objects'][1:],ordinary['objects'][1:])
        self.assertEqual(len(bytes.fromhex(genesis_for_variant('core-cross-page-short')['objects'][0]['data_hex'])),4096)
        self.assertEqual(len(bytes.fromhex(contract()['genesis']['objects'][0]['data_hex'])),16)

    def request(self):
        return dict(run_id="fresh", seed=0, artifacts={"kernel": "immutable"}, genesis={"objects": []},
                    runner_config={"epoch": 2, "timestamp": 3}, profile="quick",
                    vectors=[dict(id="one", case_ids=["COVER", "EFFECT"], path_targets=["check"],
                                  probe="trace", trace_scope="security-only", setup="ledger-snapshot",
                                  recipe={"steps": [{"payload_hex": "00000000"}]}, mutation=None)])

    def test_raw_sharing_does_not_multiply_independent_samples(self):
        request = self.request()
        other = copy.deepcopy(request["vectors"][0])
        other.update(id="two", case_ids=["ATTACK"], expected={"unused_by_producer": True})
        request["vectors"].append(other)
        union = execution_union([request])
        self.assertEqual(union["independent_samples"], 1)
        self.assertEqual(union["logical_obligations"], 3)
        self.assertEqual({c["case_id"] for c in union["consumers"]}, {"COVER", "EFFECT", "ATTACK"})

    def test_conditions_never_coalesce(self):
        for field, value in (("probe", "off"), ("setup", "history"), ("cache", "warm"),
                             ("mutation", {"id": "fixture"}), ("future_input", 9),
                             ("recipe", {"steps": [{"fault": "memory-before-publish"}]})):
            with self.subTest(field=field):
                original, other = self.request(), self.request()
                other["vectors"][0].update(id="other", **{field: value})
                union = execution_union([original, other])
                self.assertEqual(union["independent_samples"], 2)
                self.assertNotEqual(*[deployment_key(row) for row in union["executions"]])
        for field, value in (("seed", 1), ("run_id", "new-batch"), ("runner_config", {"epoch": 3}),
                             ("artifacts", {"kernel": "changed"})):
            original, other = self.request(), self.request()
            other[field] = value
            self.assertEqual(execution_union([original, other])["independent_samples"], 2)

    def test_history_not_split_and_no_duplicate_obligations(self):
        request = self.request()
        request["vectors"][0]["recipe"]["steps"] *= 3
        union = execution_union([request])
        lanes = assign_workers(union, 4)
        self.assertEqual(sum(len(group["execution_ids"]) for lane in lanes for group in lane["groups"]), 1)
        with self.assertRaises(ValueError):
            execution_union([request, request])

    def test_memory_and_physical_cores_bound_parallelism(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for cpu in range(8):
                path = root / f"cpu{cpu}/topology"
                path.mkdir(parents=True)
                (path / "physical_package_id").write_text("0")
                (path / "core_id").write_text(str(cpu // 2))
            result = host_budget(4, affinity=range(8), memory_bytes=2 * 1024**3, topology_root=root)
            self.assertEqual(result["workers"], 2)
            self.assertEqual(result["cpus"], [0, 2])
            with self.assertRaises(ValueError):
                host_budget(4, affinity=[0], memory_bytes=1024**3, topology_root=root)
            (root / "cpu0/topology/core_id").unlink()
            self.assertEqual(host_budget(4, affinity=range(8), memory_bytes=8 * 1024**3,
                                         topology_root=root)["workers"], 1)

    def test_unknown_or_stale_cost_cannot_be_an_efficiency_pass(self):
        args = dict(phase_seconds=dict.fromkeys(["artifact_validation", "deployment", "execution", "oracle",
                                                 "gates", "final_verification"], 100),
                    artifact_bytes=100, raw_bytes=200, measured_identity="a", required_identity="a")
        result = project_cost("quick", **args)
        self.assertEqual(result["projected_seconds"], 900)
        self.assertFalse(result["within_target"])
        self.assertEqual(result["projected_bytes"], 450)
        for changes in ({"measured_identity": "old"}, {"phase_seconds": {}}, {"raw_bytes": None}):
            result = project_cost("quick", **(args | changes))
            self.assertEqual(result["status"], "UNMEASURED")
            self.assertIsNone(result["within_target"])


if __name__ == "__main__":
    unittest.main()
