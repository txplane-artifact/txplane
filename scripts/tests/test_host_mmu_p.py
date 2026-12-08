#!/usr/bin/env python3
"""Run the OPT-002 tool regression suites by stage using synthetic data and temporary repositories. Builds, CPU writes and live TPS measurements are outside this suite.
Run from the repository root: python3 -B scripts/tests/test_host_mmu_p.py all -v. Replace all with p0, p1, p2, p3 or p4 to select a stage.
P0 checks feature allowlists, backend identity and test selection, including historical D-S/D-H contracts. P1 covers paired samples, statistical thresholds, software/Host separation, frequency policies, failure recovery, command dispatch and diagnostics. Chart and distribution tests validate evidence integrity, exclusive time conservation, raw-only inputs, software cache metrics and the distinction between diagnostic and product timings. CanonicalPrepareTests covers lease construction, missing fields, overflow, failures and sparse samples.
P2 checks isolated B0/B1 builds, panel contracts, measurement and replay. P3/P4 verify source snapshots, panel isolation and case switching. P4 checks BB1 evidence, fixed three-pair quick screens, HEAD/working-tree comparisons and the nine/eleven-pair confirmation protocol with gas, input and software guard checks. all also checks dispatch and cross-stage state restoration.
For selected tests: PYTHONPATH=scripts/tests python3 -B -m unittest test_host_mmu_p.DiagnoseTests test_host_mmu_p.BB1QuickTests -v. Exit 0 covers the tool regressions.
"""
import argparse
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import script_test_paths

from diagnostics import host_mmu_p as stages
from diagnostics.host_mmu_p import build_check_features as check_features
from diagnostics.host_mmu_p import POLICY, analyze, validate_pairs
from diagnostics.host_mmu_p import input_hash, profile
from diagnostics.host_mmu_p import (environment_controlled_frequency as controlled_frequency,
                        environment_cpu_list as cpu_list, environment_observation as observation)
from diagnostics.host_mmu_p import PENDING_PANELS
from diagnostics.host_mmu_p import controlled_apply_and_run as apply_and_run
from diagnostics.host_mmu_p import (hotspots_exclusive as exclusive,
                        hotspots_publication_observations as publication_observations, PUBLICATION_COUNTERS)

class P0Tests(unittest.TestCase):
    def setUp(self):
        self.contract = json.loads(stages.P0_CONTRACT.read_text())

    def features(self, name):
        return self.contract["builds"][name]["resolved_features"] | {"txplane_abi": ["stable-v1"]}

    def test_all_three_graphs_and_four_groups_are_distinct(self):
        self.assertEqual(set(self.contract["groups"]), {"S", "D-S", "D-H", "H"})
        self.assertEqual(self.contract["groups"]["D-S"]["build"], "D")
        self.assertEqual(self.contract["groups"]["D-H"]["build"], "D")
        for name, build in self.contract["builds"].items():
            stages.p0_check_features(self.features(name), build)
            for other in self.contract["builds"]:
                if other != name:
                    with self.assertRaises(ValueError):
                        stages.p0_check_features(self.features(other), build)

    def test_reject_transitive_host_and_observers(self):
        for name, build in self.contract["builds"].items():
            for package, feature in [("riscv32_vm", "mmu-flow-profile"),
                                     ("riscv32_vm", "test-support"),
                                     ("txplane-chain", "workload-measurement"),
                                     ("txplane_abi", "host-cost-observation")]:
                features = deepcopy(self.features(name))
                features[package].append(feature)
                with self.assertRaises(ValueError):
                    stages.p0_check_features(features, build)
        features = deepcopy(self.features("S"))
        features["riscv32_vm"].append("host-mmu")
        with self.assertRaises(ValueError):
            stages.p0_check_features(features, self.contract["builds"]["S"])

    def test_missing_feature_evidence_is_not_admitted(self):
        with self.assertRaises(ValueError):
            stages.p0_check_features({}, self.contract["builds"]["S"])

    def test_inventory_rejects_missing_ambiguous_and_substring_matches(self):
        self.assertEqual(stages.p0_select_tests("core::a::proof: test\n", ["proof"]), ["core::a::proof"])
        for inventory in ("", "core::a::proof_extra: test\n", "core::a::proof: benchmark\n",
                          "core::a::proof: test\ncore::b::proof: test\n"):
            with self.assertRaises(ValueError):
                stages.p0_select_tests(inventory, ["proof"])

    def test_tree_handles_duplicates_but_rejects_conflicting_graphs(self):
        tree = "riscv32_vm v0.1.0 (/source)|host-mmu\nriscv32_vm v0.1.0 (/source)|host-mmu (*)\n"
        self.assertEqual(stages.p0_parse_tree(tree), {"riscv32_vm": ["host-mmu"]})
        with self.assertRaises(ValueError):
            stages.p0_parse_tree(tree + "riscv32_vm v0.1.0 (/source)|host-mmu,mmu-flow-profile\n")


def pairs(delta=0, group='S', count=7):
    result = []
    for n in range(count):
        row = {'pair': n, 'order': ['A', 'B'] if n % 2 == 0 else ['B', 'A']}
        for arm in ('A', 'B'):
            factor = 1 + delta / 100 if arm == 'B' else 1
            row[arm] = {'status': 'PASS', 'process_instance_id': f'{n}-{arm}', 'semantic_sha256': 'same',
                        'input_sha256': 'input', 'group': group, 'loop': 'loop', 'driver_sha256': 'binary',
                        'cohorts': {c: {'service_ns': [1000 * factor] * 5, 'tps': 1e6 / factor}
                                    for c in ('cold', 'second', 'steady')}}
        result.append(row)
    return result


class P1Tests(unittest.TestCase):
    def test_equivalence_requires_precision(self):
        aa = analyze(pairs(), 7, 'aa')
        self.assertEqual(analyze(pairs(.1), 7, 'ab', aa=aa)['status'], 'PASS')
        noisy = analyze(pairs(.6), 7, 'aa')
        self.assertEqual(noisy['status'], 'INCONCLUSIVE')
        self.assertEqual(analyze(pairs(), 7, 'ab', aa=noisy)['status'], 'INCONCLUSIVE')

    def test_no_relaxed_threshold_or_underpowered_pass(self):
        with self.assertRaises(ValueError):
            analyze(pairs(), 7, 'aa', policy={**POLICY, 'aa_maximum_noise_percent': 5})
        self.assertEqual(analyze(pairs(count=6), 6, 'aa')['status'], 'INCONCLUSIVE')

    def test_regression_and_tail(self):
        aa = analyze(pairs(), 7, 'aa')
        result = analyze(pairs(2), 7, 'ab', aa=aa)
        self.assertEqual(result['status'], 'FAIL')
        self.assertIsNone(result['tails']['A']['99']['ns'])

    def test_independence_failure_and_wrong_inputs(self):
        mutations = [lambda p: p.pop(), lambda p: p[0]['A'].update(status='FAIL'),
                     lambda p: p[0]['B'].update(process_instance_id='0-A'),
                     lambda p: p[0]['B'].update(input_sha256='other'),
                     lambda p: p[0]['B'].update(semantic_sha256='other'),
                     lambda p: p[0]['B'].update(group='D-S'),
                     lambda p: p[0]['B'].update(loop='other'),
                     lambda p: p[0].update(order=['B', 'A'])]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                data = pairs()
                mutate(data)
                with self.assertRaises(ValueError):
                    validate_pairs(data, 7, 'ab')

    def test_aa_must_be_identical_binary(self):
        data = pairs()
        data[0]['B']['driver_sha256'] = 'different'
        with self.assertRaises(ValueError):
            validate_pairs(data, 7, 'aa')

    def test_dual_does_not_relax_fixed_whitelist(self):
        dual = {'txplane_chain': ['riscv32-vm', 'host-mmu'], 'riscv32_vm': ['host-mmu'], 'txplane_abi': []}
        check_features(dual, 'D')
        with self.assertRaises(ValueError):
            check_features(dual, 'S')
        for name, feature in [('riscv32_vm', 'mmu-flow-profile'), ('txplane_chain', 'workload-measurement'),
                              ('txplane_abi', 'host-cost-observation')]:
            contaminated = deepcopy(dual)
            contaminated[name].append(feature)
            with self.assertRaises(ValueError):
                check_features(contaminated, 'D')

    def test_normalization_keeps_workload_and_config(self):
        request = {'sequence_id': 'first', 'repetition': 1, 'steps': [1], 'kernel_sha256': 'kernel',
                   'execution': {'logical_sequence_id': 'first', 'attempt_id': 1, 'configuration': {'backend': 'S'}}}
        changed = deepcopy(request)
        changed.update(sequence_id='second', repetition=2)
        changed['execution'].update(logical_sequence_id='second', attempt_id=2)
        self.assertEqual(input_hash(request), input_hash(changed))
        changed['steps'] = [2]
        self.assertNotEqual(input_hash(request), input_hash(changed))

    def test_software_rejects_host_work_and_resources(self):
        value = {'transactions': [{'receipt': {'transaction_id': 1}}], 'mmu_profile': {'transactions': [
            {'transaction_id': 1, 'counters': {'host_retired_steps': 0}, 'events': [], 'overflowed': False,
             'host_resources_after': {'windows': 0}}]}}
        profile(value, 'software-mmu')
        row = value['mmu_profile']['transactions'][0]
        row['host_resources_after']['windows'] = 1
        with self.assertRaises(ValueError):
            profile(value, 'software-mmu')
        with self.assertRaises(ValueError):
            profile(value, 'host-mmu')
        row['counters']['host_retired_steps'] = 100
        self.assertEqual(profile(value, 'host-mmu')['status'], 'RECORDED')
        row['overflowed'] = True
        self.assertEqual(profile(value, 'host-mmu')['status'], 'PARTIAL_OVERFLOW')


class P2Tests(unittest.TestCase):
    def test_measure_records_unified_tool_and_restores_p1_scope(self):
        original = stages.FORMAL_CELLS
        for status, code in [('PASS', 0), ('INCONCLUSIVE', 0), ('FAIL', 1)]:
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                def capture(args):
                    self.assertEqual(stages.FORMAL_CELLS, stages.P2_FORMAL_CELLS)
                    self.assertEqual((args.phase, args.cells), ('paired', 'create-8,d1-separate-c8-b4'))
                    self.assertEqual((args.groups, args.pairs), ('S,H', 7))
                    self.assertTrue(args.host_observations)
                    self.assertTrue((root / 'targets.p2-panel.json').is_file())
                    (root / args.run).mkdir()
                    return {'status': status}
                with patch.object(stages, 'measure', side_effect=capture):
                    self.assertEqual(stages.main(['p2', 'measure', '--directory', str(root),
                        '--run', 'targets', '--cpu', '8', '--require-controlled-frequency']), code)
                self.assertEqual(stages.FORMAL_CELLS, original)
                contract = json.loads((root / 'targets/p2-panel.json').read_text())
                self.assertEqual(contract, json.loads((root / 'targets.p2-panel.json').read_text()))
                self.assertEqual(contract['tool_sha256'], stages.sha(Path(stages.__file__).read_bytes()))

    def test_report_uses_p2_scope_and_rejects_changed_tool(self):
        original = stages.FORMAL_CELLS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract = stages.p2_panel_contract()
            stages.write_json(root / 'p2-panel.json', contract)
            def replay(folder):
                self.assertEqual(folder, root)
                self.assertEqual(stages.FORMAL_CELLS, stages.P2_FORMAL_CELLS)
                return {'status': 'INCONCLUSIVE'}
            with patch.object(stages, 'report', side_effect=replay) as report:
                self.assertEqual(stages.main(['p2', 'report', str(root)]), 0)
                report.assert_called_once_with(root)
            self.assertEqual(stages.FORMAL_CELLS, original)
            contract['tool_sha256'] = 'different-tool'
            stages.write_json(root / 'p2-panel.json', contract)
            with patch.object(stages, 'report') as report:
                with self.assertRaisesRegex(ValueError, 'P2 panel/tool/policy changed'):
                    stages.main(['p2', 'report', str(root)])
                report.assert_not_called()
            self.assertEqual(stages.FORMAL_CELLS, original)

    def test_panel_replay_rejects_changed_policy_before_reading_captures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            contract = json.loads(stages.encoded(stages.p2_panel_contract()))
            contract["policy"]["aa_maximum_noise_percent"] = 5
            (root / "p2-panel.json").write_text(json.dumps(contract))
            with patch.object(stages, "report") as report:
                with self.assertRaisesRegex(ValueError, "P2 panel/tool/policy changed"):
                    stages.p2_replay(root)
                report.assert_not_called()

    def test_control_is_unadapted_commit_and_candidate_includes_dirty_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL)

            git("init")
            (root / "code.rs").write_text("before\n")
            (root / "removed.rs").write_text("old\n")
            git("add", ".")
            git("-c", "user.name=P2 Test", "-c", "user.email=test@example.invalid", "commit", "-m", "control")
            baseline = git("rev-parse", "HEAD").decode().strip()
            (root / "code.rs").write_text("committed candidate\n")
            git("add", ".")
            git("-c", "user.name=P2 Test", "-c", "user.email=test@example.invalid", "commit", "-m", "candidate")
            (root / "code.rs").write_text("working candidate\n")
            (root / "removed.rs").unlink()
            (root / "new.rs").write_text("new\n")
            out = Path(temp) / "evidence"
            out.mkdir()
            with patch.object(stages, "ROOT", root), patch.object(stages, "source_files", return_value={}):
                arms = stages.p2_snapshot(out, baseline)
            control, candidate = (Path(arms[arm]["path"]) for arm in ("B0", "B1"))
            self.assertEqual((control / "code.rs").read_text(), "before\n")
            self.assertTrue((control / "removed.rs").is_file())
            self.assertFalse((control / "new.rs").exists())
            self.assertEqual((candidate / "code.rs").read_text(), "working candidate\n")
            self.assertFalse((candidate / "removed.rs").exists())
            self.assertEqual((candidate / "new.rs").read_text(), "new\n")
            for record in arms.values():
                self.assertIsNone(record["baseline_adapter_sha256"])
                self.assertEqual(record["source_sha256"], stages.sha(stages.encoded(record["source_files"])))
            self.assertEqual(json.loads((out / "p2.json").read_text())["baseline_commit"], baseline)



class P3Tests(unittest.TestCase):
    def test_build_requires_explicit_baseline_and_uses_p3_manifest(self):
        with patch.object(stages, 'candidate_build_main', return_value=0) as builder:
            self.assertEqual(stages.main(['p3', 'build', '--directory', 'unused',
                                         '--baseline', 'a2fd2e56', '--guest-root', 'guests']), 0)
            builder.assert_called_once_with(['--directory', 'unused', '--baseline', 'a2fd2e56',
                                             '--guest-root', 'guests'], stage='p3')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'
            root.mkdir()
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL)
            git('init')
            (root / 'code.rs').write_text('baseline')
            git('add', '.')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'baseline')
            baseline = git('rev-parse', 'HEAD').decode().strip()
            (root / 'code.rs').write_text('candidate')
            out = Path(directory) / 'out'
            out.mkdir()
            with patch.object(stages, 'ROOT', root), patch.object(stages, 'source_files', return_value={}):
                records = stages.candidate_snapshot(out, baseline, 'p3')
            manifest = json.loads((out / 'p3.json').read_text())
            self.assertEqual(manifest['schema'], 'txplane.host-mmu.p3-build.v1')
            self.assertEqual(manifest['baseline_commit'], baseline)
            self.assertFalse((out / 'p2.json').exists())
            self.assertEqual((Path(records['B0']['path']) / 'code.rs').read_text(), 'baseline')
            self.assertEqual((Path(records['B1']['path']) / 'code.rs').read_text(), 'candidate')

    def test_panel_records_p3_targets_and_restores_p1_on_failure(self):
        original = stages.FORMAL_CELLS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def fail(args):
                self.assertEqual(args.cells, 'd1-separate-c8-b4,d2-full-c8-b4')
                self.assertEqual(args.phase, 'paired')
                self.assertEqual(stages.FORMAL_CELLS, stages.P3_FORMAL_CELLS)
                (root / args.run).mkdir()
                raise RuntimeError('injected failure')
            with patch.object(stages, 'measure', side_effect=fail), self.assertRaisesRegex(RuntimeError, 'injected failure'):
                stages.main(['p3', 'measure', '--directory', directory, '--run', 'trial', '--cpu', '8'])
            contract = json.loads((root / 'trial/p3-panel.json').read_text())
            self.assertEqual(contract['schema'], 'txplane.host-mmu.p3-panel.v1')
            self.assertEqual(contract['policy'], stages.POLICY)
            self.assertFalse((root / 'trial/p2-panel.json').exists())
        self.assertEqual(stages.FORMAL_CELLS, original)

    def test_replay_rejects_p2_contract_and_preserves_gate_exit_status(self):
        original = stages.FORMAL_CELLS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stages.write_json(root / 'p3-panel.json', stages.p2_panel_contract())
            with self.assertRaisesRegex(ValueError, 'P3 panel/tool/policy changed'):
                stages.main(['p3', 'report', directory])
            stages.write_json(root / 'p3-panel.json', stages.p3_panel_contract())
            for status, code in [('FAIL', 1), ('PASS', 0), ('INCONCLUSIVE', 0)]:
                with patch.object(stages, 'report', return_value={'status': status}):
                    self.assertEqual(stages.main(['p3', 'report', directory]), code)
                self.assertEqual(stages.FORMAL_CELLS, original)


class P4Tests(unittest.TestCase):
    def test_execution_delta_observations_require_complete_bounded_counts(self):
        row = {'overflowed': False, 'counters': dict(zip(stages.EXECUTION_DELTA_LABELS, (2, 5, 3, 7)))}
        self.assertEqual(stages.hotspots_execution_delta_observations([row]), row['counters'])
        for rows in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_execution_delta_observations(rows))
        for key in stages.EXECUTION_DELTA_LABELS:
            missing = deepcopy(row)
            del missing['counters'][key]
            self.assertIsNone(stages.hotspots_execution_delta_observations([missing]))
        for key, value in [('host_execution_delta_map_runs', 8), ('host_execution_delta_restore_runs', 0),
                           ('host_execution_delta_map_pages', -1), ('host_execution_delta_restore_pages', True)]:
            bad = deepcopy(row)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'execution delta'):
                stages.hotspots_execution_delta_observations([bad])

    def test_maintenance_demand_observations_preserve_missing_and_reject_invalid_counts(self):
        row = {'overflowed': False, 'counters': dict(zip(stages.MAINTENANCE_DEMAND_LABELS, (100, 4, 2)))}
        self.assertEqual(stages.hotspots_maintenance_demand_observations([row]), row['counters'])
        # Observation may start after preparation; do not invent an avoided-page count.
        later = deepcopy(row)
        later['counters']['host_maintenance_deferred_pages'] = 0
        self.assertIsNotNone(stages.hotspots_maintenance_demand_observations([later]))
        for rows in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_maintenance_demand_observations(rows))
        for key in stages.MAINTENANCE_DEMAND_LABELS:
            missing = deepcopy(row)
            del missing['counters'][key]
            self.assertIsNone(stages.hotspots_maintenance_demand_observations([missing]))
        for key, value in [('host_maintenance_deferred_pages', -1),
                           ('host_maintenance_demand_pages', True),
                           ('host_maintenance_demand_map_calls', 5)]:
            bad = deepcopy(row)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'maintenance demand'):
                stages.hotspots_maintenance_demand_observations([bad])

    def test_h4_storage_reasons_and_mapping_attribution_require_complete_evidence(self):
        retired = {'overflowed': False, 'counters': dict.fromkeys(stages.H4_RETIRE_COUNTERS, 1)}
        self.assertEqual(stages.hotspots_h4_retire_observations([retired])['host_material_cache_retire_calls'], 1)
        self.assertIsNone(stages.hotspots_h4_retire_observations([dict(retired, overflowed=True)]))
        self.assertIsNone(stages.hotspots_h4_retire_observations([{'overflowed': False, 'counters': {}}]))
        for key, value in [('host_material_cache_retire_calls', 0), ('host_material_cache_retire_ns', -1),
                           ('host_material_cache_retire_pages', True)]:
            bad = deepcopy(retired)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'H4'):
                stages.hotspots_h4_retire_observations([bad])
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.H4_STORAGE_LABELS, 0)}
        row['counters'].update(host_material_store_checks=3, host_material_store_reuses=1,
            host_material_store_reject_active=1, host_material_store_reject_occupied=1,
            host_maintenance_map_runs=5, host_maintenance_map_pages=12,
            host_maintenance_map_batches=1, host_maintenance_store_splits=4,
            host_execution_plan_map_runs=2, host_execution_plan_map_pages=8,
            host_cost_map_syscall_calls=9)
        self.assertEqual(stages.hotspots_h4_storage_observations([row])['other_map_syscall_calls'], 2)
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_h4_storage_observations(invalid))
        for key in stages.H4_STORAGE_LABELS:
            missing = deepcopy(row)
            del missing['counters'][key]
            self.assertIsNone(stages.hotspots_h4_storage_observations([missing]))
        for key, value in [('host_material_store_checks', 2), ('host_maintenance_store_splits', 3),
                           ('host_execution_plan_map_pages', 1), ('host_cost_map_syscall_calls', 6),
                           ('host_material_store_check_errors', -1), ('host_material_store_reuses', True)]:
            bad = deepcopy(row)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'H4'):
                stages.hotspots_h4_storage_observations([bad])

    def test_h4_directory_counts_conserve_entries_and_preserve_missing_evidence(self):
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.H4_DIRECTORY_COUNTERS, 0)}
        row['counters'].update(host_material_directory_retained_entries=3,
                               host_material_directory_fast_paths=1,
                               host_material_cache_stage_calls=1,
                               host_material_cache_staged_pages=3,
                               host_material_cache_replaced_pages=3)
        rebuilt = deepcopy(row)
        rebuilt['counters'].update(host_material_directory_retained_entries=0,
                                   host_material_directory_fast_paths=0,
                                   host_material_directory_rebuilds=1,
                                   host_material_directory_inserted_entries=3,
                                   host_material_directory_removed_entries=3,
                                   host_material_page_budget_claim_attempts=4)
        self.assertEqual(stages.hotspots_h4_directory_observations([row, rebuilt])[
            'host_material_directory_retained_entries'], 1.5)
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_h4_directory_observations(invalid))
        for key in stages.H4_DIRECTORY_COUNTERS:
            missing = deepcopy(row)
            del missing['counters'][key]
            self.assertIsNone(stages.hotspots_h4_directory_observations([missing]))
        for key, value in [('host_material_directory_retained_entries', 2),
                           ('host_material_directory_removed_entries', 1),
                           ('host_material_directory_rebuilds', 1),
                           ('host_material_store_budget_releases', -1),
                           ('host_material_page_budget_claim_attempts', True)]:
            bad = deepcopy(row)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'H4'):
                stages.hotspots_h4_directory_observations([bad])

    def test_h4_cache_details_preserve_failure_and_missing_evidence(self):
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.H4_DETAIL_COUNTERS, 4)}
        row['counters']['host_material_cache_close_lock_acquisitions'] = 1
        row['counters']['host_material_cache_close_checked_pages'] = 2
        self.assertEqual(stages.hotspots_h4_detail_observations([row])[
            'host_material_cache_close_checked_pages'], 2)
        for invalid in ([], [{'overflowed': False, 'counters': {}}], [dict(row, overflowed=True)]):
            self.assertIsNone(stages.hotspots_h4_detail_observations(invalid))
        for key, value in [('host_material_cache_close_checked_pages', 5),
                           ('host_material_cache_close_lock_acquisitions', 3),
                           ('host_material_cache_lookup_calls', 0),
                           ('host_material_cache_stage_ns', -1),
                           ('host_material_cache_stage_ns', True)]:
            bad = deepcopy(row)
            bad['counters'][key] = value
            with self.assertRaisesRegex(ValueError, 'H4'):
                stages.hotspots_h4_detail_observations([bad])

    def test_h4_material_counters_require_complete_non_overflowed_evidence(self):
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.H4_COUNTER_LABELS, 4)}
        second = deepcopy(row)
        second['counters']['host_material_cache_hits'] = 8
        self.assertEqual(stages.hotspots_h4_observations([row, second])['host_material_cache_hits'], 6)
        second['overflowed'] = True
        self.assertIsNone(stages.hotspots_h4_observations([row, second]))
        second['overflowed'] = False
        del second['counters']['host_material_cache_returned_pages']
        self.assertIsNone(stages.hotspots_h4_observations([row, second]))
        row['counters']['host_material_cache_hits'] = -1
        with self.assertRaisesRegex(ValueError, 'invalid H4'):
            stages.hotspots_h4_observations([row])

    def test_build_requires_explicit_baseline_and_uses_p4_manifest(self):
        with patch.object(stages, 'candidate_build_main', return_value=0) as builder:
            self.assertEqual(stages.main(['p4', 'build', '--directory', 'unused',
                                         '--baseline', '48ffe794', '--guest-root', 'guests']), 0)
            builder.assert_called_once_with(['--directory', 'unused', '--baseline', '48ffe794',
                                             '--guest-root', 'guests'], stage='p4')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'
            root.mkdir()
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL)
            git('init')
            (root / 'code.rs').write_text('baseline')
            git('add', '.')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'baseline')
            baseline = git('rev-parse', 'HEAD').decode().strip()
            (root / 'code.rs').write_text('candidate')
            out = Path(directory) / 'out'
            out.mkdir()
            with patch.object(stages, 'ROOT', root), patch.object(stages, 'source_files', return_value={}):
                records = stages.candidate_snapshot(out, baseline, 'p4')
            manifest = json.loads((out / 'p4.json').read_text())
            self.assertEqual(manifest['schema'], 'txplane.host-mmu.p4-build.v1')
            self.assertEqual(manifest['baseline_commit'], baseline)
            self.assertFalse((out / 'p2.json').exists())
            self.assertEqual((Path(records['B0']['path']) / 'code.rs').read_text(), 'baseline')
            self.assertEqual((Path(records['B1']['path']) / 'code.rs').read_text(), 'candidate')

    def test_panel_records_p4_targets_and_restores_p1_on_failure(self):
        original = stages.FORMAL_CELLS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def fail(args):
                self.assertEqual(args.cells, 'minimal,compute-10000,memory-4-permuted-increment,fib-10,memory-4-sequential-read')
                self.assertEqual(args.phase, 'paired')
                self.assertEqual(stages.FORMAL_CELLS, stages.P4_FORMAL_CELLS)
                (root / args.run).mkdir()
                raise RuntimeError('injected failure')
            with patch.object(stages, 'measure', side_effect=fail), self.assertRaisesRegex(RuntimeError, 'injected failure'):
                stages.main(['p4', 'measure', '--directory', directory, '--run', 'trial', '--cpu', '8'])
            contract = json.loads((root / 'trial/p4-panel.json').read_text())
            self.assertEqual(contract['schema'], 'txplane.host-mmu.p4-panel.v1')
            self.assertEqual(contract['policy'], stages.POLICY)
            self.assertFalse((root / 'trial/p2-panel.json').exists())
        self.assertEqual(stages.FORMAL_CELLS, original)

    def test_replay_rejects_p2_contract_and_preserves_gate_exit_status(self):
        original = stages.FORMAL_CELLS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stages.write_json(root / 'p4-panel.json', stages.p2_panel_contract())
            with self.assertRaisesRegex(ValueError, 'P4 panel/tool/policy changed'):
                stages.main(['p4', 'report', directory])
            stages.write_json(root / 'p4-panel.json', stages.p4_panel_contract())
            for status, code in [('FAIL', 1), ('PASS', 0), ('INCONCLUSIVE', 0)]:
                with patch.object(stages, 'report', return_value={'status': status}):
                    self.assertEqual(stages.main(['p4', 'report', directory]), code)
                self.assertEqual(stages.FORMAL_CELLS, original)


class P1AuxiliaryTests(unittest.TestCase):
    def test_auxiliary_dispatch_preserves_arguments_and_exit_status(self):
        arguments = ['--apply', '--', 'command', '--flag', 'value with spaces']
        for command in ('controlled', 'hotspots', 'noise', 'verify'):
            with self.subTest(command=command), patch.object(stages, command + '_main', return_value=7) as handler:
                self.assertEqual(stages.main(['p1', command, *arguments]), 7)
                handler.assert_called_once_with(arguments)

    def test_controlled_only_applies_when_explicit_and_preserves_child_command(self):
        values = {'thread_siblings_list': '8', 'scaling_min_freq': '1000000',
                  'scaling_max_freq': '3000000', 'scaling_available_governors': 'powersave performance',
                  'scaling_governor': 'powersave', 'boost': '1'}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(stages.os, 'sched_getaffinity', return_value={8}), \
             patch.object(stages, 'environment_read', side_effect=lambda p: values.get(Path(p).name)), \
             patch.object(stages, 'controlled_apply_and_run', return_value=7) as apply, \
             patch.object(stages, 'controlled_write_sysfs') as write, redirect_stdout(io.StringIO()):
            path = Path(directory) / 'state.json'
            args = ['p1', 'controlled', '--cpu', '8', '--frequency-khz', '2500000', '--record', str(path)]
            self.assertEqual(stages.main([*args, '--', 'measure', 'value with spaces']), 0)
            apply.assert_not_called()
            write.assert_not_called()
            self.assertFalse(path.exists())
            self.assertEqual(stages.main([*args, '--apply', '--', 'measure', '--flag', 'value with spaces']), 7)
            record, recorded_path = apply.call_args.args
            self.assertEqual(recorded_path, path)
            self.assertEqual(record['command'], ['measure', '--flag', 'value with spaces'])
            self.assertTrue(any(x['path'].endswith('/boost') and x['during'] == '0' for x in record['settings']))

    def test_noise_command_writes_diagnostic_report_without_excluding_pairs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = pairs(delta=10, count=1)
            for arm in ('A', 'B'):
                data[0][arm]['sample'] = str(root / arm)
            stages.write_json(root / 'aa-S-minimal-pairs.json', data)
            result = subprocess.run([sys.executable, '-B', stages.__file__, 'p1', 'noise', str(root)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((root / 'noise.json').read_text())
            self.assertEqual(len(report['pairs']), 3)
            self.assertEqual({r['cohort'] for r in report['pairs']}, {'cold', 'second', 'steady'})
            for row in report['pairs']:
                self.assertAlmostEqual(row['noise_percent'], 100 / 1050 * 100)
            self.assertIn('N/A / N/A', (root / 'noise.md').read_text())

    def test_hotspots_command_checks_raw_hash_and_reports_exclusive_time(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            value = {'transactions': [], 'mmu_profile': {'transactions': []}}
            for index in range(5):
                value['transactions'].append({'receipt': {'transaction_id': index},
                    'service_start_ns': index * 200, 'service_end_ns': index * 200 + 110})
                value['mmu_profile']['transactions'].append({'transaction_id': index, 'overflowed': False,
                    'counters': dict.fromkeys(stages.PUBLICATION_COUNTERS, 2), 'event_capacity': 100,
                    'events': [{'id': 0, 'parent_id': None, 'phase': 'run_next', 'start_ns': 0, 'elapsed_ns': 100},
                               {'id': 1, 'parent_id': 0, 'phase': 'host_loop', 'start_ns': 10, 'elapsed_ns': 60}]})
            stages.write_json(root / 'sequence.json', value)
            stages.write_json(root / 'report.json', {'semantic_gate': 'PASS', 'diagnostics': {'H/minimal': {
                'sample': str(root), 'files': {'sequence.json': stages.sha((root / 'sequence.json').read_bytes())}}}})
            with redirect_stdout(io.StringIO()):
                self.assertEqual(stages.main(['p1', 'hotspots', str(root)]), 0)
            report = json.loads((root / 'hotspots.json').read_text())
            self.assertEqual(report['cases']['H/minimal']['steady']['exclusive_mean_ns'],
                             {'run_next': 40, 'host_loop': 60})
            self.assertEqual(report['analysis_sha256'], stages.sha(Path(stages.__file__).read_bytes()))
            self.assertTrue((root / 'hotspots.md').is_file())
            (root / 'sequence.json').write_text('{}')
            with self.assertRaisesRegex(ValueError, 'raw diagnostic changed'):
                stages.main(['p1', 'hotspots', str(root)])

    def test_verify_runs_only_fixed_backends_and_real_bb1_profile_tests(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(stages.subprocess, 'check_output', return_value='test-revision\n'), \
             patch.object(stages, 'p0_verify_cases', side_effect=lambda *a: {'status': 'PASS'}) as verify, \
             patch.object(stages, 'p0_run', return_value='1 passed; 0 failed; 0 ignored;') as run, \
             redirect_stdout(io.StringIO()):
            root = Path(directory) / 'verify'
            self.assertEqual(stages.main(['p1', 'verify', '--directory', str(root)]), 0)
            self.assertEqual(verify.call_count, 2)
            for call, config in zip(verify.call_args_list, ('S', 'H')):
                self.assertEqual(call.args[0].name, config)
                self.assertEqual('software_translation_cache_revalidates_after_permission_revoke' in call.args[3], config == 'S')
                self.assertEqual(set(stages.BB1_KERNEL_TESTS) <= set(call.args[3]), config == 'H')
                self.assertEqual(call.args[2]['feature'], 'software-mmu-only' if config == 'S' else 'host-mmu-only,mmu-flow-profile')
            self.assertEqual([call.kwargs['log'].name for call in run.call_args_list],
                             ['S.log', 'H.log'])
            report = json.loads((root / 'tests.json').read_text())
            self.assertEqual(report['status'], 'PASS')
            self.assertEqual(set(report['builds']), {'S', 'H'})
            self.assertEqual(report['groups'], ['S', 'H'])

    def test_current_build_commands_create_only_six_fixed_backend_artifacts(self):
        for stage in ('p1', 'p2', 'p3', 'p4'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory, \
                 patch.object(stages, 'candidate_snapshot', return_value={'B0': {}, 'B1': {}}) as snapshot, \
                 patch.object(stages, 'build_freeze_guests'), \
                 patch.object(stages.subprocess, 'check_output', return_value='test-toolchain'), \
                 patch.object(stages, 'exclusive', return_value=nullcontext()), \
                 patch.object(stages, 'build_driver', return_value={'status': 'built'}) as build, \
                 redirect_stdout(io.StringIO()):
                root = Path(directory) / 'build'
                args = [stage, 'build', '--directory', str(root), '--guest-root', directory]
                args += ['--baseline', 'test-revision']
                self.assertEqual(stages.main(args), 0)
                snapshot.assert_called_once_with(root, 'test-revision', stage)
                self.assertEqual([(c.args[2], c.args[3]) for c in build.call_args_list],
                                 [('S', False), ('H', False), ('S', False), ('H', False), ('S', True), ('H', True)])
                records = json.loads((root / 'builds.json').read_text())
                self.assertEqual(set(records), {'B0', 'B1', 'diagnostic'})
                self.assertTrue(all(set(arm) == {'S', 'H'} for arm in records.values()))

    def test_measure_defaults_to_fixed_backends_and_rejects_dual_before_capture(self):
        for stage in ('p1', 'p2', 'p3', 'p4'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory, \
                 patch.object(stages, 'measure', return_value={'status': 'PASS'}) as capture:
                args = [stage, 'measure', '--directory', directory, '--run', 'scope', '--cpu', '8']
                self.assertEqual(stages.main(args), 0)
                self.assertEqual(capture.call_args.args[0].groups, 'S,H')
                for groups in ('D-S', 'D-H', 'S,D-S,D-H,H', 'S,S', ''):
                    with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                        stages.main([*args, '--groups', groups])
                    self.assertEqual(error.exception.code, 2)
                self.assertEqual(capture.call_count, 1)


# P1 environment restoration and hotspot evidence tests mock system operations and retain the original assertions.
class EnvironmentTests(unittest.TestCase):
    def environment_pair(self):
        policy = {'scaling_driver': 'test', 'scaling_governor': 'performance',
                  'scaling_min_freq': '2500000', 'scaling_max_freq': '2500000', 'boost': '0'}
        before = {'siblings': [8, 40], 'frequency_policy': policy,
                  'sibling_policies': {'8': dict(policy), '40': dict(policy)},
                  'cpu_ticks': {'cpu8': [0, 0, 0, 100, 0, 0, 0, 0],
                                'cpu40': [0, 0, 0, 100, 0, 0, 0, 0]}}
        after = deepcopy(before)
        for ticks in after['cpu_ticks'].values():
            ticks[3] += 300
        return before, after

    def test_preflight_blocks_smt_activity_and_active_measurement_excludes_only_target(self):
        before, after = self.environment_pair()
        assess = lambda: stages.environment_assess(before, after, 8, 0)
        self.assertEqual(assess()['status'], 'READY_FOR_AA_CHECK')
        after['cpu_ticks']['cpu8'][0] = 300
        self.assertEqual(assess()['status'], 'ENV_BLOCKED')
        self.assertEqual(stages.environment_assess(before, after, 8, 0, measuring=True)['status'], 'READY_FOR_AA_CHECK')
        after['cpu_ticks']['cpu40'][0] = 100
        self.assertEqual(stages.environment_assess(before, after, 8, 0, measuring=True)['status'], 'ENV_BLOCKED')

    def test_preflight_unknown_ticks_and_topology_cannot_look_idle(self):
        for change in ('missing', 'zero', 'backwards', 'topology'):
            before, after = self.environment_pair()
            if change == 'missing':
                after['cpu_ticks'].pop('cpu40')
            elif change == 'zero':
                after['cpu_ticks'] = deepcopy(before['cpu_ticks'])
            elif change == 'backwards':
                after['cpu_ticks']['cpu40'][3] = 99
            else:
                after['siblings'] = [8]
            with self.subTest(change=change):
                self.assertEqual(stages.environment_assess(before, after, 8, 0)['status'], 'ENV_BLOCKED')

    def test_preflight_checks_both_policies_and_controller_without_trusting_current_frequency(self):
        before, after = self.environment_pair()
        after['frequency_policy']['scaling_cur_freq'] = '2000000'
        after['sibling_policies']['8']['scaling_cur_freq'] = '2500000'
        self.assertEqual(stages.environment_assess(before, after, 8, 0)['status'], 'READY_FOR_AA_CHECK')
        for controller in (None, 8, 40):
            self.assertEqual(stages.environment_assess(before, after, 8, controller)['status'], 'ENV_BLOCKED')
        after['sibling_policies']['40']['boost'] = '1'
        self.assertEqual(stages.environment_assess(before, after, 8, 0)['status'], 'ENV_BLOCKED')
        reference, _ = self.environment_pair()
        before, after = self.environment_pair()
        for snapshot in (before, after):
            snapshot['sibling_policies']['40'].update(scaling_min_freq='2000000', scaling_max_freq='2000000')
        self.assertEqual(stages.environment_assess(before, after, 8, 0, reference=reference)['status'], 'ENV_BLOCKED')

    def test_preflight_restores_controller_affinity_on_interrupt(self):
        before, _ = self.environment_pair()
        with patch.object(stages.os, 'sched_getaffinity', return_value={0, 8, 40}), \
             patch.object(stages.os, 'sched_setaffinity') as setter, \
             patch.object(stages, 'environment_snapshot', return_value=before), \
             patch.object(stages.time, 'sleep', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                stages.environment_preflight(8, 0)
        self.assertEqual([c.args for c in setter.call_args_list], [(0, {0}), (0, {0, 8, 40})])

    def test_controls_require_fixed_bounds_and_explicit_boost_off(self):
        p = {'scaling_min_freq': '2500000', 'scaling_max_freq': '2500000', 'boost': '0'}
        self.assertTrue(controlled_frequency(p))
        for changed in ({'boost': '1'}, {'boost': None}, {'scaling_min_freq': '1500000'}):
            self.assertFalse(controlled_frequency(p | changed))
        self.assertTrue(controlled_frequency(p | {'boost': None, 'intel_no_turbo': '1'}))
        self.assertFalse(controlled_frequency({'boost': '0'}))
        self.assertFalse(controlled_frequency(p | {'intel_no_turbo': '0'}))
        self.assertFalse(controlled_frequency(p | {'scaling_min_freq': '0', 'scaling_max_freq': '0'}))

    def test_cpu_list_includes_smt_siblings_and_ranges(self):
        self.assertEqual(cpu_list('0-2,8,40'), [0, 1, 2, 8, 40])
        self.assertEqual(cpu_list(None), [])

    def test_usage_delta_does_not_claim_transaction_attribution(self):
        row = observation({'cpu': 1}, {'cpu': 2}, {'ru_minflt': 4}, {'ru_minflt': 9})
        self.assertEqual(row['child_usage_delta']['ru_minflt'], 5)
        self.assertIn('not transaction-window attribution', row['scope'])

    def test_missing_performance_panels_remain_explicit(self):
        self.assertEqual(set(PENDING_PANELS), {
            'material-switch', 'authorization-change', 'reentry', 'failure-recovery', 'eviction'})

    def test_controlled_run_restores_after_failed_measurement(self):
        record = {'settings': [{'path': '/fake/min', 'before': '1', 'during': '2'}],
                  'command': ['measure']}
        with tempfile.TemporaryDirectory() as folder, \
             patch('diagnostics.host_mmu_p.subprocess.run', return_value=subprocess.CompletedProcess([], 7)), \
             patch('diagnostics.host_mmu_p.controlled_write_sysfs') as write:
            path = Path(folder) / 'state.json'
            self.assertEqual(apply_and_run(record, path), 7)
            self.assertEqual(write.call_args_list[0].args, ('/fake/min', '2'))
            self.assertEqual(write.call_args_list[1].args, ('/fake/min', '1'))
            self.assertEqual(json.loads(path.read_text())['status'], 'RESTORED')

    def test_partial_control_failure_rolls_back_in_reverse_order(self):
        record = {'settings': [{'path': p, 'before': '1', 'during': '2'} for p in ('a', 'b')],
                  'command': ['measure']}
        calls = []
        def write(path, value):
            calls.append((path, value))
            if (path, value) == ('b', '2'):
                raise OSError('injected failure')
        with tempfile.TemporaryDirectory() as folder, \
             patch('diagnostics.host_mmu_p.subprocess.run'), \
             patch('diagnostics.host_mmu_p.controlled_write_sysfs', side_effect=write):
            path = Path(folder) / 'state.json'
            with self.assertRaises(OSError):
                apply_and_run(record, path)
            self.assertEqual(calls, [('a', '2'), ('b', '2'), ('b', '1'), ('a', '1')])
            self.assertEqual(json.loads(path.read_text())['status'], 'RESTORED')


def row():
    return {'overflowed': False, 'events': [
        {'id': 0, 'parent_id': None, 'phase': 'run_next', 'start_ns': 0, 'elapsed_ns': 100},
        {'id': 1, 'parent_id': 0, 'phase': 'execute', 'start_ns': 10, 'elapsed_ns': 70},
        {'id': 2, 'parent_id': 1, 'phase': 'host_loop', 'start_ns': 20, 'elapsed_ns': 40}]}


class SpanTests(unittest.TestCase):
    def test_host_boundary_samples_reject_partial_overflow_and_unobserved_time(self):
        data = [row(), row()]
        self.assertIsNone(stages.hotspots_host_boundary_observations(data))
        for item in data:
            item['counters'] = dict.fromkeys(stages.HOST_BOUNDARY_COUNTERS, 0)
        prefix = 'host_loop_scope_context'
        data[0]['counters'][prefix + '_samples'] = 1
        data[0]['counters'][prefix + '_sample_ns'] = 100
        data[1]['counters'][prefix + '_samples'] = 3
        data[1]['counters'][prefix + '_sample_ns'] = 600
        means = stages.hotspots_host_boundary_observations(data)
        self.assertEqual(means[prefix + '_sample_ns'] / means[prefix + '_samples'], 175)
        data[1]['overflowed'] = True
        self.assertIsNone(stages.hotspots_host_boundary_observations(data))
        data[1]['overflowed'] = False
        data[1]['counters'][prefix + '_samples'] = 0
        with self.assertRaisesRegex(ValueError, 'time without samples'):
            stages.hotspots_host_boundary_observations(data)
        data[1]['counters'][prefix + '_sample_ns'] = -1
        with self.assertRaisesRegex(ValueError, 'invalid Host boundary'):
            stages.hotspots_host_boundary_observations(data)
        data[1]['counters'].pop(prefix + '_sample_ns')
        self.assertIsNone(stages.hotspots_host_boundary_observations(data))

    def test_bb1_counts_require_complete_valid_consistent_evidence(self):
        rows = [{'overflowed': False, 'counters': dict.fromkeys(stages.BB1_COUNTER_LABELS, 0)}]
        c = rows[0]['counters']
        c.update(host_bb_cache_hits=4, host_bb_kernel_loads=1, host_bb_kernel_stores=1,
                 host_bb_straight_fast_ops=2, host_scoped_load_attempts=1, host_scoped_guard_reads=1)
        self.assertEqual(stages.hotspots_bb1_observations(rows)['host_bb_kernel_loads'], 1)
        c['host_scoped_guard_reads'] = 2
        with self.assertRaisesRegex(ValueError, 'guard accesses'):
            stages.hotspots_bb1_observations(rows)
        c['host_scoped_guard_reads'] = 1
        c['host_bb_cache_hits'] = 3
        with self.assertRaisesRegex(ValueError, 'BB1 classes'):
            stages.hotspots_bb1_observations(rows)
        c['host_bb_cache_hits'] = 4
        for bad in (-1, True, 1.5):
            c['host_static_scope_read_checks'] = bad
            with self.assertRaisesRegex(ValueError, 'invalid BB1'):
                stages.hotspots_bb1_observations(rows)
        c['host_static_scope_read_checks'] = 0
        rows[0]['overflowed'] = True
        self.assertIsNone(stages.hotspots_bb1_observations(rows))
        rows[0]['overflowed'] = False
        del c['host_bb_kernel_loads']
        self.assertIsNone(stages.hotspots_bb1_observations(rows))
        self.assertIsNone(stages.hotspots_bb1_observations([]))

    def test_canonical_alias_batch_reports_missing_overflow_and_bounded_work(self):
        data = [row(), row()]
        self.assertIsNone(stages.hotspots_canonical_batches(data))
        for item in data:
            item['counters'] = {'host_canonical_alias_detach_batches': 2,
                                'host_canonical_alias_detach_batched_pages': 65}
        self.assertEqual(stages.hotspots_canonical_batches(data)['host_canonical_alias_detach_batched_pages'], 65)
        data[1]['counters']['host_canonical_alias_detach_batched_pages'] = 129
        with self.assertRaises(ValueError):
            stages.hotspots_canonical_batches(data)
        data[1]['counters']['host_canonical_alias_detach_batched_pages'] = -1
        with self.assertRaises(ValueError):
            stages.hotspots_canonical_batches(data)
        data[1]['overflowed'] = True
        self.assertIsNone(stages.hotspots_canonical_batches(data))
        data[1]['overflowed'] = False
        data[1]['counters'].pop('host_canonical_alias_detach_batched_pages')
        self.assertIsNone(stages.hotspots_canonical_batches(data))

    def test_canonical_detail_does_not_replace_parent_or_accept_partial_counters(self):
        data = [row(), row()]
        self.assertIsNone(stages.hotspots_canonical_observations(data))
        for index, item in enumerate(data):
            item['counters'] = dict.fromkeys(stages.CANONICAL_DETAIL_COUNTERS, index * 4)
        self.assertEqual(set(stages.hotspots_canonical_observations(data).values()), {2})
        data[1]['counters']['host_cost_canonical_close_walk_ns'] = 1
        with self.assertRaisesRegex(ValueError, 'exceeds parent'):
            stages.hotspots_canonical_observations(data)
        data[1]['counters']['host_cost_canonical_close_walk_ns'] = 16
        data[1]['counters'].pop(stages.CANONICAL_DETAIL_COUNTERS[0])
        self.assertIsNone(stages.hotspots_canonical_observations(data))
        data[1]['counters'][stages.CANONICAL_DETAIL_COUNTERS[0]] = -1
        with self.assertRaises(ValueError):
            stages.hotspots_canonical_observations(data)
        data[1]['overflowed'] = True
        self.assertIsNone(stages.hotspots_canonical_observations(data))

    def test_mapping_cost_means_reject_missing_overflow_and_invalid_evidence(self):
        data = [row(), row()]
        self.assertIsNone(stages.hotspots_mapping_observations(data))
        for index, item in enumerate(data):
            item['counters'] = dict.fromkeys(stages.MAPPING_COST_COUNTERS, index * 6)
        self.assertEqual(set(stages.hotspots_mapping_observations(data).values()), {3})
        data[1]['counters'][stages.MAPPING_COST_COUNTERS[0]] = -1
        with self.assertRaises(ValueError):
            stages.hotspots_mapping_observations(data)
        data[1]['overflowed'] = True
        self.assertIsNone(stages.hotspots_mapping_observations(data))
        self.assertIsNone(stages.hotspots_mapping_observations([]))


    def test_publication_means_require_complete_evidence(self):
        data = [row(), row()]
        self.assertIsNone(publication_observations(data))
        for index, item in enumerate(data):
            item['counters'] = dict.fromkeys(PUBLICATION_COUNTERS, index * 4)
        self.assertEqual(set(publication_observations(data).values()), {2})
        data[1]['overflowed'] = True
        self.assertIsNone(publication_observations(data))

    def test_nested_times_are_not_double_counted(self):
        result = exclusive(row(), 105)
        self.assertEqual(result['exclusive_ns'], {'run_next': 30, 'execute': 30, 'host_loop': 40})
        self.assertEqual(result['wrapper_residual_ns'], 5)

    def test_overflow_never_creates_partial_ranking(self):
        data = row()
        data['overflowed'] = True
        self.assertIsNone(exclusive(data, 105)['exclusive_ns'])

    def test_bad_trees_and_clocks_rejected(self):
        mutations = [lambda r: r['events'].append(deepcopy(r['events'][1])),
                     lambda r: r['events'][1].update(parent_id=2),
                     lambda r: r['events'][2].update(parent_id=99),
                     lambda r: r['events'][2].update(start_ns=99),
                     lambda r: r['events'][2].update(parent_id=0)]
        for change in mutations:
            data = row()
            change(data)
            with self.subTest(change=change), self.assertRaises(ValueError):
                exclusive(data, 105)
        with self.assertRaises(ValueError):
            exclusive(row(), 90)


class DiagnoseTests(unittest.TestCase):
    def item(self, identity, *, diagnostic=False, semantic='same', group='H'):
        return {'status': 'PASS', 'semantic_sha256': semantic, 'process_instance_id': identity,
                'group': group, 'loop': stages.LOOPS[stages.GROUPS[group][1]],
                'profile': {'overflowed': False},
                'cohorts': {name: {'service_ns': [100, 200]} for name in ('cold', 'second', 'steady')}}

    def test_cli_lists_selects_cases_and_rejects_invalid_or_existing_output(self):
        panel = [{'id': 'd1', 'description': 'one'}, {'id': 'd2', 'description': 'two'}]
        quick = Mock(); quick.cases.return_value = panel
        with patch.object(stages, 'build_survey_module', return_value=quick), \
             patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
             patch.object(stages, 'diagnose_run', return_value=0) as run, \
             tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(stages.p1_main(['diagnose', '--list']), 0)
            run.assert_not_called()
            for options in (['--case', 'missing'], ['--case', 'd1', '--case', 'd1'],
                            ['--case', 'd1', '--repetitions', '0'], ['--case', 'd1', '--cpu', '11'],
                            ['--case', 'd1', '--backend', 'D-S'], ['--case', 'd1', '--backend', 'S,H']):
                with self.assertRaises(SystemExit):
                    stages.diagnose_main(['--directory', directory + '/new', '--cpu', '10', *options])
            with self.assertRaises(SystemExit):
                stages.diagnose_main(['--case', 'd1', '--cpu', '10', '--directory', directory])
            self.assertEqual(stages.diagnose_main(['--case', 'd2', '--cpu', '10', '--directory', directory + '/new']), 0)
            self.assertEqual(run.call_args.args[2], [panel[1]])
            self.assertEqual(run.call_args.args[0].repetitions, 3)
            self.assertEqual(run.call_args.args[0].backend, 'H')
            self.assertEqual(stages.diagnose_main(['--backend', 'S', '--case', 'd1', '--cpu', '10',
                                                  '--directory', directory + '/soft']), 0)
            self.assertEqual(run.call_args.args[0].backend, 'S')

    def test_build_only_selected_guests_and_preserve_uninstrumented_binary(self):
        for group in ('S', 'H'):
            with self.subTest(group=group), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); source = root / 'original'; source.write_bytes(b'product')
                output = root / 'output'; output.mkdir()
                product = {'path': str(source), 'driver_sha256': stages.sha(b'product'), 'resolved_features': {'checked': []}}
                record = {'files': {'handoff/kernel.elf': 'digest', 'driver': 'not-a-guest'}, 'timing_driver': product}
                quick = Mock(); quick.prepare_builds.return_value = ({'t6': root / 't6'}, {'t6': record}, 'source-id')
                with patch.object(stages, 'diagnose_environment'), patch.object(stages, 'source_files', return_value={'source': 'digest'}), \
                     patch.object(stages, 'build_check_features') as features, patch.object(stages, 'exclusive', side_effect=nullcontext), \
                     patch.object(stages, 'build_driver', return_value={'diagnostic': True}) as build:
                    guests, drivers = stages.diagnose_builds(quick, [{'id': 'd1', 'batch': 't6'}], output, True, group)
                quick.prepare_builds.assert_called_once_with([{'id': 'd1', 'batch': 't6'}], True, False, stages.GROUPS[group][1])
                self.assertEqual(set(guests['bundles']), {'t6'})
                self.assertEqual(guests['fib'], {})
                self.assertEqual(set(guests['bundles']['t6']['frozen_guest_files']), {'handoff/kernel.elf'})
                self.assertFalse(drivers['product']['diagnostic'])
                self.assertEqual(Path(drivers['product']['path']).read_bytes(), b'product')
                self.assertEqual(Path(drivers['product']['path']).parent.name, group)
                features.assert_called_once_with(product['resolved_features'], group, False)
                self.assertEqual(build.call_args.args[-2:], (group, True))

    def test_summary_requires_complete_matching_independent_population(self):
        cases = [{'id': 'd1'}]; oracle = self.item('diag', diagnostic=True)
        timings = [{'case_id': 'd1', 'repetition': i, **self.item(f'timing-{i}')} for i in range(2)]
        with tempfile.TemporaryDirectory() as directory, patch.object(stages, 'hotspots_main') as hotspots, \
             patch.object(stages, 'diagnose_chart') as chart, \
             patch.object(stages, 'distribution_records'), patch.object(stages, 'distribution_write'):
            root = Path(directory)
            result = stages.diagnose_summary(root, cases, {'H:d1': oracle}, timings, 2)
            self.assertEqual(result['status'], 'COMPLETED')
            self.assertEqual(result['cases'][0]['cohorts']['steady']['mean_ns'], 150)
            hotspots.assert_called_once_with([str(root)])
            chart.assert_called_once_with(root)
            changes = [lambda items: items.pop(),
                       lambda items: items[1].update(repetition=0),
                       lambda items: items[1].update(process_instance_id='diag'),
                       lambda items: items[0].update(semantic_sha256='wrong'),
                       lambda items: items[0].update(status='FAIL'),
                       lambda items: items[0].update(group='S'),
                       lambda items: items[0].update(loop=stages.LOOPS['software-mmu'])]
            for change in changes:
                mutated = deepcopy(timings); change(mutated)
                with self.assertRaises(ValueError):
                    stages.diagnose_summary(root, cases, {'H:d1': oracle}, mutated, 2)

    def chart_fixture(self, root, *, missing=False, overflow=False, group='H'):
        captures = []
        for index, duration in enumerate((110, 200, 300)):
            folder = root / str(index); folder.mkdir()
            transactions = [{'role': 'deploy' if i == 0 else 'call',
                             'receipt': {'status': 'Committed', 'transaction_id': str(i)},
                             'service_start_ns': i * 1000, 'service_end_ns': i * 1000 + duration}
                            for i in range(9)]
            raw = {'transactions': transactions, 'configuration': {'engine': {
                'memory_backend': stages.GROUPS[group][1], 'interpreter_loop': stages.LOOPS[stages.GROUPS[group][1]]}}}
            if index == 0:
                profiles = []
                for i in range(9):
                    profile = row() | {'transaction_id': str(i), 'event_capacity': 1024,
                                       'counters': dict.fromkeys(stages.PUBLICATION_COUNTERS + stages.MAPPING_COST_COUNTERS, 2)}
                    if group == 'S':
                        for event in profile['events']:
                            if event['phase'] == 'host_loop': event['phase'] = 'software_loop'
                        profile['counters'] = dict.fromkeys(stages.SOFTWARE_COUNTER_LABELS, 1)
                        profile['counters']['translation_cache_hits'] = i
                        if not missing:
                            transactions[i]['host_cost'] = {'schema': 'txplane.host-cost.v1', 'rows': {
                                'translate_kernel_one.inclusive_ns': [i, 0, i * i],
                                'view.map_publish.inclusive_ns': [1, 0, 2]}}
                    if missing: profile['counters'] = {}
                    if overflow: profile['overflowed'] = True
                    profiles.append(profile)
                raw['mmu_profile'] = {'transactions': profiles}
            stages.write_json(folder / 'sequence.json', raw)
            captures.append(self.item(str(index), group=group) | {'sample': str(folder), 'cohorts': stages.cohorts(raw),
                'files': {'sequence.json': stages.sha((folder / 'sequence.json').read_bytes())}})
        timings = [{'case_id': 'd1', 'repetition': i, **item} for i, item in enumerate(captures[1:])]
        with patch.object(stages, 'diagnose_chart'), patch.object(stages, 'distribution_records'), \
             patch.object(stages, 'distribution_write'), redirect_stdout(io.StringIO()):
            stages.diagnose_summary(root, [{'id': 'd1'}], {group + ':d1': captures[0]}, timings, 2, group)

    def test_chart_keeps_product_and_diagnostic_populations_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.chart_fixture(root)
            data = stages.diagnose_chart_data(root, ['d1'], 'steady')[0]
            self.assertEqual(data['product']['steady']['mean_ns'], 250)
            self.assertEqual(data['product']['steady']['process_mean_ns'], [200, 300])
            self.assertEqual(sum(data['diagnostic']['exclusive_mean_ns'].values()), 100)
            self.assertEqual(data['diagnostic']['exclusive_mean_ns']['host_loop'], 40)
            self.assertEqual(data['diagnostic']['planned_transactions'], 5)
            for selected in (['missing'], ['d1', 'd1']):
                with self.assertRaises(ValueError): stages.diagnose_chart_data(root, selected, 'steady')

    def test_software_chart_aggregates_full_cohort_and_uses_matching_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.chart_fixture(root, group='S')
            data = stages.diagnose_chart_data(root, [], 'steady')[0]
            diagnostic = data['diagnostic']
            self.assertEqual(data['group'], 'S')
            self.assertEqual(data['product']['steady']['mean_ns'], 250)
            self.assertEqual(diagnostic['exclusive_mean_ns']['software_loop'], 40)
            self.assertEqual(diagnostic['software_cost_mean']['translate_kernel_one.inclusive_ns'],
                             {'calls': 6, 'bytes': 0, 'ns': 38})
            self.assertEqual(diagnostic['software_cache_hit_ratio'], 6 / 7)
            self.assertEqual(stages.software_cost_table(diagnostic)[0][-1], '6.3')
            self.assertEqual(diagnostic['software_cost_mean']['translate_user_one.inclusive_ns']['calls'], 0)
            markdown = (root / 'hotspots.md').read_text()
            self.assertIn('Software backend translation and maintenance time', markdown)
            self.assertNotIn('## Host publication detail', markdown)
            self.assertIn('builds/S-diagnostic/driver', (root / 'summary.md').read_text())

    def test_software_missing_or_overflowed_costs_never_use_partial_population(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.chart_fixture(root, group='S')
            original = stages.read(root / '0/sequence.json')
            for failure in ('missing-cost', 'missing-counter', 'overflow', 'invalid-cost', 'zero-denominator'):
                with self.subTest(failure=failure):
                    raw = deepcopy(original)
                    if failure == 'missing-cost': raw['transactions'][-1].pop('host_cost')
                    if failure == 'missing-counter': raw['mmu_profile']['transactions'][-1]['counters'].pop('translation_cache_hits')
                    if failure == 'overflow': raw['mmu_profile']['transactions'][-1]['overflowed'] = True
                    if failure == 'invalid-cost':
                        raw['transactions'][-1]['host_cost']['rows']['translate_kernel_one.inclusive_ns'] = [1, 0, -1]
                        with self.assertRaises(ValueError): stages.hotspots_analyze_sequence(raw)
                        continue
                    if failure == 'zero-denominator':
                        for item in raw['mmu_profile']['transactions']:
                            item['counters'].update(translation_cache_hits=0, translation_cache_misses=0)
                    result = stages.hotspots_analyze_sequence(raw)['steady']
                    if failure in ('missing-cost', 'overflow'): self.assertIsNone(result['software_cost_mean'])
                    if failure in ('missing-counter', 'overflow', 'zero-denominator'): self.assertIsNone(result['software_cache_hit_ratio'])

    def test_old_host_report_without_backend_metadata_still_plots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.chart_fixture(root)
            report = stages.read(root / 'report.json'); report.pop('group'); report.pop('memory_backend')
            stages.write_json(root / 'report.json', report)
            self.assertEqual(stages.diagnose_chart_data(root, [], 'steady')[0]['group'], 'H')

    def test_software_chart_renders_english_costs_without_host_only_panels(self):
        if stages.importlib.util.find_spec('matplotlib') is None:
            self.skipTest('renderer smoke requires quick-perf-requirements.txt')
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            root = Path(directory); self.chart_fixture(root, group='S')
            before = {str(p): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            self.assertEqual(stages.chart_main([str(root)]), 0)
            self.assertTrue((root / 'overview.png').read_bytes().startswith(b'\x89PNG'))
            svg = (root / 'overview.svg').read_text()
            for text in ('Software-only', 'Software backend instruction loop', 'Software translation and maintenance', 'Software translation cache and workload', '85.71%'):
                self.assertIn(text, svg)
            self.assertNotIn('Publication and reuse', svg)
            self.assertNotIn('canonical_close_walk', svg)
            self.assertIn('only part of Software MMU time', (root / 'overview.md').read_text())
            for path, content in before.items(): self.assertEqual(Path(path).read_bytes(), content)

    def test_chart_rejects_changed_raw_summary_hotspots_failed_or_instrumented_timings(self):
        for failure in ('raw', 'summary', 'hotspots', 'failed', 'instrumented', 'repetition', 'backend', 'raw-backend', 'run-backend'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); self.chart_fixture(root)
                report = stages.read(root / 'report.json')
                if failure == 'raw': (root / '1/sequence.json').write_text('{}')
                if failure == 'summary': report['cases'][0]['cohorts']['steady']['mean_ns'] = 99
                if failure == 'failed': report['status'] = 'FAILED'
                if failure == 'repetition': report['timings'][1]['repetition'] = 0
                if failure == 'backend': report['timings'][0]['group'] = 'S'
                if failure == 'raw-backend':
                    raw = stages.read(root / '1/sequence.json')
                    raw['configuration']['engine']['memory_backend'] = 'software-mmu'
                    stages.write_json(root / '1/sequence.json', raw)
                    report['timings'][0]['files']['sequence.json'] = stages.sha((root / '1/sequence.json').read_bytes())
                if failure == 'run-backend':
                    stages.write_json(root / 'run.json', {'group': 'S', 'memory_backend': 'software-mmu'})
                if failure == 'instrumented':
                    raw = stages.read(root / '1/sequence.json'); raw['mmu_profile'] = {'transactions': []}
                    stages.write_json(root / '1/sequence.json', raw)
                    report['timings'][0]['files']['sequence.json'] = stages.sha((root / '1/sequence.json').read_bytes())
                if failure == 'hotspots':
                    hotspot = stages.read(root / 'hotspots.json')
                    hotspot['cases']['H:d1']['steady']['exclusive_mean_ns']['host_loop'] = 99
                    stages.write_json(root / 'hotspots.json', hotspot)
                stages.write_json(root / 'report.json', report)
                with self.assertRaises(ValueError): stages.diagnose_chart_data(root, [], 'steady')

    def test_chart_missing_counters_remain_na_and_overflow_is_rejected(self):
        for overflow in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory); self.chart_fixture(root, missing=True, overflow=overflow)
                if overflow:
                    with self.assertRaisesRegex(ValueError, 'overflow'): stages.diagnose_chart_data(root, [], 'steady')
                else:
                    data = stages.diagnose_chart_data(root, [], 'steady')[0]
                    self.assertIsNone(data['diagnostic']['mapping_cost_counter_mean'])
                    self.assertIsNone(data['diagnostic']['publication_counter_mean'])

    def test_chart_cli_renders_png_svg_and_glossary_without_changing_evidence(self):
        if stages.importlib.util.find_spec('matplotlib') is None:
            self.skipTest('renderer smoke requires quick-perf-requirements.txt')
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            root = Path(directory); self.chart_fixture(root, missing=True)
            missing = stages.diagnose_chart_metadata(root, 'steady')
            self.assertEqual(missing['commit'], 'not recorded')
            stages.write_json(root / 'builds.json', {'product': {
                'source_commit': '1234567890abcdef' * 2 + '12345678',
                'source_status': ' M vm/source.rs', 'source_sha256': 'a' * 64}})
            stages.write_json(root / 'run.json', {'cpu': 10, 'repetitions': 2, 'timeout': 180,
                'rebuild': False, 'memory_backend': 'host-mmu', 'started_at': '2026-09-30T10:00:00+08:00'})
            before = {str(p): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            self.assertEqual(stages.p1_main(['chart', str(root), '--case', 'd1', '--cohort', 'second']), 0)
            self.assertTrue((root / 'overview.png').read_bytes().startswith(b'\x89PNG'))
            svg = (root / 'overview.svg').read_text()
            self.assertIn('<svg', svg); self.assertIn('N/A', svg)
            self.assertIn('Host backend instruction loop', svg)
            self.assertIn('1234567890abcdef' * 2 + '12345678', svg)
            self.assertIn('uncommitted changes', svg)
            self.assertIn('cpu=10', svg)
            self.assertIn('Chart generated:', svg)
            self.assertIn('pages/tx', (root / 'overview.md').read_text())
            self.assertIn('virtual', (root / 'overview.md').read_text())
            for path, content in before.items(): self.assertEqual(Path(path).read_bytes(), content)
            self.assertEqual(stages.chart_main([str(root), '--case', 'missing']), 1)

    def test_inputs_reject_modified_guest_or_driver_without_requiring_fib(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(stages, 'build_check_features'):
            root = Path(directory); (root / 'guest').write_bytes(b'guest'); (root / 'driver').write_bytes(b'program')
            guests = {'fib': {}, 'bundles': {'t6': {'path': str(root), 'frozen_guest_files': {'guest': stages.sha(b'guest')}}}}
            drivers = {'product': {'diagnostic': False, 'features': {}, 'path': str(root / 'driver'), 'driver_sha256': stages.sha(b'program')}}
            stages.diagnose_inputs(guests, drivers)
            (root / 'guest').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'Guest changed'):
                stages.diagnose_inputs(guests, drivers)
            (root / 'guest').write_bytes(b'guest'); (root / 'driver').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'driver changed'):
                stages.diagnose_inputs(guests, drivers)

    def test_kernel_symbols_only_enter_the_explicit_diagnostic_capture(self):
        for diagnostic in (False, True):
            with self.subTest(diagnostic=diagnostic), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); binary = root / 'driver'; binary.write_bytes(b'driver')
                symbols = root / 'symbols.elf'; symbols.write_bytes(b'actual-kernel-symbols')
                symbol_record = {'path': str(symbols), 'sha256': stages.sha(symbols.read_bytes())}
                driver = {'path': str(binary), 'driver_sha256': stages.sha(binary.read_bytes()),
                          'diagnostic': diagnostic, 'features': {}, 'source_sha256': 'source'}
                request = {'execution': {'configuration': {'engine': {'memory_backend': 'host-mmu'}}}}
                quick = Mock(); quick.make_request.return_value = (request, {}, {})
                quick.comparable_business.return_value = {'result': 'same'}
                raw = {'transactions': [{'role': 'deploy', 'service_start_ns': 0, 'service_end_ns': 100}],
                       'process_instance_id': 'a-new-process'}
                folder = root / 'sample'
                def execute(*args, **kwargs):
                    stages.write_json(folder / 'sequence.json', raw)
                    return subprocess.CompletedProcess(args[0], 0)
                with patch.object(stages, 'build_check_features'), \
                     patch.object(stages, 'request_build_record', return_value={}), \
                     patch.object(stages, 'validate'), patch.object(stages, 'cohorts', return_value={}), \
                     patch.object(stages, 'profile', return_value={'overflowed': False}), \
                     patch.object(stages.subprocess, 'run', side_effect=execute):
                    stages.capture(quick, {'batch': 'normal'}, {'bundles': {'normal': {'path': str(root)}}},
                                   driver, 'H', folder, 10, 180,
                                   kernel_symbols=symbol_record if diagnostic else None)
                recorded = stages.read(folder / 'request.json')['execution']['configuration']
                if diagnostic:
                    self.assertEqual(recorded['e06_diagnostics'], {
                        'host_path': 'sha256-v1', 'kernel_symbols': symbol_record})
                else:
                    self.assertNotIn('e06_diagnostics', recorded)

    def test_kernel_symbols_cannot_be_used_by_product_or_changed_after_capture_plan(self):
        for diagnostic, changed in ((False, False), (True, True)):
            with self.subTest(diagnostic=diagnostic, changed=changed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); binary = root / 'driver'; binary.write_bytes(b'driver')
                symbols = root / 'symbols.elf'; symbols.write_bytes(b'original')
                symbol_record = {'path': str(symbols), 'sha256': stages.sha(symbols.read_bytes())}
                if changed: symbols.write_bytes(b'replaced')
                driver = {'path': str(binary), 'driver_sha256': stages.sha(binary.read_bytes()),
                          'diagnostic': diagnostic, 'features': {}, 'source_sha256': 'source'}
                quick = Mock(); quick.make_request.return_value = ({'execution': {'configuration': {}}}, {}, {})
                with patch.object(stages, 'build_check_features'), \
                     patch.object(stages, 'request_build_record', return_value={}), \
                     patch.object(stages.subprocess, 'run') as execute:
                    with self.assertRaises(ValueError):
                        stages.capture(quick, {'batch': 'normal'}, {'bundles': {'normal': {'path': str(root)}}},
                                       driver, 'H', root / 'sample', 10, 180, kernel_symbols=symbol_record)
                    execute.assert_not_called()

    def test_t6_symbols_are_rejected_before_building_or_creating_output(self):
        quick = Mock()
        quick.cases.return_value = [{'id': 'd1', 'description': 'cross-domain', 'batch': 't6'}]
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(stages, 'build_survey_module', return_value=quick), \
             patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
             patch.object(stages, 'diagnose_run') as run, redirect_stderr(io.StringIO()) as error:
            root = Path(directory); symbols = root / 'kernel.elf'; symbols.write_bytes(b'symbols')
            with self.assertRaises(SystemExit):
                stages.diagnose_main(['--case', 'd1', '--cpu', '10', '--directory', str(root / 'new'),
                                     '--kernel-symbols', str(symbols)])
            run.assert_not_called()
            self.assertFalse((root / 'new').exists())
            self.assertIn('T6', error.getvalue())

    def test_t6_capture_cannot_bypass_the_symbol_protocol_restriction(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(stages.subprocess, 'run') as execute:
            root = Path(directory); binary = root / 'driver'; binary.write_bytes(b'program')
            symbols = root / 'kernel.elf'; symbols.write_bytes(b'symbols')
            driver = {'path': str(binary), 'driver_sha256': stages.sha(binary.read_bytes()),
                      'diagnostic': True, 'features': {}, 'source_sha256': 'source'}
            quick = Mock(); quick.make_request.return_value = ({'execution': {'configuration': {}}}, {}, {})
            with patch.object(stages, 'build_check_features'), \
                 patch.object(stages, 'request_build_record', return_value={}):
                with self.assertRaisesRegex(ValueError, 'T6'):
                    stages.capture(quick, {'batch': 't6'}, {'bundles': {'t6': {'path': str(root)}}},
                                   driver, 'H', root / 'sample', 10, 180,
                                   kernel_symbols={'path': str(symbols), 'sha256': stages.sha(symbols.read_bytes())})
            execute.assert_not_called()

    def test_software_run_routes_both_process_types_and_rejects_missing_costs(self):
        cases = [{'id': 'd1', 'batch': 't6'}]; quick = Mock()
        args = argparse.Namespace(cpu=10, repetitions=2, timeout=180, rebuild=False, backend='S')
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory, \
                 patch.object(stages, 'compiler_idle', side_effect=nullcontext), \
                 patch.object(stages, 'exclusive', side_effect=nullcontext), \
                 patch.object(stages, 'diagnose_inputs') as inputs, \
                 patch.object(stages, 'diagnose_builds', return_value=({}, {'diagnostic': 'diag', 'product': 'product'})) as build, \
                 patch.object(stages, 'hotspots_analyze_sequence', return_value={name: {
                     'status': 'RECORDED', 'exclusive_mean_ns': {'software_loop': 10},
                     'software_cost_mean': None if missing else {}, 'software_counter_mean': {'software_retired_steps': 1}}
                     for name in ('cold', 'second', 'steady')}), \
                 patch.object(stages, 'diagnose_summary') as summary, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                root = Path(directory)
                def capture(*values):
                    self.assertEqual(values[4], 'S')
                    folder = values[5]; folder.mkdir(parents=True)
                    (folder / 'sequence.json').write_text('{}')
                    return self.item(str(folder), group='S')
                with patch.object(stages, 'capture', side_effect=capture) as captures:
                    self.assertEqual(stages.diagnose_run(args, quick, cases, root), 1 if missing else 0)
                    self.assertEqual(captures.call_count, 1 if missing else 3)
                self.assertEqual(build.call_args.args[-1], 'S')
                self.assertTrue(all(call.args[-1] == 'S' for call in inputs.call_args_list))
                record = stages.read(root / 'run.json')
                self.assertEqual(record['memory_backend'], 'software-mmu')
                if missing:
                    summary.assert_not_called()
                    self.assertEqual(record['status'], 'FAILED')
                else:
                    self.assertEqual(record['status'], 'COMPLETED')
                    self.assertEqual(summary.call_args.args[-1], 'S')
                    self.assertEqual(set(summary.call_args.args[2]), {'S:d1'})

    def test_run_failure_keeps_logs_and_never_reports_surviving_samples_as_success(self):
        cases = [{'id': 'd1', 'batch': 't6'}]; quick = Mock()
        args = argparse.Namespace(cpu=10, repetitions=3, timeout=180, rebuild=False, backend='H')
        for failure in ('overflow', 'mismatch', 'timeout', 'build'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory, \
                 patch.object(stages, 'compiler_idle', side_effect=nullcontext), \
                 patch.object(stages, 'exclusive', side_effect=nullcontext), \
                 patch.object(stages, 'diagnose_inputs'), \
                 patch.object(stages, 'diagnose_builds', return_value=({}, {'diagnostic': 'diag', 'product': 'product'})) as build, \
                 patch.object(stages, 'hotspots_analyze_sequence', return_value={'steady': {'status': 'RECORDED', 'mapping_cost_counter_mean': {}}}) as analyze, \
                 patch.object(stages, 'diagnose_summary') as summary, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                if failure == 'build': build.side_effect = ValueError('build failed')
                if failure == 'overflow': analyze.return_value = {'steady': {'status': 'N/A_OVERFLOW', 'mapping_cost_counter_mean': None}}
                def capture(*values):
                    folder = values[5]; folder.mkdir(parents=True)
                    (folder / 'sequence.json').write_text('{}')
                    if values[3] == 'product' and failure == 'timeout':
                        raise subprocess.TimeoutExpired('driver', 180)
                    return self.item(str(folder), semantic='different' if values[3] == 'product' else 'same')
                with patch.object(stages, 'capture', side_effect=capture):
                    self.assertEqual(stages.diagnose_run(args, quick, cases, Path(directory)), 1)
                summary.assert_not_called()
                self.assertEqual(stages.read(Path(directory) / 'run.json')['status'], 'FAILED')
                self.assertEqual(stages.read(Path(directory) / 'report.json')['semantic_gate'], 'FAIL')
                self.assertTrue((Path(directory) / 'error.json').exists())
                self.assertTrue((Path(directory) / 'summary.md').read_text().startswith('# Host MMU Diagnostics incomplete\n\n'))


class DistributionTests(unittest.TestCase):
    """Check timing definitions on a synthetic event tree."""

    @staticmethod
    def profile_row(group='H', identity=1):
        def event(identity, parent, phase, start, end):
            return {'id': identity, 'parent_id': parent, 'phase': phase,
                    'start_ns': start, 'elapsed_ns': end - start}
        loop = 'host_loop' if group == 'H' else 'software_loop'
        events = [event(0, None, 'run_next', 0, 1000),
                  event(1, 0, 'common_package', 10, 100),
                  event(2, 0, 'factory', 100, 350),
                  event(3, 2, 'factory_bootstrap', 150, 300),
                  event(4, 0, 'execute', 400, 850),
                  event(5, 4, loop, 410, 830),
                  event(6, 5, 'new_future_phase', 550, 560),
                  event(7, 0, 'cleanup', 850, 950),
                  event(8, 0, 'common_commit_tail', 950, 980)]
        if group == 'H':
            events += [event(9, 2, 'host_prepare', 120, 150),
                       event(10, 3, 'host_install', 200, 230),
                       event(11, 5, 'host_prepare', 450, 470),
                       event(12, 5, 'host_install', 470, 500),
                       event(13, 7, 'host_reclaim', 860, 900)]
        return {'transaction_id': identity, 'overflowed': False, 'event_capacity': 2048,
                'events': events, 'counters': {}}

    def sequence(self, group='H', calls=6, deploy=True):
        count = calls + int(deploy)
        return {'cell_id': 'custom-cross-contract', 'process_instance_id': 'diagnostic-process',
                'configuration': {'engine': {
                    'memory_backend': stages.GROUPS[group][1],
                    'interpreter_loop': stages.LOOPS[stages.GROUPS[group][1]]}},
                'transactions': [
                    {'role': 'deploy' if deploy and i == 0 else 'call',
                     'service_start_ns': i * 2000, 'service_end_ns': i * 2000 + 1100,
                     'receipt': {'transaction_id': i, 'status': 'Committed',
                                 'native_instructions': 1200, 'gas_consumed': 2400,
                                 'cross_domain_calls': 8, 'object_effect_count': 0}}
                    for i in range(count)],
                'mmu_profile': {'transactions': [self.profile_row(group, i) for i in range(count)]}}

    @staticmethod
    def diagnose_fixture(root, group='H'):
        """Use real file bytes and request digests when checking whether S/H evidence can be combined."""
        DiagnoseTests().chart_fixture(root, group=group)
        artifacts = {}
        for name in ('bpa', 'kernel'):
            path = root / name; path.write_bytes(name.encode())
            artifacts[name] = str(path)
            artifacts[name + '_sha256'] = stages.sha(path.read_bytes())
        report = stages.read(root / 'report.json')
        captures = [report['diagnostics'][group + ':d1'], *report['timings']]
        for index, capture in enumerate(captures):
            sample = Path(capture['sample'])
            request = {**artifacts, 'sequence_id': str(index), 'repetition': index,
                       'execution': {'configuration': {'engine': {
                           'memory_backend': stages.GROUPS[group][1],
                           'interpreter_loop': stages.LOOPS[stages.GROUPS[group][1]]}}}}
            stages.write_json(sample / 'request.json', request)
            raw = stages.read(sample / 'sequence.json')
            raw.update({key: value for key, value in artifacts.items() if key.endswith('_sha256')})
            stages.write_json(sample / 'sequence.json', raw)
            capture['input_sha256'] = stages.input_hash(request)
            capture['files'] = {name: stages.sha((sample / name).read_bytes())
                                for name in ('request.json', 'sequence.json')}
        stages.write_json(root / 'report.json', report)
        with redirect_stdout(io.StringIO()):
            stages.hotspots_main([str(root)])
        stages.write_json(root / 'builds.json', {'product': {
            'source_commit': 'a' * 40, 'source_status': '', 'source_sha256': 'b' * 64}})
        stages.write_json(root / 'run.json', {'group': group, 'memory_backend': stages.GROUPS[group][1],
            'cpu': 10, 'repetitions': 2, 'timeout': 180, 'rebuild': False,
            'started_at': '2026-10-22T10:00:00+08:00'})

    def test_transaction_time_conserves_service_and_keeps_nested_mmu_in_lifecycle_stage(self):
        value = stages.distribution_transaction(self.profile_row(), 1100, 'host-mmu')
        self.assertEqual(value['service_ns'], 1100)
        self.assertEqual(value['run_next_ns'], 1000)
        self.assertEqual(sum(value['stage_ns'].values()), 1100)
        self.assertEqual(value['stage_ns']['common_prepare'], 90)
        self.assertEqual(value['stage_ns']['vm_create'], 250)
        self.assertEqual(value['stage_ns']['cleanup'], 100)
        self.assertEqual(value['stage_ns']['runtime_mmu'], 50)
        self.assertEqual(value['stage_ns']['commit'], 30)
        self.assertEqual(value['stage_ns']['wrapper'], 100)
        self.assertEqual(value['phases']['host_install']['inclusive_ns'], 60)
        self.assertEqual(value['phases']['host_install']['calls'], 2)

    def test_unknown_phase_is_retained_without_becoming_an_extra_time_slice(self):
        value = stages.distribution_transaction(self.profile_row(), 1100, 'host-mmu')
        self.assertEqual(value['phases']['new_future_phase']['exclusive_ns'], 10)
        self.assertEqual(sum(value['stage_ns'].values()), 1100)
        mutated = self.profile_row()
        mutated['events'].append({'id': 14, 'parent_id': 0, 'phase': 'future_root_work',
                                  'start_ns': 350, 'elapsed_ns': 20})
        later = stages.distribution_transaction(mutated, 1100, 'host-mmu')
        self.assertEqual(later['stage_ns'], value['stage_ns'])
        self.assertEqual(later['phases']['future_root_work']['exclusive_ns'], 20)

    def test_software_loop_is_not_host_runtime_mmu(self):
        value = stages.distribution_transaction(self.profile_row('S'), 1100, 'software-mmu')
        self.assertEqual(sum(value['stage_ns'].values()), 1100)
        self.assertEqual(value['stage_ns']['vm_create'], 250)
        self.assertEqual(value['stage_ns']['cleanup'], 100)
        self.assertEqual(value['stage_ns']['runtime_mmu'], 0)
        self.assertEqual(value['stage_status']['runtime_mmu'], 'NOT_APPLICABLE')
        self.assertIn('software_loop', value['phases'])
        self.assertNotIn('host_loop', value['phases'])
        for group, backend in [('H', 'software-mmu'), ('S', 'host-mmu')]:
            with self.subTest(group=group), self.assertRaises(ValueError):
                stages.distribution_transaction(self.profile_row(group), 1100, backend)

    def test_malformed_missing_and_overflowed_events_are_rejected(self):
        mutations = {
            'overflow': lambda p: p.update(overflowed=True),
            'missing-events': lambda p: p.pop('events'),
            'duplicate-id': lambda p: p['events'].append(deepcopy(p['events'][0])),
            'orphan': lambda p: p['events'][1].update(parent_id=999),
            'cycle': lambda p: p['events'][1].update(parent_id=1),
            'overlap': lambda p: p['events'][1].update(elapsed_ns=150),
            'negative': lambda p: p['events'][1].update(elapsed_ns=-1),
            'boolean-clock': lambda p: p['events'][1].update(start_ns=True),
            'wrong-root': lambda p: p['events'][0].update(phase='execute'),
            'outside-parent': lambda p: p['events'][6].update(start_ns=900),
        }
        for name, mutate in mutations.items():
            with self.subTest(failure=name):
                value = self.profile_row(); mutate(value)
                with self.assertRaises(ValueError):
                    stages.distribution_transaction(value, 1100, 'host-mmu')
        for duration in (999, 0, -1, True):
            with self.subTest(service=duration), self.assertRaises(ValueError):
                stages.distribution_transaction(self.profile_row(), duration, 'host-mmu')

    def test_arbitrary_sequence_length_uses_explicit_warmup_and_never_counts_deployments(self):
        raw = self.sequence(calls=6)
        value = stages.distribution_sequence(raw, 'steady', 2)
        self.assertEqual(value['transaction_count'], 4)
        self.assertEqual(value['selected_transaction_ids'], [3, 4, 5, 6])
        self.assertEqual(value['excluded_deployments'], 1)
        self.assertEqual(value['service_mean_ns'], 1100)
        self.assertEqual(sum(value['stage_mean_ns'].values()), 1100)
        for cohort, ids in [('cold', [1]), ('second', [2]), ('all', list(range(1, 7)))]:
            with self.subTest(cohort=cohort):
                selected = stages.distribution_sequence(raw, cohort, 2)
                self.assertEqual(selected['selected_transaction_ids'], ids)
        no_deploy = stages.distribution_sequence(self.sequence(calls=2, deploy=False), 'all', 0)
        self.assertEqual(no_deploy['selected_transaction_ids'], [0, 1])
        self.assertEqual(no_deploy['excluded_deployments'], 0)
        with self.assertRaises(ValueError):
            stages.distribution_sequence(raw, 'steady', 6)

    def test_sequence_rejects_identity_mismatch_and_invalid_excluded_transactions(self):
        mutations = {
            'missing-profile': lambda r: r.pop('mmu_profile'),
            'missing-profile-row': lambda r: r['mmu_profile']['transactions'].pop(),
            'identity': lambda r: r['mmu_profile']['transactions'][2].update(transaction_id=999),
            'duplicate-identity': lambda r: r['transactions'][2]['receipt'].update(transaction_id=1),
            'overflow-in-warmup': lambda r: r['mmu_profile']['transactions'][1].update(overflowed=True),
            'overlapping-service': lambda r: r['transactions'][3].update(service_start_ns=4000),
            'wrong-loop': lambda r: r['configuration']['engine'].update(interpreter_loop='reference-with-step-quiet'),
            'wrong-backend': lambda r: r['configuration']['engine'].update(memory_backend='software-mmu'),
        }
        for name, mutate in mutations.items():
            with self.subTest(failure=name):
                raw = self.sequence(); mutate(raw)
                with self.assertRaises(ValueError):
                    stages.distribution_sequence(raw)

    def test_raw_import_has_no_product_tps_or_implied_business_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'custom.json'; raw = self.sequence(calls=5)
            stages.write_json(path, raw)
            records = stages.distribution_records([], [path], [], 'steady', 1)
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record['group'], 'H')
            self.assertIsNone(record['product'])
            self.assertEqual(record['diagnostic']['transaction_count'], 4)
            self.assertEqual(record['raw_sha256'], stages.sha(path.read_bytes()))
            self.assertNotEqual(record['evidence_status'], 'PASS')

    def test_diagnose_import_preserves_window_tps_and_separate_product_population(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.diagnose_fixture(root)
            records = stages.distribution_records([root], [], [], 'steady', 3)
            self.assertEqual(len(records), 1)
            record = records[0]; product = record['product']
            self.assertEqual(product['process_mean_ns'], [200, 300])
            self.assertEqual(product['mean_ns'], 250)
            self.assertEqual(product['process_tps'], [5e9 / 4200, 5e9 / 4300])
            self.assertAlmostEqual(product['mean_tps'], (5e9 / 4200 + 5e9 / 4300) / 2)
            self.assertNotAlmostEqual(product['mean_tps'], 1e9 / product['mean_ns'])
            self.assertEqual(record['diagnostic']['service_mean_ns'], 110)
            self.assertNotEqual(record['diagnostic']['service_mean_ns'], product['mean_ns'])

    def test_diagnose_import_rejects_tampered_raw_metadata_and_backend(self):
        for failure in ('raw', 'summary', 'semantic', 'backend', 'timing-instrumented'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); self.diagnose_fixture(root)
                report = stages.read(root / 'report.json')
                if failure == 'raw':
                    (root / '0/sequence.json').write_text('{}')
                elif failure == 'summary':
                    report['cases'][0]['cohorts']['steady']['mean_ns'] = 1
                elif failure == 'semantic':
                    report['timings'][0]['semantic_sha256'] = 'other-business'
                elif failure == 'backend':
                    report['timings'][0]['group'] = 'S'
                else:
                    raw = stages.read(root / '1/sequence.json')
                    raw['mmu_profile'] = {'transactions': []}
                    stages.write_json(root / '1/sequence.json', raw)
                    report['timings'][0]['files']['sequence.json'] = stages.sha((root / '1/sequence.json').read_bytes())
                stages.write_json(root / 'report.json', report)
                with self.assertRaises(ValueError):
                    stages.distribution_records([root], [], [], 'steady', 3)

    def test_raw_cli_renders_english_distribution_and_preserves_input(self):
        if stages.importlib.util.find_spec('matplotlib') is None:
            self.skipTest('renderer smoke requires quick-perf-requirements.txt')
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            root = Path(directory); raw = root / 'source.json'; out = root / 'report'
            stages.write_json(raw, self.sequence(calls=6))
            before = raw.read_bytes()
            result = stages.p1_main(['distribution', '--sequence', str(raw), '--directory', str(out),
                                     '--cohort', 'steady', '--warmup', '2'])
            self.assertEqual(result, 0)
            self.assertEqual(raw.read_bytes(), before)
            self.assertTrue((out / 'distribution.png').read_bytes().startswith(b'\x89PNG'))
            svg = (out / 'distribution.svg').read_text()
            self.assertIn('<svg', svg)
            self.assertIn('N/A', svg)
            markdown = (out / 'distribution.md').read_text()
            self.assertIn('Diagnostic service time:', markdown)
            self.assertIn('Uninstrumented performance: unavailable', markdown)
            self.assertIn('TPS', markdown)
            self.assertTrue((out / 'distribution.csv').is_file())
            self.assertTrue((out / 'distribution.json').is_file())

    def test_diagnose_distribution_records_frozen_commit_and_run_parameters(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.diagnose_fixture(root)
            stages.write_json(root / 'builds.json', {'product': {
                'source_commit': '1234567890abcdef' * 2 + '12345678',
                'source_status': ' M kernel/src/boot.rs', 'source_sha256': 'a' * 64}})
            stages.write_json(root / 'run.json', {'group': 'H', 'memory_backend': 'host-mmu',
                'cpu': 10, 'repetitions': 2, 'timeout': 180, 'rebuild': False,
                'started_at': '2026-10-22T10:00:00+08:00'})
            record = stages.distribution_records([root], [], [], 'steady', 3)[0]
            identity = json.dumps(record['identity'], ensure_ascii=False)
            self.assertIn('1234567890abcdef' * 2 + '12345678', identity)
            self.assertIn('uncommitted changes', identity)
            self.assertIn('10', identity)

    def test_backend_comparison_requires_same_source_artifacts_request_business_and_cpu(self):
        for failure in (None, 'source', 'cpu', 'artifact-bytes', 'request-bytes', 'business'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); soft = root / 'soft'; host = root / 'host'
                soft.mkdir(); host.mkdir()
                self.diagnose_fixture(soft, 'S'); self.diagnose_fixture(host, 'H')
                if failure == 'source':
                    build = stages.read(host / 'builds.json')
                    build['product']['source_sha256'] = 'c' * 64
                    stages.write_json(host / 'builds.json', build)
                elif failure == 'cpu':
                    run = stages.read(host / 'run.json'); run['cpu'] = 11
                    stages.write_json(host / 'run.json', run)
                elif failure == 'artifact-bytes':
                    (host / 'kernel').write_bytes(b'replaced-kernel')
                elif failure == 'request-bytes':
                    (host / '0/request.json').write_text('{}')
                elif failure == 'business':
                    report = stages.read(host / 'report.json')
                    for capture in [*report['diagnostics'].values(), *report['timings']]:
                        capture['semantic_sha256'] = 'another-business'
                    stages.write_json(host / 'report.json', report)
                if failure:
                    with self.assertRaises(ValueError):
                        stages.distribution_records([soft, host])
                else:
                    rows = stages.distribution_records([soft, host])
                    self.assertEqual({row['group'] for row in rows}, {'S', 'H'})
                    self.assertEqual({row['comparison_status'] for row in rows}, {'SAME_SOURCE_INPUT_BUSINESS_CPU'})

    def test_missing_workload_count_is_na_and_raw_backends_cannot_imply_a_verified_comparison(self):
        raw = self.sequence()
        raw['transactions'][-1]['receipt'].pop('cross_domain_calls')
        value = stages.distribution_sequence(raw)
        self.assertIsNone(value['workload_mean']['cross_domain_calls'])
        self.assertEqual(value['workload_mean']['native_instructions'], 1200)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); paths = [root / 'soft.json', root / 'host.json']
            stages.write_json(paths[0], self.sequence('S'))
            stages.write_json(paths[1], self.sequence('H'))
            with self.assertRaises(ValueError):
                stages.distribution_records([], paths)

    @staticmethod
    def guest_observation():
        from e06_diagnostics import LIFECYCLE_STAGES
        names = list(LIFECYCLE_STAGES)
        per_stage = {name: 0 if name == 'user' else 10 for name in names}
        return {'instruction_mix': {'kernel_steps': 60, 'user_steps_by_view': {'1': 20}},
                'guest_cost': {'schema': 'txplane.guest-cost-counts.v1',
                    'classification': 'kernel-rx-symbol-exclusive-pc-v1', 'error': None,
                    'kernel_steps': 60, 'unclassified_steps': 0,
                    'regions': [{'start': 0, 'end': 4, 'symbol': 'kernel::startup::helper',
                                 'family': 'startup', 'steps': 60, 'entries': 6, 'steps_by_stage': per_stage}],
                    'lifecycle': {'schema': 'txplane.guest-lifecycle-counts.v1', 'error': None,
                        'boundary': 'root intervals; return starts at stage_root_success',
                        'scope': 'instruction counts, not wall time', 'missing_anchors': [],
                        'kernel_steps': 60, 'user_steps': 20,
                        'anchors': [{'symbol': f'anchor-{i}', 'start': i * 4, 'end': i * 4 + 4}
                                    for i in range(4)],
                        'phases': [{'stage': name, 'steps': 20 if name == 'user' else 10,
                                    'entries': 1, 'loads': 2, 'stores': 1, 'unclassified_steps': 0}
                                   for name in names]}}}

    def test_guest_lifecycle_counts_are_preserved_without_converting_them_to_time(self):
        raw = self.sequence()
        for tx in raw['transactions'][1:]:
            tx['receipt'].update(native_instructions=80, workload_observation=self.guest_observation())
        result = stages.distribution_sequence(raw)
        guest = result['guest_counts']
        self.assertEqual(guest['status'], 'RECORDED')
        self.assertEqual(sum(row['steps'] for row in guest['stage_mean'].values()), 80)
        self.assertEqual(guest['stage_mean']['profile']['steps'], 10)
        self.assertEqual(guest['stage_mean']['user']['steps'], 20)
        self.assertEqual(guest['function_mean']['kernel::startup::helper']['steps'], 60)
        self.assertEqual(guest['function_mean']['kernel::startup::helper']['entries'], 6)
        self.assertEqual(result['service_mean_ns'], 1100)
        self.assertEqual(sum(result['stage_mean_ns'].values()), 1100)
        self.assertFalse(any('ns' in key for row in guest['stage_mean'].values() for key in row))
        absent = stages.distribution_sequence(self.sequence())['guest_counts']
        self.assertEqual(absent, {'status': 'NOT_OBSERVED', 'stage_mean': None, 'function_mean': None})

    def test_guest_lifecycle_rejects_partial_population_and_corrupt_unselected_warmup(self):
        for failure in ('partial', 'wrong-count', 'missing-anchor-in-warmup', 'failed-lifecycle'):
            with self.subTest(failure=failure):
                raw = self.sequence()
                for tx in raw['transactions'][1:]:
                    tx['receipt'].update(native_instructions=80, workload_observation=self.guest_observation())
                guest = raw['transactions'][-1]['receipt']['workload_observation']['guest_cost']
                if failure == 'partial':
                    raw['transactions'][-1]['receipt'].pop('workload_observation')
                elif failure == 'wrong-count':
                    guest['lifecycle']['phases'][0]['steps'] += 1
                elif failure == 'failed-lifecycle':
                    guest['lifecycle']['error'] = 'missing boundary'
                else:
                    warmup = raw['transactions'][1]['receipt']['workload_observation']['guest_cost']
                    warmup['lifecycle']['missing_anchors'] = ['entry']
                with self.assertRaises(ValueError):
                    stages.distribution_sequence(raw)

    def test_symbol_record_paths_normalize_by_bytes_without_instrumenting_product(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); roots = [root / 'soft', root / 'host']
            for folder, group in zip(roots, ('S', 'H')):
                folder.mkdir(); self.diagnose_fixture(folder, group)
                symbols = folder / 'kernel-symbols.elf'; symbols.write_bytes(b'same-symbol-content')
                report = stages.read(folder / 'report.json'); capture = report['diagnostics'][group + ':d1']
                sample = Path(capture['sample']); request = stages.read(sample / 'request.json')
                request['execution']['configuration']['e06_diagnostics'] = {
                    'host_path': 'sha256-v1', 'kernel_symbols': {
                        'path': str(symbols), 'sha256': stages.sha(symbols.read_bytes())}}
                stages.write_json(sample / 'request.json', request)
                capture['input_sha256'] = stages.input_hash(request)
                capture['files']['request.json'] = stages.sha((sample / 'request.json').read_bytes())
                stages.write_json(folder / 'report.json', report)
            records = stages.distribution_records(roots)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]['identity']['request_sha256'], records[1]['identity']['request_sha256'])
            self.assertTrue(all(row['product'] is not None for row in records))
            (roots[0] / 'kernel-symbols.elf').write_bytes(b'wrong-symbol-content')
            with self.assertRaises(ValueError):
                stages.distribution_records(roots)


class UnifiedEntryTests(unittest.TestCase):
    def test_stage_dispatch_preserves_arguments_and_exit_status(self):
        for stage, arguments in [('p0', ['--out', 'unused']),
                                 ('p1', ['measure', '--cpu', '8']),
                                 ('p2', ['build', '--baseline', 'example'])]:
            with self.subTest(stage=stage), patch.dict(stages.STAGE_HANDLERS) as handlers:
                handler = Mock(return_value=7)
                handlers[stage] = handler
                self.assertEqual(stages.main([stage, *arguments]), 7)
                handler.assert_called_once_with(arguments)

    def test_unknown_stage_rejected_by_both_entrypoints(self):
        for entry in (stages.main, main):
            for stage in ('p5', 'p99', 'invalid'):
                with self.subTest(entry=entry.__name__, stage=stage), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as result:
                        entry([stage])
                    self.assertEqual(result.exception.code, 2)

    def test_stage_suites_preserve_original_coverage_without_mixing(self):
        for stage, count, class_names in [('p0', 5, {'P0Tests'}),
                                          ('p1', 81, {'P1Tests', 'P1AuxiliaryTests', 'EnvironmentTests', 'SpanTests', 'CanonicalPrepareTests', 'CostSplitTests', 'DiagnoseTests', 'DistributionTests'}), ('p2', 4, {'P2Tests'}), ('p3', 3, {'P3Tests'}), ('p4', 60, {'P4Tests', 'BB1Tests', 'BB1QuickTests', 'BB1CompareTests', 'BB1PairedTests'})]:
            suite = stage_suite(stage)
            self.assertEqual(suite.countTestCases(), count)
            for group in suite:
                self.assertTrue(all(type(test).__name__ in class_names for test in group))

    def test_test_entrypoint_propagates_test_failure(self):
        class FailingTest(unittest.TestCase):
            def runTest(self):
                self.fail('injected failure')
        with patch(__name__ + '.stage_suite', return_value=unittest.TestSuite([FailingTest()])), \
             redirect_stderr(io.StringIO()):
            self.assertEqual(main(['p0']), 1)

    def test_p1_preserves_selected_scope_and_result_exit_contract(self):
        for status, code in [('PASS', 0), ('INCONCLUSIVE', 0), ('FAIL', 1)]:
            with patch.object(stages, 'measure', return_value={'status': status}) as capture:
                self.assertEqual(stages.p1_main(['measure', '--directory', 'unused', '--run', 'probe',
                    '--phase', 'paired', '--groups', 'S', '--cells', 'minimal', '--cpu', '8',
                    '--require-controlled-frequency']), code)
                args = capture.call_args.args[0]
                self.assertEqual((args.groups, args.cells, args.phase), ('S', 'minimal', 'paired'))
                self.assertTrue(args.host_observations)

    def test_p2_dispatch_uses_builder_or_target_panel(self):
        with patch.object(stages, 'p2_build_main', return_value=0) as builder:
            self.assertEqual(stages.p2_main(['build', '--directory', 'unused']), 0)
            builder.assert_called_once_with(['--directory', 'unused'])
        for action in ('measure', 'report'):
            with patch.object(stages, 'p2_measure_main', return_value=1) as command:
                self.assertEqual(stages.p2_main([action, 'unused']), 1)
                command.assert_called_once_with([action, 'unused'])

    def test_p2_restores_p1_panel_after_replay_and_capture_errors(self):
        original = stages.FORMAL_CELLS
        def fail(*args):
            self.assertEqual(stages.FORMAL_CELLS, stages.P2_FORMAL_CELLS)
            raise RuntimeError('injected failure')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'p2-panel.json').write_text(json.dumps(stages.p2_panel_contract()))
            with patch.object(stages, 'report', side_effect=fail):
                with self.assertRaisesRegex(RuntimeError, 'injected failure'):
                    stages.p2_replay(root)
            self.assertEqual(stages.FORMAL_CELLS, original)
            with patch.object(stages, 'measure', side_effect=fail):
                with self.assertRaisesRegex(RuntimeError, 'injected failure'):
                    stages.p2_measure_main(['measure', '--directory', str(root), '--run', 'new', '--cpu', '8'])
            self.assertEqual(stages.FORMAL_CELLS, original)

    def test_aa_inventory_includes_unified_implementation(self):
        from diagnostics import mmu_aa_check
        path = Path(stages.__file__).resolve()
        self.assertEqual(mmu_aa_check.tool_hashes()[str(path)], stages.sha(path.read_bytes()))


class CanonicalPrepareTests(unittest.TestCase):
    @staticmethod
    def row(pages=65, samples=2, sample_ns=200):
        c = dict.fromkeys(stages.CANONICAL_PREPARE_COUNTERS, 0)
        p = 'host_canonical_prepare_factory_'
        c.update({p+'total_calls': 1, p+'total_pages': pages, p+'total_ns': 10000,
                  p+'assembly_calls': 1, p+'assembly_pages': pages, p+'assembly_ns': 5000,
                  p+'material_pages': pages, p+'material_acquire_samples': samples,
                  p+'material_acquire_ns': sample_ns, p+'material_insert_samples': samples,
                  p+'material_insert_ns': samples * 20})
        return {'overflowed': False, 'counters': c}

    @classmethod
    def sequence(cls):
        value = {'configuration': {'engine': {'memory_backend': 'host-mmu'}},
                 'transactions': [], 'mmu_profile': {'transactions': []}}
        for index in range(6):
            value['transactions'].append({'receipt': {'transaction_id': index},
                'service_start_ns': index * 200000, 'service_end_ns': index * 200000 + 100010})
            row = cls.row()
            row.update(transaction_id=index, event_capacity=100,
                       events=[{'id': 0, 'parent_id': None, 'phase': 'run_next',
                                'start_ns': 0, 'elapsed_ns': 100000}])
            row['counters'].update(dict.fromkeys(stages.PUBLICATION_COUNTERS, 0))
            value['mmu_profile']['transactions'].append(row)
        return value

    def test_complete_zero_legacy_missing_and_overflow_are_distinct(self):
        self.assertEqual(len(stages.CANONICAL_PREPARE_COUNTERS), 123)
        zero = {'overflowed': False, 'counters': dict.fromkeys(stages.CANONICAL_PREPARE_COUNTERS, 0)}
        self.assertEqual(stages.hotspots_canonical_prepare_observations([zero]), zero['counters'])
        self.assertIsNone(stages.hotspots_canonical_prepare_observations([]))
        self.assertIsNone(stages.hotspots_canonical_prepare_observations([{'overflowed': False, 'counters': {}}]))
        row = self.row()
        self.assertIsNone(stages.hotspots_canonical_prepare_observations([row, dict(row, overflowed=True)]))
        for key in stages.CANONICAL_PREPARE_COUNTERS:
            incomplete = deepcopy(row); del incomplete['counters'][key]
            with self.subTest(missing=key), self.assertRaisesRegex(ValueError, 'incomplete canonical'):
                stages.hotspots_canonical_prepare_observations([incomplete])
        with self.assertRaisesRegex(ValueError, 'incomplete canonical'):
            stages.hotspots_canonical_prepare_observations([row, {'overflowed': False, 'counters': {}}])

    def test_rejects_invalid_values_and_attempt_sample_relationships(self):
        invalid = [
            ('total_ns', -1), ('total_calls', True), ('assembly_pages', 65.0),
            ('total_failures', 2), ('run_validate_ns', 1), ('run_plan_pages', 1),
            ('material_pages', 66), ('material_acquire_samples', 66),
            ('material_acquire_failures', 3), ('material_insert_samples', 3),
            ('material_insert_failures', 3), ('update_acquire_ns', 1),
            ('retained_insert_ns', 1), ('material_acquire_failures', 1),
        ]
        for suffix, value in invalid:
            bad = self.row(); bad['counters']['host_canonical_prepare_factory_' + suffix] = value
            with self.subTest(counter=suffix, value=value), self.assertRaises(ValueError):
                stages.hotspots_canonical_prepare_observations([bad])
        bad = self.row(); bad['overflowed'] = True
        bad['counters']['host_canonical_prepare_factory_total_ns'] = -1
        with self.assertRaisesRegex(ValueError, 'invalid canonical'):
            stages.hotspots_canonical_prepare_observations([bad])

    def test_failed_acquisition_and_standalone_run_validation_keep_their_costs(self):
        row = self.row()
        p = 'host_canonical_prepare_factory_'
        row['counters'].update({p+'total_failures': 1, p+'assembly_failures': 1,
            p+'material_acquire_failures': 1, p+'material_insert_samples': 1,
            p+'material_insert_ns': 20})
        # Standalone write-segment validation may count as other. Without an enclosing total, there is no evidence
        # for Factory.
        q = 'host_canonical_prepare_other_run_validate_'
        row['counters'].update({q+'calls': 1, q+'failures': 1, q+'pages': 1, q+'ns': 35})
        result = stages.hotspots_canonical_prepare_observations([row])
        self.assertEqual(result[p+'material_acquire_ns'], 200)
        self.assertEqual(result[p+'total_failures'], 1)
        self.assertEqual(result[q+'ns'], 35)
        self.assertEqual(result['host_canonical_prepare_other_total_calls'], 0)

    def test_report_uses_weighted_sample_ratio_and_explains_inclusive_costs(self):
        rows = [self.row(1, 1, 100), self.row(129, 3, 900)]
        detail = stages.hotspots_canonical_prepare_observations(rows)
        results = {'H:d1': {'steady': {'canonical_prepare_mean': detail}}}
        text = '\n'.join(stages.hotspots_canonical_prepare_lines(results, ('steady',)))
        # Aggregate before dividing: samples/pages = 4/130 and ns/samples = 1000/4. Averaging per-transaction ratios
        # gives the wrong result.
        self.assertIn('| acquire | 65.00 | 2.00 | 0.00 | 3.08% | 250.00 |', text)
        self.assertIn('Do not multiply by 64', text)
        self.assertIn('Do not sum parents and children', text)
        self.assertIn('not malloc alone', text)
        self.assertIn('without copying 4 KiB', text)
        self.assertIn('other / Other calling context', text)
        self.assertIn('| 0.00 | 0.00 | 0.00 | N/A | N/A |', text)
        missing = '\n'.join(stages.hotspots_canonical_prepare_lines({'H:d1': {'steady': {}}}, ('steady',)))
        self.assertIn('| factory / VM creation | N/A | N/A', missing)
        self.assertIn('| loop / Inside execution loop | N/A | N/A', missing)

    def test_bulk_directory_without_insert_samples_keeps_assembly_cost(self):
        row = self.row()
        p = 'host_canonical_prepare_factory_'
        row['counters'].update({p+'material_insert_samples': 0, p+'material_insert_ns': 0})
        detail = stages.hotspots_canonical_prepare_observations([row])
        self.assertEqual(detail[p+'material_acquire_samples'], 2)
        self.assertEqual(detail[p+'assembly_ns'], 5000)
        text = '\n'.join(stages.hotspots_canonical_prepare_lines(
            {'H:d1': {'steady': {'canonical_prepare_mean': detail}}}, ('steady',)))
        self.assertIn('| insert | 65.00 | 0.00 | 0.00 | 0.00% | N/A |', text)
        self.assertIn('do not imply zero construction cost', text)
        self.assertIn('Vec allocation, sorting and full tree construction remain in assembly', text)
        self.assertIn('starts after selection and times the reference handoff only', text)
        self.assertIn('excluding cleanup outside that interval', text)

    def test_sequence_rejects_missing_whole_cohort_and_preserves_legacy_json(self):
        value = self.sequence()
        parsed = stages.hotspots_analyze_sequence(value)
        self.assertIsNotNone(parsed['steady']['canonical_prepare_mean'])
        self.assertEqual(parsed['steady']['planned_transactions'], 2)
        partial = deepcopy(value)
        partial['mmu_profile']['transactions'][1]['counters'] = dict.fromkeys(stages.PUBLICATION_COUNTERS, 0)
        with self.assertRaisesRegex(ValueError, 'across transactions'):
            stages.hotspots_analyze_sequence(partial)
        old = deepcopy(value)
        for row in old['mmu_profile']['transactions']:
            row['counters'] = dict.fromkeys(stages.PUBLICATION_COUNTERS, 0)
        self.assertNotIn('canonical_prepare_mean', stages.hotspots_analyze_sequence(old)['steady'])
        overflow = deepcopy(value); overflow['mmu_profile']['transactions'][-1]['overflowed'] = True
        self.assertIsNone(stages.hotspots_analyze_sequence(overflow)['steady']['canonical_prepare_mean'])

    def test_hotspots_entry_writes_validated_new_data_and_na_for_old_evidence(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); value = self.sequence()
                if legacy:
                    for row in value['mmu_profile']['transactions']:
                        row['counters'] = dict.fromkeys(stages.PUBLICATION_COUNTERS, 0)
                stages.write_json(root/'sequence.json', value)
                stages.write_json(root/'report.json', {'semantic_gate': 'PASS', 'diagnostics': {'H:d1': {
                    'sample': str(root), 'files': {'sequence.json': stages.sha((root/'sequence.json').read_bytes())}}}})
                with redirect_stdout(io.StringIO()):
                    stages.hotspots_main([str(root)])
                doc = stages.read(root/'hotspots.json')['cases']['H:d1']['steady']
                self.assertEqual('canonical_prepare_mean' in doc, not legacy)
                text = (root/'hotspots.md').read_text()
                self.assertIn('Host candidate lease directory construction', text)
                self.assertIn('N/A | N/A' if legacy else 'material / Move material reference', text)


class CostSplitTests(unittest.TestCase):
    @staticmethod
    def row(calls=1, samples=1, ns=100):
        c = dict.fromkeys([k for keys in stages.COST_SPLIT_GROUPS.values() for k in keys], 0)
        p = 'host_write_prepare_'
        c.update({p+'bindings':calls, p+'kernel_bindings':calls, p+'kernel_untracked_bindings':calls,
                  p+'untracked_results':calls, p+'unique_backend_pages':1,
                  p+'repeated_backend_pages':calls-1, p+'cross_directory_bindings':calls-1,
                  p+'binding_calls':calls, p+'binding_samples':samples, p+'binding_sample_ns':ns,
                  p+'pushed_entries':calls, p+'filled_binding_entries':calls,
                  p+'push_calls':calls, p+'push_samples':samples,
                  p+'directory_total_calls':1, p+'directory_total_samples':1,
                  p+'directory_total_sample_ns':2000})
        return {'overflowed':False, 'counters':c}

    def test_all_three_groups_distinguish_zero_legacy_incomplete_and_overflow(self):
        for group, keys in stages.COST_SPLIT_GROUPS.items():
            with self.subTest(group=group):
                row = self.row()
                self.assertIsNotNone(stages.hotspots_cost_split_observations([row],group))
                self.assertIsNone(stages.hotspots_cost_split_observations([],group))
                self.assertIsNone(stages.hotspots_cost_split_observations([{'counters':{},'overflowed':False}],group))
                self.assertIsNone(stages.hotspots_cost_split_observations([dict(row,overflowed=True)],group))
                zero={'counters':dict.fromkeys(keys,0),'overflowed':False}
                self.assertEqual(stages.hotspots_cost_split_observations([zero],group),zero['counters'])
                for key in keys:
                    bad=deepcopy(row);del bad['counters'][key]
                    with self.assertRaisesRegex(ValueError,'incomplete'):
                        stages.hotspots_cost_split_observations([bad],group)
                for value in (-1,True,1.5):
                    bad=deepcopy(row);bad['counters'][keys[0]]=value
                    with self.assertRaisesRegex(ValueError,'invalid'):
                        stages.hotspots_cost_split_observations([bad],group)

    def test_write_binding_domains_results_repeats_and_leaf_fill_reconcile(self):
        for key,value in [('bindings',2),('user_bindings',1),('untracked_results',0),
                          ('kernel_untracked_bindings',0),('cross_directory_bindings',2),
                          ('discarded_binding_entries',1),('pushed_entries',2),
                          ('binding_samples',2),('binding_samples',0),('binding_calls',2),
                          ('push_calls',0),('arc_clone_calls',1),('evidence_arc_clones',1),
                          ('directory_total_samples',0)]:
            bad=self.row();bad['counters']['host_write_prepare_'+key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                stages.hotspots_cost_split_observations([bad],'write_prepare')
        bad=self.row();bad['counters']['host_write_leaves_allocated']=1
        with self.assertRaisesRegex(ValueError,'initialization'):
            stages.hotspots_cost_split_observations([bad],'write_prepare')
        # Both domains sample their first attempt, even within one transaction.
        mixed=self.row(2,2);c=mixed['counters'];p='host_write_prepare_'
        c[p+'kernel_bindings']=c[p+'kernel_untracked_bindings']=1
        c[p+'user_bindings']=c[p+'user_untracked_bindings']=1
        self.assertIsNotNone(stages.hotspots_cost_split_observations([mixed],'write_prepare'))
        c[p+'binding_samples']=1
        with self.assertRaisesRegex(ValueError,'sample cadence'):
            stages.hotspots_cost_split_observations([mixed],'write_prepare')
        # A missing probe must not be accepted as zero elapsed time. The
        # ordinal is transaction-wide, not restarted for each publication.
        for calls,samples in [(1,0),(64,2),(65,1),(129,2)]:
            bad=self.row(calls,samples,0)
            with self.subTest(calls=calls,samples=samples),self.assertRaisesRegex(ValueError,'sample cadence'):
                stages.hotspots_cost_split_observations([bad],'write_prepare')
        for calls,samples in [(64,1),(65,2),(129,3)]:
            self.assertIsNotNone(stages.hotspots_cost_split_observations([self.row(calls,samples,0)],'write_prepare'))

    def test_failed_binding_retains_partial_preparation_without_fake_success(self):
        row=self.row();c=row['counters'];p='host_write_prepare_'
        c[p+'failures']=1;c[p+'untracked_results']=0;c[p+'filled_binding_entries']=0;c[p+'pushed_entries']=0
        c[p+'push_calls']=c[p+'push_samples']=0
        result=stages.hotspots_cost_split_observations([row],'write_prepare')
        self.assertEqual(result[p+'failures'],1)
        self.assertEqual(result[p+'binding_sample_ns'],100)

    def test_reclaim_rejects_time_without_calls_and_invalid_sampling(self):
        for key,value in [('host_reclaim_group_ns',1),('host_reclaim_sort_pages',1),
                          ('host_reclaim_lease_drop_sample_ns',1),('host_reclaim_lease_lookup_samples',1),
                          ('host_reclaim_unique_leases',1),('host_reclaim_lease_remove_calls',1),
                          ('host_reclaim_immutable_removed',1)]:
            bad=self.row();bad['counters'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                stages.hotspots_cost_split_observations([bad],'reclaim')

    def test_sample_ratios_weighted_and_sparse_time_never_extrapolated(self):
        rows=[self.row(1,1,100),self.row(129,3,900)]
        details={group+'_mean':stages.hotspots_cost_split_observations(rows,group)
                 for group in stages.COST_SPLIT_GROUPS}
        text='\n'.join(stages.hotspots_cost_split_lines({'H:d1':{'steady':details}},('steady',)))
        self.assertIn('| Whole single-page binding (includes components) | 65.00 | 2.00 | 3.08% | 250.00 | N/A (sparse samples) |',text)
        self.assertIn('| Whole directory preparation (includes components) | 1.00 | 1.00 | 100.00% | 2000.00 | 0.002000 |',text)
        for note in ['Do not multiply by 64','potential movement rather than copies','excluding bindings prepared before leaf reuse','neither retirement nor time','release_syscall']:
            self.assertIn(note,text)

    def test_sequence_rejects_missing_cohort_and_legacy_is_unchanged(self):
        value=CanonicalPrepareTests.sequence()
        for r in value['mmu_profile']['transactions']:r['counters'].update(self.row()['counters'])
        parsed=stages.hotspots_analyze_sequence(value)
        for group in stages.COST_SPLIT_GROUPS:self.assertIsNotNone(parsed['steady'][group+'_mean'])
        missing=deepcopy(value)
        missing['mmu_profile']['transactions'][1]['counters'].pop('host_bb_jal_prepared_control_bodies')
        with self.assertRaisesRegex(ValueError,'across transactions'):stages.hotspots_analyze_sequence(missing)
        old=stages.hotspots_analyze_sequence(CanonicalPrepareTests.sequence())
        for group in stages.COST_SPLIT_GROUPS:self.assertNotIn(group+'_mean',old['steady'])
        value['mmu_profile']['transactions'][-1]['overflowed']=True
        invalid=stages.hotspots_analyze_sequence(value)
        for group in stages.COST_SPLIT_GROUPS:self.assertIsNone(invalid['steady'][group+'_mean'])


class BB1Tests(unittest.TestCase):
    def test_bb1_detail_coverage_categories_and_legacy_missing(self):
        keys = (*stages.BB1_DETAIL_COUNTERS, 'host_bb_body_samples', 'host_bb_body_sample_ns', 'host_bb_blocks')
        row = {'overflowed':False, 'counters':dict.fromkeys(keys, 0)}
        c = row['counters']
        c.update(host_bb_blocks=3, host_bb_sample_targets=3, host_bb_instruction_samples=2,
                 host_bb_sample_misses=1, host_bb_body_samples=2, host_bb_body_sample_ns=40,
                 host_bb_load_body_samples=1, host_bb_load_body_sample_ns=30,
                 host_bb_store_body_samples=1, host_bb_store_body_sample_ns=10)
        self.assertEqual(stages.hotspots_bb1_details([row]), c)
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed':False,'counters':{}}]):
            self.assertIsNone(stages.hotspots_bb1_details(invalid))
        for key,value in [('host_bb_sample_misses',0), ('host_bb_load_body_sample_ns',31),
                          ('host_bb_scope_open_sample_ns',1), ('host_bb_instruction_samples',True)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_bb1_details([bad])

    def test_kernel_access_keeps_success_failure_and_missing_separate(self):
        row = {'overflowed':False, 'counters':dict.fromkeys(stages.KERNEL_ACCESS_COUNTERS, 0)}
        c = row['counters']
        c.update(host_kernel_load_attempts=1025, host_kernel_load_sample_targets=3,
                 host_kernel_load_success_samples=1, host_kernel_load_failed_samples=1,
                 host_kernel_load_missed_samples=1, host_kernel_load_envelope_sample_ns=100,
                 host_kernel_load_access_sample_ns=40)
        self.assertEqual(stages.hotspots_kernel_access([row]), c)
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed':False,'counters':{}}]):
            self.assertIsNone(stages.hotspots_kernel_access(invalid))
        for key,value in [('host_kernel_load_success_samples',0), ('host_kernel_load_attempts',2),
                          ('host_kernel_load_access_sample_ns',101), ('host_kernel_load_write_target_sample_ns',1),
                          ('host_kernel_store_access_sample_ns',1), ('host_kernel_load_failed_samples',True)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_kernel_access([bad])

    def test_new_tables_explain_denominators_and_render_missing_as_na(self):
        cohorts = {k:{'bb1_detail_mean':None, 'kernel_access_mean':None} for k in ('cold','second','steady')}
        results = {'H:d1':cohorts}
        detail = '\n'.join(stages.hotspots_bb1_detail_lines(results))
        kernel = '\n'.join(stages.hotspots_kernel_access_lines(results))
        self.assertIn('load_body / LOAD body', detail)
        self.assertIn('host_bb_sample_misses / Sample positions missed in short blocks', detail)
        self.assertIn('| N/A | N/A |', detail)
        self.assertIn('ns/successful sample', kernel)
        self.assertIn('Only successful scoped accesses contribute time', kernel)
        self.assertIn('write_target / Write-directory target lookup', kernel)
        self.assertNotIn('| LOAD | write_target', kernel)

    def test_cross_backend_guest_uses_actual_driver_without_mutating_provenance(self):
        from execution_protocol import build_backend
        for group, backend, producer in [('S','software-mmu','host-mmu'), ('H','host-mmu','software-mmu')]:
            original = {'memory_backend':producer, 'host_build':{'features':[producer + '-only']},
                        'kernel_sha256':'kernel', 'driver_sha256':'producer-driver'}
            guests = {'bundles':{'t6':{'record':deepcopy(original)}}, 'fib':{'bpa':'fib.bpa'}}
            features = [backend, backend + '-only']
            driver = {'diagnostic':False, 'driver_sha256':'actual-driver', 'features':{
                'riscv32_vm':features, 'txplane_chain':features + ['riscv32-vm'], 'txplane_abi':['stable-v1']}}
            record = stages.request_build_record(guests, {'batch':'t6'}, driver, group)
            self.assertEqual(build_backend(record), backend)
            self.assertEqual(record['driver_sha256'], 'actual-driver')
            self.assertEqual(record['kernel_sha256'], 'kernel')
            self.assertEqual(guests['bundles']['t6']['record'], original)
            with self.assertRaises(ValueError):
                stages.request_build_record(guests, {'batch':'t6'}, driver, 'H' if group == 'S' else 'S')
            bad = deepcopy(driver); bad['features']['txplane_chain'].append(producer + '-only')
            with self.assertRaises(ValueError):
                stages.request_build_record(guests, {'batch':'t6'}, bad, group)

    def test_candidate_pages_reject_missing_overflow_and_impossible_work(self):
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.CANDIDATE_PAGE_LABELS, 3)}
        self.assertEqual(stages.hotspots_candidate_page_observations([row]), row['counters'])
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_candidate_page_observations(invalid))
        for key in stages.CANDIDATE_PAGE_LABELS:
            missing = deepcopy(row); del missing['counters'][key]
            self.assertIsNone(stages.hotspots_candidate_page_observations([missing]))
        for key, value in [('host_candidate_kernel_resolutions', 0), ('host_candidate_user_resolutions', 0),
                           ('host_candidate_page_reuse_hits', 0), ('host_candidate_page_reuse_pages', -1),
                           ('host_candidate_user_resolved_pages', True)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_candidate_page_observations([bad])
        empty = {'overflowed': False, 'counters': dict.fromkeys(stages.CANDIDATE_PAGE_LABELS, 0)}
        # Empty projections and failed resolutions need not return any pages.
        empty['counters']['host_candidate_kernel_resolutions'] = 1
        empty['counters']['host_candidate_page_reuse_hits'] = 2
        self.assertEqual(stages.hotspots_candidate_page_observations([empty])['host_candidate_page_reuse_pages'], 0)

    def test_fib_is_opt_in_without_changing_default_panel(self):
        with patch.object(stages, 'bb1_measure', return_value=0) as measure:
            stages.p4_main(['bb1', 'measure', '--directory', 'unused'])
            self.assertEqual(measure.call_args.args[0].cases, ','.join(stages.BB1_DEFAULT_CASES))
        from types import SimpleNamespace
        quick = Mock(); quick.cases.return_value = [{'id':'minimal'}, {'id':'fib-10'}]
        self.assertEqual(stages.bb1_cases(SimpleNamespace(cases='fib-10'), quick), [{'id':'fib-10'}])

    def test_delta_plan_evidence_rejects_incomplete_and_impossible_work(self):
        row = {'overflowed': False, 'counters': dict.fromkeys(stages.DELTA_PLAN_LABELS, 3)}
        self.assertEqual(stages.hotspots_delta_plan_observations([row]), row['counters'])
        for invalid in ([], [dict(row, overflowed=True)], [{'overflowed': False, 'counters': {}}]):
            self.assertIsNone(stages.hotspots_delta_plan_observations(invalid))
        for key in stages.DELTA_PLAN_LABELS:
            missing = deepcopy(row); del missing['counters'][key]
            self.assertIsNone(stages.hotspots_delta_plan_observations([missing]))
        for key, value in [('host_delta_plan_offset_set_builds', 4), ('host_delta_plan_ns', -1),
                           ('host_delta_plan_lookup_comparisons', True), ('host_delta_plan_calls', 0)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_delta_plan_observations([bad])
        zero = {'overflowed': False, 'counters': dict.fromkeys(stages.DELTA_PLAN_LABELS, 0)}
        zero['counters']['unrelated'] = 100
        self.assertEqual(stages.hotspots_delta_plan_observations([zero])['host_delta_plan_calls'], 0)

    def test_scoped_shape_evidence_rejects_missing_overflow_and_invalid_counts(self):
        row = {'overflowed': False, 'counters': {'host_scoped_shape_checks': 7, 'host_scoped_shape_faults': 1}}
        self.assertEqual(stages.hotspots_scoped_shape_observations([row]), row['counters'])
        self.assertIsNone(stages.hotspots_scoped_shape_observations([]))
        for invalid in [{'overflowed': True, 'counters': row['counters']},
                        {'overflowed': False, 'counters': {}}]:
            self.assertIsNone(stages.hotspots_scoped_shape_observations([row, invalid]))
        for key, value in [('host_scoped_shape_faults', 8), ('host_scoped_shape_checks', -1),
                           ('host_scoped_shape_faults', True)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_scoped_shape_observations([bad])

    def test_samples_reject_missing_overflow_and_impossible_counts(self):
        row = {'overflowed': False, 'counters': {k: 0 for k in
               (*stages.BB1_SAMPLE_COUNTERS, *stages.BB1_WORK_LABELS)}}
        self.assertEqual(stages.hotspots_bb1_samples([row]), row['counters'])
        self.assertIsNone(stages.hotspots_bb1_samples([{**row, 'overflowed': True}]))
        self.assertIsNone(stages.hotspots_bb1_samples([{'overflowed': False, 'counters': {}}]))
        for key, value in [('host_bb_lookup_empty', 1), ('host_bb_charge_sample_ns', 1),
                           ('host_bb_lookup_calls', -1), ('host_bb_guard_samples', True)]:
            bad = deepcopy(row); bad['counters'][key] = value
            with self.assertRaises(ValueError): stages.hotspots_bb1_samples([bad])

    def test_dispatch_defaults_to_hs_and_d1_d2_hardware_profile(self):
        with patch.object(stages, 'bb1_build', return_value=0) as build:
            self.assertEqual(stages.p4_main(['bb1', 'build', '--directory', 'unused']), 0)
            self.assertEqual(build.call_args.args[0].kinds, 'H,S,diagnostic')
        with patch.object(stages, 'bb1_profile', return_value=0) as profile_call:
            stages.p4_main(['bb1', 'profile', '--directory', 'unused'])
            args = profile_call.call_args.args[0]
            self.assertEqual(args.cases, 'd1-separate-c8-b4,d2-full-c8-b4')
            self.assertEqual(args.invocations, 128)

    def test_incomplete_panel_cannot_produce_a_report(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); folder = root / 'compare'; folder.mkdir()
            stages.write_json(folder / 'parameters.json', {'groups':['H','S'], 'pairs':1, 'cases':['minimal']})
            stages.write_json(folder / 'timings.json', [])
            with self.assertRaisesRegex(ValueError, 'incomplete/duplicate'):
                stages.bb1_report(SimpleNamespace(directory=root, run='compare'))
            self.assertFalse((folder / 'summary.md').exists())

    def test_raw_capture_tampering_is_rejected_before_semantic_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / 'sequence.json').write_text('{}')
            item = {'sample': str(folder), 'files': stages.files_hashes(folder)}
            stages.write_json(folder / 'capture.json', item)
            (folder / 'sequence.json').write_text('{"changed":true}')
            with self.assertRaisesRegex(ValueError, 'raw evidence changed'):
                stages.bb1_verify_capture(item, {'diagnostic':False}, {}, None, {}, 10, 0)

    def test_failed_diagnostic_panel_never_leaves_a_pass(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); folder = root / 'before'; folder.mkdir()
            stages.write_json(folder / 'builds.json', {'diagnostic': {}})
            stages.write_json(root / 'guests.json', {})
            quick = Mock(); quick.cases.return_value = [{'id':'minimal'}, {'id':'compute-10000'}]
            args = SimpleNamespace(directory=root, arm='before', cases='minimal,compute-10000', cpu=10, timeout=1)
            with patch.object(stages, 'exclusive', return_value=nullcontext()), \
                 patch.object(stages, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(stages, 'assert_inputs'), \
                 patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'capture', side_effect=[{'profile':{'overflowed':False}}, ValueError('failed second case')]):
                with self.assertRaisesRegex(ValueError, 'failed second case'):
                    stages.bb1_diagnose(args)
            self.assertEqual(stages.read(folder / 'report.json')['semantic_gate'], 'INCOMPLETE')


class BB1QuickTests(unittest.TestCase):
    def rows(self):
        rows = []
        for group, case, pair, arm in stages.bb1_quick_schedule():
            rows.append({'group': group, 'case': case, 'pair': pair, 'arm': arm, 'status': 'PASS',
                'process_instance_id': f'{group}:{case}:{pair}:{arm}', 'semantic_sha256': case,
                'input_sha256': group + case, 'cohorts': {'steady': {
                    'tps': (100, 200, 300)[pair] * (1.1 if arm == 'after' else 1),
                    'service_ns': [1_000_000] * 5}}})
        return rows

    def fixture(self, root, run='quick-fib-d1-01'):
        """Provide temporary executables, Cargo records and source manifests. Protocol evidence is tested separately."""
        sources = {'vm/riscv32_vm/src/core/base_vm.rs': 'rust', 'scripts/diagnostics/host_mmu_p.py': 'old-tool'}
        builds = {}
        for arm in ('before', 'after'):
            builds[arm] = {}
            for group in ('H', 'S'):
                folder = root / arm / 'builds' / group; folder.mkdir(parents=True)
                (folder / 'driver').write_bytes((group + (arm if group == 'H' else '')).encode())
                base = ['host-mmu', 'host-mmu-only'] if group == 'H' else ['software-mmu', 'software-mmu-only']
                features = {'riscv32_vm': base, 'txplane_chain': sorted([*base, 'riscv32-vm']), 'txplane_abi': []}
                cargo = [{'reason': 'compiler-artifact', 'target': {'name': name,
                    'kind': ['bin'] if name == 'txplane-contract-runner' else ['lib']},
                    'features': value, 'profile': {'opt_level': '3', 'test': False, 'debug_assertions': False}}
                    for name, value in [*features.items(), ('txplane-contract-runner', features['txplane_chain'])]]
                (folder / 'cargo.jsonl').write_text('\n'.join(json.dumps(item) for item in cargo))
                d = {'path': str(folder / 'driver'), 'driver_sha256': stages.sha((folder / 'driver').read_bytes()),
                    'cargo_messages_sha256': stages.sha((folder / 'cargo.jsonl').read_bytes()),
                    'features': features, 'profile': 'release', 'diagnostic': False,
                    'build_environment': {'CARGO_PROFILE_RELEASE_LTO': 'true', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1'},
                    'source_sha256': stages.sha(stages.encoded(sources))}
                stages.write_json(folder / 'build.json', d); builds[arm][group] = d
            stages.write_json(root / arm / 'builds.json', builds[arm])
            stages.write_json(root / arm / 'sources.json', sources)
        (root / 'fib.bpa').write_bytes(b'fib')
        guests = {'bundles': {name: {'path': str(root), 'frozen_guest_files': {}}
                             for name in ('normal', 't6')},
                  'fib': {'bpa': str(root / 'fib.bpa'), 'bpa_sha256': stages.sha(b'fib')}}
        stages.write_json(root / 'guests.json', guests)
        with patch.object(stages, 'source_files', return_value=sources):
            freshness = stages.bb1_quick_source_freshness(root, builds)
        config = {'schema': stages.BB1_QUICK_SCHEMA, 'groups': ['H', 'S'], 'cases': list(stages.BB1_QUICK_CASES),
            'pairs': 3, 'builds': builds, 'guests': guests, 'cpu': 10, 'created_at': '2026-10-16T12:00:00+08:00',
            'tool_sha256': 'tool', 'source_freshness': freshness}
        return config, sources

    def test_quick_missing_directory_exits_with_setup_help_before_any_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'not-prepared'; stderr = io.StringIO()
            with patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'exclusive', side_effect=AssertionError('no lease before inputs')), \
                 patch.object(stages, 'build_driver', side_effect=AssertionError('no implicit baseline build')), \
                 patch.object(stages, 'capture', side_effect=AssertionError('no measurement')), redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as error:
                    stages.p4_main(['bb1', 'quick', '--directory', str(root), '--cpu', '10'])
            self.assertEqual(error.exception.code, 2)
            for name in ('before/builds.json', 'after/builds.json', 'guests.json'):
                self.assertIn(str(root / name), stderr.getvalue())
            self.assertIn('quick requires --directory', stderr.getvalue())
            self.assertIn('previously frozen before executable', stderr.getvalue())
            self.assertNotIn('Traceback', stderr.getvalue())
            self.assertFalse(root.exists())

    def test_quick_partial_build_is_not_silently_used_as_complete_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); config, _ = self.fixture(root)
            stages.write_json(root / 'before/builds.json', {'H': config['builds']['before']['H']})
            original = (root / 'before/builds.json').read_bytes()
            with self.assertRaisesRegex(stages.BB1QuickSetupError, 'before/builds.json: missing S build'):
                stages.bb1_quick_inputs(root)
            self.assertEqual((root / 'before/builds.json').read_bytes(), original)
            self.assertFalse((root / 'quick-fib-d1-01').exists())

    def test_quick_dispatch_is_fixed_without_changing_legacy_defaults(self):
        with patch.object(stages, 'bb1_quick', return_value=0) as run:
            stages.p4_main(['bb1', 'quick', '--directory', 'unused'])
            args = run.call_args.args[0]
            self.assertEqual((args.cases, args.pairs, args.run), ('fib-10,d1-separate-c8-b4', 3, 'quick-fib-d1-01'))
        with patch.object(stages, 'bb1_measure', return_value=0) as run:
            stages.p4_main(['bb1', 'measure', '--directory', 'unused'])
            self.assertEqual((run.call_args.args[0].pairs, run.call_args.args[0].run), (7, 'compare-01'))
        for extra in (['--cases', 'fib-10'], ['--cases', 'd2-full-c8-b4'], ['--pairs', '7']):
            with self.assertRaisesRegex(ValueError, 'only supports'):
                stages.p4_main(['bb1', 'quick', '--directory', 'unused', *extra])

    def test_tps_uses_process_window_values_not_inverse_service_mean(self):
        rows = self.rows()
        result = stages.bb1_quick_comparison(rows, 'H', 'fib-10')
        self.assertEqual(result['mean_tps']['before'], 200)
        self.assertAlmostEqual(result['mean_tps']['after'], 220)
        self.assertEqual(result['mean_service_ms'], {'before': 1.0, 'after': 1.0})
        self.assertNotEqual(result['mean_tps']['before'], 1000 / result['mean_service_ms']['before'])
        self.assertEqual(result['faster_pairs'], 3)
        # Raw window TPS includes gaps between calls. With the same 1 ms service time, longer gaps still reduce TPS.
        raw = {'transactions': [{'role': 'deploy' if i == 0 else 'measure', 'receipt': {'status': 'Committed'},
            'service_start_ns': i * 2_000_000, 'service_end_ns': i * 2_000_000 + 1_000_000} for i in range(9)]}
        self.assertAlmostEqual(stages.cohorts(raw)['steady']['tps'], 5e9 / 9_000_000)

    def test_both_host_cases_need_mean_gain_and_majority_pairs(self):
        comparisons = {g + ':' + c: stages.bb1_quick_comparison(self.rows(), g, c)
                       for g in ('H', 'S') for c in stages.BB1_QUICK_CASES}
        builds = {arm: {'S': {'driver_sha256': 'same'}} for arm in ('before', 'after')}
        self.assertEqual(stages.bb1_quick_decision(comparisons, builds)['decision'], 'CANDIDATE_GAIN')
        comparisons['H:d1-separate-c8-b4']['faster_pairs'] = 1
        self.assertEqual(stages.bb1_quick_decision(comparisons, builds)['decision'], 'STOP_MIXED_HOST_RESULT')
        comparisons['H:fib-10']['tps_change_percent'] = 0
        self.assertEqual(stages.bb1_quick_decision(comparisons, builds)['decision'], 'STOP_NO_HOST_GAIN')

    def test_software_identity_and_different_binary_regression_are_distinct(self):
        comparisons = {g + ':' + c: stages.bb1_quick_comparison(self.rows(), g, c)
                       for g in ('H', 'S') for c in stages.BB1_QUICK_CASES}
        builds = {arm: {'S': {'driver_sha256': 'same'}} for arm in ('before', 'after')}
        comparisons['S:fib-10']['tps_change_percent'] = -2
        self.assertEqual(set(stages.bb1_quick_decision(comparisons, builds)['software_protection'].values()), {'CODE_IDENTICAL'})
        builds['after']['S']['driver_sha256'] = 'different'
        self.assertEqual(stages.bb1_quick_decision(comparisons, builds)['decision'], 'STOP_SOFTWARE_REGRESSION')
        comparisons['S:fib-10']['tps_change_percent'] = 0
        self.assertEqual(stages.bb1_quick_decision(comparisons, builds)['decision'], 'CANDIDATE_GAIN_CODE_AUDIT_REQUIRED')

    def test_frozen_build_checks_actual_binary_cargo_and_release_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            config, _ = self.fixture(Path(directory))
            stages.bb1_quick_verify_builds(config['guests'], config['builds'])
            path = Path(config['builds']['after']['H']['path']); original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'driver changed'):
                stages.bb1_quick_verify_builds(config['guests'], config['builds'])
            path.write_bytes(original)
            cargo = path.parent / 'cargo.jsonl'; cargo.write_text(cargo.read_text() + '\n')
            with self.assertRaisesRegex(ValueError, 'Cargo evidence changed'):
                stages.bb1_quick_verify_builds(config['guests'], config['builds'])
            config['builds']['after']['H']['diagnostic'] = True
            with self.assertRaisesRegex(ValueError, 'uninstrumented release'):
                stages.bb1_quick_verify_builds(config['guests'], config['builds'])

    def test_freshness_only_exempts_two_tools_and_rejects_stale_product(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); config, sources = self.fixture(root)
            current = {**sources, 'scripts/diagnostics/host_mmu_p.py': 'new-tool', 'scripts/tests/test_host_mmu_p.py': 'new-test'}
            with patch.object(stages, 'source_files', return_value=current):
                result = stages.bb1_quick_source_freshness(root, config['builds'])
            self.assertEqual(set(result['tool_only_differences']['H']), stages.BB1_QUICK_TOOL_FILES)
            for name in ('vm/riscv32_vm/src/core/base_vm.rs', 'scripts/quick-perf.py'):
                with patch.object(stages, 'source_files', return_value={**current, name: 'changed'}):
                    with self.assertRaisesRegex(ValueError, 'after is stale'):
                        stages.bb1_quick_source_freshness(root, config['builds'])

    def test_offline_source_evidence_ignores_current_worktree_but_rejects_changed_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); config, _ = self.fixture(root)
            with patch.object(stages, 'source_files', side_effect=AssertionError('offline must not inspect current source')):
                stages.bb1_quick_verify_sources(config['source_freshness'], config['builds'])
            stages.write_json(root / 'after/sources.json', {'changed': 'source'})
            with self.assertRaisesRegex(ValueError, 'source manifest changed'):
                stages.bb1_quick_verify_sources(config['source_freshness'], config['builds'])

    def test_incomplete_and_reordered_panels_cannot_report_pass(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); folder = root / 'quick'; folder.mkdir()
            config = {'schema': stages.BB1_QUICK_SCHEMA, 'groups': ['H', 'S'], 'cases': list(stages.BB1_QUICK_CASES), 'pairs': 3}
            stages.write_json(folder / 'parameters.json', config)
            rows = self.rows()
            for bad in (rows[:-1], [rows[1], rows[0], *rows[2:]], [*rows[:-1], rows[0]]):
                stages.write_json(folder / 'timings.json', bad)
                with self.assertRaisesRegex(ValueError, 'incomplete/duplicate/out-of-order'):
                    stages.bb1_report(SimpleNamespace(directory=root, run='quick'))
            self.assertFalse((folder / 'comparison.json').exists())

    def test_quick_raw_replay_rejects_process_reuse_and_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); rows = self.rows()
            rows[-1]['process_instance_id'] = rows[0]['process_instance_id']
            with self.assertRaisesRegex(ValueError, 'process reused'):
                stages.bb1_quick_verify_rows(root, {}, rows, Mock())
            rows = self.rows()
            for row in rows:
                row['sample'] = str(root / 'raw' / row['group'] / row['case'] / str(row['pair']) / row['arm'])
            sample = Path(rows[0]['sample']); sample.mkdir(parents=True)
            (sample / 'sequence.json').write_text('{}')
            rows[0]['files'] = stages.files_hashes(sample)
            stages.write_json(sample / 'capture.json', {k:v for k,v in rows[0].items() if k not in ('case', 'pair', 'arm')})
            (sample / 'sequence.json').write_text('{"tampered":true}')
            quick = Mock(); quick.cases.return_value = [{'id': 'fib-10'}, {'id': 'd1-separate-c8-b4'}]
            config = {'builds': {'before': {'H': {'diagnostic': False}}}, 'guests': {}, 'cpu': 10}
            with self.assertRaisesRegex(ValueError, 'raw evidence changed'):
                stages.bb1_quick_verify_rows(root, config, rows, quick)

    def test_quick_notifies_each_host_case_before_software_and_never_builds(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); config, sources = self.fixture(root); events = []; samples = iter(self.rows())
            quick = Mock(); quick.cases.return_value = [{'id': 'fib-10'}, {'id': 'd1-separate-c8-b4'}]
            def capture(*args):
                row = next(samples); events.append(('capture', row['group'], row['case']))
                return {k:v for k,v in row.items() if k not in ('case', 'pair', 'arm')}
            def output(*args, **kwargs):
                if 'Screen:' in str(args[0]):
                    self.assertTrue(kwargs.get('flush')); self.assertIn('S=PENDING', args[0]); events.append(('notice', args[0]))
            args = SimpleNamespace(directory=root, run='quick', cpu=10, timeout=1, pairs=3, cases=','.join(stages.BB1_QUICK_CASES))
            with patch.object(stages, 'exclusive', return_value=nullcontext()), patch.object(stages, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(stages.os, 'sched_getaffinity', return_value={10}), patch.object(stages, 'source_files', return_value=sources), \
                 patch.object(stages, 'build_survey_module', return_value=quick), patch.object(stages, 'capture', side_effect=capture), \
                 patch.object(stages, 'bb1_quick_verify_rows') as replay, patch.object(stages, 'bb1_quick_report', return_value=0), \
                 patch.object(stages, 'build_driver', side_effect=AssertionError('no build')), \
                 patch.object(stages, 'bb1_diagnose', side_effect=AssertionError('no diagnose')), patch('builtins.print', side_effect=output):
                self.assertEqual(stages.bb1_quick(args), 0)
            self.assertEqual(len([e for e in events if e[0] == 'capture']), 24)
            self.assertEqual([i for i,e in enumerate(events) if e[0] == 'notice'], [6, 13])
            self.assertEqual(events[14], ('capture', 'S', 'fib-10'))
            self.assertEqual(replay.call_count, 2)

    def test_quick_failure_preserves_incomplete_evidence_without_summary(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); _, sources = self.fixture(root)
            quick = Mock(); quick.cases.return_value = [{'id': 'fib-10'}, {'id': 'd1-separate-c8-b4'}]
            args = SimpleNamespace(directory=root, run='quick', cpu=10, timeout=1, pairs=3, cases=','.join(stages.BB1_QUICK_CASES))
            with patch.object(stages, 'exclusive', return_value=nullcontext()), patch.object(stages, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(stages.os, 'sched_getaffinity', return_value={10}), patch.object(stages, 'source_files', return_value=sources), \
                 patch.object(stages, 'build_survey_module', return_value=quick), patch.object(stages, 'capture', side_effect=ValueError('failed')), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'failed'): stages.bb1_quick(args)
            self.assertEqual(stages.read(root / 'quick/timings.json'), [])
            self.assertFalse((root / 'quick/summary.md').exists())

    def test_quick_tool_change_during_capture_cannot_report_pass(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); _, sources = self.fixture(root); samples = iter(self.rows())
            tool = root / 'tool.py'; tool.write_text('old tool')
            quick = Mock(); quick.cases.return_value = [{'id': 'fib-10'}, {'id': 'd1-separate-c8-b4'}]
            def capture(*args):
                row = next(samples)
                if (row['group'], row['case'], row['pair'], row['arm']) == stages.bb1_quick_schedule()[-1]:
                    tool.write_text('changed tool')
                return {k:v for k,v in row.items() if k not in ('case', 'pair', 'arm')}
            args = SimpleNamespace(directory=root, run='quick', cpu=10, timeout=1, pairs=3, cases=','.join(stages.BB1_QUICK_CASES))
            with patch.object(stages, '__file__', str(tool)), patch.object(stages, 'exclusive', return_value=nullcontext()), \
                 patch.object(stages, 'compiler_idle', return_value=nullcontext()), patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'source_files', return_value=sources), patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'capture', side_effect=capture), patch.object(stages, 'bb1_quick_verify_rows'), \
                 patch.object(stages, 'bb1_quick_report') as report, redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'tool changed during capture'):
                    stages.bb1_quick(args)
            report.assert_not_called()
            self.assertFalse((root / 'quick/comparison.json').exists())

    def test_offline_report_recomputes_without_running_contracts_or_claiming_functional_pass(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); config, _ = self.fixture(root); folder = root / 'quick'; folder.mkdir()
            rows = self.rows()
            for row in rows:
                sample = folder / 'raw' / row['group'] / row['case'] / str(row['pair']) / row['arm']
                sample.mkdir(parents=True); stages.write_json(sample / 'sequence.json', {'transactions': [{}] * 9})
                row['sample'] = str(sample)
            stages.write_json(folder / 'parameters.json', config); stages.write_json(folder / 'timings.json', rows)
            quick = Mock(); quick.cases.return_value = [{'id': 'fib-10'}, {'id': 'd1-separate-c8-b4'}]
            args = SimpleNamespace(directory=root, run='quick')
            with patch.object(stages, 'build_survey_module', return_value=quick), patch.object(stages, 'bb1_verify_capture') as replay, \
                 patch.object(stages.subprocess, 'run', side_effect=AssertionError('offline must not execute')), \
                 patch.object(stages, 'source_files', side_effect=AssertionError('offline must not inspect current source')), \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(stages.bb1_report(args), 0)
                first = stages.read(folder / 'comparison.json')
                self.assertEqual(stages.bb1_report(args), 0)
            self.assertEqual(replay.call_count, 48)
            self.assertEqual(first, stages.read(folder / 'comparison.json'))
            self.assertEqual(first['semantic_gate'], 'PASS')
            self.assertEqual(first['diagnostic_gate'], 'NOT_RUN')
            self.assertEqual(first['full_functional_gate'], 'NOT_RUN')
            self.assertEqual(first['decision'], 'CANDIDATE_GAIN')
            self.assertIn('200.000 | 220.000', (folder / 'summary.md').read_text())


class BB1CompareTests(unittest.TestCase):
    """Check committed and working-tree artifacts, measurement order, reuse boundaries and interpretation."""

    def request(self, arm='before', group='S', case='fib-10'):
        return {'kernel': f'/{arm}/{group}/kernel.elf', 'kernel_sha256': 'kernel-content',
                'bpa': f'/{arm}/{group}/{case}.bpa', 'bpa_sha256': case + '-content',
                'sequence_id': arm, 'repetition': 0, 'cell_id': case,
                'execution': {'logical_sequence_id': arm, 'attempt_id': 1,
                              'configuration': {'memory_backend': group, 'resource_limit': 5000000}}}

    def fixture(self, root):
        old, files = BB1QuickTests().fixture(root / 'legacy')
        sources = {arm: {'path': str(root / arm / 'source'), 'source_files': files,
                        'source_sha256': stages.sha(stages.encoded(files)), 'source_layout': {}, 'commit': 'test-head'}
                   for arm in ('before', 'after')}
        plan = {'schema': stages.BB1_COMPARE_SCHEMA, 'commit': 'test-head', 'sources': sources}
        bundles = {}
        for group in ('S', 'H'):
            for arm in ('before', 'after'):
                folder = root / arm / 'artifacts' / group; product = folder / 'build'
                product.mkdir(parents=True)
                old_driver = old['builds'][arm][group]
                for name in ('driver', 'cargo.jsonl'):
                    (product / name).write_bytes((Path(old_driver['path']).parent / name).read_bytes())
                driver = {**old_driver, 'path': str(product / 'driver')}
                stages.write_json(product / 'build.json', driver)
                guests = {'bundles': {}, 'fib': {}}
                for batch in ('normal', 't6'):
                    guest = folder / 'guests' / batch; (guest / 'handoff').mkdir(parents=True)
                    (guest / 'handoff/kernel.elf').write_bytes(b'kernel-content')
                    guests['bundles'][batch] = {'path': str(guest),
                        'frozen_guest_files': {'handoff/kernel.elf': stages.sha(b'kernel-content')}}
                (folder / 'guests/fib.bpa').write_bytes(b'fib-content')
                guests['fib'] = {'bpa': str(folder / 'guests/fib.bpa'), 'bpa_sha256': stages.sha(b'fib-content')}
                record = {'group': group, 'source_sha256': sources[arm]['source_sha256'],
                          'driver': driver, 'guests': guests, 'files': stages.files_hashes(folder)}
                stages.write_json(folder / 'bundle.json', record)
                bundles[group + ':' + arm] = str(folder)
        stages.write_json(root / 'comparison-plan.json', plan)
        return plan, bundles

    def rows(self, root, repetitions=3):
        rows = []
        for group, arm, case, repetition in stages.bb1_compare_schedule(repetitions):
            sample = root / 'raw' / group / arm / case / str(repetition)
            sample.mkdir(parents=True)
            stages.write_json(sample / 'request.json', self.request(arm, group, case))
            sequence = {'transactions': [{'receipt': {'native_instructions': 100, 'gas_consumed': 200}}] * 9}
            stages.write_json(sample / 'sequence.json', sequence)
            captured = {'group': group, 'sample': str(sample), 'status': 'PASS',
                'process_instance_id': f'{group}:{arm}:{case}:{repetition}', 'semantic_sha256': case,
                'input_sha256': stages.input_hash(self.request(arm, group, case)),
                'cohorts': {'steady': {'tps': (100, 200, 300)[repetition] * (1.1 if arm == 'after' else 1),
                                       'service_ns': [1_000_000] * 5}}, 'files': stages.files_hashes(sample)}
            stages.write_json(sample / 'capture.json', captured)
            rows.append({**captured, 'arm': arm, 'case': case, 'repetition': repetition,
                'content_sha256': stages.bb1_compare_content_hash(self.request(arm, group, case)),
                'accounting_sha256': stages.sha(stages.encoded([[100, 200]] * 8))})
        return rows

    def report_fixture(self, root):
        plan, bundles = self.fixture(root); folder = root / 'compare'; folder.mkdir()
        config = {'schema': stages.BB1_COMPARE_SCHEMA, 'status': 'COMPLETED', 'groups': ['S', 'H'],
            'cases': list(stages.BB1_QUICK_CASES), 'repetitions': 3, 'cpu': 10, 'sources': plan['sources'],
            'commit': plan['commit'], 'bundles': bundles, 'created_at': '2026-10-16T12:00:00+08:00'}
        rows = self.rows(folder)
        stages.write_json(folder / 'parameters.json', config); stages.write_json(folder / 'timings.json', rows)
        quick = Mock(); quick.cases.return_value = [{'id': case} for case in stages.BB1_QUICK_CASES]
        return folder, config, rows, quick

    def test_compare_defaults_preserve_quick_and_measure_cli(self):
        with patch.object(stages, 'bb1_compare_run', return_value=0) as run:
            self.assertEqual(stages.p4_main(['bb1', 'compare', '--directory', 'unused']), 0)
            args = run.call_args.args[0]
            self.assertEqual((args.cases, args.repetitions, args.run, args.reuse),
                             ('fib-10,d1-separate-c8-b4', 3, 'compare-01', False))
        with patch.object(stages, 'bb1_quick', return_value=0) as run:
            stages.p4_main(['bb1', 'quick', '--directory', 'unused'])
            args = run.call_args.args[0]
            self.assertEqual((args.pairs, args.run), (3, 'quick-fib-d1-01'))
        with patch.object(stages, 'bb1_measure', return_value=0) as run:
            stages.p4_main(['bb1', 'measure', '--directory', 'unused'])
            self.assertEqual(run.call_args.args[0].pairs, 7)

    def test_schedule_is_software_first_and_committed_then_working_tree(self):
        expected = [(g, a, c, n) for g, a in [('S', 'before'), ('S', 'after'), ('H', 'before'), ('H', 'after')]
                    for c in ('fib-10', 'd1-separate-c8-b4') for n in range(3)]
        self.assertEqual(stages.bb1_compare_schedule(), expected)
        self.assertEqual(len(set(expected)), 24)
        self.assertEqual(len(stages.bb1_compare_schedule(1)), 8)

    def test_content_identity_ignores_only_locations_and_sequence_ids(self):
        before, after = self.request(), self.request('after')
        self.assertNotEqual(stages.input_hash(before), stages.input_hash(after))
        expected = stages.bb1_compare_content_hash(before)
        self.assertEqual(expected, stages.bb1_compare_content_hash(after))
        for key in ('kernel_sha256', 'bpa_sha256', 'cell_id'):
            changed = deepcopy(after); changed[key] += '-changed'
            with self.subTest(key=key): self.assertNotEqual(expected, stages.bb1_compare_content_hash(changed))
        changed = deepcopy(after); changed['execution']['configuration']['resource_limit'] = 1
        self.assertNotEqual(expected, stages.bb1_compare_content_hash(changed))
        self.assertNotEqual(expected, stages.bb1_compare_content_hash(self.request(group='H')))
        for key in ('kernel', 'bpa_sha256'):
            changed = deepcopy(after); del changed[key]
            with self.assertRaisesRegex(ValueError, 'content identity'): stages.bb1_compare_content_hash(changed)

    def test_statistics_keep_tps_but_flag_different_inputs_and_accounting(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = self.rows(Path(directory))
            baseline = stages.bb1_compare_statistics(rows, 'H', 'fib-10', 3)
            self.assertEqual(baseline['mean_tps']['before'], 200)
            self.assertAlmostEqual(baseline['tps_change_percent'], 10)
            self.assertTrue(baseline['inputs_identical'])
            for row in rows:
                if row['group'] == 'H' and row['case'] == 'fib-10' and row['arm'] == 'after':
                    row.update(content_sha256='new-guest', accounting_sha256='new-gas', semantic_sha256='new-semantics')
            result = stages.bb1_compare_statistics(rows, 'H', 'fib-10', 3)
            self.assertAlmostEqual(result['mean_tps']['after'], 220)
            self.assertFalse(result['inputs_identical']); self.assertFalse(result['semantics_identical'])
            self.assertFalse(result['accounting_identical'])
            output = io.StringIO()
            with redirect_stdout(output): stages.bb1_compare_notice(result, 'H', 'fib-10')
            self.assertIn('Compare complete versions only', output.getvalue())
            self.assertNotIn('TPS improved', output.getvalue())
            rows[-6]['content_sha256'] = 'different-between-repetitions'
            with self.assertRaisesRegex(ValueError, 'repetitions of the same version'):
                stages.bb1_compare_statistics(rows, 'H', 'fib-10', 3)

    def test_snapshot_rejects_head_and_worktree_drift_unless_explicit_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); plan, _ = self.fixture(root)
            files = plan['sources']['after']['source_files']
            for head, current in [('new-head', files), ('test-head', {**files, 'vm/changed.rs': 'change'})]:
                with patch.object(stages, 'source_files', side_effect=lambda path=None: current if path is None else files), \
                     patch.object(stages.subprocess, 'check_output', return_value=head), \
                     patch('build_storage.source_layout', return_value={}):
                    with self.assertRaisesRegex(ValueError, 'HEAD or current source changed'):
                        stages.bb1_compare_snapshot(root)
            def frozen_only(path=None):
                self.assertIsNotNone(path, 'explicit reuse must not read current worktree')
                return files
            with patch.object(stages, 'source_files', side_effect=frozen_only), \
                 patch.object(stages.subprocess, 'check_output', side_effect=AssertionError('reuse must not read HEAD')), \
                 patch('build_storage.source_layout', return_value={}):
                self.assertEqual(stages.bb1_compare_snapshot(root, reuse=True), plan)
            with patch.object(stages, 'source_files', return_value={'tampered': 'source'}):
                with self.assertRaisesRegex(ValueError, 'Frozen source changed'): stages.bb1_compare_snapshot(root, reuse=True)

    def test_reuse_missing_plan_or_artifacts_never_compiles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(stages.subprocess, 'run', side_effect=AssertionError('must not compile')):
                with self.assertRaisesRegex(ValueError, '--reuse requires'): stages.bb1_compare_snapshot(root, reuse=True)
                plan = {'sources': {'before': {'source_sha256': 'source'}}}
                with self.assertRaisesRegex(ValueError, '--reuse is missing before/S'):
                    stages.bb1_compare_build(root, 'before', 'S', plan, reuse=True)
            self.assertFalse((root / 'before').exists())

    def test_cached_bundle_is_verified_and_never_rebuilt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); plan, bundles = self.fixture(root)
            with patch.object(stages.subprocess, 'run', side_effect=AssertionError('cache must not compile')), \
                 patch.object(stages, 'diagnose_environment', side_effect=AssertionError('cache must not prepare tools')), \
                 redirect_stdout(io.StringIO()):
                record = stages.bb1_compare_build(root, 'before', 'S', plan, reuse=True)
                self.assertEqual(record['group'], 'S')
                (Path(bundles['S:before']) / 'guests/fib.bpa').write_bytes(b'tampered')
                with self.assertRaisesRegex(ValueError, 'Cached artifacts or build evidence changed'):
                    stages.bb1_compare_build(root, 'before', 'S', plan, reuse=True)

    def test_reuse_preflights_all_groups_before_measuring_any(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); plan, bundles = self.fixture(root)
            (Path(bundles['H:after']) / 'bundle.json').unlink()
            args = SimpleNamespace(directory=root, run='new-run', cpu=10, timeout=1, repetitions=3,
                                   cases=','.join(stages.BB1_QUICK_CASES), reuse=True)
            with patch.object(stages, 'bb1_compare_snapshot', return_value=plan), \
                 patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'capture', side_effect=AssertionError('must validate all first')) as capture, \
                 patch.object(stages.subprocess, 'run', side_effect=AssertionError('must not compile')):
                with self.assertRaises(FileNotFoundError): stages.bb1_compare_run(args)
            capture.assert_not_called(); self.assertFalse((root / 'new-run').exists())

    def test_reuse_executes_software_then_host_without_building(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); plan, _ = self.fixture(root); events = []
            quick = Mock(); quick.cases.return_value = [{'id': case} for case in stages.BB1_QUICK_CASES]
            def capture(quick, case, guests, driver, group, sample, cpu, timeout, repetition):
                arm = sample.parts[-3]; events.append((group, arm, case['id'], repetition))
                sample.mkdir(parents=True)
                stages.write_json(sample / 'request.json', self.request(arm, group, case['id']))
                stages.write_json(sample / 'sequence.json', {'transactions': [
                    {'receipt': {'native_instructions': 100, 'gas_consumed': 200}}] * 9})
                self.assertIn(f'/{arm}/artifacts/{group}/', guests['fib']['bpa'])
                return {'group': group, 'sample': str(sample), 'status': 'PASS', 'semantic_sha256': case['id'],
                        'cohorts': {'steady': {'tps': 110 if arm == 'after' else 100, 'service_ns': [1_000_000] * 5}}}
            args = SimpleNamespace(directory=root, run='new-run', cpu=10, timeout=1, repetitions=3,
                                   cases=','.join(stages.BB1_QUICK_CASES), reuse=True)
            with patch.object(stages, 'bb1_compare_snapshot', return_value=plan), \
                 patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'capture', side_effect=capture), \
                 patch.object(stages, 'exclusive', return_value=nullcontext()), \
                 patch.object(stages, 'compiler_idle', return_value=nullcontext()), \
                 patch.object(stages.subprocess, 'run', side_effect=AssertionError('reuse must not compile')), \
                 patch.object(stages, 'bb1_compare_report', return_value=0), redirect_stdout(io.StringIO()):
                self.assertEqual(stages.bb1_compare_run(args), 0)
            self.assertEqual(events, stages.bb1_compare_schedule())
            self.assertEqual(stages.read(root / 'new-run/parameters.json')['status'], 'COMPLETED')

    def test_report_rejects_missing_reordered_reused_and_tampered_samples(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); folder, config, rows, quick = self.report_fixture(root)
            args = SimpleNamespace(directory=root, run='compare')
            for bad in (rows[:-1], [rows[1], rows[0], *rows[2:]], [*rows[:-1], rows[0]]):
                stages.write_json(folder / 'timings.json', bad)
                with self.assertRaisesRegex(ValueError, 'samples missing/duplicate/out of order'): stages.bb1_report(args)
            reused = deepcopy(rows); reused[-1]['process_instance_id'] = reused[0]['process_instance_id']
            stages.write_json(folder / 'timings.json', reused)
            with self.assertRaisesRegex(ValueError, 'reused measurement process'): stages.bb1_report(args)
            stages.write_json(folder / 'timings.json', rows)
            (Path(rows[0]['sample']) / 'sequence.json').write_text('{"tampered":true}')
            with patch.object(stages, 'build_survey_module', return_value=quick):
                with self.assertRaisesRegex(ValueError, 'raw evidence changed'): stages.bb1_report(args)
            self.assertFalse((folder / 'comparison.json').exists())

    def test_offline_report_replays_each_arm_and_does_not_claim_full_acceptance(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); folder, config, rows, quick = self.report_fixture(root)
            (root / 'compare-01').mkdir(); (root / 'compare-02').mkdir()
            args = SimpleNamespace(directory=root, run='compare')
            with patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'bb1_verify_capture') as replay, \
                 patch.object(stages.subprocess, 'run', side_effect=AssertionError('report must not execute')), \
                 patch.object(stages, 'source_files', side_effect=AssertionError('report must not inspect live source')), \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(stages.bb1_report(args), 0)
            self.assertEqual(replay.call_count, 24)
            for call, row in zip(replay.call_args_list, rows):
                self.assertIn(f'/{row["arm"]}/artifacts/{row["group"]}/', call.args[2]['fib']['bpa'])
            result = stages.read(folder / 'comparison.json')
            self.assertEqual(result['decision'], 'CANDIDATE_HOST_GAIN')
            self.assertEqual(result['full_functional_gate'], 'NOT_RUN')
            self.assertEqual(result['performance_admission'], 'NOT_RUN')
            self.assertTrue(result['software_binary_and_inputs_identical'])
            self.assertIn('200.000 | 220.000', (folder / 'summary.md').read_text())
            self.assertIn('--run compare-03 --cpu 10 --reuse', (folder / 'summary.md').read_text())
            # A change in Guest contents prevents attributing a TPS increase to the MMU under an identical workload.
            for row in rows:
                if row['arm'] == 'after':
                    path = Path(row['sample']) / 'request.json'; request = stages.read(path)
                    request['kernel_sha256'] = 'new-kernel'; stages.write_json(path, request)
                    row['content_sha256'] = stages.bb1_compare_content_hash(request)
            stages.write_json(folder / 'timings.json', rows)
            with patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'bb1_verify_capture'), redirect_stdout(io.StringIO()):
                stages.bb1_report(args)
            result = stages.read(folder / 'comparison.json')
            self.assertEqual(result['decision'], 'INPUT_OR_SEMANTIC_DIFFERENCE')
            self.assertFalse(result['same_workload'])
            self.assertFalse(result['software_binary_and_inputs_identical'])


    def test_shared_lease_retries_only_busy_acquisition_then_runs_body_once(self):
        from types import SimpleNamespace
        busy = 'another recorded build/perf measurement is active; run serially'
        rejected = SimpleNamespace(__enter__=Mock(side_effect=ValueError(busy)), __exit__=Mock())
        accepted = SimpleNamespace(__enter__=Mock(), __exit__=Mock())
        body = Mock()
        with patch.object(stages, 'exclusive', side_effect=[rejected, accepted]) as acquire, \
             patch.object(stages.time, 'sleep') as sleep, redirect_stdout(io.StringIO()):
            with stages.bb1_compare_lease(): body()
        self.assertEqual(acquire.call_count, 2); sleep.assert_called_once_with(1)
        body.assert_called_once_with(); rejected.__exit__.assert_not_called()
        accepted.__exit__.assert_called_once_with(None, None, None)
        broken = SimpleNamespace(__enter__=Mock(side_effect=ValueError('invalid lock path')), __exit__=Mock())
        with patch.object(stages, 'exclusive', return_value=broken) as acquire, patch.object(stages.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, 'invalid lock path'):
                with stages.bb1_compare_lease(): self.fail('invalid lease must not enter body')
        acquire.assert_called_once_with(); sleep.assert_not_called()

    def test_shared_lease_never_retries_transaction_errors_even_when_message_matches_busy(self):
        from types import SimpleNamespace
        for message in ('semantic validation failed', 'another recorded build/perf measurement is active; run serially'):
            lease = SimpleNamespace(__enter__=Mock(), __exit__=Mock())
            body = Mock(side_effect=ValueError(message))
            with self.subTest(message=message), patch.object(stages, 'exclusive', return_value=lease) as acquire, \
                 patch.object(stages.time, 'sleep') as sleep:
                with self.assertRaisesRegex(ValueError, message):
                    with stages.bb1_compare_lease(): body()
            acquire.assert_called_once_with(); body.assert_called_once_with(); sleep.assert_not_called()
            self.assertIs(lease.__exit__.call_args.args[0], ValueError)

    def test_resume_selects_frozen_snapshot_and_is_exclusive_with_reuse(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(directory=root, run='resume-run', cpu=10, timeout=1, repetitions=3,
                                   cases=','.join(stages.BB1_QUICK_CASES), reuse=False, resume=True)
            plan = {'sources': {}, 'commit': 'frozen-head'}
            quick = Mock(); quick.cases.return_value = [{'id': c} for c in stages.BB1_QUICK_CASES]
            with patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'bb1_compare_snapshot', return_value=plan) as snapshot, \
                 patch.object(stages, 'build_survey_module', return_value=quick), \
                 patch.object(stages, 'source_files', side_effect=AssertionError('resume must not read live source')), \
                 patch.object(stages, 'bb1_compare_build', side_effect=ValueError('stop before actual build')) as build:
                with self.assertRaisesRegex(ValueError, 'stop before actual build'): stages.bb1_compare_run(args)
            snapshot.assert_called_once_with(root, True)
            build.assert_called_once_with(root, 'before', 'S', plan, False)
            config = stages.read(root / 'resume-run/parameters.json')
            self.assertTrue(config['resume']); self.assertFalse(config['reuse'])
            self.assertEqual(config['commit'], 'frozen-head'); self.assertEqual(config['status'], 'FAILED')
            args.run = 'invalid-run'; args.reuse = True
            with patch.object(stages.os, 'sched_getaffinity', return_value={10}), \
                 patch.object(stages, 'bb1_compare_snapshot') as snapshot:
                with self.assertRaisesRegex(ValueError, '--reuse and --resume are mutually exclusive'):
                    stages.bb1_compare_run(args)
            snapshot.assert_not_called(); self.assertFalse((root / 'invalid-run').exists())


class BB1PairedTests(unittest.TestCase):
    """Check nine/eleven-pair screening rejects incorrect counts, outcomes, fees and incomplete samples."""

    def raw(self, instructions=100, gas=200, fib=True):
        row = {'receipt': {'native_instructions':instructions, 'gas_consumed':gas,
                           'returned_hex':'', 'events_hex':[b'Fibonacci 10 is 55\n'.hex()], 'status':'Committed'},
               'fee_settlement':{'fee_amount':gas, 'gas_object_id':90, 'gas_used':gas}}
        return {'transactions':[{}] + [deepcopy(row) for _ in range(8)],
                'gas_before':{'id':90, 'owner':42, 'balance':10000, 'version':0},
                'gas_after':{'id':90, 'owner':42, 'balance':10000 - 8*gas, 'version':8}}

    def fixture(self, root):
        config = {'directory':str(root), 'pairs':2, 'start_after':False, 'baseline_only':False,
                  'experiment':'guest-work', 'cpu':10}
        quick = Mock(); quick.cases.return_value = [{'id':c} for c in stages.BB1_QUICK_CASES]
        quick.comparable_business.side_effect = lambda case, raw: [r['receipt'] for r in raw['transactions'][1:]]
        bundles = {g+':'+a:{'driver':{}, 'guests':{}} for g in ('S','H') for a in ('before','after')}
        rows = []
        for g,c,n,a in stages.bb1_paired_schedule(2):
            sample = root/'raw'/g/c/str(n)/a; sample.mkdir(parents=True)
            raw = self.raw(100 if a == 'before' else 90, 200 if a == 'before' else 180)
            request = BB1CompareTests().request(a,g,c); request['kernel_sha256'] = a
            stages.write_json(sample/'sequence.json', raw); stages.write_json(sample/'request.json', request)
            cap = {'sample':str(sample), 'process_instance_id':f'{g}:{c}:{n}:{a}', 'semantic_sha256':c+a,
                   'cohorts':{'steady':{'tps':100 if a == 'before' else 102}}}
            rows.append({'group':g, 'case':c, 'pair':n, 'arm':a, 'capture':cap,
                         'accounting':stages.bb1_paired_accounting(raw,c),
                         'workload_sha256':stages.bb1_paired_workload(request,'guest-work'),
                         'business_sha256':stages.sha(stages.encoded(stages.bb1_paired_business(quick.comparable_business({'id':c}, raw))))})
        return config,rows,bundles,quick

    def test_cli_defaults_and_baseline_do_not_change_legacy_commands(self):
        for extra, count in (([],9), (['--baseline-only'],3), (['--confirm','initial-01'],11)):
            with patch.object(stages, 'bb1_paired_run', return_value=0) as run:
                stages.bb1_main(['paired','--directory','unused',*extra])
                args = run.call_args.args[0]
                self.assertEqual(args.pairs,count); self.assertEqual(args.experiment,'host-only')
                self.assertEqual(args.cases,','.join(stages.BB1_QUICK_CASES))

    def test_schedule_is_complete_and_confirmation_reverses_first_arm(self):
        schedule = stages.bb1_paired_schedule(9)
        self.assertEqual(len(schedule),72); self.assertEqual(len(set(schedule)),72)
        self.assertEqual(schedule[:4], [('S','fib-10',0,'before'),('S','fib-10',0,'after'),
                                       ('S','fib-10',1,'after'),('S','fib-10',1,'before')])
        self.assertEqual(stages.bb1_paired_schedule(11, True)[0],('S','fib-10',0,'after'))
        baseline = stages.bb1_paired_schedule(3, baseline_only=True)
        self.assertEqual(len(baseline),12); self.assertEqual({r[-1] for r in baseline},{'before'})

    def test_statistics_preserve_slow_process_and_report_mean_regression(self):
        rows = []
        for n in range(3):
            for a in ('before','after'):
                rows.append({'group':'H','case':'fib-10','pair':n,'arm':a,'accounting':[[1,2]],
                    'capture':{'cohorts':{'steady':{'tps':100 if a == 'before' else (102,102,50)[n]}}}})
        value = stages.bb1_paired_statistics(rows,'H','fib-10')
        self.assertAlmostEqual(value['median_percent'],2)
        self.assertLess(value['mean_percent'],0)
        self.assertEqual(value['per_process_tps']['after'],[102,102,50])
        self.assertEqual(value['slow_pairs'],[{'pair':2,'before_tps':100,'after_tps':50,'percent':-50}])

    def test_threshold_any_gain_no_regression_and_same_confirmation_combination(self):
        values = {g+':'+c:{'median_percent':0,'mean_percent':0} for g in ('S','H') for c in stages.BB1_QUICK_CASES}
        values['S:fib-10']['median_percent'] = 1
        first = stages.bb1_paired_decision(values,'guest-work'); self.assertEqual(first['decision'],'CANDIDATE_GAIN')
        self.assertEqual(stages.bb1_paired_decision(values,'host-only')['decision'],'NO_GAIN')
        values['S:fib-10']['median_percent'] = -0.0001; values['H:fib-10']['median_percent'] = 2
        self.assertEqual(stages.bb1_paired_decision(values,'host-only')['decision'],'NO_GAIN')
        values['S:fib-10']['median_percent'] = 0
        self.assertEqual(stages.bb1_paired_decision(values,'guest-work',first)['decision'],'NO_GAIN')
        values['S:fib-10']['median_percent'] = 1
        self.assertEqual(stages.bb1_paired_decision(values,'guest-work',first)['decision'],'CONFIRMED_GAIN')

    def test_input_projection_allows_only_kernel_content_difference(self):
        request = BB1CompareTests().request(); changed = deepcopy(request); changed['kernel_sha256'] = 'new-kernel'
        self.assertNotEqual(stages.bb1_paired_workload(request,'host-only'),stages.bb1_paired_workload(changed,'host-only'))
        self.assertEqual(stages.bb1_paired_workload(request,'guest-work'),stages.bb1_paired_workload(changed,'guest-work'))
        changed['bpa_sha256'] = 'different-contract'
        self.assertNotEqual(stages.bb1_paired_workload(request,'guest-work'),stages.bb1_paired_workload(changed,'guest-work'))
        changed = deepcopy(request); changed['execution']['configuration']['resource_limit'] -= 1
        self.assertNotEqual(stages.bb1_paired_workload(request,'guest-work'),stages.bb1_paired_workload(changed,'guest-work'))

    def test_count_changes_do_not_disable_fee_or_business_checks(self):
        raw = self.raw(); self.assertEqual(stages.bb1_paired_accounting(raw,'fib-10'),[[100,200]]*8)
        for mutate in (lambda r:r['transactions'][1]['fee_settlement'].update(fee_amount=199),
                       lambda r:r['gas_after'].update(balance=9999),
                       lambda r:r['transactions'][1]['receipt'].update(events_hex=[])):
            wrong = deepcopy(raw); mutate(wrong)
            with self.assertRaises(ValueError): stages.bb1_paired_accounting(wrong,'fib-10')
        self.assertNotEqual(stages.bb1_paired_business({'status':'Committed','gas_consumed':1}),
                            stages.bb1_paired_business({'status':'Failed','gas_consumed':2}))

    def test_verify_allows_explained_cross_version_counts_but_not_cross_backend(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(stages,'bb1_verify_capture'):
            config,rows,bundles,quick = self.fixture(Path(tmp))
            stages.bb1_paired_verify(config,rows,bundles,quick)
            config['experiment'] = 'host-only'
            with self.assertRaises(ValueError): stages.bb1_paired_verify(config,rows,bundles,quick)
            config['experiment'] = 'guest-work'
            row = next(r for r in rows if r['group'] == 'H' and r['arm'] == 'after')
            path = Path(row['capture']['sample'])/'sequence.json'; raw = stages.read(path)
            raw['transactions'][1]['receipt']['native_instructions'] += 1; stages.write_json(path,raw)
            row['accounting'][0][0] += 1
            with self.assertRaisesRegex(ValueError,'Same-version S/H'): stages.bb1_paired_verify(config,rows,bundles,quick)

    def test_verify_rejects_missing_duplicate_and_raw_request_mutation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(stages,'bb1_verify_capture'):
            config,rows,bundles,quick = self.fixture(Path(tmp))
            with self.assertRaisesRegex(ValueError,'Paired samples'): stages.bb1_paired_verify(config,rows[:-1],bundles,quick)
            wrong = deepcopy(rows); wrong[1]['capture']['process_instance_id'] = wrong[0]['capture']['process_instance_id']
            with self.assertRaisesRegex(ValueError,'Process reused'): stages.bb1_paired_verify(config,wrong,bundles,quick)
            row = rows[1]; path = Path(row['capture']['sample'])/'request.json'; request = stages.read(path)
            request['bpa_sha256'] = 'unexpected'; stages.write_json(path,request)
            with self.assertRaisesRegex(ValueError,'Workload inputs'): stages.bb1_paired_verify(config,rows,bundles,quick)

    def test_fixed_host_rejects_changed_host_source_before_selecting_inputs(self):
        plan = {'sources':{'before':{'source_files':{'kernel/src/a.rs':'a','vm/src/a.rs':'a'}},
                           'after':{'source_files':{'kernel/src/a.rs':'b','vm/src/a.rs':'b'}}}}
        with patch.object(stages,'bb1_compare_verify_bundle', return_value={'guests':{}}):
            with self.assertRaisesRegex(ValueError,'Non-Kernel product source'):
                stages.bb1_paired_inputs(Path('unused'),plan,'guest-work',fixed_host=True)
            with self.assertRaisesRegex(ValueError,'available only for'):
                stages.bb1_paired_inputs(Path('unused'),plan,'host-only',fixed_host=True)


STAGE_TESTS = {"p0": (P0Tests,), "p1": (P1Tests, P1AuxiliaryTests, EnvironmentTests, SpanTests, CanonicalPrepareTests, CostSplitTests, DiagnoseTests, DistributionTests),
               "p2": (P2Tests,), "p3": (P3Tests,), "p4": (P4Tests, BB1Tests, BB1QuickTests, BB1CompareTests, BB1PairedTests)}


def stage_suite(stage):
    if stage == "all":
        classes = [cls for group in STAGE_TESTS.values() for cls in group] + [UnifiedEntryTests]
    elif stage in STAGE_TESTS:
        classes = STAGE_TESTS[stage]
    else:
        raise ValueError(f"Test stage {stage!r} is not implemented")
    return unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls) for cls in classes)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("stage", nargs="?", default="all", help="p0, p1, p2, p3, p4 or all (default)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print each test name")
    args = parser.parse_args(argv)
    try:
        suite = stage_suite(args.stage)
    except ValueError as error:
        parser.error(str(error))
    result = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
