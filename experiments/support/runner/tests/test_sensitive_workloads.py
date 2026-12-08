"""Synthetic contract observations; never chain/performance evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sensitive_workloads as work
import sensitive_oracle as oracle
import sensitive_smoke as smoke
from sensitive_schedule import operation_index, rejected, freeze_failure_sequence, freeze_success_sequence
from e06_acceptance import FORMAL, _formal_dimension_values
from t6_scan import encoded, read, sha
from deployment_fixtures import member_publication


STATE_ID = 0x80000000


def observation(cell):
    """Construct the proposed consumer shape for validator negative tests."""
    family, args = cell["family"], cell["args"]
    state = []
    if family in ("updates", "early"):
        state = [{"id": 900, "version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": STATE_ID,
                  "length": cell["pages"] * 4096, "data_sha256": oracle.object_digest(0, cell["pages"] * 4096)}]
    rows = []
    for index in range(cell["transactions"]):
        fail = rejected(cell, index)
        recovery = operation_index(cell, index) is None
        before = deepcopy(state)
        imported = []
        if family == "updates" or family == "early" and not recovery:
            imported = [{"id": 900, "version": state[0]["version"], "access": "RW"}]
            if not fail:
                state = [{**state[0], "version": index + 1,
                          "data_sha256": oracle.object_digest(index + 1, state[0]["length"])}]
        if index == 0 and (family == "create" or family == "late" and not fail):
            size = 4096 // args[0] if family == "create" else 4096
            state = [{"id": 900 + i, "version": 0, "owner": {"kind": "Address", "hex": (bytes([42]) + bytes(31)).hex()} if family == "create" else {"kind": "Contract", "id": 101},
                      "type_id": STATE_ID, "length": size, "data_sha256": sha(bytes([0 if family == "create" else 0x5a]) * size)}
                     for i in range(args[0])]
        row = {"process_id": "process-1", "ledger_id": "ledger-1", "factory_id": "factory-1", "active_config_hash": "frozen-config",
               "transaction_id": index + 2, "backend": "TxPlaneRv32", "execution_path": "production-deploy", "fallback_count": 0,
               "native_instructions": 123, "gas_consumed": 456, "resource_limit": 5_000_000 if recovery else cell["resource_limit"],
               "target": "bench::minimal" if recovery else f'{cell["module"]}::{cell["function"]}',
               "payload_hex": "" if recovery else cell["payload_hex"], "status": "Rejected" if fail else "Committed",
               "returned_hex": oracle.expected_return(cell, index), "objects_before": before, "objects_after": deepcopy(state),
               "changed_business_objects": [o["id"] for o in state] if before != state else [], "imported_versions": imported,
               "executing_owner": {"kind": "Contract", "id": 101},
               "events": [{"type": 1, "topics_hex": "", "payload_hex": p} for p in oracle.event_payloads(cell, index)],
               "security": None if not cell["security"] else {**work.security_spec(cell["security"]), "dispatch": "kernel-typed",
                                                               "decision": "DENY" if fail else "ALLOW", "error_code": 77 if fail else 0}}
        if fail:
            if family == "depth":
                row.update(failure_kind="OutOfGas", failure_member=f'depth{cell["depth"] - 1}', failure_pc_rva=0x104,
                           gas_consumed=cell["resource_limit"])
            else:
                row["failure_code"] = 77
            if family == "early":
                row["user_entry_started"] = False
            if family == "late":
                row["candidate"] = {"created_objects": args[0], "written_bytes": args[0] * 4096,
                                    "event_payloads": [b"late-write-candidate".hex()]}
        if family == "depth" and not recovery:
            row.update(frame_members=[f"depth{i}" for i in range(cell["depth"])], prefix_iterations_per_frame=[256] * cell["depth"])
        if family == "memory":
            pages, mode, _ = args
            row["memory_work"] = {"initialization_stores": pages * 1024, "target_reads": pages if mode == 4 else pages * 1024,
                                  "target_stores": (pages if mode == 4 else pages * 1024) if mode >= 2 else 0,
                                  "touched_pages": list(range(pages))}
        rows.append(row)
    return rows


class SensitiveTests(unittest.TestCase):
    def test_formal_bounded_successes_repeat_real_operation_not_recovery(self):
        from workload_protocol import request_for
        from e06_campaign import sampling_check
        from formal_matrix import frozen
        selected = work.plan({"name": "e06-formal", "warmup": 0, "repetitions": 7, "seeds": [0],
                              "sequence": {"warmup_transactions": 5, "measured_transactions": 2000}})
        requests = {}
        for cell in selected['cells']:
            manifest = {"entries": {cell["id"]: {"entry_id": 9 if cell['family']=='ipc' else 1},
                                    "minimal": {"entry_id": 0}},
                        "files": {k: {"sha256": "test"} for k in ("artifacts/sensitive.bpa", "kernel.elf",
                                  *[f'security/{kind}-{variant}.txar' for kind in ('early','late') for variant in ('control','reject')])}}
            with patch("workload_protocol.read", return_value=manifest):
                req = request_for(Path('/tmp/test-only'), selected, cell, {'diagnostic':False}, 'unit')
            requests[cell['id']] = req
            if cell.get('success_sequence'):
                self.assertEqual(Counter(s['role'] for s in req['steps']), {'warmup':5, 'measure':2000})
                self.assertEqual(len({encoded({k:v for k,v in s.items() if k!='role'}) for s in req['steps']}), 1)
                self.assertEqual(req['e06_success_sequence'], cell['success_sequence'])
                self.assertTrue(all(s['expected']=='Committed' for s in req['steps']))
                self.assertEqual(operation_index(cell,2004),2004)
        rows = sampling_check(selected, requests, frozen())
        blocked = {r['cell_id'] for r in rows if r['blockers']}
        self.assertEqual(blocked, {'create-1','create-4','create-8','late-1-control','late-4-control','late-8-control'})
        self.assertTrue(all(c.get('sampling_blocker') for c in selected['cells'] if c['id'] in blocked))
        choice = read(Path(__file__).resolve().parents[3] / 'e06-cost-breakdown/config/sensitive-sampling-selection.json')
        self.assertEqual(len(choice['cells']),9)
        self.assertFalse(set(choice['cells']) & blocked)
        self.assertTrue(set(choice['cells']) <= {r['cell_id'] for r in rows})

    def test_success_sampling_oracle_checks_warmup_state_and_every_event(self):
        for identity in ('updates-1','early-1-control','events-1-16','returns-8','depth-2-control'):
            cell = deepcopy(self.cells[identity])
            freeze_success_sequence(cell, {'warmup_transactions':5,'measured_transactions':2000})
            rows = observation(cell)
            oracle.verify_sequence(cell, rows, self.ranges, type_id=STATE_ID)
            if cell['family'] in ('updates','early'):
                self.assertEqual(rows[5]['objects_before'][0]['version'],5)
                self.assertEqual(rows[-1]['objects_after'][0]['version'],2005)
                rows[-1]['objects_after'][0]['version'] = 1
            elif cell['family']=='events':
                self.assertTrue(rows[-1]['events'])
                rows[-1]['events'] = []
            else:
                rows[-1]['returned_hex'] = 'bad'
            with self.assertRaises(ValueError): oracle.verify_sequence(cell, rows, self.ranges, type_id=STATE_ID)

    def test_success_sampling_rejects_growth_and_bad_capacity(self):
        for key in ('create-1','late-1-control','early-1-reject'):
            with self.assertRaises(ValueError):
                freeze_success_sequence(deepcopy(self.cells[key]), {'warmup_transactions':5,'measured_transactions':2000})
        for count in (True,1,4091):
            with self.assertRaises(ValueError):
                freeze_success_sequence(deepcopy(self.cells['minimal']), {'warmup_transactions':5,'measured_transactions':count})

    def test_ipc_entry_boundary_has_its_own_formal_retry_plan(self):
        selected = work.plan({"name": "e06-formal", "warmup": 0, "repetitions": 7, "seeds": [0],
                              "sequence": {"warmup_transactions": 5, "measured_transactions": 2000}})
        cell = next(c for c in selected["cells"] if c["id"] == "ipc-entry-reject")
        self.assertEqual(cell["security"], "early-reject")
        self.assertEqual(cell["args"], [0])
        self.assertEqual(cell["transactions"], 4005)
        self.assertEqual(cell["failure_sequence"], {"warmup": 5, "measure": 2000,
                                                  "recovery": 2000, "order": "failure-recovery-pairs"})
        self.assertEqual(_formal_dimension_values(cell, 'outcome', ['early-reject']), {'early-reject'})
        self.assertEqual(sum(s['cell_id'] == cell['id'] for s in selected['schedule']), 7)

    def test_formal_failures_have_real_warmup_retries_and_recovery(self):
        selected = work.plan({"name": "e06-formal", "warmup": 0, "repetitions": 7, "seeds": [0],
                              "sequence": {"warmup_transactions": 5, "measured_transactions": 2000}})
        for cell in selected["cells"]:
            if cell["group"] != "failure-cost" or cell["family"] == "ipc":
                continue
            self.assertEqual(cell["transactions"], 4005)
            self.assertEqual(cell["failure_sequence"], {"warmup": 5, "measure": 2000, "recovery": 2000,
                                                       "order": "failure-recovery-pairs"})
            oracle.verify_sequence(cell, observation(cell), self.ranges, type_id=STATE_ID)
            broken = observation(cell)
            broken[1999]["payload_hex"] = "ffffffff"
            with self.assertRaises(ValueError):
                oracle.verify_sequence(cell, broken, self.ranges, type_id=STATE_ID)

    def test_failure_sequence_rejects_capacity_overflow_and_missing_retry(self):
        for count in (1, 2048, True):
            with self.assertRaises(ValueError):
                freeze_failure_sequence({}, {"warmup_transactions": 5, "measured_transactions": count})

    def test_actual_request_contains_frozen_failure_and_recovery_counts(self):
        from workload_protocol import request_for
        cell = deepcopy(self.cells["early-1-reject"])
        freeze_failure_sequence(cell, {"warmup_transactions": 5, "measured_transactions": 2000})
        manifest = {"entries": {cell["id"]: {"entry_id": 1}, "minimal": {"entry_id": 0}},
                    "files": {k: {"sha256": "test"} for k in
                              ("artifacts/sensitive.bpa", "kernel.elf", "security/early-reject.txar")}}
        with patch("workload_protocol.read", return_value=manifest):
            request = request_for(Path("/tmp/test-only"), self.plan, cell,
                                  {"diagnostic": False}, "unit")
        self.assertEqual(Counter(s["role"] for s in request["steps"]),
                         {"warmup": 5, "measure": 2000, "recovery": 2000})
        self.assertTrue(all(s["expected"] == "Deny77" for s in request["steps"] if s["role"] != "recovery"))
        self.assertTrue(all(request["steps"][i-1]["role"] == "measure"
                            and request["steps"][i-1]["expected"] == "Deny77"
                            for i, s in enumerate(request["steps"]) if s["role"] == "recovery"))
        self.assertEqual(request["e06_failure_sequence"], cell["failure_sequence"])

    def setUp(self):
        self.plan = work.plan({"warmup": 0, "repetitions": 7, "seeds": [0]})
        self.cells = {cell["id"]: cell for cell in self.plan["cells"]}
        self.ranges = {f"depth{i}": {"rva": 0x100, "size": 16} for i in range(4)}

    def check(self, name, rows):
        oracle.verify_sequence(self.cells[name], rows, self.ranges, type_id=STATE_ID)

    def test_grid_is_bounded_and_groups_are_separate(self):
        self.assertEqual(self.plan["coverage"], {"cells": 66, "normal": 46, "failure_controls": 10,
                         "expected_failures": 10, "independent_sequences": 462, "planned_transactions": 798})
        self.assertFalse(self.plan["science_pass"])
        self.assertEqual(self.plan["execution"]["status"], "NOT_RUN")
        self.assertNotIn("events-8-128", self.cells)
        self.assertEqual(self.cells["updates-64"]["transactions"], 8)

    def test_new_cells_cover_formal_depth_return_failure_and_recovery_axes(self):
        dimensions = read(FORMAL)["dimensions"]
        covered = {name: set() for name in dimensions}
        for cell in self.plan["cells"]:
            for name, levels in dimensions.items():
                covered[name].update(_formal_dimension_values(cell, name, levels))
        self.assertEqual(covered["call_depth"], {1, 2, 4})
        self.assertEqual(covered["return_length"], {0, 4, 8, 16})
        self.assertEqual(covered["outcome"], {"success", "early-reject", "late-reject", "deep-oog"})
        self.assertEqual(covered["lifecycle"], {"first-invoke", "steady-state", "recovery"})

    def test_workload_or_profile_changes_fail_closed(self):
        for key, value in (("pages", [1, 4, 16, 128]), ("sequence", {"updates": 0}), ("seed", True)):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                data = read(work.DEFINITION / "workload.json")
                data[key] = value
                (path / "workload.json").write_bytes(encoded(data))
                with self.assertRaises(ValueError):
                    work.plan({"warmup": 0, "repetitions": 1, "seeds": [0]}, path)
        for profile in ({"warmup": 1, "repetitions": 1, "seeds": [0]}, {"warmup": 0, "repetitions": 1, "seeds": [0, 0]}):
            with self.assertRaises(ValueError):
                work.plan(profile)

    def test_permuted_indices_are_full_period(self):
        for pages in (1, 4, 16, 64):
            words = pages * 1024
            index, visited = 7 & (words - 1), set()
            for _ in range(words):
                index = (index * 1664525 + 1013904223) & (words - 1)
                visited.add(index)
            self.assertEqual(visited, set(range(words)))
            self.assertEqual(oracle.memory(pages, 0, 7), oracle.memory(pages, 1, 7))
            self.assertEqual(oracle.memory(pages, 1, 7), oracle.memory(pages, 3, 7))

    def test_all_synthetic_sequences_match_without_science_claim(self):
        for cell in self.cells.values():
            with self.subTest(cell=cell["id"]):
                self.check(cell["id"], observation(cell))

    def test_latest_version_and_identity_are_required(self):
        for field, value in (("version", 0), ("id", 901), ("access", "RO")):
            rows = observation(self.cells["updates-4"])
            rows[1]["imported_versions"][0][field] = value
            with self.assertRaises(ValueError):
                self.check("updates-4", rows)
        rows = observation(self.cells["updates-1"])
        rows[1]["objects_before"] = rows[0]["objects_before"]
        with self.assertRaises(ValueError):
            self.check("updates-1", rows)

    def test_owner_and_result_cannot_change(self):
        rows = observation(self.cells["create-4"])
        rows[0]["objects_after"][0]["owner"]["hex"] = (bytes([99]) + bytes(31)).hex()
        with self.assertRaises(ValueError):
            self.check("create-4", rows)
        rows = observation(self.cells["compute-1000"])
        rows[0]["returned_hex"] = "00000000"
        with self.assertRaises(ValueError):
            self.check("compute-1000", rows)

    def test_checksum_does_not_stand_in_for_stores(self):
        rows = observation(self.cells["memory-16-permuted-same-store"])
        rows[0]["memory_work"]["target_stores"] = 0
        with self.assertRaises(ValueError):
            self.check("memory-16-permuted-same-store", rows)

    def test_early_reject_cannot_run_user_entry(self):
        rows = observation(self.cells["early-4-reject"])
        rows[0]["user_entry_started"] = True
        with self.assertRaises(ValueError):
            self.check("early-4-reject", rows)

    def test_late_reject_requires_candidate_work_not_committed_events(self):
        for mutate in (lambda r: r["candidate"].update(written_bytes=0),
                       lambda r: r.update(events=[{"type": 1, "topics_hex": "", "payload_hex": "00"}]),
                       lambda r: r.update(failure_code=0)):
            rows = observation(self.cells["late-8-reject"])
            mutate(rows[0])
            with self.assertRaises(ValueError):
                self.check("late-8-reject", rows)

    def test_early_oog_or_missing_prefix_is_not_a_deep_oog_sample(self):
        for field, value in (("failure_pc_rva", 0x110), ("failure_member", "depth0"),
                             ("frame_members", ["depth0"]), ("prefix_iterations_per_frame", [256, 256, 256, 0]),
                             ("resource_limit", 1), ("failure_kind", "UserPanic")):
            rows = observation(self.cells["depth-4-oog"])
            rows[0][field] = value
            with self.assertRaises(ValueError):
                self.check("depth-4-oog", rows)

    def test_recovery_cannot_reset_ledger_or_unbind_guard(self):
        for field in ("process_id", "ledger_id", "factory_id", "active_config_hash"):
            rows = observation(self.cells["late-1-reject"])
            rows[1][field] = "changed"
            with self.assertRaises(ValueError):
                self.check("late-1-reject", rows)
        with self.assertRaises(ValueError):
            self.check("depth-2-oog", observation(self.cells["depth-2-oog"])[:1])

    def test_metadata_uses_derived_ids_but_checks_guard_target(self):
        cell = self.cells["early-1-reject"]
        entry = {"name": "update", "entry_id": 1, "rva_symbol": "__txplane_domain_entry", "parameters": ["u32"],
                 "returns": ["u32"], "object_slots": [work.SLOT]}
        self.assertEqual(work.entry_metadata({"entries": [entry]}, cell), entry)
        for key, value in (("entry_id", 2), ("object_slots", []), ("security_bindings", [{}])):
            with self.assertRaises(ValueError):
                work.entry_metadata({"entries": [{**entry, key: value}]}, cell)

    def test_full_report_identity_and_synthetic_admission(self):
        names = ["artifacts/sensitive.bpa", "kernel.elf"] + [f"security/{n}.txar" for n in
                 ("early-control", "early-reject", "late-control", "late-reject")]
        manifest = {"files": {name: {"sha256": sha(name.encode())} for name in names},
                    "entries": {cell["id"]: {"entry_id": 1} for cell in self.cells.values()}, "leaf_ranges": self.ranges}
        report = {"schema": "txplane.sensitive.observations.v1", "test_only": True,
                  "plan_sha256": sha(encoded(self.plan)), "bpa_sha256": manifest["files"][names[0]]["sha256"],
                  "kernel_sha256": manifest["files"][names[1]]["sha256"],
                  "sequences": [{"cell_id": cell["id"], "entry_id": 1, "transactions": observation(cell),
                                 **member_publication(manifest["files"][names[0]]["sha256"]),
                                 "security_txar_sha256": None if not cell["security"] else
                                 manifest["files"][f'security/{cell["security"]}.txar']["sha256"]} for cell in self.cells.values()]}
        with self.assertRaises(ValueError):
            oracle.verify(self.plan, manifest, report)
        result = oracle.verify(self.plan, manifest, report, allow_test=True)
        self.assertEqual(result["status"], "TEST_OBSERVATIONS_MATCH")
        self.assertFalse(result["science_pass"])
        report["sequences"].pop()
        with self.assertRaises(ValueError):
            oracle.verify(self.plan, manifest, report, allow_test=True)

    def test_artifact_and_smoke_output_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "overwrite"):
                work.freeze(Path(directory), self.plan, Path("absent"), Path("absent"), Path("absent"), Path("absent"))
        with self.assertRaises(ValueError):
            smoke.invocation(self.cells["updates-1"], Path("input"), Path("runner"))
        with self.assertRaises(ValueError):
            work.function_range(bytes(64), "perf_leaf_burn")

    def test_smoke_cannot_pass_arbitrary_nonzero_failure(self):
        for name in ("late-1-reject", "depth-4-oog"):
            self.assertFalse(smoke.accepted(self.cells[name], "network error", 1))
            self.assertFalse(smoke.accepted(self.cells[name], "PASS", 0))

    def test_smoke_checks_exact_return_and_event_bytes(self):
        cell = self.cells["events-1-16"]
        output = ('deploy: status=Committed tx=1 instruction_verification=passed\n'
                  'invoke: status=Committed tx=2 native_instructions=1 trace=["txplane-suite4-result-v1;returned=10000000"]\n'
                  'invoke: event_hex=0x000102030405060708090a0b0c0d0e0f\n'
                  'TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count=1 fallback_count=0\n')
        self.assertTrue(smoke.accepted(cell, output, 0))
        for changed in (output.replace('returned=10000000', 'returned=1000000000'),
                        output.replace('event_hex=0x00010203', 'event_hex=0xffff0203'),
                        output.replace('fallback_count=0', 'fallback_count=1')):
            self.assertFalse(smoke.accepted(cell, changed, 0))


if __name__ == "__main__":
    unittest.main()
