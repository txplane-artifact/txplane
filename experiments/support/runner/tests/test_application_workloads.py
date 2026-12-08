"""Synthetic oracle mutations only; no fabricated performance evidence."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deployment_fixtures import member_publication
import application_workloads as app
from workload_protocol import request_for, comparable


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.plan = app.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})

    def sequence(self, cell):
        publication = member_publication()
        members = publication["member_artifact_ids"]
        assets = app.initial_assets(cell["assets"], 0x80000000)
        gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
        sequence = {**publication, "objects_before": deepcopy(assets), "gas_before": deepcopy(gas),
                    "transactions": [{"fee_settlement": None}]}
        for index in range(cell["transactions"]):
            rejected = cell["recovery"] and index == 0
            row = {"objects_before": deepcopy(assets), "gas_before": deepcopy(gas),
                "imports": [{"id": o["id"], "version": o["version"], "access": "WriteDelete"} for o in assets],
                "fee_settlement": {"gas_object_id": 90, "gas_used": 100, "fee_amount": 100}}
            receipt = {"raw_status": "Rejected(InvalidEffect)" if rejected else "Committed",
                "workload_observation": {"contract_artifact_ids": [members["state"], members["bench"]]},
                "gas_consumed": 100, "created_objects": [], "deleted_objects": [],
                "changed_objects": [], "returned_hex": "", "events": [], "kcalls": cell["assets"]*2+1,
                "failure": {"kind": "UserPanic", "error_code": 77,
                            "message_hex": b"existing asset batch rollback".hex()} if rejected else None}
            if not rejected:
                receipt["returned_hex"] = struct.pack("<I", 1200).hex()
                receipt["changed_objects"] = [a["id"] for a in assets]
                for i, asset in enumerate(assets):
                    asset["owner"] = {"kind": "Address", "hex": (1000+i).to_bytes(32, "little").hex()}
                    asset["version"] += 1
                    receipt["events"].append({"frame_id": 0, "contract_handle": 0, "event_type": 1,
                        "topics_hex": "", "payload_hex": struct.pack("<QQQ", i, 1200//len(assets), 1000+i).hex()})
            gas["version"] += 1
            gas["balance"] -= 100
            row.update(receipt=receipt, objects_after=deepcopy(assets), gas_after=deepcopy(gas))
            sequence["transactions"].append(row)
        sequence.update(objects_after=assets, gas_after=gas)
        return sequence

    def test_event_identity_follows_loaded_member_order_not_fixed_handle(self):
        for cell in self.plan["cells"]:
            if cell["module"] != "state":
                continue
            ids = member_publication()["member_artifact_ids"]
            state, bench = ids["state"], ids["bench"]
            for order in ([state, bench], [bench, state], [state]):
                with self.subTest(cell=cell["id"], order=order):
                    value = self.sequence(cell)
                    for row in value["transactions"][1:]:
                        receipt = row["receipt"]
                        receipt["workload_observation"]["contract_artifact_ids"] = order
                        for event in receipt["events"]:
                            event["contract_handle"] = order.index(state)
                    self.assertEqual(app.verify(cell, value), [])

    def test_event_identity_rejects_wrong_emitter_frame_and_missing_mapping(self):
        cell = self.plan["cells"][0]
        value = self.sequence(cell)
        receipt = value["transactions"][-1]["receipt"]
        state = value["member_artifact_ids"]["state"]
        bench = value["member_artifact_ids"]["bench"]
        receipt["workload_observation"]["contract_artifact_ids"] = [bench, state]
        receipt["events"][0]["contract_handle"] = 1
        self.assertEqual(app.verify(cell, value), [])
        mutations = [
            lambda s, r: r["events"][0].update(contract_handle=0),
            lambda s, r: r["events"][0].update(contract_handle=-1),
            lambda s, r: r["events"][0].update(contract_handle=2),
            lambda s, r: r["events"][0].update(frame_id=1),
            lambda s, r: r.pop("workload_observation"),
            lambda s, r: r.update(workload_observation=None),
            lambda s, r: r["workload_observation"].pop("contract_artifact_ids"),
            lambda s, r: r["workload_observation"].update(contract_artifact_ids=[bench]),
            lambda s, r: r["workload_observation"].update(contract_artifact_ids=[bench, state, state]),
            lambda s, r: r["workload_observation"].update(contract_artifact_ids=[999, state]),
            lambda s, r: s.pop("member_artifact_ids"),
            lambda s, r: s["member_artifact_ids"].pop("state"),
            lambda s, r: s["member_artifact_ids"].update(bench=state),
            lambda s, r: s["member_artifact_ids"].update(state=True),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                changed = deepcopy(value)
                mutate(changed, changed["transactions"][-1]["receipt"])
                with self.assertRaises(ValueError):
                    app.verify(cell, changed)

    def test_formal_plan_freezes_execution_budget(self):
        profile = {"name": "e06-formal", "warmup": 0, "repetitions": 7,
                   "seeds": [0], "sequence": {"warmup_transactions": 5,
                   "measured_transactions": 2000},
                   "e06_execution": {"diagnostic_timeout_seconds": 1800,
                   "timing_timeout_seconds": 3600,
                   "calibration_max_utilization_percent": 80}}
        frozen = app.plan(profile)
        self.assertEqual(frozen["execution_budget"]["timing_timeout_seconds"], 3600)
        self.assertEqual(frozen["sampling"]["sequence"]["measured_transactions"], 2000)

    def test_transfer_cells_and_no_issuance_or_reset_request(self):
        self.assertEqual(len(self.plan["cells"]), 15)
        manifest = {"entries": {c["id"]: {"entry_id": 6} for c in self.plan["cells"]},
                    "files": {k: {"sha256": "test"} for k in ("artifacts/sensitive.bpa", "kernel.elf")}}
        with patch("workload_protocol.read", return_value=manifest):
            for c in self.plan["cells"]:
                if c["module"] != "state":
                    continue
                r = request_for(Path("/test"), self.plan, c,
                    {"seed": 0, "repetition": 0, "diagnostic": True, "cell_id": c["id"]}, "test")
                self.assertEqual(r["workload"], "application")
                self.assertEqual(r["genesis"], "existing-assets")
                self.assertEqual(r["object_count"], c["assets"])
                self.assertEqual(len(r["steps"]), c["transactions"])
                self.assertEqual(r["steps"][-1]["payload_hex"], "00000000")
                self.assertTrue(all(s["access"] == "WriteDelete" for s in r["steps"]))
                self.assertEqual(app.verify(c, self.sequence(c)), [])

    def test_oracle_rejects_conservation_owner_fee_event_and_rollback_mutations(self):
        for cell in self.plan["cells"]:
            if cell["module"] != "state":
                continue
            mutations = [
                lambda v: v["objects_before"][0].update(version=1),
                lambda v: v["transactions"][-1]["objects_after"][0].update(owner={"kind": "Account", "id": 42}),
                lambda v: v["transactions"][-1]["objects_after"][0].update(data_hex="00"*16),
                lambda v: v["transactions"][-1]["receipt"]["events"].clear(),
                lambda v: v["transactions"][-1]["receipt"]["created_objects"].append(999),
                lambda v: v["transactions"][1]["fee_settlement"].update(fee_amount=0),
                lambda v: v["transactions"][1]["gas_after"].update(balance=2**64-1),
                lambda v: v["gas_after"].update(version=0),
            ]
            if cell["recovery"]:
                mutations += [
                    lambda v: v["transactions"][1]["receipt"]["changed_objects"].append(97),
                    lambda v: v["transactions"][1]["receipt"]["events"].append({"payload_hex": "00"}),
                    lambda v: v["transactions"][1]["objects_after"][0].update(version=1),
                    lambda v: v["transactions"][1]["receipt"]["failure"].update(error_code=78),
                    lambda v: v["transactions"][1]["receipt"].update(kcalls=1),
                ]
            for mutate in mutations:
                value = self.sequence(cell)
                mutate(value)
                with self.assertRaises(ValueError):
                    app.verify(cell, value)


if __name__ == "__main__":
    unittest.main()
