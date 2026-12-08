"""Synthetic fixed-fixture mutations, never performance evidence."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment_fixtures import member_publication
import application_market as market
import application_workloads as app
from t6_scan import sha
from workload_protocol import request_for


def sequence(cell):
    # Explicit expected post-states, independent of the production oracle.
    assets = market.initial_objects(cell["genesis"], 0x80000000)
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    value = {**member_publication("00"*32, market=True), "objects_before": deepcopy(assets),
             "gas_before": deepcopy(gas), "transactions": [{"fee_settlement": None}]}
    for index in range(cell["transactions"]):
        rejected = index == 0 and cell["expected"] != "Committed"
        function = cell["recovery_function"] if index and cell["recovery"] else cell["function"]
        row = {"objects_before": deepcopy(assets), "gas_before": deepcopy(gas),
               "imports": [{"id": 97, "version": assets[0]["version"], "access": "Write"}],
               "fee_settlement": {"gas_object_id": 90, "gas_used": 100, "fee_amount": 100}}
        receipt = {"raw_status": "Rejected(InvalidEffect)" if rejected else "Committed",
                   "gas_consumed": 100, "created_objects": [], "deleted_objects": [], "changed_objects": [],
                   "returned_hex": "", "events": [], "failure": None}
        if rejected:
            message = (b"market writes rollback" if cell["expected"] == "Deny77" else
                       b"market request rejected" if cell["genesis"] == "market" else b"position is healthy")
            receipt["failure"] = {"kind": "UserPanic", "error_code": int(cell["expected"][4:]), "message_hex": message.hex()}
        else:
            debt = 40 if cell["genesis"] == "market-healthy" else 100
            collateral = 75 if cell["genesis"] == "market-boundary" else 50
            if function == "liquidate":
                values = [(111, 1180), (589, 2020), (80, 39, 2, 0)]
                event, returned = (1, 11, 20, 0, 80), 11
            else:
                values = [(110, 1179), (590, 2021), (debt, collateral, 2, 1)]
                event, returned = (0, 10, 21, 1, debt), 10
                if cell["args"] == [1]:
                    n = index+1
                    values = [(100+n, 1200-3*n), (600-n, 2000+3*n), (100, 50, 2, n)]
                    event, returned = (0, 1, 3, 1, 100), 1
            for asset, words in zip(assets, values):
                data = struct.pack("<"+"Q"*len(words), *words)
                asset.update(version=asset["version"]+1, data_hex=data.hex(), data_sha256=sha(data))
            receipt.update(changed_objects=[97, 98, 99], returned_hex=struct.pack("<I", returned).hex(),
                           events=[{"frame_id": 0, "contract_handle": 0, "event_type": 2,
                                    "topics_hex": "", "payload_hex": struct.pack("<5Q", *event).hex()}])
        gas.update(version=gas["version"]+1, balance=gas["balance"]-100)
        row.update(receipt=receipt, objects_after=deepcopy(assets), gas_after=deepcopy(gas))
        value["transactions"].append(row)
    value.update(objects_after=assets, gas_after=gas)
    return value


class MarketTests(unittest.TestCase):
    def test_scaled_workload_is_one_ledger_not_repeated_genesis(self):
        for cell in market.scale_cells():
            value = sequence(cell)
            market.verify(cell, value)
            self.assertEqual(value["objects_after"][0]["version"], cell["transactions"])
            value["transactions"][2]["objects_before"] = deepcopy(value["objects_before"])
            with self.assertRaises(ValueError): market.verify(cell, value)

    def test_fixed_business_cases_do_not_invent_scaling_curves(self):
        plan = app.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        for cell in market.cells():
            policy = plan["report_policy"]["cells"][cell["id"]]
            self.assertEqual(policy["scales"], [])
            self.assertIsNone(policy["baseline_cell"])

    def test_all_seven_schedules_and_authority(self):
        plan = app.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        manifest = {"entries": {c["id"]: {"entry_id": i} for i, c in enumerate(plan["cells"])},
                    "files": {k: {"sha256": "test"} for k in ("artifacts/market.bpa", "kernel.elf")}}
        self.assertEqual(len(market.cells()), 7)
        for cell in market.cells():
            self.assertEqual(app.verify(cell, sequence(cell)), [])
            with patch("workload_protocol.read", return_value=manifest):
                request = request_for(Path("/test"), plan, cell,
                    {"seed": 0, "repetition": 0, "diagnostic": True, "cell_id": cell["id"]}, "test")
            self.assertTrue(request["bpa"].endswith("artifacts/market.bpa"))
            self.assertEqual(request["genesis"], cell["genesis"])
            self.assertEqual(len(request["steps"]), cell["transactions"])
            self.assertTrue(all(s["access"] == "Write" for s in request["steps"]))
            if cell["recovery"]:
                self.assertEqual(request["steps"][-1]["function"], cell["recovery_function"])
                self.assertEqual(request["steps"][-1]["payload_hex"], cell["recovery_payload_hex"])

    def test_model_rejects_wrong_asset_fee_event_authority_and_rollback(self):
        for cell in market.cells():
            mutations = [
                lambda v: v["objects_before"][1].update(owner={"kind": "Account", "id": 42}),
                lambda v: v["transactions"][-1]["objects_after"][0].update(data_hex="00"*16),
                lambda v: v["transactions"][-1]["objects_after"][2].update(version=0),
                lambda v: v["transactions"][-1]["objects_after"][1].update(owner={"kind": "Account", "id": 42}),
                lambda v: v["transactions"][-1]["receipt"]["events"].clear(),
                lambda v: v["transactions"][-1]["receipt"]["created_objects"].append(900),
                lambda v: v["transactions"][-1]["receipt"].update(returned_hex="00000000"),
                lambda v: v["transactions"][1]["imports"].append({"id": 98, "version": 0, "access": "Write"}),
                lambda v: v["transactions"][1]["fee_settlement"].update(fee_amount=0),
                lambda v: v["gas_after"].update(balance=2**64-1),
            ]
            if cell["recovery"]:
                mutations += [
                    lambda v: v["transactions"][1]["objects_after"][1].update(version=1),
                    lambda v: v["transactions"][1]["receipt"]["changed_objects"].append(97),
                    lambda v: v["transactions"][1]["receipt"]["events"].append({}),
                    lambda v: v["transactions"][1]["receipt"]["failure"].update(error_code=79),
                ]
            for mutate in mutations:
                value = sequence(cell)
                mutate(value)
                with self.assertRaises(ValueError):
                    market.verify(cell, value)


if __name__ == "__main__":
    unittest.main()
