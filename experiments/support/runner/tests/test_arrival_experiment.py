"""Synthetic queue timelines test validation only, never performance evidence."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from arrival_experiment import recipe, validate
from deployment_fixtures import member_publication
from t6_scan import sha


def fixture():
    req = {"cell_id": "test", "sequence_id": "s", "seed": 0, "repetition": 0, "bpa_sha256": "ab"*32, "diagnostic": False, "workload": "sensitive",
           "kernel_sha256": "k", "arrival": {"interval_ns": 10, "capacity": 1, "drain_ns": 5},
           "steps": [{"module": "state", "function": "update", "entry_id": 0, "payload_hex": "01000000",
                      "role": "measure", "resource_limit": 5000}]*3}
    record = lambda i, state, enq=None, start=None, end=None, tx=None: {
        "index": i, "scheduled_ns": 100+i*10, "attempted_ns": 100+i*10,
        "enqueued_ns": enq, "service_start_ns": start, "completed_ns": end, "transaction_id": tx, "state": state}
    gas = {"id": 90, "version": 0, "owner": 42, "balance": 2**64-1, "type_id": 7}
    before = {"id": 97, "version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": 0x80000000,
              "length": 4096, "data_hex": bytes(4096).hex(), "data_sha256": sha(bytes(4096))}
    data = (1).to_bytes(4, "little")*1024
    value = {k: req[k] for k in ("sequence_id", "cell_id", "seed", "repetition", "bpa_sha256", "kernel_sha256")}
    value.update(member_publication(req["bpa_sha256"]))
    config = bytearray(256)
    struct.pack_into("<4sIII", config, 0, b"KDC4", 4, 256, len(config))
    struct.pack_into("<Q", config, 84, 42)
    final = config.copy()
    for offset in (20, 92):
        struct.pack_into("<Q", final, offset, 1)
    value.update(diagnostic=False, deployed_type_bindings=[], activation={
        "active_hex": config.hex(), "final_hex": final.hex(),
        "deployment": {"declared_types": 2, "configuration_sha256": sha(final)}})
    value.update(terminal_status="completed", test_only=False, driver_sha256="d",
        process_instance_id="p", ledger_instance_id="p:ledger", factory_instance_id="p:factory",
        objects_before=[before], objects_after=[{**before, "version": 1, "data_hex": data.hex(), "data_sha256": sha(data)}],
        gas_before=gas, gas_after={**gas, "version": 1, "balance": gas["balance"]-10},
        arrivals={"schema": "txplane.open-arrival.v1", "plan": req["arrival"], "origin_ns": 100,
                  "deadline_ns": 125, "end_ns": 150, "peak_queue": 1, "worker_count": 1,
                  "records": [record(0, "committed", 100, 101, 150, 2),
                              record(1, "drain-expired", 110), record(2, "queue-full")]},
        transactions=[{"service_end_ns": 90, "receipt": {"raw_status": "Committed", "instruction_verification": "passed"}},
            {**req["steps"][0], "service_start_ns": 105, "service_end_ns": 150,
             "imports": [{"id": 97, "version": 0, "access": "Write"}],
             "fee_settlement": {"gas_object_id": 90, "gas_used": 10, "fee_amount": 10},
             "receipt": {"raw_status": "Committed", "failure": None, "native_instructions": 100,
                         "canonical_receipt_hex": "01", "returned_hex": (1024).to_bytes(4,"little").hex(),
                         "gas_consumed": 10, "changed_objects": [97], "created_objects": [], "deleted_objects": [], "events": []}}])
    return req, value


class ArrivalTests(unittest.TestCase):
    @patch("arrival_experiment.validate_common")
    def test_market_arrivals_validate_full_business_not_page_update(self, _):
        from test_application_market import sequence
        from application_market import cells
        req, value = fixture()
        req.update(workload="application", genesis="market")
        for step in req["steps"]:
            step.update(module="market", function="swap")
        business = sequence({**cells()[0], "args": [1], "transactions": 1})
        req["bpa_sha256"] = business["bpa_sha256"]
        value.update({k: v for k,v in business.items() if k != "transactions"})
        value["deployed_type_bindings"] = []
        value["activation"]["deployment"]["declared_types"] = 1
        row = value["transactions"][1]
        row.update({k: v for k,v in business["transactions"][1].items() if k != "receipt"})
        row.update(module="market", function="swap")
        row["receipt"].update(business["transactions"][1]["receipt"])
        for key in ("objects_before", "objects_after", "gas_before", "gas_after"):
            row[key] = None
        value["transactions"][0]["fee_settlement"] = None
        self.assertEqual(validate(value, req, "d")["completed"], 1)
        value["objects_after"][2]["version"] = 0
        with self.assertRaises(ValueError): validate(value, req, "d")

    def test_plan_freezes_independent_repeats_and_overload(self):
        self.assertEqual(len(recipe("perf")["schedule"]), 21)
        self.assertEqual(recipe("quick")["count"], 32)
        with self.assertRaises(ValueError): recipe("stress")

    @patch("arrival_experiment.validate_common")
    def test_losses_and_inflight_overrun_are_not_hidden(self, _):
        req, value = fixture()
        row = validate(value, req, "d")
        self.assertEqual(row["uncompleted"], 2)
        self.assertEqual(row["drain_overrun_ns"], 25)
        self.assertIsNone(row["p99_ns"])

    @patch("arrival_experiment.validate_common")
    def test_rejects_drift_omission_queue_and_ledger_fabrication(self, _):
        mutations = [
            lambda v: v["activation"].pop("deployment"),
            lambda v: v.pop("type_protocol"),
            lambda v: v["objects_before"][0].update(type_id=7),
            lambda v: v["arrivals"]["records"].pop(),
            lambda v: v["arrivals"]["records"][1].update(scheduled_ns=115),
            lambda v: v["arrivals"]["records"][2].update(attempted_ns=None),
            lambda v: v["arrivals"]["records"][0].update(service_start_ns=99),
            lambda v: v["arrivals"].update(peak_queue=0),
            lambda v: v["objects_after"][0].update(version=0),
            lambda v: v["gas_after"].update(balance=2**64-1),
            lambda v: v["transactions"][1]["receipt"].update(returned_hex="00000000"),
            lambda v: v["transactions"][1]["imports"][0].update(version=1),
            lambda v: v["arrivals"]["records"][2].update(state="committed"),
        ]
        for mutate in mutations:
            req, value = fixture()
            mutate(value)
            with self.assertRaises((ValueError, TypeError)):
                validate(value, req, "d")


if __name__ == "__main__":
    unittest.main()
