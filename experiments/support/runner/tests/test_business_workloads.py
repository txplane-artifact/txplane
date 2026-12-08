"""Native Coin business verification tests: real-type/UID, amount conservation, change distribution, consumption, fees, and permissions.

Running: target/quick-perf-venv/bin/python -B -m unittest discover \
  -s experiments/support/runner/tests -p test_business_workloads.py
Artificial samples are only used for error variation regression and do not constitute evidence of actual TPS or successful execution of Coin commands.
"""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import business_workloads as business
from t6_scan import sha
from workload_protocol import comparable, request_for, kind
from t6_experiment import workload_kind


class BusinessTests(unittest.TestCase):
    def setUp(self):
        self.plan = business.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})

    def sequence(self, cell, diagnostic=True, deployment_gas=0):
        objects = business.initial_objects(cell)
        gas = business.initial_gas()
        economy = business.initial_economy(cell)
        sequence = {"workload_id": "business", "business_model": "native-coin-v2", "diagnostic": diagnostic,
            "business_fee_policy": {"execution_default_fee_terms_id": 1, "actual_invoke_fee_terms_id": 2,
                "native_fee_asset_type_id": 0x434F0001, "gas_price": 1, "deploy_charged": False},
            "member_artifact_ids": {"business_coin": 100}, "activation": {}, "bindings_before": [], "bindings_after": [],
            "objects_genesis": deepcopy(objects), "gas_accounts_genesis": deepcopy(gas),
            "native_economy_genesis": deepcopy(economy)}

        def charge(row, used, payer):
            bank = objects[2]
            row.update(fee_pool_before=economy["fee_pool"], registry_version_before=bank["version"],
                       system_effect_ids=[3] if used else [])
            gas[90090 - payer]["balance"] -= used
            gas[90090 - payer]["version"] += 1
            economy["fee_pool"] += used
            if used:
                data = bytearray.fromhex(bank["data_hex"])
                data[162:170] = struct.pack("<Q", economy["fee_pool"])
                bank.update(version=bank["version"] + 1, data_hex=data.hex(), data_sha256=sha(data))
            row.update(fee_pool_after=economy["fee_pool"], registry_version_after=bank["version"],
                       fee_settlement={"gas_object_id": payer, "gas_used": used, "fee_amount": used})

        deploy = {"role": "deploy", "caller": 42, "gas_payer": None, "service_end_ns": 10,
                  "receipt": {"raw_status": "Committed", "gas_consumed": deployment_gas,
                              "changed_objects": [], "created_objects": [], "deleted_objects": [], "events": []}}
        deploy.update(fee_settlement=None, fee_pool_before=0, fee_pool_after=0,
                      registry_version_before=0, registry_version_after=0, system_effect_ids=[])
        sequence.update(objects_before=deepcopy(objects), gas_accounts_before=deepcopy(gas),
                        native_economy_before=deepcopy(economy), transactions=[deploy])
        transfer = cell["variant"].startswith("transfer-")
        merge = cell["variant"] == "merge-pay"
        for i in range(8):
            actor = i % 2 if transfer else 0
            caller, payer, recipient = 42 + actor, 90090 - actor, 43 - actor
            row = {"caller": caller, "gas_payer": payer, "role": "measure", "entry_id": 0,
                "module": "business_coin", "function": cell["function"], "resource_limit": 5_000_000,
                "payload_hex": struct.pack("<I", i).hex(), "transaction_hex": business.transaction_bytes(cell, i).hex(),
                "transaction_start_ns": 20 + i * 10, "service_start_ns": 21 + i * 10,
                "service_end_ns": 22 + i * 10, "transaction_end_ns": 23 + i * 10,
                "imports": business.inputs_for(cell, i)}
            for field, value in (("objects_before", objects), ("gas_accounts_before", gas),
                                 ("native_economy_before", economy), ("bindings_before", [])):
                row[field] = deepcopy(value) if diagnostic else None
            created, deleted = [], []
            if transfer:
                amount, remaining = 1200, 0
                changed = list(range(6, 6 + cell["assets"]))
                for obj in objects:
                    if obj["id"] in changed:
                        obj["version"] += 1
                        obj["owner"] = {"kind": "Address", "hex": recipient.to_bytes(32, "little").hex()}
            else:
                amount, remaining = 120, 10000 - (80 if merge else 120) * (i + 1)
                data = business.uid(0, 6) + struct.pack("<Q", remaining)
                base = next(o for o in objects if o["id"] == 6)
                base.update(version=base["version"] + 1, data_hex=data.hex(), data_sha256=sha(data))
                if merge:
                    deleted = [7 + i]
                    objects[:] = [o for o in objects if o["id"] not in deleted]
                identity = 90091 + i
                created = [identity]
                objects.append(business.object_record(identity, business.COIN_TYPE,
                    business.uid(i + 2, 1) + struct.pack("<Q", 120),
                    {"kind": "Address", "hex": recipient.to_bytes(32, "little").hex()}))
                changed = sorted([6, identity] + deleted)
            operation = ["transfer-1", "transfer-3", "pay-change", "merge-pay"].index(cell["variant"]) + 1
            row["receipt"] = {"raw_status": "Committed", "status": "Committed", "transaction_id": i + 2,
                "failure": None, "cross_domain_calls": 0, "native_instructions": 900,
                "created_objects": created, "deleted_objects": deleted, "changed_objects": changed,
                "gas_consumed": 100 + i, "returned_hex": struct.pack("<I", amount).hex(),
                "events": [{"frame_id": 0, "contract_handle": 0, "event_type": operation,
                            "topics_hex": b"coin-business-v1".hex(),
                            "payload_hex": struct.pack("<IQQQQ", i, caller, recipient, amount, remaining).hex()}]}
            row["business_effect_ids"] = sorted(set(changed + created + deleted))
            row.update(coin_payment=amount, coin_change=remaining)
            charge(row, 100 + i, payer)
            for field, value in (("objects_after", objects), ("gas_accounts_after", gas),
                                 ("native_economy_after", economy), ("bindings_after", [])):
                row[field] = deepcopy(value) if diagnostic else None
            sequence["transactions"].append(row)
        sequence.update(objects_after=objects, gas_accounts_after=gas, native_economy_after=economy)
        return sequence

    def test_plan_and_requests_use_real_coin_not_old_generic_objects(self):
        self.assertEqual(self.plan["schema"], "txplane.business.plan.v2")
        self.assertEqual(kind(self.plan), "business")
        self.assertEqual(workload_kind(self.plan), "business")
        self.assertEqual([c["id"] for c in self.plan["cells"]], ["business-coin-transfer-1", "business-coin-transfer-3",
                                                               "business-coin-pay-change", "business-coin-merge-pay"])
        manifest = {"entries": {c["id"]: {"entry_id": index} for index, c in enumerate(self.plan["cells"])},
                    "files": {path: {"sha256": "test"} for path in ("kernel.elf", "artifacts/business_coin.bpa")}}
        with patch("workload_protocol.read", return_value=manifest):
            for cell in self.plan["cells"]:
                request = request_for(Path("/build"), self.plan, cell,
                    {"cell_id": cell["id"], "seed": 0, "repetition": 0, "diagnostic": False}, "unit-test")
                self.assertEqual(request["workload"], "business")
                self.assertEqual(request["genesis"], "business-coin")
                self.assertEqual(request["object_bytes"], 40)
                self.assertEqual(request["object_count"], cell["assets"])
                self.assertEqual(request["bpa"], "/build/handoff/artifacts/business_coin.bpa")
                self.assertEqual(len(request["steps"]), 8)
                self.assertEqual([s["payload_hex"] for s in request["steps"]], [struct.pack("<I", i).hex() for i in range(8)])
                self.assertTrue(all(s["access"] == cell["access"] for s in request["steps"]))

    def test_diagnostic_and_timing_independently_pass_native_model(self):
        for cell in self.plan["cells"]:
            for deploy_gas in (0,):
                observed = self.sequence(cell, deployment_gas=deploy_gas)
                timed = self.sequence(cell, False, deployment_gas=deploy_gas)
                self.assertEqual(business.verify(cell, observed), [])
                self.assertEqual(business.verify(cell, timed), [])
                self.assertEqual(comparable(timed), comparable(observed))

    def test_current_wire_version_is_exact_and_downgrades_are_rejected(self):
        for cell in self.plan["cells"]:
            for diagnostic in (True, False):
                value = self.sequence(cell, diagnostic)
                for row in value["transactions"][1:]:
                    self.assertEqual(bytes.fromhex(row["transaction_hex"])[:6], b"TXPL\x00\x08")
                self.assertEqual(business.verify(cell, value), [])
                raw = bytes.fromhex(value["transactions"][1]["transaction_hex"])
                corruptions = [raw[:4] + struct.pack(">H", version) + raw[6:]
                               for version in (0, 6, 7, 9, 65535)]
                corruptions += [raw[:-1], raw + b"\x00"]
                for altered in corruptions:
                    wrong = deepcopy(value)
                    wrong["transactions"][1]["transaction_hex"] = altered.hex()
                    with self.subTest(case=cell["id"], diagnostic=diagnostic, wire=altered.hex()):
                        with self.assertRaisesRegex(ValueError, "Coin trusted wire transaction"):
                            business.verify(cell, wrong)

    def test_all_cases_reject_wrong_effects_fees_authority_supply_and_timing(self):
        mutations = [
            lambda s: s.update(business_model="object-transfer-v1"),
            lambda s: s["objects_genesis"][-1].update(type_id=7),
            lambda s: s["objects_after"][-1].update(data_hex="00" * 40),
            lambda s: s["objects_after"][-1].update(data_sha256="bad"),
            lambda s: s["objects_after"][-1].update(owner={"kind": "Account", "id": 7}),
            lambda s: s["gas_accounts_after"][0].update(balance=1_000_000_000),
            lambda s: s["gas_accounts_after"][0].update(version=0),
            lambda s: s["bindings_after"].append({"contract_artifact_id": 100, "state_key": 7, "object_id": 6}),
            lambda s: s["transactions"][1].update(caller=43),
            lambda s: s["transactions"][1].update(gas_payer=90089),
            lambda s: s["transactions"][1]["fee_settlement"].update(fee_amount=0),
            lambda s: s["transactions"][1]["receipt"]["created_objects"].append(999),
            lambda s: s["transactions"][1]["receipt"]["deleted_objects"].append(6),
            lambda s: s["transactions"][1]["receipt"]["changed_objects"].append(3),
            lambda s: s["transactions"][1]["receipt"]["events"].clear(),
            lambda s: s["transactions"][1]["receipt"]["events"][0].update(contract_handle=1),
            lambda s: s["transactions"][1]["receipt"]["events"][0].update(frame_id=1),
            lambda s: s["transactions"][1]["receipt"].update(returned_hex="00000000"),
            lambda s: s["transactions"][1].update(transaction_start_ns=22),
            lambda s: s["transactions"][2].update(transaction_start_ns=20),
            lambda s: s["member_artifact_ids"].update(injected=200),
            lambda s: s["transactions"][1].update(transaction_hex="00"),
            lambda s: s["native_economy_after"].update(initial_supply=1),
            lambda s: s["native_economy_after"].update(fee_pool=0),
            lambda s: s["transactions"][1].update(fee_pool_after=0),
            lambda s: s["transactions"][1].update(registry_version_after=0),
            lambda s: s["transactions"][1].update(system_effect_ids=[]),
            lambda s: s["transactions"][1].update(business_effect_ids=[]),
            lambda s: s["transactions"][1].update(coin_payment=0),
            lambda s: s["transactions"][1].update(coin_change=1),
            lambda s: s["transactions"][0].update(fee_settlement={"gas_object_id": 90, "gas_used": 0, "fee_amount": 0}),
        ]
        for cell in self.plan["cells"]:
            for diagnostic in (True, False):
                for index, mutate in enumerate(mutations):
                    value = self.sequence(cell, diagnostic)
                    mutate(value)
                    with self.subTest(case=cell["id"], diagnostic=diagnostic, mutation=index):
                        with self.assertRaises(ValueError):
                            business.verify(cell, value)

    def test_fee_policy_distinguishes_shared_default_and_actual_native_terms(self):
        for cell in self.plan["cells"]:
            for diagnostic in (True, False):
                for field, wrong in (("execution_default_fee_terms_id", 2), ("actual_invoke_fee_terms_id", 1),
                                     ("native_fee_asset_type_id", 7), ("gas_price", 2), ("deploy_charged", True)):
                    value = self.sequence(cell, diagnostic)
                    value["business_fee_policy"][field] = wrong
                    with self.subTest(case=cell["id"], diagnostic=diagnostic, field=field):
                        with self.assertRaisesRegex(ValueError, "fee policy"):
                            business.verify(cell, value)
                value = self.sequence(cell, diagnostic)
                del value["business_fee_policy"]
                with self.assertRaisesRegex(ValueError, "fee policy"):
                    business.verify(cell, value)

    def test_change_and_merge_effects_and_net_supply(self):
        for cell in self.plan["cells"][2:]:
            sample = self.sequence(cell)
            coins = [o for o in sample["objects_after"] if o["type_id"] == business.COIN_TYPE]
            self.assertEqual(len(coins), 9)
            self.assertEqual([o["id"] for o in coins], [6] + list(range(90091, 90099)))
            expected = 9360 if cell["variant"] == "merge-pay" else 9040
            self.assertEqual(struct.unpack_from("<Q", bytes.fromhex(coins[0]["data_hex"]), 32)[0], expected)
            self.assertEqual(coins[0]["version"], 8)
            for i, coin in enumerate(coins[1:]):
                self.assertEqual(bytes.fromhex(coin["data_hex"]), business.uid(i + 2, 1) + struct.pack("<Q", 120))
                self.assertEqual(coin["version"], 0)
            self.assertEqual(sample["native_economy_after"]["fee_pool"], sum(range(100, 108)))
            business.verify_conservation(sample["objects_after"], sample["gas_accounts_after"], sample["native_economy_after"])

    def test_conservation_rejects_balanced_hash_but_invented_coin_value(self):
        sample = self.sequence(self.plan["cells"][2], False)
        coin = sample["objects_after"][-1]
        data = bytes.fromhex(coin["data_hex"])[:32] + struct.pack("<Q", 121)
        coin.update(data_hex=data.hex(), data_sha256=sha(data))
        with self.assertRaisesRegex(ValueError, "conservation"):
            business.verify_conservation(sample["objects_after"], sample["gas_accounts_after"], sample["native_economy_after"])

    def test_stale_input_and_wrong_fee_version_are_rejected(self):
        for cell in self.plan["cells"]:
            sequence = self.sequence(cell)
            sequence["transactions"][2]["imports"][0]["version"] = 0
            with self.assertRaises(ValueError):
                business.verify(cell, sequence)
            sequence = self.sequence(cell, False)
            raw = bytearray.fromhex(sequence["transactions"][1]["transaction_hex"])
            raw[43:51] = (0).to_bytes(8, "big")
            sequence["transactions"][1]["transaction_hex"] = raw.hex()
            with self.assertRaises(ValueError):
                business.verify(cell, sequence)

    def test_timing_rejects_full_diagnostic_snapshots(self):
        for cell in self.plan["cells"]:
            value = self.sequence(cell, False)
            value["transactions"][1]["native_economy_before"] = business.initial_economy(cell)
            with self.assertRaises(ValueError):
                business.verify(cell, value)

    def test_plan_rejects_unfrozen_sampling(self):
        for profile in ({"warmup": 1, "repetitions": 1, "seeds": [0]},
                        {"warmup": False, "repetitions": 1, "seeds": [0]},
                        {"warmup": 0, "repetitions": 0, "seeds": [0]},
                        {"warmup": 0, "repetitions": 1, "seeds": [0, 0]}):
            with self.assertRaises(ValueError):
                business.plan(profile)

    def test_coin_entry_does_not_accept_old_object_adapter_authority(self):
        for cell in self.plan["cells"]:
            entry = {"name": cell["function"], "entry_id": 0, "parameters": ["u32"], "returns": ["u32"],
                     "rva_symbol": "__txplane_domain_entry", "object_slots": []}
            metadata = {"entries": [entry]}
            self.assertEqual(business.entry_metadata(metadata, cell), entry)
            changed = deepcopy(metadata)
            changed["entries"][0]["object_slots"] = [{"source": "domain_bound", "bound_state_key": 1}]
            with self.assertRaises(ValueError):
                business.entry_metadata(changed, cell)
            changed = deepcopy(metadata)
            changed["bound_objects"] = [{"object_id": 6}]
            with self.assertRaises(ValueError):
                business.entry_metadata(changed, cell)


if __name__ == "__main__":
    unittest.main()
