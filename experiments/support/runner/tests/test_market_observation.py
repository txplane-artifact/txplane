from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from copy import deepcopy
import struct
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment_fixtures import member_publication
from market_observation import cases, steps, wallet_id, request, validate, object_value, protect_output
from application_market import initial_objects, member_ids


class MarketObservationTests(unittest.TestCase):
    def test_output_cannot_change_frozen_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/"build").mkdir()
            with self.assertRaisesRegex(ValueError, "outside frozen"):
                protect_output(root/"build/new-plan", root/"build")
            (root/"alias").symlink_to(root/"build", target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "outside frozen"):
                protect_output(root/"alias/new-run", root/"build")
            protect_output(root/"new-plan", root/"build")

    def test_independent_business_model_rejects_balance_record_and_fee_mutations(self):
        # Two swaps after warmup, each with a retained non-asset record. This
        # synthetic fixture tests the oracle only, never supplies timing data.
        req = request({"cases": cases(), "inputs": {"bpa_sha256": "00"*32}}, "growth-1", 0, True)
        assets = initial_objects("market", 0x80000000)
        gas = {"id":90, "version":0, "balance":2**64-1, "owner":42, "type_id":7}
        value = {**member_publication(req["bpa_sha256"], market=True), "objects_before":deepcopy(assets),
                 "gas_before":deepcopy(gas), "transactions":[{}]}
        for i in range(3):
            row = {"objects_before":deepcopy(assets), "gas_before":deepcopy(gas),
                   "imports":[{"id":97,"version":i,"access":"Write"}],
                   "fee_settlement":{"gas_object_id":90,"gas_used":100,"fee_amount":100}}
            assets[:3] = [object_value(97, [101+i,1197-3*i], version=i+1, type_id=0x80000000),
                object_value(98,[599-i,2003+3*i],owner={"kind":"Contract","id":100},version=i+1, type_id=0x80000000),
                object_value(99,[100,50,2,i+1],owner={"kind":"Contract","id":100},version=i+1, type_id=0x80000000)]
            created = [1000+i] if i else []
            if created: assets.append(object_value(created[0],[1+(1<<32)],owner={"kind":"Contract","id":100}, type_id=0x80000000))
            gas.update(version=i+1, balance=2**64-1-100*(i+1))
            row.update(objects_after=deepcopy(assets), gas_after=deepcopy(gas), receipt={
                "transaction_id":i+2,"gas_consumed":100,"deleted_objects":[],"created_objects":created,
                "changed_objects":[97,98,99]+created,"returned_hex":"01000000", "events":[{
                    "frame_id":0,"contract_handle":0,"event_type":2,"topics_hex":"",
                    "payload_hex":struct.pack("<QQQQQ",0,1,3,1,100).hex()}]})
            value["transactions"].append(row)
        value.update(objects_after=assets,gas_after=gas)
        with patch("market_observation.validate_sequence"):
            self.assertEqual(validate(req,value,"driver")[-1]["objects"],5)
            for edit in (lambda v: v["objects_after"][0].update(version=0),
                         lambda v: v["transactions"][2]["receipt"].update(created_objects=[]),
                         lambda v: v["transactions"][1]["fee_settlement"].update(fee_amount=0),
                         lambda v: v["transactions"][2]["objects_after"][-1].update(owner={"kind":"Account","id":42})):
                wrong = deepcopy(value); edit(wrong)
                with self.assertRaises(ValueError): validate(req,wrong,"driver")

    def test_working_set_not_repeated_single_wallet(self):
        for population in (1, 4, 16, 64):
            fixed = steps(cases()[f"fixed-{population}"])
            growth = steps(cases()[f"growth-{population}"])
            self.assertEqual(len(fixed), 1+population*2)
            self.assertEqual({s["object_index"] for s in fixed}, set(range(population)))
            self.assertTrue(all(s["function"] == "swap_and_record" for s in growth[1:]))
            self.assertTrue(all(s["function"] == "swap" for s in fixed))
            self.assertFalse({wallet_id(i) for i in range(population)} & {90, 91, 98, 99, 100})

    def test_reference_has_same_warmup_and_all_four_followups(self):
        control = steps(cases()["control-1"])
        self.assertEqual(control[1]["function"], "observe")
        for mode in ("early", "late", "oog"):
            mixed = steps(cases()[mode+"-1"])
            self.assertEqual(control[:1]+control[2:], mixed[:1]+mixed[2:])
            self.assertEqual(len(mixed[2:]), 4)
            self.assertTrue(all(s["role"] == "recovery" for s in mixed[2:]))

    def test_stages_only_in_separate_diagnostic_process(self):
        spec = {"cases": cases(), "inputs": {}}
        timed, diag = (request(spec, "fixed-4", 0, d) for d in (False, True))
        self.assertNotEqual(timed["sequence_id"], diag["sequence_id"])
        self.assertNotIn("host_stage_probe", timed["execution"]["configuration"])
        self.assertNotIn("host_stage_probe", diag["execution"]["configuration"])
        stage = request(spec, "fixed-4", 0, "stages")
        self.assertFalse(stage["diagnostic"])
        self.assertEqual(stage["execution"]["configuration"]["host_stage_probe"], "coarse-v1")


if __name__ == "__main__": unittest.main()
