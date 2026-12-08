"""Synthetic oracle negatives; these are not execution or performance samples."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
import zlib
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment_fixtures import member_publication
from scale_workloads import plan, verify, guard_config, required_extra, security_specs
from t6_scan import sha


def sample(cell):
    host = {"schema": "txplane.host-work.v1", "error": None, "hcall_handlers": [], "registered_security_images": []}
    r = {"events": [], "changed_objects": [], "deleted_objects": [], "created_objects": [],
         "cross_domain_calls": 0, "returned_hex": "", "workload_observation": {
             "host_work": host, "function_invocations": {"schema": "txplane.function-invocations.v1", "error": None, "calls": []},
             "security_invocations": {"schema": "txplane.security-invocations.v1", "error": None, "calls": []}}}
    sequence = {"objects_before": [], "objects_after": [], "transactions": [{},
        {"receipt": r, "objects_before": [], "objects_after": [], "imports": []}]}
    if cell["family"] == "function-scale":
        size, count = cell["args"]
        total = 0
        for index in range(count):
            request = bytes((i+index) & 255 for i in range(size))
            digest = sha(request)
            total = (total + int.from_bytes(bytes.fromhex(digest)[:4], "little")) & 0xffffffff
            r["workload_observation"]["function_invocations"]["calls"].append({
                "module_id": 32, "kcall_id": 0x830, "status": 0, "value": 32,
                "request_hex": request.hex(), "result_hex": digest,
                "sha256": [{"hcall_id": 0x83000001, "input_hex": request.hex(), "output_hex": digest}]})
        r["returned_hex"] = total.to_bytes(4, "little").hex()
        host["hcall_handlers"] = [{"id": 0x83000001, "origin": "function", "calls": count, "handler_errors": 0,
            "successful_returns": count, "input_bytes": count*size, "output_bytes": count*32}]
    if cell["family"].startswith("security-"):
        host["registered_security_images"] = [{"module_id": 64+i} for i in range(cell["module_count"])]
        denied = cell["variant"] == "deny-last"
        for i in range(cell["binding_count"]):
            r["workload_observation"]["security_invocations"]["calls"].append({"module_id": 64+i, "input_hex":"",
                "abi_status": 0, "config_hex": guard_config(cell["config_bytes"], denied).hex(),
                "config_byte_reads": [1]*cell["config_bytes"],
                "output_hex": struct.pack("<II", 2 if denied else 1, 77 if denied else 0).hex()})
    return sequence


class ScaleTests(unittest.TestCase):
    def test_e06_formal_function_repeats_real_work_and_retains_freeze_recipe(self):
        from main import profile_config
        from e06_execution_budget import resolve
        profile = profile_config("e06-formal")
        selected = plan(profile)
        self.assertEqual(selected, plan(selected["sampling"]))
        self.assertEqual(resolve(selected, explicit=True)["timing_timeout_seconds"], 3600)
        cell = next(c for c in selected["cells"] if c["id"] == "function-b64-c1")
        self.assertEqual(cell["transactions"], 2005)
        self.assertEqual(cell["success_sequence"], {"warmup":5,"measure":2000,"order":"warmup-then-measure"})
        single = sample(cell)
        many = deepcopy(single)
        many["transactions"] = [single["transactions"][0]] + [
            {**deepcopy(single["transactions"][1]), "role": "warmup" if i < 5 else "measure"} for i in range(2005)]
        verify(cell, many, {})
        many["transactions"][-1]["receipt"]["returned_hex"] = "deadbeef"
        with self.assertRaises(ValueError):
            verify(cell, many, {})
        many = deepcopy(single)
        with self.assertRaises(ValueError):
            verify(cell, many, {})
        self.assertTrue(all(c.get("sampling_blocker") for c in selected["cells"] if c["family"] != "function-scale"))

    def setUp(self):
        self.plan = plan({"warmup": 0, "repetitions": 7, "seeds": [7]})

    def test_new_grid_has_independent_axes_and_keeps_old_grids_unchanged(self):
        from shape_workloads import plan as shapes
        from sensitive_workloads import plan as sensitive
        from main import profile_config
        self.assertEqual(len(self.plan["cells"]), 34)
        self.assertEqual(len(self.plan["schedule"]), 238)
        self.assertEqual(len(shapes(profile_config("quick"))["cells"]), 31)
        self.assertEqual(len(sensitive(profile_config("quick"))["cells"]), 66)
        for c in self.plan["cells"]:
            if c["family"] == "security-modules": self.assertEqual(c["binding_count"], 1)
            if c["family"] == "security-bindings": self.assertEqual(c["module_count"], 4)
        self.assertTrue(all(c["transactions"] == 1 for c in self.plan["cells"]))
        self.assertEqual(len(list(security_specs())), 9)
        self.assertIn("function/scale_function.txar", required_extra())

    def test_function_requires_actual_calls_lengths_hashes_and_origin(self):
        cell = next(c for c in self.plan["cells"] if c["id"] == "function-b1024-c8")
        original = sample(cell)
        verify(cell, original, {})
        for change in (
            lambda o: o["function_invocations"]["calls"].pop(),
            lambda o: o["function_invocations"]["calls"][0].update(request_hex="00"),
            lambda o: o["function_invocations"]["calls"][0]["sha256"].clear(),
            lambda o: o["function_invocations"]["calls"][0].update(result_hex="00"*32),
            lambda o: o["host_work"]["hcall_handlers"][0].update(origin="kernel"),
            lambda o: o["host_work"]["hcall_handlers"][0].update(input_bytes=64*8),
        ):
            bad = deepcopy(original)
            change(bad["transactions"][1]["receipt"]["workload_observation"])
            with self.assertRaises(ValueError): verify(cell, bad, {})

    def test_return_lengths_are_real_abi_scalars_not_large_untyped_buffers(self):
        cells = [c for c in self.plan["cells"] if c["family"] == "return-scale"]
        self.assertEqual([c["return_bytes"] for c in cells], [0, 4, 8, 16])
        for cell in cells:
            value = sample(cell)
            value["transactions"][1]["receipt"]["returned_hex"] = b"".join(
                (7+i).to_bytes(4, "little") for i in range(cell["return_bytes"]//4)).hex()
            verify(cell, value, {})
            value["transactions"][1]["receipt"]["returned_hex"] += "00"
            with self.assertRaises(ValueError): verify(cell, value, {})

    def test_batch_requires_every_object_byte_and_ledger_owner(self):
        cell = next(c for c in self.plan["cells"] if c["id"] == "batch-objects-4")
        value = sample(cell)
        value.update(member_publication())
        row = value["transactions"][1]
        r = row["receipt"]
        after = [{"id": 95+i, "version": 0, "owner": {"kind": "Address", "hex": (42).to_bytes(32, "little").hex()},
            "type_id": 0x80000000, "length": 1024, "data_hex": (bytes([i+1])*1024).hex(), "data_sha256": sha(bytes([i+1])*1024)} for i in range(4)]
        row["objects_after"] = value["objects_after"] = after
        r.update(created_objects=[o["id"] for o in after], changed_objects=[o["id"] for o in after], returned_hex=(10240).to_bytes(4,"little").hex())
        trace = [(1, 0x1100, 0x4000+i*4096+n, 1, write, i+1, 0x10000+i*4096+n)
                 for i in range(4) for write in (1,0) for n in range(1024)]
        evidence = {"schema": "txplane.user-execution.v1", "encoding": "zlib-le-u32x7-v1", "error": None,
            "row_count": len(trace), "memory_zlib_hex": zlib.compress(b"".join(struct.pack("<7I",*r) for r in trace)).hex(),
            "views": [{"id": 1,"epoch": 1,"members": [{"artifact_id": value["member_artifact_ids"]["state"],"image_base": 0x1000}]}]}
        r["workload_observation"]["user_execution"] = evidence
        manifest = {"scale_ranges": {"batch": {"rva": 0x100, "size": 4}}}
        verify(cell, value, manifest)
        for change in (
            lambda v: v["objects_after"][0].update(owner={"kind": "Account", "id": 42}),
            lambda v: v["objects_after"][0].update(version=1),
            lambda v: v["transactions"][1]["receipt"]["changed_objects"].clear(),
            lambda v: v["transactions"][1]["receipt"]["workload_observation"]["user_execution"].update(row_count=8191),
        ):
            bad = deepcopy(value); change(bad)
            with self.assertRaises(ValueError): verify(cell, bad, manifest)

    def test_frame_ancestry_distinguishes_serial_calls_from_nested_callbacks(self):
        for identity in ("serial-calls-4", "callback-edges-4"):
            cell = next(c for c in self.plan["cells"] if c["id"] == identity)
            value = sample(cell)
            value["member_artifact_ids"] = {"depth0": 100, "depth1": 101}
            serial = cell["family"] == "serial-calls"
            entry = 1 if serial else 2
            frames = [(0xffffffff,0,entry,1)] + [(0 if serial else i-1, 1 if serial or i%2 else 0,
                0 if serial else 1 if i%2 else 2, 1) for i in range(1,5)]
            history = struct.pack("<6I",int.from_bytes(b"FRMH","little"),3,5,5,0,232) + struct.pack("<32I", *([0xffffffff]*32)) + b"".join(struct.pack("<4I",*r) for r in frames)
            receipt = value["transactions"][1]["receipt"]
            prefix = 2
            for _ in range(256): prefix = (prefix*1664525+1013904223)&0xffffffff
            receipt.update(cross_domain_calls=4, returned_hex=((prefix*4&0xffffffff) if serial else 5).to_bytes(4,"little").hex())
            receipt["workload_observation"].update(contract_artifact_ids=[100,101],frame_history_hex=history.hex())
            manifest = {"entries": {identity: {"entry_id": entry}}}
            verify(cell,value,manifest)
            bad = bytearray(history); struct.pack_into("<I",bad,152+2*16,1 if serial else 0)
            receipt["workload_observation"]["frame_history_hex"] = bad.hex()
            with self.assertRaises(ValueError): verify(cell,value,manifest)

    def test_v2_flat_security_scale_and_borrowed_rejection(self):
        cell=next(c for c in self.plan['cells'] if c['id']=='security-bindings-4')
        value=sample(cell);evidence=value['transactions'][1]['receipt']['workload_observation']['security_invocations']
        evidence['schema']='txplane.security-invocations.v2'
        for call in evidence['calls']:call['borrowed']=None
        verify(cell,value,{})
        evidence['calls'][0]['borrowed']={'invocation_abi':4}
        with self.assertRaises(ValueError):verify(cell,value,{})

    def test_padding_unbound_modules_and_deny_last_cannot_fake_work(self):
        for identity in ("security-config-256-deny-last", "security-bindings-4", "security-modules-4"):
            cell = next(c for c in self.plan["cells"] if c["id"] == identity)
            original = sample(cell)
            verify(cell, original, {})
            for change in (
                lambda o: o["security_invocations"]["calls"][0]["config_byte_reads"].__setitem__(-1, 0),
                lambda o: o["security_invocations"]["calls"].pop(),
                lambda o: o["host_work"]["registered_security_images"].pop(),
                lambda o: o["security_invocations"]["calls"][0].update(output_hex="0100000000000000" if "deny" in identity else "020000004d000000"),
            ):
                bad = deepcopy(original)
                change(bad["transactions"][1]["receipt"]["workload_observation"])
                with self.assertRaises(ValueError): verify(cell, bad, {})


if __name__ == "__main__": unittest.main()
