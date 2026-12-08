"""Small independent model checks. Synthetic data is not performance evidence."""
from pathlib import Path
from copy import deepcopy
import struct
import sys
import unittest
import zlib
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment_fixtures import member_publication
from shape_workloads import plan, compute, access_plan, updated_object, verify
from execution_protocol import configuration, select_loop
from t6_scan import sha


def scan_fixture(mode):
    """Synthetic ELF/trace layout for oracle negatives, never perf evidence."""
    cell = next(c for c in plan({"warmup": 0, "repetitions": 1, "seeds": [7]})["cells"]
                if c["family"] == "imported-memory" and c["pages"] == 1 and c["modes"] == [mode])
    before = {"id": 97, "version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": 0x80000000,
              "length": 4096, "data_hex": bytes(4096).hex(), "data_sha256": sha(bytes(4096))}
    result, data, accesses = access_plan(1, mode, bytes(4096))
    rows = [(1, 0x1100, 0x9000, 4, 1, 123, 0xa000)]
    rows += [(1, 0x1108 if s else 0x1104, 0x2000+a, w, s, x, 0x3000+a) for a, w, s, x in accesses]
    rows += [(1, 0x110c, 0x9000, 4, 0, 123, 0xa000)]
    publication = member_publication()
    evidence = {"schema": "txplane.user-execution.v1", "encoding": "zlib-le-u32x7-v1", "error": None,
                "views": [{"id": 1, "epoch": 1, "members": [{"artifact_id": publication["member_artifact_ids"]["state"], "image_base": 0x1000}]}]}
    after = updated_object(before, data, mode)
    row = {"objects_before": [before], "objects_after": [after], "payload_hex": mode.to_bytes(4, "little").hex(),
           "imports": [{"id": 97, "version": 0, "access": "Write"}], "receipt": {
               "returned_hex": result.to_bytes(4, "little").hex(), "events": [], "created_objects": [],
               "deleted_objects": [], "cross_domain_calls": 0, "changed_objects": [97] if mode >= 2 else [],
               "workload_observation": {"user_execution": evidence}}}
    sequence = {**publication, "objects_before": [before], "objects_after": [after], "transactions": [{}, row]}
    manifest = {"shape_ranges": {"object_scan": {"rva": 0x100, "size": 16},
                                 "object_scan_words": [0x00112023, 0x0005a503, 0x00a5a023, 0x00012083]}}
    return cell, sequence, manifest, rows


def pack_trace(sequence, rows):
    evidence = sequence["transactions"][1]["receipt"]["workload_observation"]["user_execution"]
    evidence.update(row_count=len(rows), memory_zlib_hex=zlib.compress(b"".join(struct.pack("<7I", *r) for r in rows)).hex())


class ShapeTests(unittest.TestCase):
    def test_frozen_shapes_and_dimension_counts(self):
        value = plan({"warmup": 0, "repetitions": 7, "seeds": [7]})
        self.assertEqual(len(value["cells"]), 31)
        self.assertEqual(len(value["schedule"]), 217)
        self.assertEqual(len({c["id"] for c in value["cells"]}), 31)
        self.assertEqual(sum(c["transactions"] for c in value["cells"]), 52)
        self.assertTrue(all(c["id"] in value["report_policy"]["cells"] for c in value["cells"]))

    def test_xorshift_and_expansion_do_not_fold_to_constant(self):
        self.assertEqual(compute(1, 0, 7), 1892583)
        self.assertEqual(compute(1, 3, 7), compute(8, 0, 7))
        self.assertEqual(compute(1, 1, 7), 0)
        self.assertNotEqual(compute(1000, 2, 7), compute(1000, 2, 8))

    def test_rw_read_same_store_and_increment_have_distinct_access_shapes(self):
        source = bytes(4096)
        read_sum, read_bytes, read = access_plan(1, 1, source)
        same_sum, same_bytes, stores = access_plan(1, 3, source)
        self.assertEqual((read_sum, read_bytes), (same_sum, same_bytes))
        self.assertEqual(len(read), 1024)
        self.assertEqual(len(stores), 2048)
        self.assertEqual(len({r[0] for r in read}), 1024)
        total, updated, _ = access_plan(1, 2, source)
        self.assertEqual(total, 1024)
        self.assertEqual(updated, b'\x01\x00\x00\x00' * 1024)
        total, sparse, trace = access_plan(4, 4, bytes(4*4096))
        self.assertEqual(total, 4)
        self.assertEqual({r[0] // 4096 for r in trace}, {0, 1, 2, 3})

    def test_formal_loop_does_not_switch_metrics_strategy(self):
        config = configuration()
        select_loop(config, "formal-specialized-quiet")
        self.assertEqual(config["engine"]["vm_logging"], "quiet")
        self.assertEqual(config["engine"]["execution_strategy"], "ComplianceFocused")
        with self.assertRaises(ValueError): select_loop(config, "dense-fast")

    def test_version_follows_actual_stores_not_rw_import_or_byte_difference(self):
        obj = {"id": 97, "version": 0, "data_hex": bytes(4096).hex()}
        versions = []
        for mode in (2, 0, 3, 4, 1, 2, 0, 3):
            _, data, _ = access_plan(1, mode, bytes.fromhex(obj["data_hex"]))
            obj = updated_object(obj, data, mode)
            versions.append(obj["version"])
        self.assertEqual(versions, [1, 1, 2, 3, 3, 4, 4, 5])

    def test_imported_trace_rejects_missing_stores_spills_and_wrong_order(self):
        cell, sequence, manifest, rows = scan_fixture(3)
        pack_trace(sequence, rows)
        verify(cell, sequence, manifest)
        for bad in (rows[:2] + rows[3:], rows[:-1], rows + rows[-1:],
                    rows[:1] + list(reversed(rows[1:-1])) + rows[-1:]):
            altered = deepcopy(sequence)
            pack_trace(altered, bad)
            with self.assertRaises(ValueError): verify(cell, altered, manifest)

    def test_imported_reads_and_same_value_stores_require_different_effects(self):
        for mode in (0, 1, 3):
            cell, sequence, manifest, rows = scan_fixture(mode)
            pack_trace(sequence, rows)
            verify(cell, sequence, manifest)
            sequence["transactions"][1]["receipt"]["changed_objects"] = [] if mode == 3 else [97]
            with self.assertRaises(ValueError): verify(cell, sequence, manifest)


if __name__ == "__main__": unittest.main()
