"""Independent synthetic wire/observation mutations; not E03 execution evidence."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_oracle import (canonical_receipt, frames, physical, parse_symbols, business_calls,
                           verify, RESET_COUNTS)
from domain_workloads import case, encoded as compact_json
from execution_protocol import execution_request, TIMING_POLICY, workload_capabilities
from t6_scan import encoded, sha


def history(rows=((0xffffffff, 0, 0, 1),), slots=None):
    return (struct.pack("<6I", 0x484d5246, 3, len(rows), len(rows), 0, 152 + 16*len(rows))
            + struct.pack("<32I", *(slots or [0xffffffff] * 32))
            + b"".join(struct.pack("<4I", *r) for r in rows)).hex()


def wire(row, fee=None, reject=None):
    """Small test-only RCPT encoder, separate from the production decoder."""
    num = lambda n, size: n.to_bytes(size, "big")
    blob = lambda b: num(len(b), 4) + b
    vector = lambda rows: num(len(rows), 4) + b"".join(rows)
    result = b"RCPT\x00\x01" + num(row["transaction_id"], 8)
    result += b"\x01" if reject is None else b"\x02" + num(reject, 2)
    result += b"\x03"
    for name in ("changed_objects", "created_objects", "deleted_objects"):
        result += vector([num(n, 8) for n in row[name]])
    result += vector([blob(bytes.fromhex(s)) for s in row["events_hex"]])
    result += vector([num(e["frame_id"], 4) + num(e["contract_handle"], 4) + num(e["event_type"], 4)
                      + blob(bytes.fromhex(e["topics_hex"])) + blob(bytes.fromhex(e["payload_hex"])) for e in row["events"]])
    result += b"\x00"  # synthetic successful receipt has no failure
    result += b"\x00" if fee is None else b"\x01" + b"".join(num(n, 8) for n in fee)
    result += b"\x03"
    for name in ("native_instructions", "gas_consumed", "kcalls", "hcalls", "copied_bytes", "cross_domain_calls", "peak_memory_bytes"):
        result += num(row[name], 8)
    return result + vector([blob(s.encode()) for s in row["trace"]])


def route_evidence(value, calls=((3, 4),)):
    """Synthetic completed adapter calls; body entries below remain tail jumps."""
    for view_id, count in calls:
        view = next(v for v in value["user_execution"]["views"] if v["id"] == view_id)
        base = view["members"][0]["image_base"]
        edge = dict(view_id=view_id, source_pc=base+12, target_pc=base+48)
        value["user_control_transfers"]["rows"].append(dict(edge, rd=1, count=count))
        value["user_control_transfers"]["call_spans"].append(dict(edge, completed_count=count,
                                                                  total_ns=count*100, max_ns=100))
    return value


def observed():
    members = [dict(artifact_id=100+i, member_index=i, member_base_offset=4096+i*20480,
                    code_bytes=64, rodata_bytes=0, data_bytes=4096, heap_bytes=4096, stack_bytes=4096,
                    initial_sp_offset=4096+(i+1)*20480, group_import_count=1) for i in range(3)]
    return route_evidence(dict(schema="txplane.workload.observation.v1", frame_history_hex=history(),
        peak_allocator_reserved_bytes=65536, peak_allocator_scope="synthetic explicit scope",
        domain_layouts=[dict(domain_id=0, domain_load_handle=1, domain_span=65536, link_span=4096,
                            link_binding_count=2, load_member_set=[0, 1, 2], members=members)],
        user_execution=dict(schema="txplane.user-execution.v1", encoding="zlib-le-u32x7-v1", error=None,
            oog=None, row_count=0, memory_zlib_hex=zlib.compress(b"").hex(),
            views=[dict(id=3, slot_id=0, slot_base=0, load_handle=1, initial_pte_count=14,
                        members=[dict(artifact_id=m["artifact_id"], member_index=m["member_index"],
                                      image_base=m["member_base_offset"]) for m in members])]),
        user_control_transfers=dict(error=None, call_spans=[], rows=[
            dict(view_id=3, source_pc=4112, target_pc=24592, rd=0, count=2),
            dict(view_id=3, source_pc=4120, target_pc=45072, rd=0, count=2)])))


SYMBOLS = {"e03_a": {"a": dict(offset=16, size=16), "pointer_probe": dict(offset=32, size=16),
                      "route": dict(offset=48, size=16)},
           "e03_b": {"b": dict(offset=16, size=16), "route": dict(offset=48, size=16)},
           "e03_c": {"c": dict(offset=16, size=16), "route": dict(offset=48, size=16)}, "e03_x": {}}
MEMBERS = dict(e03_a=100, e03_b=101, e03_c=102, e03_x=103)


def receipt(identity, trace=(), business=False):
    row = dict(transaction_id=identity, status="Committed", raw_status="Committed",
        changed_objects=[97] if business else [], created_objects=[], deleted_objects=[],
        events_hex=["38000000"] if business else [], events=[dict(frame_id=0, contract_handle=0, event_type=3,
            topics_hex="", payload_hex="38000000")] if business else [], failure=None,
        native_instructions=10 if business else 0, gas_consumed=10 if business else 0,
        kcalls=2 if business else 0, hcalls=2 if business else 0, copied_bytes=0, cross_domain_calls=0,
        peak_memory_bytes=1 << 32, trace=list(trace), object_effect_count=int(business),
        returned_hex="38000000" if business else "")
    row["canonical_receipt_hex"] = wire(row, (90, 10, 10) if business else None).hex()
    return row


def sequence():
    c = case("group", "functional", 0)
    request = dict(execution=execution_request("synthetic-sequence", diagnostic=True), probe="trace",
        temperature="warm", measured_transactions=1, warmup_transactions=0, recovery=False,
        sequence_id="synthetic-sequence", cell_id=c["id"], command=c["command"], access=c["access"],
        declared_members=c["declared_members"], bpa_sha256="b"*64, kernel_sha256="c"*64, resource_limit=5_000_000)
    before = dict(object_id=97, object_version=0, object_owner="Account(42)", object_type_id=1,
        object_hex=(bytes(4095)+b"\x07").hex(), gas_version=0, gas_balance=1000000)
    after = before | dict(object_version=1, object_hex=(b"\x38\0\0\0" + bytes(4091) + b"\x07").hex(),
                           gas_version=1, gas_balance=999990)
    trace = ["txplane-workload-observation-v1;"+json.dumps(observed()), "txplane-suite4-result-v1;returned=38000000"]
    transactions = [dict(role="deploy", instance_id="one", service_start_ns=1, service_end_ns=10,
                         cpu_ns=8, receipt=receipt(1)),
                    dict(role="measure", instance_id="one", service_start_ns=11, service_end_ns=30,
                         cpu_ns=18, command=c["command"], state_before=before, state_after=after,
                         receipt=receipt(2, trace, True), cleanup=dict(vm=[dict(transaction_id=2, kind="Reclaimed",
                             sequence=10,
                             reset_counts=[[name, 0] for name in sorted(RESET_COUNTS)], released_views=[3],
                             view_invalidated=[True])], host=[dict(transaction_id=2, kind="CleanupFinish")]))]
    for i, row in enumerate(transactions):
        row.update(logical_operation_id=f"synthetic-sequence:tx:{i}", attempt_id=1)
    value = dict(schema="txplane.measurement.sequence.v2", workload_id="W-DOMAIN-TRADEOFF",
        configuration=request["execution"]["configuration"], execution_request=request["execution"],
        request_sha256=sha(encoded(request)), capabilities=workload_capabilities("domain"), timing_policy=TIMING_POLICY,
        backend="TxPlaneRv32", fallback_count=0, test_only=False, terminal_status="completed", driver_sha256="d"*64,
        bpa_sha256="b"*64, kernel_sha256="c"*64, resource_limit=5_000_000,
        sequence_id=request["sequence_id"], cell_id=c["id"], declared_members=c["declared_members"], members=MEMBERS,
        instances=[dict(instance_id="one", factory_instance_id="factory", ledger_instance_id="ledger",
                        state_before=before, state_after=after, pending_transactions_after=0)],
        measure_start_ns=11, measure_end_ns=30, transactions=transactions)
    return value, request, c


def snapshot_sequence(samples=2):
    value, request, _ = sequence()
    selected = case("group", "deployment", "group", temperature="cold")
    request.update(execution=execution_request(request["sequence_id"], diagnostic=False), probe="off",
                   cold_setup="ledger-snapshot", temperature="cold", measured_transactions=samples,
                   cell_id=selected["id"])
    value.update(configuration=request["execution"]["configuration"], execution_request=request["execution"],
                 request_sha256=sha(encoded(request)), cell_id=selected["id"], process_instance_id="snapshot-process",
                 cold_setup="ledger-snapshot", timing_policy=dict(TIMING_POLICY,
                     excluded_roles=["deploy", "warmup", "recovery", "seed-deploy"],
                     serialization="after-sequence; seed receipt digest before measurements"))
    before = dict(value["instances"][0]["state_before"], gas_balance=(1 << 64) - 1)
    after = dict(value["instances"][0]["state_after"], gas_balance=(1 << 64) - 11)
    seed_tx = value["transactions"][0]
    seed_tx.update(role="seed-deploy", instance_id="snapshot-process:seed")
    seed = dict(schema="txplane.domain-cold-seed.v1", instance_id=seed_tx["instance_id"],
        bpa_sha256=request["bpa_sha256"], kernel_sha256=request["kernel_sha256"], deployment_transaction_id=1,
        deployment_receipt_sha256=sha(bytes.fromhex(seed_tx["receipt"]["canonical_receipt_hex"])),
        state_before=deepcopy(before), state_after=deepcopy(before), state_sha256=sha(compact_json(before)),
        preparation_build_counts=[0, 0], snapshot_verification="producer-LedgerSnapshot-Eq")
    seed["seed_sha256"] = sha(compact_json(seed))
    value["initialization_seed"] = seed
    observed_off = observed()
    observed_off.update(user_execution=None, user_control_transfers=None)
    trace = ["txplane-workload-observation-v1;" + json.dumps(observed_off),
             "txplane-suite4-result-v1;returned=38000000",
             "txplane-suite4-cache-v1;cache_hits=0;cache_misses=4;parse_ns=3;prelink_ns=7"]
    transactions, instances = [seed_tx], []
    for index in range(samples):
        identity = f"snapshot-process:instance:{index}"
        row = receipt(2 * (index + 1), trace, True)
        row["cache"] = dict(cache_hits=0, cache_misses=4, parse_ns=3, prelink_ns=7)
        transactions.append(dict(role="measure", instance_id=identity, receipt=row, cpu_ns=18,
            logical_operation_id=f'{request["sequence_id"]}:tx:{index+1}', attempt_id=1,
            service_start_ns=11 + 20 * index, service_end_ns=30 + 20 * index,
            command=selected["command"], state_before=None, state_after=None))
        instances.append(dict(instance_id=identity, factory_instance_id=identity + ":factory",
            ledger_instance_id=identity + ":ledger", state_before=deepcopy(before), state_after=deepcopy(after),
            measurement_start_state=deepcopy(before), pending_transactions_after=0,
            initialization=dict(mode="ledger-snapshot", seed_sha256=seed["seed_sha256"], snapshot_equal=True,
                preparation_build_counts=[0, 0], factory_engine_counts=[0, 0],
                factory_image_page_counts=[0, 0, 0], factory_module_links=0)))
    value.update(transactions=transactions, instances=instances, measure_end_ns=transactions[-1]["service_end_ns"])
    return value, request, selected


class FrameHistoryV3Tests(unittest.TestCase):
    def test_current_length_is_bounded_and_legacy_or_padding_is_rejected(self):
        rows = [(0xffffffff, 0, 0, 1)] + [(0, 1, 0, 1)] * 64
        raw = bytes.fromhex(history(rows))
        self.assertEqual(len(frames(dict(frame_history_hex=raw.hex()))), 65)
        for offset, value in ((4, 1), (8, 66), (8, 0xffffffff), (12, 64), (20, len(raw)+16)):
            bad = bytearray(raw)
            struct.pack_into('<I', bad, offset, value)
            with self.assertRaises(ValueError):
                frames(dict(frame_history_hex=bad.hex()))
        for bad in (raw[:-1], raw + bytes(16), raw[:20]):
            with self.assertRaises(ValueError):
                frames(dict(frame_history_hex=bad.hex()))


class DomainOracleTests(unittest.TestCase):
    def check(self, value, request, c):
        return verify(value, request, c, "d"*64, SYMBOLS)

    def test_valid_synthetic_envelope_and_exact_function_calls(self):
        v, r, c = sequence()
        self.assertEqual(self.check(v, r, c)["status"], "pass")
        self.assertEqual(business_calls(c), dict(a=0, b=2, c=2, x=0))
        c.update(shape="callback", external_ratio=100)
        self.assertEqual(business_calls(c), dict(a=2, b=0, c=0, x=2))

    def test_snapshot_cold_instances_have_one_real_seed_and_fresh_measurements(self):
        v, r, c = snapshot_sequence()
        result = self.check(v, r, c)
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(result["semantic_digests"][0], result["semantic_digests"][1])
        self.assertTrue(all(row["cold_cache_hits"] == 0 and row["cold_cache_misses"] == 4
                            for row in result["observations"]))
        # Explicit new fresh-deploy records and legacy records both remain valid.
        v, r, c = sequence()
        r["cold_setup"] = v["cold_setup"] = "fresh-deploy"
        v["request_sha256"] = sha(encoded(r))
        v["initialization_seed"] = None
        v["instances"][0]["initialization"] = dict(mode="fresh-deploy", deployment_transaction_id=1)
        self.assertEqual(self.check(v, r, c)["status"], "pass")

    def test_snapshot_seed_hash_is_not_a_substitute_for_deployment_and_genesis(self):
        for mutation in ("missing", "checksum", "artifact", "state", "receipt", "preparation"):
            with self.subTest(mutation=mutation):
                v, r, c = snapshot_sequence()
                seed = v["initialization_seed"]
                if mutation == "missing":
                    v.pop("initialization_seed")
                elif mutation == "checksum":
                    seed["seed_sha256"] = "0" * 64
                else:
                    if mutation == "artifact":
                        seed["bpa_sha256"] = "0" * 64
                    elif mutation == "state":
                        seed["state_before"]["gas_version"] = seed["state_after"]["gas_version"] = 1
                        seed["state_sha256"] = sha(compact_json(seed["state_after"]))
                    elif mutation == "receipt":
                        row = v["transactions"][0]["receipt"]
                        row["gas_consumed"] = 1
                        row["canonical_receipt_hex"] = wire(row).hex()
                        seed["deployment_receipt_sha256"] = sha(bytes.fromhex(row["canonical_receipt_hex"]))
                    else:
                        seed["preparation_build_counts"] = [0, 1]
                    seed["seed_sha256"] = sha(compact_json({k: val for k, val in seed.items() if k != "seed_sha256"}))
                    for instance in v["instances"]:
                        instance["initialization"]["seed_sha256"] = seed["seed_sha256"]
                with self.assertRaises(ValueError):
                    self.check(v, r, c)

    def test_snapshot_scope_forbids_warmup_recovery_material_and_warm_instances(self):
        for field, changed in (("warmup_transactions", 1), ("recovery", True),
                               ("material_mutation", "member-hash-changed"), ("probe", "count"),
                               ("temperature", "warm"), ("measured_transactions", 501)):
            with self.subTest(field=field):
                v, r, c = snapshot_sequence()
                r[field] = changed
                if field == "temperature":
                    c["temperature"] = changed
                v["request_sha256"] = sha(encoded(r))
                with self.assertRaisesRegex(ValueError, "scope"):
                    self.check(v, r, c)

    def test_snapshot_rejects_reuse_prewarming_roles_and_changed_state(self):
        changes = {
            "factory-reuse": lambda v: v["instances"][1].update(factory_instance_id=v["instances"][0]["factory_instance_id"]),
            "ledger-reuse": lambda v: v["instances"][1].update(ledger_instance_id=v["instances"][0]["ledger_instance_id"]),
            "false-equality": lambda v: v["instances"][0]["initialization"].update(snapshot_equal=False),
            "seed-binding": lambda v: v["instances"][0]["initialization"].update(seed_sha256="0" * 64),
            "prepared": lambda v: v["instances"][0]["initialization"].update(preparation_build_counts=[1, 0]),
            "engine": lambda v: v["instances"][0]["initialization"].update(factory_engine_counts=[0, 1]),
            "image": lambda v: v["instances"][0]["initialization"].update(factory_image_page_counts=[0, 0, 1]),
            "links": lambda v: v["instances"][0]["initialization"].update(factory_module_links=1),
            "boolean-count": lambda v: v["instances"][0]["initialization"].update(factory_module_links=False),
            "missing-counter": lambda v: v["instances"][0]["initialization"].pop("factory_engine_counts"),
            "extra-deploy": lambda v: v["transactions"][1].update(role="deploy"),
            "wrong-measure-id": lambda v: v["transactions"][2]["receipt"].update(transaction_id=3),
            "warm-state": lambda v: v["instances"][0]["measurement_start_state"].update(object_version=1),
            "bad-fee-state": lambda v: v["instances"][0]["state_after"].update(gas_balance=0),
            "pending": lambda v: v["instances"][0].update(pending_transactions_after=1),
            "boolean-state-version": lambda v: v["instances"][0]["state_before"].update(object_version=False),
        }
        for name, mutate in changes.items():
            with self.subTest(mutation=name):
                v, r, c = snapshot_sequence()
                mutate(v)
                with self.assertRaises(ValueError):
                    self.check(v, r, c)

    def test_snapshot_cache_counters_must_match_canonical_trace_and_be_cold(self):
        for mutation in ("json-only", "hits", "no-miss", "missing-trace", "duplicate-trace"):
            with self.subTest(mutation=mutation):
                v, r, c = snapshot_sequence()
                row = v["transactions"][1]["receipt"]
                if mutation == "json-only":
                    row["cache"]["cache_hits"] = 1
                elif mutation == "hits":
                    row["cache"]["cache_hits"] = 1
                    row["trace"][-1] = row["trace"][-1].replace("cache_hits=0", "cache_hits=1")
                elif mutation == "no-miss":
                    row["cache"]["cache_misses"] = 0
                    row["trace"][-1] = row["trace"][-1].replace("cache_misses=4", "cache_misses=0")
                elif mutation == "missing-trace":
                    row["trace"].pop()
                else:
                    row["trace"].append(row["trace"][-1])
                row["canonical_receipt_hex"] = wire(row, (90, 10, 10)).hex()
                with self.assertRaisesRegex(ValueError, "cache"):
                    self.check(v, r, c)

    def test_bad_request_artifact_hash_and_missing_raw_fail(self):
        for field in ("request_sha256", "bpa_sha256", "driver_sha256"):
            v, r, c = sequence(); v[field] = "0"*64
            with self.assertRaises(ValueError): self.check(v, r, c)
        v, r, c = sequence(); v["transactions"].pop()
        with self.assertRaises(ValueError): self.check(v, r, c)

    def test_canonical_receipt_rejects_effect_fee_status_and_trailing_mutations(self):
        v, r, c = sequence()
        row = v["transactions"][1]["receipt"]
        for field, changed in (("changed_objects", []), ("gas_consumed", 1), ("raw_status", "Rejected(InvalidEffect)")):
            bad = deepcopy(row); bad[field] = changed
            with self.assertRaises(ValueError): canonical_receipt(bad)
        bad = deepcopy(row); bad["canonical_receipt_hex"] += "00"
        with self.assertRaisesRegex(ValueError, "trailing"): canonical_receipt(bad)
        row["canonical_receipt_hex"] = wire(row, (90, 10, 9)).hex()
        with self.assertRaisesRegex(ValueError, "fee"): self.check(v, r, c)

    def test_receipt_v2_keeps_event_artifact_identities(self):
        row=receipt(2,business=True)
        raw=bytearray(wire(row));raw[4:6]=b'\x00\x02';raw+=struct.pack('>Q',2000)
        row['canonical_receipt_hex']=raw.hex()
        decoded=canonical_receipt(row)
        self.assertEqual((decoded['receipt_version'],decoded['event_artifact_ids']),(2,[2000]))
        for malformed in (raw[:-1],raw+b'\x00',raw[:4]+b'\x00\x03'+raw[6:]):
            row['canonical_receipt_hex']=malformed.hex()
            with self.assertRaises(ValueError): canonical_receipt(row)

    def test_effect_or_return_mutation_even_when_json_and_wire_agree(self):
        for field, changed in (("changed_objects", []), ("returned_hex", "39000000")):
            v, r, c = sequence(); row=v["transactions"][1]["receipt"]
            row[field] = changed; row["object_effect_count"] = len(row["changed_objects"])
            row["canonical_receipt_hex"] = wire(row, (90, 10, 10)).hex()
            with self.assertRaises(ValueError): self.check(v, r, c)

    def test_topology_load_set_pte_and_missed_call_mutations_fail(self):
        c=case("group", "functional", 0); row=canonical_receipt(receipt(2, business=True))
        for mutation in (lambda o: o["domain_layouts"][0]["load_member_set"].pop(),
                         lambda o: o["user_execution"]["views"][0].update(initial_pte_count=15),
                         lambda o: o["user_execution"]["views"][0]["members"].pop(),
                         lambda o: o["user_control_transfers"]["rows"][0].update(count=1)):
            o=observed(); mutation(o)
            with self.assertRaises(ValueError): physical(c, row, o, MEMBERS, "trace", SYMBOLS, strict=True)

    def test_frame_flags_ancestry_and_live_binding_mutations_fail(self):
        o=observed(); raw=bytearray.fromhex(o["frame_history_hex"]);struct.pack_into("<I",raw,16,1)
        o["frame_history_hex"]=raw.hex()
        with self.assertRaisesRegex(ValueError,"history"): frames(o)
        o["frame_history_hex"]=history([(0xffffffff,0,0,0)], [0xffffffff,0]+[0xffffffff]*30)
        self.assertEqual(frames(o,physical_trap=True)[0][3],0)
        with self.assertRaises(ValueError): frames(o)

    def test_complete_domain_fits_16_mib_and_rejects_one_extra_page(self):
        c = case("group", "functional", 0)
        row = canonical_receipt(receipt(2, business=True))
        o = observed()
        plan = o["domain_layouts"][0]
        added = 16 * 1024 * 1024 - plan["domain_span"]
        plan["members"][-1]["heap_bytes"] += added
        plan["members"][-1]["initial_sp_offset"] += added
        plan["domain_span"] += added
        o["user_execution"]["views"][0]["initial_pte_count"] += added // 4096
        physical(c, row, o, MEMBERS, "trace", SYMBOLS, strict=True)

        plan["members"][-1]["heap_bytes"] += 4096
        plan["members"][-1]["initial_sp_offset"] += 4096
        plan["domain_span"] += 4096
        o["user_execution"]["views"][0]["initial_pte_count"] += 1
        with self.assertRaisesRegex(ValueError, "16 MiB process slot"):
            physical(c, row, o, MEMBERS, "trace", SYMBOLS, strict=True)

    def test_cleanup_missing_reset_nonzero_or_live_view_fails(self):
        for change in (lambda row: row.update(cleanup=None),
                       lambda row: row["cleanup"]["vm"][0]["reset_counts"].pop(),
                       lambda row: row["cleanup"]["vm"][0]["reset_counts"][0].__setitem__(1,1),
                       lambda row: row["cleanup"]["vm"][0].update(view_invalidated=[False])):
            v,r,c=sequence();change(v["transactions"][1])
            with self.assertRaises(ValueError):self.check(v,r,c)

    def test_cleanup_covers_callee_views_destroyed_before_final_reclaim(self):
        v, r, _ = sequence()
        c = case("separate", "functional", 0)
        r.update(cell_id=c["id"], declared_members=c["declared_members"])
        v.update(cell_id=c["id"], request_sha256=sha(encoded(r)), declared_members=c["declared_members"])
        o = observed()
        o["frame_history_hex"] = history([(0xffffffff, 0, 0, 1), (0, 1, 1, 1),
                                           (1, 2, 1, 1), (0, 1, 1, 1), (3, 2, 1, 1)])
        members = o["domain_layouts"][0]["members"]
        o["domain_layouts"] = [dict(domain_id=i, domain_load_handle=i+1, domain_span=24576,
            link_span=0, link_binding_count=0, load_member_set=[0], members=[dict(member,
                member_index=0, member_base_offset=4096, initial_sp_offset=24576)])
            for i, member in enumerate(members)]
        o["user_execution"]["views"] = [dict(id=i+3, slot_id=slot, slot_base=slot*(16*1024*1024),
            load_handle=slot+1, epoch=i+1, initial_pte_count=5, members=[dict(artifact_id=100+slot,
                member_index=0, image_base=slot*(16*1024*1024)+4096)])
            for i, slot in enumerate((0, 1, 2, 1, 2))]
        o["user_control_transfers"]["rows"] = [dict(view_id=view["id"],
            source_pc=view["slot_base"]+4100, target_pc=view["slot_base"]+4112, rd=0, count=1)
            for view in o["user_execution"]["views"][1:]]
        o["user_control_transfers"]["call_spans"] = []
        route_evidence(o, ((3, 2), (4, 1), (7, 1)))
        tx = v["transactions"][1]
        row = tx["receipt"]
        row.update(cross_domain_calls=4, trace=["txplane-workload-observation-v1;"+json.dumps(o),
                                              "txplane-suite4-result-v1;returned=38000000"])
        row["canonical_receipt_hex"] = wire(row, (90, 10, 10)).hex()
        # Each nested callee returns and destroys its view before the root VM
        # session is reclaimed. Reused slots still have distinct view IDs.
        tx["cleanup"]["vm"] = [dict(transaction_id=2, kind="MemoryViewDestroyed", sequence=i+1,
            memory_view=view_id, owner_slot=slot, generation=generation,
            reset_counts=[], released_views=[], view_invalidated=[])
            for i, (view_id, slot, generation) in enumerate(((5, 2, 3), (4, 1, 2), (7, 2, 5), (6, 1, 4)))] + tx["cleanup"]["vm"]
        self.assertEqual(self.check(v, r, c)["status"], "pass")

        old_layout = deepcopy(v)
        old_observation = deepcopy(o)
        old_observation["user_execution"]["views"][1]["slot_base"] = 128 * 1024 * 1024
        old_layout["transactions"][1]["receipt"]["trace"][0] = (
            "txplane-workload-observation-v1;" + json.dumps(old_observation))
        old_receipt = old_layout["transactions"][1]["receipt"]
        old_receipt["canonical_receipt_hex"] = wire(old_receipt, (90, 10, 10)).hex()
        with self.assertRaisesRegex(ValueError, "domain/slot"):
            self.check(old_layout, r, c)

        for mutation in ("missing", "wrong-transaction", "after-reclaim", "duplicate-sequence",
                         "wrong-slot", "wrong-generation"):
            with self.subTest(mutation=mutation):
                changed = deepcopy(v)
                events = changed["transactions"][1]["cleanup"]["vm"]
                if mutation == "missing":
                    events.pop(0)
                elif mutation == "wrong-transaction":
                    events[0]["transaction_id"] = 1
                elif mutation == "after-reclaim":
                    events[0]["sequence"] = events[-1]["sequence"] + 1
                elif mutation == "duplicate-sequence":
                    events[0]["sequence"] = events[1]["sequence"]
                elif mutation == "wrong-slot":
                    events[0]["owner_slot"] += 1
                else:
                    events[0]["generation"] += 1
                error = "owner/generation" if mutation in ("wrong-slot", "wrong-generation") else "cleanup|destruction"
                with self.assertRaisesRegex(ValueError, error):
                    self.check(changed, r, c)

    def test_symbols_are_exact_and_peer_probe_does_not_accept_caller_read(self):
        result=parse_symbols("000011ac 00000010 t e03_a::e03_a::b\n000011bc 00000010 t other::c\n")
        self.assertEqual(result,{"b":dict(offset=0x11ac,size=16)})
        c=case("group","sharing","data-read",mode=2,kind="sharing");o=observed()
        address=8192; payload=struct.pack("<4I",2,address,0x13572468,0x13572468).hex()
        row=canonical_receipt(receipt(2));row["events"]=[dict(frame_id=0,contract_handle=0,event_type=4,topics_hex="",payload_hex=payload)]
        # A's own read cannot establish that B accessed the shared buffer.
        o["user_execution"].update(row_count=1,memory_zlib_hex=zlib.compress(struct.pack("<7I",3,4112,address,4,0,0x13572468,12)).hex())
        with self.assertRaisesRegex(ValueError,"peer"):physical(c,row,o,MEMBERS,"trace",SYMBOLS,strict=True)

    def test_route_spans_cover_actual_calls_when_business_body_tail_jumps(self):
        c = case("group", "functional", 0)
        row = canonical_receipt(receipt(2, business=True))
        value = observed()
        result = physical(c, row, value, MEMBERS, "trace", SYMBOLS, strict=True)
        self.assertEqual(result["business_function_invocations"], dict(a=0, b=2, c=2, x=0))
        self.assertEqual(result["business_inclusive_call_spans"], [])
        self.assertEqual(result["adapter_completed_calls"], 4)
        self.assertEqual(result["adapter_inclusive_call_spans"][0]["member"], "e03_a")
        self.assertIn("nested intervals must not be summed", result["adapter_call_scope"])
        self.assertEqual(parse_symbols("00001030 00000010 t e03_a::e03_a::route\n"),
                         {"route": dict(offset=0x1030, size=16)})
        for mutation in ("missing", "partial", "duplicate", "wrong-binding", "unreturned"):
            with self.subTest(mutation=mutation):
                changed = deepcopy(value)
                spans = changed["user_control_transfers"]["call_spans"]
                if mutation == "missing":
                    spans.clear()
                elif mutation == "partial":
                    spans[0]["completed_count"] -= 1
                elif mutation == "duplicate":
                    spans[0]["completed_count"] = 2
                    spans.append(deepcopy(spans[0]))  # total still four; binding duplicated
                elif mutation == "wrong-binding":
                    spans[0]["source_pc"] += 4
                else:
                    changed["user_control_transfers"]["rows"][-1]["count"] += 1
                with self.assertRaisesRegex(ValueError, "adapter|matching retired call"):
                    physical(c, row, changed, MEMBERS, "trace", SYMBOLS, strict=True)
        changed = deepcopy(value)
        changed["user_control_transfers"]["call_spans"] = []
        self.assertIsNone(physical(c, row, changed, MEMBERS, "count", SYMBOLS, strict=True)
                          ["adapter_completed_calls"])

    def test_grant_denial_requires_exact_store_trap_source_and_object_address(self):
        c=case("group","business","grant-denied",kind="grant-denied");o=observed()
        o["frame_history_hex"]=history([(0xffffffff,0,0,0)],[0xffffffff,0]+[0xffffffff]*30)
        o["contract_artifact_ids"]=[100,101,102]
        o["terminal_trap_hex"]=(struct.pack("<3I",0x13,4112,0xf8000000)+bytes(128)).hex()
        row=canonical_receipt(receipt(2));row.update(rejection_code=11,trace=["txplane-rv32:abort"],
            failure=dict(kind="UserTrap",error_code=(1<<32)-1005,source_frame_id=0,source_contract_handle=0))
        self.assertEqual(physical(c,row,o,MEMBERS,"trace",SYMBOLS,strict=True)["frame_count"],1)
        for cause,pc,address in ((0x12,4112,0xf8000000),(0x13,4112,8192),(0x13,0xfc000000,0xf8000000)):
            changed=deepcopy(o);changed["terminal_trap_hex"]=(struct.pack("<3I",cause,pc,address)+bytes(128)).hex()
            with self.assertRaises(ValueError):physical(c,row,changed,MEMBERS,"trace",SYMBOLS,strict=True)

    def test_unloaded_member_fault_requires_directory_region_and_no_retired_access(self):
        c = case("group", "boundary", "unloaded-member-read", size=8, declared=3,
                 mode=16, kind="fault")
        o = observed()
        address = 8 * 1024 * 1024
        members, symbols = dict(MEMBERS), deepcopy(SYMBOLS)
        plan = o["domain_layouts"][0]
        # Complete directory, but only A/B/C are present in the actual view.
        for index in range(3, 8):
            base = address + (index - 3) * 20480
            member = dict(plan["members"][0], artifact_id=200+index,
                          member_index=index, member_base_offset=base,
                          initial_sp_offset=base+20480)
            plan["members"].append(member)
            members[f"e03_idle{index}"] = member["artifact_id"]
            symbols[f"e03_idle{index}"] = {}
        plan["domain_span"] = 16 * 1024 * 1024
        o["frame_history_hex"] = history([(0xffffffff, 0, 0, 0)], [0xffffffff, 0]+[0xffffffff]*30)
        o["contract_artifact_ids"] = [m["artifact_id"] for m in plan["members"]]
        o["terminal_trap_hex"] = (struct.pack("<3I", 0x12, 4112, address)+bytes(128)).hex()
        o["user_control_transfers"]["rows"] = []
        o["user_control_transfers"]["call_spans"] = []
        row = canonical_receipt(receipt(2))
        row.update(rejection_code=11, trace=["txplane-rv32:abort"],
                   failure=dict(kind="UserTrap", error_code=(1 << 32)-1005,
                                source_frame_id=0, source_contract_handle=0))
        self.assertEqual(physical(c, row, o, members, "trace", symbols, strict=True)["views"], 1)
        rodata = deepcopy(o)
        rodata["domain_layouts"][0]["members"][3].update(member_base_offset=address-4096,
                                                       rodata_bytes=4096)
        # Read-only initialized data is an ordinary member region too. Text
        # ends exactly at the fault address; the stack anchor is unchanged.
        self.assertEqual(physical(c, row, rodata, members, "trace", symbols, strict=True)["views"], 1)

        for mutation in ("generic-unmapped", "guard-only", "already-loaded", "retired-read"):
            with self.subTest(mutation=mutation):
                changed, changed_case = deepcopy(o), deepcopy(c)
                directory = changed["domain_layouts"][0]
                target = directory["members"][3]
                view = changed["user_execution"]["views"][0]
                if mutation == "generic-unmapped":
                    base = address + 1024 * 1024
                    target.update(member_base_offset=base, initial_sp_offset=base+20480)
                elif mutation == "guard-only":
                    target.update(member_base_offset=address-12288, initial_sp_offset=address+8192)
                elif mutation == "already-loaded":
                    # Keep declaration, view and PTE evidence mutually consistent:
                    # rejection must be because the target is no longer absent.
                    changed_case["declared"] = 4
                    changed_case["declared_members"].append("e03_idle3")
                    directory["load_member_set"].append(3)
                    view["members"].append(dict(artifact_id=target["artifact_id"], member_index=3,
                                                 image_base=target["member_base_offset"]))
                    view["initial_pte_count"] += 4
                else:
                    changed["user_execution"].update(row_count=1, memory_zlib_hex=zlib.compress(
                        struct.pack("<7I", 3, 4112, address, 4, 0, 0, 123)).hex())
                error = "successfully retired" if mutation == "retired-read" else "undeclared member"
                with self.assertRaisesRegex(ValueError, error):
                    physical(changed_case, row, changed, members, "trace", symbols, strict=True)

    def test_trace_decompression_is_bounded(self):
        o=observed();o["user_execution"]["memory_zlib_hex"]=zlib.compress(bytes(100000)).hex()
        with self.assertRaisesRegex(ValueError,"oversized"):
            physical(case("group","functional",0),canonical_receipt(receipt(2)),o,MEMBERS,"trace",SYMBOLS)



class FrameHistoryCapacityTests(unittest.TestCase):
    def test_current_actual_length_format_rejects_historical_fixed_layouts(self):
        rows = [(0xffffffff, 0, 0, 1)] + [(0, 1, i, 1) for i in range(64)]
        self.assertEqual(frames({"frame_history_hex": history(rows)}), rows)
        for version, capacity in ((1, 65), (1, 80), (2, 65), (1, 66)):
            fixed = (struct.pack("<6I", 0x484d5246, version, len(rows), len(rows), 0, 0)
                     + struct.pack("<11I", *([0xffffffff] * 11))
                     + b"".join(struct.pack("<4I", *r) for r in rows)
                     + bytes(max(0, capacity - len(rows)) * 16))
            with self.subTest(version=version, capacity=capacity), self.assertRaises(ValueError):
                frames({"frame_history_hex": fixed.hex()})

    def test_current_65_rows_reject_bad_version_and_over_capacity(self):
        rows = [(0xffffffff, 0, 0, 1)] + [(0, 1, i, 1) for i in range(64)]
        current = history(rows)
        self.assertEqual(frames({"frame_history_hex": current}), rows)
        self.assertEqual(len(frames({"frame_history_hex": history()})), 1)
        for offset, value in ((4, 1), (4, 2), (4, 4), (8, 66), (12, 64)):
            raw = bytearray.fromhex(current)
            struct.pack_into("<I", raw, offset, value)
            with self.assertRaises(ValueError):
                frames({"frame_history_hex": raw.hex()})


if __name__ == "__main__":
    unittest.main()
