"""Synthetic negative tests only; these are never performance evidence."""
from pathlib import Path
from copy import deepcopy
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment_fixtures import member_publication

from ipc_evidence import verify, entry_boundary
from e06_acceptance import _outcome_classes
from sensitive_workloads import plan
from sensitive_schedule import freeze_success_sequence
from t6_scan import sha


def fixture(mode):
    selected = plan({"name": "e06-ipc-quick", "warmup": 0, "repetitions": 1, "seeds": [0]})
    cell = next(c for c in selected["cells"] if c["family"] == "ipc" and c["args"] == [mode])
    publication = member_publication()
    obj = {"id": 900, "version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": 0x80000001,
           "length": 4096, "data_hex": bytes(4096).hex(), "data_sha256": sha(bytes(4096))}
    data = (1).to_bytes(4, "little") * 1024
    after = obj if mode else {**obj, "version": 1, "data_hex": data.hex(), "data_sha256": sha(data)}
    accesses = []
    for offset in range(0, 4096, 4):
        accesses.append((2, 0x100, 0x1000+offset, 4, 0, 0, 0x8000+offset))
        if mode != 1:
            accesses.append((2, 0x100, 0x1000+offset, 4, 1, 1, 0x8000+offset))
    def evidence(rows, oog=None):
        return {"schema": "txplane.user-execution.v1", "encoding": "zlib-le-u32x7-v1", "error": None,
                "row_count": len(rows), "memory_zlib_hex": zlib.compress(b''.join(struct.pack('<7I', *r) for r in rows)).hex(),
                "views": [{"id": 2, "epoch": 1, "members": [{"artifact_id": publication["member_artifact_ids"]["depth3"], "image_base": 0}]}], "oog": oog}
    receipt = {"raw_status": "Committed", "cross_domain_calls": 0, "events": [], "created_objects": [],
               "deleted_objects": [], "returned_hex": "", "changed_objects": [],
               "workload_observation": {"user_execution": evidence([])}}
    primary = {**receipt, "raw_status": "Rejected(ResourceExhausted)" if mode == 3 else "Rejected(InvalidEffect)" if mode else "Committed",
               "cross_domain_calls": 1, "returned_hex": "" if mode else "00000000", "changed_objects": [] if mode else [900],
               "events": [] if mode else [{"event_type": 1, "topics_hex": "", "payload_hex": b'ipc-written'.hex()}],
               "workload_observation": {"user_execution": evidence(accesses, {"pc": 0x200, "view_id": 2, "user": True} if mode == 3 else None)}}
    if mode in (1, 2):
        primary["failure"] = {"kind": "UserPanic", "error_code": 77, "source_frame_id": 1,
                              "message_hex": (b'ipc read rejection' if mode == 1 else b'ipc write rejection').hex()}
    sequence = {**publication, "transactions": [{},
        {"objects_before": [obj], "objects_after": [after], "imports": [{"id": 900, "version": 0, "access": "Write"}], "receipt": primary},
        {"objects_before": [after], "objects_after": [after], "imports": [], "receipt": receipt}]}
    manifest = {"ipc_ranges": {"receive": {"rva": 0x100, "size": 16}, "burn": {"rva": 0x200, "size": 16}}}
    return cell, sequence, manifest


def entry_fixture():
    """Synthetic typed records, not copied production output or perf evidence."""
    _, seq, manifest = fixture(1)
    cell = next(c for c in plan({"name": "e06-ipc-quick", "warmup": 0,
                               "repetitions": 1, "seeds": [0]})["cells"] if c["id"] == "ipc-entry-reject")
    members = seq["member_artifact_ids"]
    for index, tx in enumerate(seq["transactions"][1:]):
        primary = index == 0
        tx.update(module="state" if primary else "bench", function="ipc_forward" if primary else "minimal",
                  entry_id=9 if primary else 0, payload_hex="00000000" if primary else "")
        receipt = tx["receipt"]
        if primary:
            receipt["failure"] = dict(kind="SemanticError", error_code=77, source_frame_id=1,
                                      source_contract_handle=0, message_hex="")
        user = receipt["workload_observation"]["user_execution"]
        user.update(views=[{"id": 3, "epoch": 1, "members": [{"artifact_id": members["state" if primary else "bench"], "image_base": 0}]}],
                    row_count=1, memory_zlib_hex=zlib.compress(struct.pack('<7I', 3, 0x80, 0x1000, 4, 0, 0, 0x8000)).hex())
        calls = []
        for child in range(2 if primary else 1):
            args = bytes(28) if child else b"state\0ipc_forward\0"+bytes(28) if primary else b"bench\0minimal\0"
            raw = bytearray(108) + args
            while len(raw) % 4: raw.append(0)
            ancestors = len(raw) if child else 0
            if child: raw += struct.pack('<4I', 0, 1, 1, 9)
            grants = len(raw) if primary else 0
            if primary: raw += struct.pack('<9I', 3 if child else 1, child, 0, 0, 3, 1, 2, 2, 0x80000001)
            struct.pack_into('<11I', raw, 0, 1, 1, child, 0xffffffff, 44, 64, 0xfc000000, 4, 4, len(raw), 0)
            struct.pack_into('<16I', raw, 44, 1 if child else 0xffffffff, 0 if child or not primary else 1,
                             1 if child else 0xffffffff, 0 if child or not primary else 1,
                             1 if child else 9 if primary else 0, 1, 0x100, 144, 108, len(args),
                             ancestors, child, grants, int(primary), 1, 36)
            calls.append(dict(module_id=48, config_hex="01000000", config_byte_reads=[1]*4,
                              abi_status=0, candidate=None, input_hex=raw.hex(),
                              output_hex=struct.pack('<II', 2 if child else 1, 77 if child else 0).hex()))
        receipt["workload_observation"]["security_invocations"] = dict(schema="txplane.security-invocations.v1", error=None, calls=calls)
        words = [int.from_bytes(b'SEV1','little'), 1, 80, 3, 4, 4, 2, 0, 3, 0, 0, 2, 0, 0, 1, 0, 1, 0, 1, 0]
        receipt["workload_observation"]["security_evidence_hex"] = struct.pack('<20I', *words).hex()
    return cell, seq, manifest


class IpcEvidence(unittest.TestCase):
    def test_receiver_type_is_bound_to_the_packed_member(self):
        cell, seq, manifest = fixture(0)
        self.assertEqual(verify(cell, seq, manifest), [])
        seq['deployed_type_bindings'][-1]['create_set'] = []
        with self.assertRaisesRegex(ValueError, 'create sets differ'):
            verify(cell, seq, manifest)
        del seq['deployed_type_bindings']
        with self.assertRaisesRegex(ValueError, 'missing defined-writer evidence'):
            verify(cell, seq, {})

    def test_success_sequence_preserves_warmup_versions_events_and_receiver_work(self):
        cell, seq, manifest = fixture(0)
        freeze_success_sequence(cell, {'warmup_transactions':2, 'measured_transactions':2})
        primary = seq['transactions'][1]
        txs = [seq['transactions'][0]]
        before = primary['objects_before']
        for index in range(4):
            tx = deepcopy(primary)
            tx['objects_before'] = before
            data = (index+1).to_bytes(4,'little')*1024
            tx['objects_after'] = [{**before[0], 'version':index+1, 'data_hex':data.hex(), 'data_sha256':sha(data)}]
            tx['imports'][0]['version'] = index
            tx['receipt']['returned_hex'] = (index*1024).to_bytes(4,'little').hex()
            user = tx['receipt']['workload_observation']['user_execution']
            rows = list(struct.iter_unpack('<7I', zlib.decompress(bytes.fromhex(user['memory_zlib_hex']))))
            user['memory_zlib_hex'] = zlib.compress(b''.join(struct.pack('<7I', *r[:5], index+r[4], r[6]) for r in rows)).hex()
            txs.append(tx)
            before = tx['objects_after']
        seq['transactions'] = txs
        self.assertEqual(verify(cell,seq,manifest), [])
        broken = deepcopy(seq)
        broken['transactions'][-1]['imports'][0]['version'] = 0
        with self.assertRaises(ValueError): verify(cell,broken,manifest)
        broken = deepcopy(seq)
        broken['transactions'][-1]['receipt']['events'] = []
        with self.assertRaises(ValueError): verify(cell,broken,manifest)

    def test_entry_denial_and_recovery_with_unchanged_config(self):
        self.assertEqual(verify(*entry_fixture()), [])
        classes, _ = _outcome_classes([{"cell_id": "ipc-entry-reject", "status": "Rejected(InvalidEffect)"}])
        self.assertEqual(classes, {"early-reject"})

    def test_v2_flat_abi3_entry_evidence_and_borrowed_rejection(self):
        cell,seq,manifest=entry_fixture()
        for row in seq['transactions']:
            evidence=row.get('receipt',{}).get('workload_observation',{}).get('security_invocations')
            if evidence:
                evidence['schema']='txplane.security-invocations.v2'
                for call in evidence['calls']:call['borrowed']=None
        self.assertEqual(verify(cell,seq,manifest),[])
        evidence=next(row['receipt']['workload_observation']['security_invocations'] for row in seq['transactions'] if row.get('receipt',{}).get('workload_observation',{}).get('security_invocations'))
        evidence['calls'][0]['borrowed']={'invocation_abi':4}
        with self.assertRaises(ValueError):verify(cell,seq,manifest)

    def test_entry_proof_rejects_fake_or_late_denial(self):
        cell, original, manifest = entry_fixture()
        for kind in ("caller", "entry", "config", "allow", "domain", "argument", "grant", "view", "publication", "rollback", "cross"):
            with self.subTest(kind=kind):
                seq = deepcopy(original)
                tx = seq['transactions'][1]; r = tx['receipt']; o = r['workload_observation']
                c = o['security_invocations']['calls'][-1]
                if kind == 'caller': o['security_invocations']['calls'].pop(0)
                if kind == 'config': c['config_byte_reads'][0] = 0
                if kind == 'allow': c['output_hex'] = '0100000000000000'
                if kind in ('entry', 'domain', 'argument', 'grant'):
                    raw = bytearray.fromhex(c['input_hex'])
                    offset = {'entry': 44+16, 'domain': 44+4, 'argument': 108, 'grant': len(raw)-4}[kind]
                    struct.pack_into('<I', raw, offset, 1 if kind == 'domain' else 99)
                    c['input_hex'] = raw.hex()
                if kind == 'view':
                    o['user_execution']['views'][0]['members'].append({'artifact_id': seq['member_artifact_ids']['depth3'], 'image_base': 0})
                if kind == 'publication':
                    words = list(struct.unpack('<20I', bytes.fromhex(o['security_evidence_hex'])))
                    words[6] = words[5]+1
                    o['security_evidence_hex'] = struct.pack('<20I', *words).hex()
                if kind == 'rollback': tx['objects_after'] = []
                if kind == 'cross': r['cross_domain_calls'] = 0
                with self.assertRaises(ValueError): verify(cell, seq, manifest)

    def test_receipt_and_retired_work_agree_for_all_four_paths(self):
        for mode in range(4):
            self.assertEqual(verify(*fixture(mode)), [])

    def test_reject_state_leak_and_wrong_receiver(self):
        for mode in range(4):
            cell, seq, manifest = fixture(mode)
            seq["transactions"][1]["objects_after"] = []
            with self.assertRaises(ValueError): verify(cell, seq, manifest)
            cell, seq, manifest = fixture(mode)
            seq["transactions"][1]["receipt"]["cross_domain_calls"] = 0
            with self.assertRaises(ValueError): verify(cell, seq, manifest)

    def test_wrong_ranges_or_early_oog_fail_closed(self):
        for field in ("receive", "burn"):
            cell, seq, manifest = fixture(3)
            manifest["ipc_ranges"][field]["rva"] += 0x1000
            with self.assertRaises(ValueError): verify(cell, seq, manifest)

    def test_wrong_rejection_material_is_not_a_matching_failure(self):
        for key, value in (("error_code", 78), ("source_frame_id", 0), ("kind", "SemanticError")):
            cell, seq, manifest = fixture(2)
            seq["transactions"][1]["receipt"]["failure"][key] = value
            with self.assertRaises(ValueError): verify(cell, seq, manifest)

    def test_read_rejection_is_not_falsely_declared_entry_rejection(self):
        cell, _, _ = fixture(1)
        self.assertIn("NOT CALL_ENTER", cell["rejection_scope"])
        classes, _ = _outcome_classes([{"cell_id": "ipc-read-reject", "status": "Rejected(InvalidEffect)"}])
        self.assertEqual(classes, {"receiver-read-reject"})
