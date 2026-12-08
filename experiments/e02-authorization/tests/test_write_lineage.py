"""Isolated mutations of the observer material consumed by the E02 lineage verifier."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from oracle import write_lineage


def table(tag, rows):
    width = len(rows[0])
    raw = b"".join(struct.pack(f"<{width}I", *row) for row in rows)
    tail = (len(rows),) if tag == 6 else (len(rows), 1, 0)
    return dict(tag=tag, layout=dict(schema="txplane-private-watch-v3", capacity=len(rows),
                                     row_bytes=4 * width, count_offset=len(raw)),
                initial=list(raw + struct.pack(f"<{len(tail)}I", *tail)))


class WriteLineageTests(unittest.TestCase):
    def test_effect_borrow_checks_issuance_and_canonical_retirement(self):
        none = 0xffffffff
        frames = [dict(parent=none, contract=0, domain=0, state=1),
                  dict(parent=0, contract=1, domain=1, state=1)]
        issued = [0, 0, 1, 1, 0, 0, 3, 1, 0, 2, 2, 0, 3]
        retired = [none, 0, 1, 1, 0, 0, 3, 3, 0, 2, 0, 0, 3]
        grant = dict(parent=none, object=0, subject_kind=2, subject=1, rights=3, status=3)
        snapshot = dict(sequence=12, transaction=9, frames={"Ok": frames}, records={"Ok": [{}, grant]})
        obs = dict(grant_snapshots=[snapshot], vm=[
            dict(sequence=4, write=dict(tag=6, offset=52, bytes=list(struct.pack("<13I", *issued))), kind="Write"),
            dict(sequence=8, write=dict(tag=6, offset=52, bytes=list(struct.pack("<13I", *retired))), kind="Write"),
            dict(kind="EcallEnter", call=0x84000001, sequence=10, transaction=9)])
        obj = [0, 0x80000001, 0] + [0] * 12
        proof = dict(watches=[table(6, [[0] * 13, [0] * 13]), table(9, [obj])])
        staged = [dict(id=0, type=0x80000001, operation="Update", writes=[dict(grant=1, frame=1)])]
        for op in (1, 9):
            witness, = write_lineage({"op": op}, obs, proof, staged)
            self.assertEqual((witness["issued_by_frame"], witness["frame"]), (0, 1))
            self.assertEqual((witness["issued_parent_grant"], witness["parent_grant"]), (0, none))
        for word in (0, 6, 8):
            altered = deepcopy(obs)
            altered["vm"][0]["write"]["bytes"][word * 4] ^= 1
            with self.subTest(issued_word=word), self.assertRaises(AssertionError):
                write_lineage({"op": 1}, altered, proof, staged)
        for field in ("parent", "status"):
            altered = deepcopy(obs)
            altered["grant_snapshots"][0]["records"]["Ok"][1][field] ^= 1
            with self.subTest(retired_field=field), self.assertRaises(AssertionError):
                write_lineage({"op": 1}, altered, proof, staged)

    def test_created_object_authority_mutations(self):
        none = 0xffffffff
        frame = dict(parent=none, contract=0, domain=0, state=1)
        grant = dict(parent=none, object=1, subject_kind=1, subject=0, rights=3, status=1)
        snap = dict(sequence=12, transaction=9, frames={"Ok": [frame]}, records={"Ok": [{}, grant]})
        obs = dict(grant_snapshots=[snap], vm=[dict(kind="EcallEnter", call=0x84000001,
                                                   sequence=10, transaction=9)])
        created_grant = [none, 1, 2, 0, 0, 0, 3, 1, 0, none, 0, 0, 3]
        created_object = [1, 0x80000000, 1, 1, 0, 4, 1, 0, 1, 0] + [0] * 5
        proof = dict(watches=[table(6, [[0]*13, created_grant]), table(9, [[0]*15, created_object])])
        staged = [dict(id=1, type=0x80000000, operation="Create", writes=[dict(grant=1, frame=0)])]
        self.assertEqual(len(write_lineage({"op": 4}, obs, proof, staged)), 1)
        for field in ("grant", "frame"):
            altered = deepcopy(staged)
            altered[0]["writes"][0][field] ^= 1
            with self.subTest(field=field), self.assertRaises(AssertionError):
                write_lineage({"op": 4}, obs, proof, altered)
        for name, watch, offset in (("issuer", 0, 52 + 32), ("origin", 1, 60 + 8),
                                    ("key", 1, 60 + 28), ("creator-grant", 1, 60 + 32),
                                    ("creator-frame", 1, 60 + 36)):
            altered = deepcopy(proof)
            altered["watches"][watch]["initial"][offset] ^= 1
            with self.subTest(field=name), self.assertRaises(AssertionError):
                write_lineage({"op": 4}, obs, altered, staged)
        for target, field in ((frame, "parent"), (grant, "parent"), (snap, "transaction")):
            target[field] ^= 1
            with self.subTest(field=field), self.assertRaises((ValueError, AssertionError)):
                write_lineage({"op": 4}, obs, proof, staged)
            target[field] ^= 1
