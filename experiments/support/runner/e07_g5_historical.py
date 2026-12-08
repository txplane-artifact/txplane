"""Offline reader for immutable G5/80 and master65 wire layouts; never selects a live ABI.

Current R06/G5 validation uses this for retained fixture bytes and master65-shaped
observations. It does not load archived batch directories or retired P5 seals.
"""
import struct

from domain_oracle import frames as current_frames
from e05_experiment import require


def frames(value, *, physical_trap=False):
    data = bytes.fromhex(value['frame_history_hex'])
    version = struct.unpack_from('<I', data, 4)[0] if len(data) >= 8 else None
    capacity = {(2, 1348): 80, (1, 1108): 65, (1, 324): 16}.get((version, len(data)))
    if capacity is not None:
        return _frame_rows(data, capacity, physical_trap=physical_trap)
    return current_frames(value, physical_trap=physical_trap)


def _frame_rows(data, capacity, *, physical_trap=False):
    """Shared row invariants; historical formats live in their offline reader."""
    magic, version, count, next_id, flags, reserved = struct.unpack_from("<6I", data)
    require(magic == 0x484d5246 and count == next_id and 1 <= count <= capacity
            and flags == reserved == 0, "invalid kernel frame history")
    rows = [struct.unpack_from("<4I", data, 24 + i * 16) for i in range(count)]
    require(rows[0][0] == 0xffffffff, "root has a parent")
    require(all(parent < i for i, (parent, _, _, _) in enumerate(rows) if i), "invalid frame ancestry")
    require(all(state in ((0, 1, 2) if physical_trap else (1, 2)) for _, _, _, state in rows), "unfinished frame after terminal")
    require(all(struct.unpack_from("<4I", data, 24 + i * 16) == (0xffffffff, 0, 0, 0)
                for i in range(count, capacity)), "unpublished frame rows changed")
    slots = struct.unpack_from("<11I", data, 24 + capacity * 16)
    live = [v for v in slots if v != 0xffffffff]
    require(slots[0] == 0xffffffff and len(live) == len(set(live))
            and all(v < count and rows[v][3] == 0 for v in live), "invalid live slot/frame binding")
    require(physical_trap or not live, "live slot binding after terminal")
    return rows
