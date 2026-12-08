"""Explicit G5 snapshot contracts; historical fixed reservations stay historical."""
from pathlib import Path
import re
import struct

from domain_oracle import frames
from e05_experiment import require
from e07_build import sha

CURRENT = 'txplane.r06.g5-budget.v2'
SOURCES = {
    'common/txplane_abi/src/protocol/stable_v1/records/frame_history/mod.rs':
        {'FRAME_HISTORY_VERSION': 3},
    'common/txplane_abi/src/protocol/stable_v1/records/ledger/rows.rs':
        {'GRANT_AUTHORITY_SNAPSHOT_VERSION': 4, 'GRANT_RECORD_V1_SIZE': 32},
    'common/txplane_abi/src/protocol/stable_v1/records/ledger/mod.rs':
        {'DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION': 5},
}


def freeze(root):
    """Read the reviewed ABI source, never infer expected wire from execution."""
    result = {}
    for name, constants in SOURCES.items():
        path = Path(root) / name
        text = path.read_text()
        for key, expected in constants.items():
            match = re.search(r'pub const ' + key + r': (?:u32|usize) = (\d+);', text)
            require(match and int(match[1]) == expected, 'G5 snapshot ABI needs review: ' + key)
        result[name] = dict(sha256=sha(path), constants=constants)
    return result


def grant_snapshot(data, budget, count):
    """Validate exact published length and declared population before decoding."""
    require(type(count) is int and 0 <= count <= budget.get('grant_capacity', 48),
            'Grant snapshot count exceeds public capacity')
    if budget.get('schema') == CURRENT:
        require(budget['grant_snapshot_version'] == 4, 'G5 current Grant version changed')
        length = 16 + 32 * count
        expected = (int.from_bytes(b'GRAT', 'little'), 4, count, length)
    else:
        # Immutable P0--P5 records used a fixed reservation, including empty
        # rows and a zero reserved header word. Never auto-detect this as V4.
        length = 16 + 32 * budget.get('grant_capacity', 48)
        expected = (int.from_bytes(b'GRAT', 'little'), budget.get('grant_snapshot_version', 2), count, 0)
    require(len(data) == length and struct.unpack_from('<4I', data) == expected,
            'unexpected Grant population/version/length')
    return [struct.unpack_from('<8I', data, 16 + 32 * i) for i in range(count)]


def check_wire(observation, budget, *, physical_trap=False):
    require(budget.get('schema') == CURRENT and
            (budget['frame_history_capacity'], budget['frame_history_version'],
             budget['grant_snapshot_version'], budget['dirty_set_snapshot_version'],
             budget['frame_history_slot_cap']) == (65, 3, 4, 5, 32),
            'G5 current snapshot contract changed')
    return frames(observation, physical_trap=physical_trap)
