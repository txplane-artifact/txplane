import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from r01_protocol import HISTORICAL_ADAPTER, identity, validate_watches


def fixture():
    options = {"configuration": {"projections": {"abi": {
        "protocol.objects.grant_history_rows": 256,
        "protocol.objects.max_distinct_objects_per_tx": 64,
        "protocol.objects.max_active_projections": 128,
        "protocol.execution.max_frame_history_rows": 65,
        "protocol.execution.max_loaded_domains": 64,
        "formats": {"suite_id": 7, "ledger": 11},
    }}}}
    watches = []
    for tag, name, capacity, row, tail, offset in (
        (6, "grant::TABLE", 256, 52, 4, 4),
        (7, "grant::PROJECTIONS", 128, 28, 0, 4),
        (8, "grant::GRANT_KEYS", 256, 4, 0, 0),
        (9, "object_table::TABLE", 64, 60, 12, 4),
        (10, "grant::DOMAIN_EPOCH", 64, 4, 0, 0),
        (11, "grant::FRAME_EPOCH", 65, 4, 0, 0),
        (13, "grant::GRANT_CARRIES_OWNERSHIP", 256, 1, 0, 0),
    ):
        length = capacity * row + tail
        watches.append(dict(tag=tag, symbol="minikernel::" + name,
            symbol_address=10000, address=10000+offset, symbol_size=length+offset,
            value_offset=offset, length=length, initial=[0]*length,
            layout=dict(schema="txplane-private-watch-v3", capacity=capacity,
                row_bytes=row, count_offset=capacity*row if tail else None)))
    return options, watches


class R01ProtocolTests(unittest.TestCase):
    def test_historical_identity_cannot_admit_new_watches(self):
        options, watches = fixture()
        historical = identity(options, HISTORICAL_ADAPTER)
        self.assertEqual(historical["watch_schema"], "txplane-private-watch-v2")
        self.assertNotIn("domains", historical["capacities"])
        with self.assertRaises(ValueError):
            validate_watches(watches, historical)

    def test_compiler_configuration_is_independent_authority(self):
        options, watches = fixture()
        self.assertTrue(validate_watches(watches, identity(options)))
        changed = copy.deepcopy(options)
        changed['configuration']['projections']['abi']['protocol.objects.grant_history_rows'] = 48
        self.assertNotEqual(identity(options), identity(changed))
        with self.assertRaises(ValueError):
            validate_watches(watches, identity(changed))

    def test_rejects_missing_duplicate_and_stale_projection(self):
        options, watches = fixture()
        for bad in (watches[:-1], watches + [watches[0]], watches[:-1] + [watches[0]]):
            with self.assertRaises(ValueError):
                validate_watches(bad, identity(options))
        watches[1]['layout']['row_bytes'] = 24
        with self.assertRaises(ValueError):
            validate_watches(watches, identity(options))

    def test_rejects_offset_and_initial_byte_mutations(self):
        options, original = fixture()
        for field, value in (('address', 10000), ('symbol_size', 2500), ('initial', [256])):
            watches = copy.deepcopy(original)
            watches[0][field] = value
            with self.assertRaises(ValueError):
                validate_watches(watches, identity(options))


if __name__ == '__main__':
    unittest.main()
