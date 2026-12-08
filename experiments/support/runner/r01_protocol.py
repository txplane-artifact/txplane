"""R01 observation layouts bound to the frozen compiler configuration.

Private Kernel tables are a same-build observation contract, not a public ABI.
Changing a row requires reviewing this descriptor and the Rust watch together.
"""
import hashlib
import json


ADAPTER = "r01-current-protocol-v2"
WATCH_SCHEMA = "txplane-private-watch-v3"
HISTORICAL_ADAPTER = "r01-current-protocol-v1"
HISTORICAL_SCHEMA = "txplane-private-watch-v2"
CAPACITY_FIELDS = {
    "grants": "protocol.objects.grant_history_rows",
    "objects": "protocol.objects.max_distinct_objects_per_tx",
    "projections": "protocol.objects.max_active_projections",
    "frames": "protocol.execution.max_frame_history_rows",
}


def identity(build_options, adapter=ADAPTER):
    abi = build_options["configuration"]["projections"]["abi"]
    capacities = {name: abi[field] for name, field in CAPACITY_FIELDS.items()}
    if adapter == ADAPTER:
        capacities["domains"] = abi["protocol.execution.max_loaded_domains"]
        schema = WATCH_SCHEMA
    elif adapter == HISTORICAL_ADAPTER:
        schema = HISTORICAL_SCHEMA
    else:
        raise ValueError("unsupported R01 adapter")
    if any(type(value) is not int or value <= 0 for value in capacities.values()):
        raise ValueError("invalid frozen R01 observation capacity")
    if abi["formats"]["suite_id"] != 7:
        raise ValueError("R01 requires current Stable V1 suite 7")
    return dict(schema_version=1, adapter_version=adapter, watch_schema=schema,
                abi_sha256=hashlib.sha256(json.dumps(abi, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                formats=abi["formats"], capacities=capacities)


def validate_watches(watches, protocol):
    """Reject a self-consistent witness that disagrees with frozen build inputs."""
    version = (protocol.get("adapter_version"), protocol.get("watch_schema"))
    if version not in ((ADAPTER, WATCH_SCHEMA), (HISTORICAL_ADAPTER, HISTORICAL_SCHEMA)):
        raise ValueError("unsupported R01 protocol observation contract")
    c = protocol["capacities"]
    specs = {
        6: ("grant::TABLE", c["grants"], 52, 4, 4),
        7: ("grant::PROJECTIONS", c["projections"], 28, 0, 4),
        8: ("grant::GRANT_KEYS", c["grants"], 4, 0, 4),
        9: ("object_table::TABLE", c["objects"], 76, 12, 4),
        10: ("grant::DOMAIN_EPOCH", 16, 4, 0, 4),
        11: ("grant::FRAME_EPOCH", c["frames"], 4, 0, 4),
        13: ("grant::GRANT_CARRIES_OWNERSHIP", c["grants"], 1, 0, 1),
    }
    if version[0] == ADAPTER:
        specs.update({
            8: ("grant::GRANT_KEYS", c["grants"], 4, 0, 0),
            9: ("object_table::TABLE", c["objects"], 60, 12, 4),
            10: ("grant::DOMAIN_EPOCH", c["domains"], 4, 0, 0),
            11: ("grant::FRAME_EPOCH", c["frames"], 4, 0, 0),
            13: ("grant::GRANT_CARRIES_OWNERSHIP", c["grants"], 1, 0, 0),
        })
    if (not isinstance(watches, list) or len(watches) != len(specs)
            or {w.get("tag") for w in watches} != set(specs)):
        raise ValueError("missing/duplicate/extra R01 private watch")
    for watch in watches:
        symbol, capacity, row, tail, offset = specs[watch["tag"]]
        length = capacity * row + tail
        expected = dict(schema=version[1], capacity=capacity, row_bytes=row,
                        count_offset=capacity * row if tail else None)
        if (watch.get("layout") != expected
                or watch.get("symbol") != "minikernel::" + symbol
                or watch.get("length") != length
                or watch.get("value_offset") != offset
                or watch.get("symbol_size") != length + offset
                or watch.get("address") != watch.get("symbol_address", -1) + offset):
            raise ValueError("private watch disagrees with frozen protocol: " + symbol)
        initial = watch.get("initial")
        if (not isinstance(initial, list) or len(initial) != length
                or any(type(b) is not int or not 0 <= b <= 255 for b in initial)):
            raise ValueError("invalid private watch initial bytes: " + symbol)
    return True
