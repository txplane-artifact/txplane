"""Bounded exclusive symbol diagnostics, separate from admitted timing costs."""
from t6_scan import encoded, integer, require

MODE = "exclusive-diagnostic-v1"
MAX_SYMBOLS = 4096
U64_LIMIT = 2 ** 64
CALLER_MODE = 'verified-calls-v1'
CALLER_HELPERS = frozenset(('memcpy', 'memset', 'sha2::sha256::compress256'))


def _configuration(value):
    return value if isinstance(value, dict) else {}


def has_symbol_timing(sequence):
    """Detect any part, including an incomplete or unrequested diagnostic."""
    if "execution_symbol_timing" in sequence:
        return True
    for config in (sequence.get("configuration"),
                   _configuration(sequence.get("execution_request")).get("configuration")):
        partition = _configuration(_configuration(config).get("e06_execution_partition"))
        if "symbol_timing" in partition:
            return True
    records = _configuration(sequence.get("host_stages")).get("transactions", [])
    for record in records if isinstance(records, list) else []:
        partitions = _configuration(record).get("execution_partitions", [])
        if any(isinstance(partition, dict) and "symbol_timing" in partition
               for partition in (partitions if isinstance(partitions, list) else [])):
            return True
    return False


def validate_symbol_map(sequence):
    if not has_symbol_timing(sequence):
        return None
    actual = _configuration(sequence.get("configuration"))
    requested = _configuration(_configuration(sequence.get("execution_request")).get("configuration"))
    partition = requested.get("e06_execution_partition")
    caller = isinstance(partition, dict) and 'caller_context' in partition
    require(isinstance(partition, dict) and set(partition) == ({"kernel_symbols", "symbol_timing"} | ({'caller_context'} if caller else set()))
            and (not caller or partition['caller_context'] == CALLER_MODE)
            and partition["symbol_timing"] == MODE
            and encoded(actual.get("e06_execution_partition")) == encoded(partition),
            "unrequested/mismatched exclusive symbol diagnostic mode")
    require(actual.get("cost_measurement") == requested.get("cost_measurement") == "e06-clock-v1"
            and actual.get("host_stage_probe") == requested.get("host_stage_probe")
            and requested.get("host_stage_probe") in ("coarse-v1", "trace")
            and _configuration(sequence.get("host_stages")).get("probe") == requested["host_stage_probe"],
            "symbol diagnostics require matching clocked stage probes")
    source = partition["kernel_symbols"]
    require(isinstance(source, dict) and set(source) == {"path", "sha256"}
            and isinstance(source["path"], str) and source["path"]
            and isinstance(source["sha256"], str) and len(source["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in source["sha256"]),
            "invalid symbol diagnostic Kernel binding")
    value = sequence.get("execution_symbol_timing")
    require(isinstance(value, dict) and set(value) == ({"schema", "scope", "kernel_sha256", "symbols"} |
                ({'caller_context', 'caller_context_helper_ids'} if caller else set()))
            and value["schema"] == ("txplane.execution-symbol-map.v2" if caller else "txplane.execution-symbol-map.v1")
            and value["scope"] == "diagnostic-only" and value["kernel_sha256"] == source["sha256"],
            "missing/invalid/unbound execution symbol map")
    symbols = value["symbols"]
    require(isinstance(symbols, list) and 1 <= len(symbols) <= MAX_SYMBOLS,
            "missing/oversized execution symbol map")
    previous_end = 0
    for index, symbol in enumerate(symbols):
        require(isinstance(symbol, dict) and set(symbol) == {"id", "start", "end", "symbol"}
                and type(symbol["id"]) is int and symbol["id"] == index
                and integer(symbol["start"], previous_end) and integer(symbol["end"], symbol["start"] + 1)
                and symbol["end"] < 2 ** 32
                and isinstance(symbol["symbol"], str) and symbol["symbol"],
                "invalid/overlapping/out-of-order execution symbol range")
        previous_end = symbol["end"]
    if caller:
        helpers = value['caller_context_helper_ids']
        require(value['caller_context'] == CALLER_MODE and isinstance(helpers, list)
                and all(type(i) is int for i in helpers)
                and helpers == [s['id'] for s in symbols if s['symbol'] in CALLER_HELPERS],
                'unbound/unreviewed caller context helper set')
    return value


def validate_symbol_rows(partition, symbol_map, phase_names):
    value = partition.get("symbol_timing")
    caller = symbol_map['schema'] == 'txplane.execution-symbol-map.v2'
    helpers = set(symbol_map.get('caller_context_helper_ids', []))
    require(isinstance(value, dict) and set(value) == {"schema", "scope", "rows"}
            and value["schema"] == ("txplane.execution-symbol-timing.v2" if caller else "txplane.execution-symbol-timing.v1") and value["scope"] == "diagnostic-only",
            "missing/invalid execution symbol timing")
    rows = value["rows"]
    count = len(symbol_map["symbols"])
    require(isinstance(rows, list) and len(rows) <= count + len(phase_names) * (1 + len(helpers)),
            "invalid/oversized execution symbol timing rows")
    totals, named, unnamed = {}, set(), set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"symbol_id", "name", "exclusive_ns", "segments"}
                and isinstance(row["name"], str) and row["name"] in phase_names
                and integer(row["exclusive_ns"]) and row["exclusive_ns"] < U64_LIMIT
                and integer(row["segments"], 1) and row["segments"] < U64_LIMIT,
                "invalid execution symbol timing row")
        symbol_id, name = row["symbol_id"], row["name"]
        if symbol_id is None:
            require(name not in unnamed, "duplicate unnamed symbol timing family")
            unnamed.add(name)
        else:
            require(integer(symbol_id), 'invalid symbol ID type')
            key = (symbol_id, name) if symbol_id in helpers else symbol_id
            require(integer(symbol_id) and symbol_id < count and key not in named
                    and name.startswith("kernel.") and name != "kernel.auth/security",
                    "invalid/duplicate symbol ID or non-Kernel symbol family")
            named.add(key)
        total = totals.setdefault(name, [0, 0])
        total[0] += row["exclusive_ns"]
        total[1] += row["segments"]
    expected = {row["name"]: [row["exclusive_ns"], row["segments"]] for row in partition["rows"]}
    require(totals == expected, "execution symbol timing does not reconcile by family and segments")


def hotspots(sequence):
    """Produce an offline diagnostic table; never invoke formal cost analysis."""
    from stage_stats import validate_stages
    symbol_map = validate_symbol_map(sequence)
    require(symbol_map is not None, "exclusive symbol diagnostics were not observed")
    validate_stages(sequence)
    groups = {}
    for tx, record in zip(sequence["transactions"], sequence["host_stages"]["transactions"]):
        for partition in record.get("execution_partitions", []):
            for row in partition["symbol_timing"]["rows"]:
                key = (tx["role"], tx["lifecycle_phase"], tx["receipt"]["raw_status"], row["name"], row["symbol_id"])
                if key not in groups:
                    groups[key] = {"role": key[0], "lifecycle": key[1], "raw_status": key[2],
                        "name": key[3], "symbol_id": key[4],
                        "symbol": None if key[4] is None else symbol_map["symbols"][key[4]]["symbol"],
                        "exclusive_ns": 0, "segments": 0, "observed_transactions": 0}
                total = groups[key]
                total["exclusive_ns"] += row["exclusive_ns"]
                total["segments"] += row["segments"]
                total["observed_transactions"] += 1
    rows = sorted(groups.values(), key=lambda row: (-row["exclusive_ns"], row["role"], row["lifecycle"],
        row["raw_status"], row["name"], -1 if row["symbol_id"] is None else row["symbol_id"]))
    return {"schema": "txplane.execution-symbol-hotspots.v1", "scope": "diagnostic-only", "science_pass": False,
            "process_instance_id": sequence.get("process_instance_id"), "cell_id": sequence.get("cell_id"),
            "kernel_sha256": symbol_map["kernel_sha256"], "rows": rows,
            "accounting": "exclusive symbol buckets partition the existing family ledger; nested Host spans excluded",
            "limits": ["host interpreter elapsed time, not native machine cycles or pure guest execution cost",
                       "symbol ranges structurally checked; RX/PT_LOAD membership is attested by the producer",
                       "diagnostic-only; no full-mechanism proof, formal timing comparison or tail admission"]}

