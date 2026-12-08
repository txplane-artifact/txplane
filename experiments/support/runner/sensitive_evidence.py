"""Independent checks of bounded retired USER accesses and pre-DENY material.

Addresses are diagnostic identities, not business IDs. No expected counts are
accepted from the producer. ELF ranges come from the checksum-verified handoff.
"""
from security_observation import legacy_security_calls

import struct
import zlib

from sensitive_workloads import security_spec
from sensitive_schedule import operation_index
from t6_scan import integer, require

MAX_ROWS = 1 << 20
STRIDE = 28


def decode(evidence):
    require(evidence.get("schema") == "txplane.user-execution.v1" and
            evidence.get("encoding") == "zlib-le-u32x7-v1", "unknown USER observation")
    require(evidence.get("error") is None, "incomplete USER observation")
    count = evidence.get("row_count")
    require(integer(count) and count <= MAX_ROWS, "invalid retired row count")
    encoded = evidence.get("memory_zlib_hex")
    require(isinstance(encoded, str) and len(encoded) <= (MAX_ROWS * STRIDE + 65536) * 2,
            "oversized/missing retired trace")
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(bytes.fromhex(encoded), count * STRIDE + 1)
    except zlib.error as error:
        raise ValueError("invalid retired compression") from error
    require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail and
            len(raw) == count * STRIDE, "truncated/oversized/trailing retired trace")
    views = evidence.get("views")
    require(isinstance(views, list) and len(views) <= 128 and
            len({v["id"] for v in views}) == len(views), "invalid USER views")
    known = {v["id"] for v in views}
    rows = list(struct.iter_unpack("<7I", raw))
    require(all(v in known and w in (1, 2, 4) and s in (0, 1) and x < 1 << (8*w)
                and a+w <= 1 << 32 and p+w <= 1 << 32
                for v, pc, a, w, s, x, p in rows), "malformed retired access")
    return rows


def member_view(evidence, sequence, member):
    artifact = sequence["member_artifact_ids"][member]
    found = [(v, m) for v in evidence["views"] for m in v["members"] if m["artifact_id"] == artifact]
    require(len(found) == 1, "missing/ambiguous actual member view")
    view, member = found[0]
    # Suite7 root USER slot starts at RVA zero; zero is a valid image base.
    require(integer(view["epoch"], 1) and integer(member["image_base"]), "invalid live member mapping")
    return view["id"], member["image_base"]


def memory(cell, evidence, rows, sequence, manifest):
    view, base = member_view(evidence, sequence, "bench")
    symbol = manifest["memory_buffer"]
    require(symbol["size"] == 65536 * 4, "wrong frozen memory capacity")
    start = base + symbol["rva"]
    actual = [(a-start, w, s, x) for v, pc, a, w, s, x, physical in rows
              if v == view and a < start+symbol["size"] and a+w > start]
    pages, mode, seed = cell["args"]
    words = pages * 1024
    expected = [(i*4, 4, 1, seed ^ i) for i in range(words)]
    index = seed & (words-1)
    for i in range(pages if mode == 4 else words):
        index = i if mode == 0 else i*1024 if mode == 4 else (index*1664525+1013904223) & (words-1)
        value = seed ^ index
        expected.append((index*4, 4, 0, value))
        if mode >= 2:
            expected.append((index*4, 4, 1, (value + int(mode in (2, 4))) & 0xffffffff))
    require(actual == expected, "retired memory order/address/width/value/count differs from workload")
    require(evidence["oog"] is None, "successful memory work has OOG observation")


def depth(cell, evidence, rows, sequence, manifest):
    prior_end = -1
    for i in range(cell["depth"]):
        name = f"depth{i}"
        view, base = member_view(evidence, sequence, name)
        symbol = manifest["prefix_ranges"][name]
        start, end = base+symbol["rva"], base+symbol["rva"]+symbol["size"]
        selected = [(position, row) for position, row in enumerate(rows) if row[0] == view and start <= row[1] < end]
        require(selected and selected[0][0] > prior_end, "missing/unordered actual prefix execution")
        prior_end = selected[-1][0]
        # A leaf volatile local: initial store, 256 read/LCG/store pairs. The
        # compiler may return the last value in a register or load it once more.
        # Other compiler stack spills must not stand in for completed rounds.
        candidates = {r[2] for _, r in selected if r[3:6] == (4, 1, i+1)}
        expected = [(4, 1, i+1)]
        value = i+1
        for _ in range(256):
            expected.append((4, 0, value))
            value = (value*1664525+1013904223) & 0xffffffff
            expected.append((4, 1, value))
        matches = [a for a in candidates if [r[3:6] for _, r in selected if r[2] == a]
                   in (expected, expected + [(4, 0, value)])]
        require(len(matches) == 1, "prefix did not complete 256 actual volatile transitions")
    if cell["variant"] == "oog":
        point = evidence.get("oog")
        symbol = manifest["leaf_ranges"][name]
        require(point and point["user"] is True and point["view_id"] == view and
                base+symbol["rva"] <= point["pc"] < base+symbol["rva"]+symbol["size"],
                "OOG did not occur inside the frozen leaf USER burn")
    else:
        require(evidence["oog"] is None, "control unexpectedly exhausted")


def late(cell, row, rows, index):
    evidence = row["receipt"]["workload_observation"]["security_invocations"]
    calls = legacy_security_calls(evidence)
    require(len(calls) == 1, "wrong candidate check invocation count")
    call = calls[0]
    spec = security_spec(cell["security"])
    require(call["module_id"] == spec["module_id"] and call["config_hex"] == spec["config_hex"] and
            len(call["config_byte_reads"]) == 4 and all(n > 0 for n in call["config_byte_reads"]),
            "wrong late module/config consumption")
    primary = operation_index(cell, index) is not None
    deny = primary and cell["variant"] == "reject"
    require(call["abi_status"] == 0 and call["output_hex"] == struct.pack("<II", 2 if deny else 1, 77 if deny else 0).hex(),
            "wrong actual late ALLOW/DENY")
    raw = bytes.fromhex(call["input_hex"])
    require(len(raw) >= 44, "short candidate typed input")
    header = struct.unpack_from("<11I", raw)
    require(header[0] == 3 and header[9] == len(raw) and header[10] == 0 and header[5] == 32
            and 44 <= header[4] <= len(raw)-32, "invalid effect hook header")
    offset, length = struct.unpack_from("<II", raw, header[4])
    candidate = call["candidate"]
    stage = bytes.fromhex(candidate["stage_hex"])
    require(offset+length <= len(raw) and raw[offset:offset+length] == stage and len(stage) >= 48,
            "candidate is not the actual checked effect buffer")
    h = struct.unpack_from("<12I", stage)
    count = cell["args"][0] if primary else 0
    require(h[0] == 48 and h[1] == len(stage) and h[3] == count and h[9] == int(primary)
            and len(candidate["objects"]) == count and len(candidate["events"]) == h[9]
            and h[2]+40*count <= len(stage) and h[8]+28*h[9] <= len(stage), "wrong candidate counts/regions")
    identities, bases = set(), set()
    for i, obj in enumerate(candidate["objects"]):
        material = struct.unpack_from("<10I", stage, h[2]+i*40)
        require(material[1:3] == (1, 7) and material[3] > 0 and material[4] == 4096,
                "candidate is not a page CREATE")
        identities.add(material[0])
        base = obj["physical_base"]
        require(integer(base, 1) and base % 4096 == 0, "bad candidate PageSpan address")
        bases.add(base)
        require(obj["data_hex"] == (b"\x5a"*4096).hex(), "wrong candidate bytes before rejection")
        writes = {}
        for view, pc, address, width, write, value, physical in rows:
            if write and base <= physical < base+4096:
                require(physical+width <= base+4096, "candidate write crosses span")
                writes.update((physical-base+j, byte) for j, byte in enumerate(value.to_bytes(width, "little")))
        require(len(writes) == 4096 and all(b == 0x5a for b in writes.values()),
                "candidate bytes lack completed retired USER writes")
    require(len(identities) == count and len(bases) == count, "duplicate candidate object/span")
    for i, event in enumerate(candidate["events"]):
        material = struct.unpack_from("<7I", stage, h[8]+i*28)
        require(material[0] == 0 and material[2] == 1 and material[4] == 0 and material[6] == 20 and
                event == {"topics_hex": "", "payload_hex": b"late-write-candidate".hex()}, "wrong candidate event")


def verify_work(cell, sequence, manifest):
    transactions = sequence["transactions"][1:]
    first = transactions[0]["receipt"].get("workload_observation", {}).get("user_execution")
    if first is None:
        return ["retired memory (USER), pre-DENY candidate or prefix/OOG observations unavailable"]
    require(manifest is not None, "missing independently verified ELF observation ranges")
    for index, row in enumerate(transactions):
        evidence = row["receipt"]["workload_observation"].get("user_execution")
        require(evidence is not None, "missing USER observation in recovery")
        rows = decode(evidence)
        if cell["family"] == "late":
            late(cell, row, rows, index)
        elif operation_index(cell, index) is not None:
            {"memory": memory, "depth": depth}[cell["family"]](cell, evidence, rows, sequence, manifest)
        if operation_index(cell, index) is None:
            require(evidence["oog"] is None, "recovery unexpectedly exhausted")
    return []
