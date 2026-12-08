"""Bind native build-policy claims to the actual ELF, without executing it."""
import hashlib
import json
from pathlib import Path
import struct

SCHEMA = "txplane.native-link-layout.v1"


def _require(condition, message):
    if not condition:
        raise ValueError("native link layout: " + message)


def inspect_elf(path):
    """Inspect one immutable byte buffer; neither nm nor a native process is needed."""
    data = Path(path).read_bytes()

    def unpack(fmt, offset):
        _require(0 <= offset <= len(data) - struct.calcsize(fmt), "truncated ELF table")
        return struct.unpack_from(fmt, data, offset)

    def contents(offset, size):
        _require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset,
                 "ELF section or segment exceeds file")
        return data[offset:offset + size]

    def name(table, offset):
        _require(0 <= offset < len(table), "invalid ELF string offset")
        end = table.find(b"\0", offset)
        _require(end >= 0, "unterminated ELF string")
        try:
            return table[offset:end].decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("native link layout: invalid UTF-8 symbol/section name") from error

    h = unpack("<16sHHIQQQIHHHHHH", 0)
    _require(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1] in (2, 3)
             and h[2] == 62 and h[3] == 1, "expected an ELF64 little-endian x86_64 executable")
    _require(h[8] == 64 and h[9] == 56 and 0 < h[10] < 65535
             and h[11] == 64 and 0 < h[12] and 0 < h[13] < h[12],
             "unsupported ELF header/table sizes")
    contents(h[5], h[9] * h[10])
    contents(h[6], h[11] * h[12])
    loads = []
    for i in range(h[10]):
        kind, flags, offset, address, physical, file_size, memory_size, alignment = unpack(
            "<IIQQQQQQ", h[5] + i * h[9])
        if kind != 1:  # PT_LOAD
            continue
        contents(offset, file_size)
        _require(file_size <= memory_size, "PT_LOAD file size exceeds memory size")
        _require(alignment in (0, 1) or (alignment & (alignment - 1) == 0
                 and address % alignment == offset % alignment), "invalid PT_LOAD alignment")
        loads.append({"offset": offset, "address": address, "physical_address": physical,
                      "file_size": file_size, "memory_size": memory_size,
                      "flags": flags, "alignment": alignment})
    _require(loads, "missing PT_LOAD segments")
    sections = [unpack("<IIQQQQIIQQ", h[6] + i * h[11]) for i in range(h[12])]
    strings = sections[h[13]]
    _require(strings[1] == 3, "section names are not a string table")
    names = contents(strings[4], strings[5])
    texts = [(i, section) for i, section in enumerate(sections) if name(names, section[0]) == ".text"]
    _require(len(texts) == 1, "missing or duplicate .text section")
    text_index, section = texts[0]
    _require(section[1] == 1 and section[2] & 6 == 6 and section[5] > 0,
             ".text is not allocated executable file content")
    contents(section[4], section[5])
    text = {"address": section[3], "offset": section[4], "size": section[5],
            "alignment": section[8]}
    _require(any(segment["flags"] & 1
                 and segment["offset"] <= text["offset"]
                 and text["offset"] + text["size"] <= segment["offset"] + segment["file_size"]
                 and text["address"] == segment["address"] + text["offset"] - segment["offset"]
                 for segment in loads), ".text has no matching executable PT_LOAD")
    vm = []
    has_symbols = False
    for symbols in sections:
        if symbols[1] != 2:  # SHT_SYMTAB; a stripped binary cannot prove VM boundaries.
            continue
        has_symbols = True
        _require(symbols[9] == 24 and symbols[5] % 24 == 0 and symbols[6] < len(sections),
                 "invalid symbol table")
        contents(symbols[4], symbols[5])
        strings = sections[symbols[6]]
        _require(strings[1] == 3, "symbol names are not a string table")
        strings = contents(strings[4], strings[5])
        for offset in range(symbols[4], symbols[4] + symbols[5], 24):
            symbol_name, info, _, index, address, size = unpack("<IBBHQQ", offset)
            if info & 15 != 2 or index != text_index:  # STT_FUNC in .text
                continue
            symbol_name = name(strings, symbol_name)
            if "riscv32_vm" not in symbol_name:
                continue
            _require(size > 0 and text["address"] <= address
                     and address + size <= text["address"] + text["size"],
                     "VM function exceeds .text")
            vm.append({"name": symbol_name, "address": address, "size": size})
    vm.sort(key=lambda symbol: (symbol["name"], symbol["address"], symbol["size"]))
    unaligned = [symbol for symbol in vm if symbol["address"] % 64]
    encoded = json.dumps(vm, sort_keys=True, separators=(",", ":")).encode()
    return {"schema": SCHEMA, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "elf": {"class": 64, "byte_order": "little", "machine": "x86_64",
                    "type": h[1], "entry": h[4]}, "load_segments": loads, "text": text,
            "vm_functions": {"symbol_table_present": has_symbols, "count": len(vm),
                             "alignment_bytes": 64, "all_aligned": bool(vm) and not unaligned,
                             "symbols_sha256": hashlib.sha256(encoded).hexdigest(),
                             "unaligned": unaligned,
                             "formal_loops": [symbol for symbol in vm if "run_formal_loop_bound" in symbol["name"]]}}


def _bind_policy(actual, policy):
    from build_tools.native_build_policy import native_policy
    _require(policy == native_policy(), "unknown or changed native build policy")
    page, function = policy["page_alignment"], policy["function_alignment"]
    executable = [segment for segment in actual["load_segments"] if segment["flags"] & 1]
    _require(executable and all(segment["address"] % page == 0
                               and segment["offset"] % page == 0
                               and segment["alignment"] >= page
                               and segment["flags"] & 2 == 0 for segment in executable),
             "executable PT_LOAD does not satisfy separate-code page alignment")

    def pages_overlap(left_start, left_size, right_start, right_size):
        return (left_size > 0 and right_size > 0
                and left_start // page < (right_start + right_size + page - 1) // page
                and right_start // page < (left_start + left_size + page - 1) // page)

    for code in executable:
        for other in actual["load_segments"]:
            if other["flags"] & 1:
                continue
            _require(not pages_overlap(code["address"], code["memory_size"],
                                       other["address"], other["memory_size"])
                     and not pages_overlap(code["offset"], code["file_size"],
                                           other["offset"], other["file_size"]),
                     "executable PT_LOAD shares a mapping page with non-executable data")
    _require(actual["text"]["alignment"] >= function
             and actual["text"]["address"] % function == 0,
             ".text does not satisfy function alignment")
    functions = actual["vm_functions"]
    _require(functions["all_aligned"] and functions["formal_loops"],
             "missing or unaligned VM function boundary evidence")
    return {**actual, "provenance": "declared-policy", "policy": native_policy()}


def build_evidence(path, policy):
    """A policy declaration is accepted only with matching actual ELF boundaries."""
    return _bind_policy(inspect_elf(path), policy)


def validate_record(path, record, *, allow_legacy=False):
    """Strict current cache admission; explicit observational fallback for history."""
    actual = inspect_elf(path)
    _require(actual["sha256"] == record.get("driver_sha256"), "driver digest differs")
    fields = ("native_build_policy" in record, "native_link_layout" in record)
    if not any(fields):
        _require(allow_legacy, "current driver cache lacks native policy/layout evidence; rebuild")
        return {**actual, "provenance": "legacy-elf", "policy": None}
    _require(all(fields), "incomplete native policy/layout evidence")
    expected = _bind_policy(actual, record["native_build_policy"])
    _require(json.dumps(record["native_link_layout"], sort_keys=True, separators=(",", ":"))
             == json.dumps(expected, sort_keys=True, separators=(",", ":")),
             "recorded ELF layout differs from actual driver")
    return expected
