"""Independent E03 outcome, accounting and physical-boundary evidence checks."""
import hashlib
import json
import re
import struct
import zlib

from domain_workloads import command, encoded, reference, require
from execution_protocol import validate_common
from slot_geometry import SLOT_SPAN

ERROR_NAMES = (None, "InvalidTransaction", "DuplicateTransaction", "ArtifactNotFound", "ArtifactDigestMismatch",
    "ArtifactConflict", "ObjectNotFound", "ObjectVersionMismatch", "ProfileNotFound", "ProfileBusy", "VmCreateFailed",
    "VmExecutionFailed", "UnsealedEffect", "InvalidEffect", "ResourceExhausted", "CommitFailed", "CodecError",
    "ManifestNotFound", "InvalidManifest", "InvalidAbi", "ResourceLimitExceeded", "VmCleanupFailed",
    "VmBackendUnavailable", "GasObjectImported", "DeploymentVerificationFailed")
RESET_COUNTS = {"views", "spans", "global_mappings", "private_owners", "object_watches", "dirty_pages",
    "slot_backings", "staging", "resident_nonzero_bytes", "pc", "registers", "private_state", "profile",
    "object_handles", "contract_domains", "translation_cache", "write_permit", "termination"}

def member_artifacts(digest, names):
    """Reconstruct the BPA's public member identities independently of Chain."""
    package_hash = bytes.fromhex(digest)
    require(len(package_hash) == 32 and len(set(names)) == len(names) and names, 'invalid BPA identity')
    result = {names[0]: 100}
    for index, name in enumerate(names[1:], start=1):
        value = 0xcbf29ce484222325
        for byte in b'txplane-suite2-bpa-member-v1\0' + package_hash + index.to_bytes(4, 'little') + name.encode():
            value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        result[name] = value | (1 << 63)
    return result


def fresh_type_bindings(sequence, members, declarations):
    """Reconstruct registration in BPA member and declaration order on a fresh ledger."""
    identities = member_artifacts(sequence['bpa_sha256'], members)
    require(sequence.get('member_artifact_ids') == identities, 'deployed member identities differ from BPA')
    bindings, expected = {}, []
    for name in members:
        rows = []
        for local in declarations.get(name, ()):
            deployed = 0x80000000 + len(bindings)
            bindings[name, local] = deployed
            rows.append([local, deployed])
        expected.append(dict(name=name, artifact_id=identities[name], type_bindings=rows,
                             create_set=[deployed for _, deployed in rows]))
    # Timed runs expose only ledger endpoints. Their paired diagnostic attests
    # actual registration, independently checked against the same BPA bytes.
    observed = [] if sequence.get('diagnostic') is False else expected
    require(sequence.get('deployed_type_bindings') == observed, 'published type definitions or create sets differ')
    return bindings


def parse_symbols(text):
    """Read nm -S -C evidence whose executable bytes were bound by the builder."""
    result = {}
    for line in text.splitlines():
        match = re.match(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[tT]\s+e03_\w+::e03_\w+::"
                         r"(a|b|c|x|root|pointer_probe|route)(?:::[hH][0-9a-f]+)?$", line)
        if match:
            address, size, name = match.groups()
            require(name not in result and int(size, 16) > 0, "duplicate/empty business symbol")
            result[name] = dict(offset=int(address, 16), size=int(size, 16))
    return result


def business_calls(case):
    """Frozen logical graph, independent of runtime counters and adapter source."""
    counts = dict(a=0, b=0, c=0, x=0)
    for branch in range(2):
        external = branch < case["external_ratio"] // 50
        role = "x" if external else ("b", "c")[branch]
        for _ in range(case["depth"]):
            counts[role] += 1
            role = "x" if external and role != "x" else "a" if case["shape"] == "callback" and role in "bcx" else "b" if role == "c" else "c"
    return counts


class ReceiptReader:
    """Bounded reader for frozen receipt wires; no chain/runtime code is imported."""
    def __init__(self, data):
        self.data, self.offset = data, 0

    def take(self, count):
        require(type(count) is int and 0 <= count <= 16 * 1024 * 1024, "invalid receipt length")
        end = self.offset + count
        require(end <= len(self.data), "truncated canonical receipt")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def blob(self):
        return self.take(self.number(4))

    def vector(self, read):
        count = self.number(4)
        require(count <= 4096, "receipt vector exceeds limit")
        return [read() for _ in range(count)]

    def optional(self, read):
        present = self.number(1)
        require(present in (0, 1), "noncanonical optional receipt field")
        return read() if present else None


def canonical_receipt(row):
    reader = ReceiptReader(bytes.fromhex(row["canonical_receipt_hex"]))
    require(reader.take(4) == b"RCPT", "wrong receipt protocol")
    version=reader.number(2)
    require(version in (1,2), "wrong receipt protocol")
    result = {"transaction_id": reader.number(8)}
    status = reader.number(1)
    require(status in (1, 2), "unknown receipt status")
    result["status"] = "Committed" if status == 1 else "Rejected"
    rejection = reader.number(2) if status == 2 else None
    require(rejection is None or 0 < rejection < len(ERROR_NAMES), "unknown rejection code")
    authority = reader.number(1)
    require(authority == 3, "receipt is not guest-sealed")
    for name in ("changed_objects", "created_objects", "deleted_objects"):
        result[name] = reader.vector(lambda: reader.number(8))
        require(result[name] == sorted(set(result[name])), "noncanonical object effect set")
    result["events_hex"] = reader.vector(lambda: reader.blob().hex())

    def event():
        return dict(frame_id=reader.number(4), contract_handle=reader.number(4),
                    event_type=reader.number(4), topics_hex=reader.blob().hex(), payload_hex=reader.blob().hex())

    result["events"] = reader.vector(event)

    def failure():
        kind = reader.number(4)
        require(kind in (1, 2, 3), "unknown canonical failure kind")
        return dict(kind={1: "UserPanic", 2: "UserTrap", 3: "SemanticError"}[kind],
                    error_code=reader.number(4), source_frame_id=reader.number(4),
                    source_contract_handle=reader.number(4), message_hex=reader.blob().hex())

    result["failure"] = reader.optional(failure)
    fee = reader.optional(lambda: dict(object_id=reader.number(8), gas_used=reader.number(8), amount=reader.number(8)))
    native_unit = reader.number(1)
    require(native_unit == 3, "receipt is not charged in RISC-V instructions")
    for name in ("native_instructions", "gas_consumed", "kcalls", "hcalls", "copied_bytes",
                 "cross_domain_calls", "peak_memory_bytes"):
        result[name] = reader.number(8)
    result["trace"] = reader.vector(lambda: reader.blob().decode("utf-8"))
    # RCPT v2 appends one ledger artifact identity per event, after the trace.
    event_artifact_ids=[reader.number(8) or None for _ in result['events']] if version==2 else [None]*len(result['events'])
    require(reader.offset == len(reader.data), "trailing canonical receipt bytes")
    require(row.get("raw_status") == ("Committed" if status == 1 else f"Rejected({ERROR_NAMES[rejection]})"),
            "canonical rejection code disagrees with raw status")
    require(result["events_hex"] == [e["payload_hex"] for e in result["events"]], "event payload/material mismatch")
    for name, value in result.items():
        require(row.get(name) == value, f"canonical receipt disagrees with {name}")
    require(row["object_effect_count"] == sum(len(result[n]) for n in
            ("changed_objects", "created_objects", "deleted_objects")), "object effect count mismatch")
    return result | {"fee": fee, "rejection_code": rejection,
                     "receipt_version":version,"event_artifact_ids":event_artifact_ids}


def observation(receipt):
    values = [json.loads(t.split(";", 1)[1]) for t in receipt["trace"]
              if t.startswith("txplane-workload-observation-v1;")]
    require(len(values) == 1, "missing/duplicate trusted workload observation")
    value = values[0]
    require(value["schema"] == "txplane.workload.observation.v1", "unknown observation schema")
    for name in ("host_work", "instruction_mix", "user_execution", "user_control_transfers",
                 "failure_observation", "security_invocations", "function_invocations"):
        if value.get(name) is not None:
            require(value[name]["error"] is None, f"incomplete {name} observation")
    return value


def frames(value, *, physical_trap=False):
    data = bytes.fromhex(value["frame_history_hex"])
    require(len(data) >= 152, "truncated frame-history header")
    magic, version, count, next_id, flags, byte_len = struct.unpack_from("<6I", data)
    require(magic == 0x484d5246 and version == 3 and count == next_id and 1 <= count <= 65
            and flags == 0 and byte_len == len(data) == 152 + count * 16, "invalid kernel frame history")
    rows = [struct.unpack_from("<4I", data, 152 + i * 16) for i in range(count)]
    require(rows[0][0] == 0xffffffff, "root has a parent")
    require(all(parent < i for i, (parent, _, _, _) in enumerate(rows) if i), "invalid frame ancestry")
    require(all(state in ((0, 1, 2) if physical_trap else (1, 2)) for _, _, _, state in rows), "unfinished frame after terminal")
    slots = struct.unpack_from("<32I", data, 24)
    live = [v for v in slots if v != 0xffffffff]
    require(slots[0] == 0xffffffff and len(live) == len(set(live))
            and all(v < count and rows[v][3] == 0 for v in live), "invalid live slot/frame binding")
    require(physical_trap or not live, "live slot binding after terminal")
    return rows


def layout_regions(member, base):
    page = lambda value: (value + 4095) & ~4095
    code_end = base + page(member["code_bytes"])
    data = code_end + page(member["rodata_bytes"])
    heap = data + page(member["data_bytes"])
    stack_top = base - member["member_base_offset"] + member["initial_sp_offset"]
    stack = stack_top - page(member["stack_bytes"])
    return dict(text=(base, code_end), rodata=(code_end, data), data=(data, heap),
                heap=(heap, heap + page(member["heap_bytes"])), stack=(stack, stack_top),
                guard=(stack - 4096, stack))


def physical(case, receipt, value, members, probe, symbols=None, *, strict=False):
    fault = bool(receipt["failure"] and receipt["failure"]["kind"] == "UserTrap")
    history = frames(value, physical_trap=fault)
    if fault:
        require("txplane-rv32:abort" in receipt["trace"], "physical fault lacks VM abort evidence")
        failure = receipt["failure"]
        source = failure["source_frame_id"]
        require(source < len(history) and history[source][1] == failure["source_contract_handle"]
                and history[source][3] == 0, "fault source does not match interrupted frame")
    if case["kind"] in ("business", "business-failure", "grant-denied"):
        cross = 2 * case["depth"] if case["variant"] == "separate" else case["external_ratio"] * case["depth"] // 50
        require(receipt["cross_domain_calls"] == cross and len(history) == cross + 1,
                "missing/extra cross-domain call or forged Frame count")
        child_entry = 0 if case.get("flavor") == "internal" else 1
        require(history[0][2] == 0 and all(row[2] == child_entry for row in history[1:]), "unexpected target entry")
        expected_parents = [0xffffffff]
        for branch in range(2):
            parent = 0
            if case["variant"] == "separate" or branch < case["external_ratio"] // 50:
                for _ in range(case["depth"]):
                    expected_parents.append(parent)
                    parent = len(expected_parents) - 1
        require([row[0] for row in history] == expected_parents, "incorrect actual nested call topology")
        if case["kind"] == "business":
            require(all(state == 1 for _, _, _, state in history), "successful business left failed frame")
    if probe == "off":
        require(value.get("user_control_transfers") is None and value.get("user_execution") is None,
                "unrequested per-instruction probe")
        if strict:
            require(type(value.get("peak_allocator_reserved_bytes")) is int and value["peak_allocator_reserved_bytes"] > 0
                    and value.get("peak_allocator_scope"), "missing scoped allocator high-water observation")
        return {"frame_count": len(history), "peak_allocator_reserved_bytes": value.get("peak_allocator_reserved_bytes")}
    layouts = value["domain_layouts"]
    require(layouts and len({p["domain_id"] for p in layouts}) == len(layouts), "missing/duplicate domain layout")
    require(all(type(p["domain_span"]) is int and 0 < p["domain_span"] <= SLOT_SPAN
                and all(0 <= m["member_base_offset"] < m["initial_sp_offset"] <= p["domain_span"]
                        for m in p["members"]) for p in layouts),
            "domain/member layout exceeds the 16 MiB process slot")
    root = next(p for p in layouts if any(m["artifact_id"] == members["e03_a"] for m in p["members"]))
    expected_root_size = case["size"] if case["variant"] == "group" else 1
    require(len(root["members"]) == expected_root_size, "incorrect deployed root member set")
    require(root["load_member_set"] == list(range(case["declared"] if case["variant"] == "group" else 1)),
            "incorrect actual root loading set")
    require((root["link_binding_count"] > 0) == (case["variant"] == "group"), "group link table topology mismatch")
    views = value["user_execution"]["views"]
    require(len({v["id"] for v in views}) == len(views), "duplicate MemoryViewID")
    require(all(v["initial_pte_count"] > 0 for v in views), "missing actual PTE counts")
    require(views and views[0]["slot_id"] == views[0]["slot_base"] == 0, "root slot identity changed")
    by_handle = {p["domain_load_handle"]: p for p in layouts}
    for view in views:
        require(view["load_handle"] in by_handle and view["slot_base"] == view["slot_id"] * SLOT_SPAN,
                "view is not bound to the observed domain/slot")
        plan = by_handle[view["load_handle"]]
        actual = sorted(view["members"], key=lambda m: m["member_index"])
        expected = [dict(artifact_id=m["artifact_id"], member_index=m["member_index"],
                         image_base=view["slot_base"] + m["member_base_offset"])
                    for m in plan["members"] if m["member_index"] in plan["load_member_set"]]
        require(actual == expected, "MemoryView loaded member set/base changed")
        page_count = (plan["link_span"] + 4095) // 4096
        page_count += sum((m[field] + 4095) // 4096 for m in plan["members"]
                          if m["member_index"] in plan["load_member_set"]
                          for field in ("code_bytes", "rodata_bytes", "data_bytes", "heap_bytes", "stack_bytes"))
        has_object = view["id"] == views[0]["id"] or case["kind"] in ("business", "business-failure", "grant-denied")
        require(view["initial_pte_count"] == page_count + int(has_object), "observed USER PTE count disagrees with actual mappings")
    transfers = value["user_control_transfers"]["rows"]
    require(all(t["view_id"] in {v["id"] for v in views} and t["count"] > 0 for t in transfers),
            "unresolved or empty direct transfer")
    require(len({(t["view_id"], t["source_pc"], t["target_pc"], t["rd"]) for t in transfers}) == len(transfers),
            "duplicate control transfer counter")
    for span in value["user_control_transfers"].get("call_spans", []):
        matches = [t for t in transfers if t["rd"] in (1, 5) and all(t[k] == span[k]
                   for k in ("view_id", "source_pc", "target_pc"))]
        require(0 < span["completed_count"] <= sum(t["count"] for t in matches)
                and 0 < span["max_ns"] <= span["total_ns"], "call span has no matching retired call")
    if case["kind"] == "business":
        require(len(views) == cross + 1, "KCALL did not create one target MemoryView per Frame")
        if cross == 0:
            require(len(views) == 1 and views[0]["slot_id"] == 0, "ordinary call created another view/slot")
            require(transfers, "ordinary call has no retired control-transfer evidence")
    memory_rows = None
    if probe == "trace":
        user = value["user_execution"]
        require(type(user["row_count"]) is int and 0 <= user["row_count"] <= 1 << 20
                and user["encoding"] == "zlib-le-u32x7-v1" and user["oog"] is None, "invalid retired memory stream")
        decoder = zlib.decompressobj()
        memory = decoder.decompress(bytes.fromhex(user["memory_zlib_hex"]), user["row_count"] * 28 + 1)
        require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                and len(memory) == user["row_count"] * 28, "retired memory stream truncated/oversized")
        memory_rows = list(struct.iter_unpack("<7I", memory))
        require(all(r[0] in {v["id"] for v in views} and r[3] in (1, 2, 4) and r[4] in (0, 1)
                    for r in memory_rows), "invalid retired memory observation")
    if fault:
        trap = bytes.fromhex(value["terminal_trap_hex"])
        require(len(trap) == 140, "missing physical trap record")
        cause, pc, address = struct.unpack_from("<3I", trap)
        artifacts = value.get("contract_artifact_ids", [])
        handle = receipt["failure"]["source_contract_handle"]
        require(handle < len(artifacts), "fault has an unknown contract handle")
        fault_views = []
        for view in views:
            for member in by_handle[view["load_handle"]]["members"]:
                lo, hi = layout_regions(member, view["slot_base"] + member["member_base_offset"])["text"]
                if member["artifact_id"] == artifacts[handle] and lo <= pc < hi:
                    fault_views.append(view["id"])
        require(len(fault_views) == 1, "trap PC is not in the source contract's active text")
        if memory_rows is not None and cause in (0x12, 0x13):
            require(not any(r[0] == fault_views[0] and r[1] == pc and r[2] == address
                            and r[4] == int(cause == 0x13) for r in memory_rows),
                    "forbidden faulting access also appears as successfully retired")
        name = case["value"]
        expected_cause = 0x13 if case["kind"] == "grant-denied" or name in ("text-write", "link-write") else 0x11 if name == "nx-execute" else 0x14 if name == "cross-domain-jump" else 0x12
        require(cause == expected_cause and receipt["rejection_code"] == 11
                and receipt["failure"]["error_code"] == (1 << 32) - 1005, "wrong boundary trap/rejection code")
        root_member = next(m for m in root["members"] if m["artifact_id"] == members["e03_a"])
        regions = layout_regions(root_member, views[0]["slot_base"] + root_member["member_base_offset"])
        if case["kind"] == "grant-denied":
            require(address == 0xf8000000, "denial did not fault on read-only object")
        elif name == "kernel-read":
            require(address == 0xfc000000, "fault did not reach kernel boundary")
        elif name == "unmapped-read":
            require(address == SLOT_SPAN - 4096, "fault did not reach unmapped slot page")
        elif name == "unloaded-member-read":
            require(address == views[0]["slot_base"] + 8 * 1024 * 1024,
                    "fault did not reach the frozen unloaded-member address")
            absent = [m for m in root["members"] if m["member_index"] not in root["load_member_set"]]
            require(any(any(lo <= address < hi for name, (lo, hi) in
                            layout_regions(m, views[0]["slot_base"] + m["member_base_offset"]).items()
                            if name != "guard") for m in absent),
                    "fault address is not in an undeclared member's ordinary mapped region")
        elif name == "link-write":
            require(0 <= address < root["link_span"], "fault did not reach read-only group table")
        elif name in ("guard-read", "text-write", "nx-execute"):
            lo, hi = regions[{"guard-read": "guard", "text-write": "text", "nx-execute": "data"}[name]]
            require(lo <= address < hi, "fault address is in the wrong permission region")
        elif case["kind"] == "sharing" or name == "other-slot-read":
            region = ("data", "heap", "stack")[(case["command"] % 256 - 2) // 2] if case["kind"] == "sharing" else "data"
            lo, hi = regions[region]
            require(lo <= address < hi and len(views) == 2 and views[1]["slot_id"] != 0,
                    "other-slot fault was not accessing live caller memory")
        elif name == "cross-domain-jump":
            require(len(views) == 2 and views[1]["slot_base"] <= address < views[1]["slot_base"] + SLOT_SPAN,
                    "bad jump target is not another slot")
    if case["kind"] == "sharing" and case["expected"] == "commit":
        require(len(history) == 1 and len(views) == 1 and receipt["cross_domain_calls"] == 0,
                "shared access created a domain frame")
        event, = receipt["events"]
        require(event["event_type"] == 4 and event["frame_id"] == 0 and not event["topics_hex"], "invalid sharing event")
        mode, address, before, after = struct.unpack("<4I", bytes.fromhex(event["payload_hex"]))
        require(mode == case["command"] & 255 and before == 0x13572468 and after == before + (mode & 1) * 9,
                "shared buffer value mismatch")
        root_member = next(m for m in root["members"] if m["artifact_id"] == members["e03_a"])
        region = ("data", "heap", "stack")[(mode - 2) // 2]
        base = views[0]["slot_base"] + root_member["member_base_offset"]
        lo, hi = layout_regions(root_member, base)[region]
        require(lo <= address and address + 4 <= hi, "sharing buffer is in the wrong physical region")
        if probe == "trace":
            accesses = [r for r in memory_rows if r[0] == views[0]["id"] and r[2] == address and r[3] == 4]
            if case["variant"] == "group":
                peer = next(m for m in root["members"] if m["artifact_id"] == members["e03_b"])
                plo, phi = layout_regions(peer, views[0]["slot_base"] + peer["member_base_offset"])["text"]
                accesses = [r for r in accesses if plo <= r[1] < phi]
            elif symbols is not None:
                symbol = symbols["e03_a"]["pointer_probe"]
                accesses = [r for r in accesses if base + symbol["offset"] <= r[1] < base + symbol["offset"] + symbol["size"]]
            else:
                require(not strict, "static sharing requires sealed peer probe symbols")
            require(any(r[4] == 0 and r[5] == before for r in accesses), "peer did not actually read shared buffer")
            require(not (mode & 1) or any(r[4] == 1 and r[5] == after for r in accesses),
                    "peer did not actually write shared buffer")
    counts = dict(a=0, b=0, c=0, x=0)
    spans = []
    adapter_spans = []
    adapter_transfers = []
    if symbols is not None:
        names = {artifact: name for name, artifact in members.items()}
        for view in views:
            for member in view["members"]:
                for name, symbol in symbols[names[member["artifact_id"]]].items():
                    target = member["image_base"] + symbol["offset"]
                    if name in counts:
                        counts[name] += sum(t["count"] for t in transfers if t["view_id"] == view["id"] and t["target_pc"] == target)
                    if name in counts or name == "root":
                        spans.extend(dict(function=name, **s) for s in value["user_control_transfers"].get("call_spans", [])
                                     if s["view_id"] == view["id"] and s["target_pc"] == target)
                    if name == "route":
                        adapter_transfers.extend(t for t in transfers
                                                 if t["view_id"] == view["id"] and t["target_pc"] == target)
                        adapter_spans.extend(dict(function=name, member=names[member["artifact_id"]], **s)
                                             for s in value["user_control_transfers"].get("call_spans", [])
                                             if s["view_id"] == view["id"] and s["target_pc"] == target)
        if case["kind"] in ("business", "business-failure", "grant-denied"):
            require(counts == business_calls(case), "missing/extra actual A/B/C/X function invocation")
            if probe == "trace":
                # Static and group body entries may be tail jumps. The
                # link-register call into route still
                # has a matching return and brackets every logical edge.
                require(sum(s["completed_count"] for s in adapter_spans) == 2 * case["depth"],
                        "missing/extra completed route adapter call")
                binding = lambda row: (row["view_id"], row["source_pc"], row["target_pc"])
                require(len({binding(s) for s in adapter_spans}) == len(adapter_spans)
                        and all(t["rd"] in (1, 5) for t in adapter_transfers)
                        and {binding(s): s["completed_count"] for s in adapter_spans}
                            == {binding(t): t["count"] for t in adapter_transfers},
                        "route adapter return coverage differs from retired calls")
    else:
        require(not strict, "business call evidence requires sealed symbols")
    if strict:
        require(type(value.get("peak_allocator_reserved_bytes")) is int and value["peak_allocator_reserved_bytes"] > 0
                and value.get("peak_allocator_scope"), "missing scoped allocator high-water observation")
    executed = set()
    for view in views:
        plan = by_handle[view["load_handle"]]
        for member in plan["members"]:
            lo = view["slot_base"] + member["member_base_offset"]
            hi = lo + member["code_bytes"]
            if any(t["view_id"] == view["id"] and (lo <= t["source_pc"] < hi or lo <= t["target_pc"] < hi)
                   for t in transfers):
                executed.add(member["artifact_id"])
    return dict(frame_count=len(history), views=len(views),
                initial_pte_counts=[v["initial_pte_count"] for v in views],
                initial_user_mapped_bytes_by_view=[v["initial_pte_count"] * 4096 for v in views],
                peak_allocator_reserved_bytes=value.get("peak_allocator_reserved_bytes"),
                business_function_invocations=counts if symbols is not None else None,
                business_inclusive_call_spans=spans,
                adapter_inclusive_call_spans=adapter_spans,
                adapter_completed_calls=sum(s["completed_count"] for s in adapter_spans) if probe == "trace" else None,
                adapter_call_scope="route entry to matching caller return; includes callee, nested calls and trace probe; nested intervals must not be summed; not exclusive callee latency",
                business_same_domain_edges=sum(counts.values()) - receipt["cross_domain_calls"]
                    if symbols is not None and case["kind"] in ("business", "business-failure", "grant-denied") else None,
                user_call_instructions=sum(t["count"] for t in transfers if t["rd"] in (1, 5)),
                executed_artifact_ids=sorted(executed),
                actual_domains=[dict(domain_id=p["domain_id"], full_member_count=len(p["members"]),
                    loaded_members=p["load_member_set"], link_bytes=p["link_span"], domain_span_bytes=p["domain_span"],
                    member_resources=[dict(artifact_id=m["artifact_id"], member_index=m["member_index"],
                        code_bytes=m["code_bytes"], heap_pages=(m["heap_bytes"]+4095)//4096,
                        stack_pages=(m["stack_bytes"]+4095)//4096) for m in p["members"]]) for p in layouts],
                root_trust_scope=dict(protection_principal="closed-group" if case["variant"] == "group" else "single-artifact",
                    writable_memory_shared_among=[m["artifact_id"] for m in root["members"] if m["member_index"] in root["load_member_set"]],
                    root_code_bytes=sum(m["code_bytes"] for m in root["members"] if m["member_index"] in root["load_member_set"]),
                    kernel_and_host="same sealed production implementations; these code bytes exclude shared runtime TCB"),
                root_link_bytes=root["link_span"], root_loaded_members=len(root["load_member_set"]))


def deployment_receipt(row):
    receipt = canonical_receipt(row)
    require(receipt["status"] == "Committed" and receipt["fee"] is None
            and receipt["gas_consumed"] == 0 and receipt["failure"] is None
            and not receipt["events"] and not receipt["changed_objects"]
            and not receipt["created_objects"] and not receipt["deleted_objects"], "deployment did not pass normally")
    return receipt


def input_type(value, request):
    binding = value.get("input_type_binding")
    if "input_type_definer" not in request:
        require(binding is None, "unexpected E03 type definition")
        return 1
    writer = request["input_type_definer"]
    require(writer == "e03_a" and isinstance(binding, dict) and writer in value["members"],
            "missing E03 writer identity")
    deployed = binding.get("deployed_type_id")
    require(type(deployed) is int and 0x80000000 <= deployed <= 0xffffffff
            and binding == dict(defining_member=writer, defining_artifact=value["members"][writer], local_type_id=1,
                                deployed_type_id=deployed, member_create_sets={
                                    name: [deployed] if name == writer else [] for name in value["members"]}),
            "E03 deployed type or defining member set differs")
    return deployed


def cold_seed(value, request):
    """Bind a real deployment and visible genesis, not an independent LedgerSnapshot decoder.

    Snapshot equality and empty factory counters are producer observations;
    canonical deployment/measurement receipts and state transitions are checked
    here independently. The seed digest is provenance, not a full ledger proof.
    """
    mode = request.get("cold_setup", "fresh-deploy")
    require(mode in ("fresh-deploy", "ledger-snapshot") and value.get("cold_setup", "fresh-deploy") == mode,
            "cold initialization mode changed")
    seed = value.get("initialization_seed")
    if mode == "fresh-deploy":
        require(seed is None, "unexpected initialization seed")
        return None
    require(request["temperature"] == "cold" and request["probe"] == "off"
            and type(request["warmup_transactions"]) is int and request["warmup_transactions"] == 0
            and type(request["measured_transactions"]) is int and 1 <= request["measured_transactions"] <= 500
            and request["recovery"] is False
            and request.get("material_mutation") is None, "invalid ledger-snapshot measurement scope")
    require(isinstance(seed, dict) and seed.get("schema") == "txplane.domain-cold-seed.v1",
            "missing or invalid initialization seed")
    process = value.get("process_instance_id")
    require(isinstance(process, str) and process and seed.get("instance_id") == process + ":seed",
            "initialization seed process identity changed")
    require(seed.get("seed_sha256") == hashlib.sha256(encoded({k: v for k, v in seed.items()
                                                             if k != "seed_sha256"})).hexdigest(),
            "initialization seed checksum changed")
    require(seed.get("bpa_sha256") == request["bpa_sha256"]
            and seed.get("kernel_sha256") == request["kernel_sha256"], "initialization seed artifact changed")
    require(seed.get("snapshot_verification") == "producer-LedgerSnapshot-Eq",
            "unknown initialization snapshot verification scope")
    require(seed.get("preparation_build_counts") == [0, 0]
            and all(type(n) is int for n in seed["preparation_build_counts"]), "seed preparation cache is not empty")
    state = seed.get("state_after")
    require(isinstance(state, dict) and encoded(seed.get("state_before")) == encoded(state)
            and seed.get("state_sha256") == hashlib.sha256(encoded(state)).hexdigest(),
            "initialization seed state changed")
    require(encoded(state) == encoded(dict(object_id=97, object_version=0, object_owner="Account(42)", object_type_id=input_type(value, request),
                          object_hex=(bytes(4095) + b"\x07").hex(), gas_version=0, gas_balance=(1 << 64) - 1)),
            "initialization seed is not the frozen genesis")
    transactions = value["transactions"]
    require([t["role"] for t in transactions] == ["seed-deploy"] + ["measure"] * request["measured_transactions"],
            "invalid seed/measure role matrix")
    tx = transactions[0]
    require(tx["instance_id"] == seed["instance_id"] and type(tx.get("cpu_ns")) is int and tx["cpu_ns"] > 0,
            "seed deployment instance/CPU evidence missing")
    receipt = deployment_receipt(tx["receipt"])
    require(type(seed.get("deployment_transaction_id")) is int
            and seed["deployment_transaction_id"] == receipt["transaction_id"] == 1
            and seed.get("deployment_receipt_sha256") == hashlib.sha256(
                bytes.fromhex(tx["receipt"]["canonical_receipt_hex"])).hexdigest(),
            "initialization seed deployment receipt changed")
    return seed


def cold_cache(receipt, row):
    traces = [t for t in receipt["trace"] if t.startswith("txplane-suite4-cache-v1;")]
    require(len(traces) == 1, "missing/duplicate canonical cold cache observation")
    match = re.fullmatch(r"txplane-suite4-cache-v1;cache_hits=(\d+);cache_misses=(\d+);parse_ns=(\d+);prelink_ns=(\d+)", traces[0])
    require(match is not None, "malformed canonical cold cache observation")
    actual = dict(zip(("cache_hits", "cache_misses", "parse_ns", "prelink_ns"), map(int, match.groups())))
    require(row.get("cache") == actual and all(type(n) is int for n in row["cache"].values()),
            "cold cache observation disagrees with canonical trace")
    require(actual["cache_hits"] == 0 and actual["cache_misses"] > 0, "cold measurement used a warm preparation cache")
    return dict(cold_cache_hits=actual["cache_hits"], cold_cache_misses=actual["cache_misses"])


def verify(value, request, case, driver_sha256, symbols=None, *, strict=True):
    validate_common(value, diagnostic=request["probe"] == "trace", request=request)
    require(value["workload_id"] == "W-DOMAIN-TRADEOFF" and value["test_only"] is False
            and value["terminal_status"] == "completed", "not a completed real domain sequence")
    require(value["driver_sha256"] == driver_sha256 and value["bpa_sha256"] == request["bpa_sha256"]
            and value["kernel_sha256"] == request["kernel_sha256"], "execution artifact identity changed")
    require(value["sequence_id"] == request["sequence_id"] and value["cell_id"] == case["id"]
            and request["cell_id"] == case["id"] and request["command"] == case["command"], "input identity mismatch")
    require(request["declared_members"] == case["declared_members"] and request["access"] == case["access"],
            "declaration or authorization changed")
    require(value["declared_members"] == request["declared_members"], "actual declaration changed")
    require(request["temperature"] == case["temperature"] and value["resource_limit"] == request["resource_limit"]
            and request["resource_limit"] == 5_000_000, "temperature/resource budget changed")
    if case["expected"] != "commit":
        require(request["recovery"] is True, "negative case omitted same-environment recovery")
    seed = cold_seed(value, request)
    object_type_id = input_type(value, request)
    instances = value["instances"]
    count = request["measured_transactions"] if request["temperature"] == "cold" else 1
    require(len(instances) == count and len({i["instance_id"] for i in instances}) == count,
            "cold instances were reused or omitted")
    require(len({i["factory_instance_id"] for i in instances}) == count
            and len({i["ledger_instance_id"] for i in instances}) == count, "cold factory/ledger reuse")
    require(all(t["instance_id"] in {i["instance_id"] for i in instances} for t in value["transactions"][int(seed is not None):]),
            "transaction belongs to an unknown instance")
    if seed is not None:
        require(seed["instance_id"] not in {i["instance_id"] for i in instances}, "seed runner reused for measurement")
    population = []
    digests = []
    for instance_index, instance in enumerate(instances):
        rows = [t for t in value["transactions"] if t["instance_id"] == instance["instance_id"]]
        n = 1 if request["temperature"] == "cold" else request["measured_transactions"]
        roles = (["deploy"] if seed is None else []) + ["warmup"] * request["warmup_transactions"] + ["measure"] * n
        roles += ["recovery"] if request["recovery"] else []
        require([t["role"] for t in rows] == roles, "missing/extra role in domain instance")
        current = instance["state_before"]
        initialization = instance.get("initialization")
        if seed is not None:
            identity = value["process_instance_id"] + f":instance:{instance_index}"
            require(instance["instance_id"] == identity and instance["factory_instance_id"] == identity + ":factory"
                    and instance["ledger_instance_id"] == identity + ":ledger"
                    and rows[0]["receipt"]["transaction_id"] == 2 * (instance_index + 1),
                    "restored factory/ledger/transaction identity changed")
            require(encoded(current) == encoded(seed["state_after"])
                    and encoded(instance.get("measurement_start_state")) == encoded(current),
                    "restored measurement did not start at seed genesis")
            require(isinstance(initialization, dict) and initialization.get("mode") == "ledger-snapshot"
                    and initialization.get("seed_sha256") == seed["seed_sha256"]
                    and initialization.get("snapshot_equal") is True, "missing or changed snapshot restoration evidence")
            for name, length in (("preparation_build_counts", 2), ("factory_engine_counts", 2), ("factory_image_page_counts", 3)):
                counts = initialization.get(name)
                require(isinstance(counts, list) and len(counts) == length
                        and all(type(n) is int and n == 0 for n in counts), "restored factory/cache is not empty: " + name)
            require(type(initialization.get("factory_module_links")) is int and initialization["factory_module_links"] == 0,
                    "restored factory has preloaded module links")
            require(type(instance.get("pending_transactions_after")) is int,
                    "restored pending transaction counter has an invalid type")
        elif initialization is not None or "cold_setup" in value:
            require(isinstance(initialization, dict) and initialization.get("mode") == "fresh-deploy"
                    and initialization.get("deployment_transaction_id") == rows[0]["receipt"]["transaction_id"],
                    "fresh deployment initialization changed")
        require(current["object_hex"] == (bytes(4095) + b"\x07").hex() and current["object_version"] == 0
                and current["object_owner"] == "Account(42)" and current["object_type_id"] == object_type_id,
                "wrong independent genesis")
        for tx in rows:
            require(type(tx["cpu_ns"]) is int and tx["cpu_ns"] > 0, "missing process CPU observation")
            if tx["role"] == "deploy":
                deployment_receipt(tx["receipt"])
                continue
            receipt = canonical_receipt(tx["receipt"])
            chosen = case if tx["role"] != "recovery" and case["kind"] != "material" else dict(case, expected="commit", kind="business",
                command=command(depth=2, shape=case["shape"]), depth=2, external_ratio=0)
            require(tx["command"] == chosen["command"], "recovery/transaction command changed")
            gold = reference(chosen, current["object_hex"])
            committed = chosen["expected"] == "commit"
            require(receipt["status"] == ("Committed" if committed else "Rejected"), "business/security outcome mismatch")
            spent = receipt["gas_consumed"]
            require(0 <= spent <= request["resource_limit"], "gas outside frozen budget")
            require(receipt["fee"] == dict(object_id=90, gas_used=spent, amount=spent), "actual fee violates gas price policy")
            after = dict(current, object_hex=gold["object_hex"], gas_balance=current["gas_balance"] - spent,
                         gas_version=current["gas_version"] + 1,
                         object_version=current["object_version"] + int(committed and chosen["kind"] == "business"))
            require(receipt["changed_objects"] == ([97] if committed and chosen["kind"] == "business" else [])
                    and not receipt["created_objects"] and not receipt["deleted_objects"], "unexpected or missing effects")
            if committed:
                returned = bytes.fromhex(tx["receipt"]["returned_hex"])
                require(returned == gold["returned"].to_bytes(4, "little") or
                        returned == b"\x01\x04" + gold["returned"].to_bytes(4, "little"), "wrong business return")
                require(receipt["failure"] is None, "committed receipt has failure material")
                if chosen["kind"] == "business":
                    require([{k: e[k] for k in ("event_type", "topics_hex", "payload_hex")}
                             for e in receipt["events"]] == gold["events"], "business event mismatch")
                    require(all(e["frame_id"] == 0 and e["contract_handle"] == 0 for e in receipt["events"]),
                            "business effect came from another frame/emitter")
            else:
                require(not receipt["events"] and not receipt["events_hex"], "failed transaction leaked events")
                if chosen["kind"] == "business-failure":
                    require(receipt["failure"] and receipt["failure"]["kind"] == "UserPanic"
                            and receipt["failure"]["error_code"] == 0xe303
                            and receipt["rejection_code"] == 13, "wrong controlled business failure")
                elif chosen["kind"] in ("fault", "sharing", "grant-denied"):
                    require(receipt["failure"] and receipt["failure"]["kind"] == "UserTrap", "wrong memory boundary rejection")
            returned = [t.split(";returned=", 1)[1] for t in receipt["trace"] if t.startswith("txplane-suite4-result-v1;returned=")]
            require(len(returned) == 1 and tx["receipt"]["returned_hex"] == ("" if returned[0] == "-" else returned[0]),
                    "return does not match canonical receipt trace")
            if request["probe"] == "trace" or request["recovery"]:
                require(tx["state_before"] is not None and tx["state_after"] is not None, "required state readback missing")
            if tx["state_before"] is not None:
                require(tx["state_before"] == current and tx["state_after"] == after, "state/atomicity/fee/reset mismatch")
            current = after
            obs = observation(receipt)
            metrics = physical(chosen, receipt, obs, value["members"], request["probe"], symbols, strict=strict)
            if seed is not None:
                metrics.update(cold_cache(receipt, tx["receipt"]))
            if strict and request["probe"] == "trace":
                cleanup = tx.get("cleanup")
                require(cleanup is not None, "missing actual transaction cleanup evidence")
                reclaimed = [row for row in cleanup["vm"] if row["kind"] == "Reclaimed"]
                destroyed = [row for row in cleanup["vm"] if row["kind"] == "MemoryViewDestroyed"]
                require(len(reclaimed) + len(destroyed) == len(cleanup["vm"])
                        and all(type(row["sequence"]) is int and row["sequence"] > 0 for row in cleanup["vm"])
                        and len({row["sequence"] for row in cleanup["vm"]}) == len(cleanup["vm"]),
                        "invalid cleanup event kind/sequence")
                require(reclaimed and all(row["transaction_id"] == receipt["transaction_id"]
                    and row["kind"] == "Reclaimed" and len(row["reset_counts"]) == len(RESET_COUNTS)
                    and {k for k, _ in row["reset_counts"]} == RESET_COUNTS
                    and row["view_invalidated"] and all(v is True for v in row["view_invalidated"])
                    and len(row["view_invalidated"]) == len(row["released_views"])
                    and row["reset_counts"] and all(v == 0 for _, v in row["reset_counts"])
                    for row in reclaimed), "VM cleanup/reset left live resources")
                require(all(row["transaction_id"] == receipt["transaction_id"]
                            and type(row["memory_view"]) is int and row["memory_view"] > 0
                            and type(row["owner_slot"]) is int and row["owner_slot"] >= 0
                            and type(row["generation"]) is int and row["generation"] >= 0
                            and row["sequence"] < min(r["sequence"] for r in reclaimed)
                            for row in destroyed), "invalid early view destruction evidence")
                view_identities = {v["id"]: v for v in obs["user_execution"]["views"]}
                require(all(row["memory_view"] not in view_identities or
                            (row["owner_slot"] == view_identities[row["memory_view"]]["slot_id"]
                             and row["generation"] == view_identities[row["memory_view"]]["epoch"])
                            for row in destroyed), "destroyed view owner/generation mismatch")
                require({v["id"] for v in obs["user_execution"]["views"]}
                        <= {v for row in reclaimed for v in row["released_views"]}
                           | {row["memory_view"] for row in destroyed}, "cleanup omitted an activated view")
                require(any(row["kind"] == "CleanupFinish" and row["transaction_id"] == receipt["transaction_id"]
                            for row in cleanup["host"]), "host cleanup did not finish")
                require(committed or any(row["kind"] == "LedgerAbort" and row["transaction_id"] == receipt["transaction_id"]
                                         for row in cleanup["host"]), "failed transaction has no ledger abort")
            if tx["role"] == "measure":
                digests.append(gold["semantic_result_digest"])
                population.append(dict(wall_ns=tx["service_end_ns"] - tx["service_start_ns"],
                    cpu_ns=tx["cpu_ns"], gas=spent, instructions=receipt["native_instructions"],
                    cross_domain_calls=receipt["cross_domain_calls"], address_space_capacity_bytes=receipt["peak_memory_bytes"], **metrics))
        require(encoded(instance["state_after"]) == encoded(current) and instance["pending_transactions_after"] == 0,
                "final state or pending work mismatch")
    require(len(population) == request["measured_transactions"], "incomplete measured population")
    probes = value.get("material_probes", [])
    if case["kind"] == "material":
        require(request.get("material_mutation") == case["value"] and len(probes) == 1,
                "missing/misidentified material probe")
        record = probes[0]
        require(record["schema"] == "txplane.domain-material-rejection.v1" and record["mutation"] == case["value"]
                and record["baseline_accepted"] is True and record["rejected"] is True
                and record["mutated_input_entered_user"] is False and record["mutated_input_vm_instances"] == 0,
                "mutated prepare input entered USER or was not rejected")
        require(record["before"] != record["after"] and record["error"]
                and record["state_before"] == record["state_after"], "material rejection lacks mutation/atomicity evidence")
        require(record["state_before"] == next(t["state_after"] for t in value["transactions"] if t["role"] == "measure"),
                "material rejection is not bound to the live baseline state")
        require(hashlib.sha256(bytes.fromhex(record["original_execution_package_hex"])).hexdigest()
                == record["original_execution_package_sha256"], "captured production input changed")
        expected_layer = {"member-hash-changed":"bpa::read_verified_package",
            "entry-abi-mismatch":"validate_entry_metadata_bundle_v2"}.get(case["value"],
            "encode_execution_package/domain_load_plans")
        require(record["rejection_layer"] == expected_layer, "material rejection used another layer")
        expected_error = {"member-list-missing": "domain load links are invalid",
            "member-hash-changed": "hash mismatch for module", "import-id-mismatch": "domain load links are invalid",
            "entry-abi-mismatch": "DerivedPlanMismatch", "declaration-not-closed": "LoadMemberSet is not closed",
            "slot-overflow": "domain load member layout is invalid", "link-table-tamper": "domain load links are invalid",
            "full-layout-tamper": "domain load member offsets are not canonical"}[case["value"]]
        require(expected_error in record["error"], "material failed for an unrelated reason")
    else:
        require(not probes and request.get("material_mutation") is None, "unexpected mutation probe")
    return dict(status="pass", case_id=case["id"], semantic_digests=digests, observations=population)
