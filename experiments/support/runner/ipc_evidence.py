"""Independent IPC receiver and pre-publication CALL_ENTER boundary oracles."""
from security_observation import legacy_security_calls

import struct
from sensitive_evidence import decode, member_view
from sensitive_schedule import operation_index
from t6_scan import encoded, require, sha


def exact(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


def entry_boundary(row):
    """Cheap receipt/Kernel evidence available on BOTH timed transport arms.

    This is not sufficient by itself: collect must also validate the matched
    diagnostic's typed hook inputs and absence of a published receiver view.
    """
    from workload_protocol import security_words
    receipt = row["receipt"]
    require(row.get("module") == "state" and row.get("function") == "ipc_forward"
            and row.get("entry_id") == 9 and row.get("payload_hex") == "00000000",
            "not the declared IPC entry-boundary operation")
    require(receipt["raw_status"] == "Rejected(InvalidEffect)" and receipt["cross_domain_calls"] == 1,
            "missing actual cross-domain CALL_ENTER rejection")
    failure = receipt.get("failure") or {}
    exact({k: failure.get(k) for k in ("kind", "error_code", "source_frame_id", "message_hex")},
          {"kind": "SemanticError", "error_code": 77, "source_frame_id": 1, "message_hex": ""},
          "wrong CALL_ENTER denial material")
    words = security_words(receipt)
    require(words[3] == 3 and words[11] == 2 and words[14] == 1 and words[18] == 1
            and words[16] == 1 and words[17] == failure.get("source_contract_handle")
            and 0 < words[6] < words[5] and words[9] == words[10] == 0,
            "receiver published or staged after denied CALL_ENTER")
    exact(row["objects_before"], row["objects_after"], "entry denial changed ledger state")
    for field in ("events", "created_objects", "changed_objects", "deleted_objects"):
        exact(receipt[field], [], "entry denial leaked effects")
    exact(receipt["returned_hex"], "", "entry denial returned business data")


def entry_hooks(row, sequence, primary, type_id):
    evidence = row["receipt"]["workload_observation"]
    observed = evidence.get("security_invocations")
    calls = legacy_security_calls(observed)
    require(len(calls) == (2 if primary else 1), "wrong entry hook count")
    parsed = []
    for index, call in enumerate(calls):
        deny = primary and index == 1
        require(call["module_id"] == 48 and call["config_hex"] == "01000000"
                and len(call["config_byte_reads"]) == 4
                and all(type(n) is int and n > 0 for n in call["config_byte_reads"])
                and call["abi_status"] == 0 and call["candidate"] is None,
                "wrong entry module/config consumption")
        exact(call["output_hex"], struct.pack("<II", 2 if deny else 1, 77 if deny else 0).hex(),
              "wrong entry ALLOW/DENY order")
        raw = bytes.fromhex(call["input_hex"])
        require(len(raw) >= 108, "short typed CALL_ENTER input")
        h = struct.unpack_from("<11I", raw)
        require(h[0] == 1 and h[1] == 1 and h[2] == index and h[3] == 0xffffffff
                and h[4] == 44 and h[5] == 64 and h[8] == 4 and h[9] == len(raw) and h[10] == 0,
                "wrong typed CALL_ENTER header")
        p = struct.unpack_from("<16I", raw, h[4])
        require(p[14:] == (1, 36) and p[4] == (1 if deny else 9 if primary else 0)
                and p[5] == 1 and p[7] > 0, "wrong callee entry/type projection")
        for offset, length in ((p[8], p[9]), (p[10], p[11]*16), (p[12], p[13]*36)):
            require((length == 0 and offset == 0) or (108 <= offset <= len(raw)-length),
                    "CALL_ENTER region outside input")
        args = raw[p[8]:p[8]+p[9]]
        expected_args = bytes(28) if deny else b"state\0ipc_forward\0"+bytes(28) if primary else b"bench\0minimal\0"
        require(args == expected_args, "entry check did not see actual operation arguments")
        require(p[11] == int(deny) and p[13] == int(primary), "wrong ancestors/proposed grants")
        if primary:
            g = struct.unpack_from("<9I", raw, p[12])
            # Slot projection is still only PROPOSED at the denied boundary.
            require(g[0] == (3 if deny else 1) and g[3] == 0 and g[4] == 3
                    and g[5] == 1 and g[8] == type_id, "wrong proposed IPC RW grant type")
        if deny:
            root = parsed[0]
            require(p[0] == root[1] and p[2] == root[3] and p[1] != p[0]
                    and p[3] == row["receipt"]["failure"]["source_contract_handle"],
                    "denied call was not cross-domain from the allowed root")
            exact(struct.unpack_from("<4I", raw, p[10]), (0, root[1], root[3], 9),
                  "wrong actual caller ancestor")
        else:
            require(p[0] == p[2] == 0xffffffff, "root entry is not a transaction call")
        parsed.append(p)
    user = evidence["user_execution"]
    require(all(m["artifact_id"] != sequence["member_artifact_ids"]["depth3"]
                for view in user["views"] for m in view["members"]),
            "denied receiver unexpectedly published a USER view")
    if primary:
        entry_boundary(row)
        view, _ = member_view(user, sequence, "state")
        require(any(r[0] == view for r in decode(user)), "caller never executed before child denial")


def verify(cell, sequence, manifest):
    from sensitive_workloads import state_type
    type_id = state_type(sequence, "depth3")
    # Bind instruction ranges to the immutable ELF used by this run. The
    # caller passes verified ranges extracted by the handoff validator.
    require(manifest and manifest.get("ipc_ranges"), "missing frozen IPC receiver symbols")
    txs = sequence["transactions"][1:]
    exact(len(txs), cell["transactions"], "missing IPC sequence transactions")
    prior = txs[0]["objects_before"]
    require(len(prior) == 1, "IPC fixture requires one existing object")
    obj = prior[0]
    exact({k: obj[k] for k in ("version", "owner", "type_id", "length", "data_sha256", "data_hex")},
          {"version": 0, "owner": {"kind": "Account", "id": 42}, "type_id": type_id, "length": 4096,
           "data_sha256": sha(bytes(4096)), "data_hex": bytes(4096).hex()}, "wrong IPC genesis")
    for index, row in enumerate(txs):
        primary = operation_index(cell, index) is not None
        mode = cell["args"][0]
        entry_reject = cell.get("variant") == "entry-reject"
        fail = primary and (mode != 0 or entry_reject)
        receipt = row["receipt"]
        exact(row["objects_before"], prior, "IPC ledger was reset between operations")
        exact(receipt["raw_status"], "Rejected(ResourceExhausted)" if fail and mode == 3 else
              "Rejected(InvalidEffect)" if fail else "Committed", "wrong IPC termination")
        exact(receipt["cross_domain_calls"], int(primary), "receiver was not reached across one domain")
        if primary and mode in (1, 2):
            failure = receipt.get("failure") or {}
            exact({k: failure.get(k) for k in ("kind", "error_code", "source_frame_id", "message_hex")},
                  {"kind": "UserPanic", "error_code": 77, "source_frame_id": 1,
                   "message_hex": (b"ipc read rejection" if mode == 1 else b"ipc write rejection").hex()},
                  "wrong receiver failure material")
        exact([{k: e[k] for k in ("event_type", "topics_hex", "payload_hex")} for e in receipt["events"]],
              [{"event_type": 1, "topics_hex": "", "payload_hex": b"ipc-written".hex()}] if primary and not fail else [],
              "wrong IPC event payload")
        exact(receipt["created_objects"], [], "IPC must not issue new assets")
        exact(receipt["deleted_objects"], [], "unexpected IPC delete")
        exact(row["imports"], [{"id": obj["id"], "version": prior[0]["version"], "access": "Write"}] if primary else [],
              "IPC did not import current version")
        after = prior
        if primary and not fail:
            content = (prior[0]["version"] + 1).to_bytes(4, "little") * 1024
            after = [{**prior[0], "version": prior[0]["version"] + 1,
                      "data_hex": content.hex(), "data_sha256": sha(content)}]
        exact(receipt["returned_hex"], (prior[0]["version"] * 1024).to_bytes(4, "little").hex()
              if primary and not fail else "", "wrong actual receiver result")
        exact(row["objects_after"], after, "IPC writeback/rollback mismatch")
        exact(receipt["changed_objects"], [obj["id"]] if primary and not fail else [], "unexpected IPC effects")
        evidence = receipt["workload_observation"].get("user_execution")
        require(evidence is not None, "missing actual IPC receiver work")
        rows = decode(evidence)
        if entry_reject:
            entry_hooks(row, sequence, primary, type_id)
        elif primary:
            view, base = member_view(evidence, sequence, "depth3")
            symbol = manifest["ipc_ranges"]["receive"]
            accesses = [(a, w, s, x) for v, pc, a, w, s, x, _ in rows
                        if v == view and base + symbol["rva"] <= pc < base + symbol["rva"] + symbol["size"]]
            # Ignore stack spills, but require exactly one full page with the
            # independently known input and increment at every word address.
            pages = {a & ~4095 for a, w, s, x in accesses}
            expected = []
            for offset in range(0, 4096, 4):
                expected.append((offset, 4, 0, prior[0]["version"]))
                if mode != 1:
                    expected.append((offset, 4, 1, prior[0]["version"] + 1))
            matches = [page for page in pages if [(a-page, w, s, x) for a, w, s, x in accesses
                                                  if page <= a < page+4096] == expected]
            require(len(matches) == 1, "receiver did not retire the declared page reads/writes")
            if mode == 3:
                point, burn = evidence["oog"], manifest["ipc_ranges"]["burn"]
                require(point and point["user"] and point["view_id"] == view and
                        base+burn["rva"] <= point["pc"] < base+burn["rva"]+burn["size"],
                        "IPC OOG happened before receiver writes or outside burn")
        if not primary or mode != 3:
            require(evidence["oog"] is None, "unexpected receiver/recovery OOG")
        prior = after
    return []
