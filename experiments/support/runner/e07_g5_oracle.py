"""Independent G5 P0 semantic/work-count oracle; physical identities diagnostic only."""
import json
import struct
from pathlib import Path

from e07_g5_historical import frames
from sensitive_evidence import decode
from sensitive_workloads import symbol_range
from t6_scan import require
from e07_g5_wire import grant_snapshot

TEMPLATE = 0x13579bdf
PAGE_COUNT = 16
VALUE = sum(0xa5000000 ^ i for i in range(PAGE_COUNT)) & 0xffffffff


def verify(sequence, request, elf_ranges, budget, *, backing_policy="reclaim", ancestor_resume=False):
    require(sequence["terminal_status"] == "completed", "sequence did not complete")
    require(sequence["backend"] == "TxPlaneRv32" and sequence["fallback_count"] == 0,
            "not the real RV32 backend")
    require(sequence["configuration"] == request["execution"]["configuration"], "execution config drift")
    require(sequence["objects_before"] == sequence["objects_after"] == [], "unexpected business objects")
    require(len(sequence["transactions"]) == len(request["steps"]) + 1, "missing transaction")
    require(sequence["transactions"][0]["receipt"]["status"] == "Committed", "deployment rejected")
    results = []
    for row, step in zip(sequence["transactions"][1:], request["steps"]):
        receipt = row["receipt"]
        require(receipt["status"] == ("Rejected" if step["expected"] == "OutOfGas" else "Committed"),
                "unexpected termination")
        require(row["imports"] == [] and not receipt["changed_objects"]
                and not receipt["created_objects"] and not receipt["deleted_objects"]
                and not receipt["events"], "nonempty business effect/import")
        gas = receipt["gas_consumed"]
        require(0 < gas <= step["resource_limit"], "invalid gas consumption")
        settlement = row["fee_settlement"]
        require(settlement and settlement["gas_used"] == gas
                and settlement["fee_amount"] == gas, "Gas/Fee mismatch")
        require(row["gas_before"]["balance"] - row["gas_after"]["balance"] == gas
                and row["gas_after"]["version"] == row["gas_before"]["version"] + 1,
                "gas object did not advance with the actual fee")
        if step["expected"] == "OutOfGas":
            # Fail-stop OOG has no user FailureMaterial. Require the actual
            # terminal classification AND VM marker, not any ResourceExhausted.
            observation = receipt["workload_observation"]
            failure = observation["failure_observation"]
            require(receipt["raw_status"] == "Rejected(ResourceExhausted)"
                    and gas == step["resource_limit"] and receipt["failure"] is None
                    and receipt["returned_hex"] == "" and failure["error"] is None
                    and any(m["name"] == "vm.out_of_gas_terminal" for m in failure["markers"])
                    and observation["user_execution"]["oog"] is not None,
                    "budget failure is not fail-stop OOG")
            accesses = decode(observation["user_execution"])
            require(any(row[4] for row in accesses) and receipt["cross_domain_calls"] == 64,
                    "OOG control did not exercise the actual 64-call path")
            results.append(dict(terminal="OutOfGas", gas=gas, calls=64,
                                native_instructions=receipt["native_instructions"]))
            continue
        require(step["resource_limit"] == budget["gas_limit"], "shared gas budget changed")
        argument = int.from_bytes(bytes.fromhex(step["payload_hex"]), "little")
        n = 3 if argument in (3, 4) else argument
        depth = 4 if argument == 4 else 2
        require(receipt["cross_domain_calls"] == n, "wrong actual cross-domain calls")
        # This fixture copies at most 256 bytes per CALL/RETURN. These are
        # workload bytes, not the configurable maximum size of either channel.
        require(n * (256 + 256) < budget["max_copied_bytes"], "CALL/RETURN copy upper bound exhausted")
        require(receipt["returned_hex"] == ((VALUE * n) & 0xffffffff).to_bytes(4, "little").hex(),
                "independent checksum mismatch")
        observation = receipt["workload_observation"]
        history = frames(observation)
        require(len(history) == n + 1, "history truncated or calls missing")
        require([r[0] for r in history[1:]] == (list(range(n)) if depth == 4 else [0] * n),
                "wrong parent topology")
        require(all(r[3] == 1 for r in history), "history is not fully returned")
        catalog = observation["contract_artifact_ids"]
        members = sequence["member_artifact_ids"]
        expected_members = (["frame_b", "frame_c", "frame_b"] if argument in (3, 4)
                            else ["frame_b"] * n)
        require(history[0][1] == catalog.index(members["root_a"]) and
                [h[1] for h in history[1:]] == [catalog.index(members[m]) for m in expected_members],
                "wrong logical frame source")
        authority = observation["authority_diagnostics"]
        require(authority["memory_backend_geometry"] == budget["memory_backend_geometry"],
                "common memory geometry changed")
        grant = bytes.fromhex(authority["grant_authority_hex"])
        grant_snapshot(grant, budget, 0)
        security = observation["security_invocations"]
        require(security["error"] is None and len(security["calls"]) == 1,
                "final policy missing or grows with calls")
        guard, = security["calls"]
        require(guard["module_id"] == 49 and struct.unpack_from("<I", bytes.fromhex(guard["input_hex"]))[0] == 3
                and guard["abi_status"] == 0 and guard["output_hex"] == "0100000000000000",
                "final policy did not allow through the real boundary")
        user = observation["user_execution"]
        accesses = decode(user)
        leaf_views = []
        backing_signatures = []
        for view in user["views"]:
            candidates = [(name, member) for member in view["members"]
                          for name in ("frame_b", "frame_c") if member["artifact_id"] == members[name]]
            if not candidates:
                continue
            require(len(candidates) == 1, "callee domain was merged")
            name, member = candidates[0]
            symbol = elf_ranges[name]
            require(symbol["size"] == PAGE_COUNT * 4096, "wrong private data declaration")
            start = member["image_base"] + symbol["rva"]
            require(start % 4096 == 0, "private business pages not aligned")
            actual = [(a-start, width, write, value) for v, pc, a, width, write, value, p in accesses
                      if v == view["id"] and start <= a < start + PAGE_COUNT * 4096]
            expected = []
            for page in range(PAGE_COUNT):
                offset, value = page * 4096, 0xa5000000 ^ page
                expected += [(offset, 4, 0, TEMPLATE), (offset+4092, 4, 0, TEMPLATE),
                             (offset, 4, 1, value), (offset, 4, 0, value)]
            if ancestor_resume and depth == 4 and len(leaf_views) < 2:
                for page in range(PAGE_COUNT):
                    expected += [(page * 4096, 4, 0, 0xa5000000 ^ page),
                                 (page * 4096 + 4092, 4, 0, TEMPLATE)]
            require(actual == expected, "missing/reordered/private-page work or stale template")
            signature = tuple(p // 4096 for v, pc, a, w, s, x, p in accesses
                              if v == view["id"] and s and start <= a < start+65536)
            require(len(set(signature)) == PAGE_COUNT, "private stores did not touch 16 physical pages")
            leaf_views.append(view)
            backing_signatures.append(signature)
        require(len(leaf_views) == n and len({v["id"] for v in leaf_views}) == n,
                "not one new View per callee activation")
        require(len({v["epoch"] for v in leaf_views}) == n, "execution epoch reused")
        require(backing_policy in ("retain", "reclaim"), "unknown backing policy")
        if backing_policy == "retain":
            require(len({p for signature in backing_signatures for p in signature}) == n * 16,
                    "retain reused a returned frame's business pages")
        else:
            require(n == 1 or depth == 4 or len(set(backing_signatures)) < n,
                    "sequential baseline did not reuse physical storage")
        if depth == 4:
            require(len({p for signature in backing_signatures for p in signature}) == 48,
                    "simultaneously live ancestor business pages overlap")
        results.append(dict(argument=argument, calls=n, depth=depth, frames=len(history),
            gas=gas, gas_headroom=budget["gas_limit"]-gas, grants=0,
            receipt_material_copy_bytes=receipt["copied_bytes"],
            protocol_call_return_copy_upper_bound=n*512,
            final_policy_calls=1, private_business_store_pages_per_activation=16,
            total_business_page_stores=n*16, distinct_business_backings=len(set(backing_signatures)),
            peak_allocator_reserved_bytes=observation["peak_allocator_reserved_bytes"]))
    return results


def ranges(project):
    return {name: symbol_range((Path(project)/"modules"/name/"out"/(name+".so")).read_bytes(),
                              "G5_PRIVATE_DATA", kind=1) for name in ("frame_b", "frame_c")}
