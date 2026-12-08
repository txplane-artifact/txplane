"""Resolve semantic boundaries on the exact, unmodified RV32 Kernel image."""

import hashlib
import re
import struct
import subprocess
from collections import defaultdict
from pathlib import Path
from e06_boundaries import COIN_HELPERS, bind_calls


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def loads(path):
    data = Path(path).read_bytes()
    if data[:6] != b"\x7fELF\x01\x01":
        raise ValueError("E06 requires a little-endian ELF32 Kernel")
    h = struct.unpack_from("<16sHHIIIIIHHHHHH", data)
    if h[2] != 243:
        raise ValueError("expected RISC-V")
    rows = []
    for i in range(h[10]):
        typ, off, va, _, size, mem, flags, _ = struct.unpack_from("<8I", data, h[5] + i * h[9])
        if typ == 1:
            rows.append((va, mem, flags, data[off : off + size]))
    return h[4], sorted(rows)


# Only non-inlined boundaries with a defined meaning. A nested helper inherits
# the active work. Do not attribute every symbol in the grant namespace to policy.
GROUPS = {
    "authorization": {
        "grant.stage": "grant::stage_call_object_slots",
        "grant.check_source": "grant::transition::check_source",
        "grant.borrow_ro": "grant::transition::call_read_only",
        "grant.commit": "grant::commit_staged_call",
        "grant.project": "grant::converge_grant_view",
        "grant.publish_arguments": "grant::rewrite_pending_views",
        "grant.root_policy": "grant::mint_root_argument_policy",
        "grant.root_mint": "grant::mint_root",
        "grant.return_inputs": "grant::prepare_child_return_refs",
        "grant.transfer": "grant::transfer_object_in_kcall",
    },
    "revocation": {
        "return.settle": "grant::on_child_frame_return",
        "revoke.close_intervals": "grant::close_slot_projection_intervals",
        "revoke.drop_mappings": "grant::drop_closed_projections_for_slot",
        "revoke.retire_projection": "grant::revoke_grant_projection",
    },
    "restore": {
        "restore.activate": "pmp::activate::activate",
        "restore.verify_cache": "<minikernel::call_frame::SavedReturn>::restore",
        "restore.fast": "hcall::context::resume_verified_parent",
        "restore.converge": "grant::converge_parent_resume",
        "restore.slow": "hcall::context::resume_parent_from_slot",
    },
    "control": {
        "startup.import_and_validate": "hcall::state::import_and_validate_or_halt",
        "startup.coin_state": "coin::begin_transaction",
        "trap.capture": "<minikernel::softtrap::trap::SoftTrapView>::capture",
        "trap.read_csrs": "softtrap::trap::read_trap_csrs",
        "trap.resolve_caller": "contract_table::caller_contract_handle_for_trap",
        "trap.profile_admission": "execution_profile::admitted_kcall_for_dispatch",
        "trap.check_bound_profile": "execution_profile::bound_profile_digest_matches",
        "trap.resume_kcall": "hcall::context::resume_kcall_return",
        "trap.call_request": "kcall::table::call",
        "trap.return_request": "kcall::table::return_call",
        "trap.event_request": "kcall::table::event",
        "trap.lookup_request": "kcall::table::lookup",
        "trap.panic_request": "kcall::table::panic_call",
        "abi.entry_plan": "entry_abi::plan_for",
        "abi.check_call": "entry_abi::check_call",
        "abi.check_return": "entry_abi::check_return_on_slot",
        "control.route_call": "syscall::orch_trap::enter_cross_domain_copy",
        "control.prepare_frame": "syscall::trap::prepare_copy_spawn",
        "control.return": "syscall::trap::handle_exit_trap_fast",
        "control.copy_return": "grant::copy_prepared_return",
        "control.commit_return": "slot_frame_commit::commit_child_return",
        "control.release_view": "hcall::memory::release_slot_user_view",
        "control.load_view": "hcall::memory::try_ensure_slot_user_view_for_sealed_domain_load",
        "startup.profile": "execution_profile::bind_for_transaction",
        "startup.directory": "boot::txplane::prepare_root_directories",
        "startup.enter_root": "boot::txplane::enter_root",
        "startup.import_abi": "boot::txplane::import_root_entry_metadata",
        "startup.publish_directories": "boot::txplane::publish_root_directories",
        "startup.profile_validation": "execution_profile::validate_profile_for_binding",
        "control.prepare_input": "syscall::orch_trap::prepare_pinned_validated_args::<true>",
        "control.prepare_input_other": "syscall::orch_trap::prepare_pinned_validated_args::<false>",
    },
    "security": {
        "security.select_kcall_binding": "kcall_request_facts::select_binding",
        "security.build_kcall_facts": "kcall_request_facts::build",
        "security.validate_kcall_request": "kcall_request_facts::validate_request",
        "security.root_bindings": "hook::dispatch_root_call_enter",
        "security.kcall_bindings": "hook::dispatch_kcall_request",
        "security.facts": "call_enter_facts::prepare_cross_domain::<true>",
        "security.facts_legacy": "call_enter_facts::prepare_cross_domain::<false>",
        "security.rule": "security_provider::invoke",
        "security.final_bindings": "hook::dispatch_tx_effect_seal",
        "security.root_facts": "call_enter_facts::build_root",
        "security.select_provider": "borrowed_dispatch::select",
        "security.prepare_facts": "call_enter_facts::prepare_borrowed_call_rows",
    },
    "effects": {
        "effects.create": "syscall::orch_trap::handle_object_create",
        "effects.delete": "syscall::orch_trap::handle_object_delete",
        "effects.transfer": "syscall::orch_trap::handle_object_transfer",
        "effects.stage": "hcall::effect::stage_root_success",
        "effects.abort": "hcall::abort_semantic_error",
        "effects.observe": "hcall::memory::run_dirty_capture_batch",
        "effects.collect_objects": "object_table::collect_current_effect_object_materials",
        "effects.collect_ownership": "object_table::collect_current_effect_ownership_materials",
    },
    "frame": {
        "frame.publish_root": "frame_table::publish_root_inner",
        "frame.publish_history": "frame_table::stamp_history_to_metadata_page",
        "frame.complete_return": "frame_table::complete_returned_on_slot",
        "frame.complete_failure": "frame_table::complete_failed_on_slot",
        "slot.initialize": "slot_alloc::init_for_paper_root",
        "slot.release": "slot_alloc::release",
        "abi.import_validate": "entry_abi::validate_import_bundle",
        "abi.import_entry": "entry_abi::materialize_import_entry",
        "abi.import_policy": "entry_abi::materialize_policy_configs",
        "abi.import_publish": "entry_abi::publish_import_metadata",
        "abi.open_plan": "<txplane_abi::protocol::stable_v1::records::entry_abi::compact::EntryAbiPlanWireView>::from_validated",
        "abi.object_slot": "<txplane_abi::protocol::stable_v1::records::entry_abi::compact::EntryAbiPlanWireView as txplane_abi::protocol::stable_v1::records::entry_abi::compact::EntryPlanAccess>::object_slot",
    },
    "providers": {
        "security.open_typed_hook": "policy::module::invoke_typed_security_hook",
        "security.lookup_module": "policy::module::read_loaded_entry",
        "security.invoke_entry": "policy::module::invoke_security_entry",
        "security.decode_result": "policy::module::decode_typed_security_output",
        "security.publish_call_facts": "borrowed_dispatch::publish_call",
        "security.publish_descriptor": "borrowed_dispatch::publish",
        "security.call_demand": "borrowed_dispatch::call_demand_v6",
        "security.kcall_demand": "borrowed_dispatch::kcall_demand_v6",
        "security.effect_demand": "borrowed_dispatch::effect_demand_v6",
        "policy.invoke": "policy::module::invoke_grant_policy",
        "provider.admit": "policy::module::sealed_tcb_module",
        "provider.function_gate": "gkostd::module::enter_function",
        "provider.module_gate": "gkostd::module::enter",
        "provider.function_service": "function_service_call_rust",
        "provider.typed_service": "function_service_call_typed_rust",
        "coin.request": "coin::dispatch::{closure#1}",
        "context.request": "coin::dispatch_context",
        "coin.resolve": "txplane_coin::resolve::<minikernel::coin::KernelObjects>",
        "coin.registry": "<minikernel::coin::KernelObjects as txplane_coin::Objects>::registration",
        "coin.bind": "<minikernel::coin::KernelObjects as txplane_coin::Objects>::bind",
        "coin.create": "<minikernel::coin::KernelObjects as txplane_coin::Objects>::create",
        "coin.access": "coin::resolve_access",
        "coin.owner_loan": "coin::establish_owner_loan",
        "coin.loan_depth": "coin::establish_owner_loan_depth",
        "coin.owner_fact": "coin::owner_fact",
        "coin.write": "coin::write",
        "coin.fresh": "coin::fresh",
        "object.create": "object_table::create_object_inner",
        "object.publish": "object_table::publish_owned",
        "object.delete": "object_table::mark_deleted",
        "projection.find_read": "grant::find_read_projection",
        "projection.open_epoch": "write_epoch::open",
        "projection.close_epoch": "write_epoch::close",
        "projection.encode_view": "grant::encode_view",
    },
}


def revoke_cut(code, pc, prepared):
    """Locate the unique success join after retiring old borrows, before publishing
    returned refs. Verify the join, the static PREPARED borrow flag and its load.
    Optimizer changes that invalidate this pattern leave settlement unsplit."""
    words = struct.unpack("<" + "I" * (len(code) // 4), code)
    targets = defaultdict(list)
    for j, w in enumerate(words):
        if w & 127 == 0x63:
            imm = (
                ((w >> 31) << 12)
                | (((w >> 7) & 1) << 11)
                | (((w >> 25) & 63) << 5)
                | (((w >> 8) & 15) << 1)
            )
            targets[j + (imm - (8192 if imm & 4096 else 0)) // 4].append(j)
    matches = []
    for j, w in enumerate(words[:-1]):
        v = words[j + 1]
        if w & 127 != 0x37 or v & 0x707F != 0x4003 or (w >> 7) & 31 != (v >> 15) & 31:
            continue
        imm = v >> 20
        if ((w & 0xFFFFF000) + imm - (4096 if imm & 2048 else 0)) & 0xFFFFFFFF != prepared:
            continue
        k = j - 1
        if k > 0 and words[k] & 127 == 0x63 and len(targets[k]) >= 2:
            matches.append(pc + 4 * k)
    return matches[0] if len(matches) == 1 else None


def build_map(kernel, symbols, *, boundary_calls=True):
    actual = loads(kernel)
    if actual != loads(symbols):
        raise ValueError("symbol ELF and executed Kernel have different PT_LOAD bytes/layout or entry")
    names = defaultdict(list)
    for line in subprocess.check_output(["nm", "-n", "-S", "-C", str(symbols)], text=True).splitlines():
        m = re.match(r"^([a-fA-F0-9]+) ([a-fA-F0-9]+) ([a-zA-Z]) (.+)$", line)
        if m:
            a, size, typ, name = m.groups()
            names[name].append((int(a, 16), int(size, 16), typ))

    def unique(name):
        rows = names.get(name, [])
        return rows[0] if len(rows) == 1 else None

    points = []
    unavailable = []

    def sym(s):
        return (
            s
            if s.startswith(("<", "txplane_coin::", "gkostd::", "function_service_"))
            else "minikernel::" + s
        )

    settle = unique(sym("grant::on_child_frame_return"))
    prepared = unique(sym("grant::return_refs::PREPARED"))
    exit_trap = unique(sym("syscall::trap::handle_exit_trap_fast"))
    cut = None
    if settle and prepared:
        a, n, _ = settle
        code = next(
            (
                d[a - v : a - v + n]
                for v, _, f, d in actual[1]
                if f & 1 and v <= a and a + n <= v + len(d)
            ),
            None,
        )
        if code:
            cut = revoke_cut(code, a, prepared[0])
    for group, definitions in GROUPS.items():
        for phase, name in definitions.items():
            hit = unique(sym(name))
            if not hit or hit[2].lower() != "t":
                unavailable.append(phase)
                continue
            row = dict(
                group=group,
                name=phase,
                pc=hit[0],
                end=hit[0] + hit[1],
                symbol=sym(name),
                kind="function",
            )
            if phase == "restore.activate":
                if not exit_trap:
                    unavailable.append(phase)
                    continue
                row.update(kind="until-context", caller=[exit_trap[0], exit_trap[0] + exit_trap[1]])
            points.append(row)
    if cut:
        points.append(
            dict(
                group="revocation",
                name="return.commit_refs",
                pc=cut,
                kind="cut",
                end=settle[0] + settle[1],
            )
        )
    else:
        unavailable.append("return.commit_refs")
    slots = unique(sym("frame_table::SLOT_FRAME"))
    calls = bind_calls(actual[1], unique, points) if boundary_calls else None
    if calls is not None:
        unavailable.extend(phase for phase in COIN_HELPERS if phase not in calls)
    return dict(
        schema="txplane.e06.edges.v3" if boundary_calls else "txplane.e06.edges.v2",
        module_boundaries=True,
        kernel_sha256=digest(kernel),
        symbols_sha256=digest(symbols),
        slots=slots[0] if slots else None,
        points=points,
        unavailable=unavailable,
        **({"boundary_calls": calls} if boundary_calls else {}),
    )
