//! TxPlane kernel KCALL handlers (KCallTable entries): CALL / RETURN / PANIC / I/O.
//!
//! Formal top-level wire: `A7` = call_id, `A0`–`A3` = input/output buffers.
//! Typed request headers live in [`kernel_abi::gate`].
//!
//! **G9:** [`handle_call`] pins [`CallRequestV1`] in kernel-private static memory
//! before CrossDomain MEMORY BATCH / CONTEXT. Do not re-read the user buffer head
//! after that point.

use kernel_abi::{
    contract_table::CONTRACT_HANDLE_INVALID,
    gate::{
        CallEnvelopeRegs, CallEnvelopeV1, EventRequestV1, LOOKUP_BY_BOUND_STATE_KEY, LOOKUP_BY_OBJECT_ID,
        ObjectCreateRequestV1, ObjectDeleteRequestV1, ObjectLookupRequestV1, ObjectTransferRequestV1, PanicRequestV1,
        STATUS_EFAULT, STATUS_EINVAL, STATUS_ENOENT, STATUS_EPERM, STATUS_OK,
    },
    layout::gk::gk_process_slot_base,
    wire::kcall::CallRequestV1,
};

use super::{spawn_handoff::CopySpawnGprs, trap as pool_trap};
use crate::{
    boot::oprs,
    context::UserCalleeSaved,
    ipc::SpawnIpcArgs,
    kcall::wire::{self, InputBuf},
    pmp,
    policy::{
        hook,
        system::{FilterResult, SYSTEM_POLICY, SystemPolicy, enforce_filter},
    },
    softtrap::SoftTrapView,
};

const PINNED_CALL_ARGS_CAPACITY: usize =
    kernel_abi::wire::ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES as usize - size_of::<CallEnvelopeV1>();
const _: () = assert!(PINNED_CALL_ARGS_CAPACITY == kernel_abi::entry_abi::MAX_CALL_DATA_BYTES as usize);

#[repr(C, align(4))]
struct CallArgsBytes([u8; PINNED_CALL_ARGS_CAPACITY]);

/// Kernel-private CALL argument staging. The parent user View is still active
/// while these bytes are pinned. They are copied into the child only after
/// CALL_ENTER allows and the child MemoryView is atomically established.
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_CHILD_PID: gkostd::cell::PinnedStorage<[u8; 4]> = gkostd::cell::PinnedStorage::new([0; 4]);
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_ARGS_LENGTH: gkostd::cell::PinnedStorage<[u8; 4]> = gkostd::cell::PinnedStorage::new([0; 4]);
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_CALLER_HANDLE: gkostd::cell::PinnedStorage<[u8; 4]> =
    gkostd::cell::PinnedStorage::new(CONTRACT_HANDLE_INVALID.to_le_bytes());
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_ENVELOPE_PTR: gkostd::cell::PinnedStorage<[u8; 4]> = gkostd::cell::PinnedStorage::new([0; 4]);
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_ARGS: gkostd::cell::PinnedBuffer<CallArgsBytes> =
    gkostd::cell::PinnedBuffer::new(CallArgsBytes([0; PINNED_CALL_ARGS_CAPACITY]));
/// Kernel-private normalization recipe. Full-width offsets remove the old
/// four-byte packing assumption. Only INPUT positions belong to CALL data.
/// A committed count publishes the initialized prefix; discarded tails are
/// never read and therefore need no capacity-sized clearing.
const NORMALIZATION_CAPACITY: usize =
    kernel_abi::shared::support::opt009_budget::OBJECT_POSITIONS_PER_DIRECTION as usize;
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_NORMALIZATION: gkostd::cell::PinnedStorage<[u32; NORMALIZATION_CAPACITY]> =
    gkostd::cell::PinnedStorage::new([0; NORMALIZATION_CAPACITY]);
#[gkostd::link_section(".call_pin")]
static PINNED_CALL_NORMALIZATION_COUNT: gkostd::cell::PinnedStorage<[u8; 4]> = gkostd::cell::PinnedStorage::new([0; 4]);

fn pinned_word(storage: &gkostd::cell::PinnedStorage<[u8; 4]>) -> u32 {
    gkostd::mm::guest::read_u32(storage.address() as u32)
}

fn set_pinned_word(storage: &gkostd::cell::PinnedStorage<[u8; 4]>, value: u32) {
    gkostd::mm::guest::write_u32(storage.address() as u32, value);
}

/// KCallTable entry: formal [`kernel_abi::gate::KCALL_CALL`].
///
/// User identity is `<ContractHandle, EntryID>` (T3-2); kernel resolves via ContractTable.
#[inline]
pub(crate) fn kcall_call(view: &SoftTrapView) -> i32 {
    handle_call(view)
}

/// KCallTable entry: formal [`kernel_abi::gate::KCALL_RETURN`].
#[inline]
pub(crate) fn kcall_return(view: &SoftTrapView) -> i32 {
    handle_return(view)
}

/// KCallTable entry: formal [`kernel_abi::gate::KCALL_PANIC`].
#[inline]
pub(crate) fn kcall_panic(view: &SoftTrapView) -> i32 {
    handle_panic(view)
}

/// T4-K3: copy topics+payload into EventArena; source from current frame.
#[inline]
pub(crate) fn kcall_event(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    handle_event(view, current)
}

/// T4-K2 + T57 5b: CREATE arena + KERNEL BIND + USER projection + `OBJECT_VALUE_VIEW`.
#[inline]
pub(crate) fn kcall_object_create(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    handle_object_create(view, current)
}

/// DELETE by Active full-object `Delete` Grant (T57 5a; ABI field stays `grant_id`).
#[inline]
pub(crate) fn kcall_object_delete(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    handle_object_delete(view, current)
}

#[inline]
pub(crate) fn kcall_object_transfer(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    handle_object_transfer(view, current)
}

#[inline]
pub(crate) fn kcall_object_lookup(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    handle_object_lookup(view, current)
}

fn fail_event() -> i32 {
    crate::event_log::discard();
    STATUS_EPERM
}

fn handle_event(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    if view.a2 != 0 || view.a3 != 0 {
        return fail_event();
    }
    if view.a1 < EventRequestV1::BYTE_LEN {
        return fail_event();
    }
    let inp = match InputBuf::open(view.a0, view.a1) {
        Ok(v) => v,
        Err(_) => return fail_event(),
    };
    let event_type = match inp.read_u32(0) {
        Ok(v) => v,
        Err(_) => return fail_event(),
    };
    let topics_len = match inp.read_u32(4) {
        Ok(v) => v,
        Err(_) => return fail_event(),
    };
    let payload_len = match inp.read_u32(8) {
        Ok(v) => v,
        Err(_) => return fail_event(),
    };
    if !crate::event_log::input_len_ok(view.a1, topics_len, payload_len) {
        return fail_event();
    }
    let topics_ptr = match inp.relative_payload(EventRequestV1::BYTE_LEN, topics_len) {
        Ok(ptr) => ptr,
        Err(_) => return fail_event(),
    };
    let payload_ptr = match inp.relative_payload(EventRequestV1::BYTE_LEN.saturating_add(topics_len), payload_len) {
        Ok(ptr) => ptr,
        Err(_) => return fail_event(),
    };
    match crate::event_log::append_from_user(
        view.trap_pc,
        event_type,
        topics_ptr,
        topics_len,
        payload_ptr,
        payload_len,
        current,
    ) {
        Ok(_) => {
            crate::softtrap::set_output_len(0);
            STATUS_OK
        }
        Err(_) => fail_event(),
    }
}

fn handle_object_create(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    if view.a1 != ObjectCreateRequestV1::BYTE_LEN
        || view.a3 < ObjectCreateRequestV1::OUTPUT_LEN
        || view.a2 == 0
        || view.a2.checked_add(ObjectCreateRequestV1::OUTPUT_LEN).is_none()
    {
        return STATUS_EPERM;
    }
    let inp = match InputBuf::open(view.a0, view.a1) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let type_id = match inp.read_u32(0) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    // The admitted domain CreateTypeSet is the sole generic CREATE authority.
    // Deployment cannot put Kernel-namespace types in a USER-domain set.
    let logical = match inp.read_u32(4) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let source_frame_id = current.map_or_else(
        crate::object_table::current_source_frame,
        crate::grant::CurrentKcall::frame,
    );
    let owner_contract_handle = crate::contract_table::caller_contract_handle_for_trap(
        current.map_or_else(pmp::current_active_pid, crate::grant::CurrentKcall::pid),
        view.trap_pc,
    );
    if owner_contract_handle == CONTRACT_HANDLE_INVALID {
        return STATUS_EPERM;
    }
    let convergence = if current.is_none() {
        crate::grant::begin_local_projection_update()
    } else {
        None
    };
    match crate::object_table::create_object_in_kcall(
        type_id,
        logical,
        source_frame_id,
        owner_contract_handle,
        true,
        current,
    ) {
        Ok(created) => {
            if let Some(proof) = convergence {
                proof.complete();
            }
            crate::kcall::wire::write_out_slice(view.a2, view.a3, &created.to_le_bytes())
        }
        Err(e) => crate::object_table::status_for(e),
    }
}

fn handle_object_delete(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    if view.a1 != ObjectDeleteRequestV1::BYTE_LEN || view.a2 != 0 || view.a3 != 0 {
        return STATUS_EPERM;
    }
    let inp = match InputBuf::open(view.a0, view.a1) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let grant_id = match inp.read_u32(0) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    if crate::grant::record(grant_id)
        .and_then(|grant| crate::object_table::get(grant.object_id))
        .is_some_and(|object| kernel_abi::selected_suite::coin::is_coin_type(object.object_type_id))
    {
        return STATUS_EPERM;
    }

    match crate::grant::delete_object_by_grant_in_kcall(grant_id, current) {
        Ok(()) => {
            crate::softtrap::set_output_len(0);
            STATUS_OK
        }
        Err(e) => crate::grant::status_for(e),
    }
}

fn handle_object_transfer(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    if view.a1 < ObjectTransferRequestV1::BYTE_LEN || view.a2 != 0 || view.a3 != 0 {
        return STATUS_EPERM;
    }
    let inp = match InputBuf::open(view.a0, view.a1) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let grant_id = match inp.read_u32(0) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    if crate::grant::record(grant_id)
        .and_then(|grant| crate::object_table::get(grant.object_id))
        .is_some_and(|object| kernel_abi::selected_suite::coin::is_coin_type(object.object_type_id))
    {
        return STATUS_EPERM;
    }

    let recipient_form = match inp.read_u32(4) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let recipient_length = match inp.read_u32(8) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    if view.a1 != ObjectTransferRequestV1::input_len(recipient_length) {
        return STATUS_EPERM;
    }
    const MAX_RECIP: usize = 64;
    if recipient_length as usize > MAX_RECIP {
        return STATUS_EPERM;
    }
    let mut recip = [0u8; MAX_RECIP];
    if recipient_length > 0 {
        let src = match inp.relative_payload(ObjectTransferRequestV1::BYTE_LEN, recipient_length) {
            Ok(p) => p,
            Err(_) => return STATUS_EPERM,
        };
        if gkostd::mm::guest::copy_in(src, &mut recip[..recipient_length as usize]).is_err() {
            return STATUS_EPERM;
        }
    }
    match crate::grant::transfer_object_in_kcall(grant_id, recipient_form, &recip[..recipient_length as usize], current)
    {
        Ok(()) => {
            crate::softtrap::set_output_len(0);
            STATUS_OK
        }
        Err(e) => crate::grant::status_for(e),
    }
}

fn handle_object_lookup(view: &SoftTrapView, current: Option<&crate::grant::CurrentKcall>) -> i32 {
    if view.a1 != ObjectLookupRequestV1::BYTE_LEN || view.a3 < ObjectLookupRequestV1::OUTPUT_LEN || view.a2 == 0 {
        return STATUS_EPERM;
    }
    let inp = match InputBuf::open(view.a0, view.a1) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let selector = match inp.read_u32(0) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    let value = match inp.read_u32(4) {
        Ok(v) => v,
        Err(_) => return STATUS_EPERM,
    };
    // BoundStateKey is scoped to the protection domain, not the entry member.
    // Resolve through the trusted table; never fall back to domain zero.
    let Some(domain) = current.map(crate::grant::CurrentKcall::domain).or_else(|| {
        crate::frame_table::record(crate::object_table::current_source_frame())
            .and_then(|r| crate::contract_table::domain_id_for_contract(r.contract_handle))
    }) else {
        return STATUS_EPERM;
    };
    if selector == LOOKUP_BY_BOUND_STATE_KEY && value == 0 {
        return STATUS_EPERM;
    }
    let hit = match selector {
        LOOKUP_BY_BOUND_STATE_KEY => crate::grant::lookup_by_bound_state_key(domain, value),
        LOOKUP_BY_OBJECT_ID => crate::grant::lookup_by_object_id(domain, value),
        _ => return STATUS_EPERM,
    };
    match hit {
        Some(gid) => crate::grant::write_object_value_view(view.a2, view.a3, gid),
        None => crate::grant::write_object_value_none(view.a2, view.a3),
    }
}

fn read_return_result(ptr: u32, len: u32) -> Result<(u32, u32), i32> {
    // Paper: a1=0 ⇒ a0 must be 0 (empty result).
    if len == 0 {
        if ptr != 0 {
            return Err(STATUS_EINVAL);
        }
        return Ok((0, 0));
    }
    let inp = InputBuf::open(ptr, len)?;
    Ok((inp.relative_payload(0, len)?, len))
}

fn read_call_req(ptr: u32, len: u32) -> Result<(CallRequestV1, u32, u32), i32> {
    let inp = InputBuf::open(ptr, len)?;
    inp.require_len(CallRequestV1::BYTE_LEN)?;
    if len < CallRequestV1::BYTE_LEN {
        return Err(STATUS_EINVAL);
    }
    let args_len = len.checked_sub(CallRequestV1::BYTE_LEN).ok_or(STATUS_EINVAL)?;
    let req = CallRequestV1 {
        call_import_id: inp.read_u32(0)?,
    };
    let args_ptr = inp.relative_payload(CallRequestV1::BYTE_LEN, args_len)?;
    Ok((req, args_ptr, args_len))
}

/// Kernel-private `CallRequestV1` (G9). Survives caller-view MEMORY ops.
static PINNED_CALL_REQ: gkostd::cell::SingleHartCell<CallRequestV1> =
    gkostd::cell::SingleHartCell::new(CallRequestV1 { call_import_id: 0 });

#[inline]
fn pin_call_request_head(req: CallRequestV1) -> CallRequestV1 {
    PINNED_CALL_REQ.set(req);
    PINNED_CALL_REQ.get()
}

fn resolve_call_request(
    caller_contract_handle: u32,
    request: CallRequestV1,
) -> Option<kernel_abi::contract_table::ContractTableEntryV1> {
    let binding = crate::contract_table::resolve_call_import(caller_contract_handle, request.call_import_id)?;
    crate::contract_table::resolve(binding.target_contract_handle, binding.entry_id)
}

fn read_panic_req(ptr: u32, len: u32) -> Result<PanicRequestV1, i32> {
    let inp = InputBuf::open(ptr, len)?;
    inp.require_len(PanicRequestV1::BYTE_LEN)?;
    if len < PanicRequestV1::BYTE_LEN {
        return Err(STATUS_EINVAL);
    }
    // Message bytes (if any) are ignored by this thin TxPlane kernel path.
    Ok(PanicRequestV1 {
        error_code: inp.read_u32(0)?,
    })
}

fn handle_panic(view: &SoftTrapView) -> i32 {
    if view.a2 != 0 || view.a3 != 0 {
        return STATUS_EINVAL;
    }
    let req = match read_panic_req(view.a0, view.a1) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let pid = pmp::current_active_pid();
    let fid = crate::frame_table::slot_frame(pid);
    // A closed trust group shares one Frame/Slot, so the frame's entry
    // contract is not necessarily the member which issued KCALL_PANIC.  Use
    // the same Gate-authenticated trap provenance as CALL and EVENT.
    let handle = crate::contract_table::caller_contract_handle_for_trap(pid, view.trap_pc);
    if handle == CONTRACT_HANDLE_INVALID {
        return STATUS_EINVAL;
    }
    let msg_view = crate::hcall::active_user_view_id();
    let msg_len = view.a1.saturating_sub(4);
    let msg_addr = match InputBuf::open(view.a0, view.a1).and_then(|inp| inp.relative_payload(4, msg_len)) {
        Ok(ptr) => ptr,
        // `read_panic_req` has already checked this same input.  Retain an
        // errno boundary rather than ever deriving a wrapped message pointer.
        Err(errno) => return errno,
    };
    let _ = crate::frame_table::complete_failed_on_slot(pid);
    crate::hcall::abort_user_panic(req.error_code, fid, handle, msg_view, msg_addr, msg_len);
}

fn handle_return(view: &SoftTrapView) -> i32 {
    if view.a2 != 0 || view.a3 != 0 {
        return STATUS_EINVAL;
    }
    let child_pid = pmp::current_active_pid();
    let (result_ptr, result_len) = match read_return_result(view.a0, view.a1) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // Root `KCALL_RETURN` → Env-TxPlane kernel end-run. Only trust PCB parent sentinel.
    // Demo: first result u32 (if present) becomes host-visible exit status.
    if is_root_process(child_pid) {
        if let Err(e) = crate::resource_ledger::check_before_return(result_len) {
            super::trap::abort_return_candidate(
                child_pid,
                crate::gate_error::exit::RESOURCE_LIMIT,
                crate::resource_ledger::limit_fail_line(e),
            );
        }
        let code = if result_len >= 4 {
            wire::read_u32_abs(result_ptr)
        } else {
            0
        };
        match SYSTEM_POLICY.pre_halt(code) {
            FilterResult::Allow => {}
            deny @ FilterResult::Deny(_) => {
                enforce_filter(deny, "minikernel: L1 pre_halt Deny; halt\n");
            }
        }
        crate::slot_frame_commit::commit_root_finalizing(child_pid);
        oprs::reset_for_halt();
        let view = crate::hcall::active_user_view_id();
        crate::hcall::stage_root_success(view, result_ptr, result_len);
    }

    // R1: success RETURN; business status lives in the result payload.
    // T3-4: RETURN payload must match the callee EntryAbi return encoding.
    let checked = match super::checked_return::CheckedReturn::check(child_pid, result_ptr, result_len) {
        Ok(checked) => checked,
        Err(e) => {
            super::trap::abort_return_candidate(child_pid, crate::gate_error::exit::ENTRY_ABI, entry_abi_fail_line(e))
        }
    };
    // T3-5: cumulative copy / return caps.
    if let Err(e) = crate::resource_ledger::check_before_return(result_len) {
        super::trap::abort_return_candidate(
            child_pid,
            crate::gate_error::exit::RESOURCE_LIMIT,
            crate::resource_ledger::limit_fail_line(e),
        );
    }
    pool_trap::handle_exit_trap_fast(checked)
}

fn is_root_process(pid: u32) -> bool {
    crate::frame_table::slot_frame(pid) == kernel_abi::gate::FRAME_ID_ROOT
}

/// Formal `KCALL_CALL`: `CallImportID` → caller-local binding → ContractTable → route.
fn handle_call(view: &SoftTrapView) -> i32 {
    let active_pid = pmp::current_active_pid();
    let caller_contract_handle = crate::contract_table::caller_contract_handle_for_trap(active_pid, view.trap_pc);
    if caller_contract_handle == CONTRACT_HANDLE_INVALID {
        return STATUS_EINVAL;
    }
    // Reject an unbound caller before reading or pinning any guest pointer.
    let (req, args_ptr, args_len) = match read_call_req(view.a0, view.a1) {
        Ok(r) => r,
        Err(e) => return e,
    };
    // G9: kernel-private copy before any MEMORY BATCH (child view / IPC grant).
    let req = pin_call_request_head(req);
    let Some(resolved) = resolve_call_request(caller_contract_handle, req) else {
        let requested_handle = crate::contract_table::resolve_call_import(caller_contract_handle, req.call_import_id)
            .map(|binding| binding.target_contract_handle)
            .unwrap_or(CONTRACT_HANDLE_INVALID);
        if crate::contract_table::has_contract_handle(requested_handle) {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::UNKNOWN_ENTRY,
                "PERF_TRACE_GK event=unknown_entry_id stage=GK·trap\n",
            );
        }
        return STATUS_ENOENT;
    };
    let contract_handle = resolved.contract_handle;
    let entry_id = resolved.entry_id;
    let target_id = resolved.target_id;

    // T7 §3.2: PUBLIC / ROOT_ONLY / CALLER_SET is a fixed GK lower bound.
    // Enforce it before candidate publication and before configurable hooks;
    // modules may narrow this result but can never widen it.  The caller is
    // derived above from trusted trap provenance, never from CallRequestV1.
    let Some(plan) = crate::entry_abi::plan_for(contract_handle, entry_id) else {
        return STATUS_EPERM;
    };
    if !plan.allows_caller(caller_contract_handle) {
        return STATUS_EPERM;
    }

    let (result_buf, result_buf_len) = match call_ret_window(view.a2, view.a3) {
        Ok(w) => w,
        Err(e) => return e,
    };

    // T3-4: EntryAbi length/layout (+ object REQUEST shape); fail → whole-tx halt.
    discard_pinned_call_args();
    if let Err(e) = PINNED_CALL_ARGS
        .with_mut(|buffer| crate::entry_abi::check_call(&plan, args_len, result_buf_len, args_ptr, &mut buffer.0))
    {
        crate::gate_error::terminate_internal(crate::gate_error::exit::ENTRY_ABI, entry_abi_fail_line(e));
    }
    crate::grant::discard_staged();
    // T3-5: ResourceLedger caps before renting a slot or publishing to the child.
    if let Err(e) = crate::resource_ledger::check_before_call(args_len, result_buf_len) {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::RESOURCE_LIMIT,
            crate::resource_ledger::limit_fail_line(e),
        );
    }

    match hook::pre_invoke_copy(active_pid, target_id, args_len, result_buf_len) {
        FilterResult::Allow => {}
        deny @ FilterResult::Deny(_) => {
            enforce_filter(deny, "minikernel: L2 pre_invoke_copy Deny; halt\n");
        }
    }

    match crate::domain::classify_copy_call(active_pid, target_id) {
        crate::domain::CallRoute::SameDomain => {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::SAME_DOMAIN_KCALL,
                "PERF_TRACE_GK event=same_domain_kcall stage=GK·trap\n",
            );
        }
        crate::domain::CallRoute::CrossDomain => {}
        crate::domain::CallRoute::Unknown => {
            return STATUS_ENOENT;
        }
    }

    enter_cross_domain_copy(
        view,
        active_pid,
        resolved,
        args_len,
        result_buf,
        result_buf_len,
        caller_contract_handle,
        plan,
    )
}

/// Resolve CALL return window from top-level `A2`/`A3` (paper: full buffer).
#[inline]
fn call_ret_window(out_ptr: u32, out_cap: u32) -> Result<(u32, u32), i32> {
    if out_cap == 0 {
        return Ok((0, 0));
    }
    if out_ptr == 0 {
        return Err(STATUS_EINVAL);
    }
    Ok((out_ptr, out_cap))
}

/// Maps CALL `target_id` to a TxPlane image handle (CTT0) or CTT deploy pid.
///
/// No DCT0 / PRM0 / pid 1..=4 Plan B fallbacks.
fn resolve_call_contract_id(target_id: u32) -> Option<u32> {
    if crate::contract_table::domain_id_for_target(target_id).is_some() {
        return Some(target_id);
    }
    crate::contract_table::deploy_pid_for_target(target_id)
}

/// Cross-domain CALL path: resolve image → rent FREE slot → clone → stage → copy-spawn.
// The strict acceptance observer counts entry at this boundary, including
// failures before candidate publication. Keep its executable address under LTO.
#[inline(never)]
fn enter_cross_domain_copy(
    view: &SoftTrapView,
    active_pid: u32,
    binding: kernel_abi::contract_table::ContractTableEntryV1,
    args_len: u32,
    result_buf: u32,
    result_buf_len: u32,
    caller_contract_handle: u32,
    plan: crate::entry_abi::RuntimeEntryPlan,
) -> i32 {
    let entry_id = binding.entry_id;
    let member_index = binding.member_index;
    let target_id = binding.target_id;
    let Some(image_pid) = resolve_call_contract_id(target_id) else {
        return STATUS_ENOENT;
    };
    let child_pid = match crate::slot_alloc::rent(image_pid) {
        Ok(pid) => {
            crate::resource_ledger::on_child_preparing(pid);
            pid
        }
        Err(errno) => return errno,
    };
    // Resolve only sealed geometry here. The target image and MemoryView must
    // not be loaded before CALL_ENTER has observed the complete candidate facts.
    // `prepare_copy_spawn` performs the one Host-backed MEMORY transaction only
    // after the hook allows.
    let Some(member_layout) = crate::contract_table::imported_member_layout(binding.contract_handle) else {
        super::candidate::abort_pre_frame(child_pid);
        return STATUS_EFAULT;
    };
    let external_entry_offset = plan.external_offset();
    let (entry_pc, entry_sp) = match kernel_abi::gate::plan_member_user_context(
        gk_process_slot_base(child_pid),
        kernel_abi::layout::KERNEL_SPAWN_ADDRESS_SPACE_V1.slot_span,
        member_layout.member_base_offset,
        member_layout.initial_sp_offset,
        external_entry_offset,
    ) {
        Ok(context) => (context.next_pc, context.user_sp),
        Err(_) => {
            super::candidate::abort_pre_frame(child_pid);
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::UNKNOWN_ENTRY,
                "PERF_TRACE_GK event=bad_member_entry_context stage=GK·trap\n",
            );
        }
    };
    let candidate_frame_id =
        crate::frame_table::reserve_cross_domain_candidate(active_pid, child_pid, binding.contract_handle, entry_id);
    if !kernel_abi::gate::is_assigned_frame_id(candidate_frame_id) {
        super::candidate::abort_pre_frame(child_pid);
        return STATUS_EFAULT;
    }
    let stage_result = PINNED_CALL_ARGS.with(|buffer| {
        crate::grant::stage_call_object_slots(&plan, &buffer.0[..args_len as usize], candidate_frame_id, active_pid)
    });
    if let Err(e) = stage_result {
        // Untrusted source Grant/rights refusals are charged semantic errors,
        // just like POLICY denial. Internal mapping/epoch faults still fail-stop.
        if matches!(
            e,
            crate::grant::GrantError::PolicyDeny
                | crate::grant::GrantError::NotFound
                | crate::grant::GrantError::NotActive
                | crate::grant::GrantError::NotProjected
                | crate::grant::GrantError::Subset
                | crate::grant::GrantError::BadRights
                | crate::grant::GrantError::NoRead
                | crate::grant::GrantError::NoDelete
                | crate::grant::GrantError::NotFullObject
                | crate::grant::GrantError::Conflict
                | crate::grant::GrantError::RwConflict
        ) {
            super::candidate::discard_before_user_control(child_pid, false);
            crate::gate_error::terminate_policy_deny("PERF_TRACE_GK event=grant_policy_deny stage=GK·trap\n");
        }
        super::candidate::abort_pre_frame(child_pid);
        crate::gate_error::terminate_internal(crate::gate_error::exit::CANDIDATE_PREPARE, crate::grant::fail_line(e));
    }
    let staged = match stage_call_envelope(
        child_pid,
        entry_sp,
        args_len,
        caller_contract_handle,
        member_index,
        entry_id,
        &plan,
    ) {
        Ok(s) => s,
        Err(errno) => {
            crate::grant::discard_staged();
            super::candidate::abort_pre_frame(child_pid);
            return errno;
        }
    };
    let parent_resume = crate::slot_context::get(active_pid);
    let resume_pc = parent_resume.as_ref().map(|c| c.next_pc).unwrap_or(view.user_pc);
    let (ra, sp, gp, tp, trap_a0) = match parent_resume.as_ref() {
        Some(c) => (c.gpr[1], c.gpr[2], c.gpr[3], c.gpr[4], c.gpr[10]),
        None => (view.ra, view.sp, view.gp, view.tp, view.a0),
    };
    pool_trap::enter_copy_spawn(
        active_pid,
        &CopySpawnGprs {
            resume_pc,
            ra,
            sp,
            gp,
            tp,
            child_pid,
            entry_pc,
            entry_sp: staged.user_sp,
            trap_a0,
            spawn_ipc: SpawnIpcArgs {
                result_buf,
                result_buf_len,
                result_len_ptr: 0,
                // The Gate validated a2/a3 against this active parent view
                // before it stamped the KCALL TrapRecord.
                source_view_id: crate::hcall::active_user_view_id(),
            },
            callee_saved: UserCalleeSaved::from_soft_trap_words(read_saved_callee()),
            envelope: staged.envelope,
            binding,
        },
        &plan,
    )
}

/// Result of staging invoke args for the Stable V1 CallEnvelope.
struct StagedCallArgs {
    /// User GPR `a0`–`a3` installed by CONTEXT (CallEnvelope lives in the **child** slot only).
    envelope: CallEnvelopeRegs,
    /// Fresh entry stack pointer after reserving the Stable V1 handoff packet.
    user_sp: u32,
}

/// Bind the validated pin and its normalization recipe to this candidate.
/// The child receives the envelope and rewritten VIEWs after CALL_ENTER.
fn stage_call_envelope(
    child_pid: u32,
    entry_sp: u32,
    args_len: u32,
    caller_handle: u32,
    member_index: u32,
    entry_id: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> Result<StagedCallArgs, i32> {
    let packet_len = CallEnvelopeV1::BYTE_LEN + args_len;

    if args_len != 0 {
        if plan.object_slot_count as usize > kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS {
            return Err(STATUS_EINVAL);
        }
        let mut count = 0u32;
        if plan.object_slot_count != 0 {
            plan.for_each_input_object(|_, slot| {
                let offset = kernel_abi::entry_abi::call_normalization_offset(&slot, args_len)
                    .map_err(|_| STATUS_EINVAL)?
                    .ok_or(STATUS_EINVAL)?;
                if count as usize >= NORMALIZATION_CAPACITY {
                    return Err(STATUS_EINVAL);
                }
                gkostd::mm::guest::write_u32(PINNED_CALL_NORMALIZATION.address() as u32 + count * 4, offset);
                count += 1;
                Ok(())
            })?;
        }
        set_pinned_word(&PINNED_CALL_NORMALIZATION_COUNT, count);
    }

    // Stable V1 receives the trusted heap-prefix address only when the atomic
    // Memory transaction publishes the child View. Preserve the packet shape
    // now and bind its pointer in `prepare_copy_spawn` after that publication.
    let (envelope, user_sp) = (
        CallEnvelopeRegs::packet(0, packet_len, member_index, entry_id),
        entry_sp,
    );
    set_pinned_word(&PINNED_CALL_CHILD_PID, child_pid);
    set_pinned_word(&PINNED_CALL_ARGS_LENGTH, args_len);
    set_pinned_word(&PINNED_CALL_CALLER_HANDLE, caller_handle);
    set_pinned_word(&PINNED_CALL_ENVELOPE_PTR, envelope.ptr);
    Ok(StagedCallArgs { envelope, user_sp })
}

/// Publish the already-pinned parent argument image into an active child View.
/// This is the first child-user-memory write on the CALL path and therefore
/// must run only after CALL_ENTER Allow and successful MEMORY publication.
pub(crate) fn publish_pinned_call_args(child_pid: u32) -> Result<(), i32> {
    let pinned_child = pinned_word(&PINNED_CALL_CHILD_PID);
    let args_len = pinned_word(&PINNED_CALL_ARGS_LENGTH);
    if pinned_child != child_pid || args_len as usize > PINNED_CALL_ARGS_CAPACITY {
        return Err(STATUS_EFAULT);
    }

    let env_base = pinned_word(&PINNED_CALL_ENVELOPE_PTR);
    if env_base == 0 {
        return Err(STATUS_EFAULT);
    }
    let caller = pinned_word(&PINNED_CALL_CALLER_HANDLE);
    gkostd::mm::guest::write_words(env_base, &[caller]).map_err(|_| STATUS_EFAULT)?;
    if args_len != 0 {
        let pinned = PINNED_CALL_ARGS.address() as u32;
        wire::copy_bytes(env_base.wrapping_add(CallEnvelopeV1::BYTE_LEN), pinned, args_len)?;
    }
    crate::resource_ledger::on_call_args_copied(args_len);
    discard_pinned_call_args();
    Ok(())
}

pub(crate) fn bind_pinned_call_envelope(child_pid: u32, envelope: CallEnvelopeRegs) -> Result<(), i32> {
    let pinned_child = pinned_word(&PINNED_CALL_CHILD_PID);
    let args_len = pinned_word(&PINNED_CALL_ARGS_LENGTH);
    if pinned_child != child_pid
        || envelope.ptr == 0
        || envelope.len != CallEnvelopeV1::BYTE_LEN.saturating_add(args_len)
        || envelope.len > kernel_abi::wire::ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES
    {
        return Err(STATUS_EFAULT);
    }
    set_pinned_word(&PINNED_CALL_ENVELOPE_PTR, envelope.ptr);
    Ok(())
}

/// Make stale bytes unreachable after any failed candidate or transaction.
pub(crate) fn discard_pinned_call_args() {
    // Owner + length invalidate the recipe as well as raw bytes. As with the
    // old validated image, do not scrub unreachable storage on every reset.
    // A nonempty materialization always replaces the entire recipe; an empty
    // one is never allowed to consume it.
    set_pinned_word(&PINNED_CALL_NORMALIZATION_COUNT, 0);
    set_pinned_word(&PINNED_CALL_CHILD_PID, 0);
    set_pinned_word(&PINNED_CALL_ARGS_LENGTH, 0);
    set_pinned_word(&PINNED_CALL_CALLER_HANDLE, CONTRACT_HANDLE_INVALID);
    set_pinned_word(&PINNED_CALL_ENVELOPE_PTR, 0);
}

/// Borrow the actual pinned argument range for a synchronous V4 hook. The
/// caller must finish before publish/discard; no normalization copy is made.
pub(crate) fn borrowed_pinned_arguments(child_pid: u32) -> Result<kernel_abi::wire::hook::borrowed::ByteSpanV4, i32> {
    use kernel_abi::wire::hook::borrowed::ByteSpanV4;
    if child_pid == 0 || pinned_word(&PINNED_CALL_CHILD_PID) != child_pid {
        return Err(STATUS_EFAULT);
    }
    let length = pinned_word(&PINNED_CALL_ARGS_LENGTH);
    let ptr = if length == 0 {
        0
    } else {
        PINNED_CALL_ARGS.address() as u32
    };
    validate_pinned_argument_destination(ptr, PINNED_CALL_ARGS_CAPACITY as u32, length)?;
    Ok(ByteSpanV4 {
        guest_va: ptr,
        byte_len: length,
    })
}

/// Materialize normalized arguments directly in the final private Hook input.
/// The original pin remains intact for child delivery after Allow + MEMORY.
/// No module sees this scratch until all facts construction has succeeded.
/// With `EMIT = false`, keep the length/destination checks without preparing
/// bytes that have no CALL_ENTER consumer.
pub(crate) fn prepare_pinned_validated_args<const EMIT: bool>(dst: u32, capacity: u32) -> Result<u32, i32> {
    let args_len = pinned_word(&PINNED_CALL_ARGS_LENGTH);
    validate_pinned_argument_destination(dst, capacity, args_len)?;
    if args_len != 0 {
        let src = PINNED_CALL_ARGS.address() as u32;
        // Preserve the source-range guard from copy_bytes in validation-only
        // mode as well; the bytes themselves remain pinned for child delivery.
        if src == 0 || src.checked_add(args_len).is_none() {
            return Err(STATUS_EINVAL);
        }
        if EMIT {
            wire::copy_bytes(dst, src, args_len)?;
            let count = pinned_word(&PINNED_CALL_NORMALIZATION_COUNT);
            if count as usize > NORMALIZATION_CAPACITY {
                return Err(STATUS_EFAULT);
            }
            for index in 0..count {
                let offset = gkostd::mm::guest::read_u32(PINNED_CALL_NORMALIZATION.address() as u32 + index * 4);
                kernel_abi::shared::suite::stable_v1::resource_budget::object_slot_range(offset, args_len)
                    .map_err(|_| STATUS_EFAULT)?;
                wire::zero_bytes(
                    dst.checked_add(offset).ok_or(STATUS_EFAULT)?,
                    kernel_abi::entry_abi::OBJECT_VALUE_SLOT_BYTES,
                )?;
            }
        }
    }
    Ok(args_len)
}

#[inline]
fn validate_pinned_argument_destination(dst: u32, capacity: u32, args_len: u32) -> Result<(), i32> {
    if args_len as usize > PINNED_CALL_ARGS_CAPACITY
        || args_len > capacity
        || (args_len != 0 && (dst == 0 || dst.checked_add(args_len).is_none()))
    {
        return Err(STATUS_EFAULT);
    }
    Ok(())
}

#[inline]
pub(crate) fn pinned_call_caller_handle() -> u32 {
    pinned_word(&PINNED_CALL_CALLER_HANDLE)
}

fn entry_abi_fail_line(err: kernel_abi::entry_abi::EntryAbiError) -> &'static str {
    use kernel_abi::entry_abi::EntryAbiError as E;
    match err {
        E::CallDataTooLarge => "PERF_TRACE_GK event=entry_abi_call_data stage=GK·trap\n",
        E::ParamLayout => "PERF_TRACE_GK event=entry_abi_param_layout stage=GK·trap\n",
        E::ReturnCapTooSmall | E::ReturnCapTooLarge => "PERF_TRACE_GK event=entry_abi_ret_cap stage=GK·trap\n",
        E::ReturnPayloadTooLarge | E::ReturnLayout => "PERF_TRACE_GK event=entry_abi_ret_layout stage=GK·trap\n",
        E::ObjectSlotShape | E::ObjectBinding => "PERF_TRACE_GK event=entry_abi_object_slot stage=GK·trap\n",
        E::MissingAbi => "PERF_TRACE_GK event=entry_abi_missing stage=GK·trap\n",
    }
}

fn read_saved_callee() -> [u32; 12] {
    if let Some(ctx) = crate::slot_context::get_current() {
        return [
            ctx.gpr[8],
            ctx.gpr[9],
            ctx.gpr[18],
            ctx.gpr[19],
            ctx.gpr[20],
            ctx.gpr[21],
            ctx.gpr[22],
            ctx.gpr[23],
            ctx.gpr[24],
            ctx.gpr[25],
            ctx.gpr[26],
            ctx.gpr[27],
        ];
    }
    gkostd::trap::snapshot().callee_saved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_rejects_noncanonical_lengths_before_read_or_publication() {
        crate::object_table::reset_for_test();
        let mut view = SoftTrapView::test_empty();
        view.a0 = u32::MAX; // Must never dereference the request on length failure.
        view.a2 = 4;
        view.a3 = ObjectCreateRequestV1::OUTPUT_LEN;
        for length in [0, 4, 7, 9, 12, u32::MAX] {
            view.a1 = length;
            assert_eq!(handle_object_create(&view, None), STATUS_EPERM);
            assert_eq!(crate::object_table::count(), 0);
            assert_eq!(crate::grant::count(), 0);
        }
    }

    #[test]
    fn g9_pin_call_request_head_roundtrip() {
        let req = CallRequestV1::new(0xA11);
        let pinned = pin_call_request_head(req);
        assert_eq!(pinned.call_import_id, 0xA11);
        let again = pin_call_request_head(CallRequestV1::new(7));
        assert_eq!(again.call_import_id, 7);
    }

    #[test]
    fn hook_argument_destination_rejects_invalid_length_and_range() {
        let maximum = PINNED_CALL_ARGS_CAPACITY as u32;
        assert_eq!(validate_pinned_argument_destination(0, 0, 0), Ok(()));
        assert_eq!(validate_pinned_argument_destination(4, maximum, maximum), Ok(()));
        for (destination, capacity, length) in [
            (4, maximum + 1, maximum + 1),
            (4, maximum - 1, maximum),
            (0, maximum, 1),
            (u32::MAX, maximum, 1),
            (u32::MAX - 3, maximum, 4),
        ] {
            assert_eq!(
                validate_pinned_argument_destination(destination, capacity, length),
                Err(STATUS_EFAULT),
            );
        }
    }
}
