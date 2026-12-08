//! `HCALL_MEMORY_*` wrappers + TxPlane kernel **per-slot** User MemoryView (T2-A/B/C/D/H / G4).
//!
//! Each active user pid gets a Host-sealed User view with **W^X** member regions.
//! The Kernel supplies an imported `DomainLoadHandle`; the VM expands the
//! deployment-validated member layout and returns its envelope regions.  GK does
//! not derive a competing single-image map from DLT0 or a legacy image anchor.
//!
//! Cross-domain bring-up uses one atomic [`HCALL_MEMORY_BATCH`] (T2-D / G3-B).
//! Single-op requests use the frozen `MemoryViewRequestV1` / `MemorySingleRequestV1`
//! wire. Cross-domain child EXIT uses the transactional retire path; CONTEXT
//! installs the active pid's view.

use gkostd::{
    cell::{PinnedStorage, SingleHartCell},
    mm::guest,
};
use kernel_abi::{
    gate::{
        HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_MEMORY_BATCH, HCALL_MEMORY_CLEAR_VIEW_PERM,
        HCALL_MEMORY_DESTROY_VIEW, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED,
        HCALL_RESOURCE_EXHAUSTED, PAGE_R, PAGE_SIZE, PAGE_U, PAGE_W,
    },
    layout::{POOL_PROCESS_SLOT_COUNT, gk_process_slot_base, gk_slot_end, is_valid_user_pid, user_pid_to_slot_index},
    slot_allocator::pid_to_slot_id,
    wire::memory::{
        HcallMemoryBatchReqV1, HcallMemoryBatchRespV3 as HcallMemoryBatchResp, MEM_SPAN_REF_LOCAL_BIT,
        MemberEnvelopeRegionV1, MemoryOpV1, MemorySingleRequestV1, MemorySingleResponseV1, MemoryViewRequestV1,
    },
};

use crate::{
    gate_error::{self, exit},
    pmp,
};

#[inline]
fn memory_retire_request(owner_slot: u32, view: u32) -> HcallMemoryBatchReqV1 {
    HcallMemoryBatchReqV1::retire_backing(owner_slot, view, 0, HcallMemoryBatchReqV1::BYTE_LEN)
}

#[inline]
fn memory_create_request(
    owner_slot: u32,
    runtime_handle: u32,
    op_count: u32,
    mode: kernel_abi::gate::MemoryBackingModeV1,
) -> HcallMemoryBatchReqV1 {
    use kernel_abi::gate::MemoryBackingModeV1;
    match mode {
        MemoryBackingModeV1::Cold => {
            HcallMemoryBatchReqV1::create_view(owner_slot, runtime_handle, op_count, HcallMemoryBatchReqV1::BYTE_LEN)
        }
        MemoryBackingModeV1::Restore => HcallMemoryBatchReqV1::create_view_over(
            owner_slot,
            runtime_handle,
            op_count,
            HcallMemoryBatchReqV1::BYTE_LEN,
            true,
        ),
        MemoryBackingModeV1::Replace => HcallMemoryBatchReqV1::replace_backing(
            owner_slot,
            runtime_handle,
            op_count,
            HcallMemoryBatchReqV1::BYTE_LEN,
        ),
    }
}

#[inline]
fn memory_single_response_valid(response: &MemorySingleResponseV1) -> bool {
    response.header.accepts(MemorySingleResponseV1::BYTE_LEN)
        && response.header.struct_size == MemorySingleResponseV1::BYTE_LEN
        && response.reserved == 0
}

/// Host-visible exit when MEMORY HCALL / view bring-up fails.
pub const MEMORY_EXIT_HCALL_FAIL: i32 = exit::MEMORY_HCALL;

const EMPTY_MEMORY_OP: MemoryOpV1 = MemoryOpV1 {
    opcode: 0,
    perm: 0,
    view_ref: 0,
    va: 0,
    page_count: 0,
    span_ref: 0,
    span_page_offset: 0,
    flags: 0,
};

static MEM_VIEW_REQ: PinnedStorage<MemoryViewRequestV1> = PinnedStorage::new(MemoryViewRequestV1::destroy(1));

static MEM_SINGLE_REQ: PinnedStorage<MemorySingleRequestV1> =
    PinnedStorage::new(MemorySingleRequestV1::new(EMPTY_MEMORY_OP));

static MEM_SINGLE_RESP: PinnedStorage<MemorySingleResponseV1> = PinnedStorage::new(MemorySingleResponseV1::new());

const BATCH_OP_CAP: usize = kernel_abi::shared::suite::stable_v1::resource_budget::ACTIVE_PROJECTIONS as usize + 1;
/// Maximum returned spans in the fixed Memory Batch response buffer.
const SLOT_SPAN_CAP: usize = 8;

#[repr(C)]
#[derive(Clone, Copy)]
struct MemBatchBringup {
    req: HcallMemoryBatchReqV1,
    ops: [MemoryOpV1; BATCH_OP_CAP],
}

static MEM_BATCH: PinnedStorage<MemBatchBringup> = PinnedStorage::new(MemBatchBringup {
    req: HcallMemoryBatchReqV1::ops_only(0, HcallMemoryBatchReqV1::BYTE_LEN),
    ops: [EMPTY_MEMORY_OP; BATCH_OP_CAP],
});

#[repr(C)]
#[derive(Clone, Copy)]
struct MemBatchRespBuf {
    resp: HcallMemoryBatchResp,
    spans: [u32; SLOT_SPAN_CAP],
    member_regions: [MemberEnvelopeRegionV1; LOADED_MEMBER_REGION_CAP],
}

const LOADED_MEMBER_REGION_CAP: usize = kernel_abi::selected_suite::resource_budget::LOADED_MEMBERS as usize;

const EMPTY_MEMBER_REGION: MemberEnvelopeRegionV1 = MemberEnvelopeRegionV1 {
    member_index: 0,
    envelope_base: 0,
    envelope_capacity: 0,
    slot_generation: 0,
};

static MEM_BATCH_RESP: PinnedStorage<MemBatchRespBuf> = PinnedStorage::new(MemBatchRespBuf {
    resp: HcallMemoryBatchResp::ok(0),
    spans: [0; SLOT_SPAN_CAP],
    member_regions: [EMPTY_MEMBER_REGION; LOADED_MEMBER_REGION_CAP],
});

/// One immutable relative envelope layout per admitted loaded member. Reentrant
/// activations share layout only; each slot retains its own live generation.
#[derive(Clone, Copy)]
struct MemberLayout {
    member_index: u32,
    relative_base: u32,
}
const EMPTY_MEMBER_LAYOUT: MemberLayout = MemberLayout {
    member_index: 0,
    relative_base: 0,
};

#[derive(Clone, Copy)]
struct DomainMemberLayouts {
    load_handle: u32,
    first: u8,
    count: u8,
}
const EMPTY_DOMAIN_LAYOUTS: DomainMemberLayouts = DomainMemberLayouts {
    load_handle: 0,
    first: 0,
    count: 0,
};

#[derive(Clone, Copy)]
struct SlotMemberLayouts {
    domain_index: u8,
    first: u8,
    count: u8,
    generation: u32,
}
const EMPTY_SLOT_LAYOUTS: SlotMemberLayouts = SlotMemberLayouts {
    domain_index: 0,
    first: 0,
    count: 0,
    generation: 0,
};

static MEMBER_RESPONSE_ROWS: SingleHartCell<[MemberEnvelopeRegionV1; LOADED_MEMBER_REGION_CAP]> =
    SingleHartCell::new([EMPTY_MEMBER_REGION; LOADED_MEMBER_REGION_CAP]);

struct MemoryState {
    /// Cached User view id per slot (`pid - POOL_USER_PID_MIN`); zero is absent.
    user_views: [u32; POOL_PROCESS_SLOT_COUNT as usize],
    member_layouts: [MemberLayout; LOADED_MEMBER_REGION_CAP],
    member_layout_count: usize,
    domain_layouts: [DomainMemberLayouts; LOADED_MEMBER_REGION_CAP],
    domain_layout_count: usize,
    slot_layouts: [SlotMemberLayouts; POOL_PROCESS_SLOT_COUNT as usize],
    /// Only `Published` is authority to resume USER.
    view_lifecycle: [u8; POOL_PROCESS_SLOT_COUNT as usize],
    last_destroyed_view: u32,
    last_destroyed_pid: u32,
}

impl MemoryState {
    const EMPTY: Self = MemoryState {
        user_views: [0; POOL_PROCESS_SLOT_COUNT as usize],
        member_layouts: [EMPTY_MEMBER_LAYOUT; LOADED_MEMBER_REGION_CAP],
        member_layout_count: 0,
        domain_layouts: [EMPTY_DOMAIN_LAYOUTS; LOADED_MEMBER_REGION_CAP],
        domain_layout_count: 0,
        slot_layouts: [EMPTY_SLOT_LAYOUTS; POOL_PROCESS_SLOT_COUNT as usize],
        view_lifecycle: [ViewLifecycle::Absent as u8; POOL_PROCESS_SLOT_COUNT as usize],
        last_destroyed_view: 0,
        last_destroyed_pid: 0,
    };
}

static MEMORY_STATE: SingleHartCell<MemoryState> = SingleHartCell::new(MemoryState::EMPTY);

#[inline(never)]
fn write_batch_request(request: HcallMemoryBatchReqV1) {
    guest::write_words(
        (MEM_BATCH.address() + core::mem::offset_of!(MemBatchBringup, req)) as u32,
        &memory_request_words(request),
    )
    .expect("MEMORY_BATCH request storage");
}

fn memory_request_words(req: HcallMemoryBatchReqV1) -> [u32; 8] {
    const _: () = assert!(HcallMemoryBatchReqV1::BYTE_LEN == 8 * 4);
    [
        u32::from(req.header.abi_major) | (u32::from(req.header.abi_minor) << 16),
        req.header.struct_size,
        req.flags,
        req.owner_slot,
        req.destroy_view_id,
        req.op_count,
        req.ops_offset,
        req.domain_load_handle,
    ]
}

#[inline(never)]
fn write_batch_op(index: usize, operation: MemoryOpV1) {
    assert!(index < BATCH_OP_CAP);
    guest::write_words(
        (MEM_BATCH.address() + core::mem::offset_of!(MemBatchBringup, ops) + index * size_of::<MemoryOpV1>()) as u32,
        &memory_op_words(operation),
    )
    .expect("MEMORY_BATCH operation storage");
}

// Explicit wire encoding, not a native struct cast. The pinned operation array
// is word aligned; avoid encoding to bytes only to reconstruct the same words.
fn memory_op_words(op: MemoryOpV1) -> [u32; 7] {
    const _: () = assert!(MemoryOpV1::BYTE_LEN == 7 * 4);
    const _: () = assert!(core::mem::offset_of!(MemBatchBringup, ops) % 4 == 0);
    [
        u32::from(op.opcode) | (u32::from(op.perm) << 16),
        op.view_ref,
        op.va,
        op.page_count,
        op.span_ref,
        op.span_page_offset,
        op.flags,
    ]
}

#[inline]
fn clear_batch_response_spans() {
    let base = MEM_BATCH_RESP.address() + core::mem::offset_of!(MemBatchRespBuf, spans);
    for index in 0..SLOT_SPAN_CAP {
        guest::write_u32((base + index * size_of::<u32>()) as u32, 0);
    }
}

fn read_batch_response() -> Option<HcallMemoryBatchResp> {
    let mut bytes = [0u8; HcallMemoryBatchResp::BYTE_LEN as usize];
    guest::copy_in(MEM_BATCH_RESP.address() as u32, &mut bytes).ok()?;
    HcallMemoryBatchResp::from_le_bytes(&bytes)
}

#[inline]
fn read_batch_response_span(index: usize) -> u32 {
    assert!(index < SLOT_SPAN_CAP);
    guest::read_u32(
        (MEM_BATCH_RESP.address() + core::mem::offset_of!(MemBatchRespBuf, spans) + index * size_of::<u32>()) as u32,
    )
}

#[inline]
fn invoke_memory_batch(input_len: u32, output_capacity: u32) -> (u32, u32) {
    gkostd::hcall::invoke_storage(
        gkostd::hcall::Operation::from_abi(HCALL_MEMORY_BATCH).expect("frozen MEMORY_BATCH HCALL"),
        &MEM_BATCH,
        input_len,
        &MEM_BATCH_RESP,
        output_capacity,
    )
}

/// Per-slot User MemoryView lifecycle. The VM creates/destroys mappings; GK
/// keeps only this private cache for CONTEXT handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ViewLifecycle {
    Absent = 0,
    Creating = 1,
    Published = 2,
    Retiring = 3,
}

#[inline]
fn view_lifecycle(pid: u32) -> ViewLifecycle {
    if !is_valid_user_pid(pid) {
        return ViewLifecycle::Absent;
    }
    let idx = user_pid_to_slot_index(pid) as usize;
    match MEMORY_STATE.with(|state| state.view_lifecycle[idx]) {
        x if x == ViewLifecycle::Creating as u8 => ViewLifecycle::Creating,
        x if x == ViewLifecycle::Published as u8 => ViewLifecycle::Published,
        x if x == ViewLifecycle::Retiring as u8 => ViewLifecycle::Retiring,
        _ => ViewLifecycle::Absent,
    }
}

#[inline]
fn set_view_lifecycle(pid: u32, lifecycle: ViewLifecycle) {
    if !is_valid_user_pid(pid) {
        return;
    }
    let idx = user_pid_to_slot_index(pid) as usize;
    MEMORY_STATE.with_mut(|state| state.view_lifecycle[idx] = lifecycle as u8);
}

#[inline]
fn read_slot_view(pid: u32) -> u32 {
    if !is_valid_user_pid(pid) {
        return 0;
    }
    let idx = user_pid_to_slot_index(pid) as usize;
    MEMORY_STATE.with(|state| state.user_views[idx])
}

#[inline]
fn write_slot_view(pid: u32, view_id: u32) {
    if !is_valid_user_pid(pid) {
        return;
    }
    let idx = user_pid_to_slot_index(pid) as usize;
    MEMORY_STATE.with_mut(|state| state.user_views[idx] = view_id);
}

#[inline]
fn clear_slot_span_cache(pid: u32) {
    if !is_valid_user_pid(pid) {
        return;
    }
    let idx = user_pid_to_slot_index(pid) as usize;
    MEMORY_STATE.with_mut(|state| {
        state.slot_layouts[idx] = EMPTY_SLOT_LAYOUTS;
    });
}

/// Resolve the VM-owned, generation-bound heap prefix for one loaded member.
/// The row exists only after the matching Memory transaction has published.
pub fn member_envelope_region(pid: u32, member_index: u32) -> Option<MemberEnvelopeRegionV1> {
    if !is_valid_user_pid(pid) || view_lifecycle(pid) != ViewLifecycle::Published {
        return None;
    }
    let slot = user_pid_to_slot_index(pid) as usize;
    MEMORY_STATE.with(|state| {
        let binding = state.slot_layouts[slot];
        if binding.generation == 0 {
            return None;
        }
        let first = binding.first as usize;
        let end = first + binding.count as usize;
        state.member_layouts[first..end].iter().find_map(|row| {
            (row.member_index == member_index).then(|| {
                MemberEnvelopeRegionV1::new(
                    member_index,
                    gk_process_slot_base(pid) + row.relative_base,
                    binding.generation,
                )
            })
        })
    })
}

/// Validate a complete trusted response before publishing any slot binding.
/// The cache is transaction-local and is bounded by loaded members, not the
/// product of the member and activation-slot ceilings.
fn install_member_layouts(
    state: &mut MemoryState,
    pid: u32,
    load_handle: u32,
    rows: &[MemberEnvelopeRegionV1],
) -> Result<(), MemoryViewError> {
    if !is_valid_user_pid(pid) || load_handle == 0 || rows.is_empty() {
        return Err(MemoryViewError::MemberRegionSetInvalid);
    }
    let generation = rows[0].slot_generation;
    if !MemberEnvelopeRegionV1::validate_set(rows, rows.len() as u32, generation) {
        return Err(MemoryViewError::MemberRegionSetInvalid);
    }
    let base = gk_process_slot_base(pid);
    let end = gk_slot_end(pid);
    if rows.iter().any(|row| {
        row.envelope_base < base
            || row
                .envelope_base
                .checked_add(row.envelope_capacity)
                .is_none_or(|v| v > end)
    }) {
        return Err(MemoryViewError::MemberRegionOutOfSlot);
    }
    let existing = state.domain_layouts[..state.domain_layout_count]
        .iter()
        .position(|domain| domain.load_handle == load_handle);
    let domain_index = existing.unwrap_or(state.domain_layout_count);
    let domain = if let Some(index) = existing {
        let domain = state.domain_layouts[index];
        let first = domain.first as usize;
        if domain.count as usize != rows.len()
            || rows
                .iter()
                .zip(&state.member_layouts[first..first + domain.count as usize])
                .any(|(row, old)| row.member_index != old.member_index || row.envelope_base - base != old.relative_base)
        {
            return Err(MemoryViewError::MemberRegionSetInvalid);
        }
        domain
    } else {
        let first = state.member_layout_count;
        let next = first
            .checked_add(rows.len())
            .ok_or(MemoryViewError::MemberRegionCountInvalid)?;
        if next > LOADED_MEMBER_REGION_CAP || state.domain_layout_count >= LOADED_MEMBER_REGION_CAP {
            return Err(MemoryViewError::MemberRegionCountInvalid);
        }
        for (source, destination) in rows.iter().zip(&mut state.member_layouts[first..next]) {
            *destination = MemberLayout {
                member_index: source.member_index,
                relative_base: source.envelope_base - base,
            };
        }
        let domain = DomainMemberLayouts {
            load_handle,
            first: first as u8,
            count: rows.len() as u8,
        };
        state.domain_layouts[state.domain_layout_count] = domain;
        state.domain_layout_count += 1;
        state.member_layout_count = next;
        domain
    };
    state.slot_layouts[user_pid_to_slot_index(pid) as usize] = SlotMemberLayouts {
        domain_index: domain_index as u8,
        first: domain.first,
        count: domain.count,
        generation,
    };
    Ok(())
}

/// Reject malformed, mixed legacy and stale-view responses before consuming
/// any immutable layout-cache budget or publishing a slot generation.
fn validate_member_publication_header(
    response: HcallMemoryBatchResp,
    output_len: u32,
    retired_view: u32,
) -> Result<(), MemoryViewError> {
    if !response.validate(output_len) || output_len as usize > size_of::<MemBatchRespBuf>() {
        return Err(MemoryViewError::ResponseInvalid);
    }
    if response.created_view_id == 0 {
        return Err(MemoryViewError::EmptyViewId);
    }
    if response.created_span_count != 0 {
        return Err(MemoryViewError::SpanListInvalid);
    }
    if response.created_view_id == retired_view {
        return Err(MemoryViewError::BatchFailed);
    }
    Ok(())
}

fn publish_member_regions_from_response(
    pid: u32,
    domain_load_handle: u32,
    response: HcallMemoryBatchResp,
    output_len: u32,
) -> Result<(), MemoryViewError> {
    if !response.validate(output_len)
        || (response.created_span_count != 0
            && response.created_spans_offset != core::mem::offset_of!(MemBatchRespBuf, spans) as u32)
    {
        return Err(MemoryViewError::ResponseInvalid);
    }
    if response.member_region_count as usize > LOADED_MEMBER_REGION_CAP {
        return Err(MemoryViewError::MemberRegionCountInvalid);
    }
    if response.member_region_count == 0 {
        return Err(MemoryViewError::MemberRegionMissing);
    }
    let count = response.member_region_count as usize;
    MEMBER_RESPONSE_ROWS.with_mut(|scratch| {
        let rows = &mut scratch[..count];
        let response_base = MEM_BATCH_RESP.address() as u32;
        for (index, row) in rows.iter_mut().enumerate() {
            let offset = response
                .member_regions_offset
                .checked_add((index * MemberEnvelopeRegionV1::BYTE_LEN) as u32)
                .ok_or(MemoryViewError::ResponseInvalid)?;
            let mut bytes = [0u8; MemberEnvelopeRegionV1::BYTE_LEN];
            guest::copy_in(
                response_base
                    .checked_add(offset)
                    .ok_or(MemoryViewError::ResponseInvalid)?,
                &mut bytes,
            )
            .map_err(|_| MemoryViewError::ResponseInvalid)?;
            *row = MemberEnvelopeRegionV1::from_le_bytes(&bytes).ok_or(MemoryViewError::ResponseInvalid)?;
        }
        MEMORY_STATE.with_mut(|state| install_member_layouts(state, pid, domain_load_handle, rows))
    })
}

/// View id for `pid` (`0` if none / not brought up).
#[inline]
pub fn view_id_for_pid(pid: u32) -> u32 {
    read_slot_view(pid)
}

/// View id for the current CurrentSlot user pid (`0` if none / not brought up).
#[inline]
pub fn active_user_view_id() -> u32 {
    let pid = pmp::current_active_pid();
    read_slot_view(pid)
}

/// Recoverable User MemoryView bring-up failure (T3-R2 / candidate abort).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryViewError {
    InvalidPid = 1,
    LayoutInvalid = 3,
    BatchFailed = 4,
    EmptyViewId = 5,
    HcallInvalidArgument = 6,
    HcallInvalidHandle = 7,
    HcallOutOfBounds = 8,
    HcallPermissionDenied = 9,
    HcallResourceExhausted = 10,
    HcallNotFound = 11,
    HcallConflict = 12,
    ResponseInvalid = 13,
    MemberRegionCountInvalid = 14,
    MemberRegionSetInvalid = 15,
    MemberRegionOutOfSlot = 16,
    SpanListInvalid = 17,
    MemberRegionMissing = 18,
}

#[inline]
fn memory_hcall_error(status: u32) -> MemoryViewError {
    match status {
        HCALL_INVALID_ARGUMENT => MemoryViewError::HcallInvalidArgument,
        HCALL_INVALID_HANDLE => MemoryViewError::HcallInvalidHandle,
        HCALL_OUT_OF_BOUNDS => MemoryViewError::HcallOutOfBounds,
        HCALL_PERMISSION_DENIED => MemoryViewError::HcallPermissionDenied,
        HCALL_RESOURCE_EXHAUSTED => MemoryViewError::HcallResourceExhausted,
        HCALL_NOT_FOUND => MemoryViewError::HcallNotFound,
        HCALL_CONFLICT => MemoryViewError::HcallConflict,
        _ => MemoryViewError::BatchFailed,
    }
}

/// Create a User view from the Host-sealed mapping plan named by a TXMI
/// `DomainLoadHandle`.
///
/// The imported member coordinates are the transaction authority proving this
/// is a member group, so GK must not first require a legacy DLT/PCB row or send
/// a competing canonical single-image map.  The VM rejects the empty guest op
/// list unless Host resolves the handle to a sealed plan.
pub fn try_ensure_slot_user_view_for_sealed_domain_load(
    pid: u32,
    domain_load_handle: u32,
) -> Result<u32, MemoryViewError> {
    try_ensure_slot_user_view_for_mapping(pid, domain_load_handle)
}

fn try_ensure_slot_user_view_for_mapping(pid: u32, domain_load_handle: u32) -> Result<u32, MemoryViewError> {
    if !is_valid_user_pid(pid) {
        return Err(MemoryViewError::InvalidPid);
    }
    if domain_load_handle == 0 {
        return Err(MemoryViewError::LayoutInvalid);
    }
    let existing = read_slot_view(pid);
    if existing != 0 {
        let matches_load = MEMORY_STATE.with(|state| {
            let binding = state.slot_layouts[user_pid_to_slot_index(pid) as usize];
            binding.generation != 0
                && (binding.domain_index as usize) < state.domain_layout_count
                && state.domain_layouts[binding.domain_index as usize].load_handle == domain_load_handle
        });
        return if view_lifecycle(pid) == ViewLifecycle::Published && matches_load {
            Ok(existing)
        } else {
            Err(MemoryViewError::BatchFailed)
        };
    }
    if view_lifecycle(pid) != ViewLifecycle::Absent {
        return Err(MemoryViewError::BatchFailed);
    }
    set_view_lifecycle(pid, ViewLifecycle::Creating);
    let id = match try_create_and_bind_slot_user_view_batch(pid, domain_load_handle) {
        Ok(id) => id,
        Err(e) => {
            clear_slot_span_cache(pid);
            set_view_lifecycle(pid, ViewLifecycle::Absent);
            return Err(e);
        }
    };
    set_view_lifecycle(pid, ViewLifecycle::Published);
    write_slot_view(pid, id);
    crate::kernel_state::on_memory_view_changed();
    crate::security_evidence::memory_view_published();
    Ok(id)
}

/// Retire the cached User view and freeze its dirty backing. The interpreter
/// revokes every U/GlobalMap alias before retaining the inaccessible pages;
/// normal return no longer performs the transitional all-span ZERO.
pub fn release_slot_user_view(pid: u32) {
    if !is_valid_user_pid(pid) {
        return;
    }
    let view = read_slot_view(pid);
    if view == 0 {
        // A failed create must have discarded its cache before returning.  Do
        // not let an interrupted lifecycle be silently reused by a later tx.
        if view_lifecycle(pid) != ViewLifecycle::Absent {
            halt_memory_fail("minikernel: MEMORY lifecycle without view\n");
        }
        return;
    }
    if view_lifecycle(pid) != ViewLifecycle::Published {
        halt_memory_fail("minikernel: MEMORY retire unpublished view\n");
    }
    set_view_lifecycle(pid, ViewLifecycle::Retiring);
    // Candidate aborts can arrive after Grant publication but before the
    // normal child-return cleanup. Retire the GK projection metadata first so
    // no dead ViewID remains in later ObjectID conflict scans.
    if crate::grant::drop_projections_for_slot(pid, view).is_err() {
        halt_memory_fail("minikernel: MEMORY projection retire failed\n");
    }
    let Some(owner_slot) = pid_to_slot_id(pid) else {
        halt_memory_fail("minikernel: MEMORY retire invalid pid\n");
    };
    let req = memory_retire_request(owner_slot, view);
    write_batch_request(req);
    let (st, out_len) = invoke_memory_batch(HcallMemoryBatchReqV1::BYTE_LEN, HcallMemoryBatchResp::BYTE_LEN);
    if st != HCALL_OK || out_len < HcallMemoryBatchResp::BYTE_LEN {
        halt_memory_fail("minikernel: MEMORY retire backing failed\n");
    }
    MEMORY_STATE.with_mut(|state| {
        state.last_destroyed_view = view;
        state.last_destroyed_pid = pid;
    });
    write_slot_view(pid, 0);
    clear_slot_span_cache(pid);
    set_view_lifecycle(pid, ViewLifecycle::Absent);
    crate::kernel_state::on_memory_view_changed();
}

/// Atomic CrossDomain view bring-up via [`HCALL_MEMORY_BATCH`] (T2-D / G3-B).
///
/// The operation list is deliberately empty: `DomainLoadHandle` selects the
/// complete deployment-validated member layout at the Host/VM boundary.
/// Recoverable BATCH / layout failures return [`MemoryViewError`] (T3-R2).
fn try_create_and_bind_slot_user_view_batch(pid: u32, domain_load_handle: u32) -> Result<u32, MemoryViewError> {
    // This opaque identity was selected
    // by the imported transaction authority. It is not recomputed from any
    // legacy image anchor or a Kernel-local DLT0 row.
    let owner_slot = pid_to_slot_id(pid).ok_or(MemoryViewError::LayoutInvalid)?;
    let req = memory_create_request(
        owner_slot,
        domain_load_handle,
        0,
        crate::slot_alloc::backing_intent_for_activation(pid),
    );
    let in_len = HcallMemoryBatchReqV1::BYTE_LEN;
    // Shared Memory V4 owns both the current request carrier and trusted
    // member-envelope response. This sealed-domain form intentionally has no
    // guest-supplied operations.
    if !req.validate(in_len) {
        return Err(MemoryViewError::LayoutInvalid);
    }
    write_batch_request(req);
    clear_batch_response_spans();
    let (st, out_len) = invoke_memory_batch(in_len, size_of::<MemBatchRespBuf>() as u32);
    if st != HCALL_OK {
        return Err(memory_hcall_error(st));
    }
    if out_len < HcallMemoryBatchResp::BYTE_LEN {
        return Err(MemoryViewError::BatchFailed);
    }
    let resp = read_batch_response().ok_or(MemoryViewError::ResponseInvalid)?;
    let retired = MEMORY_STATE.with(|state| state.last_destroyed_view);
    if let Err(error) = validate_member_publication_header(resp, out_len, retired) {
        if resp.created_view_id != 0 {
            let _ = hcall_destroy_view(resp.created_view_id);
        }
        return Err(error);
    }
    if let Err(error) = publish_member_regions_from_response(pid, domain_load_handle, resp, out_len) {
        let _ = hcall_destroy_view(resp.created_view_id);
        return Err(error);
    }

    Ok(resp.created_view_id)
}

/// BIND_GLOBAL of imported object spans. No USER projection is created (T4 §4.2).
///
/// Returns one opaque PageSpanHandle per imported object, in plan order. Writable
/// imports return the new clone handle; readonly imports retain their source handle.
/// These are ledger identities, not virtual addresses.
pub fn materialize_object_plan(plan: &kernel_abi::gate::ObjectTablePlan, spans: &mut [u32]) {
    if plan.count == 0 {
        return;
    }
    if plan.count as usize > spans.len() {
        halt_memory_fail("minikernel: object materialize count overflow\n");
    }
    // SLOT_SPAN_CAP bounds one response, not the transaction's object set.
    // Finish every batch before publishing the ObjectTable or any USER view;
    // a later failure stops the transaction and Host cleanup drops all spans.
    for first in (0..plan.count as usize).step_by(SLOT_SPAN_CAP) {
        let end = (first + SLOT_SPAN_CAP).min(plan.count as usize);
        materialize_object_batch(plan, spans, first, end);
    }
}

fn materialize_object_batch(plan: &kernel_abi::gate::ObjectTablePlan, spans: &mut [u32], first: usize, end: usize) {
    let mut n = 0usize;
    let mut local_span_ordinal = 0u32;
    let mut push = |op: MemoryOpV1| {
        if n >= BATCH_OP_CAP {
            halt_memory_fail("minikernel: object MEMORY_BATCH overflow\n");
        }
        write_batch_op(n, op);
        n += 1;
    };

    for i in first..end {
        let obj = plan.objects[i];
        let pages = obj.page_count();
        if pages == 0 || obj.arena.base % PAGE_SIZE != 0 {
            halt_memory_fail("minikernel: object arena unaligned\n");
        }
        let span_ref = if obj.writable {
            let local = MEM_SPAN_REF_LOCAL_BIT | local_span_ordinal;
            push(MemoryOpV1::clone_span(obj.source_span, 0, pages));
            // Filled from the response after the batch commits.
            spans[i as usize] = MEM_SPAN_REF_LOCAL_BIT | local_span_ordinal;
            local_span_ordinal = local_span_ordinal.saturating_add(1);
            local
        } else {
            spans[i as usize] = obj.source_span;
            obj.source_span
        };
        // The GlobalMap permission is the upper bound for every later USER
        // projection.  Binding with the constructor default (`perm = 0`)
        // makes the subsequent Grant projection fail closed even for READ.
        // Retained input spans stay readonly; writable imports use the private
        // clone produced above and may therefore carry the write ceiling.
        let global_perm = if obj.writable {
            (PAGE_R | PAGE_W) as u16
        } else {
            PAGE_R as u16
        };
        push(MemoryOpV1 {
            perm: global_perm,
            ..MemoryOpV1::bind_global_span(0, obj.arena.base, pages, span_ref, 0)
        });
    }

    let req = HcallMemoryBatchReqV1::ops_only(n as u32, HcallMemoryBatchReqV1::BYTE_LEN);
    write_batch_request(req);
    clear_batch_response_spans();
    let in_len = HcallMemoryBatchReqV1::BYTE_LEN.saturating_add((n as u32).saturating_mul(MemoryOpV1::BYTE_LEN));
    let (st, out_len) = invoke_memory_batch(in_len, size_of::<MemBatchRespBuf>() as u32);
    if st != HCALL_OK || out_len < HcallMemoryBatchResp::BYTE_LEN {
        halt_memory_fail("minikernel: object materialize BATCH failed\n");
    }
    let Some(resp) = read_batch_response() else {
        halt_memory_fail("minikernel: object materialize response invalid\n");
    };
    if resp.created_span_count != local_span_ordinal || local_span_ordinal as usize > SLOT_SPAN_CAP {
        halt_memory_fail("minikernel: object materialize span publish\n");
    }
    for object_index in first..end {
        let local = spans[object_index];
        if local & MEM_SPAN_REF_LOCAL_BIT == 0 {
            continue;
        }
        let ordinal = (local & !MEM_SPAN_REF_LOCAL_BIT) as usize;
        let handle = read_batch_response_span(ordinal);
        if handle == 0 {
            halt_memory_fail("minikernel: object materialize empty span\n");
        }
        spans[object_index] = handle;
    }
}

/// Materialize a prepared CREATE and its optional USER projection atomically.
/// The arena allocator and Grant admission already established this geometry
/// and permission. No USER or policy callback runs before logical publication.
pub fn materialize_created_object(arena: kernel_abi::layout::ArenaRangeV1, projection: Option<(u32, u32)>) -> u32 {
    let pages = arena.len / PAGE_SIZE;
    debug_assert!(pages != 0 && arena.base % PAGE_SIZE == 0);
    write_batch_op(0, MemoryOpV1::alloc_zero(pages));
    write_batch_op(
        1,
        MemoryOpV1 {
            // Created objects are backed by a private zero span.  Keep the
            // kernel binding RW so a later writable Grant can be projected.
            perm: (PAGE_R | PAGE_W) as u16,
            ..MemoryOpV1::bind_global_span(0, arena.base, pages, MEM_SPAN_REF_LOCAL_BIT, 0)
        },
    );
    let n = if let Some((view, rights)) = projection {
        let perm = PAGE_R
            | PAGE_U
            | if rights & kernel_abi::gate::GRANT_WRITE != 0 {
                PAGE_W
            } else {
                0
            };
        write_batch_op(2, MemoryOpV1::set_view_perm(view, arena.base, pages, perm as u16));
        3
    } else {
        2
    };
    let req = HcallMemoryBatchReqV1::ops_only(n as u32, HcallMemoryBatchReqV1::BYTE_LEN);
    write_batch_request(req);
    clear_batch_response_spans();
    let in_len = HcallMemoryBatchReqV1::BYTE_LEN.saturating_add((n as u32).saturating_mul(MemoryOpV1::BYTE_LEN));
    let (st, out_len) = invoke_memory_batch(in_len, size_of::<MemBatchRespBuf>() as u32);
    if st != HCALL_OK || out_len < HcallMemoryBatchResp::BYTE_LEN {
        halt_memory_fail("minikernel: created object BATCH failed\n");
    }
    let Some(resp) = read_batch_response() else {
        halt_memory_fail("minikernel: created object response invalid\n");
    };
    let handle = read_batch_response_span(0);
    if resp.created_span_count != 1 || handle == 0 {
        halt_memory_fail("minikernel: created object span publish\n");
    }
    handle
}

#[inline(never)]
fn hcall_clear_view_perm(view_id: u32, va: u32, page_count: u32) -> (u32, u32) {
    let op = MemoryOpV1::clear_view_perm(view_id, va, page_count);
    let (status, response) = ecall_memory_single(HCALL_MEMORY_CLEAR_VIEW_PERM, op);
    (status, response.detail)
}

#[inline(never)]
fn hcall_destroy_view(view_id: u32) -> u32 {
    guest::copy_out(
        MEM_VIEW_REQ.address() as u32,
        &MemoryViewRequestV1::destroy(view_id).to_le_bytes(),
    )
    .expect("MEMORY destroy-view request storage");
    guest::copy_out(
        MEM_SINGLE_RESP.address() as u32,
        &MemorySingleResponseV1::new().to_le_bytes(),
    )
    .expect("MEMORY response storage");
    let (status, out_len) = gkostd::hcall::invoke_storage(
        gkostd::hcall::Operation::from_abi(HCALL_MEMORY_DESTROY_VIEW).expect("frozen MEMORY_DESTROY_VIEW HCALL"),
        &MEM_VIEW_REQ,
        MemoryViewRequestV1::BYTE_LEN,
        &MEM_SINGLE_RESP,
        MemorySingleResponseV1::BYTE_LEN,
    );
    let response = read_single_response();
    if status == HCALL_OK
        && (out_len != MemorySingleResponseV1::BYTE_LEN
            || response.is_none_or(|response| !memory_single_response_valid(&response)))
    {
        return HCALL_INVALID_ARGUMENT;
    }
    status
}

/// Execute one frozen 36-byte memory operation and decode its 24-byte response.
#[inline(never)]
fn ecall_memory_single(call_id: u32, op: MemoryOpV1) -> (u32, MemorySingleResponseV1) {
    guest::copy_out(
        MEM_SINGLE_REQ.address() as u32,
        &MemorySingleRequestV1::new(op).to_le_bytes(),
    )
    .expect("MEMORY single request storage");
    guest::copy_out(
        MEM_SINGLE_RESP.address() as u32,
        &MemorySingleResponseV1::new().to_le_bytes(),
    )
    .expect("MEMORY single response storage");
    let (status, out_len) = gkostd::hcall::invoke_storage(
        gkostd::hcall::Operation::from_abi(call_id).expect("admitted MEMORY HCALL"),
        &MEM_SINGLE_REQ,
        MemorySingleRequestV1::BYTE_LEN,
        &MEM_SINGLE_RESP,
        MemorySingleResponseV1::BYTE_LEN,
    );
    let Some(response) = read_single_response() else {
        return (HCALL_INVALID_ARGUMENT, MemorySingleResponseV1::new());
    };
    if status == HCALL_OK && (out_len != MemorySingleResponseV1::BYTE_LEN || !memory_single_response_valid(&response)) {
        return (HCALL_INVALID_ARGUMENT, MemorySingleResponseV1::new());
    }
    (status, response)
}

fn read_single_response() -> Option<MemorySingleResponseV1> {
    let mut bytes = [0u8; MemorySingleResponseV1::BYTE_LEN as usize];
    guest::copy_in(MEM_SINGLE_RESP.address() as u32, &mut bytes).ok()?;
    MemorySingleResponseV1::from_le_bytes(&bytes)
}

/// One object projection revoked as part of an atomic many-R → one-RW handoff.
#[derive(Clone, Copy)]
pub struct ObjectProjectionClear {
    pub view_id: u32,
    pub va: u32,
    pub pages: u32,
}

/// Revoke every conflicting projection and publish the target in one MEMORY
/// BATCH. The object GlobalMap binding already exists; only U permissions change.
pub fn transfer_object_user_pages(
    clears: &[ObjectProjectionClear],
    view_id: u32,
    va: u32,
    pages: u32,
    writable: bool,
) -> Result<(), MemoryViewError> {
    if pages == 0 || view_id == 0 || va % PAGE_SIZE != 0 {
        return Err(MemoryViewError::LayoutInvalid);
    }
    if clears.len().saturating_add(1) > BATCH_OP_CAP {
        return Err(MemoryViewError::BatchFailed);
    }
    let mut n = 0usize;
    for clear in clears {
        if clear.pages == 0 || clear.view_id == 0 || clear.va % PAGE_SIZE != 0 {
            return Err(MemoryViewError::LayoutInvalid);
        }
        write_batch_op(n, MemoryOpV1::clear_view_perm(clear.view_id, clear.va, clear.pages));
        n += 1;
    }
    let perm = if writable {
        (PAGE_R | PAGE_W | PAGE_U) as u16
    } else {
        (PAGE_R | PAGE_U) as u16
    };
    write_batch_op(n, MemoryOpV1::set_view_perm(view_id, va, pages, perm));
    n += 1;
    run_ops_only_batch(n)
}

/// CLEAR_VIEW_PERM keeps cleanup tokens Host-internal; detail is zero.
/// Dirty authority is returned only by the explicit capture operation.
pub fn clear_object_user_pages(view_id: u32, va: u32, pages: u32) -> Result<u32, MemoryViewError> {
    if pages == 0 || view_id == 0 {
        return Ok(0);
    }
    if va % PAGE_SIZE != 0 {
        return Err(MemoryViewError::LayoutInvalid);
    }
    let (st, dirty) = hcall_clear_view_perm(view_id, va, pages);
    if st != HCALL_OK {
        return Err(MemoryViewError::BatchFailed);
    }
    Ok(dirty)
}

/// Stage a source-bound evidence capture into the shared actual-prefix batch.
pub(crate) fn stage_object_dirty_capture(
    index: usize,
    view: u32,
    va: u32,
    pages: u32,
    object: u32,
    grant: u32,
    frame: u32,
) {
    write_batch_op(
        index,
        MemoryOpV1::capture_object_dirty(view, va, pages, object, grant, frame),
    );
}

pub(crate) fn capture_object_user_pages(count: usize) -> Result<(), MemoryViewError> {
    if count == 0 {
        return Ok(());
    }
    run_dirty_capture_batch(count, count)
}

/// Trusted prepared object ranges: the Grant transition has already admitted
/// capacity and rights. Publish its captures and final permissions atomically.
pub(crate) fn stage_object_permission(index: usize, view: u32, va: u32, pages: u32, rights: u32) {
    let op = if rights == 0 {
        MemoryOpV1::clear_view_perm(view, va, pages)
    } else {
        let perm = PAGE_R
            | PAGE_U
            | if rights & kernel_abi::gate::GRANT_WRITE != 0 {
                PAGE_W
            } else {
                0
            };
        MemoryOpV1::set_view_perm(view, va, pages, perm as u16)
    };
    write_batch_op(index, op);
}

pub(crate) fn commit_object_permissions(ops: usize, captures: usize) -> Result<(), MemoryViewError> {
    if captures == 0 {
        run_ops_only_batch(ops)
    } else {
        run_dirty_capture_batch(ops, captures)
    }
}

/// Capture the outgoing writer before removing its last projection. Both ops
/// publish together, so a failed clear/response cannot consume dirty evidence.
pub(crate) fn capture_and_clear_object_user_pages(
    view: u32,
    va: u32,
    pages: u32,
    object: u32,
    grant: u32,
    frame: u32,
) -> Result<u32, MemoryViewError> {
    stage_object_dirty_capture(0, view, va, pages, object, grant, frame);
    write_batch_op(1, MemoryOpV1::clear_view_perm(view, va, pages));
    run_dirty_capture_batch(2, 1)?;
    Ok(captured_object_dirty_handle(0))
}

fn run_dirty_capture_batch(ops: usize, count: usize) -> Result<(), MemoryViewError> {
    if ops > BATCH_OP_CAP || count > ops {
        return Err(MemoryViewError::BatchFailed);
    }
    write_batch_request(HcallMemoryBatchReqV1::ops_only(
        ops as u32,
        HcallMemoryBatchReqV1::BYTE_LEN,
    ));
    let input_len = HcallMemoryBatchReqV1::BYTE_LEN + ops as u32 * MemoryOpV1::BYTE_LEN;
    let expected_len = HcallMemoryBatchResp::BYTE_LEN + count as u32 * 4;
    let (status, len) = invoke_memory_batch(input_len, expected_len);
    if status != HCALL_OK {
        return Err(MemoryViewError::BatchFailed);
    }
    let response = read_batch_response().ok_or(MemoryViewError::ResponseInvalid)?;
    if len != expected_len
        || !response.validate(len)
        || response.created_view_id != 0
        || response.created_span_count != 0
        || response.member_region_count != 0
        || response.dirty_handle_count != count as u32
        || response.dirty_handles_offset != HcallMemoryBatchResp::BYTE_LEN
        || response.detail != 0
        || response.failed_op_index != 0
    {
        return Err(MemoryViewError::ResponseInvalid);
    }
    Ok(())
}

/// Only read after capture_object_user_pages validated the entire response.
pub(crate) fn captured_object_dirty_handle(index: usize) -> u32 {
    assert!(index < BATCH_OP_CAP - 1);
    guest::read_u32(MEM_BATCH_RESP.address() as u32 + HcallMemoryBatchResp::BYTE_LEN + index as u32 * 4)
}

fn run_ops_only_batch(n: usize) -> Result<(), MemoryViewError> {
    if n == 0 {
        return Ok(());
    }
    let req = HcallMemoryBatchReqV1::ops_only(n as u32, HcallMemoryBatchReqV1::BYTE_LEN);
    write_batch_request(req);
    let in_len = HcallMemoryBatchReqV1::BYTE_LEN.saturating_add((n as u32).saturating_mul(MemoryOpV1::BYTE_LEN));
    let (st, _) = invoke_memory_batch(in_len, HcallMemoryBatchResp::BYTE_LEN);
    if st != HCALL_OK {
        return Err(MemoryViewError::BatchFailed);
    }
    Ok(())
}

#[inline]
fn halt_memory_fail(msg: &'static str) -> ! {
    gate_error::terminate_internal(MEMORY_EXIT_HCALL_FAIL, msg)
}

#[cfg(test)]
mod member_layout_tests {
    use super::*;

    #[test]
    fn batch_operation_words_match_canonical_wire_including_capture_source() {
        for req in [
            HcallMemoryBatchReqV1::ops_only(2, HcallMemoryBatchReqV1::BYTE_LEN),
            HcallMemoryBatchReqV1::create_view(30, 0x1234_5678, 128, HcallMemoryBatchReqV1::BYTE_LEN),
            HcallMemoryBatchReqV1::destroy_view(0x89ab_cdef, 1, HcallMemoryBatchReqV1::BYTE_LEN),
        ] {
            let bytes: std::vec::Vec<u8> = memory_request_words(req)
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            assert_eq!(bytes.as_slice(), req.to_le_bytes());
        }
        for op in [
            MemoryOpV1::capture_object_dirty(31, 0x8123_4000, 256, 63, 255, 63),
            MemoryOpV1::clear_view_perm(31, 0x8123_4000, 256),
            MemoryOpV1::set_view_perm(31, 0x8123_4000, 256, (PAGE_R | PAGE_W | PAGE_U) as u16),
            MemoryOpV1 {
                opcode: 0x1234,
                perm: 0xabcd,
                view_ref: 0x0102_0304,
                va: 0x1122_3344,
                page_count: 0x5566_7788,
                span_ref: 0x99aa_bbcc,
                span_page_offset: 0xddee_ff01,
                flags: 0x2345_6789,
            },
        ] {
            let bytes: std::vec::Vec<u8> = memory_op_words(op).into_iter().flat_map(u32::to_le_bytes).collect();
            assert_eq!(bytes.as_slice(), op.to_le_bytes());
        }
    }

    fn rows(pid: u32, generation: u32, count: usize) -> std::vec::Vec<MemberEnvelopeRegionV1> {
        (0..count)
            .map(|i| {
                MemberEnvelopeRegionV1::new(
                    (i * 3) as u32,
                    gk_process_slot_base(pid) + 0x10000 + i as u32 * 0x5000,
                    generation,
                )
            })
            .collect()
    }

    #[test]
    fn sixty_four_member_layouts_are_shared_by_thirty_one_distinct_generations() {
        let mut state = MemoryState::EMPTY;
        for pid in 1..=31 {
            install_member_layouts(&mut state, pid, 900, &rows(pid, pid + 100, 64)).unwrap();
            assert_eq!(state.member_layout_count, 64);
            assert_eq!(state.domain_layout_count, 1);
            let binding = state.slot_layouts[pid as usize - 1];
            assert_eq!(binding.first, 0);
            assert_eq!(binding.count, 64);
            assert_eq!(binding.generation, pid + 100);
        }
        let before = state.slot_layouts[30];
        let mut bad = rows(31, 999, 64);
        bad[1].slot_generation += 1;
        assert!(install_member_layouts(&mut state, 31, 900, &bad).is_err());
        assert_eq!(state.slot_layouts[30].generation, before.generation);
        bad = rows(31, 999, 64);
        bad[3].envelope_base += 16;
        assert!(install_member_layouts(&mut state, 31, 900, &bad).is_err());
        assert_eq!(state.slot_layouts[30].generation, before.generation);
        state.slot_layouts[30] = EMPTY_SLOT_LAYOUTS;
        assert_eq!(state.slot_layouts[30].generation, 0);
        install_member_layouts(&mut state, 31, 900, &rows(31, 1000, 64)).unwrap();
        assert_eq!(state.slot_layouts[30].generation, 1000);
        assert_eq!(state.slot_layouts[0].generation, 101);
        assert_eq!(state.member_layout_count, 64);
    }

    #[test]
    fn member_layout_budget_and_response_rejections_publish_nothing() {
        let mut state = MemoryState::EMPTY;
        let mut response = HcallMemoryBatchResp::ok(71);
        response.created_view_id = 71;
        response.member_region_count = 1;
        response.member_regions_offset = HcallMemoryBatchResp::BYTE_LEN;
        let out_len = HcallMemoryBatchResp::BYTE_LEN + MemberEnvelopeRegionV1::BYTE_LEN as u32;
        assert!(validate_member_publication_header(response, out_len, 0).is_ok());
        assert!(validate_member_publication_header(response, out_len, 71).is_err());
        response.created_span_count = 1;
        response.created_spans_offset = HcallMemoryBatchResp::BYTE_LEN;
        response.member_regions_offset += 4;
        assert!(validate_member_publication_header(response, out_len + 4, 0).is_err());
        assert_eq!(state.member_layout_count, 0);
        assert_eq!(state.domain_layout_count, 0);
        for handle in 1..=64 {
            install_member_layouts(&mut state, 1, handle, &rows(1, handle, 1)).unwrap();
        }
        let generation = state.slot_layouts[0].generation;
        assert!(install_member_layouts(&mut state, 1, 65, &rows(1, 65, 1)).is_err());
        assert_eq!(state.member_layout_count, 64);
        assert_eq!(state.domain_layout_count, 64);
        assert_eq!(state.slot_layouts[0].generation, generation);
        for pid in [0, 32] {
            assert!(install_member_layouts(&mut state, pid, 1, &rows(1, 1, 1)).is_err());
        }
        let mut fresh = MemoryState::EMPTY;
        assert!(install_member_layouts(&mut fresh, 1, 1, &rows(1, 1, 65)).is_err());
        let mut overlap = rows(1, 1, 2);
        overlap[1].envelope_base = overlap[0].envelope_base;
        assert!(install_member_layouts(&mut fresh, 1, 1, &overlap).is_err());
        let mut wrong_slot = rows(2, 1, 1);
        assert!(install_member_layouts(&mut fresh, 1, 1, &wrong_slot).is_err());
        wrong_slot[0].slot_generation = 0;
        assert!(install_member_layouts(&mut fresh, 2, 1, &wrong_slot).is_err());
        assert_eq!(fresh.member_layout_count, 0);
        assert_eq!(fresh.domain_layout_count, 0);
        assert_eq!(fresh.slot_layouts[0].generation, 0);
    }
}
