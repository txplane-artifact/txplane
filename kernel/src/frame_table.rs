// SPDX-License-Identifier: MPL-2.0

//! Append-only call-frame table and slot→frame residency bindings (tech point 3 / Phase 1).
//!
//! - [`FrameID`] is monotonic within a transaction and never reused.
//! - Activity binds only via [`slot_frame`]; frames do **not** store `SlotID`.
//! - Production cross-domain enter reserves a candidate, then publishes it
//!   atomically after policy allows it.
//! - Same-domain members use prelinked direct calls (T3-policy P-B); they do not
//!   allocate FrameIDs.

use kernel_abi::{
    gate::{
        FRAME_HISTORY_CAPACITY, FRAME_HISTORY_SLOT_CAP, FRAME_ID_NONE, FRAME_ID_ROOT, FrameID, is_assigned_frame_id,
    },
    pool_process::POOL_PID_MAX,
};

/// Cap on append-only transaction frames selected by the shared Suite.
pub const MAX_FRAMES: u32 = FRAME_HISTORY_CAPACITY as u32;

const _: () = assert!((POOL_PID_MAX as usize) + 1 == FRAME_HISTORY_SLOT_CAP);
const _: () = assert!(MAX_FRAMES == kernel_abi::resource_ledger::MAX_FRAMES);
const _: () = assert!(MAX_FRAMES == kernel_abi::wire::execution_profile::PROFILE_MAX_FRAME_COUNT);

/// [`FrameRecord::final_state`] values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameFinalState {
    Unfinished = 0,
    Returned = 1,
    Failed = 2,
}

/// Stable call-frame row (tech point 3 §3.3).
///
/// `contract_handle` / `entry_id` are the user-visible T3-2 identity (ContractTable).
/// Internal catalog `target_id` is resolved at CALL time and is not stored here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRecord {
    pub parent_frame_id: FrameID,
    pub contract_handle: u32,
    pub entry_id: u32,
    pub final_state: FrameFinalState,
}

impl FrameRecord {
    const EMPTY: Self = Self {
        parent_frame_id: FRAME_ID_NONE,
        contract_handle: 0,
        entry_id: 0,
        final_state: FrameFinalState::Unfinished,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllocError {
    #[cfg(test)]
    Exhausted,
    #[cfg(test)]
    BadParent,
    RootExists,
    BadSlot,
}

#[derive(Clone, Copy)]
struct CandidateFrame {
    frame_id: FrameID,
    parent_frame_id: FrameID,
    parent_slot: u32,
    child_slot: u32,
    contract_handle: u32,
    entry_id: u32,
}

impl CandidateFrame {
    const EMPTY: Self = Self {
        frame_id: FRAME_ID_NONE,
        parent_frame_id: FRAME_ID_NONE,
        parent_slot: 0,
        child_slot: 0,
        contract_handle: 0,
        entry_id: 0,
    };
}

#[derive(Clone, Copy)]
struct FrameState {
    // Published rows are contiguous from root 0; the count is also the next ID.
    // Only publication advances it, after checking the history capacity.
    frame_count: u32,
    frames: [FrameRecord; MAX_FRAMES as usize],
    candidate: CandidateFrame,
}

const EMPTY_STATE: FrameState = FrameState {
    frame_count: 0,
    frames: [FrameRecord::EMPTY; MAX_FRAMES as usize],
    candidate: CandidateFrame::EMPTY,
};

static STATE: gkostd::cell::SingleHartCell<FrameState> = gkostd::cell::SingleHartCell::new(EMPTY_STATE);
static SLOT_FRAME: gkostd::cell::LocalArray<FrameID, FRAME_HISTORY_SLOT_CAP> =
    gkostd::cell::LocalArray::new([FRAME_ID_NONE; FRAME_HISTORY_SLOT_CAP]);

/// Publishes root [`FRAME_ID_ROOT`] and binds it to `root_slot`.
///
/// Must run once before the first user CONTEXT. Returns `false` if the table
/// already has a root or `root_slot` is invalid.
#[inline]
pub fn publish_root(root_slot: u32, contract_handle: u32, entry_id: u32) -> bool {
    match publish_root_inner(root_slot, contract_handle, entry_id) {
        Ok(()) => true,
        Err(_) => false,
    }
}

/// Allocates a child frame under the caller's current frame and binds `child_slot`.
///
/// Returns [`FRAME_ID_NONE`] on failure (exhausted table, missing parent bind, bad slot).
#[inline]
#[cfg(test)]
pub fn publish_cross_domain(parent_slot: u32, child_slot: u32, contract_handle: u32, entry_id: u32) -> FrameID {
    match publish_cross_domain_inner(parent_slot, child_slot, contract_handle, entry_id) {
        Ok(fid) => fid,
        Err(_) => FRAME_ID_NONE,
    }
}

/// Reserve the identity passed to Grant Policy without publishing FrameTable
/// state or a slot binding. Only one cross-domain candidate can exist on the
/// single-hart GK path.
pub fn reserve_cross_domain_candidate(
    parent_slot: u32,
    child_slot: u32,
    contract_handle: u32,
    entry_id: u32,
) -> FrameID {
    if !valid_user_slot(parent_slot) || !valid_user_slot(child_slot) {
        return FRAME_ID_NONE;
    }
    let parent_frame_id = slot_frame(parent_slot);
    if !is_assigned_frame_id(parent_frame_id) {
        return FRAME_ID_NONE;
    }
    STATE.with_mut(|state| {
        let frame_id = state.frame_count;
        if state.candidate.frame_id != FRAME_ID_NONE || state.frame_count >= MAX_FRAMES {
            return FRAME_ID_NONE;
        }
        state.candidate = CandidateFrame {
            frame_id,
            parent_frame_id,
            parent_slot,
            child_slot,
            contract_handle,
            entry_id,
        };
        frame_id
    })
}

/// Publish exactly the candidate previously exposed to Policy. No caller can
/// substitute a different slot, target or identity after the decision.
pub fn publish_reserved_cross_domain(
    parent_slot: u32,
    child_slot: u32,
    contract_handle: u32,
    entry_id: u32,
) -> FrameID {
    let parent_frame = slot_frame(parent_slot);
    STATE.with_mut(|state| {
        let candidate = state.candidate;
        if candidate.frame_id == FRAME_ID_NONE
            || candidate.parent_slot != parent_slot
            || candidate.child_slot != child_slot
            || candidate.contract_handle != contract_handle
            || candidate.entry_id != entry_id
            || parent_frame != candidate.parent_frame_id
            || state.frame_count != candidate.frame_id
        {
            return FRAME_ID_NONE;
        }
        state.frames[candidate.frame_id as usize] = FrameRecord {
            parent_frame_id: candidate.parent_frame_id,
            contract_handle,
            entry_id,
            final_state: FrameFinalState::Unfinished,
        };
        state.frame_count = candidate.frame_id.saturating_add(1);
        SLOT_FRAME.set(child_slot as usize, candidate.frame_id);
        state.candidate = CandidateFrame::EMPTY;
        candidate.frame_id
    })
}

pub fn discard_cross_domain_candidate() {
    STATE.with_mut(|state| state.candidate = CandidateFrame::EMPTY);
}

/// Marks the resident frame on `slot` as [`FrameFinalState::Returned`] and clears the bind.
///
/// Returns the completed [`FrameID`], or [`FRAME_ID_NONE`] if the slot had no frame.
#[inline]
pub fn complete_returned_on_slot(slot: u32) -> FrameID {
    let fid = slot_frame(slot);
    if !is_assigned_frame_id(fid) {
        return FRAME_ID_NONE;
    }
    let _ = set_final_state(fid, FrameFinalState::Returned);
    clear_slot_frame(slot);
    fid
}

/// Marks the resident frame on `slot` as [`FrameFinalState::Failed`] and clears the bind.
#[inline]
pub fn complete_failed_on_slot(slot: u32) -> FrameID {
    let fid = slot_frame(slot);
    if !is_assigned_frame_id(fid) {
        return FRAME_ID_NONE;
    }
    let _ = set_final_state(fid, FrameFinalState::Failed);
    clear_slot_frame(slot);
    fid
}

/// ContractHandle bound to the live frame on `slot`, or invalid if unbound.
#[inline]
pub fn contract_handle_on_slot(slot: u32) -> u32 {
    identity_on_slot(slot)
        .map(|(h, _)| h)
        .unwrap_or(kernel_abi::contract_table::CONTRACT_HANDLE_INVALID)
}

/// `(contract_handle, entry_id)` for the live frame on `slot`.
#[inline]
pub fn identity_on_slot(slot: u32) -> Option<(u32, u32)> {
    let fid = slot_frame(slot);
    match record(fid) {
        Some(r) => Some((r.contract_handle, r.entry_id)),
        None => None,
    }
}

/// Frame bound to `slot`, or [`FRAME_ID_NONE`].
#[inline]
pub fn slot_frame(slot: u32) -> FrameID {
    if !valid_user_slot(slot) {
        return FRAME_ID_NONE;
    }
    SLOT_FRAME.get(slot as usize)
}

/// Parent frame of `frame_id`, or [`FRAME_ID_NONE`].
#[inline]
pub fn parent_frame(frame_id: FrameID) -> FrameID {
    match record(frame_id) {
        Some(r) => r.parent_frame_id,
        None => FRAME_ID_NONE,
    }
}

/// Scans bindings for the unique non-free slot carrying `frame_id`.
#[inline]
#[cfg(test)]
pub fn find_slot_for_frame(frame_id: FrameID) -> Option<u32> {
    if !is_assigned_frame_id(frame_id) {
        return None;
    }
    let mut found = None;
    for pid in 1..=POOL_PID_MAX {
        if slot_frame(pid) == frame_id {
            if found.is_some() {
                return None; // ambiguous
            }
            found = Some(pid);
        }
    }
    found
}

/// Returns whether PCB `parent_pid` is consistent with the child's frame ancestry.
///
/// Root sentinel parents skip the bind check. Missing child frame is treated as
/// consistent (pre-Phase-1 paths / same-slot should not call this).
#[inline]
pub fn ancestry_matches_pcb_parent(child_slot: u32, pcb_parent_pid: u32) -> bool {
    let child_fid = slot_frame(child_slot);
    if !is_assigned_frame_id(child_fid) {
        return true;
    }
    let parent_fid = parent_frame(child_fid);
    if parent_fid == FRAME_ID_NONE {
        // Child claims to be root-framed; PCB parent must be root sentinel.
        return pcb_parent_pid == kernel_abi::pool_process::POOL_PARENT_PID_ROOT;
    }
    if pcb_parent_pid == kernel_abi::pool_process::POOL_PARENT_PID_ROOT {
        return false;
    }
    slot_frame(pcb_parent_pid) == parent_fid
}

/// Next id that would be allocated, derived from the append-only history count.
#[inline]
#[cfg(test)]
pub fn next_frame_id() -> FrameID {
    frame_count()
}

/// Number of frames ever published in this transaction.
#[inline]
pub fn frame_count() -> u32 {
    STATE.with(|state| state.frame_count)
}

/// Read-only copy of a frame row.
#[inline]
pub fn record(frame_id: FrameID) -> Option<FrameRecord> {
    STATE.with(|state| {
        // The private publication paths keep frame_count <= MAX_FRAMES.
        // This also rejects FRAME_ID_NONE and every unpublished ID.
        if frame_id >= state.frame_count {
            return None;
        }
        Some(state.frames[frame_id as usize])
    })
}

/// True when a non-root frame is still [`FrameFinalState::Unfinished`].
#[inline]
pub fn has_unfinished_child_frame() -> bool {
    let count = frame_count();
    let mut i = FRAME_ID_ROOT.saturating_add(1);
    while i < count {
        if let Some(rec) = record(i) {
            if rec.final_state == FrameFinalState::Unfinished {
                return true;
            }
        }
        i = i.saturating_add(1);
    }
    false
}

/// Freeze the append-only frame authority on the kernel-owned metadata page.
///
/// The VM consumes this shared Stable V1 snapshot synchronously while resolving
/// event and ownership sources during `HCALL_EFFECT_STAGE`.
#[inline(never)]
pub fn stamp_history_to_metadata_page() {
    use kernel_abi::gate::frame_history::FrameHistoryV2;

    let count = frame_count();
    let base = FrameHistoryV2::metadata_page_address();
    gkostd::mm::guest::write_words(
        base,
        &[
            kernel_abi::gate::frame_history::FRAME_HISTORY_MAGIC,
            kernel_abi::gate::frame_history::FRAME_HISTORY_VERSION,
            count,
            count,
            0,
            FrameHistoryV2::encoded_len(count).expect("bounded frame history"),
        ],
    )
    .expect("FrameHistory metadata header");
    let mut slot_bindings = [FRAME_ID_NONE; FRAME_HISTORY_SLOT_CAP];
    for (slot, binding) in slot_bindings.iter_mut().enumerate() {
        *binding = slot_frame(slot as u32);
    }
    gkostd::mm::guest::write_words(base + 24, &slot_bindings).expect("FrameHistory slot projection");
    let mut cursor = base + FrameHistoryV2::HEADER_LEN as u32;
    for frame_id in 0..count {
        let record = record(frame_id).expect("published frame history row");
        gkostd::mm::guest::write_words(
            cursor,
            &[
                record.parent_frame_id,
                record.contract_handle,
                record.entry_id,
                record.final_state as u32,
            ],
        )
        .expect("FrameHistory metadata row");
        cursor += 16;
    }
}

fn publish_root_inner(root_slot: u32, contract_handle: u32, entry_id: u32) -> Result<(), AllocError> {
    if !valid_user_slot(root_slot) {
        return Err(AllocError::BadSlot);
    }
    STATE.with_mut(|state| {
        if state.frame_count != 0 {
            return Err(AllocError::RootExists);
        }
        state.frames[FRAME_ID_ROOT as usize] = FrameRecord {
            parent_frame_id: FRAME_ID_NONE,
            contract_handle,
            entry_id,
            final_state: FrameFinalState::Unfinished,
        };
        state.frame_count = 1;
        SLOT_FRAME.set(root_slot as usize, FRAME_ID_ROOT);
        Ok(())
    })
}

#[cfg(test)]
fn publish_cross_domain_inner(
    parent_slot: u32,
    child_slot: u32,
    contract_handle: u32,
    entry_id: u32,
) -> Result<FrameID, AllocError> {
    if STATE.with(|state| state.candidate.frame_id) != FRAME_ID_NONE {
        return Err(AllocError::Exhausted);
    }
    if !valid_user_slot(parent_slot) || !valid_user_slot(child_slot) {
        return Err(AllocError::BadSlot);
    }
    let parent_fid = slot_frame(parent_slot);
    if !is_assigned_frame_id(parent_fid) {
        return Err(AllocError::BadParent);
    }
    STATE.with_mut(|state| {
        let fid = state.frame_count;
        if state.frame_count >= MAX_FRAMES {
            return Err(AllocError::Exhausted);
        }
        state.frames[fid as usize] = FrameRecord {
            parent_frame_id: parent_fid,
            contract_handle,
            entry_id,
            final_state: FrameFinalState::Unfinished,
        };
        state.frame_count = state.frame_count.saturating_add(1);
        SLOT_FRAME.set(child_slot as usize, fid);
        Ok(fid)
    })
}

fn set_final_state(frame_id: FrameID, state: FrameFinalState) -> bool {
    STATE.with_mut(|frames| {
        if frame_id >= frames.frame_count || frames.frames[frame_id as usize].final_state != FrameFinalState::Unfinished
        {
            return false;
        }
        frames.frames[frame_id as usize].final_state = state;
        true
    })
}

fn clear_slot_frame(slot: u32) {
    if !valid_user_slot(slot) {
        return;
    }
    SLOT_FRAME.set(slot as usize, FRAME_ID_NONE);
}

#[inline]
const fn valid_user_slot(slot: u32) -> bool {
    slot >= 1 && slot <= POOL_PID_MAX
}

/// Test-only reset of frame numbering and bindings.
#[cfg(test)]
pub fn reset_for_test() {
    STATE.set(EMPTY_STATE);
    for slot in 0..FRAME_HISTORY_SLOT_CAP {
        SLOT_FRAME.set(slot, FRAME_ID_NONE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_requires_matching_publication_and_discard_preserves_next_id() {
        reset_for_test();
        assert_eq!(next_frame_id(), FRAME_ID_ROOT);
        assert_eq!(record(FRAME_ID_ROOT), None);
        assert!(publish_root(1, 0xA, 0));

        assert_eq!(reserve_cross_domain_candidate(1, 2, 0xB, 3), 1);
        assert_eq!(frame_count(), 1);
        assert_eq!(next_frame_id(), 1);
        assert_eq!(record(1), None);
        assert_eq!(slot_frame(2), FRAME_ID_NONE);
        assert_eq!(reserve_cross_domain_candidate(1, 3, 0xC, 0), FRAME_ID_NONE);
        for (parent, child, handle, entry) in [(3, 2, 0xB, 3), (1, 3, 0xB, 3), (1, 2, 0xC, 3), (1, 2, 0xB, 4)] {
            assert_eq!(
                publish_reserved_cross_domain(parent, child, handle, entry),
                FRAME_ID_NONE
            );
        }
        assert_eq!(frame_count(), 1);
        discard_cross_domain_candidate();
        assert_eq!(publish_reserved_cross_domain(1, 2, 0xB, 3), FRAME_ID_NONE);
        assert_eq!(next_frame_id(), 1);

        assert_eq!(reserve_cross_domain_candidate(1, 2, 0xC, 4), 1);
        assert_eq!(publish_reserved_cross_domain(1, 2, 0xC, 4), 1);
        assert_eq!(publish_reserved_cross_domain(1, 2, 0xC, 4), FRAME_ID_NONE);
        assert_eq!(frame_count(), 2);
        assert_eq!(next_frame_id(), 2);
        assert_eq!(slot_frame(2), 1);
        assert_eq!(record(1).unwrap().contract_handle, 0xC);
    }

    #[test]
    fn sequential_returns_retain_history_until_capacity_and_reject_invalid_rows() {
        reset_for_test();
        assert_eq!(MAX_FRAMES, 65);
        assert!(publish_root(1, 0xA, 0));
        for expected in 1..MAX_FRAMES {
            assert_eq!(reserve_cross_domain_candidate(1, 2, 0xB, 0), expected);
            assert_eq!(publish_reserved_cross_domain(1, 2, 0xB, 0), expected);
            assert!(has_unfinished_child_frame());
            assert_eq!(complete_returned_on_slot(2), expected);
            assert!(!has_unfinished_child_frame());
            assert_eq!(frame_count(), expected + 1);
            assert_eq!(next_frame_id(), expected + 1);
        }
        assert_eq!(reserve_cross_domain_candidate(1, 2, 0xB, 0), FRAME_ID_NONE);
        assert_eq!(publish_reserved_cross_domain(1, 2, 0xB, 0), FRAME_ID_NONE);
        assert_eq!(frame_count(), MAX_FRAMES);
        assert_eq!(next_frame_id(), MAX_FRAMES);
        assert_eq!(slot_frame(2), FRAME_ID_NONE);
        assert_eq!(record(FRAME_ID_ROOT).unwrap().final_state, FrameFinalState::Unfinished);
        for frame_id in 1..MAX_FRAMES {
            let row = record(frame_id).unwrap();
            assert_eq!(row.parent_frame_id, FRAME_ID_ROOT);
            assert_eq!(row.final_state, FrameFinalState::Returned);
            assert!(!set_final_state(frame_id, FrameFinalState::Failed));
        }
        for frame_id in [MAX_FRAMES, MAX_FRAMES + 1, FRAME_ID_NONE - 1, FRAME_ID_NONE] {
            assert_eq!(record(frame_id), None);
            assert!(!set_final_state(frame_id, FrameFinalState::Failed));
        }
    }

    #[test]
    fn sequential_64_calls_keep_full_history_and_enforce_capacity() {
        use kernel_abi::wire::execution_profile::ResourceLimitsV1;

        reset_for_test();
        crate::resource_ledger::reset_for_test();
        crate::resource_ledger::init_root(1);
        let profile_limit = ResourceLimitsV1::demo_limits().max_frame_count;
        assert_eq!(profile_limit, MAX_FRAMES);
        assert_eq!(profile_limit, kernel_abi::resource_ledger::MAX_FRAMES);
        assert!(publish_root(1, 0xA, 0));
        for expected in 1..profile_limit {
            assert!(crate::resource_ledger::check_before_call(0, 0).is_ok());
            crate::resource_ledger::on_child_preparing(2);
            let fid = reserve_cross_domain_candidate(1, 2, 0xB, expected);
            assert_eq!(fid, expected);
            assert_eq!(publish_reserved_cross_domain(1, 2, 0xB, expected), expected);
            crate::resource_ledger::on_candidate_ready(2);
            crate::resource_ledger::on_cross_domain_activated(1, 2);
            assert_eq!(complete_returned_on_slot(2), expected);
            crate::resource_ledger::on_child_return(1, 2, 0);
            assert_eq!(slot_frame(2), FRAME_ID_NONE);
            if expected == 64 {
                assert_eq!(frame_count(), 65);
                for old in 1..=64 {
                    let row = record(old).unwrap();
                    assert_eq!(row.parent_frame_id, FRAME_ID_ROOT);
                    assert_eq!(row.entry_id, old);
                    assert_eq!(row.final_state, FrameFinalState::Returned);
                }
            }
        }
        assert_eq!(frame_count(), 65);
        assert_eq!(
            crate::resource_ledger::check_before_call(0, 0),
            Err(crate::resource_ledger::ResourceLimitError::Frames)
        );
        assert_eq!(reserve_cross_domain_candidate(1, 2, 0xB, 65), FRAME_ID_NONE);
        assert_eq!(frame_count(), 65);
        assert_eq!(record(64).unwrap().entry_id, 64);
    }

    #[test]
    fn root_then_child_monotonic() {
        reset_for_test();
        assert!(publish_root(1, 0xA, 0xA));
        assert_eq!(slot_frame(1), FRAME_ID_ROOT);
        assert_eq!(frame_count(), 1);
        assert_eq!(next_frame_id(), 1);

        let b = publish_cross_domain(1, 2, 0xB, 0xB);
        assert_eq!(b, 1);
        assert_eq!(parent_frame(b), FRAME_ID_ROOT);
        assert_eq!(slot_frame(2), 1);
        assert_eq!(find_slot_for_frame(b), Some(2));

        let e = publish_cross_domain(1, 4, 0xE, 0xE);
        assert_eq!(e, 2);
        assert_eq!(parent_frame(e), FRAME_ID_ROOT);

        assert!(ancestry_matches_pcb_parent(2, 1));
        assert!(!ancestry_matches_pcb_parent(2, 4));

        assert_eq!(complete_returned_on_slot(2), 1);
        assert_eq!(slot_frame(2), FRAME_ID_NONE);
        assert_eq!(record(1).unwrap().final_state, FrameFinalState::Returned);
        // Frame id not reused after return.
        assert_eq!(next_frame_id(), 3);
        let again = publish_cross_domain(1, 2, 0xB, 0xB);
        assert_eq!(again, 3);
    }

    #[test]
    fn root_publish_once() {
        reset_for_test();
        assert!(publish_root(1, 1, 1));
        assert!(!publish_root(1, 1, 1));
    }

    #[test]
    fn child_requires_parent_bind() {
        reset_for_test();
        assert_eq!(publish_cross_domain(1, 2, 1, 1), FRAME_ID_NONE);
        assert!(publish_root(1, 1, 1));
        assert_ne!(publish_cross_domain(1, 2, 1, 1), FRAME_ID_NONE);
    }

    /// T3-6: candidate abort marks FAILED and clears slot bind (FREE-ready).
    #[test]
    fn complete_failed_clears_bind_keeps_history() {
        reset_for_test();
        assert!(publish_root(1, 0xA, 0));
        let fid = publish_cross_domain(1, 2, 0xB, 0);
        assert_ne!(fid, FRAME_ID_NONE);
        assert_eq!(slot_frame(2), fid);
        assert_eq!(complete_failed_on_slot(2), fid);
        assert_eq!(slot_frame(2), FRAME_ID_NONE);
        assert_eq!(record(fid).unwrap().final_state, FrameFinalState::Failed);
        // History row retained; FrameID not reused.
        assert_eq!(next_frame_id(), fid + 1);
        let again = publish_cross_domain(1, 2, 0xC, 0);
        assert_eq!(again, fid + 1);
    }
}
