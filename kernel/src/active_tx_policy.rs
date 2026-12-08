// SPDX-License-Identifier: MPL-2.0

//! Transaction-level active security policies (T57 **7c**, paper §7.3).
//!
//! Entry-metadata bindings carrying `SECURITY_HOOK_TX_EFFECT_CHECK` are first
//! staged beside the CALL candidate. They become active only when the child
//! Frame/Slot commit succeeds, survive the child RETURN, and are discarded on
//! every pre-CONTEXT candidate failure. The Profile/EntryMetadata path is the
//! only production source; retired `HookTable` rows cannot register policies.
//!
//! Fixed length, no allocation: active plus staged rows may never exceed the
//! physical table. Typed rows preserve FrameID allocation order and per-entry
//! BindingID order, yielding the frozen `<ScopeRootFrameID, BindingID>` order
//! without a termination-time sort.

use kernel_abi::{
    gate::{FRAME_ID_NONE, is_assigned_frame_id},
    wire::hook::INVALID_BINDING_ID,
};

/// Cumulative activations, including the root; returning a child refunds none.
pub const MAX_ACTIVE_TX_POLICIES: usize = kernel_abi::selected_suite::resource_budget::ACTIVE_TX_POLICIES as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivePolicy {
    pub module_id: u32,
    pub binding_id: u32,
    /// Subtree this instance may judge at SEAL.
    pub root_frame_id: u32,
    pub config_ref: u32,
    pub config_length: u32,
}

impl ActivePolicy {
    const EMPTY: Self = Self {
        module_id: 0,
        binding_id: 0,
        // Occupancy is governed by the prefix count and nonzero module_id.
        // All-zero vacant rows keep the enlarged table demand-backed at boot.
        root_frame_id: 0,
        config_ref: 0,
        config_length: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    Full,
    BadFrame,
    BadBinding,
    CandidateConflict,
}

struct PolicyTable {
    rows: [ActivePolicy; MAX_ACTIVE_TX_POLICIES],
    count: u32,
    staged: [ActivePolicy; MAX_ACTIVE_TX_POLICIES],
    staged_count: u32,
    staged_frame_id: u32,
}

impl PolicyTable {
    const fn empty() -> Self {
        Self {
            rows: [ActivePolicy::EMPTY; MAX_ACTIVE_TX_POLICIES],
            count: 0,
            staged: [ActivePolicy::EMPTY; MAX_ACTIVE_TX_POLICIES],
            staged_count: 0,
            // Unobservable while staged_count is zero.
            staged_frame_id: 0,
        }
    }
}

#[gkostd::link_section(".capacity_state")]
static STATE: gkostd::cell::SingleHartCell<PolicyTable> = gkostd::cell::SingleHartCell::new(PolicyTable::empty());

fn read_count() -> u32 {
    STATE.with(|state| state.count)
}

fn write_count(n: u32) {
    STATE.with_mut(|state| state.count = n);
}

fn read_staged_count() -> u32 {
    STATE.with(|state| state.staged_count)
}

fn write_staged_count(n: u32) {
    STATE.with_mut(|state| state.staged_count = n);
}

fn read_staged_frame_id() -> u32 {
    STATE.with(|state| state.staged_frame_id)
}

fn write_staged_frame_id(frame_id: u32) {
    STATE.with_mut(|state| state.staged_frame_id = frame_id);
}

/// Per-row volatile access: never copy the whole table on the 4 KiB trap stack.
fn read_row(i: usize) -> ActivePolicy {
    if i >= MAX_ACTIVE_TX_POLICIES {
        return ActivePolicy::EMPTY;
    }
    STATE.with(|state| state.rows[i])
}

fn write_row(i: usize, row: ActivePolicy) {
    if i >= MAX_ACTIVE_TX_POLICIES {
        return;
    }
    STATE.with_mut(|state| state.rows[i] = row);
}

fn read_staged_row(i: usize) -> ActivePolicy {
    if i >= MAX_ACTIVE_TX_POLICIES {
        return ActivePolicy::EMPTY;
    }
    STATE.with(|state| state.staged[i])
}

fn write_staged_row(i: usize, row: ActivePolicy) {
    if i >= MAX_ACTIVE_TX_POLICIES {
        return;
    }
    STATE.with_mut(|state| state.staged[i] = row);
}

#[inline]
pub fn count() -> u32 {
    read_count()
}

#[inline]
pub fn get(index: u32) -> Option<ActivePolicy> {
    if index >= read_count() {
        return None;
    }
    Some(read_row(index as usize))
}

pub fn has_typed_entry() -> bool {
    read_count() != 0
}

/// Stage one entry-selected effect policy beside a published CALL candidate.
///
/// Unlike the legacy compatibility registration, every entry activation gets
/// its own row. A second simultaneous candidate is an invariant violation; the
/// single-hart state machine must commit or discard the first one beforehand.
pub fn stage_entry(
    module_id: u32,
    binding_id: u32,
    root_frame_id: u32,
    config_ref: u32,
    config_length: u32,
) -> Result<u32, PolicyError> {
    // Contract manifests require binding IDs to be dense from zero. The empty
    // table sentinel is identified by module_id == 0, so binding_id == 0 is a
    // valid first policy and must not be mistaken for an empty row.
    if !is_assigned_frame_id(root_frame_id) {
        return Err(PolicyError::BadFrame);
    }
    if module_id == 0 || binding_id == INVALID_BINDING_ID {
        return Err(PolicyError::BadBinding);
    }
    let staged = read_staged_count();
    let staged_frame = read_staged_frame_id();
    if staged != 0 && staged_frame != root_frame_id {
        return Err(PolicyError::CandidateConflict);
    }
    let active = read_count();
    let total = active.checked_add(staged).ok_or(PolicyError::Full)?;
    if total as usize >= MAX_ACTIVE_TX_POLICIES {
        return Err(PolicyError::Full);
    }
    if staged == 0 {
        write_staged_frame_id(root_frame_id);
    }
    write_staged_row(
        staged as usize,
        ActivePolicy {
            module_id,
            binding_id,
            root_frame_id,
            config_ref,
            config_length,
        },
    );
    write_staged_count(staged + 1);
    Ok(staged)
}

/// Publish all typed policies staged for `frame_id` with the Slot/Frame commit.
pub fn commit_candidate(frame_id: u32) -> Result<(), PolicyError> {
    let staged = read_staged_count();
    if staged == 0 {
        return Ok(());
    }
    if read_staged_frame_id() != frame_id {
        return Err(PolicyError::CandidateConflict);
    }
    let active = read_count();
    let total = active.checked_add(staged).ok_or(PolicyError::Full)?;
    if total as usize > MAX_ACTIVE_TX_POLICIES {
        return Err(PolicyError::Full);
    }
    for i in 0..(staged as usize) {
        write_row(active as usize + i, read_staged_row(i));
        write_staged_row(i, ActivePolicy::EMPTY);
    }
    write_count(total);
    write_staged_count(0);
    write_staged_frame_id(FRAME_ID_NONE);
    Ok(())
}

/// Discard typed policies owned by a CALL candidate that never reached USER.
pub fn discard_candidate(frame_id: u32) {
    let staged = read_staged_count();
    if staged == 0 || read_staged_frame_id() != frame_id {
        return;
    }
    for i in 0..(staged as usize) {
        write_staged_row(i, ActivePolicy::EMPTY);
    }
    write_staged_count(0);
    write_staged_frame_id(FRAME_ID_NONE);
}

/// Whole-tx teardown (ABORT / candidate abort): the tx execution context is gone.
#[cfg(test)]
pub fn discard() {
    for i in 0..read_count() as usize {
        write_row(i, ActivePolicy::EMPTY);
    }
    write_count(0);
    for i in 0..read_staged_count() as usize {
        write_staged_row(i, ActivePolicy::EMPTY);
    }
    write_staged_count(0);
    write_staged_frame_id(FRAME_ID_NONE);
}

#[cfg(test)]
pub fn reset_for_test() {
    discard();
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::FRAME_ID_ROOT;

    use super::*;

    const MODULE: u32 = 1;

    #[test]
    fn zero_binding_id_is_a_valid_dense_first_row() {
        reset_for_test();
        assert_eq!(stage_entry(MODULE, 0, FRAME_ID_ROOT, 0, 0), Ok(0));
        assert_eq!(commit_candidate(FRAME_ID_ROOT), Ok(()));
        assert_eq!(get(0).unwrap().binding_id, 0);
    }

    #[test]
    fn zero_module_id_is_never_an_active_binding() {
        reset_for_test();
        assert_eq!(stage_entry(0, 0, FRAME_ID_ROOT, 0, 0), Err(PolicyError::BadBinding));
        assert_eq!(count(), 0);
    }

    #[test]
    fn invalid_binding_id_sentinel_is_rejected() {
        reset_for_test();
        assert_eq!(
            stage_entry(MODULE, INVALID_BINDING_ID, FRAME_ID_ROOT, 0, 0),
            Err(PolicyError::BadBinding)
        );
        assert_eq!(count(), 0);
    }

    fn fill_active_policy_table() {
        for i in 0..MAX_ACTIVE_TX_POLICIES {
            let frame_id = FRAME_ID_ROOT + i as u32;
            assert!(stage_entry(MODULE, i as u32, frame_id, 0, 0).is_ok());
            assert_eq!(commit_candidate(frame_id), Ok(()));
        }
    }

    #[test]
    fn active_policy_capacity_accepts_exact_limit() {
        reset_for_test();
        fill_active_policy_table();
        assert_eq!(count(), MAX_ACTIVE_TX_POLICIES as u32);
    }

    #[test]
    fn active_policy_capacity_rejects_one_more() {
        reset_for_test();
        fill_active_policy_table();
        assert_eq!(
            stage_entry(
                MODULE,
                MAX_ACTIVE_TX_POLICIES as u32,
                FRAME_ID_ROOT + MAX_ACTIVE_TX_POLICIES as u32,
                0,
                0,
            ),
            Err(PolicyError::Full)
        );
        assert_eq!(count(), MAX_ACTIVE_TX_POLICIES as u32);
    }

    #[test]
    fn unassigned_frame_rejected_and_discard_clears() {
        reset_for_test();
        assert_eq!(stage_entry(MODULE, 1, FRAME_ID_NONE, 0, 0), Err(PolicyError::BadFrame));
        assert_eq!(count(), 0);
        assert!(stage_entry(MODULE, 1, FRAME_ID_ROOT, 0, 0).is_ok());
        assert_eq!(commit_candidate(FRAME_ID_ROOT), Ok(()));
        discard();
        assert_eq!(count(), 0);
        assert!(get(0).is_none());
    }

    #[test]
    fn typed_candidate_publishes_atomically_and_keeps_duplicate_activations() {
        reset_for_test();
        assert_eq!(stage_entry(MODULE, 7, FRAME_ID_ROOT + 1, 4, 8), Ok(0));
        assert_eq!(count(), 0, "candidate policy is not active before commit");
        assert_eq!(commit_candidate(FRAME_ID_ROOT + 1), Ok(()));
        let row = get(0).unwrap();
        assert_eq!(row.config_length, 8);

        assert_eq!(stage_entry(MODULE, 7, FRAME_ID_ROOT + 2, 4, 8), Ok(0));
        assert_eq!(commit_candidate(FRAME_ID_ROOT + 2), Ok(()));
        assert_eq!(count(), 2, "each entry activation owns an effect policy");
    }

    #[test]
    fn typed_candidate_abort_and_conflict_leave_active_rows_unchanged() {
        reset_for_test();
        assert_eq!(stage_entry(MODULE, 1, FRAME_ID_ROOT + 1, 0, 0), Ok(0));
        assert_eq!(
            stage_entry(MODULE, 2, FRAME_ID_ROOT + 2, 0, 0),
            Err(PolicyError::CandidateConflict)
        );
        discard_candidate(FRAME_ID_ROOT + 1);
        assert_eq!(count(), 0);
        assert_eq!(commit_candidate(FRAME_ID_ROOT + 1), Ok(()));
        assert_eq!(count(), 0);
    }

    #[test]
    fn root_and_repeated_binding_activations_share_budget_without_partial_publish() {
        reset_for_test();
        // Same module and BindingID, different frame: independent instances.
        for frame in FRAME_ID_ROOT..FRAME_ID_ROOT + 63 {
            stage_entry(MODULE, 0, frame, 0, 0).unwrap();
            commit_candidate(frame).unwrap();
        }
        assert_eq!(get(0).unwrap().root_frame_id, FRAME_ID_ROOT);
        assert_eq!(get(4).unwrap().root_frame_id, FRAME_ID_ROOT + 4);
        let candidate = FRAME_ID_ROOT + 63;
        stage_entry(MODULE, 0, candidate, 0, 0).unwrap();
        assert_eq!(stage_entry(MODULE, 1, candidate, 0, 0), Err(PolicyError::Full));
        assert_eq!(count(), 63, "failed candidate never publishes its first row");
        discard_candidate(candidate);
        assert_eq!(count(), 63);
        stage_entry(MODULE, 0, candidate, 0, 0).unwrap();
        commit_candidate(candidate).unwrap();
        assert_eq!(count(), 64);
        assert_eq!(stage_entry(MODULE, 0, candidate + 1, 0, 0), Err(PolicyError::Full));
        discard();
        stage_entry(MODULE, 0, FRAME_ID_ROOT, 0, 0).unwrap();
        commit_candidate(FRAME_ID_ROOT).unwrap();
        assert_eq!(count(), 1);
    }
}
