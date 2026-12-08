// SPDX-License-Identifier: MPL-2.0

//! Grant table (T57 **5a**/**5b**/**5c**/**5d**/**5e**): root mint, USER projection, CALL child grants.
//!
//! Policy PIC: Host-stamped kernel module + transaction Gas. LinearTransfer is a built-in.

use gkostd::{
    cell::{LocalArray, PinnedBuffer, SingleHartCell},
    mm::guest,
};
use kernel_abi::{
    entry_abi::{
        EntryPlanAccess, MAX_RETURN_BYTES, OBJECT_DIR_INPUT, OBJECT_DIR_RETURN, OBJECT_POLICY_LINEAR_TRANSFER,
        OBJECT_POLICY_READ_ONLY, OBJECT_POLICY_READ_WRITE, OBJECT_SOURCE_DOMAIN_BOUND, OBJECT_SOURCE_SENDER_PROVIDED,
        OBJECT_VALUE_NONE, OBJECT_VALUE_SLOT_BYTES, ObjectValueSlotV1, expected_input_object_kind,
        is_builtin_object_policy, validate_return_object_slots,
    },
    gate::{
        BOUND_STATE_KEY_NONE, FRAME_HISTORY_CAPACITY, FRAME_ID_ROOT, GRANT_ID_NONE, GRANT_PARENT_CONSUME,
        GRANT_PARENT_KEEP, GRANT_PARENT_NONE, GRANT_PARENT_SUSPEND, GRANT_READ, GRANT_RECORD_V1_SIZE,
        GRANT_STATUS_ACTIVE, GRANT_STATUS_CONSUMED, GRANT_STATUS_SUSPENDED, GRANT_SUBJECT_DOMAIN, GRANT_SUBJECT_FRAME,
        GRANT_WRITE, GrantRecordV1, MAX_GRANTS, PAGE_SIZE, POLICY_ID_NONE, PROPOSED_GRANT_DERIVED,
        PROPOSED_GRANT_DOMAIN_BOUND, PROPOSED_GRANT_ROOT_ARGUMENT, ProposedGrantViewV1, RECIPIENT_ADDRESS,
        RECIPIENT_CONTRACT, RECIPIENT_CONTRACT_LEN, TRACE_LEVEL_EFFECT, effective_trace_level, grant_rights_ok,
        is_assigned_frame_id,
    },
    wire::kernel_module::{
        GRANT_POLICY_PARENT_CONSUME, GRANT_POLICY_PARENT_KEEP, GRANT_POLICY_PARENT_SUSPEND,
        GRANT_POLICY_RECEIVER_DOMAIN, GRANT_POLICY_RECEIVER_FRAME, GrantPolicyInputV1, POLICY_SOURCE_CARRIES_OWNERSHIP,
        POLICY_SOURCE_EXISTING_GRANT,
    },
};

use crate::object_table::{self, ObjectLifeError};

mod authority;
mod projections;
mod return_refs;
mod transition;
mod views;

#[cfg(test)]
#[path = "../tests/grant_families.rs"]
mod family_tests;

#[cfg(test)]
#[path = "../tests/type_authority.rs"]
mod type_authority_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    TooMany,
    BadRights,
    UnknownObject,
    NotFound,
    NotActive,
    NoDelete,
    NotFullObject,
    Conflict,
    NoRead,
    View,
    Epoch,
    NotProjected,
    Subset,
    RwConflict,
    PolicyDeny,
    BadSlot,
    Object(ObjectLifeError),
}

/// Paper `ParentAction` (T57 5c). Consume is LinearTransfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum ParentAction {
    Keep = GRANT_PARENT_KEEP,
    Suspend = GRANT_PARENT_SUSPEND,
    Consume = GRANT_PARENT_CONSUME,
}

/// Paper `ReceiverScope`. Domain is only legal with Consume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum ReceiverScope {
    Frame = GRANT_SUBJECT_FRAME,
    Domain = GRANT_SUBJECT_DOMAIN,
}

/// Built-in policy result before the safety lower bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GrantDecision {
    child_rights: u32,
    object_id: u32,
    receiver: ReceiverScope,
    parent_action: ParentAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct GrantRow {
    /// Shared logical authority (L): delegation, ownership and conflict rules.
    rec: GrantRecordV1,
    /// Kernel-private effective mapping permission (M). It is not part of the
    /// shared GrantRecord wire, whose frozen meaning remains logical L.
    mapping_rights: u32,
}

// Unpublished backing is all zero so the NOLOAD capacity section needs no
// maximum-size initialization. Only 0..count is addressable; publication writes
// real parent/policy sentinels before advancing count. Keep this initializer zero.
const _: () = assert!(GRANT_PARENT_NONE == 0);

impl GrantRow {
    // Storage beyond count has no authority. Keep it physically zero so an
    // empty transaction does not materialize the maximum Grant reservation.
    const UNPUBLISHED: Self = Self {
        rec: GrantRecordV1 {
            parent_grant_id: 0,
            policy_id: 0,
            parent_action: 0,
            ..Self::EMPTY.rec
        },
        mapping_rights: 0,
    };
    const EMPTY: Self = Self {
        rec: GrantRecordV1 {
            parent_grant_id: 0,
            object_id: 0,
            subject_kind: 0,
            subject_id: 0,
            reserved0: 0,
            reserved1: 0,
            rights: 0,
            status: 0,
            issued_by_frame_id: 0,
            policy_id: 0,
            parent_action: GRANT_PARENT_NONE,
            reserved: 0,
        },
        mapping_rights: 0,
    };
}

// Fixed private layout permits read-only, same-build VM observation. This is
// not the shared host GrantRecord wire format and adds no module ABI.
#[repr(C)]
#[derive(Clone, Copy)]
struct GrantTable {
    /// Frozen ABI table indexes: valid `GrantID`s are `0..count`.
    rows: [GrantRow; MAX_GRANTS],
    /// Number of assigned Grant rows.
    count: u32,
}

impl GrantTable {
    #[cfg(test)]
    const fn empty() -> Self {
        Self {
            rows: [GrantRow::EMPTY; MAX_GRANTS],
            count: 0,
        }
    }
}

const EPOCH_NONE: u32 = u32::MAX;
/// Independently budgeted per-view rows (not 1:1 with GrantID or active slots).
const MAX_PROJECTIONS: usize = kernel_abi::shared::suite::stable_v1::resource_budget::ACTIVE_PROJECTIONS as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct Projection {
    /// Write provenance owner, or one representative of a shared R-only map.
    /// The representative is not an extra authority: all Grant checks remain
    /// per handle, and retirement can reanchor R without changing the PTE.
    grant_id: u32,
    object_id: u32,
    view_id: u32,
    va: u32,
    page_count: u32,
    /// Installed mapping rights; independent of an active write interval.
    mapping_rights: u32,
    /// Provenance for the active execution interval; NONE while suspended.
    /// The referenced historical row may already be closed after a same-source
    /// resume. Its provenance is immutable; activation is this per-view fact.
    epoch_id: u32,
}

impl Projection {
    const UNPUBLISHED: Self = Self {
        grant_id: 0,
        epoch_id: 0,
        ..Self::EMPTY
    };
    const EMPTY: Self = Self {
        grant_id: GRANT_ID_NONE,
        object_id: 0,
        view_id: 0,
        va: 0,
        page_count: 0,
        mapping_rights: 0,
        epoch_id: EPOCH_NONE,
    };

    #[inline]
    fn live(self) -> bool {
        self.grant_id != GRANT_ID_NONE && self.view_id != 0 && self.page_count != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProjectionTable {
    rows: [Projection; MAX_PROJECTIONS],
}

impl ProjectionTable {
    #[cfg(test)]
    const fn empty() -> Self {
        Self {
            rows: [Projection::EMPTY; MAX_PROJECTIONS],
        }
    }
}

#[gkostd::link_section(".capacity_state")]
static TABLE: SingleHartCell<GrantTable> = SingleHartCell::new(GrantTable {
    rows: [GrantRow::UNPUBLISHED; MAX_GRANTS],
    count: 0,
});
// Rows beyond this high-water mark have never been live. Keep the table
// layout unchanged for same-build diagnostic observation.
static PROJECTION_USED: SingleHartCell<usize> = SingleHartCell::new(0);
static PROJECTIONS: SingleHartCell<ProjectionTable> = SingleHartCell::new(ProjectionTable {
    rows: [Projection::UNPUBLISHED; MAX_PROJECTIONS],
});
#[gkostd::link_section(".capacity_state")]
static PUBLISH_IDS: PinnedBuffer<[u32; MAX_GRANTS]> = PinnedBuffer::new([0; MAX_GRANTS]);
#[gkostd::link_section(".capacity_state")]
static INVALID_PROJECTIONS: PinnedBuffer<[usize; MAX_PROJECTIONS]> = PinnedBuffer::new([0; MAX_PROJECTIONS]);
/// Parallel to GrantID: named slot, or [`BOUND_STATE_KEY_NONE`]. Not on the observation row.
#[gkostd::link_section(".capacity_state")]
static GRANT_KEYS: LocalArray<u32, MAX_GRANTS> = LocalArray::new([0; MAX_GRANTS]);
/// Kernel-private natural-ownership authority, parallel to GrantID.
///
/// This is deliberately not a Grant rights bit and never enters the public
/// Grant observation row. Only object import/create and an ownership-moving
/// transition may set it.
#[gkostd::link_section(".capacity_state")]
static GRANT_CARRIES_OWNERSHIP: LocalArray<u8, MAX_GRANTS> = LocalArray::new([0; MAX_GRANTS]);

const MAX_PENDING: usize = kernel_abi::shared::suite::stable_v1::resource_budget::PENDING_GRANTS as usize;
const MAX_BORROWS: usize = kernel_abi::shared::suite::stable_v1::resource_budget::ACTIVE_BORROWS as usize;

#[derive(Clone, Copy)]
#[repr(C)]
struct PendingSlot {
    parent_grant: u32,
    object_id: u32,
    requested_rights: u32,
    policy_id: u32,
    bound_state_key: u32,
    /// Caller frame that initiated this staged grant transition.
    ///
    /// `commit_staged_call` runs after the child context has been installed,
    /// so querying the then-current frame would attribute the ownership
    /// material to the receiver instead of the source caller.
    source_frame_id: u32,
    envelope_off: u32,
    child_rights: u32,
    /// M is prepared with L and is never recomputed during publication/return.
    mapping_rights: u32,
    parent_action: ParentAction,
    receiver: ReceiverScope,
    child_grant: u32,
}

impl PendingSlot {
    const EMPTY: Self = Self {
        parent_grant: GRANT_ID_NONE,
        object_id: 0,
        requested_rights: 0,
        policy_id: POLICY_ID_NONE,
        bound_state_key: BOUND_STATE_KEY_NONE,
        source_frame_id: FRAME_ID_ROOT,
        envelope_off: 0,
        child_rights: 0,
        mapping_rights: 0,
        parent_action: ParentAction::Keep,
        receiver: ReceiverScope::Frame,
        child_grant: GRANT_ID_NONE,
    };
}

// Same-build lifecycle observers inspect the staged candidate before Grant
// publication, including calls with no serialized Hook input.
#[repr(C)]
struct PendingCall {
    slots: [PendingSlot; MAX_PENDING],
    count: u32,
}

const _: () = assert!(core::mem::size_of::<PendingSlot>() == 48);
const _: () = assert!(core::mem::offset_of!(PendingSlot, child_rights) == 28);
const _: () = assert!(core::mem::offset_of!(PendingSlot, parent_action) == 36);
const _: () = assert!(core::mem::offset_of!(PendingCall, count) == MAX_PENDING * core::mem::size_of::<PendingSlot>());
const _: () = assert!(core::mem::size_of::<PendingCall>() == MAX_PENDING * core::mem::size_of::<PendingSlot>() + 4);

impl PendingCall {
    const fn empty() -> Self {
        Self {
            slots: [PendingSlot::EMPTY; MAX_PENDING],
            count: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct Borrow {
    child_grant: u32,
    parent_grant: u32,
    action: ParentAction,
    child_frame: u32,
}

impl Borrow {
    const EMPTY: Self = Self {
        child_grant: GRANT_ID_NONE,
        parent_grant: GRANT_ID_NONE,
        action: ParentAction::Keep,
        child_frame: 0,
    };
}

struct BorrowTable {
    rows: [Borrow; MAX_BORROWS],
    count: u32,
}

impl BorrowTable {
    const fn empty() -> Self {
        Self {
            rows: [Borrow::EMPTY; MAX_BORROWS],
            count: 0,
        }
    }
}

static PENDING_WRITTEN: SingleHartCell<usize> = SingleHartCell::new(0);
static PENDING: SingleHartCell<PendingCall> = SingleHartCell::new(PendingCall::empty());
static BORROWS: SingleHartCell<BorrowTable> = SingleHartCell::new(BorrowTable::empty());
/// Child result bytes are frozen here while every RETURN_REF is validated and
/// resolved. The source user buffer is rewritten only after the complete set is
/// known to be valid, so a later slot cannot leave an earlier partial VIEW.
static RETURN_RESULT_BUF: PinnedBuffer<[u8; MAX_RETURN_BYTES as usize]> =
    PinnedBuffer::new([0; MAX_RETURN_BYTES as usize]);

#[cfg(test)]
static TEST_VIEW: SingleHartCell<u32> = SingleHartCell::new(1);
#[cfg(test)]
static TEST_TRACE_LEVEL: SingleHartCell<u32> = SingleHartCell::new(0);
#[cfg(test)]
static TEST_CLEAR_FAIL: SingleHartCell<bool> = SingleHartCell::new(false);
#[cfg(test)]
static TEST_CLEAR_TOKEN: SingleHartCell<u32> = SingleHartCell::new(0);
#[cfg(test)]
static TEST_MEMORY_WRITES: SingleHartCell<(u32, u32, bool)> = SingleHartCell::new((0, 0, false));

#[cfg(test)]
static TEST_FULL_PUBLICATIONS: SingleHartCell<u32> = SingleHartCell::new(0);

const STAMP_PID_CAP: usize = kernel_abi::shared::suite::stable_v1::resource_budget::ACTIVE_SLOTS as usize + 1;
const STAMP_DOMAIN_CAP: usize = kernel_abi::shared::suite::stable_v1::resource_budget::LOADED_DOMAINS as usize;
const STAMP_FRAME_CAP: usize = FRAME_HISTORY_CAPACITY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ViewGrantStamp {
    view_id: u32,
    domain_id: u32,
    frame_id: u32,
    domain: u32,
    frame: u32,
}

impl ViewGrantStamp {
    const UNSET: Self = Self {
        view_id: 0,
        domain_id: 0,
        frame_id: 0,
        domain: 0,
        frame: 0,
    };

    fn is_unset(self) -> bool {
        self.domain == 0 && self.frame == 0
    }
}

/// Per-domain / per-frame GrantEpoch. `0` is UNSET only.  Object deletion
/// consumes and revokes the owning Grant through the same subject-specific
/// path; it must not invalidate every unrelated view through a global epoch.
static DOMAIN_EPOCH: LocalArray<u32, STAMP_DOMAIN_CAP> = LocalArray::new([1; STAMP_DOMAIN_CAP]);
static FRAME_EPOCH: LocalArray<u32, STAMP_FRAME_CAP> = LocalArray::new([1; STAMP_FRAME_CAP]);
// Derived physical publication revisions, never a second Grant authority.
// Colliding view buckets cause a conservative miss; counters never wrap.
static PROJECTION_REVISION: SingleHartCell<[u64; STAMP_PID_CAP]> = SingleHartCell::new([1; STAMP_PID_CAP]);

#[derive(Clone, Copy)]
pub(crate) struct ResumeGrantFacts {
    stamp: ViewGrantStamp,
    projection_revision: u64,
}

pub(crate) fn resume_facts(pid: u32, view: u32) -> Option<ResumeGrantFacts> {
    let stamp = read_view_stamp(pid);
    if stamp.is_unset() || stamp != wanted_stamp_for_pid(pid) || view == 0 || stamp.view_id != view {
        return None;
    }
    Some(ResumeGrantFacts {
        stamp,
        projection_revision: PROJECTION_REVISION.with(|r| r[pid_stamp_index(pid)]),
    })
}

#[cfg(test)]
pub(crate) fn resume_facts_match(pid: u32, view: u32, facts: ResumeGrantFacts) -> bool {
    view != 0
        && facts.stamp.view_id == view
        && read_view_stamp(pid) == facts.stamp
        && wanted_stamp_for_pid(pid) == facts.stamp
        && PROJECTION_REVISION.with(|r| r[pid_stamp_index(pid)]) == facts.projection_revision
}

fn note_projection_change(pid: u32) {
    PROJECTION_REVISION.with_mut(|r| {
        let entry = &mut r[pid_stamp_index(pid)];
        *entry = entry.checked_add(1).expect("projection revision exhausted");
    });
}

/// Per-row accessors keep the bounded history in static single-hart storage.
fn grant_count() -> u32 {
    TABLE.with(|table| table.count)
}

fn set_grant_count(n: u32) {
    TABLE.with_mut(|table| table.count = n);
}

fn read_proj_row(i: usize) -> Projection {
    if i >= PROJECTION_USED.get() || i >= MAX_PROJECTIONS {
        return Projection::EMPTY;
    }
    PROJECTIONS.with(|table| table.rows[i])
}

#[cfg(test)]
fn write_proj_row(i: usize, row: Projection) {
    let old = read_proj_row(i);
    // Unit fixtures may use synthetic ViewIDs. Production publication carries
    // the already-resolved slot and never performs this reverse lookup.
    let pid = if old.live() {
        projections::slot(i)
    } else {
        views::slot(row.view_id).unwrap_or(row.view_id % STAMP_PID_CAP as u32)
    };
    replace_proj_row(i, old, row, pid);
}

fn write_proj_row_at(i: usize, row: Projection, pid: u32) {
    replace_proj_row(i, read_proj_row(i), row, pid);
}

/// A freshly admitted free row needs no old-record comparison or unlink pass.
fn insert_proj_row(i: usize, row: Projection, pid: u32) {
    debug_assert!(!read_proj_row(i).live());
    projections::insert(i, row, pid);
    PROJECTIONS.with_mut(|table| table.rows[i] = row);
    PROJECTION_USED.with_mut(|end| *end = (*end).max(i + 1));
    note_projection_change(pid);
}

/// Callers have already selected/read this live row. Unlinking returns its
/// indexed slot, avoiding a second row read and repeated slot lookup.
fn remove_proj_row(i: usize, row: Projection) {
    debug_assert!(row.live());
    let pid = projections::remove(i, row);
    PROJECTIONS.with_mut(|table| table.rows[i] = Projection::EMPTY);
    note_projection_change(pid);
}

/// Execution-interval state does not change membership, permissions or the
/// projection revision. Callers already selected this live projection.
fn set_projection_epoch(i: usize, epoch: u32) {
    PROJECTIONS.with_mut(|table| table.rows[i].epoch_id = epoch);
}

fn replace_proj_row(i: usize, old: Projection, row: Projection, pid: u32) {
    if old != row {
        // Epoch provenance is execution-interval state, not installed mapping
        // state. All identity, range and MappingRights changes still invalidate.
        if old.grant_id != row.grant_id
            || old.object_id != row.object_id
            || old.view_id != row.view_id
            || old.va != row.va
            || old.page_count != row.page_count
            || old.mapping_rights != row.mapping_rights
        {
            let old_pid = if old.live() { projections::slot(i) } else { 0 };
            if old.live() {
                note_projection_change(old_pid);
            }
            if row.live() && (!old.live() || old_pid != pid) {
                note_projection_change(pid);
            }
        }
        projections::replace(i, old, row, pid);
        PROJECTIONS.with_mut(|table| table.rows[i] = row);
        if row.live() {
            PROJECTION_USED.with_mut(|end| *end = (*end).max(i + 1));
        }
    }
}

fn find_proj(grant_id: u32, view_id: u32) -> Option<usize> {
    if grant_id == GRANT_ID_NONE || grant_id as usize >= MAX_GRANTS || view_id == 0 {
        return None;
    }
    projections::grant(grant_id).find(|&i| read_proj_row(i).view_id == view_id)
}

fn find_read_projection(object: u32, view: u32) -> Option<usize> {
    projections::object(object).find(|&i| {
        let row = read_proj_row(i);
        row.view_id == view && row.mapping_rights == GRANT_READ
    })
}

fn projected_on_view(grant: u32, row: &GrantRow, view: u32) -> bool {
    // The ordinary single-source case keeps its direct Grant index lookup.
    // Only a nonrepresentative R alias resolves the shared object mapping.
    if find_proj(grant, view).is_some() {
        return true;
    }
    if row.mapping_rights == GRANT_READ {
        find_read_projection(row.rec.object_id, view).is_some_and(|index| {
            views::with_stamp(projections::slot(index), |binding| match row.rec.subject_kind {
                GRANT_SUBJECT_DOMAIN => row.rec.subject_id == binding.domain_id,
                GRANT_SUBJECT_FRAME => row.rec.subject_id == binding.frame_id,
                _ => false,
            })
        })
    } else {
        false
    }
}
fn alloc_proj() -> Option<usize> {
    projections::allocate()
}

#[cfg(test)]
fn read_proj(grant_id: u32) -> Projection {
    if grant_id == GRANT_ID_NONE {
        return Projection::EMPTY;
    }
    for i in 0..PROJECTION_USED.get() {
        let r = read_proj_row(i);
        if r.live() && r.grant_id == grant_id {
            return r;
        }
    }
    Projection::EMPTY
}

#[cfg(test)]
fn grant_projected_on_view(grant_id: u32, view_id: u32) -> bool {
    find_proj(grant_id, view_id).is_some()
        || read_grant(grant_id)
            .is_some_and(|row| row.rec.status == GRANT_STATUS_ACTIVE && projected_on_view(grant_id, &row, view_id))
}

fn read_grant(grant_id: u32) -> Option<GrantRow> {
    let mut row = TABLE.with(|table| (grant_id < table.count).then(|| table.rows[grant_id as usize]))?;
    row.rec.status = authority::effective_status(grant_id, row.rec.status);
    Some(row)
}

/// Status-only callers do not need a 52-byte Grant copy. History count is
/// admitted on insertion; GRANT_ID_NONE is outside that monotonic prefix.
fn grant_status(grant_id: u32) -> Option<u32> {
    let local = TABLE.with(|table| (grant_id < table.count).then(|| table.rows[grant_id as usize].rec.status))?;
    Some(authority::effective_status(grant_id, local))
}

fn write_grant(grant_id: u32, row: GrantRow) {
    if grant_id == GRANT_ID_NONE || (grant_id as usize) >= MAX_GRANTS {
        return;
    }
    TABLE.with_mut(|table| table.rows[grant_id as usize] = row);
}

#[cfg(test)]
fn load() -> GrantTable {
    TABLE.get()
}

#[cfg(test)]
fn store(t: GrantTable) {
    TABLE.set(t);
}

#[cfg(test)]
fn store_proj(t: ProjectionTable) {
    PROJECTION_USED.set(t.rows.iter().rposition(|row| row.live()).map_or(0, |i| i + 1));
    PROJECTIONS.set(t);
    projections::reset();
    for i in 0..PROJECTION_USED.get() {
        let row = t.rows[i];
        if row.live() {
            let pid = views::slot(row.view_id).unwrap_or(row.view_id % STAMP_PID_CAP as u32);
            projections::replace(i, Projection::EMPTY, row, pid);
        }
    }
}

#[cfg(test)]
fn row_mut(t: &mut GrantTable, grant_id: u32) -> Option<&mut GrantRow> {
    if grant_id == GRANT_ID_NONE || grant_id >= t.count || (grant_id as usize) >= MAX_GRANTS {
        return None;
    }
    Some(&mut t.rows[grant_id as usize])
}

/// Resolve `grant_id` → `object_id` for any retained row (including Consumed).
#[inline]
#[cfg(test)]
pub fn lookup_object(grant_id: u32) -> Option<u32> {
    read_grant(grant_id).map(|r| r.rec.object_id)
}

/// Cover every physical page of a logical object.  V1 never narrows a Grant
/// to an interior byte range: `ObjectID` is the only authorization atom.
fn covering_pages(arena_base: u32, arena_len: u32, logical_len: u32) -> Option<(u32, u32)> {
    if logical_len == 0 || arena_len == 0 || arena_len % PAGE_SIZE != 0 {
        return None;
    }
    let arena_end = arena_base.checked_add(arena_len)?;
    let logical_end = arena_base.checked_add(logical_len)?;
    if logical_end > arena_end {
        return None;
    }
    Some((arena_base, arena_len / PAGE_SIZE))
}

fn apply_user_transfer(
    clears: &[crate::hcall::ObjectProjectionClear],
    view_id: u32,
    va: u32,
    pages: u32,
    writable: bool,
) -> Result<(), GrantError> {
    #[cfg(test)]
    {
        let _ = (clears, view_id, va, pages, writable);
        if TEST_CLEAR_FAIL.get() {
            return Err(GrantError::View);
        }
        TEST_MEMORY_WRITES.with_mut(|calls| {
            calls.0 += 1;
            calls.2 = writable;
        });
        return Ok(());
    }
    #[cfg(not(test))]
    crate::hcall::transfer_object_user_pages(clears, view_id, va, pages, writable).map_err(|_| GrantError::View)
}

fn apply_user_clear(view_id: u32, va: u32, pages: u32) -> Result<u32, GrantError> {
    #[cfg(test)]
    {
        let _ = (view_id, va, pages);
        if TEST_CLEAR_FAIL.get() {
            return Err(GrantError::View);
        }
        TEST_MEMORY_WRITES.with_mut(|calls| calls.1 += 1);
        return Ok(TEST_CLEAR_TOKEN.get());
    }
    #[cfg(not(test))]
    crate::hcall::clear_object_user_pages(view_id, va, pages).map_err(|_| GrantError::View)
}

fn bump_epoch(slot: &mut u32) -> Result<(), GrantError> {
    if *slot == u32::MAX {
        return Err(GrantError::Epoch);
    }
    let next = slot.wrapping_add(1);
    if next == 0 {
        return Err(GrantError::Epoch);
    }
    *slot = next;
    Ok(())
}

fn domain_epoch_index(handle: u32) -> usize {
    handle as usize
}

fn frame_epoch_index(frame_id: u32) -> usize {
    frame_id as usize
}

fn bump_subject(kind: u32, subject_id: u32) -> Result<(), GrantError> {
    match kind {
        GRANT_SUBJECT_DOMAIN => {
            let i = domain_epoch_index(subject_id);
            let mut epoch = DOMAIN_EPOCH.get(i);
            bump_epoch(&mut epoch)?;
            DOMAIN_EPOCH.set(i, epoch);
            Ok(())
        }
        GRANT_SUBJECT_FRAME => {
            let i = frame_epoch_index(subject_id);
            let mut epoch = FRAME_EPOCH.get(i);
            bump_epoch(&mut epoch)?;
            FRAME_EPOCH.set(i, epoch);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn stamp_pid() -> u32 {
    let pid = crate::pmp::current_active_pid();
    if pid != 0 {
        return pid;
    }
    #[cfg(test)]
    {
        return TEST_VIEW.get();
    }
    #[cfg(not(test))]
    {
        1
    }
}

fn pid_stamp_index(pid: u32) -> usize {
    pid as usize
}

fn read_view_stamp(pid: u32) -> ViewGrantStamp {
    views::with_stamp(pid, |stamp| *stamp)
}

fn write_view_stamp(pid: u32, stamp: ViewGrantStamp) {
    views::with_stamp_mut(pid, |old| *old = stamp);
}

/// A synchronous, fully handled local mutation can advance an already checked
/// view. This is not a permission to certify an arbitrary stale view.
pub(crate) struct LocalProjectionUpdate(ViewGrantStamp);

/// Facts scoped to one synchronous, known builtin with an empty admitted hook
/// chain. Not a SavedReturn, not Copy, and never stored in a global cache.
pub(crate) struct CurrentKcall {
    pid: u32,
    view: u32,
    frame: u32,
    domain: u32,
    import_gen: u32,
}

impl CurrentKcall {
    pub(crate) fn begin(request: &crate::execution_profile::AdmittedKCallRequest, call_id: u32) -> Option<Self> {
        if !request.has_empty_hooks_for(call_id) {
            return None;
        }
        let pid = crate::pmp::current_active_pid();
        if pid == 0 {
            return None;
        }
        let stamp = read_view_stamp(pid);
        if !stamp_identity_matches(stamp, pid) || stamp != stamp.current_epochs() {
            return None;
        }
        let import_gen = crate::slot_context::binding_generation(pid, stamp.view_id)?;
        Some(Self {
            pid,
            view: stamp.view_id,
            frame: stamp.frame_id,
            domain: stamp.domain_id,
            import_gen,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    pub(crate) fn frame(&self) -> u32 {
        self.frame
    }
    pub(crate) fn domain(&self) -> u32 {
        self.domain
    }

    /// Consume only after the selected handler and its output writes succeed.
    /// Known handlers cannot invoke unknown modules, switch frames or rebuild
    /// Views. The return boundary still verifies the target and trap lifetime.
    pub(crate) fn consume_completed(&mut self) -> Result<(), ()> {
        // Consuming the local trap generation makes this proof unusable again,
        // including on a failed binding check. No global proof state is added.
        let generation = core::mem::replace(&mut self.import_gen, 0);
        if generation == 0
            || crate::pmp::current_active_pid() != self.pid
            || view_id_for_pid(self.pid) != self.view
            || crate::frame_table::slot_frame(self.pid) != self.frame
            || crate::slot_context::binding_generation(self.pid, self.view) != Some(generation)
        {
            return Err(());
        }
        views::clean(self.pid);
        let domain = DOMAIN_EPOCH.get(domain_epoch_index(self.domain));
        let frame = FRAME_EPOCH.get(frame_epoch_index(self.frame));
        views::with_stamp_mut(self.pid, |stamp| {
            if stamp.domain != domain {
                stamp.domain = domain;
            }
            if stamp.frame != frame {
                stamp.frame = frame;
            }
        });
        Ok(())
    }
}

/// Reuse only the identity already established by successful convergence.
/// Frame IDs are transaction-monotonic; their contract and the boot-sealed
/// ContractTable are immutable. Slot/view reuse must still miss this proof.
/// This uses the existing stamp, not another cache or a new authority source.
fn stamp_identity_matches(stamp: ViewGrantStamp, pid: u32) -> bool {
    stamp.view_id != 0
        && stamp.domain_id != u32::MAX
        && stamp.view_id == view_id_for_pid(pid)
        && stamp.frame_id == crate::frame_table::slot_frame(pid)
}

impl ViewGrantStamp {
    fn current_epochs(mut self) -> Self {
        self.domain = DOMAIN_EPOCH.get(domain_epoch_index(self.domain_id));
        self.frame = FRAME_EPOCH.get(frame_epoch_index(self.frame_id));
        self
    }
}

pub(crate) fn begin_local_projection_update() -> Option<LocalProjectionUpdate> {
    let pid = stamp_pid();
    let verified = read_view_stamp(pid);
    (stamp_identity_matches(verified, pid) && verified == verified.current_epochs())
        .then_some(LocalProjectionUpdate(verified))
}

impl LocalProjectionUpdate {
    /// The caller has completed all authorization and projection changes of
    /// this synchronous operation. Consume its verified identity; failed
    /// operations never advance the stamp and unknown changes still converge.
    pub(crate) fn complete(self) {
        let pid = stamp_pid();
        if stamp_identity_matches(self.0, pid) {
            views::clean(pid);
            write_view_stamp(pid, self.0.current_epochs());
        }
    }
}

fn current_wanted_stamp() -> ViewGrantStamp {
    wanted_stamp_for_pid(stamp_pid())
}

fn wanted_stamp_for_pid(pid: u32) -> ViewGrantStamp {
    let frame = crate::frame_table::slot_frame(pid);
    let domain = domain_subject_for_frame(frame).unwrap_or(u32::MAX);
    ViewGrantStamp {
        view_id: view_id_for_pid(pid),
        domain_id: domain,
        frame_id: frame,
        domain: 0,
        frame: 0,
    }
    .current_epochs()
}

/// The normal activation boundary consumes the already published identity and
/// authorization facts in place. Do not rebuild/copy a wanted stamp merely to
/// compare it with this one. A miss takes the full convergence path.
#[inline(always)]
pub(crate) fn current_view_is_converged() -> bool {
    let pid = stamp_pid();
    views::with_stamp(pid, |stamp| {
        stamp_identity_matches(*stamp, pid)
            && stamp.domain == DOMAIN_EPOCH.get(domain_epoch_index(stamp.domain_id))
            && stamp.frame == FRAME_EPOCH.get(frame_epoch_index(stamp.frame_id))
    })
}

fn tx_trace_level() -> u32 {
    #[cfg(test)]
    {
        return TEST_TRACE_LEVEL.get();
    }
    #[cfg(not(test))]
    {
        crate::execution_profile::trace_level()
    }
}

fn maybe_strip_effect_parent(g: &mut GrantRow) {
    if effective_trace_level(tx_trace_level()) <= TRACE_LEVEL_EFFECT {
        // EFFECT deliberately drops Grant lineage.  Keep the public history row
        // canonical as well: a missing parent is paired with ParentAction::None.
        g.rec.parent_grant_id = GRANT_ID_NONE;
        g.rec.parent_action = GRANT_PARENT_NONE;
    }
}

fn mark_status(grant_id: u32, status: u32) -> Result<(), GrantError> {
    // No policy, Host call or USER execution inside this publication. Mutate
    // the retained record in place instead of copying and validating it twice.
    TABLE.with_mut(|table| {
        if grant_id >= table.count {
            return Ok(());
        }
        let g = &mut table.rows[grant_id as usize];
        let old = authority::effective_status(grant_id, g.rec.status);
        if old == kernel_abi::gate::GRANT_STATUS_REVOKED {
            return Ok(());
        }
        if status == GRANT_STATUS_CONSUMED {
            maybe_strip_effect_parent(g);
        }
        if old != status {
            crate::write_epoch::invalidate_resume(grant_id);
            authority::change(grant_id, old, status, g.mapping_rights, g.rec.rights);
            views::changed(g.rec.subject_kind, g.rec.subject_id, g.rec.object_id);
            bump_subject(g.rec.subject_kind, g.rec.subject_id)?;
        }
        g.rec.status = status;
        Ok(())
    })
}

// The single-hart MEMORY call cannot alter Kernel projections or the epoch log.
// Replay the same actual-prefix selection after its atomic response; no second
// maximum-capacity source table or stack temporary is needed.
fn capture_projection_writes(
    view: u32,
    selection: impl Iterator<Item = usize> + Clone,
    close: bool,
) -> Result<(), GrantError> {
    #[cfg(not(test))]
    let mut count = 0usize;
    for i in selection.clone() {
        let row = read_proj_row(i);
        if !row.live() || row.epoch_id == EPOCH_NONE || (view != 0 && view != row.view_id) {
            continue;
        }
        let (proof, frame) = crate::write_epoch::capture_source(row.epoch_id, row.grant_id, row.object_id)
            .map_err(|_| GrantError::Epoch)?;
        #[cfg(test)]
        {
            let _ = (proof, frame);
            if close {
                crate::write_epoch::close(row.epoch_id).map_err(|_| GrantError::Epoch)?;
                set_projection_epoch(i, EPOCH_NONE);
            }
        }
        #[cfg(not(test))]
        {
            let _ = proof;
            crate::hcall::stage_object_dirty_capture(
                count,
                row.view_id,
                row.va,
                row.page_count,
                row.object_id,
                row.grant_id,
                frame,
            );
            count += 1;
        }
    }
    #[cfg(not(test))]
    {
        crate::hcall::capture_object_user_pages(count).map_err(|_| GrantError::View)?;
        let mut output = 0;
        for index in selection {
            let row = read_proj_row(index);
            if !row.live() || row.epoch_id == EPOCH_NONE || (view != 0 && view != row.view_id) {
                continue;
            }
            let (proof, _) = crate::write_epoch::capture_source(row.epoch_id, row.grant_id, row.object_id)
                .map_err(|_| GrantError::Epoch)?;
            crate::write_epoch::record_capture(proof, crate::hcall::captured_object_dirty_handle(output), close)
                .map_err(|_| GrantError::Epoch)?;
            output += 1;
            if close {
                set_projection_epoch(index, EPOCH_NONE);
            }
        }
    }
    Ok(())
}

/// End the caller's execution interval before another frame can run. Retaining
/// its PTEs does not keep its write provenance open while the child executes.
pub(crate) fn suspend_view(pid: u32) -> Result<(), GrantError> {
    let view = view_id_for_pid(pid);
    if view == 0 {
        return Err(GrantError::View);
    }
    // Every projected write interval comes from this append-only log. Before
    // its first entry there is nothing to close; view validation still applies.
    // A nonempty log is not proof that this view has no interval to close.
    if crate::write_epoch::count() == 0 {
        return Ok(());
    }
    close_slot_projection_intervals(pid, view)
}

fn close_slot_projection_intervals(pid: u32, view: u32) -> Result<(), GrantError> {
    capture_projection_writes(view, projections::for_slot(pid), true)
}

/// Revalidate this exact frame's retained rows before permitting USER. Grant
/// epoch changes do not imply a PTE change: valid final mappings are reused.
pub fn converge_grant_view() -> Result<(), GrantError> {
    let pid = stamp_pid();
    let wanted = current_wanted_stamp();
    if wanted.view_id == 0 || wanted.domain_id == u32::MAX {
        return Err(GrantError::BadSlot);
    }
    let last = read_view_stamp(pid);
    if last == wanted {
        return Ok(());
    }
    views::bind(pid, wanted.view_id, wanted.domain_id, wanted.frame_id);
    if last.is_unset() || last.view_id != wanted.view_id || last.frame_id != wanted.frame_id {
        // Only actual authority of a new activation; no Grant history traversal.
        authority::for_subject(GRANT_SUBJECT_DOMAIN, wanted.domain_id, |id| {
            // Closed families are removed from this operational index. Do not
            // repeat the family lookup used for untrusted/historical GrantIDs.
            let g = TABLE.with(|t| t.rows[id as usize]);
            if g.rec.status == GRANT_STATUS_ACTIVE {
                views::changed(GRANT_SUBJECT_FRAME, wanted.frame_id, g.rec.object_id);
            }
        });
        authority::for_subject(GRANT_SUBJECT_FRAME, wanted.frame_id, |id| {
            let g = TABLE.with(|t| t.rows[id as usize]);
            if g.rec.status == GRANT_STATUS_ACTIVE {
                views::changed(GRANT_SUBJECT_FRAME, wanted.frame_id, g.rec.object_id);
            }
        });
    }
    while let Some(object) = views::first_dirty(pid) {
        converge_object(pid, wanted, object)?;
        views::clean_object(pid, object);
    }
    restore_bound_write_intervals(pid, wanted.view_id, wanted.frame_id)?;
    write_view_stamp(pid, wanted);
    Ok(())
}

/// One object delta, at a boundary with USER stopped. Fold the mapping union
/// into the required live-source traversal, without a second cached total.
/// No policy invocation or repeated object-range validation.
fn converge_object(pid: u32, view: ViewGrantStamp, object: u32) -> Result<(), GrantError> {
    #[cfg(test)]
    TEST_OBJECT_RECONCILIATIONS.with_mut(|n| *n += 1);
    let obj = object_table::get(object).ok_or(GrantError::UnknownObject)?;
    let pages = obj.arena.len / PAGE_SIZE;
    INVALID_PROJECTIONS.with_mut(|invalid| {
        PUBLISH_IDS.with_mut(|ids| {
            let mut before = 0;
            let mut removable = 0;
            let mut retained = [0u32; MAX_GRANTS.div_ceil(32)];
            let mut read_projection = false;
            for i in projections::object(object) {
                let row = read_proj_row(i);
                if row.view_id != view.view_id {
                    continue;
                }
                before |= row.mapping_rights;
                let usable = TABLE.with(|t| {
                    let g = &t.rows[row.grant_id as usize];
                    g.mapping_rights == row.mapping_rights
                        && match g.rec.subject_kind {
                            GRANT_SUBJECT_FRAME => g.rec.subject_id == view.frame_id,
                            GRANT_SUBJECT_DOMAIN => g.rec.subject_id == view.domain_id,
                            _ => false,
                        }
                        && authority::effective_status(row.grant_id, g.rec.status) == GRANT_STATUS_ACTIVE
                });
                if !usable {
                    invalid[removable] = i;
                    removable += 1;
                } else {
                    retained[row.grant_id as usize / 32] |= 1 << (row.grant_id % 32);
                    read_projection |= row.mapping_rights == GRANT_READ;
                }
            }
            let mut count = 0;
            let mut epochs = 0;
            let mut desired = 0;
            authority::for_view_object(view.domain_id, view.frame_id, object, |id| {
                let row = TABLE.with(|t| t.rows[id as usize]);
                if row.rec.status != GRANT_STATUS_ACTIVE {
                    return;
                }
                desired |= row.mapping_rights;
                if row.mapping_rights == GRANT_READ {
                    if read_projection {
                        return;
                    }
                    read_projection = true;
                }
                if retained[id as usize / 32] & (1 << (id % 32)) == 0 {
                    ids[count] = id;
                    count += 1;
                    epochs += usize::from(row.mapping_rights & GRANT_WRITE != 0);
                }
            });
            if count > removable + projections::available() {
                return Err(GrantError::TooMany);
            }
            let epoch_reservation = crate::write_epoch::prepare_open_many(epochs).map_err(|_| GrantError::Epoch)?;
            for &i in &invalid[..removable] {
                if read_proj_row(i).epoch_id != EPOCH_NONE {
                    capture_projection_writes(0, i..i + 1, true)?;
                }
            }
            if before != desired || views::needs_rebind(pid, object) {
                if desired == 0 {
                    apply_user_clear(view.view_id, obj.arena.base, pages)?;
                } else {
                    apply_user_transfer(&[], view.view_id, obj.arena.base, pages, desired & GRANT_WRITE != 0)?;
                }
            }
            for &i in &invalid[..removable] {
                remove_proj_row(i, read_proj_row(i));
            }
            ids[..count].sort_unstable();
            epoch_reservation.publish(|writer| {
                for &id in &ids[..count] {
                    let row = TABLE.with(|t| t.rows[id as usize]);
                    transition::install_prepared_projection(
                        id,
                        object,
                        row.mapping_rights,
                        view.view_id,
                        obj.arena.base,
                        pages,
                        view.frame_id,
                        pid,
                        writer,
                    );
                }
            });
            Ok(())
        })
    })
}

#[cfg(test)]
static TEST_OBJECT_RECONCILIATIONS: SingleHartCell<u32> = SingleHartCell::new(0);

pub fn converge_parent_resume() -> Result<(), GrantError> {
    if current_view_is_converged() {
        let pid = stamp_pid();
        restore_write_intervals(pid, view_id_for_pid(pid))
    } else {
        // Real authority changes retain the complete validation/publication
        // path, which also restores every writable interval before success.
        converge_grant_view()
    }
}

/// A matching authority/mapping proof alone is not permission to enter USER.
/// The existing per-view projection rows express any pending write interval.
pub(crate) fn resume_verified_intervals(
    parent: crate::call_frame::VerifiedParentIdentity<'_>,
    facts: &ResumeGrantFacts,
) -> Result<bool, GrantError> {
    let (pid, view, frame) = parent.binding();
    let stamp = &facts.stamp;
    // SavedReturn just checked this exact live pid/View/Frame and import
    // generation. Frame identity and its boot-sealed domain cannot change.
    // Mutable authority, installed stamp and mapping revision still must match.
    if view == 0
        || !is_assigned_frame_id(frame)
        || stamp.domain_id == u32::MAX
        || stamp.view_id != view
        || stamp.frame_id != frame
        || read_view_stamp(pid) != *stamp
        || DOMAIN_EPOCH.get(domain_epoch_index(stamp.domain_id)) != stamp.domain
        || FRAME_EPOCH.get(frame_epoch_index(frame)) != stamp.frame
        || PROJECTION_REVISION.with(|r| r[pid_stamp_index(pid)]) != facts.projection_revision
    {
        return Ok(false);
    }
    restore_bound_write_intervals(pid, view, frame)?;
    Ok(true)
}

fn restore_write_intervals(pid: u32, view: u32) -> Result<(), GrantError> {
    if pid != stamp_pid() || view == 0 || view_id_for_pid(pid) != view {
        return Err(GrantError::View);
    }
    let frame = crate::frame_table::slot_frame(pid);
    if !is_assigned_frame_id(frame) {
        return Err(GrantError::View);
    }
    restore_bound_write_intervals(pid, view, frame)
}

/// Both callers have checked their live target. An empty transaction log proves
/// there are no pending writable projections; a nonempty log requires the scan.
fn restore_bound_write_intervals(pid: u32, view: u32, frame: u32) -> Result<(), GrantError> {
    // No write epoch means no writable projection can be pending. This is
    // only an empty-log shortcut; a nonempty log never proves readiness.
    if crate::write_epoch::count() == 0 {
        return Ok(());
    }
    for i in projections::for_slot(pid) {
        let row = read_proj_row(i);
        if row.live() && row.view_id == view && row.mapping_rights & GRANT_WRITE != 0 && row.epoch_id == EPOCH_NONE {
            let epoch = crate::write_epoch::provenance_for_resume(row.grant_id, row.object_id, frame)
                .map_err(|_| GrantError::Epoch)?;
            set_projection_epoch(i, epoch);
        }
    }
    Ok(())
}

#[cfg(test)]
fn current_user_view() -> Result<u32, GrantError> {
    Ok(TEST_VIEW.get())
}

#[cfg(not(test))]
#[inline(always)]
fn current_user_view() -> Result<u32, GrantError> {
    let id = crate::hcall::active_user_view_id();
    if id == 0 {
        return Err(GrantError::View);
    }
    Ok(id)
}

#[cfg(test)]
fn view_id_for_pid(pid: u32) -> u32 {
    if pid == stamp_pid() {
        TEST_VIEW.get()
    } else if pid == 0 {
        1
    } else {
        pid
    }
}

#[cfg(not(test))]
fn view_id_for_pid(pid: u32) -> u32 {
    crate::hcall::view_id_for_pid(pid)
}

pub(crate) fn encode_view(grant_id: u32) -> Result<ObjectValueSlotV1, GrantError> {
    // This is encoding, not admission: callers already authorized the VIEW.
    // Status was never consumed here; do not resolve its family or copy history.
    let (object, mapping) = TABLE
        .with(|table| {
            (grant_id < table.count).then(|| {
                let g = &table.rows[grant_id as usize];
                (g.rec.object_id, g.mapping_rights)
            })
        })
        .ok_or(GrantError::NotFound)?;
    let Some(obj) = object_table::get(object) else {
        return Err(GrantError::UnknownObject);
    };
    Ok(ObjectValueSlotV1::view(
        grant_id,
        object,
        obj.arena.base,
        obj.logical_length,
        mapping,
    ))
}

/// Write `OBJECT_VALUE_VIEW` into the CREATE / CALL output buffer.
pub fn write_object_value_view(out_ptr: u32, out_cap: u32, grant_id: u32) -> i32 {
    let slot = match encode_view(grant_id) {
        Ok(s) => s,
        Err(e) => return status_for(e),
    };
    let bytes = slot.to_le_bytes();
    crate::kcall::wire::write_out_slice(out_ptr, out_cap, &bytes)
}

/// Publish only the executing frame's object permissions. Suspended views are
/// retained; every activation must first converge its own current authority.
pub fn publish_grant_projection(grant_id: u32) -> Result<(), GrantError> {
    publish_grant_projection_in_kcall(grant_id, None)
}

// Resolve the executing identity once. Both call sites then share publication;
// a verified KCALL still avoids frame/domain rediscovery.
pub(crate) fn publish_grant_projection_in_kcall(
    grant_id: u32,
    current: Option<&CurrentKcall>,
) -> Result<(), GrantError> {
    let (pid, view_id, frame, domain) = match current {
        Some(c) => (c.pid, c.view, c.frame, c.domain),
        None => (
            stamp_pid(),
            current_user_view()?,
            current_frame_id(),
            current_domain_subject().ok_or(GrantError::BadSlot)?,
        ),
    };
    let g = read_grant(grant_id).ok_or(GrantError::NotFound)?;
    if g.rec.status != GRANT_STATUS_ACTIVE
        || match g.rec.subject_kind {
            GRANT_SUBJECT_DOMAIN => g.rec.subject_id != domain,
            GRANT_SUBJECT_FRAME => g.rec.subject_id != frame,
            _ => true,
        }
    {
        return Err(GrantError::NotActive);
    }
    let object_id = g.rec.object_id;
    let obj = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    if obj.is_deleted() {
        return Err(GrantError::UnknownObject);
    }
    if g.mapping_rights & GRANT_READ == 0 {
        return Err(GrantError::NoRead);
    }
    let writable = g.mapping_rights & GRANT_WRITE != 0;
    let (va, pages) = covering_pages(obj.arena.base, obj.arena.len, obj.logical_length).ok_or(GrantError::View)?;
    views::bind(pid, view_id, domain, frame);
    let existing = if writable {
        find_proj(grant_id, view_id)
    } else {
        find_read_projection(object_id, view_id)
    };
    if let Some(index) = existing {
        let row = read_proj_row(index);
        if row.object_id == object_id
            && row.va == va
            && row.page_count == pages
            && row.mapping_rights == g.mapping_rights
        {
            if !writable && grant_status(row.grant_id) != Some(GRANT_STATUS_ACTIVE) {
                projections::reanchor_read(index, grant_id);
            }
            if writable && row.epoch_id == EPOCH_NONE {
                let epoch = crate::write_epoch::provenance_for_resume(grant_id, object_id, frame)
                    .map_err(|_| GrantError::Epoch)?;
                set_projection_epoch(index, epoch);
            }
            return Ok(());
        }
    }
    let index = existing.or_else(alloc_proj).ok_or(GrantError::TooMany)?;
    if writable && !crate::write_epoch::can_open() {
        return Err(GrantError::Epoch);
    }
    let old = read_proj_row(index);
    let mut before = None;
    let mut effective_writable = writable;
    for i in projections::object(object_id) {
        let row = read_proj_row(i);
        if row.live() && row.object_id == object_id && row.view_id == view_id && row.va == va && row.page_count == pages
        {
            before = Some(before.unwrap_or(false) || row.mapping_rights & GRANT_WRITE != 0);
            if i != index {
                effective_writable |= row.mapping_rights & GRANT_WRITE != 0;
            }
        }
    }
    // One known replacement needs at most one old range CLEAR plus one SET.
    // No whole-table copy or general transaction planner is needed.
    let clear = crate::hcall::ObjectProjectionClear {
        view_id: old.view_id,
        va: old.va,
        pages: old.page_count,
    };
    if old.live() && old.epoch_id != EPOCH_NONE {
        capture_projection_writes(0, index..index + 1, false)?;
    }
    let changed_range = old.live() && (old.va != va || old.page_count != pages);
    if changed_range || before != Some(effective_writable) {
        let clears = if changed_range {
            core::slice::from_ref(&clear)
        } else {
            &[]
        };
        apply_user_transfer(clears, view_id, va, pages, effective_writable)?;
    }
    if old.live() && old.epoch_id != EPOCH_NONE {
        crate::write_epoch::close(old.epoch_id).map_err(|_| GrantError::Epoch)?;
    }
    let epoch_id = if writable {
        crate::write_epoch::open(grant_id, object_id, frame).map_err(|_| GrantError::Epoch)?
    } else {
        EPOCH_NONE
    };
    write_proj_row_at(
        index,
        Projection {
            grant_id,
            object_id,
            view_id,
            va,
            page_count: pages,
            mapping_rights: g.mapping_rights,
            epoch_id,
        },
        pid,
    );
    Ok(())
}

fn revoke_proj_index(idx: usize) -> Result<(), GrantError> {
    let row = read_proj_row(idx);
    if !row.live() {
        return Ok(());
    }
    let mut remaining = None;
    for i in projections::object(row.object_id) {
        let other = read_proj_row(i);
        if i != idx
            && other.live()
            && other.view_id == row.view_id
            && other.object_id == row.object_id
            && other.va == row.va
            && other.page_count == row.page_count
        {
            remaining = Some(remaining.unwrap_or(false) || other.mapping_rights & GRANT_WRITE != 0);
        }
    }
    if remaining.is_none() && row.epoch_id != EPOCH_NONE {
        // No other Grant retains this mapping. Keep capture and CLEAR in one
        // atomic Host transaction; publish the Kernel retirement only after its
        // validated response. The private proof still binds the exact source
        // and log generation, and record_capture checks receipt uniqueness.
        let (proof, frame) = crate::write_epoch::capture_source(row.epoch_id, row.grant_id, row.object_id)
            .map_err(|_| GrantError::Epoch)?;
        #[cfg(not(test))]
        let handle = crate::hcall::capture_and_clear_object_user_pages(
            row.view_id,
            row.va,
            row.page_count,
            row.object_id,
            row.grant_id,
            frame,
        )
        .map_err(|_| GrantError::View)?;
        #[cfg(test)]
        let handle = {
            let _ = frame;
            apply_user_clear(row.view_id, row.va, row.page_count)?;
            0
        };
        crate::write_epoch::record_capture(proof, handle, true).map_err(|_| GrantError::Epoch)?;
        remove_proj_row(idx, row);
        return Ok(());
    }
    if row.epoch_id != EPOCH_NONE {
        capture_projection_writes(0, idx..idx + 1, false)?;
    }
    match remaining {
        None => {
            apply_user_clear(row.view_id, row.va, row.page_count)?;
        }
        Some(false) if row.mapping_rights & GRANT_WRITE != 0 => {
            apply_user_transfer(&[], row.view_id, row.va, row.page_count, false)?;
        }
        _ => {}
    }
    if row.epoch_id != EPOCH_NONE {
        crate::write_epoch::close(row.epoch_id).map_err(|_| GrantError::Epoch)?;
    }
    remove_proj_row(idx, row);
    Ok(())
}

/// Revoke every live projection of `grant_id` (status change / Suspend / Consume).
pub fn revoke_grant_projection(grant_id: u32) -> Result<(), GrantError> {
    if grant_id == GRANT_ID_NONE {
        return Ok(());
    }
    for i in projections::grant(grant_id) {
        // A dormant view is corrected only when its subject resumes.
        let row = read_proj_row(i);
        if row.view_id != current_user_view()? {
            continue;
        }
        if row.mapping_rights == GRANT_READ {
            let stamp = read_view_stamp(projections::slot(i));
            if let Some(next) =
                authority::first_read_source(stamp.domain_id, stamp.frame_id, row.object_id, grant_id, None)
            {
                projections::reanchor_read(i, next);
                continue;
            }
        }
        revoke_proj_index(i)?;
    }
    Ok(())
}

/// Drop projections on one MemoryView without changing Grant status (child RETURN).
pub(crate) fn drop_projections_for_slot(pid: u32, view_id: u32) -> Result<(), GrantError> {
    if view_id == 0 {
        return Ok(());
    }
    close_slot_projection_intervals(pid, view_id)?;
    drop_closed_projections_for_slot(pid, view_id)
}

fn drop_closed_projections_for_slot(pid: u32, view_id: u32) -> Result<(), GrantError> {
    for i in projections::for_slot(pid) {
        let row = read_proj_row(i);
        if row.live() && row.view_id == view_id {
            revoke_proj_index(i)?;
        }
    }
    views::unbind_slot(pid);
    Ok(())
}

#[cfg(test)]
fn drop_projections_for_view(view: u32) -> Result<(), GrantError> {
    let pid = views::slot(view).unwrap_or(view % STAMP_PID_CAP as u32);
    drop_projections_for_slot(pid, view)
}

/// Publish Active grants that apply to the current slot (root boot / CREATE / 5d re-enter).
#[inline(never)]
#[cfg(test)]
pub fn publish_current_slot_grants() -> Result<(), GrantError> {
    #[cfg(test)]
    TEST_FULL_PUBLICATIONS.with_mut(|n| *n += 1);
    let pid = crate::pmp::current_active_pid();
    let frame = crate::frame_table::slot_frame(pid);
    // A member handle is not a Grant subject. Publishing by handle can expose
    // another domain's object whenever artifact sorting changes dense IDs.
    let domain = crate::frame_table::record(frame)
        .and_then(|r| crate::contract_table::domain_id_for_contract(r.contract_handle))
        .ok_or(GrantError::BadSlot)?;
    PUBLISH_IDS.with_mut(|ids| {
        let mut n = 0usize;
        for (kind, subject) in [(GRANT_SUBJECT_DOMAIN, domain), (GRANT_SUBJECT_FRAME, frame)] {
            authority::for_subject(kind, subject, |id| {
                if read_grant(id).is_some_and(|g| g.rec.status == GRANT_STATUS_ACTIVE) {
                    ids[n] = id;
                    n += 1;
                }
            });
        }
        ids[..n].sort_unstable();
        for id in ids[..n].iter().copied() {
            publish_grant_projection(id)?;
        }
        Ok(())
    })
}

/// Close every live projection (STAGE / fail-closed). Epoch dirty bits stay.
pub fn revoke_all_projections() -> Result<(), GrantError> {
    capture_projection_writes(0, 0..PROJECTION_USED.get(), true)?;
    for i in 0..PROJECTION_USED.get() {
        if read_proj_row(i).live() {
            revoke_proj_index(i)?;
        }
    }
    Ok(())
}

fn mint_root(
    object_id: u32,
    rights: u32,
    subject_kind: u32,
    subject_id: u32,
    receiver_domain: u32,
    carries_ownership: bool,
) -> Result<u32, GrantError> {
    if !grant_rights_ok(rights) || rights == 0 {
        return Err(GrantError::BadRights);
    }
    let Some(obj) = object_table::get(object_id) else {
        return Err(GrantError::UnknownObject);
    };
    if obj.is_deleted() {
        return Err(GrantError::UnknownObject);
    }
    let mapping_rights = crate::policy::type_authority::user_mapping(receiver_domain, obj.object_type_id, rights);
    if grant_count() as usize >= MAX_GRANTS {
        return Err(GrantError::TooMany);
    }
    Ok(insert_prepared_root(
        object_id,
        rights,
        mapping_rights,
        subject_kind,
        subject_id,
        carries_ownership,
        current_frame_id(),
    ))
}

fn insert_prepared_grant(row: GrantRow, owned: bool, family: Option<u32>) -> u32 {
    let next = grant_count();
    write_prepared_grant(next, row, owned, family);
    set_grant_count(next + 1);
    views::changed(row.rec.subject_kind, row.rec.subject_id, row.rec.object_id);
    bump_subject(row.rec.subject_kind, row.rec.subject_id).expect("bounded subject transition");
    next
}

/// Only an admitted range can use this entry. CALL keeps its local append
/// cursor and publishes the count/subject changes once at the end of the batch.
fn write_prepared_grant(id: u32, row: GrantRow, owned: bool, family: Option<u32>) {
    TABLE.with_mut(|table| table.rows[id as usize] = row);
    authority::insert(id, &row.rec, row.mapping_rights, family);
    GRANT_CARRIES_OWNERSHIP.set(id as usize, u8::from(owned));
}

/// Validate an explicit logical/mapping pair before publishing a bound root.
fn mint_root_with_mapping(
    object_id: u32,
    rights: u32,
    mapping_rights: u32,
    subject_kind: u32,
    subject_id: u32,
    carries_ownership: bool,
) -> Result<u32, GrantError> {
    if !grant_rights_ok(rights) || rights == 0 || !mapping_rights_allowed(rights, mapping_rights) {
        return Err(GrantError::BadRights);
    }
    let Some(obj) = object_table::get(object_id) else {
        return Err(GrantError::UnknownObject);
    };
    if obj.is_deleted() {
        return Err(GrantError::UnknownObject);
    }

    if grant_count() as usize >= MAX_GRANTS {
        return Err(GrantError::TooMany);
    }
    Ok(insert_prepared_root(
        object_id,
        rights,
        mapping_rights,
        subject_kind,
        subject_id,
        carries_ownership,
        current_frame_id(),
    ))
}

fn insert_prepared_root(
    object_id: u32,
    rights: u32,
    mapping_rights: u32,
    subject_kind: u32,
    subject_id: u32,
    owned: bool,
    frame: u32,
) -> u32 {
    insert_prepared_grant(
        prepared_root(object_id, rights, mapping_rights, subject_kind, subject_id, frame),
        owned,
        None,
    )
}

fn prepared_root(
    object_id: u32,
    rights: u32,
    mapping_rights: u32,
    subject_kind: u32,
    subject_id: u32,
    frame: u32,
) -> GrantRow {
    GrantRow {
        rec: GrantRecordV1 {
            parent_grant_id: GRANT_ID_NONE,
            object_id,
            subject_kind,
            subject_id,
            reserved0: 0,
            reserved1: 0,
            rights,
            status: GRANT_STATUS_ACTIVE,
            issued_by_frame_id: frame,
            policy_id: POLICY_ID_NONE,
            parent_action: GRANT_PARENT_NONE,
            reserved: 0,
        },
        mapping_rights,
    }
}

#[cfg(test)]
static TEST_OWNER_ACCESS_RIGHTS: SingleHartCell<u32> = SingleHartCell::new(GRANT_READ | GRANT_WRITE);

/// Resolve the natural-owner rights for an object's frozen Profile type.
/// Tests use an explicit Kernel-local value because host unit tests do not map
/// the fixed Profile page used by the RV32 guest.
fn owner_access_rights_for_object(object_id: u32) -> Result<u32, GrantError> {
    let object = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    owner_access_rights_for_type(object.object_type_id)
}

fn owner_access_rights_for_type(object_type_id: u32) -> Result<u32, GrantError> {
    #[cfg(not(test))]
    let rights = crate::execution_profile::object_owner_access_rights(object_type_id).ok_or(GrantError::BadRights)?;
    #[cfg(test)]
    let rights = {
        let _ = object_type_id;
        TEST_OWNER_ACCESS_RIGHTS.get()
    };
    if !grant_rights_ok(rights) {
        return Err(GrantError::BadRights);
    }
    Ok(rights)
}

#[cfg(test)]
fn set_test_owner_access_rights(rights: u32) {
    TEST_OWNER_ACCESS_RIGHTS.set(rights);
}

#[cfg(test)]
pub(crate) fn test_owner_access_rights() -> u32 {
    TEST_OWNER_ACCESS_RIGHTS.get()
}

/// Mint a BoundState-style domain root. `subject_id` is DomainID (Demo: contract handle).
#[cfg(test)]
pub fn mint_imported_root(object_id: u32, rights: u32) -> Result<u32, GrantError> {
    mint_root(object_id, rights, GRANT_SUBJECT_DOMAIN, 0, 0, true)
}

pub fn mint_bound_state_root(
    object_id: u32,
    rights: u32,
    domain: u32,
    bound_state_key: u32,
) -> Result<u32, GrantError> {
    use kernel_abi::selected_suite::kernel_config::{
        KERNEL_DOMAIN_CONFIG_BOUND_STATE_KEY, KERNEL_DOMAIN_CONFIG_OBJECT_TYPE_ID,
    };
    let owner_rights = owner_access_rights_for_object(object_id)?;
    if rights & !owner_rights != 0 {
        return Err(GrantError::BadRights);
    }
    let object = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    if object.object_type_id == KERNEL_DOMAIN_CONFIG_OBJECT_TYPE_ID {
        // Only the Host-verified BoundStateAccess may establish the system
        // configuration's writer. Sender inputs, child loans and transfers
        // still use user_mapping and cannot acquire this special authority.
        // Ordinary deployments cannot bind this object or declare its type.
        if bound_state_key != KERNEL_DOMAIN_CONFIG_BOUND_STATE_KEY
            || object.origin != object_table::ObjectOrigin::Imported
            || object.disposition != object_table::ObjectDisposition::Unchanged
        {
            return Err(GrantError::BadSlot);
        }
        return mint_root_with_mapping(
            object_id,
            rights,
            rights,
            GRANT_SUBJECT_DOMAIN,
            domain,
            rights == owner_rights,
        );
    }
    mint_root(
        object_id,
        rights,
        GRANT_SUBJECT_DOMAIN,
        domain,
        domain,
        rights == owner_rights,
    )
}

#[cfg(test)]
pub fn mint_root_argument_root(object_id: u32, rights: u32) -> Result<u32, GrantError> {
    mint_root_argument_in_domain(object_id, rights, domain_subject_for_frame(FRAME_ID_ROOT).unwrap_or(0))
}

/// Boot imports precede publication of the root Frame. Use the already
/// resolved root DomainID, never a missing-frame fallback or ContractHandle.
pub(crate) fn mint_root_argument_in_domain(object_id: u32, rights: u32, domain: u32) -> Result<u32, GrantError> {
    mint_root(object_id, rights, GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, domain, false)
}

/// Apply a genesis POLICY to Host-verified borrowed root authority before
/// publishing any Grant. Root input has no parent Grant or caller domain.
#[inline(never)]
pub fn mint_root_argument_policy(
    object_id: u32,
    rights: u32,
    policy_id: u32,
    contract_handle: u32,
    domain: u32,
    entry_id: u32,
    slot_index: u32,
) -> Result<u32, GrantError> {
    let object = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    let (config_ptr, config_len) = crate::entry_abi::resolved_policy_config(contract_handle, entry_id, slot_index)
        .ok_or(GrantError::PolicyDeny)?;
    let input = GrantPolicyInputV1 {
        source_kind: kernel_abi::wire::kernel_module::POLICY_SOURCE_ROOT_ARGUMENT,
        source_grant_id: kernel_abi::wire::kernel_module::INVALID_GRANT_ID,
        source_rights: rights,
        source_flags: 0,
        object_type_id: object.object_type_id,
        object_logical_length: object.logical_length,
        requested_rights: rights,
        caller_domain_id: u32::MAX,
        callee_domain_id: domain,
        callee_entry_id: entry_id,
        candidate_frame_id: FRAME_ID_ROOT,
        config_ptr,
        config_len,
    };
    let decision = crate::policy::module::invoke_grant_policy(policy_id, input, object_id)?;
    // invoke_grant_policy validates the fixed root receiver/parent rules and
    // the intersection of source and requested rights before returning.
    let id = mint_root_argument_in_domain(object_id, decision.child_rights, domain)?;
    let mut row = read_grant(id).ok_or(GrantError::NotFound)?;
    row.rec.policy_id = policy_id;
    write_grant(id, row);
    Ok(id)
}

/// Mint the adapter-verified natural owner for a root by-value argument.
///
/// Unlike a borrowed root argument this authority belongs to the selected
/// root protection domain and can therefore be consumed by a later
/// `LinearTransferPolicy` transition.
pub fn mint_root_argument_owner(object_id: u32, rights: u32, root_domain: u32) -> Result<u32, GrantError> {
    if rights != owner_access_rights_for_object(object_id)? {
        return Err(GrantError::BadRights);
    }
    mint_root(object_id, rights, GRANT_SUBJECT_DOMAIN, root_domain, root_domain, true)
}

/// Mint a CREATE root with the object's Profile-defined owner access rights.
///
/// Paper §3.4 / §8.2(15)(23): the object belongs to the protection domain, not the
/// creating frame. `source_frame_id` only selects which domain (contract handle).
#[cfg(test)]
pub fn mint_created_root(
    object_id: u32,
    source_frame_id: u32,
    current: Option<&CurrentKcall>,
) -> Result<u32, GrantError> {
    let object = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    Ok(prepare_created_root(
        object.object_type_id,
        owner_access_rights_for_type(object.object_type_id)?,
        source_frame_id,
        current,
        false,
        false,
    )?
    .publish(object_id, object.arena))
}

/// Single-hart CREATE admission, before backing or an object identity is published.
/// Fields are private so only a validated owner/mapping decision can be committed.
pub(crate) struct PreparedCreatedRoot {
    domain: u32,
    frame: u32,
    rights: u32,
    mapping_rights: u32,
    projection: Option<CreatedProjection>,
}

struct CreatedProjection {
    index: usize,
    pid: u32,
    view: u32,
    epochs: crate::write_epoch::PreparedEpochs,
}

impl PreparedCreatedRoot {
    /// Carry the admitted mapping into the same transaction that allocates and
    /// binds the fresh pages. Failure precedes Object/Grant/index publication.
    pub(crate) fn materialize(
        &self,
        arena: kernel_abi::layout::ArenaRangeV1,
        materialize: bool,
    ) -> Result<u32, GrantError> {
        #[cfg(test)]
        if let Some(p) = &self.projection {
            apply_user_transfer(
                &[],
                p.view,
                arena.base,
                arena.len / PAGE_SIZE,
                self.mapping_rights & GRANT_WRITE != 0,
            )?;
        }
        Ok(if materialize {
            crate::hcall::materialize_created_object(
                arena,
                self.projection.as_ref().map(|p| (p.view, self.mapping_rights)),
            )
        } else {
            1 // Unit-only synthetic span; production CREATE always materializes.
        })
    }

    pub(crate) fn mapping_rights(&self) -> u32 {
        self.mapping_rights
    }

    pub(crate) fn publish(self, object_id: u32, arena: kernel_abi::layout::ArenaRangeV1) -> u32 {
        // MEMORY cannot mint grants or run USER while this prepared decision is
        // held. Capacity, policy, rights and identity were admitted once.
        // CREATE owns a fresh, page-aligned arena range. There cannot be old
        // projections, grants from another subject, or an old write interval.
        let writable = self.mapping_rights & GRANT_WRITE != 0;
        let row = prepared_root(
            object_id,
            self.rights,
            self.mapping_rights,
            GRANT_SUBJECT_DOMAIN,
            self.domain,
            self.frame,
        );
        let id = TABLE.with_mut(|table| {
            let id = table.count;
            table.rows[id as usize] = row;
            table.count += 1;
            id
        });
        authority::publish(|index| index.insert_created(id, &row.rec, row.mapping_rights));
        GRANT_CARRIES_OWNERSHIP.set(id as usize, 1);
        bump_subject(GRANT_SUBJECT_DOMAIN, self.domain).expect("admitted CREATE domain");
        // This synchronous CREATE already installed its current USER mapping
        // in MEMORY. Only other views need to converge this new domain object.
        views::changed_except(
            GRANT_SUBJECT_DOMAIN,
            self.domain,
            object_id,
            self.projection.as_ref().map_or(0, |p| p.pid),
        );
        if let Some(p) = self.projection {
            views::bind(p.pid, p.view, self.domain, self.frame);
            let epoch_id = p.epochs.publish(|epochs| {
                if writable {
                    epochs.append(id, object_id, self.frame)
                } else {
                    EPOCH_NONE
                }
            });
            insert_proj_row(
                p.index,
                Projection {
                    grant_id: id,
                    object_id,
                    view_id: p.view,
                    va: arena.base,
                    page_count: arena.len / PAGE_SIZE,
                    mapping_rights: self.mapping_rights,
                    epoch_id,
                },
                p.pid,
            );
        }
        id
    }
}

pub(crate) fn prepare_created_root(
    object_type_id: u32,
    rights: u32,
    source_frame_id: u32,
    current: Option<&CurrentKcall>,
    user_projection: bool,
    admitted_user_create: bool,
) -> Result<PreparedCreatedRoot, GrantError> {
    if grant_count() as usize >= MAX_GRANTS {
        return Err(GrantError::TooMany);
    }
    let domain = if let Some(c) = current.filter(|c| c.frame == source_frame_id) {
        Some(c.domain)
    } else if source_frame_id == current_frame_id() {
        current_domain_subject()
    } else {
        domain_subject_for_frame(source_frame_id)
    }
    .ok_or(GrantError::BadSlot)?;
    if rights == 0 || !grant_rights_ok(rights) {
        return Err(GrantError::BadRights);
    }
    // Successful USER CREATE already proved membership in this domain's set.
    // Kernel-created objects still issue the caller's USER grant, not Kernel M.
    let mapping_rights = if admitted_user_create {
        rights
    } else {
        crate::policy::type_authority::user_mapping(domain, object_type_id, rights)
    };
    let projection = if user_projection && mapping_rights != 0 {
        let index = alloc_proj().ok_or(GrantError::TooMany)?;
        let epochs = crate::write_epoch::prepare_open_many(usize::from(mapping_rights & GRANT_WRITE != 0))
            .map_err(|_| GrantError::Epoch)?;
        let (pid, view) = match current {
            Some(c) => (c.pid, c.view),
            None => (stamp_pid(), current_user_view()?),
        };
        Some(CreatedProjection {
            index,
            pid,
            view,
            epochs,
        })
    } else {
        None
    };
    Ok(PreparedCreatedRoot {
        domain,
        frame: source_frame_id,
        rights,
        mapping_rights,
        projection,
    })
}

/// The object is already known to be live. Closed families are absent from
/// the object index. Select the lowest usable ID, as in Grant table order.
pub(crate) fn first_service_grant(object: u32, frame: u32) -> Option<u32> {
    let mut first = None;
    authority::for_object(object, |id| {
        if first.is_none_or(|old| id < old)
            && TABLE.with(|table| grant_usable_for_frame(&table.rows[id as usize], frame))
        {
            first = Some(id);
        }
    });
    first
}

/// Independent active readers conflict with a new writer, writers with either
/// kind of loan. This includes grants outside the requesting frame and domain.
pub(crate) fn service_loan_conflicts(object: u32, rights: u32) -> bool {
    let mut conflict = false;
    authority::for_object(object, |id| {
        if !conflict {
            conflict = TABLE.with(|table| {
                let row = &table.rows[id as usize].rec;
                row.status == GRANT_STATUS_ACTIVE && (rights | row.rights) & GRANT_WRITE != 0
            });
        }
    });
    conflict
}

/// Kernel-only system-state access after coin capability checks. Never publishes
/// a writable USER projection or grants natural ownership of shared state.
pub(crate) fn mint_service_frame_grant(object: u32, rights: u32, owned: bool) -> Result<u32, GrantError> {
    let (kind, subject) = if owned {
        (
            GRANT_SUBJECT_DOMAIN,
            current_domain_subject().ok_or(GrantError::BadSlot)?,
        )
    } else {
        (GRANT_SUBJECT_FRAME, current_frame_id())
    };
    let domain = if owned {
        subject
    } else {
        current_domain_subject().ok_or(GrantError::BadSlot)?
    };
    mint_root(object, rights, kind, subject, domain, owned)
}
/// Revalidate an existing derived loan after its parent loses write authority.
/// Revoke projections before attenuating logical and natural-owner rights.
pub(crate) fn attenuate_service_frame_grant(grant_id: u32, rights: u32, owned: bool) -> Result<(), GrantError> {
    let mut row = read_grant(grant_id).ok_or(GrantError::BadSlot)?;
    if rights == 0 || rights & !row.rec.rights != 0 {
        return Err(GrantError::BadRights);
    }
    let owned = owned && carries_ownership(grant_id);
    if row.rec.rights == rights && carries_ownership(grant_id) == owned {
        return Ok(());
    }
    revoke_grant_projection(grant_id)?;
    authority::change(
        grant_id,
        row.rec.status,
        GRANT_STATUS_SUSPENDED,
        row.mapping_rights,
        row.rec.rights,
    );
    authority::attenuate(grant_id, row.rec.rights, rights);
    row.rec.rights = rights;
    row.mapping_rights &= rights;
    authority::change(
        grant_id,
        GRANT_STATUS_SUSPENDED,
        row.rec.status,
        row.mapping_rights,
        row.rec.rights,
    );
    views::changed(row.rec.subject_kind, row.rec.subject_id, row.rec.object_id);
    write_grant(grant_id, row);
    GRANT_CARRIES_OWNERSHIP.set(grant_id as usize, u8::from(owned));
    bump_subject(row.rec.subject_kind, row.rec.subject_id)?;
    Ok(())
}

/// Whether one assigned Grant is the unique natural ownership authority.
///
/// Status is intentionally checked by the caller: a consumed owner remains
/// identifiable while DELETE/TRANSFER materials are projected.
pub fn carries_ownership(grant_id: u32) -> bool {
    if grant_id >= grant_count() {
        return false;
    }
    GRANT_CARRIES_OWNERSHIP.get(grant_id as usize) != 0
}

#[cfg(test)]
static TEST_DOMAIN_RESOLUTIONS: SingleHartCell<u32> = SingleHartCell::new(0);

fn domain_subject_for_frame(frame_id: u32) -> Option<u32> {
    #[cfg(test)]
    TEST_DOMAIN_RESOLUTIONS.with_mut(|count| *count += 1);
    crate::frame_table::record(frame_id)
        .and_then(|record| crate::contract_table::domain_id_for_contract(record.contract_handle))
}

fn grant_key(grant_id: u32) -> u32 {
    if (grant_id as usize) >= MAX_GRANTS {
        return BOUND_STATE_KEY_NONE;
    }
    GRANT_KEYS.get(grant_id as usize)
}

/// Bind a declared state slot on import or entry reception, never on CREATE.
pub fn set_bound_state_key(grant_id: u32, key: u32) {
    if grant_id == GRANT_ID_NONE || (grant_id as usize) >= MAX_GRANTS {
        return;
    }
    GRANT_KEYS.set(grant_id as usize, key);
}

fn current_frame_id() -> u32 {
    let pid = crate::pmp::current_active_pid();
    crate::frame_table::slot_frame(pid)
}

fn current_domain_subject() -> Option<u32> {
    let pid = stamp_pid();
    let verified = read_view_stamp(pid);
    if stamp_identity_matches(verified, pid) {
        Some(verified.domain_id)
    } else {
        domain_subject_for_frame(current_frame_id())
    }
}

fn grant_usable_now(g: &GrantRow) -> bool {
    if g.rec.status != GRANT_STATUS_ACTIVE {
        return false;
    }
    match g.rec.subject_kind {
        GRANT_SUBJECT_FRAME => g.rec.subject_id == current_frame_id(),
        GRANT_SUBJECT_DOMAIN => current_domain_subject().is_some_and(|id| g.rec.subject_id == id),
        _ => false,
    }
}

/// Reuse identity, never Grant status or subject applicability. The reference
/// lives only inside the admitted synchronous handler that acquired it.
fn grant_usable_in_kcall(g: &GrantRow, current: Option<&CurrentKcall>) -> bool {
    let Some(c) = current else {
        return grant_usable_now(g);
    };
    g.rec.status == GRANT_STATUS_ACTIVE
        && match g.rec.subject_kind {
            GRANT_SUBJECT_FRAME => g.rec.subject_id == c.frame,
            GRANT_SUBJECT_DOMAIN => g.rec.subject_id == c.domain,
            _ => false,
        }
}

fn grant_usable_for_frame(g: &GrantRow, frame_id: u32) -> bool {
    if g.rec.status != GRANT_STATUS_ACTIVE {
        return false;
    }
    match g.rec.subject_kind {
        GRANT_SUBJECT_FRAME => g.rec.subject_id == frame_id,
        GRANT_SUBJECT_DOMAIN => domain_subject_for_frame(frame_id).is_some_and(|id| g.rec.subject_id == id),
        _ => false,
    }
}

/// Resolve a root/result ObjectRef while the retained Frame record is still the
/// authority. This never accepts a consumed row merely because its ObjectID is
/// still present in the append-only Grant table.
pub fn return_object_for_frame(grant_id: u32, frame_id: u32) -> Result<u32, GrantError> {
    let grant = read_grant(grant_id).ok_or(GrantError::NotFound)?;
    if !grant_usable_for_frame(&grant, frame_id) {
        return Err(GrantError::NotActive);
    }
    let object = object_table::get(grant.rec.object_id).ok_or(GrantError::UnknownObject)?;
    if object.is_deleted() {
        return Err(GrantError::UnknownObject);
    }
    Ok(grant.rec.object_id)
}

/// Independent `KCALL_OBJECT_TRANSFER`.
pub fn transfer_object(grant_id: u32, recipient_form: u32, recipient: &[u8]) -> Result<(), GrantError> {
    transfer_object_in_kcall(grant_id, recipient_form, recipient, None)
}

pub(crate) fn transfer_object_in_kcall(
    grant_id: u32,
    recipient_form: u32,
    recipient: &[u8],
    current: Option<&CurrentKcall>,
) -> Result<(), GrantError> {
    transition::transfer(grant_id, recipient_form, recipient, current)
}

/// Active domain Grant for `<domain_subject, BoundStateKey>`.
pub fn lookup_by_bound_state_key(domain_subject: u32, key: u32) -> Option<u32> {
    if key == BOUND_STATE_KEY_NONE {
        return None;
    }
    let mut found = None;
    authority::for_subject(GRANT_SUBJECT_DOMAIN, domain_subject, |id| {
        if TABLE.with(|t| t.rows[id as usize].rec.status) == GRANT_STATUS_ACTIVE && grant_key(id) == key {
            found = Some(found.map_or(id, |old: u32| old.min(id)));
        }
    });
    found
}

/// Active domain Grant for `<domain_subject, ObjectID>` (keyless CREATE / transfer).
pub fn lookup_by_object_id(domain_subject: u32, object_id: u32) -> Option<u32> {
    active_for_subject_object(GRANT_SUBJECT_DOMAIN, domain_subject, object_id)
}

/// Active root-frame Grant for one adapter-authorized root argument.
pub fn lookup_root_argument_by_object_id(object_id: u32) -> Option<u32> {
    active_for_subject_object(GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, object_id)
}

fn active_for_subject_object(kind: u32, subject: u32, object: u32) -> Option<u32> {
    authority::first_active(kind, subject, object)
}

/// LOOKUP miss: all-zero [`OBJECT_VALUE_NONE`], `a1=24`.
pub fn write_object_value_none(out_ptr: u32, out_cap: u32) -> i32 {
    let bytes = ObjectValueSlotV1::default().to_le_bytes();
    crate::kcall::wire::write_out_slice(out_ptr, out_cap, &bytes)
}

fn other_active_on_object(object_id: u32, except: u32) -> bool {
    let mut found = false;
    authority::for_object(object_id, |id| {
        if id != except {
            found = true;
        }
    });
    found
}

/// DELETE: consume the unique active owner Grant and mark the object deleted.
pub fn delete_object_by_grant(grant_id: u32) -> Result<(), GrantError> {
    delete_object_by_grant_in_kcall(grant_id, None)
}

pub(crate) fn delete_object_by_grant_in_kcall(grant_id: u32, current: Option<&CurrentKcall>) -> Result<(), GrantError> {
    delete_object_by_grant_with_policy(grant_id, None, current)
}

fn delete_object_by_grant_with_policy(
    grant_id: u32,
    test_policy: Option<u32>,
    current: Option<&CurrentKcall>,
) -> Result<(), GrantError> {
    let Some(g) = read_grant(grant_id) else {
        return Err(GrantError::NotFound);
    };
    // Ownership is not a global capability: the caller must be the active
    // frame/domain subject of this Grant. In particular, a different domain
    // cannot delete through a still-live owner row.
    if !grant_usable_in_kcall(&g, current) {
        return Err(GrantError::NotActive);
    }
    if !carries_ownership(grant_id) {
        return Err(GrantError::NoDelete);
    }
    let oid = g.rec.object_id;
    let Some(object) = object_table::get(oid) else {
        return Err(GrantError::UnknownObject);
    };
    let delete_policy = test_policy
        .or_else(|| crate::execution_profile::object_delete_policy(object.object_type_id))
        .ok_or(GrantError::NoDelete)?;
    if delete_policy != kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER {
        return Err(GrantError::NoDelete);
    }
    if other_active_on_object(oid, grant_id) {
        return Err(GrantError::Conflict);
    }

    let convergence = if current.is_none() {
        begin_local_projection_update()
    } else {
        None
    };
    revoke_grant_projection(grant_id)?;
    object_table::mark_deleted(
        oid,
        grant_id,
        current.map_or_else(current_frame_id, CurrentKcall::frame),
    )
    .map_err(GrantError::Object)?;
    mark_status(grant_id, GRANT_STATUS_CONSUMED)?;
    set_bound_state_key(grant_id, BOUND_STATE_KEY_NONE);
    if let Some(proof) = convergence {
        proof.complete();
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn delete_object_by_grant_for_test(grant_id: u32, delete_policy: u32) -> Result<(), GrantError> {
    delete_object_by_grant_with_policy(grant_id, Some(delete_policy), None)
}

pub fn first_active_grant(object_id: u32) -> Option<u32> {
    let mut found = None;
    authority::for_object(object_id, |id| {
        if TABLE.with(|t| t.rows[id as usize].rec.status) == GRANT_STATUS_ACTIVE {
            found = Some(found.map_or(id, |old: u32| old.min(id)));
        }
    });
    found
}

pub fn record(grant_id: u32) -> Option<GrantRecordV1> {
    read_grant(grant_id).map(|r| r.rec)
}

/// Return the private effective mapping right M. `record()` remains the
/// stable, logical-authority L projection for existing ABI consumers.
pub fn mapping_rights(grant_id: u32) -> Option<u32> {
    // MappingRights is an immutable property, not a proof of usable authority.
    // Status/subject admission remains with the caller that uses the Grant.
    TABLE.with(|t| (grant_id < t.count).then(|| t.rows[grant_id as usize].mapping_rights))
}

pub fn count() -> u32 {
    grant_count()
}

/// Freeze the final Grant authority immediately before `HCALL_EFFECT_STAGE`.
/// USER never maps this Kernel metadata page; the VM reads it synchronously
/// while validating the effect material.
// The exact-length header excludes all unpublished reservation bytes.

#[inline(never)]
pub fn stamp_authority_to_metadata_page() {
    let base = kernel_abi::wire::ledger::GrantAuthoritySnapshotV4::metadata_page_address();
    let grant_count = count();
    guest::write_words(
        base,
        &[
            kernel_abi::wire::ledger::GRANT_AUTHORITY_SNAPSHOT_MAGIC,
            kernel_abi::wire::ledger::GRANT_AUTHORITY_SNAPSHOT_VERSION,
            grant_count,
            kernel_abi::wire::ledger::GrantAuthoritySnapshotV4::encoded_len(grant_count)
                .expect("bounded Grant history"),
        ],
    )
    .expect("GrantAuthority metadata header");
    let mut cursor = base.wrapping_add(16);
    for grant_id in 0..grant_count {
        let projected = record(grant_id)
            .map(|record| {
                let subject_kind = match record.subject_kind {
                    GRANT_SUBJECT_FRAME => kernel_abi::wire::ledger::GRANT_SUBJECT_FRAME,
                    GRANT_SUBJECT_DOMAIN => kernel_abi::wire::ledger::GRANT_SUBJECT_DOMAIN,
                    _ => 0,
                };
                let range_length = object_table::get(record.object_id)
                    .map(|object| object.logical_length)
                    .unwrap_or(0);
                kernel_abi::wire::ledger::GrantRecordV1 {
                    parent_grant_id: record.parent_grant_id,
                    object_id: record.object_id,
                    subject_kind,
                    subject_id: record.subject_id,
                    range_offset: 0,
                    range_length,
                    rights: record.rights,
                    status: record.status,
                }
            })
            .expect("published Grant history row");
        guest::write_words(
            cursor,
            &[
                projected.parent_grant_id,
                projected.object_id,
                projected.subject_kind,
                projected.subject_id,
                projected.range_offset,
                projected.range_length,
                projected.rights,
                projected.status,
            ],
        )
        .expect("GrantAuthority metadata row");
        cursor = cursor.wrapping_add(32);
    }
    crate::write_epoch::stamp_authority_to_metadata_page();
}

/// Project one already-staged root authorization into the same typed
/// `CALL_ENTER` candidate view used by cross-domain grants. Root-argument and
/// domain-bound grants are the only legal pre-USER sources.
pub fn root_grant_view(grant_id: u32) -> Option<ProposedGrantViewV1> {
    let record = record(grant_id)?;
    if record.status != GRANT_STATUS_ACTIVE || record.parent_grant_id != GRANT_ID_NONE {
        return None;
    }
    let source_kind = match record.subject_kind {
        GRANT_SUBJECT_FRAME if record.subject_id == FRAME_ID_ROOT => PROPOSED_GRANT_ROOT_ARGUMENT,
        GRANT_SUBJECT_DOMAIN => PROPOSED_GRANT_DOMAIN_BOUND,
        _ => return None,
    };
    let view = ProposedGrantViewV1 {
        source_kind,
        effective_grant_id: grant_id,
        parent_grant_id: GRANT_ID_NONE,
        object_id: record.object_id,
        rights: record.rights,
        receiver_scope: record.subject_kind,
        parent_action: GRANT_PARENT_NONE,
        policy_id: POLICY_ID_NONE,
    };
    kernel_abi::gate::proposed_grant_is_well_formed(view).then_some(view)
}

/// Candidate child Grants staged for the current CALL (T57 7c-pre-1).
///
/// Non-zero between [`stage_call_object_slots`] and [`commit_staged_call`], i.e.
/// exactly while `CALL_ENTER` runs: policy + safety bound already decided the
/// rows, nothing is published yet.
#[inline]
pub fn candidate_grant_count() -> u32 {
    pending_count()
}

/// Visit the current staged candidates once, in commit order. The iterator is
/// scoped to this synchronous read-only operation: callers must not mutate
/// staging or publish Grants while visiting. Only derived rows consume new IDs.
/// No reference to the private PendingSlot layout crosses the module ABI.
pub(crate) fn with_candidate_grants<R>(visit: impl FnOnce(CandidateGrants<'_>) -> R) -> R {
    let base = grant_count();
    PENDING.with(|pending| {
        let end = pending.count as usize;
        visit(CandidateGrants {
            slots: pending.slots[..end].iter(),
            next_derived: base,
        })
    })
}

pub(crate) struct CandidateGrants<'a> {
    slots: core::slice::Iter<'a, PendingSlot>,
    next_derived: u32,
}

impl Iterator for CandidateGrants<'_> {
    type Item = Result<ProposedGrantViewV1, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        let slot = self.slots.next()?;
        let result = if slot.parent_grant == GRANT_ID_NONE {
            read_grant(slot.child_grant).map(|existing| ProposedGrantViewV1 {
                source_kind: PROPOSED_GRANT_DOMAIN_BOUND,
                effective_grant_id: slot.child_grant,
                parent_grant_id: GRANT_ID_NONE,
                object_id: existing.rec.object_id,
                rights: existing.rec.rights,
                receiver_scope: GRANT_SUBJECT_DOMAIN,
                parent_action: GRANT_PARENT_NONE,
                policy_id: POLICY_ID_NONE,
            })
        } else {
            let id = self.next_derived;
            // The private Grant history bound is much smaller than u32::MAX.
            // A full history fails before any candidate is published.
            self.next_derived = match self.next_derived.checked_add(1) {
                Some(next) => next,
                None => return Some(Err(())),
            };
            ((id as usize) < MAX_GRANTS).then_some(ProposedGrantViewV1 {
                source_kind: PROPOSED_GRANT_DERIVED,
                effective_grant_id: id,
                parent_grant_id: slot.parent_grant,
                object_id: slot.object_id,
                rights: slot.child_rights,
                receiver_scope: slot.receiver as u32,
                parent_action: slot.parent_action as u32,
                policy_id: slot.policy_id,
            })
        };
        Some(
            result
                .filter(|view| kernel_abi::gate::proposed_grant_is_well_formed(*view))
                .ok_or(()),
        )
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.slots.size_hint()
    }
}

impl ExactSizeIterator for CandidateGrants<'_> {}

fn pending_count() -> u32 {
    PENDING.with(|pending| pending.count)
}

fn set_pending_count(n: u32) {
    PENDING.with_mut(|pending| pending.count = n);
}

fn read_pending(i: usize) -> PendingSlot {
    if i >= MAX_PENDING {
        return PendingSlot::EMPTY;
    }
    PENDING.with(|pending| pending.slots[i])
}

fn write_pending(i: usize, slot: PendingSlot) {
    if i >= MAX_PENDING {
        return;
    }
    PENDING.with_mut(|pending| pending.slots[i] = slot);
    PENDING_WRITTEN.with_mut(|end| *end = (*end).max(i + 1));
}

fn borrow_count() -> u32 {
    BORROWS.with(|borrows| borrows.count)
}

fn set_borrow_count(n: u32) {
    BORROWS.with_mut(|borrows| borrows.count = n);
}

fn read_borrow(i: usize) -> Borrow {
    if i >= MAX_BORROWS {
        return Borrow::EMPTY;
    }
    BORROWS.with(|borrows| borrows.rows[i])
}

fn write_borrow(i: usize, row: Borrow) {
    if i >= MAX_BORROWS {
        return;
    }
    BORROWS.with_mut(|borrows| borrows.rows[i] = row);
}

/// Drop staged CALL candidates (abort / next CALL). Borrow rows stay until RETURN.
pub fn discard_staged() {
    // Count is published only after staging succeeds; track partial writes too.
    for i in 0..PENDING_WRITTEN.get() {
        write_pending(i, PendingSlot::EMPTY);
    }
    PENDING_WRITTEN.set(0);
    set_pending_count(0);
}

#[cfg(test)]
fn push_borrow(row: Borrow) -> Result<(), GrantError> {
    let n = borrow_count();
    if (n as usize) >= MAX_BORROWS {
        return Err(GrantError::TooMany);
    }
    write_borrow(n as usize, row);
    set_borrow_count(n + 1);
    Ok(())
}

// CALL and RETURN share this decision. Keep the built-in branch at each caller
// so adding a return-policy caller does not impose the module-call ABI on CALL.
#[inline(always)]
fn policy_decision(
    policy_id: u32,
    parent_grant: u32,
    object_id: u32,
    requested_rights: u32,
    caller_domain_id: u32,
    callee_domain_id: u32,
    callee_entry_id: u32,
    candidate_frame_id: u32,
    config_ptr: u32,
    config_len: u32,
) -> Result<GrantDecision, GrantError> {
    if is_builtin_object_policy(policy_id) {
        if config_ptr != 0 || config_len != 0 {
            return Err(GrantError::PolicyDeny);
        }
        return builtin_decision(policy_id, object_id, requested_rights);
    }
    let parent = read_grant(parent_grant).ok_or(GrantError::NotFound)?;
    let object = object_table::get(object_id).ok_or(GrantError::UnknownObject)?;
    let input = GrantPolicyInputV1 {
        source_kind: POLICY_SOURCE_EXISTING_GRANT,
        source_grant_id: parent_grant,
        source_rights: parent.rec.rights,
        source_flags: if carries_ownership(parent_grant) {
            POLICY_SOURCE_CARRIES_OWNERSHIP
        } else {
            0
        },
        object_type_id: object.object_type_id,
        object_logical_length: object.logical_length,
        requested_rights,
        caller_domain_id,
        callee_domain_id,
        callee_entry_id,
        candidate_frame_id,
        config_ptr,
        config_len,
    };
    invoke_policy_decision(policy_id, input, object_id)
}

fn invoke_policy_decision(
    policy_id: u32,
    input: GrantPolicyInputV1,
    object_id: u32,
) -> Result<GrantDecision, GrantError> {
    let pic = crate::policy::module::invoke_grant_policy(policy_id, input, object_id)?;
    let receiver = match pic.receiver {
        GRANT_POLICY_RECEIVER_FRAME => ReceiverScope::Frame,
        GRANT_POLICY_RECEIVER_DOMAIN => ReceiverScope::Domain,
        _ => return Err(GrantError::PolicyDeny),
    };
    let parent_action = match pic.parent_action {
        GRANT_POLICY_PARENT_KEEP => ParentAction::Keep,
        GRANT_POLICY_PARENT_SUSPEND => ParentAction::Suspend,
        GRANT_POLICY_PARENT_CONSUME => ParentAction::Consume,
        _ => return Err(GrantError::PolicyDeny),
    };
    Ok(GrantDecision {
        child_rights: pic.child_rights,
        object_id: pic.object_id,
        receiver,
        parent_action,
    })
}

fn builtin_decision(policy_id: u32, object_id: u32, requested_rights: u32) -> Result<GrantDecision, GrantError> {
    if !grant_rights_ok(requested_rights) || requested_rights == 0 {
        return Err(GrantError::BadRights);
    }
    match policy_id {
        OBJECT_POLICY_READ_ONLY => {
            let child = requested_rights & GRANT_READ;
            if child == 0 {
                return Err(GrantError::PolicyDeny);
            }
            Ok(GrantDecision {
                child_rights: child,
                object_id,
                receiver: ReceiverScope::Frame,
                parent_action: ParentAction::Keep,
            })
        }
        OBJECT_POLICY_READ_WRITE => {
            let child = requested_rights & (GRANT_READ | GRANT_WRITE);
            if child & GRANT_READ == 0 {
                return Err(GrantError::PolicyDeny);
            }
            Ok(GrantDecision {
                child_rights: child,
                object_id,
                receiver: ReceiverScope::Frame,
                parent_action: ParentAction::Suspend,
            })
        }
        OBJECT_POLICY_LINEAR_TRANSFER => {
            let child = requested_rights & (GRANT_READ | GRANT_WRITE);
            if child & GRANT_READ == 0 {
                return Err(GrantError::PolicyDeny);
            }
            Ok(GrantDecision {
                child_rights: child,
                object_id,
                receiver: ReceiverScope::Domain,
                parent_action: ParentAction::Consume,
            })
        }
        _ => Err(GrantError::PolicyDeny),
    }
}

fn parent_projected_on_caller(parent_id: u32, parent: &GrantRow) -> bool {
    match current_user_view() {
        Ok(v) => projected_on_view(parent_id, parent, v),
        Err(_) => false,
    }
}

fn apply_safety_bound(slot: &PendingSlot, decision: GrantDecision) -> Result<GrantDecision, GrantError> {
    let Some(parent) = read_grant(slot.parent_grant) else {
        return Err(GrantError::NotFound);
    };
    if parent.rec.status != GRANT_STATUS_ACTIVE {
        return Err(GrantError::NotActive);
    }
    if !parent_projected_on_caller(slot.parent_grant, &parent) {
        return Err(GrantError::NotProjected);
    }
    if decision.object_id != parent.rec.object_id {
        return Err(GrantError::Subset);
    }
    if decision.child_rights & !parent.rec.rights != 0 {
        return Err(GrantError::Subset);
    }
    // POLICY modules may narrow authority, not bypass exclusive-write lifetime
    // rules. Revoking a PTE at publication is not a logical parent suspension.
    if decision.child_rights & GRANT_WRITE != 0 && decision.parent_action == ParentAction::Keep {
        return Err(GrantError::PolicyDeny);
    }
    if matches!(decision.receiver, ReceiverScope::Domain) && decision.parent_action != ParentAction::Consume {
        return Err(GrantError::PolicyDeny);
    }
    if decision.parent_action == ParentAction::Consume
        && decision.child_rights != owner_access_rights_for_object(decision.object_id)?
    {
        return Err(GrantError::BadRights);
    }
    Ok(decision)
}

fn reject_ro_write_overlap() -> Result<(), GrantError> {
    let n = pending_count() as usize;
    for i in 0..n {
        let a = read_pending(i);
        for j in (i + 1)..n {
            let b = read_pending(j);
            if a.object_id != b.object_id {
                continue;
            }
            if a.parent_action == ParentAction::Consume || b.parent_action == ParentAction::Consume {
                return Err(GrantError::RwConflict);
            }
            let aw = (a.child_rights & GRANT_WRITE) != 0;
            let bw = (b.child_rights & GRANT_WRITE) != 0;
            if aw != bw {
                return Err(GrantError::RwConflict);
            }
            if aw && bw {
                return Err(GrantError::RwConflict);
            }
        }
    }
    Ok(())
}

/// `DOMAIN_BOUND`: resolve an existing domain Grant; no policy, no mint.
fn stage_domain_bound(stored: &mut u32, domain_subject: u32, key: u32, envelope_off: u32) -> Result<(), GrantError> {
    if key == BOUND_STATE_KEY_NONE {
        return Err(GrantError::BadSlot);
    }
    let Some(gid) = lookup_by_bound_state_key(domain_subject, key) else {
        return Err(GrantError::NotFound);
    };
    if *stored as usize >= MAX_PENDING {
        return Err(GrantError::TooMany);
    }
    write_pending(
        *stored as usize,
        PendingSlot {
            parent_grant: GRANT_ID_NONE,
            object_id: 0,
            requested_rights: 0,
            policy_id: POLICY_ID_NONE,
            bound_state_key: key,
            source_frame_id: current_frame_id(),
            envelope_off,
            child_rights: 0,
            mapping_rights: mapping_rights(gid).ok_or(GrantError::NotFound)?,
            parent_action: ParentAction::Keep,
            receiver: ReceiverScope::Domain,
            child_grant: gid,
        },
    );
    *stored += 1;
    set_pending_count(*stored);
    Ok(())
}

fn read_request_slot(args: &[u8], offset: u32) -> Option<ObjectValueSlotV1> {
    if offset % 4 != 0 {
        return None;
    }
    let bytes = args.get(offset as usize..)?.first_chunk()?;
    Some(ObjectValueSlotV1::from_le_bytes(bytes))
}

/// Read INPUT object REQUESTs from the validated pin and check live Grant authority.
#[inline(never)]
pub fn stage_call_object_slots(
    plan: &crate::entry_abi::RuntimeEntryPlan,
    args: &[u8],
    candidate_frame_id: u32,
    caller_slot: u32,
) -> Result<(), GrantError> {
    discard_staged();
    if plan.object_slot_count == 0 {
        return Ok(());
    }
    let n = plan.object_slot_count as usize;
    // Receiver identity is invariant across this admitted CALL. Resolve it
    // once, not once for each object descriptor.
    let callee_domain_id = crate::contract_table::domain_id_for_contract_entry(plan.contract_handle, plan.entry_id)
        .ok_or(GrantError::BadSlot)?;
    let caller_domain_id = crate::domain::domain_id_for_active_slot(caller_slot).ok_or(GrantError::PolicyDeny)?;
    let mut stored = 0u32;
    for i in 0..n {
        let spec = plan.slot(i);
        if spec.direction != OBJECT_DIR_INPUT {
            continue;
        }
        let Some(req) = read_request_slot(args, spec.offset) else {
            discard_staged();
            return Err(GrantError::BadSlot);
        };
        if spec.source == OBJECT_SOURCE_DOMAIN_BOUND {
            if req.kind != OBJECT_VALUE_NONE {
                discard_staged();
                return Err(GrantError::BadSlot);
            }
            // Grant subjects are DomainIDs, not ContractHandles. These
            // diverge for secondary members of a shared protection domain.
            if let Err(e) = stage_domain_bound(&mut stored, callee_domain_id, spec.bound_state_key, spec.offset) {
                discard_staged();
                return Err(e);
            }
            continue;
        }
        if spec.source != OBJECT_SOURCE_SENDER_PROVIDED || req.kind != expected_input_object_kind(spec.source) {
            discard_staged();
            return Err(GrantError::BadSlot);
        }
        if stored as usize >= MAX_PENDING {
            discard_staged();
            return Err(GrantError::TooMany);
        }
        // The frozen request wire names only a source Grant and a rights
        // subset.  The policy receives the resolved complete ObjectID, never
        // a user-controlled or internal sub-range.
        if !req.request_is_well_formed() {
            discard_staged();
            return Err(GrantError::BadSlot);
        }
        let Some(parent) = read_grant(req.word0) else {
            discard_staged();
            return Err(GrantError::NotFound);
        };
        let mut slot = PendingSlot {
            parent_grant: req.word0,
            object_id: parent.rec.object_id,
            requested_rights: req.word1,
            policy_id: spec.policy_id,
            bound_state_key: spec.bound_state_key,
            source_frame_id: current_frame_id(),
            envelope_off: spec.offset,
            child_rights: 0,
            mapping_rights: 0,
            parent_action: ParentAction::Keep,
            receiver: ReceiverScope::Frame,
            child_grant: GRANT_ID_NONE,
        };
        let Some((config_ptr, config_len)) = crate::entry_abi::resolved_plan_policy_config(spec.policy_config_ref)
        else {
            discard_staged();
            return Err(GrantError::PolicyDeny);
        };
        let decision_result = policy_decision(
            slot.policy_id,
            slot.parent_grant,
            slot.object_id,
            slot.requested_rights,
            caller_domain_id,
            callee_domain_id,
            plan.entry_id,
            candidate_frame_id,
            config_ptr,
            config_len,
        );
        let decision = match decision_result {
            Ok(d) => d,
            Err(e) => {
                discard_staged();
                return Err(e);
            }
        };
        let decision = match apply_safety_bound(&slot, decision) {
            Ok(d) => d,
            Err(e) => {
                discard_staged();
                return Err(e);
            }
        };
        if decision.receiver == ReceiverScope::Domain
            && (slot.bound_state_key == BOUND_STATE_KEY_NONE
                || lookup_by_bound_state_key(callee_domain_id, slot.bound_state_key).is_some())
        {
            discard_staged();
            return Err(GrantError::Conflict);
        }
        slot.child_rights = decision.child_rights;
        // Persist receiver-domain M during candidate preparation. Publication,
        // compatibility return and view rebuild consume this stored result and
        // never invoke a mapping policy again.
        let object = object_table::get(decision.object_id).ok_or(GrantError::UnknownObject)?;
        slot.mapping_rights =
            crate::policy::type_authority::user_mapping(callee_domain_id, object.object_type_id, decision.child_rights);
        slot.object_id = decision.object_id;
        slot.parent_action = decision.parent_action;
        slot.receiver = decision.receiver;
        write_pending(stored as usize, slot);
        stored += 1;
        set_pending_count(stored);
    }
    if let Err(e) = reject_ro_write_overlap() {
        discard_staged();
        return Err(e);
    }
    Ok(())
}

/// Enforce the only permitted relationship between logical L and mapping M.
/// Mapping must always be readable; write-only mappings are never valid.
fn mapping_rights_allowed(logical_rights: u32, mapping_rights: u32) -> bool {
    grant_rights_ok(logical_rights)
        && logical_rights != 0
        && grant_rights_ok(mapping_rights)
        && mapping_rights != 0
        && mapping_rights & !logical_rights == 0
}

// Both CALL and RETURN mint through the same checks. Inline the small mutation
// to avoid spilling the grant fields through a second call boundary.
#[inline(always)]
#[cfg(test)]
fn mint_child(
    parent_id: u32,
    object_id: u32,
    child_frame: u32,
    rights: u32,
    mapping_rights: u32,
    policy_id: u32,
    parent_action: ParentAction,
) -> Result<u32, GrantError> {
    if !mapping_rights_allowed(rights, mapping_rights) {
        return Err(GrantError::BadRights);
    }
    let next = grant_count();
    if next as usize >= MAX_GRANTS {
        return Err(GrantError::TooMany);
    }
    write_grant(
        next,
        GrantRow {
            rec: GrantRecordV1 {
                parent_grant_id: parent_id,
                object_id,
                subject_kind: GRANT_SUBJECT_FRAME,
                subject_id: child_frame,
                reserved0: 0,
                reserved1: 0,
                rights,
                status: GRANT_STATUS_ACTIVE,
                issued_by_frame_id: current_frame_id(),
                policy_id,
                parent_action: parent_action as u32,
                reserved: 0,
            },
            mapping_rights,
        },
    );
    let row = TABLE.with(|t| t.rows[next as usize]);
    authority::insert(next, &row.rec, mapping_rights, Some(authority::family(parent_id)));
    set_grant_count(next + 1);
    views::changed(GRANT_SUBJECT_FRAME, child_frame, object_id);
    bump_subject(GRANT_SUBJECT_FRAME, child_frame)?;
    Ok(next)
}

#[cfg(test)]
fn mint_domain_child(
    parent_id: u32,
    object_id: u32,
    domain_id: u32,
    rights: u32,
    mapping_rights: u32,
    policy_id: u32,
    parent_action: ParentAction,
) -> Result<u32, GrantError> {
    // Stable transaction DomainIDs are dense and include zero.
    if !mapping_rights_allowed(rights, mapping_rights) || domain_id == u32::MAX {
        return Err(GrantError::BadRights);
    }
    let carries_ownership = parent_action == ParentAction::Consume;
    if carries_ownership && rights != owner_access_rights_for_object(object_id)? {
        return Err(GrantError::BadRights);
    }
    let next = grant_count();
    if next as usize >= MAX_GRANTS {
        return Err(GrantError::TooMany);
    }
    write_grant(
        next,
        GrantRow {
            rec: GrantRecordV1 {
                parent_grant_id: parent_id,
                object_id,
                subject_kind: GRANT_SUBJECT_DOMAIN,
                subject_id: domain_id,
                reserved0: 0,
                reserved1: 0,
                rights,
                status: GRANT_STATUS_ACTIVE,
                issued_by_frame_id: current_frame_id(),
                policy_id,
                parent_action: parent_action as u32,
                reserved: 0,
            },
            mapping_rights,
        },
    );
    GRANT_CARRIES_OWNERSHIP.set(next as usize, u8::from(carries_ownership));
    let row = TABLE.with(|t| t.rows[next as usize]);
    authority::insert(next, &row.rec, mapping_rights, None);
    set_grant_count(next + 1);
    views::changed(GRANT_SUBJECT_DOMAIN, domain_id, object_id);
    bump_subject(GRANT_SUBJECT_DOMAIN, domain_id)?;
    Ok(next)
}

#[cfg(test)]
fn apply_parent_action(parent_id: u32, action: ParentAction) -> Result<(), GrantError> {
    match action {
        ParentAction::Keep => Ok(()),
        ParentAction::Suspend => {
            // Close the borrowed writer's projection before publishing the child.
            // Revocation preserves the union of independent Grants on this view.
            // Read-only retained mappings do not create a second writer.
            if mapping_rights(parent_id).is_some_and(|m| m & GRANT_WRITE != 0) {
                revoke_grant_projection(parent_id)?;
            }
            mark_status(parent_id, GRANT_STATUS_SUSPENDED)
        }
        ParentAction::Consume => {
            revoke_grant_projection(parent_id)?;
            mark_status(parent_id, GRANT_STATUS_CONSUMED)
        }
    }
}

/// After CALL_ENTER Allow + child view: mint, parent action, publish child, rewrite VIEW.
#[inline(never)]
pub fn commit_staged_call(child_pid: u32) -> Result<(), GrantError> {
    transition::call(child_pid)
}

fn write_view_bytes(dst: u32, slot: ObjectValueSlotV1) {
    if dst == 0 {
        return;
    }
    let bytes = slot.to_le_bytes();
    guest::copy_out(dst, &bytes).unwrap_or_else(|_| panic!("Grant VIEW destination range"));
}

#[cfg(test)]
fn borrowed_parent_for_return(child_frame: u32, child_grant: u32) -> Result<u32, GrantError> {
    let child = read_grant(child_grant).ok_or(GrantError::NotFound)?;
    if child.rec.status != GRANT_STATUS_ACTIVE
        || child.rec.subject_kind != GRANT_SUBJECT_FRAME
        || child.rec.subject_id != child_frame
    {
        return Err(GrantError::NotActive);
    }

    let mut found = GRANT_ID_NONE;
    for index in 0..(borrow_count() as usize) {
        let borrow = read_borrow(index);
        if borrow.child_frame != child_frame || borrow.child_grant != child_grant {
            continue;
        }
        if found != GRANT_ID_NONE {
            return Err(GrantError::Conflict);
        }
        let parent = read_grant(borrow.parent_grant).ok_or(GrantError::NotFound)?;
        if parent.rec.object_id != child.rec.object_id {
            return Err(GrantError::Conflict);
        }
        let expected_status = match borrow.action {
            ParentAction::Keep => GRANT_STATUS_ACTIVE,
            ParentAction::Suspend => GRANT_STATUS_SUSPENDED,
            ParentAction::Consume => return Err(GrantError::PolicyDeny),
        };
        if parent.rec.status != expected_status {
            return Err(GrantError::NotActive);
        }
        found = borrow.parent_grant;
    }
    (found != GRANT_ID_NONE).then_some(found).ok_or(GrantError::NotFound)
}

/// Freeze and validate every RETURN_REF before mutating authority or parent USER
/// state. Actual transitions commit only after the transformed result is copied.
#[inline(never)]
pub fn prepare_child_return_refs(
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
    result_ptr: u32,
    result_len: u32,
    receiver_contract: Option<u32>,
) -> Result<(), GrantError> {
    return_refs::reset();
    if result_len > MAX_RETURN_BYTES || (result_len != 0 && result_ptr == 0) {
        return Err(GrantError::BadSlot);
    }
    let child = resolve_child_frame(child_pid);
    if !is_assigned_frame_id(child) || child == FRAME_ID_ROOT {
        return Err(GrantError::BadSlot);
    }

    RETURN_RESULT_BUF.with_mut(|buffer| {
        let bytes = &mut buffer[..result_len as usize];
        if result_len != 0 {
            guest::copy_in(result_ptr, bytes).map_err(|_| GrantError::BadSlot)?;
        }
        let has_return_objects = plan.with_plan(|p| {
            validate_return_object_slots(p, bytes).map_err(|_| GrantError::BadSlot)?;
            // The admitted plan orders input slots before return slots.
            Ok::<_, GrantError>(
                p.lengths
                    .object_slot_count
                    .checked_sub(1)
                    .and_then(|i| p.object_slot(i as usize))
                    .is_some_and(|slot| slot.direction == OBJECT_DIR_RETURN),
            )
        })?;
        if has_return_objects {
            return_refs::prepare(child, plan, bytes, receiver_contract)?;
        }
        Ok(())
    })
}

/// The synchronous RETURN owns the validated, rewritten prefix. Do not write
/// it back into the dying child only to read it again for the IPC copy.
pub(crate) fn copy_prepared_return(child: u32, parent: u32, length: u32) -> Result<(), crate::ipc::IpcError> {
    RETURN_RESULT_BUF.with(|buffer| crate::ipc::copy_prepared_exit(child, parent, &buffer[..length as usize]))
}

/// Patch REQUEST bytes at `args_dst + envelope_off` with child VIEW (envelope / IO / PAS0).
#[inline(never)]
pub fn rewrite_pending_views(args_dst: u32) {
    if args_dst == 0 {
        return;
    }
    let n = pending_count();
    for i in 0..(n as usize) {
        let slot = read_pending(i);
        if slot.child_grant == GRANT_ID_NONE {
            continue;
        }
        if let Ok(view) = encode_view(slot.child_grant) {
            write_view_bytes(args_dst.wrapping_add(slot.envelope_off), view);
        }
    }
}

fn resolve_child_frame(child_pid: u32) -> u32 {
    crate::frame_table::slot_frame(child_pid)
}

/// Retire a frame loan before its context ends. Returning a loan onward keeps
/// the original writer suspended until the final receiving frame also ends.
#[inline(always)]
fn retire_frame_borrows(frame: u32, forwarding: bool) -> Result<(), GrantError> {
    let n = borrow_count();
    let mut keep = 0u32;
    for i in 0..(n as usize) {
        let b = read_borrow(i);
        if b.child_frame != frame {
            write_borrow(keep as usize, b);
            keep += 1;
            continue;
        }
        revoke_grant_projection(b.child_grant)?;
        mark_status(b.child_grant, GRANT_STATUS_CONSUMED)?;
        if b.action == ParentAction::Suspend && !(forwarding && return_refs::relays(&b)) {
            if grant_status(b.parent_grant) == Some(GRANT_STATUS_SUSPENDED) {
                mark_status(b.parent_grant, GRANT_STATUS_ACTIVE)?;
            }
        }
    }
    for i in (keep as usize)..(n as usize) {
        write_borrow(i, Borrow::EMPTY);
    }
    set_borrow_count(keep);
    Ok(())
}

/// Root projections are resolved before this call. No USER can resume after
/// root finalization; consume its borrowed handles and restore natural owners
/// before sealing CREATE ownership. Preserve all append-only Grant history.
pub fn on_root_frame_return() -> Result<(), GrantError> {
    capture_projection_writes(0, 0..PROJECTION_USED.get(), true)?;
    if (0..borrow_count() as usize).any(|i| read_borrow(i).child_frame != FRAME_ID_ROOT) {
        return Err(GrantError::Conflict);
    }
    retire_frame_borrows(FRAME_ID_ROOT, false)
}

/// Revoke FRAME(child) grants; publish restored parents after parent activation.
#[inline(never)]
pub fn on_child_frame_return(child_pid: u32) -> Result<(), GrantError> {
    let child_frame = resolve_child_frame(child_pid);
    if !is_assigned_frame_id(child_frame) || child_frame == FRAME_ID_ROOT {
        discard_staged();
        return Err(GrantError::BadSlot);
    }
    let view = view_id_for_pid(child_pid);
    close_slot_projection_intervals(child_pid, view)?;
    // This frame will never resume. Remove its physical maps once per object
    // before retiring aliases, rather than reanchoring a doomed read mapping
    // for each retiring representative. No USER runs between these phases.
    drop_closed_projections_for_slot(child_pid, view)?;
    retire_frame_borrows(child_frame, true)?;
    return_refs::commit(child_frame)?;
    discard_staged();
    Ok(())
}

pub fn status_for(err: GrantError) -> i32 {
    let _ = err;
    kernel_abi::gate::STATUS_EPERM
}

pub fn fail_line(err: GrantError) -> &'static str {
    match err {
        GrantError::NotFound | GrantError::NotActive | GrantError::NotProjected => {
            "PERF_TRACE_GK event=grant_not_projected stage=GK·trap\n"
        }
        GrantError::Subset | GrantError::BadRights => "PERF_TRACE_GK event=grant_subset stage=GK·trap\n",
        GrantError::RwConflict => "PERF_TRACE_GK event=grant_rw_conflict stage=GK·trap\n",
        GrantError::PolicyDeny => "PERF_TRACE_GK event=grant_policy_deny stage=GK·trap\n",
        GrantError::BadSlot => "PERF_TRACE_GK event=grant_bad_slot stage=GK·trap\n",
        _ => "PERF_TRACE_GK event=grant_prepare stage=GK·trap\n",
    }
}

#[cfg(test)]
pub fn reset_for_test() {
    return_refs::reset();
    authority::reset();
    views::reset();
    projections::reset();
    store(GrantTable::empty());
    store_proj(ProjectionTable::empty());
    discard_staged();
    for i in 0..MAX_BORROWS {
        write_borrow(i, Borrow::EMPTY);
    }
    set_borrow_count(0);
    set_test_owner_access_rights(GRANT_READ | GRANT_WRITE);
    TEST_VIEW.set(1);
    TEST_TRACE_LEVEL.set(0);
    TEST_CLEAR_FAIL.set(false);
    TEST_CLEAR_TOKEN.set(0);
    TEST_MEMORY_WRITES.set((0, 0, false));
    for i in 0..STAMP_DOMAIN_CAP {
        DOMAIN_EPOCH.set(i, 1);
    }
    for i in 0..STAMP_FRAME_CAP {
        FRAME_EPOCH.set(i, 1);
    }
    PROJECTION_REVISION.set([1; STAMP_PID_CAP]);
    for i in 0..MAX_GRANTS {
        GRANT_KEYS.set(i, 0);
        GRANT_CARRIES_OWNERSHIP.set(i, 0);
    }
}

#[cfg(test)]
pub fn revoke_for_test(grant_id: u32) {
    mark_status(grant_id, kernel_abi::gate::GRANT_STATUS_REVOKED).unwrap();
}

const _: () = assert!(GRANT_RECORD_V1_SIZE == 48);
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<GrantRow>() == GRANT_RECORD_V1_SIZE + size_of::<u32>());
    assert!(offset_of!(GrantRow, rec) == 0);
    assert!(offset_of!(GrantRow, mapping_rights) == GRANT_RECORD_V1_SIZE);
    assert!(offset_of!(GrantTable, rows) == 0);
    assert!(offset_of!(GrantTable, count) == MAX_GRANTS * size_of::<GrantRow>());
    assert!(size_of::<GrantTable>() == MAX_GRANTS * size_of::<GrantRow>() + 4);
    assert!(size_of::<Projection>() == 7 * 4);
    assert!(offset_of!(ProjectionTable, rows) == 0);
    assert!(size_of::<ProjectionTable>() == MAX_PROJECTIONS * size_of::<Projection>());
};

#[cfg(test)]
mod tests {
    #[test]
    fn call_grants_read_only_the_used_snapshot_prefix() {
        use super::*;
        let request = ObjectValueSlotV1::request(37, GRANT_READ);
        let mut pin = [0u8; 284];
        pin[260..].copy_from_slice(&request.to_le_bytes());
        assert_eq!(read_request_slot(&pin, 260), Some(request));
        assert_eq!(read_request_slot(&pin[..283], 260), None);
        assert_eq!(read_request_slot(&pin, 259), None);
        assert_eq!(read_request_slot(&pin, u32::MAX - 3), None);
    }

    #[test]
    fn zero_backed_unpublished_rows_do_not_authorize_grant_zero() {
        use super::*;
        reset_for_test();
        TABLE.set(GrantTable {
            rows: [GrantRow::UNPUBLISHED; MAX_GRANTS],
            count: 0,
        });
        PROJECTIONS.set(ProjectionTable {
            rows: [Projection::UNPUBLISHED; MAX_PROJECTIONS],
        });
        let r = GrantRow::UNPUBLISHED.rec;
        assert_eq!(
            [
                r.parent_grant_id,
                r.object_id,
                r.subject_kind,
                r.subject_id,
                r.reserved0,
                r.reserved1,
                r.rights,
                r.status,
                r.issued_by_frame_id,
                r.policy_id,
                r.parent_action,
                r.reserved,
                GrantRow::UNPUBLISHED.mapping_rights
            ],
            [0; 13]
        );
        assert_eq!(read_grant(0), None);
        assert_eq!(read_proj_row(0), Projection::EMPTY);
        assert_eq!(read_proj_row(MAX_PROJECTIONS - 1), Projection::EMPTY);
        assert_eq!(find_proj(0, 1), None);
        assert_eq!(alloc_proj(), Some(0));
        let live = Projection {
            grant_id: 0,
            view_id: 1,
            page_count: 1,
            ..Projection::EMPTY
        };
        write_proj_row(0, live);
        assert_eq!(PROJECTION_USED.get(), 1);
        assert_eq!(read_proj_row(0), live);
        assert_eq!(read_proj_row(1), Projection::EMPTY);
        write_proj_row(0, Projection::EMPTY);
        assert_eq!(find_proj(0, 1), None);
        assert_eq!(alloc_proj(), Some(0));
        reset_for_test();
    }

    #[test]
    fn discarded_partial_staging_clears_unpublished_prefix_before_reuse() {
        reset_for_test();
        let mut slot = PendingSlot::EMPTY;
        slot.object_id = 42;
        write_pending(0, slot);
        write_pending(1, slot);
        // Staging may reject before count is committed.
        assert_eq!(pending_count(), 0);
        assert_eq!(PENDING_WRITTEN.get(), 2);
        discard_staged();
        assert_eq!(PENDING_WRITTEN.get(), 0);
        assert_eq!(read_pending(0).object_id, PendingSlot::EMPTY.object_id);
        assert_eq!(read_pending(1).object_id, PendingSlot::EMPTY.object_id);
        write_pending(0, slot);
        set_pending_count(1);
        assert_eq!(PENDING_WRITTEN.get(), 1);
        discard_staged();
        assert_eq!(pending_count(), 0);
        assert_eq!(PENDING_WRITTEN.get(), 0);
    }

    use kernel_abi::gate::{BOUND_STATE_KEY_NONE, FRAME_ID_ROOT, LEDGER_CREATE};

    use super::*;
    use crate::object_table::{self, DEMO_OBJECT_TYPE_BYTES};

    #[test]
    fn projection_prefix_preserves_capacity_hole_reuse_and_reset() {
        // Active tables are independent of Grant history and slot geometry.
        assert_eq!(MAX_PROJECTIONS, 128);
        assert_eq!(MAX_BORROWS, 128);
        assert_eq!(MAX_PENDING, 64);
        reset_for_test();
        assert_eq!(alloc_proj(), Some(0));
        for i in 0..MAX_PROJECTIONS {
            assert_eq!(alloc_proj(), Some(i));
            write_proj_row(
                i,
                Projection {
                    grant_id: i as u32,
                    view_id: 1,
                    page_count: 1,
                    ..Projection::EMPTY
                },
            );
        }
        assert_eq!(alloc_proj(), None);
        let hole = MAX_PROJECTIONS / 2;
        write_proj_row(hole, Projection::EMPTY);
        assert_eq!(alloc_proj(), Some(hole));
        assert_eq!(find_proj((MAX_PROJECTIONS - 1) as u32, 1), Some(MAX_PROJECTIONS - 1));
        reset_for_test();
        assert_eq!(PROJECTION_USED.get(), 0);
        assert_eq!(alloc_proj(), Some(0));
        assert_eq!(find_proj((MAX_PROJECTIONS - 1) as u32, 1), None);
    }

    #[test]
    fn borrow_budget_is_independent_of_grant_history_and_reusable_after_retirement() {
        object_table::reset_for_test();
        let object = object_table::seed_imported_for_test(16);
        let parent = first_active_grant(object).unwrap();
        for index in 0..128 {
            let child = mint_root_with_mapping(object, GRANT_READ, GRANT_READ, GRANT_SUBJECT_FRAME, 1, false).unwrap();
            push_borrow(Borrow {
                child_frame: 1,
                child_grant: child,
                parent_grant: parent,
                action: ParentAction::Keep,
            })
            .unwrap();
            assert_eq!(borrow_count(), index + 1);
        }
        assert_eq!(grant_count(), 129);
        assert_eq!(push_borrow(read_borrow(0)), Err(GrantError::TooMany));
        assert_eq!(borrow_count(), 128);
        assert_eq!(grant_count(), 129);
        retire_frame_borrows(1, false).unwrap();
        assert_eq!(borrow_count(), 0);
        assert_eq!(grant_count(), 129);
        assert_eq!(record(128).unwrap().status, GRANT_STATUS_CONSUMED);
        let child = mint_root_with_mapping(object, GRANT_READ, GRANT_READ, GRANT_SUBJECT_FRAME, 2, false).unwrap();
        push_borrow(Borrow {
            child_frame: 2,
            child_grant: child,
            parent_grant: parent,
            action: ParentAction::Keep,
        })
        .unwrap();
        assert_eq!(borrow_count(), 1);
        assert_eq!(grant_count(), 130);
        object_table::reset_for_test();
    }

    #[test]
    fn frame_epoch_distinguishes_frames_across_old_sixteen_row_boundary() {
        reset_for_test();
        for frame_id in [16, 32, 48, 64] {
            assert_ne!(frame_epoch_index(0), frame_epoch_index(frame_id));
            let root_epoch = FRAME_EPOCH.get(frame_epoch_index(0));
            bump_subject(GRANT_SUBJECT_FRAME, frame_id).unwrap();
            assert_eq!(FRAME_EPOCH.get(frame_epoch_index(0)), root_epoch);
        }
    }

    fn delete_owner(grant_id: u32) -> Result<(), GrantError> {
        delete_object_by_grant_for_test(grant_id, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER)
    }

    fn create_ok() -> u32 {
        object_table::create_object(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, false).unwrap()
    }

    #[test]
    fn candidate_iterator_numbers_only_derived_rows_in_commit_order() {
        for count in [1usize, 4, 16, 64] {
            for pattern in 0..3 {
                object_table::reset_for_test();
                let oid = object_table::seed_imported_rw_for_test(16);
                let domain =
                    mint_root_with_mapping(oid, GRANT_READ, GRANT_READ, GRANT_SUBJECT_DOMAIN, 7, false).unwrap();
                let base = grant_count();
                for i in 0..count {
                    let derived = pattern == 0 || (pattern == 2 && i % 2 == 1);
                    write_pending(
                        i,
                        PendingSlot {
                            parent_grant: if derived { 0 } else { GRANT_ID_NONE },
                            child_grant: if derived { GRANT_ID_NONE } else { domain },
                            object_id: oid,
                            child_rights: GRANT_READ,
                            policy_id: 1,
                            ..PendingSlot::EMPTY
                        },
                    );
                }
                set_pending_count(count as u32);
                with_candidate_grants(|mut rows| {
                    assert_eq!(rows.len(), count);
                    let mut derived_count = 0;
                    for i in 0..count {
                        let row = rows.next().unwrap().unwrap();
                        assert_eq!(row.object_id, oid);
                        if pattern == 0 || (pattern == 2 && i % 2 == 1) {
                            assert_eq!(row.effective_grant_id, base + derived_count);
                            assert_eq!(row.source_kind, PROPOSED_GRANT_DERIVED);
                            derived_count += 1;
                        } else {
                            assert_eq!(row.effective_grant_id, domain);
                            assert_eq!(row.source_kind, PROPOSED_GRANT_DOMAIN_BOUND);
                        }
                        assert_eq!(rows.len(), count - i - 1);
                    }
                    assert_eq!(rows.next(), None);
                });
                assert_eq!(grant_count(), base); // Enumeration never publishes.
                discard_staged();
                assert_eq!(with_candidate_grants(|rows| rows.len()), 0);
            }
        }
        object_table::reset_for_test();
    }

    #[test]
    fn grant_history_accepts_256_valid_ids_and_rejects_257_without_mutation() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let first = record(0).unwrap();
        while count() < 256 {
            let expected = count();
            assert_eq!(
                mint_root_with_mapping(oid, GRANT_READ, GRANT_READ, GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, false),
                Ok(expected)
            );
        }
        assert_eq!(count(), 256);
        let last = record(255).unwrap();
        assert_eq!(
            mint_root_with_mapping(oid, GRANT_READ, GRANT_READ, GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, false),
            Err(GrantError::TooMany)
        );
        assert_eq!(count(), 256);
        assert_eq!(record(0), Some(first));
        assert_eq!(record(255), Some(last));
        assert_eq!(record(256), None);
        assert_eq!(record(GRANT_ID_NONE), None);
        // CALL_ENTER facts must reject a derived id beyond the valid history,
        // before publishing the target USER context or mutating any Grant.
        write_pending(
            0,
            PendingSlot {
                parent_grant: 0,
                object_id: oid,
                child_rights: GRANT_READ,
                ..PendingSlot::EMPTY
            },
        );
        set_pending_count(1);
        assert_eq!(candidate_grant_count(), 1);
        assert_eq!(with_candidate_grants(|mut rows| rows.next()), Some(Err(())));
        assert_eq!(count(), 256);
        assert_eq!(record(0), Some(first));
        discard_staged();
        object_table::reset_for_test();
        let next = object_table::seed_imported_rw_for_test(16);
        assert_eq!(count(), 1);
        assert_eq!(record(0).unwrap().object_id, next);
        assert_eq!(record(511), None);
    }

    fn resume_parent_intervals(pid: u32, view: u32, facts: ResumeGrantFacts) -> Result<bool, GrantError> {
        crate::call_frame::resume_intervals_for_test(pid, view, crate::frame_table::slot_frame(pid), &facts)
    }

    fn ordinary_scope() -> CurrentKcall {
        crate::slot_context::import_binding_for_test(1, 1);
        CurrentKcall::begin(&crate::execution_profile::AdmittedKCallRequest::for_test(5, 0), 5)
            .expect("converged current trap")
    }

    #[test]
    fn ordinary_scope_requires_empty_hooks_and_exact_trap_target() {
        object_table::reset_for_test();
        converge_grant_view().unwrap();
        crate::slot_context::import_binding_for_test(1, 1);
        assert!(CurrentKcall::begin(&crate::execution_profile::AdmittedKCallRequest::for_test(5, 1), 5).is_none());
        assert!(CurrentKcall::begin(&crate::execution_profile::AdmittedKCallRequest::for_test(4, 0), 5).is_none());
        crate::kernel_state::set_current_slot(0);
        assert!(CurrentKcall::begin(&crate::execution_profile::AdmittedKCallRequest::for_test(5, 0), 5).is_none());
        crate::kernel_state::set_current_slot(1);
        let mut once = ordinary_scope();
        once.consume_completed().unwrap();
        assert!(once.consume_completed().is_err(), "completion is single-use");
        let mut proof = ordinary_scope();
        crate::slot_context::import_binding_for_test(1, 1);
        assert!(
            proof.consume_completed().is_err(),
            "reentry invalidates same-identity proof"
        );
        let mut proof = ordinary_scope();
        crate::slot_context::invalidate(1);
        assert!(proof.consume_completed().is_err());
        let mut proof = ordinary_scope();
        TEST_VIEW.set(17);
        assert!(proof.consume_completed().is_err(), "view bucket alias is not identity");
        TEST_VIEW.set(1);
        let mut proof = ordinary_scope();
        crate::frame_table::reset_for_test();
        assert!(
            proof.consume_completed().is_err(),
            "same view without original frame is invalid"
        );
    }

    #[test]
    fn ordinary_create_transfer_preserves_checks_and_updates_only_after_completion() {
        object_table::reset_for_test();
        converge_grant_view().unwrap();
        let mut proof = ordinary_scope();
        let resolutions = TEST_DOMAIN_RESOLUTIONS.get();
        let created =
            object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, Some(&proof))
                .unwrap();
        let (oid, gid) = (created.word1, created.word0);
        assert!(!current_view_is_converged(), "real authority changes immediately");
        publish_grant_projection_in_kcall(gid, Some(&proof)).unwrap();
        crate::kcall::CompletedKcall::new(0, &mut proof)
            .unwrap()
            .consume()
            .unwrap();
        assert!(current_view_is_converged());
        assert_eq!(
            TEST_DOMAIN_RESOLUTIONS.get(),
            resolutions,
            "identity is reused through mint and publication"
        );
        let mut proof = ordinary_scope();
        let mut wrong = read_grant(gid).unwrap();
        wrong.rec.subject_id = 7;
        write_grant(gid, wrong);
        assert_eq!(
            publish_grant_projection_in_kcall(gid, Some(&proof)),
            Err(GrantError::NotActive)
        );
        wrong.rec.subject_id = proof.domain;
        write_grant(gid, wrong);
        transfer_object_in_kcall(gid, RECIPIENT_ADDRESS, &[1; 32], Some(&proof)).unwrap();
        assert_eq!(record(gid).unwrap().status, GRANT_STATUS_CONSUMED);
        assert!(!grant_projected_on_view(gid, 1));
        assert_eq!(
            publish_grant_projection_in_kcall(gid, Some(&proof)),
            Err(GrantError::NotActive)
        );
        crate::kcall::CompletedKcall::new(0, &mut proof)
            .unwrap()
            .consume()
            .unwrap();
        assert!(current_view_is_converged());
        assert!(object_table::get(oid).is_some());
    }

    #[test]
    fn ordinary_output_or_publication_failure_never_certifies_success() {
        object_table::reset_for_test();
        converge_grant_view().unwrap();
        let mut proof = ordinary_scope();
        TEST_CLEAR_FAIL.set(true);
        assert_eq!(
            object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, Some(&proof),),
            Err(object_table::ObjectLifeError::GrantsFull)
        );
        assert!(crate::kcall::CompletedKcall::new(kernel_abi::gate::STATUS_EPERM, &mut proof).is_none());
        assert!(
            current_view_is_converged(),
            "failed CREATE publishes no authority or mapping"
        );
        assert_eq!(object_table::count(), 0);
        assert_eq!(grant_count(), 0);
        TEST_CLEAR_FAIL.set(false);
        converge_grant_view().unwrap();
        let mut proof = ordinary_scope();
        let second =
            object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, Some(&proof))
                .unwrap();
        publish_grant_projection_in_kcall(second.word0, Some(&proof)).unwrap();
        let rc = crate::kcall::wire::write_out_slice(0, 0, &second.to_le_bytes());
        assert_ne!(rc, kernel_abi::gate::STATUS_OK);
        assert!(crate::kcall::CompletedKcall::new(rc, &mut proof).is_none());
        assert!(!current_view_is_converged(), "failed output does not advance stamp");
        converge_grant_view().unwrap();
        assert!(
            current_view_is_converged(),
            "recoverable error retains full convergence fallback"
        );
    }

    #[test]
    fn verified_identity_reuse_preserves_mutable_authority_and_exact_bindings() {
        object_table::reset_for_test();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let stamp = read_view_stamp(1);
        let resolutions = TEST_DOMAIN_RESOLUTIONS.get();
        let proof = begin_local_projection_update().unwrap();
        proof.complete();
        assert!(grant_usable_now(&read_grant(gid).unwrap()));
        assert!(current_view_is_converged());
        assert_eq!(TEST_DOMAIN_RESOLUTIONS.get(), resolutions);
        // Cached identity does not certify a changed authorization epoch.
        mark_status(gid, kernel_abi::gate::GRANT_STATUS_REVOKED).unwrap();
        assert!(begin_local_projection_update().is_none());
        assert!(!current_view_is_converged());
        assert!(resume_facts(1, 1).is_none());
        assert!(!grant_usable_now(&read_grant(gid).unwrap()));
        converge_grant_view().unwrap();
        assert!(!grant_projected_on_view(gid, 1));
        // A colliding bucket, recreated view, or rebound slot cannot inherit it.
        for stale in [
            ViewGrantStamp {
                view_id: stamp.view_id + 16,
                ..stamp
            },
            ViewGrantStamp {
                frame_id: stamp.frame_id + 16,
                ..stamp
            },
            ViewGrantStamp {
                domain_id: u32::MAX,
                ..stamp
            },
        ] {
            write_view_stamp(1, stale);
            assert!(begin_local_projection_update().is_none());
            assert!(!current_view_is_converged());
            let before = TEST_DOMAIN_RESOLUTIONS.get();
            wanted_stamp_for_pid(1);
            assert_eq!(TEST_DOMAIN_RESOLUTIONS.get(), before + 1);
        }
        write_view_stamp(1, stamp);
        let proof = LocalProjectionUpdate(stamp);
        TEST_VIEW.set(17);
        proof.complete();
        assert_eq!(
            read_view_stamp(1),
            stamp,
            "changed identity cannot complete a local proof"
        );
    }

    #[test]
    fn known_local_mutation_preserves_convergence_only_after_success() {
        object_table::reset_for_test();
        assert!(begin_local_projection_update().is_none());
        converge_grant_view().unwrap();
        let proof = begin_local_projection_update().unwrap();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        assert!(resume_facts(1, 1).is_none());
        publish_grant_projection(gid).unwrap();
        proof.complete();
        assert!(resume_facts(1, 1).is_some());
        let memory = TEST_MEMORY_WRITES.get();
        converge_grant_view().unwrap();
        assert_eq!(TEST_MEMORY_WRITES.get(), memory);
        let proof = begin_local_projection_update().unwrap();
        let stamp = read_view_stamp(1);
        let counts = (object_table::count(), grant_count(), crate::write_epoch::count());
        TEST_CLEAR_FAIL.set(true);
        assert_eq!(
            object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, None),
            Err(object_table::ObjectLifeError::GrantsFull)
        );
        drop(proof); // Failed publication must not advance the stamp.
        assert_eq!(read_view_stamp(1), stamp);
        assert_eq!(
            (object_table::count(), grant_count(), crate::write_epoch::count()),
            counts
        );
        assert_eq!(TEST_MEMORY_WRITES.get(), memory);
        assert!(resume_facts(1, 1).is_some(), "unchanged old mapping stays converged");
        TEST_CLEAR_FAIL.set(false);
        let next = create_ok();
        assert_eq!(
            object_table::get(next).unwrap().arena.base,
            object_table::get(oid).unwrap().arena.end(),
            "failed CREATE consumed no arena range"
        );
    }

    #[test]
    fn local_transfer_to_current_domain_publishes_new_owner_before_certifying() {
        object_table::reset_for_test();
        let oid = create_ok();
        let old = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        transfer_object(old, RECIPIENT_CONTRACT, &1u32.to_le_bytes()).unwrap();
        let new = first_active_grant(oid).unwrap();
        assert_ne!(old, new);
        assert!(!grant_projected_on_view(old, 1));
        assert!(grant_projected_on_view(new, 1));
        assert!(resume_facts(1, 1).is_some());
        delete_owner(new).unwrap();
        assert!(!grant_projected_on_view(new, 1));
        assert!(resume_facts(1, 1).is_some());
    }

    #[test]
    fn lifecycle_empty_write_log_preserves_read_view_and_rejects_invalid_view() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        assert_eq!(crate::write_epoch::count(), 0);
        let stamp = read_view_stamp(1);
        let projection = read_proj(gid);
        let writes = TEST_MEMORY_WRITES.get();
        suspend_view(1).unwrap();
        assert_eq!(read_proj(gid), projection);
        assert_eq!(read_view_stamp(1), stamp);
        assert_eq!(TEST_MEMORY_WRITES.get(), writes);
        set_test_view(0);
        assert_eq!(suspend_view(1), Err(GrantError::View));
        assert_eq!(read_view_stamp(1), stamp);
    }

    #[test]
    fn lifecycle_nonempty_write_log_still_closes_intervals_and_rejects_bad_epoch() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let epoch = read_proj(gid).epoch_id;
        let writes = TEST_MEMORY_WRITES.get();
        suspend_view(1).unwrap();
        assert_eq!(crate::write_epoch::interval_for_test(epoch), (gid, FRAME_ID_ROOT, true));
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
        assert!(current_view_is_converged(), "suspension does not revoke authority");
        assert_eq!(TEST_MEMORY_WRITES.get(), writes);
        converge_parent_resume().unwrap();
        let stamp = read_view_stamp(1);
        let index = find_proj(gid, 1).unwrap();
        let mut projection = read_proj_row(index);
        projection.epoch_id = crate::write_epoch::count() as u32;
        write_proj_row(index, projection);
        assert_eq!(suspend_view(1), Err(GrantError::Epoch));
        assert_eq!(read_view_stamp(1), stamp);
    }

    #[test]
    fn parent_proof_hit_restores_intervals_without_full_grant_publication() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        let stamp = read_view_stamp(1);
        let epoch = read_proj(gid).epoch_id;
        let full = TEST_FULL_PUBLICATIONS.get();
        let mapping = TEST_MEMORY_WRITES.get();
        suspend_view(1).unwrap();
        assert_eq!(read_view_stamp(1), stamp);
        assert!(resume_facts_match(1, 1, facts));
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(true));
        assert_eq!(
            read_proj(gid).epoch_id,
            epoch,
            "same-source history is reused without enlarging the log"
        );
        assert_eq!(crate::write_epoch::interval_for_test(epoch), (gid, FRAME_ID_ROOT, true));
        assert_eq!(TEST_FULL_PUBLICATIONS.get(), full);
        assert_eq!(TEST_MEMORY_WRITES.get(), mapping);
        assert!(
            resume_facts_match(1, 1, facts),
            "restoring provenance does not change mapping revision"
        );
    }

    #[test]
    fn parent_identity_reuse_checks_mutable_facts_even_with_empty_log() {
        object_table::reset_for_test();
        object_table::seed_imported_for_test(16);
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        let resolutions = TEST_DOMAIN_RESOLUTIONS.get();
        assert_eq!(crate::write_epoch::count(), 0);
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(true));
        assert_eq!(
            TEST_DOMAIN_RESOLUTIONS.get(),
            resolutions,
            "restoration reuses the domain bound to the verified immutable Frame"
        );
        for (view, frame) in [
            (0, FRAME_ID_ROOT),
            (17, FRAME_ID_ROOT),
            (1, FRAME_ID_ROOT + 1),
            (1, u32::MAX),
        ] {
            assert_eq!(
                crate::call_frame::resume_intervals_for_test(1, view, frame, &facts),
                Ok(false)
            );
        }
        let mut invalid = facts;
        invalid.stamp.domain_id = u32::MAX;
        assert_eq!(resume_parent_intervals(1, 1, invalid), Ok(false));
        write_view_stamp(1, ViewGrantStamp::UNSET);
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(false));
        write_view_stamp(1, facts.stamp);
        bump_subject(GRANT_SUBJECT_DOMAIN, facts.stamp.domain_id).unwrap();
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(false));
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        bump_subject(GRANT_SUBJECT_FRAME, facts.stamp.frame_id).unwrap();
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(false));
    }

    #[test]
    fn parent_without_pending_projection_preserves_other_frames_nonempty_log() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        let other_frame = FRAME_ID_ROOT + 1;
        let epoch = crate::write_epoch::open(gid, oid, other_frame).unwrap();
        let before = crate::write_epoch::count();
        let projection = read_proj(gid);
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(true));
        assert_eq!(crate::write_epoch::count(), before);
        assert_eq!(crate::write_epoch::interval_for_test(epoch), (gid, other_frame, false));
        assert_eq!(read_proj(gid), projection);
    }

    #[test]
    fn parent_interval_fast_path_rejects_revocation_and_mapping_changes() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        suspend_view(1).unwrap();
        mark_status(gid, GRANT_STATUS_CONSUMED).unwrap();
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(false));
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
        converge_parent_resume().unwrap();
        assert!(!read_proj(gid).live());

        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let facts = resume_facts(1, 1).unwrap();
        suspend_view(1).unwrap();
        let index = find_proj(gid, 1).unwrap();
        let mut row = read_proj_row(index);
        row.mapping_rights = GRANT_READ;
        write_proj_row(index, row);
        assert_eq!(resume_parent_intervals(1, 1, facts), Ok(false));
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
    }

    #[test]
    fn lifecycle_plain_call_preserves_eight_call_capacity() {
        object_table::reset_for_test();
        crate::contract_table::set_test_contracts(&[
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 1,
                target_id: 1,
                domain_id: 0,
                ..Default::default()
            },
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 2,
                target_id: 2,
                domain_id: 1,
                ..Default::default()
            },
        ]);
        // Four distinct, valid object ranges owned by the parent domain.
        for _ in 0..4 {
            create_ok();
        }
        converge_grant_view().unwrap();
        for call in 1..=8 {
            discard_staged(); // Ordinary cross-domain CALL carries no object Grant.
            let child = crate::frame_table::publish_cross_domain(1, 2, 2, 0);
            assert!(is_assigned_frame_id(child));
            // ADAPTER: invoke the candidate's new production suspension hook here.
            suspend_view(1).unwrap();
            set_test_view(2);
            crate::kernel_state::set_current_slot(2);
            commit_staged_call(2).unwrap();
            converge_grant_view().unwrap();
            on_child_frame_return(2).unwrap();
            crate::frame_table::complete_returned_on_slot(2);
            set_test_view(1);
            crate::kernel_state::set_current_slot(1);
            let result = converge_parent_resume();
            assert_eq!(
                result,
                Ok(()),
                "ordinary call {call} must resume without unrelated write-log exhaustion"
            );
        }
    }

    #[test]
    fn service_grants_match_ordered_authority_through_revocation_and_foreign_aliases() {
        object_table::reset_for_test();
        let object = object_table::seed_imported_rw_for_test(64);
        let other = object_table::seed_imported_rw_for_test(64);
        revoke_for_test(first_active_grant(object).unwrap());
        revoke_for_test(first_active_grant(other).unwrap());
        let frame = FRAME_ID_ROOT;
        let domain = domain_subject_for_frame(frame).unwrap();
        let foreign = mint_root(object, GRANT_READ, GRANT_SUBJECT_DOMAIN, domain + 1, domain + 1, false).unwrap();
        let first = mint_root(object, GRANT_READ, GRANT_SUBJECT_FRAME, frame, domain, false).unwrap();
        let writer = mint_root(
            object,
            GRANT_READ | GRANT_WRITE,
            GRANT_SUBJECT_DOMAIN,
            domain,
            domain,
            true,
        )
        .unwrap();
        let unrelated = mint_root(
            other,
            GRANT_READ | GRANT_WRITE,
            GRANT_SUBJECT_FRAME,
            frame,
            domain,
            false,
        )
        .unwrap();
        let compare = || {
            let ordered = (0..count()).find(|&id| return_object_for_frame(id, frame) == Ok(object));
            assert_eq!(first_service_grant(object, frame), ordered);
            for requested in [GRANT_READ, GRANT_READ | GRANT_WRITE] {
                let conflicts = (0..count()).filter_map(record).any(|row| {
                    row.object_id == object
                        && row.status == GRANT_STATUS_ACTIVE
                        && (requested | row.rights) & GRANT_WRITE != 0
                });
                assert_eq!(service_loan_conflicts(object, requested), conflicts);
            }
        };
        compare();
        assert_eq!(first_service_grant(object, frame), Some(first));
        assert!(!carries_ownership(first));
        assert_eq!(record(first).unwrap().rights, GRANT_READ);
        revoke_for_test(first);
        compare();
        assert_eq!(first_service_grant(object, frame), Some(writer));
        revoke_for_test(writer);
        compare();
        assert_eq!(first_service_grant(object, frame), None);
        assert!(service_loan_conflicts(object, GRANT_WRITE));
        assert!(!service_loan_conflicts(object, GRANT_READ));
        revoke_for_test(foreign);
        compare();
        assert!(!service_loan_conflicts(object, GRANT_WRITE));
        assert_eq!(first_service_grant(other, frame), Some(unrelated));
    }

    #[test]
    fn g5_p2_consumed_frame_grant_and_write_epoch_do_not_follow_reused_slot() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        activate_test_child();
        let old_frame = crate::frame_table::slot_frame(2);
        let old_child = grant_count() - 1;
        let old_view = encode_view(old_child).unwrap();
        let old_epoch = read_proj(old_child).epoch_id;
        assert_ne!(old_epoch, EPOCH_NONE);
        assert_eq!(borrowed_parent_for_return(old_frame, old_child), Ok(parent));
        on_child_frame_return(2).unwrap();
        assert_eq!(crate::frame_table::complete_returned_on_slot(2), old_frame);
        set_test_view(1);
        crate::kernel_state::set_current_slot(1);
        converge_parent_resume().unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        activate_test_child();
        let new_frame = crate::frame_table::slot_frame(2);
        let new_child = grant_count() - 1;
        assert_ne!(old_frame, new_frame);
        assert_ne!(old_child, new_child);
        assert_eq!(record(old_child).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(record(old_child).unwrap().subject_id, old_frame);
        assert_eq!(old_view.word0, old_child);
        let live_projection = read_proj(new_child);
        let count_before = grant_count();
        assert_eq!(publish_grant_projection(old_view.word0), Err(GrantError::NotActive));
        assert_eq!(
            return_object_for_frame(old_view.word0, new_frame),
            Err(GrantError::NotActive)
        );
        assert_eq!(
            borrowed_parent_for_return(new_frame, old_view.word0),
            Err(GrantError::NotActive)
        );
        assert_eq!(
            crate::write_epoch::note_dirty(old_epoch, 17),
            Err(crate::write_epoch::WriteEpochError::AlreadyClosed)
        );
        assert_eq!(grant_count(), count_before);
        assert_eq!(read_proj(new_child), live_projection);
        assert!(!read_proj(old_child).live());
        assert_eq!(borrowed_parent_for_return(new_frame, new_child), Ok(parent));
        assert_eq!(return_object_for_frame(new_child, new_frame), Ok(oid));
        crate::write_epoch::note_dirty(live_projection.epoch_id, 18).unwrap();
        on_child_frame_return(2).unwrap();
        set_test_view(1);
        crate::kernel_state::set_current_slot(1);
        converge_parent_resume().unwrap();
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert!(read_proj(parent).live());
    }

    #[test]
    fn g5_p2_retained_active_frame_row_is_not_authority_for_a_new_frame() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let domain_grant = first_active_grant(oid).unwrap();
        let old_frame = crate::frame_table::publish_cross_domain(1, 2, 1, 0);
        set_test_view(2);
        crate::kernel_state::set_current_slot(2);
        let old = mint_service_frame_grant(oid, GRANT_READ | GRANT_WRITE, false).unwrap();
        publish_grant_projection(old).unwrap();
        let epoch = read_proj(old).epoch_id;
        drop_projections_for_view(2);
        crate::frame_table::complete_returned_on_slot(2);
        let new_frame = crate::frame_table::publish_cross_domain(1, 2, 1, 0);
        set_test_view(3);
        assert_ne!(old_frame, new_frame);
        assert_eq!(record(old).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(return_object_for_frame(old, new_frame), Err(GrantError::NotActive));
        assert!(!grant_usable_now(&read_grant(old).unwrap()));
        publish_current_slot_grants().unwrap();
        assert!(!read_proj(old).live());
        assert_eq!(
            crate::write_epoch::note_dirty(epoch, 19),
            Err(crate::write_epoch::WriteEpochError::AlreadyClosed)
        );
        // Domain authority remains intentionally usable in another frame of that domain.
        assert_eq!(return_object_for_frame(domain_grant, new_frame), Ok(oid));
        assert!(read_proj(domain_grant).live());
    }

    #[test]
    fn g5_grant_capacity_remains_enforced_at_shared_budget() {
        object_table::reset_for_test();
        let object = object_table::seed_imported_for_test(16);
        assert_eq!(MAX_GRANTS, 256);
        assert_eq!(count(), 1);
        for expected in 1..MAX_GRANTS as u32 {
            assert_eq!(mint_imported_root(object, GRANT_READ), Ok(expected));
        }
        assert_eq!(mint_imported_root(object, GRANT_READ), Err(GrantError::TooMany));
        assert_eq!(count(), MAX_GRANTS as u32);
        assert_eq!(record(MAX_GRANTS as u32 - 1).unwrap().object_id, object);
    }

    #[test]
    fn v5a1_imported_and_created_roots_monotonic_not_reused() {
        object_table::reset_for_test();
        let imported = object_table::seed_imported_for_test(16);
        let g_imp = first_active_grant(imported).unwrap();
        assert_eq!(g_imp, 0);
        assert_eq!(lookup_object(g_imp), Some(imported));

        let created = create_ok();
        let g_cr = first_active_grant(created).unwrap();
        assert_eq!(g_cr, 1);
        assert_eq!(lookup_object(g_cr), Some(created));
        assert_eq!(count(), 2);

        delete_owner(g_cr).unwrap();
        assert_eq!(record(g_cr).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(lookup_object(g_cr), Some(created));
        let created2 = create_ok();
        let g2 = first_active_grant(created2).unwrap();
        assert_eq!(g2, 2);
        assert_ne!(g2, g_cr);
    }

    #[test]
    fn v5a2_unknown_grant_does_not_mutate_object() {
        object_table::reset_for_test();
        let oid = create_ok();
        assert!(!object_table::get(oid).unwrap().is_deleted());
        assert_eq!(delete_owner(GRANT_ID_NONE), Err(GrantError::NotFound));
        assert_eq!(delete_owner(99), Err(GrantError::NotFound));
        assert!(!object_table::get(oid).unwrap().is_deleted());
        assert_eq!(object_table::count(), 1);
    }

    #[test]
    fn v5a3_delete_by_active_full_delete_grant() {
        object_table::reset_for_test();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        delete_owner(gid).unwrap();
        assert!(object_table::get(oid).unwrap().is_deleted());
        assert_eq!(object_table::get(oid).unwrap().ledger_operation(), None);
    }

    #[test]
    fn delete_policy_is_frozen_profile_authority_not_a_kcall_argument() {
        object_table::reset_for_test();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        for policy in [
            kernel_abi::wire::execution_profile::OBJECT_DELETE_MODULE_ONLY,
            kernel_abi::wire::execution_profile::OBJECT_DELETE_FORBIDDEN,
            0,
            u32::MAX,
        ] {
            assert_eq!(delete_object_by_grant_for_test(gid, policy), Err(GrantError::NoDelete));
            assert!(!object_table::get(oid).unwrap().is_deleted());
            assert_eq!(record(gid).unwrap().status, GRANT_STATUS_ACTIVE);
        }
        delete_owner(gid).unwrap();
        assert!(object_table::get(oid).unwrap().is_deleted());
    }

    #[test]
    fn v5a4_create_grant_and_object_indexes_are_independent_no_epoch_in_material() {
        object_table::reset_for_test();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        assert_eq!(lookup_object(gid), Some(oid));
        let mut buf = [kernel_abi::gate::ObjectMaterialV1::default(); 4];
        let n = object_table::collect_object_materials(&mut buf);
        assert_eq!(n, 1);
        assert_eq!(buf[0].object_id, oid);
        assert_eq!(buf[0].operation, LEDGER_CREATE);
        assert_eq!(buf[0].write_epoch_count, 0);
        assert_eq!(buf[0].write_epoch_first, 0);
    }

    #[test]
    fn delete_requires_unique_natural_owner() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let owner = first_active_grant(oid).unwrap();
        let conflicting_owner = mint_imported_root(oid, GRANT_READ).unwrap();
        assert_eq!(delete_owner(owner), Err(GrantError::Conflict));
        assert_eq!(delete_owner(conflicting_owner), Err(GrantError::Conflict));
        assert!(!object_table::get(oid).unwrap().is_deleted());
    }

    #[test]
    fn v5b_view_encodes_grant_id_and_arena() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        publish_grant_projection(gid).unwrap();
        let slot = encode_view(gid).unwrap();
        assert_eq!(slot.kind, kernel_abi::entry_abi::OBJECT_VALUE_VIEW);
        assert_eq!(slot.word0, gid);
        assert_eq!(slot.word1, oid);
        assert_eq!(slot.word2, 0xF800_0000);
        assert_eq!(slot.word3, 16);
        assert_eq!(slot.word4, GRANT_READ);
        let pages = covering_pages(0xF800_0000, PAGE_SIZE, 16).unwrap();
        assert_eq!(pages, (0xF800_0000, 1));
        revoke_grant_projection(gid).unwrap();
        assert!(!object_table::get(oid).unwrap().is_deleted());
    }

    #[test]
    fn mapping_rights_are_private_and_view_uses_m_not_logical_l() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        let mut grant = read_grant(gid).unwrap();
        assert_eq!(grant.rec.rights, GRANT_READ | GRANT_WRITE);
        grant.mapping_rights = GRANT_READ;
        write_grant(gid, grant);

        // The public Grant record remains logical authority L, while the user
        // VIEW exposes only stored effective mapping permission M.
        assert_eq!(record(gid).unwrap().rights, GRANT_READ | GRANT_WRITE);
        assert_eq!(mapping_rights(gid), Some(GRANT_READ));
        assert_eq!(encode_view(gid).unwrap().word4, GRANT_READ);
    }

    #[test]
    fn narrowed_mapping_rights_publish_read_only_without_a_write_epoch() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        let mut grant = read_grant(gid).unwrap();
        assert_eq!(grant.rec.rights, GRANT_READ | GRANT_WRITE);
        grant.mapping_rights = GRANT_READ;
        write_grant(gid, grant);

        publish_grant_projection(gid).unwrap();

        // L stays available to delegation and ownership logic, but the actual
        // user mapping is read-only: it has no writable Projection epoch.
        assert_eq!(record(gid).unwrap().rights, GRANT_READ | GRANT_WRITE);
        assert_eq!(encode_view(gid).unwrap().word4, GRANT_READ);
        assert!(read_proj(gid).live());
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
        assert!(!crate::write_epoch::object_has_epoch(oid));
    }

    #[test]
    fn root_mint_rejects_empty_or_escalating_mapping_rights() {
        reset_for_test();
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let before = grant_count();

        for mapping_rights in [0, GRANT_READ | GRANT_WRITE] {
            assert_eq!(
                mint_root_with_mapping(
                    oid,
                    GRANT_READ,
                    mapping_rights,
                    GRANT_SUBJECT_FRAME,
                    FRAME_ID_ROOT,
                    false,
                ),
                Err(GrantError::BadRights)
            );
            assert_eq!(grant_count(), before);
        }
    }

    #[test]
    fn v5b_rw_without_dirty_is_conservative_update() {
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        publish_grant_projection(gid).unwrap();
        revoke_grant_projection(gid).unwrap();
        assert!(!crate::write_epoch::object_has_dirty(oid));
        let mut buf = [kernel_abi::gate::ObjectMaterialV1::default(); 4];
        assert_eq!(object_table::collect_object_materials(&mut buf), 1);
        assert_eq!(buf[0].operation, kernel_abi::gate::LEDGER_UPDATE);
    }

    #[test]
    fn v5b_rw_dirty_then_revoke_is_update() {
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        publish_grant_projection(gid).unwrap();
        crate::write_epoch::note_dirty(0, 0xF800_0001).unwrap();
        revoke_grant_projection(gid).unwrap();
        assert!(crate::write_epoch::object_has_dirty(oid));
        let mut objects = [kernel_abi::gate::ObjectMaterialV1::default(); 4];
        let n = object_table::collect_object_materials(&mut objects);
        assert_eq!(n, 1);
        assert_eq!(objects[0].operation, kernel_abi::gate::LEDGER_UPDATE);
        let mut epochs = [kernel_abi::gate::WriteEpochMaterialV1::default(); 4];
        let n_we = crate::write_epoch::attach_compact(&mut objects[..n], &mut epochs);
        assert_eq!(n_we, 1);
        assert_eq!(objects[0].write_epoch_count, 1);
        assert_eq!(epochs[0].grant_id, gid);
        assert_eq!(epochs[0].grant_id, gid);
        assert_eq!(epochs[0].source_frame_id, FRAME_ID_ROOT);
    }

    pub(super) fn stage_one_with_key(
        parent: u32,
        rights: u32,
        policy: u32,
        bound_state_key: u32,
        env_off: u32,
    ) -> Result<(), GrantError> {
        let object_id = lookup_object(parent).ok_or(GrantError::NotFound)?;
        let mut slot = PendingSlot {
            parent_grant: parent,
            object_id,
            requested_rights: rights,
            policy_id: policy,
            bound_state_key,
            source_frame_id: FRAME_ID_ROOT,
            envelope_off: env_off,
            child_rights: 0,
            mapping_rights: 0,
            parent_action: ParentAction::Keep,
            receiver: ReceiverScope::Frame,
            child_grant: GRANT_ID_NONE,
        };
        let decision = builtin_decision(policy, object_id, rights)?;
        let decision = apply_safety_bound(&slot, decision)?;
        slot.child_rights = decision.child_rights;
        let object = object_table::get(decision.object_id).ok_or(GrantError::UnknownObject)?;
        slot.mapping_rights =
            crate::policy::type_authority::user_mapping(2, object.object_type_id, decision.child_rights);
        slot.object_id = decision.object_id;
        slot.parent_action = decision.parent_action;
        slot.receiver = decision.receiver;
        let i = pending_count();
        write_pending(i as usize, slot);
        set_pending_count(i + 1);
        reject_ro_write_overlap()
    }

    pub(super) fn stage_one(parent: u32, rights: u32, policy: u32, env_off: u32) -> Result<(), GrantError> {
        stage_one_with_key(parent, rights, policy, BOUND_STATE_KEY_NONE, env_off)
    }

    fn activate_test_child() {
        let frame = crate::frame_table::publish_cross_domain(1, 2, 1, 0);
        assert_ne!(frame, kernel_abi::gate::FRAME_ID_NONE);
        suspend_view(1).unwrap();
        set_test_view(2);
        crate::kernel_state::set_current_slot(2);
        commit_staged_call(2).unwrap();
    }

    #[test]
    fn v5c_readonly_keep_parent_active() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_ONLY, 0).unwrap();
        activate_test_child();
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert!(read_proj(parent).live());
        let child = grant_count() - 1;
        assert_eq!(record(child).unwrap().rights, GRANT_READ);
        assert_eq!(record(child).unwrap().parent_grant_id, parent);
        assert!(read_proj(child).live());
    }

    #[test]
    fn policy_writable_child_cannot_keep_parent_active() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        let slot = PendingSlot {
            parent_grant: parent,
            ..PendingSlot::EMPTY
        };
        let decision = GrantDecision {
            child_rights: GRANT_READ | GRANT_WRITE,
            object_id: oid,
            receiver: ReceiverScope::Frame,
            parent_action: ParentAction::Keep,
        };
        assert!(matches!(
            apply_safety_bound(&slot, decision),
            Err(GrantError::PolicyDeny)
        ));
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert!(read_proj(parent).live());
        assert!(
            apply_safety_bound(
                &slot,
                GrantDecision {
                    parent_action: ParentAction::Suspend,
                    ..decision
                }
            )
            .is_ok()
        );
        assert!(
            apply_safety_bound(
                &slot,
                GrantDecision {
                    child_rights: GRANT_READ,
                    ..decision
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn v5c_readwrite_suspends_and_resume_clears_child() {
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        activate_test_child();
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_SUSPENDED);
        assert!(
            read_proj(parent).live(),
            "inactive parent retains its PTE, but its authority is suspended"
        );
        assert_eq!(read_proj(parent).epoch_id, EPOCH_NONE, "caller write interval closed");
        let child = grant_count() - 1;
        assert_eq!(record(child).unwrap().rights, GRANT_READ | GRANT_WRITE);
        on_child_frame_return(2).unwrap();
        assert_eq!(record(child).unwrap().status, GRANT_STATUS_CONSUMED);
        assert!(!read_proj(child).live());
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        set_test_view(1);
        crate::kernel_state::set_current_slot(1);
        converge_parent_resume().unwrap();
        assert!(read_proj(parent).live());
    }

    #[test]
    fn v5_return_ref_resolves_only_a_live_borrow_and_restores_its_parent() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        activate_test_child();
        let child = grant_count() - 1;

        assert_eq!(
            borrowed_parent_for_return(crate::frame_table::slot_frame(2), child),
            Ok(parent)
        );
        assert_eq!(
            borrowed_parent_for_return(crate::frame_table::slot_frame(2), parent),
            Err(GrantError::NotActive),
            "a parent/domain authority is not a child RETURN_REF"
        );
        let parent_view = encode_view(parent).unwrap();
        assert_eq!(parent_view.kind, kernel_abi::entry_abi::OBJECT_VALUE_VIEW);
        assert_eq!(parent_view.word0, parent);
        assert_eq!(parent_view.word1, oid);

        on_child_frame_return(2).unwrap();
        assert_eq!(record(child).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(
            borrowed_parent_for_return(crate::frame_table::slot_frame(2), child),
            Err(GrantError::NotActive),
            "a consumed child reference cannot be replayed"
        );
    }

    #[test]
    fn v5_root_return_ref_requires_an_active_root_frame_grant() {
        reset_for_test();
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let imported_owner = first_active_grant(oid).unwrap();
        revoke_for_test(imported_owner);
        let root = mint_root_argument_root(oid, GRANT_READ).unwrap();
        assert_eq!(return_object_for_frame(root, FRAME_ID_ROOT), Ok(oid));
        revoke_for_test(root);
        assert_eq!(return_object_for_frame(root, FRAME_ID_ROOT), Err(GrantError::NotActive));
    }

    fn set_test_view(v: u32) {
        TEST_VIEW.set(v);
    }

    #[test]
    fn v5d_domain_grant_projects_on_two_views_same_range() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        set_test_view(1);
        publish_grant_projection(gid).unwrap();
        assert!(grant_projected_on_view(gid, 1));
        set_test_view(2);
        publish_grant_projection(gid).unwrap();
        assert!(
            grant_projected_on_view(gid, 1),
            "suspended views may retain W; only the selected view can execute"
        );
        assert!(grant_projected_on_view(gid, 2), "A2 projection published");
        let a2 = read_proj_row(find_proj(gid, 2).unwrap());
        assert_eq!(a2.va, 0xF800_0000);
        assert_eq!(a2.page_count, 1);
        assert_ne!(a2.epoch_id, EPOCH_NONE, "A2 holds W");
        revoke_grant_projection(gid).unwrap();
        assert!(grant_projected_on_view(gid, 1), "unselected view is untouched");
        assert!(!grant_projected_on_view(gid, 2));
        assert_eq!(record(gid).unwrap().status, GRANT_STATUS_ACTIVE);
    }

    #[test]
    fn domain_callback_return_restores_parent_projection_without_authority_change() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let stamp = read_view_stamp(1);
        let authority = record(gid).unwrap();
        assert!(grant_projected_on_view(gid, 1));

        assert_ne!(
            crate::frame_table::publish_cross_domain(1, 2, 1, 0),
            kernel_abi::gate::FRAME_ID_NONE
        );
        set_test_view(2);
        crate::kernel_state::set_current_slot(2);
        publish_current_slot_grants().unwrap();
        assert!(grant_projected_on_view(gid, 1));
        assert!(grant_projected_on_view(gid, 2));
        on_child_frame_return(2).unwrap();

        set_test_view(1);
        crate::kernel_state::set_current_slot(1);
        assert_eq!(current_wanted_stamp(), stamp);
        assert_eq!(record(gid).unwrap(), authority);
        converge_parent_resume().unwrap();
        assert!(
            grant_projected_on_view(gid, 1),
            "same-domain callback revoked a still-active parent Grant mapping"
        );
        assert!(!grant_projected_on_view(gid, 2));
        assert_eq!(record(gid).unwrap(), authority);
    }

    #[test]
    fn v5d_drop_view_keeps_other_domain_projection() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        set_test_view(1);
        publish_grant_projection(gid).unwrap();
        set_test_view(2);
        publish_grant_projection(gid).unwrap();
        drop_projections_for_view(2).unwrap();
        assert!(grant_projected_on_view(gid, 1));
        assert!(!grant_projected_on_view(gid, 2));
        assert_eq!(record(gid).unwrap().status, GRANT_STATUS_ACTIVE);
    }

    #[test]
    fn v5c_rights_beyond_parent_or_unprojected_denied() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        assert_eq!(
            stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0),
            Err(GrantError::NotProjected)
        );
        publish_grant_projection(parent).unwrap();
        assert_eq!(
            stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0),
            Err(GrantError::Subset)
        );
        assert_eq!(
            stage_one(99, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0),
            Err(GrantError::NotFound)
        );
    }

    #[test]
    fn v5c_ro_and_write_overlap_rejected() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_ONLY, 0).unwrap();
        assert_eq!(
            stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 24,),
            Err(GrantError::RwConflict)
        );
    }

    #[test]
    fn created_root_is_domain_subject() {
        object_table::reset_for_test();
        let oid = create_ok();
        let gid = first_active_grant(oid).unwrap();
        let rec = record(gid).unwrap();
        assert_eq!(rec.subject_kind, GRANT_SUBJECT_DOMAIN);
        assert_eq!(rec.subject_id, 0);
        assert_eq!(rec.rights, GRANT_READ | GRANT_WRITE);
        assert!(carries_ownership(gid));
        assert!(lookup_by_object_id(0, oid).is_some());
    }

    #[test]
    fn typed_owner_rights_drive_create_projection_and_transfer() {
        object_table::reset_for_test();
        crate::contract_table::set_test_contracts(&[
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 1,
                domain_id: 0,
                target_id: 1,
                ..Default::default()
            },
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 7,
                domain_id: 7,
                target_id: 7,
                ..Default::default()
            },
        ]);
        set_test_owner_access_rights(GRANT_READ);
        let oid = create_ok();
        let src = first_active_grant(oid).unwrap();
        assert_eq!(record(src).unwrap().rights, GRANT_READ);
        assert!(carries_ownership(src));

        publish_grant_projection(src).unwrap();
        assert_eq!(read_proj(src).epoch_id, EPOCH_NONE);

        transfer_object(src, RECIPIENT_CONTRACT, &7u32.to_le_bytes()).unwrap();
        let dst = lookup_by_object_id(7, oid).unwrap();
        assert_eq!(record(dst).unwrap().rights, GRANT_READ);
        assert!(carries_ownership(dst));
    }

    #[test]
    fn governance_config_writer_requires_verified_bound_slot_and_preserves_read_only_loans() {
        use kernel_abi::selected_suite::kernel_config::{
            KERNEL_DOMAIN_CONFIG_BOUND_STATE_KEY as KEY, KERNEL_DOMAIN_CONFIG_OBJECT_TYPE_ID as TYPE,
        };
        object_table::reset_for_test();
        let oid = object_table::seed_imported_type_for_test(64, TYPE);
        let rw = GRANT_READ | GRANT_WRITE;
        assert_eq!(mint_bound_state_root(oid, rw, 9, KEY + 1), Err(GrantError::BadSlot));
        let sender = mint_root_argument_in_domain(oid, rw, 9).unwrap();
        assert_eq!(mapping_rights(sender), Some(GRANT_READ));
        let bound = mint_bound_state_root(oid, rw, 9, KEY).unwrap();
        assert_eq!(mapping_rights(bound), Some(rw));
        assert_eq!(record(bound).unwrap().subject_kind, GRANT_SUBJECT_DOMAIN);
        assert_eq!(record(bound).unwrap().subject_id, 9);
        let ro = mint_bound_state_root(oid, GRANT_READ, 9, KEY).unwrap();
        assert_eq!(mapping_rights(ro), Some(GRANT_READ));
        assert_eq!(crate::policy::type_authority::user_mapping(10, TYPE, rw), GRANT_READ);
        assert!(!crate::domain_table::allows_create(9, TYPE));
        let ordinary = object_table::seed_imported_type_for_test(16, 77);
        let borrowed = mint_bound_state_root(ordinary, rw, 9, KEY).unwrap();
        assert_eq!(
            mapping_rights(borrowed),
            Some(GRANT_READ),
            "reserved slot alone is not write authority"
        );
        set_test_owner_access_rights(GRANT_READ);
        assert_eq!(mint_bound_state_root(oid, rw, 9, KEY), Err(GrantError::BadRights));
        object_table::reset_for_test();
    }

    #[test]
    fn typed_owner_rights_gate_natural_owner_mints() {
        object_table::reset_for_test();
        let oid = create_ok();
        let created = first_active_grant(oid).unwrap();

        let restricted = mint_bound_state_root(oid, GRANT_READ, 9, BOUND_STATE_KEY_NONE).unwrap();
        assert_eq!(record(restricted).unwrap().rights, GRANT_READ);
        assert!(!carries_ownership(restricted));

        revoke_for_test(created);
        revoke_for_test(restricted);
        set_test_owner_access_rights(GRANT_READ);
        assert_eq!(
            mint_bound_state_root(oid, GRANT_READ | GRANT_WRITE, 9, BOUND_STATE_KEY_NONE),
            Err(GrantError::BadRights)
        );
        assert_eq!(
            mint_root_argument_owner(oid, GRANT_READ | GRANT_WRITE, 9),
            Err(GrantError::BadRights)
        );
        let owner = mint_root_argument_owner(oid, GRANT_READ, 9).unwrap();
        assert!(carries_ownership(owner));
    }

    #[test]
    fn transfer_to_present_contract_mints_keyless_domain_grant() {
        object_table::reset_for_test();
        crate::contract_table::set_test_contracts(&[
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 1,
                domain_id: 0,
                target_id: 1,
                ..Default::default()
            },
            crate::contract_table::ContractTableEntryV1 {
                contract_handle: 7,
                domain_id: 7,
                target_id: 7,
                ..Default::default()
            },
        ]);
        let oid = create_ok();
        let src = first_active_grant(oid).unwrap();
        set_bound_state_key(src, 0x51);
        transfer_object(src, RECIPIENT_CONTRACT, &7u32.to_le_bytes()).unwrap();
        assert_eq!(record(src).unwrap().status, GRANT_STATUS_CONSUMED);
        let dst = lookup_by_object_id(7, oid).unwrap();
        assert_ne!(dst, src);
        assert_eq!(record(dst).unwrap().subject_kind, GRANT_SUBJECT_DOMAIN);
        assert_eq!(record(dst).unwrap().subject_id, 7);
        assert!(carries_ownership(src));
        assert!(carries_ownership(dst));
        assert!(lookup_by_bound_state_key(7, 0x51).is_none());
        assert!(lookup_by_object_id(0, oid).is_none());
    }

    #[test]
    fn transfer_rejects_missing_contract_before_consuming_owner() {
        reset_for_test();
        object_table::reset_for_test();
        let oid = create_ok();
        let source = first_active_grant(oid).unwrap();

        // The fixture's root contract remains present so the source grant is
        // usable.  Contract 77 is deliberately absent.
        assert_eq!(
            transfer_object(source, RECIPIENT_CONTRACT, &77u32.to_le_bytes()),
            Err(GrantError::BadSlot)
        );
        assert_eq!(record(source).unwrap().status, GRANT_STATUS_ACTIVE);
        assert!(carries_ownership(source));
    }

    #[test]
    fn transfer_encoded_recipient_mints_no_domain_grant() {
        object_table::reset_for_test();
        let oid = create_ok();
        let src = first_active_grant(oid).unwrap();
        for (form, recipient) in [
            (RECIPIENT_ADDRESS, vec![1; 31]),
            (RECIPIENT_ADDRESS, vec![1; 33]),
            (kernel_abi::gate::RECIPIENT_OBJECT, oid.to_le_bytes().to_vec()),
            (RECIPIENT_CONTRACT, u32::MAX.to_le_bytes().to_vec()),
        ] {
            assert_eq!(transfer_object(src, form, &recipient), Err(GrantError::BadSlot));
            assert_eq!(record(src).unwrap().status, GRANT_STATUS_ACTIVE);
            assert_eq!(first_active_grant(oid), Some(src));
        }
        transfer_object(src, RECIPIENT_ADDRESS, &[1; 32]).unwrap();
        assert_eq!(record(src).unwrap().status, GRANT_STATUS_CONSUMED);
        assert!(first_active_grant(oid).is_none());
    }

    #[test]
    fn root_argument_grant_never_becomes_natural_owner() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let imported_owner = first_active_grant(oid).unwrap();
        revoke_for_test(imported_owner);
        let borrowed = mint_root_argument_root(oid, GRANT_READ | GRANT_WRITE).expect("root argument grant");
        assert!(!carries_ownership(borrowed));
        assert_eq!(
            transfer_object(borrowed, RECIPIENT_ADDRESS, &[7; 32]),
            Err(GrantError::NotFullObject)
        );
        assert_eq!(delete_owner(borrowed), Err(GrantError::NoDelete));
        assert!(!object_table::get(oid).unwrap().is_deleted());
    }

    #[test]
    fn lookup_by_key_and_domain_bound() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        // Named state is bound on import/entry, never supplied to CREATE.
        set_bound_state_key(first_active_grant(oid).unwrap(), 0xAB);
        let gid = lookup_by_bound_state_key(0, 0xAB).unwrap();
        assert_eq!(lookup_object(gid), Some(oid));
        assert!(lookup_by_bound_state_key(0, 0xCC).is_none());
        assert_eq!(lookup_by_object_id(0, oid), Some(gid));
    }

    #[test]
    fn domain_bound_stages_existing_grant_without_mint() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        set_bound_state_key(first_active_grant(oid).unwrap(), 0xAB);
        let gid = lookup_by_bound_state_key(0, 0xAB).unwrap();
        let n_before = grant_count();
        let mut stored = 0u32;
        stage_domain_bound(&mut stored, 0, 0xAB, 0).unwrap();
        activate_test_child();
        assert_eq!(grant_count(), n_before);
        assert_eq!(record(gid).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(lookup_object(gid), Some(oid));
        let mut miss = 0u32;
        assert_eq!(stage_domain_bound(&mut miss, 0, 0xCC, 0), Err(GrantError::NotFound));
        let mut none_key = 0u32;
        assert_eq!(
            stage_domain_bound(&mut none_key, 0, BOUND_STATE_KEY_NONE, 0),
            Err(GrantError::BadSlot)
        );
    }

    #[test]
    fn linear_transfer_consumes_parent_no_further_derive() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one_with_key(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_LINEAR_TRANSFER, 0x51, 0).unwrap();
        assert_eq!(
            commit_staged_call(2),
            Err(GrantError::View),
            "an unassigned child is not a valid frame"
        );
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        activate_test_child();
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_CONSUMED);
        let child = grant_count() - 1;
        assert_eq!(record(child).unwrap().subject_kind, GRANT_SUBJECT_DOMAIN);
        assert_eq!(lookup_by_bound_state_key(0, 0x51), Some(child));
        assert_eq!(
            stage_one(parent, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0,),
            Err(GrantError::NotActive)
        );
    }

    #[test]
    fn linear_transfer_requires_complete_typed_owner_rights() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        assert_eq!(
            stage_one_with_key(parent, GRANT_READ, OBJECT_POLICY_LINEAR_TRANSFER, 0x51, 0,),
            Err(GrantError::BadRights)
        );
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert_eq!(pending_count(), 0);
    }

    #[test]
    fn lifecycle_rw_return_republishes_mapping_and_separates_frame_intervals() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let old_epoch = read_proj(parent).epoch_id;
        let facts = resume_facts(1, 1).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        let before_call = TEST_MEMORY_WRITES.get();
        activate_test_child();
        let child = grant_count() - 1;
        let child_frame = current_frame_id();
        let child_epoch = read_proj(child).epoch_id;
        assert_eq!(
            TEST_MEMORY_WRITES.get().1,
            before_call.1,
            "RW borrow does not issue MEMORY for an inactive parent"
        );
        assert_eq!(
            crate::write_epoch::interval_for_test(old_epoch),
            (parent, FRAME_ID_ROOT, true)
        );
        assert_eq!(
            crate::write_epoch::interval_for_test(child_epoch),
            (child, child_frame, false)
        );
        assert!(
            !resume_facts_match(1, 1, facts),
            "actual Grant suspension still invalidates authority"
        );
        on_child_frame_return(2).unwrap();
        set_test_view(1);
        crate::kernel_state::set_current_slot(1);
        let before_resume = TEST_MEMORY_WRITES.get();
        converge_parent_resume().unwrap();
        assert_eq!(
            TEST_MEMORY_WRITES.get().0,
            before_resume.0,
            "restored authority reuses an unchanged retained mapping"
        );
        assert_eq!(
            crate::write_epoch::interval_for_test(child_epoch),
            (child, child_frame, true)
        );
        let resumed_epoch = read_proj(parent).epoch_id;
        assert_ne!(resumed_epoch, old_epoch);
        assert_eq!(
            crate::write_epoch::interval_for_test(resumed_epoch),
            (parent, FRAME_ID_ROOT, false)
        );
        assert!(
            crate::write_epoch::object_has_epoch(oid),
            "UPDATE candidate evidence survives suspension"
        );
    }

    #[test]
    fn lifecycle_callback_cannot_publish_suspended_ancestor_authority() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
        activate_test_child();
        let child = grant_count() - 1;
        suspend_view(2).unwrap();
        assert!(is_assigned_frame_id(crate::frame_table::publish_cross_domain(
            2, 3, 1, 0
        )));
        set_test_view(3);
        crate::kernel_state::set_current_slot(3);
        converge_grant_view().unwrap();
        assert!(
            grant_projected_on_view(parent, 1),
            "suspended view retains a PTE but cannot execute or export authority"
        );
        assert!(!grant_projected_on_view(parent, 3));
        assert!(
            !grant_projected_on_view(child, 3),
            "B frame authority is not A2 authority"
        );
        assert_eq!(publish_grant_projection(parent), Err(GrantError::NotActive));
        assert_eq!(publish_grant_projection(child), Err(GrantError::NotActive));
    }

    #[test]
    fn lifecycle_epoch_exhaustion_does_not_publish_resume_stamp() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        suspend_view(1).unwrap();
        let unverified = read_view_stamp(1);
        while crate::write_epoch::can_open() {
            crate::write_epoch::open(gid, oid, FRAME_ID_ROOT).unwrap();
        }
        assert_eq!(converge_parent_resume(), Err(GrantError::Epoch));
        assert_eq!(read_view_stamp(1), unverified);
        assert_eq!(read_proj(gid).epoch_id, EPOCH_NONE);
        let facts = resume_facts(1, 1).expect("authority can remain valid while intervals are not ready");
        assert_eq!(resume_parent_intervals(1, 1, facts), Err(GrantError::Epoch));
    }

    #[test]
    fn lifecycle_nested_callback_gets_only_its_explicit_mapping_rights() {
        for rights in [GRANT_READ, GRANT_READ | GRANT_WRITE] {
            object_table::reset_for_test();
            let oid = object_table::seed_imported_rw_for_test(16);
            let parent = first_active_grant(oid).unwrap();
            converge_grant_view().unwrap();
            stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_WRITE, 0).unwrap();
            activate_test_child();
            let child = grant_count() - 1;
            let policy = if rights & GRANT_WRITE != 0 {
                OBJECT_POLICY_READ_WRITE
            } else {
                OBJECT_POLICY_READ_ONLY
            };
            // Production stage_call_object_slots starts each CALL with a fresh candidate.
            discard_staged();
            stage_one(child, rights, policy, 0).unwrap();
            suspend_view(2).unwrap();
            assert!(is_assigned_frame_id(crate::frame_table::publish_cross_domain(
                2, 3, 1, 0
            )));
            set_test_view(3);
            crate::kernel_state::set_current_slot(3);
            commit_staged_call(3).unwrap();
            converge_grant_view().unwrap();
            let callback = grant_count() - 1;
            let row = read_proj(callback);
            assert_eq!(row.mapping_rights, rights);
            assert_eq!(TEST_MEMORY_WRITES.get().2, rights & GRANT_WRITE != 0);
            assert!(!grant_projected_on_view(parent, 3));
            assert!(!grant_projected_on_view(child, 3));
            assert_eq!(record(parent).unwrap().status, GRANT_STATUS_SUSPENDED);
            on_child_frame_return(3).unwrap();
            set_test_view(2);
            crate::kernel_state::set_current_slot(2);
            let before = TEST_MEMORY_WRITES.get();
            converge_parent_resume().unwrap();
            assert_eq!(TEST_MEMORY_WRITES.get().0, before.0);
            assert_eq!(record(child).unwrap().status, GRANT_STATUS_ACTIVE);
            assert_eq!(record(parent).unwrap().status, GRANT_STATUS_SUSPENDED);
            on_child_frame_return(2).unwrap();
            set_test_view(1);
            crate::kernel_state::set_current_slot(1);
            converge_parent_resume().unwrap();
            assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
            assert_eq!(record(child).unwrap().status, GRANT_STATUS_CONSUMED);
            assert_eq!(record(callback).unwrap().status, GRANT_STATUS_CONSUMED);
        }
    }

    #[test]
    fn lifecycle_independent_grants_keep_mapping_union_without_combining_authority() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let rw = first_active_grant(oid).unwrap();
        let ro =
            mint_root_with_mapping(oid, GRANT_READ, GRANT_READ, GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, false).unwrap();
        publish_grant_projection(rw).unwrap();
        publish_grant_projection(ro).unwrap();
        assert!(read_proj(rw).live() && read_proj(ro).live());
        assert!(
            TEST_MEMORY_WRITES.get().2,
            "independent RW keeps the actual mapping writable"
        );
        assert_eq!(record(ro).unwrap().rights, GRANT_READ);
        assert_eq!(encode_view(ro).unwrap().word4, GRANT_READ);
        let calls = TEST_MEMORY_WRITES.get();
        revoke_grant_projection(ro).unwrap();
        assert_eq!(
            TEST_MEMORY_WRITES.get(),
            calls,
            "removing R does not remove independent RW"
        );
        publish_grant_projection(ro).unwrap();
        TEST_CLEAR_FAIL.set(true);
        assert_eq!(revoke_grant_projection(rw), Err(GrantError::View));
        assert!(
            read_proj(rw).live() && read_proj(ro).live(),
            "failed narrowing preserves metadata"
        );
        TEST_CLEAR_FAIL.set(false);
        revoke_grant_projection(rw).unwrap();
        assert!(
            !TEST_MEMORY_WRITES.get().2,
            "remaining independent R requires a permission downgrade"
        );
        assert!(read_proj(ro).live());
        assert!(!crate::write_epoch::object_has_dirty(oid));
        assert!(crate::write_epoch::object_has_epoch(oid));
    }

    #[test]
    fn rw_suspend_preserves_independent_grants_and_restores_its_own_writer() {
        for rights in [GRANT_READ, GRANT_READ | GRANT_WRITE] {
            object_table::reset_for_test();
            let oid = object_table::seed_imported_rw_for_test(16);
            let parent = first_active_grant(oid).unwrap();
            let independent =
                mint_root_with_mapping(oid, rights, rights, GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, false).unwrap();
            converge_grant_view().unwrap();
            suspend_view(1).unwrap();
            apply_parent_action(parent, ParentAction::Suspend).unwrap();
            assert!(!read_proj(parent).live());
            assert!(read_proj(independent).live());
            assert_eq!(record(independent).unwrap().status, GRANT_STATUS_ACTIVE);
            assert_eq!(TEST_MEMORY_WRITES.get().2, rights & GRANT_WRITE != 0);
            mark_status(parent, GRANT_STATUS_ACTIVE).unwrap();
            converge_parent_resume().unwrap();
            assert!(read_proj(parent).live() && read_proj(independent).live());
            assert_ne!(read_proj(parent).epoch_id, EPOCH_NONE);
            assert!(TEST_MEMORY_WRITES.get().2);
        }
    }

    #[test]
    fn rw_suspend_failed_revoke_does_not_commit_suspension() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        suspend_view(1).unwrap();
        TEST_CLEAR_FAIL.set(true);
        assert_eq!(
            apply_parent_action(parent, ParentAction::Suspend),
            Err(GrantError::View)
        );
        assert_eq!(record(parent).unwrap().status, GRANT_STATUS_ACTIVE);
        assert!(read_proj(parent).live());
        assert_eq!(read_proj(parent).epoch_id, EPOCH_NONE);
        TEST_CLEAR_FAIL.set(false);
    }

    #[test]
    fn lifecycle_cleanup_tokens_are_not_physical_write_evidence() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_rw_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        publish_grant_projection(gid).unwrap();
        TEST_CLEAR_TOKEN.set(123);
        revoke_grant_projection(gid).unwrap();
        assert!(!crate::write_epoch::object_has_dirty(oid));
        assert!(
            crate::write_epoch::object_has_epoch(oid),
            "retain conservative write provenance"
        );
    }

    #[test]
    fn lifecycle_recreated_view_cannot_reuse_old_convergence_stamp() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let old = current_user_view().unwrap();
        drop_projections_for_view(old).unwrap();
        TEST_VIEW.set(old + 10);
        converge_grant_view().unwrap();
        assert!(
            find_proj(gid, old + 10).is_some(),
            "new view must publish its own authority"
        );
    }

    #[test]
    fn lifecycle_failed_clear_cannot_publish_converged_stamp() {
        object_table::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        let before = read_view_stamp(stamp_pid());
        mark_status(gid, kernel_abi::gate::GRANT_STATUS_REVOKED).unwrap();
        TEST_CLEAR_FAIL.set(true);
        assert_eq!(converge_grant_view(), Err(GrantError::View));
        assert_eq!(read_view_stamp(stamp_pid()), before);
        assert!(
            read_proj(gid).live(),
            "failed revoke must retain metadata for fail-closed cleanup"
        );
    }

    #[test]
    fn w29_subject_epoch_changes_reuse_identical_final_permissions() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        let oid = object_table::seed_imported_for_test(16);
        let gid = first_active_grant(oid).unwrap();
        converge_grant_view().unwrap();
        assert_eq!(
            TEST_MEMORY_WRITES.get(),
            (1, 0, false),
            "UNSET publishes once without CLEAR"
        );
        assert!(read_proj(gid).live());
        converge_grant_view().unwrap();
        assert_eq!(TEST_MEMORY_WRITES.get(), (1, 0, false), "matching stamp skips MEMORY");
        bump_subject(GRANT_SUBJECT_FRAME, 0).unwrap();
        converge_grant_view().unwrap();
        assert_eq!(
            TEST_MEMORY_WRITES.get(),
            (1, 0, false),
            "changed epoch with identical final permissions keeps PTEs"
        );
        assert!(read_proj(gid).live());

        // A different frame bucket is not authority for this view and must
        // not reintroduce the deleted global-invalidation behavior.
        bump_subject(GRANT_SUBJECT_FRAME, 7).unwrap();
        converge_grant_view().unwrap();
        assert_eq!(
            TEST_MEMORY_WRITES.get(),
            (1, 0, false),
            "unrelated frame changes stay scoped"
        );
    }

    #[test]
    fn w28_effect_strips_parent_on_consume() {
        reset_for_test();
        object_table::reset_for_test();
        crate::write_epoch::reset_for_test();
        TEST_TRACE_LEVEL.set(TRACE_LEVEL_EFFECT);
        let oid = object_table::seed_imported_rw_for_test(16);
        let parent = first_active_grant(oid).unwrap();
        publish_grant_projection(parent).unwrap();
        stage_one(parent, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_READ_ONLY, 0).unwrap();
        activate_test_child();
        let child = grant_count() - 1;
        assert_eq!(record(child).unwrap().parent_grant_id, parent);
        assert_eq!(record(child).unwrap().parent_action, ParentAction::Keep as u32);
        on_child_frame_return(2).unwrap();
        assert_eq!(record(child).unwrap().status, GRANT_STATUS_CONSUMED);
        assert_eq!(
            record(child).unwrap().parent_grant_id,
            GRANT_ID_NONE,
            "EFFECT drops parent refs on retired rows"
        );
        assert_eq!(
            record(child).unwrap().parent_action,
            GRANT_PARENT_NONE,
            "EFFECT must not retain an action for a dropped parent"
        );
    }
}
