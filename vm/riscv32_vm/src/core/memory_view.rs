//! VM-owned authoritative page mapping backend.
//!
//! Physical authority is divided as follows:
//!
//! ```text
//! PageSpan:   opaque handle -> a run of backend pages
//! GlobalMap:  VA page       -> PageSpanHandle + page index + kernel R/W/X
//! MemoryView: VA page       -> user U/R/W/X projection over that same binding
//! ```
//!
//! A user projection never carries a second copy of the backend page identity;
//! it only narrows what USER mode may do with the binding already published in
//! the `GlobalMap`. Therefore instruction fetch, data access, call-gate range
//! checks and HCALL access to user pages all resolve through one table.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use txplane_abi::suite::stable_v1::core::{
    PAGE_R, PAGE_U, PAGE_W, PAGE_X, PagePermV1, SLOT_ID_NONE, is_live_opaque_id, is_valid_page_perm,
};
use txplane_abi::suite::stable_v1::layout::AddressSpaceProfileV1;
use txplane_abi::suite::stable_v1::resource_budget::ACTIVE_SLOTS;

pub use super::domain_load::{BackingId, MemberIndex, PrivatePageOwner};

use super::backing_store::TransactionLease;
use super::domain_load::MemberDirectoryBlueprint;
use super::guest_memory::GuestMemory;
#[cfg(feature = "mmu-flow-profile")]
use super::mmu_flow_profile::{self, CostOperation};

#[cfg(feature = "e07-execution-boundaries")]
#[path = "execution_projection.rs"]
mod execution_projection;
#[path = "object_plan.rs"]
mod object_plan;
#[path = "memory_view_object_dirty.rs"]
mod object_dirty;
use object_dirty::ObjectDirtyReceipt;
#[cfg(feature = "e07-execution-boundaries")]
pub(crate) use execution_projection::UserExecutionBinding;
#[cfg(feature = "e07-transport")]
pub(crate) use object_plan::PreparedObjectPageList;
use object_plan::{GuestPermissionRun, ObjectIdentity};

// Only Host publication preparation uses these wrappers. Non-diagnostic
// expansion is exactly the original expression; shared Software lookup helpers
// never acquire a counter, clock, branch, or diagnostic context.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
macro_rules! host_write_part {
    ($part:ident, $operation:expr) => {{
        #[cfg(feature = "mmu-flow-profile")]
        let _part = mmu_flow_profile::write_prepare_part(mmu_flow_profile::WritePreparePart::$part);
        $operation
    }};
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
macro_rules! host_write_owner_slot {
    ($tables:expr, $backing:expr) => {{
        #[cfg(feature = "mmu-flow-profile")]
        {
            let mut rows = 0;
            let result = {
                let _part =
                    mmu_flow_profile::write_prepare_part(mmu_flow_profile::WritePreparePart::Owner);
                $tables.slot_backing_ids.iter().find_map(|(slot, id)| {
                    rows += 1;
                    (*id == $backing).then_some(*slot)
                })
            };
            mmu_flow_profile::write_prepare_increment_by(
                mmu_flow_profile::Counter::HostWritePrepareOwnerScanRows,
                rows,
            );
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        {
            $tables.owner_slot_for_backing($backing)
        }
    }};
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
macro_rules! host_write_bitmap_index {
    ($bitmap:expr, $page:expr) => {{
        #[cfg(feature = "mmu-flow-profile")]
        {
            let mut comparisons = 0;
            let result = {
                let _part = mmu_flow_profile::write_prepare_part(
                    mmu_flow_profile::WritePreparePart::BinarySearch,
                );
                $bitmap.backend_pages.binary_search_by(|candidate| {
                    comparisons += 1;
                    candidate.cmp(&$page)
                })
            };
            mmu_flow_profile::write_prepare_increment_by(
                mmu_flow_profile::Counter::HostWritePrepareBinaryComparisons,
                comparisons,
            );
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        {
            $bitmap.backend_pages.binary_search(&$page)
        }
    }};
}

pub const MEMORY_PAGE_SIZE: u32 = txplane_abi::suite::stable_v1::core::PAGE_SIZE;

/// What an access wants to do with a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    Execute,
    Read,
    Write,
}

impl AccessKind {
    /// Required `R/W/X` bits. A write implies a read.
    pub fn required_bits(self) -> PagePermV1 {
        match self {
            AccessKind::Execute => PAGE_X,
            AccessKind::Read => PAGE_R,
            AccessKind::Write => PAGE_R | PAGE_W,
        }
    }
}

/// Fully resolved USER projection consumed by the optional Host-MMU mapping
/// builder. It contains no Host address or fd identity and therefore cannot
/// become a second authorization source.
#[cfg(feature = "host-mmu")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedUserPage {
    pub virtual_page: u32,
    pub backend_page: u32,
    pub perm: PagePermV1,
}

/// Fully resolved KERNEL mapping consumed by the optional Host-MMU builder.
/// `fetch` is true only for immutable host-classified kernel code; ordinary
/// GlobalMap execute bits never become privileged fetch authority by accident.
#[cfg(feature = "host-mmu")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedKernelPage {
    pub virtual_page: u32,
    pub backend_page: u32,
    pub perm: PagePermV1,
    pub fetch: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryViewError {
    InvalidRequest,
    InvalidRange,
    InvalidPermissions,
    /// The range is already bound in the `GlobalMap`.
    MappingConflict,
    /// No `GlobalMap` binding covers the range.
    NotMapped,
    /// Mapped, but the requested access is not permitted.
    PermissionDenied,
    /// Zero, never created, or already destroyed `MemoryViewID`.
    InvalidView,
    /// The view still holds user projections.
    ViewNotEmpty,
    /// Zero, never created, or already dropped `PageSpanHandle`.
    InvalidSpan,
    /// The span is still bound or still projected somewhere.
    SpanInUse,
    /// The span belongs to the host beyond this slot's lifetime (artifact pages).
    SpanRetained,
    /// No backend pages left, or the backend was never configured.
    ResourceExhausted,
}

/// Classification of a write's dirty/watch authority, resolved from the active
/// view and pinned to a backend page before any byte is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePermitClass {
    /// Slot-private page: the write belongs to one member of one slot backing.
    SlotPrivate { owner_slot: u32, member_index: u32 },
    /// Shared writable object: the write updates the transaction object watch.
    ObjectWatch { object_handle: u32 },
    /// No write-evidence authority (kernel/host pages without a tracked owner).
    None,
}

/// Host-resolved authorization snapshot for one backend-page write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritePermit {
    view_id: u32,
    execution_epoch: u64,
    backend_page: u32,
    class: WritePermitClass,
    // The authorizing Kernel view may survive retirement of the target slot.
    // Pin the target identity/epoch separately, not just the caller's epoch.
    private_owner: Option<PrivatePageOwner>,
    backing_epoch: Option<u64>,
}

/// Preserve the two original publication failure stages without formatting on
/// the success path. This is not an execution-time authorization capability.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HostWriteTargetPreparationError {
    Permit(MemoryViewError),
    Target(MemoryViewError),
}

impl WritePermit {
    pub fn view_id(&self) -> u32 {
        self.view_id
    }
    pub fn execution_epoch(&self) -> u64 {
        self.execution_epoch
    }
    pub fn backend_page(&self) -> u32 {
        self.backend_page
    }
    pub fn class(&self) -> WritePermitClass {
        self.class
    }
}

// A software watch records membership once per evidence interval. Consecutive
// scalar stores into the same page need only one insertion. The hint is
// owned by the set: fork/rollback copies both together, capture/remove drops
// the matching hint, and draining one execution cannot affect another.
#[cfg(feature = "e07-object-source")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SoftwareDirtyPages {
    pages: BTreeSet<u32>,
    last_marked: Option<u32>,
}

#[cfg(not(feature = "e07-object-source"))]
type SoftwareDirtyPages = BTreeSet<u32>;

#[cfg(feature = "e07-object-source")]
impl SoftwareDirtyPages {
    #[inline]
    fn insert(&mut self, page: u32) {
        if self.last_marked != Some(page) {
            self.pages.insert(page);
            self.last_marked = Some(page);
        }
    }

    fn remove(&mut self, page: &u32) {
        if self.last_marked == Some(*page) {
            self.last_marked = None;
        }
        self.pages.remove(page);
    }

    fn clear(&mut self) {
        self.last_marked = None;
        self.pages.clear();
    }
}

// Expose set queries without allowing an unchecked mutation of the evidence.
#[cfg(feature = "e07-object-source")]
impl std::ops::Deref for SoftwareDirtyPages {
    type Target = BTreeSet<u32>;

    fn deref(&self) -> &Self::Target {
        &self.pages
    }
}

#[cfg(feature = "e07-object-source")]
impl<'a> IntoIterator for &'a SoftwareDirtyPages {
    type Item = &'a u32;
    type IntoIter = std::collections::btree_set::Iter<'a, u32>;

    fn into_iter(self) -> Self::IntoIter {
        self.pages.iter()
    }
}

/// The absence of runtime writes is an empty set, never a backend selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirtyEvidenceSource {
    SoftwareCompatibility,
    RuntimeOnly,
}

/// Fixed-capacity write evidence prepared while a backing/member or object
/// page set is published.  Runtime writes only locate a pre-bound page and set
/// one bit; they never grow a tree after guest-visible bytes have changed.
///
/// The page vector is sorted once at publication.  A compact bit vector keeps
/// the record proportional to the pages this transaction actually tracks,
/// rather than allocating a guest-address-space-sized bitmap per view.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreboundDirtyBitmap {
    backend_pages: Vec<u32>,
    words: Vec<DirtyWord>,
}

/// Cloning a candidate copies bits, never shares its unpublished evidence.
/// Only a published Host write target explicitly shares the fixed word.
#[cfg(feature = "host-mmu")]
#[derive(Debug)]
struct DirtyWord(std::sync::Arc<std::sync::atomic::AtomicU64>);

#[cfg(feature = "host-mmu")]
impl DirtyWord {
    fn new(value: u64) -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
            value,
        )))
    }
    fn get(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn mark(&self, mask: u64) {
        self.0.fetch_or(mask, std::sync::atomic::Ordering::Relaxed);
    }
    fn clear_mask(&mut self, mask: u64) {
        self.0.fetch_and(!mask, std::sync::atomic::Ordering::Relaxed);
    }
    fn clear(&mut self) {
        self.0.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

// No Host capability means no atomic/Arc dirty-bit storage in software builds.
#[cfg(not(feature = "host-mmu"))]
#[derive(Debug)]
struct DirtyWord(u64);
#[cfg(not(feature = "host-mmu"))]
impl DirtyWord {
    fn new(value: u64) -> Self {
        Self(value)
    }
    fn get(&self) -> u64 {
        self.0
    }
    fn mark(&mut self, mask: u64) {
        self.0 |= mask;
    }
    fn clear_mask(&mut self, mask: u64) { self.0 &= !mask; }
    fn clear(&mut self) {
        self.0 = 0;
    }
}

impl Clone for DirtyWord {
    fn clone(&self) -> Self {
        Self::new(self.get())
    }
}
impl PartialEq for DirtyWord {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}
impl Eq for DirtyWord {}

impl PreboundDirtyBitmap {
    fn new(mut backend_pages: Vec<u32>) -> Self {
        backend_pages.sort_unstable();
        backend_pages.dedup();
        let word_count = backend_pages.len().div_ceil(u64::BITS as usize);
        Self {
            backend_pages,
            words: (0..word_count).map(|_| DirtyWord::new(0)).collect(),
        }
    }

    fn mark(&mut self, backend_page: u32) -> Result<(), MemoryViewError> {
        let page_index = self
            .backend_pages
            .binary_search(&backend_page)
            .map_err(|_| MemoryViewError::PermissionDenied)?;
        let word_index = page_index / u64::BITS as usize;
        let bit_index = page_index % u64::BITS as usize;
        self.words[word_index].mark(1u64 << bit_index);
        Ok(())
    }

    /// Whether this fixed-capacity record was prepared for `backend_page`.
    /// This is deliberately distinct from [`Self::contains`]: membership is
    /// checked before a Host store, while `contains` reports evidence only
    /// after that authorized store has set its dirty bit.
    fn clear_page(&mut self, backend_page: u32) -> Result<(), MemoryViewError> {
        let index = self.backend_pages.binary_search(&backend_page).map_err(|_| MemoryViewError::PermissionDenied)?;
        let word = index / 64;
        self.words[word].clear_mask(1u64 << (index % 64));
        Ok(())
    }

    fn tracks(&self, backend_page: u32) -> bool {
        self.backend_pages.binary_search(&backend_page).is_ok()
    }

    fn contains(&self, backend_page: u32) -> bool {
        self.backend_pages
            .binary_search(&backend_page)
            .ok()
            .is_some_and(|page_index| {
                let word_index = page_index / u64::BITS as usize;
                let bit_index = page_index % u64::BITS as usize;
                self.words[word_index].get() & (1u64 << bit_index) != 0
            })
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|word| word.get() == 0)
    }

    fn clear(&mut self) {
        for word in &mut self.words {
            word.clear();
        }
    }

    /// Extend a prepared record at a new binding boundary while retaining any
    /// sticky object-write evidence already observed in this transaction.
    fn with_additional_pages(&self, additional_pages: &[u32]) -> Self {
        let mut backend_pages = self.backend_pages.clone();
        backend_pages.extend_from_slice(additional_pages);
        let mut replacement = Self::new(backend_pages);
        for backend_page in self.marked_pages() {
            replacement
                .mark(backend_page)
                .expect("existing bitmap pages remain present after extension");
        }
        replacement
    }

    fn marked_pages(&self) -> impl Iterator<Item = u32> + '_ {
        self.backend_pages
            .iter()
            .enumerate()
            .filter_map(|(page_index, backend_page)| {
                let word_index = page_index / u64::BITS as usize;
                let bit_index = page_index % u64::BITS as usize;
                (self.words[word_index].get() & (1u64 << bit_index) != 0).then_some(*backend_page)
            })
    }
}

/// Non-guest-controlled intent carried by every mutable write API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteIntent {
    /// Guest stores, Kernel copies and host writes on behalf of active execution.
    Execution,
    /// Only `MemoryTransaction` may use this, and only on unpublished pages.
    BaselineInit,
}

/// Backend geometry the host installs before any allocation happens.
///
/// `adopt_backend_span` may wrap any page below `backend_page_count`, because the
/// host loader binds natively loaded images at their own addresses. The
/// allocator is deliberately narrower: it only hands out
/// `[alloc_base_page, alloc_limit_page)`, so a fresh span can never collide with
/// a page some image already owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryBackendConfig {
    /// Total backend pages the guest memory can address.
    pub backend_page_count: u32,
    /// First backend page the allocator may hand out.
    pub alloc_base_page: u32,
    /// One past the last backend page the allocator may hand out.
    pub alloc_limit_page: u32,
    pub user_arena_base: u32,
    pub slot_span: u32,
    /// Number of activation windows admitted within the address-space geometry.
    /// `owner_slot` is never allowed to create geometry outside this bound.
    pub max_slots: u32,
}

impl MemoryBackendConfig {
    fn slot_base(&self, owner_slot: u32) -> Option<u32> {
        if self.slot_span == 0 || owner_slot >= self.max_slots {
            return None;
        }
        self.user_arena_base
            .checked_add(owner_slot.checked_mul(self.slot_span)?)
    }
}

/// Trusted per-view metadata behind `resolve_view`.
///
/// The interpreter takes the SP validation window and the slot-level CFI base
/// from here, so neither can be supplied by a guest request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryViewMetadata {
    /// `SLOT_ID_NONE` marks the boot view, which can never become a user target.
    pub owner_slot: u32,
    pub slot_base: u32,
    pub stack_base: u32,
    pub stack_top: u32,
    pub execution_epoch: u64,
}

impl MemoryViewMetadata {
    /// Boot view: kernel-only, no owning slot and no user stack window.
    pub fn kernel_boot() -> Self {
        Self {
            owner_slot: SLOT_ID_NONE,
            slot_base: 0,
            stack_base: 0,
            stack_top: 0,
            execution_epoch: 0,
        }
    }

    pub fn user_slot(owner_slot: u32, slot_base: u32, stack_base: u32, stack_top: u32) -> Self {
        Self {
            owner_slot,
            slot_base,
            stack_base,
            stack_top,
            execution_epoch: 0,
        }
    }

    pub fn is_user_view(&self) -> bool {
        self.owner_slot != SLOT_ID_NONE
    }

    /// Whether `virtual_address` falls in this view's own slot window.
    ///
    /// Each view has exactly one owning slot, and the interpreter
    /// takes the slot-level CFI base from that field. A view that ran code from
    /// another slot would therefore mask jumps against a base that does not
    /// describe the code being executed, so the two must agree.
    pub fn owns_address(&self, virtual_address: u32, slot_span: u32) -> bool {
        self.is_user_view()
            && virtual_address >= self.slot_base
            && self
                .slot_base
                .checked_add(slot_span)
                .is_some_and(|end| virtual_address < end)
    }

    /// `stack_base <= sp <= stack_top` with 16-byte alignment; `sp == stack_top`
    /// means the slot has not pushed a frame yet.
    pub fn accepts_stack_pointer(&self, stack_pointer: u32) -> bool {
        self.is_user_view()
            && stack_pointer % txplane_abi::suite::stable_v1::layout::STACK_ALIGNMENT == 0
            && stack_pointer >= self.stack_base
            && stack_pointer <= self.stack_top
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageSpan {
    pub backend_page: u32,
    pub page_count: u32,
    /// Set for spans the host owns beyond any one slot's lifetime.
    ///
    /// The artifact cache's code and read-only pages are shared by every slot that
    /// runs the domain (T2 §4.1 step 5). `drop_span` only refuses a span that is
    /// still bound, so once a releasing slot unbinds its own code VA the artifact's
    /// span would look unused — and dropping it would corrupt every later activation
    /// of that domain. The host marks such spans; no memory operation can.
    pub host_retained: bool,
}

/// Host-authoritative classification for pages that belong to the trusted
/// kernel image rather than to a slot or object.
///
/// This is deliberately not part of `MemoryOpV1`: a guest memory request may
/// bind an ordinary page, but it cannot turn that page into a trusted HCALL
/// buffer or executable kernel code. Classification is attached to physical
/// backing identity and therefore survives alias removal and rebinding until
/// that backing is safely released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelPageClass {
    Data,
    ReadOnly,
    Code,
}

/// One `GlobalMap` entry: which span page backs this VA and what the kernel may
/// do with it. `PAGE_U` never appears here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalBinding {
    pub span: u32,
    pub span_page: u32,
    pub backend_page: u32,
    pub perm: PagePermV1,
    /// Slot that exclusively owns this writable/private backing page.
    ///
    /// The authority is stored by backend page in [`MemoryViewTable`]; this
    /// cached copy makes bindings inspectable without letting a guest choose an
    /// owner. Unbinding and rebinding therefore cannot launder a private page
    /// into another slot.
    pub private_owner: Option<u32>,
    /// Set by the host for pages that may never be projected into a user view.
    ///
    /// T1 §6.2 requires that a target view expose no kernel-private page, and
    /// §2.1 that user mode can neither fetch nor read/write them in *any* view. A
    /// permission check cannot express that on its own: a kernel page bound `R|W`
    /// satisfies a requested `R|W`, so without this marker the kernel could open its
    /// own memory to USER with one `SET_VIEW_PERM`.
    ///
    /// The marker is host-side only — no memory operation can set or clear it — and
    /// it is deliberately *not* inferred from "bound without a projection", because
    /// T4 §4.2 has the kernel bind object materializations first and open user
    /// permissions later.
    pub kernel_page: Option<KernelPageClass>,
}

#[derive(Debug, Clone)]
struct MemoryView {
    metadata: MemoryViewMetadata,
    /// VA page -> user projection permissions, always including `PAGE_U`.
    projection: BTreeMap<u32, PagePermV1>,
}

/// One read-only borrow of a live USER row and its authoritative table. Host
/// access can check the epoch and translate through the same row lookup. This
/// is not a cached permission: every translation still checks the live binding,
/// projection and owner. The borrow prevents table mutation/replacement until
/// the last use; no pointer identity or global execution epoch is a cache key.
pub(crate) struct UserTranslation<'a> {
    tables: &'a MemoryViewTable,
    view: &'a MemoryView,
}

impl UserTranslation<'_> {
    #[cfg(feature = "host-mmu")]
    pub(crate) fn metadata(&self) -> MemoryViewMetadata {
        self.view.metadata
    }

    pub(crate) fn translate(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        self.tables.walk(virtual_address, len, |page, binding| {
            self.validate_page(page, binding, access)
        })
    }

    pub(crate) fn translate_one(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<u32, MemoryViewError> {
        let (page, offset) = single_page(virtual_address, len)?;
        let binding = self
            .tables
            .global
            .get(&page)
            .ok_or(MemoryViewError::NotMapped)?;
        self.validate_page(page, binding, access)?;
        backend_address(binding, offset)
    }

    fn validate_page(
        &self,
        page: u32,
        binding: &GlobalBinding,
        access: AccessKind,
    ) -> Result<(), MemoryViewError> {
        let address = page * MEMORY_PAGE_SIZE;
        self.tables
            .validate_projection_address(self.view.metadata, address, MEMORY_PAGE_SIZE)?;
        let required = access.required_bits();
        let object_projection = self
            .tables
            .is_object_projection_range(address, MEMORY_PAGE_SIZE);
        let projection = self
            .view
            .projection
            .get(&page)
            .copied()
            .ok_or(MemoryViewError::PermissionDenied)?;
        if projection & PAGE_U == 0 || projection & required != required {
            return Err(MemoryViewError::PermissionDenied);
        }
        // A projection can never exceed its binding, but re-check so a future
        // relaxation cannot silently widen user authority.
        if binding.perm & required != required {
            return Err(MemoryViewError::PermissionDenied);
        }
        if binding.kernel_page.is_some()
            || (!object_projection
                && (binding
                    .private_owner
                    .is_some_and(|owner| owner != self.view.metadata.owner_slot)
                    || (projection & PAGE_W != 0
                        && binding.private_owner != Some(self.view.metadata.owner_slot))))
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    // Only the metadata/translation entry lookups, not write-permit resolution
    // or unrelated table operations. No counter exists in production builds.
    static LOGICAL_VIEW_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A backing-store mutation that only becomes visible when a transaction commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingWrite {
    Zero {
        backend_page: u32,
        page_count: u32,
    },
    Copy {
        source_backend_page: u32,
        destination_backend_page: u32,
        page_count: u32,
    },
    /// Literal bytes at a backend offset: image content and the relocations the
    /// host applies to private writable pages.
    Bytes {
        backend_page: u32,
        offset_in_span: u32,
        data: Vec<u8>,
    },
}

/// Host-only lifecycle of one slot's canonical backing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackingResidency {
    Active,
    Retired,
    Evicted,
}

/// Host policy for a resident backing encountered by a RESTORE request.
///
/// The default preserves resident pages. A memory-pressure controller may choose
/// `EvictBeforeReuse`; the next RESTORE then performs the normal RETIRED → EVICTED
/// transition before taking the cold activation path. The policy never changes
/// guest-visible authority or wire semantics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RetiredBackingReusePolicy {
    #[default]
    RestoreResident,
    EvictBeforeReuse,
}

/// Read-only lifecycle/dirty probe for component tests and host diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotBackingProbe {
    pub owner_slot: u32,
    pub domain_image_handle: u32,
    pub residency: BackingResidency,
    pub active_view_id: Option<u32>,
    pub execution_epoch: u64,
    pub retire_ordinal: Option<u64>,
    pub dirty_backend_pages: Vec<u32>,
    /// Legacy flat view; kept for backward-compat tests. T7 will
    /// deprecate in favour of frozen_dirty_pages_by_member.
    pub frozen_dirty_backend_pages: Vec<u32>,
    /// Per-member frozen dirty-page sets. Index i = member i's set.
    pub frozen_dirty_pages_by_member: Vec<Vec<u32>>,
}

/// One private page that must be reconstructed during a resident restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidentRestorePage {
    pub backend_page: u32,
    pub virtual_address: u32,
    /// Index of the protection-domain member that owns this dirty page.
    /// T4–T6 populate this from per-member dirty groups; the legacy
    /// flat-set path sets it to 0 until that migration is complete.
    pub member_index: u32,
}

/// Everything the reclaim path needs to detach a retired backing's bytes into
/// the factory [`super::backing_store::HostBackingStore`]: the stable key, the
/// canonical page order, and the frozen dirty set converted into store
/// coordinates (canonical member position + store-relative page index). The
/// byte transfer uses the canonical order so the retire and restore sides agree
/// on page layout without sharing absolute backend-page numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredBackingStoreSnapshot {
    pub domain_load_key: [u8; 32],
    pub member_count: u32,
    pub canonical_page_order: Vec<u32>,
    pub frozen_by_member: Vec<(MemberIndex, Vec<u32>)>,
    pub store_backing_id: Option<BackingId>,
    pub store_lease: Option<TransactionLease>,
}

#[derive(Debug, Clone)]
struct SlotBacking {
    #[cfg(feature = "e07-lifetime-retain")]
    lifetime_pinned: bool,
    domain_image_handle: u32,
    /// Stable host-private identity. Transaction-local load handles are kept
    /// only for diagnostics and are never the retained backing authority.
    domain_load_key: [u8; 32],
    residency: BackingResidency,
    active_view_id: Option<u32>,
    execution_epoch: u64,
    retire_ordinal: Option<u64>,
    /// Allocator-owned spans belonging to this slot baseline. Host-retained
    /// artifact/object spans are borrowed and never reclaimed with the slot.
    private_spans: Vec<u32>,
    /// Per-member frozen dirty-page sets. Index 0 = first member's data region,
    /// index N = last member. T4 populates; T5 reads; T2 initializes empty.
    pub frozen_dirty_pages_by_member: Vec<BTreeSet<u32>>,
    /// Number of protection-domain members in this slot's frozen directory.
    /// Replaces the retired per-member data-region bounds metadata.
    pub member_count: usize,
    /// Backend-page ownership derived from the production member page directory.
    private_page_members: BTreeMap<u32, u32>,
    /// Canonical slot aliases and permissions survive RETIRE as host-only
    /// metadata. Object/frame projections outside the slot are deliberately
    /// excluded and must be re-authorized by the next frame.
    slot_bindings: BTreeMap<u32, GlobalBinding>,
    #[cfg(feature = "restore-lookup-diagnostics")]
    restore_lookup_index: super::restore_lookup_diagnostics::Index,
    slot_projection: BTreeMap<u32, PagePermV1>,
    /// The slot-private backend pages in canonical order — `(member position asc,
    /// member_page_offset asc)` — the same order the `HostBackingStore` transfers
    /// bytes in. Populated once at publication so the retire side can detach
    /// bytes into the store without re-deriving the member directory.
    canonical_page_order: Vec<u32>,
    /// Parallel to [`Self::canonical_page_order`]: the canonical member position
    /// (0..member_count) each page belongs to.
    canonical_member_of_page: Vec<u32>,
    /// The `HostBackingStore` backing this slot leased from, plus the still-live
    /// lease token. `None` when the backing was cold-built in this VM and has not
    /// yet crossed the arena/lease boundary.
    store_backing_id: Option<BackingId>,
    store_lease: Option<TransactionLease>,
}

// Software access authorization has an identity separate from the slot's execution generation. Revocation must
// invalidate it even within one view.
static NEXT_ACCESS_REVISION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn fresh_access_revision() -> u64 {
    NEXT_ACCESS_REVISION
        .fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |value| value.checked_add(1),
        )
        .expect("memory access revision exhausted")
}

#[derive(Debug)]
#[cfg_attr(not(feature = "g5-metadata-diagnostics"), derive(Clone))]
pub struct MemoryViewTable {
    object_plans: object_plan::ObjectPlans,
    // Candidate clones deliberately detach this binding. Editing a published
    // table invalidates its execution capability before changing authority.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) host_publication: super::host_mmu::publication::TableBinding,
    /// Internal authorization revision for translations derived from `global`,
    /// view projections, and backing ownership. This is deliberately distinct
    /// from a view's execution epoch: permissions can change while a view
    /// remains active. Every authority mutation mints a fresh monotonic value.
    access_revision: u64,
    /// One transaction's pre-USER root backing. Not a new SlotState: it uses
    /// existing RETIRED backing and has no live USER view until Kernel CREATE.
    pub(crate) initial_staging: Option<(u32, [u8; 32])>,
    config: MemoryBackendConfig,
    retired_backing_reuse_policy: RetiredBackingReusePolicy,
    /// Full execution-profile authority, independent of allocator geometry. The
    /// production bootstrap installs it before publishing any view or span.
    address_profile: Option<AddressSpaceProfileV1>,
    spans: HashMap<u32, PageSpan>,
    /// Derived membership only; span handles remain the ownership authority.
    /// Candidate clones share this immutable set until a span mutation.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_resident_pages: std::sync::OnceLock<Arc<BTreeSet<u32>>>,
    /// Permanent host classification of each kernel-private physical page.
    ///
    /// A VA binding is disposable, so keeping this authority only in
    /// `GlobalBinding::kernel_page` would let an unbind/rebind sequence launder
    /// a kernel page into an ordinary USER-projectable page.  The classification
    /// follows the backing page until that physical extent is safely released.
    // Usually immutable after bootstrap. Candidate tables share this snapshot;
    // a real classification change detaches it before changing authority.
    backend_kernel_pages: Arc<BTreeMap<u32, KernelPageClass>>,
    /// Host-sealed runtime VA→backing identities cannot be replaced by HCALL.
    sealed_kernel_mappings: Arc<BTreeSet<u32>>,
    /// Sole production authority for which backing/member exclusively owns a
    /// private backend page. Unlike a VA binding, this survives unbind/rebind
    /// and follows every alias of the physical page.
    backend_private_owners: BTreeMap<u32, PrivatePageOwner>,
    /// Legacy/software compatibility evidence for slot-private pages.  The
    /// Host RuntimeOnly path keeps this collection as a comparison surface but
    /// does not mutate it after a successful write; see
    /// `runtime_dirty_bitmaps` for the fixed-capacity authority.
    runtime_dirty_pages: BTreeMap<(BackingId, MemberIndex), SoftwareDirtyPages>,
    /// Host RuntimeOnly write evidence, pre-bound when a backing is published.
    /// One entry exists per tracked backing/member and a successful write only
    /// flips a bit in that entry.
    runtime_dirty_bitmaps: BTreeMap<(BackingId, MemberIndex), PreboundDirtyBitmap>,
    dirty_evidence_source: DirtyEvidenceSource,
    /// Per-table fault injection; never compiled into production. The probe
    /// observes the evidence boundary before the selected record is rejected.
    #[cfg(all(
        test,
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    write_evidence_failure: Option<(usize, fn())>,
    /// Legacy/software compatibility evidence for shared writable objects.
    /// It remains the registration authority and a comparison surface while
    /// RuntimeOnly writes use `object_write_bitmaps` below.
    object_write_watch: BTreeMap<u32, SoftwareDirtyPages>,
    /// Host RuntimeOnly object evidence, pre-bound when object pages are
    /// registered.  It deliberately has object lifetime, not slot lifetime.
    object_write_bitmaps: BTreeMap<u32, PreboundDirtyBitmap>,
    /// Captured interval evidence remains sticky for transaction Observe.
    object_write_cumulative: BTreeMap<u32, BTreeSet<u32>>,
    object_dirty_receipts: BTreeMap<u32, ObjectDirtyReceipt>,
    object_dirty_sources: BTreeMap<u32, u32>,
    /// Only trusted imports seed clone lineage. Clone initialization itself is not a write.
    object_import_spans: BTreeMap<u32, u32>,
    /// Backend-page → object handle, so a store to an object page can resolve an
    /// `ObjectWatch` permit. Registered by the host when a writable object's
    /// clone span is published into the object arena.
    backend_object_handles: BTreeMap<u32, u32>,
    /// Reclaimable allocator extents, keyed by first backend page.
    free_extents: BTreeMap<u32, u32>,
    /// Adopted pages may sit in the backend but are not allocator resources.
    allocator_owned_spans: BTreeSet<u32>,
    #[cfg(feature = "workload-measurement")]
    observed_allocator_pages: u64,
    #[cfg(feature = "workload-measurement")]
    observed_peak_allocator_pages: u64,
    slot_backings: BTreeMap<u32, SlotBacking>,
    /// Superseded real pages stay owned until the transaction reclaim barrier.
    #[cfg(feature = "e07-lifetime-retain")]
    lifetime_history: BTreeMap<BackingId, (u32, SlotBacking)>,
    /// owner_slot → stable backing identity, minted on first private publication.
    slot_backing_ids: BTreeMap<u32, BackingId>,
    /// Monotonic within one transaction, so a dropped handle stays dead.
    next_span: u32,
    next_alloc_page: u32,
    global: BTreeMap<u32, GlobalBinding>,
    views: HashMap<u32, MemoryView>,
    /// Monotonic within one transaction, so a destroyed view id stays dead.
    next_view_id: u32,
    /// Execution generations and retirement order never reuse an earlier live
    /// value, even when physical backing or opaque handles are recycled.
    next_execution_epoch: u64,
    next_backing_id: u64,
    next_retire_ordinal: u64,
    next_cleanup_token: u64,
    // --- Watermark eviction (US-3 / T10) ---
    /// High watermark: when retired_resident_bytes exceeds this value,
    /// eviction is triggered. Zero disables eviction.
    retire_watermark: u32,
    /// Low watermark: eviction continues until retired_resident_bytes drops
    /// below this value. Must be <= retire_watermark.
    evict_watermark: u32,
    /// Cumulative bytes of physical pages retained by RETIRED backings.
    /// Incremented at retire, decremented at evict.
    retired_resident_bytes: u32,
    // --- Logical dirty-page billing (US-7 / T15) ---
    /// Cumulative logical dirty-page counts per owner_slot.
    /// Accumulated at retire, zeroed at restore, removed at replace.
    /// NOT cleared on evict — evict is elastic, it does not change the
    /// physical dirtiness fact.
    logical_dirty_page_count: BTreeMap<u32, u32>,
}

#[cfg(feature = "g5-metadata-diagnostics")]
#[path = "memory_view_metadata_diagnostics.rs"]
mod metadata_study;

impl Default for MemoryViewTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryViewTable {
    fn legacy_backing_key(domain_image_handle: u32) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&domain_image_handle.to_le_bytes());
        key[4..12].copy_from_slice(b"legacy-v");
        key
    }
    pub fn new() -> Self {
        Self {
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_publication: Default::default(),
            access_revision: fresh_access_revision(),
            object_plans: Default::default(),
            initial_staging: None,
            config: MemoryBackendConfig::default(),
            retired_backing_reuse_policy: RetiredBackingReusePolicy::default(),
            address_profile: None,
            spans: HashMap::new(),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_resident_pages: Default::default(),
            backend_kernel_pages: Arc::default(),
            sealed_kernel_mappings: Arc::default(),
            backend_private_owners: BTreeMap::new(),
            runtime_dirty_pages: BTreeMap::new(),
            runtime_dirty_bitmaps: BTreeMap::new(),
            dirty_evidence_source: DirtyEvidenceSource::SoftwareCompatibility,
            #[cfg(all(
                test,
                feature = "host-mmu",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            write_evidence_failure: None,
            object_write_watch: BTreeMap::new(),
            object_write_bitmaps: BTreeMap::new(),
            object_write_cumulative: BTreeMap::new(),
            object_dirty_receipts: BTreeMap::new(),
            object_dirty_sources: BTreeMap::new(),
            object_import_spans: BTreeMap::new(),
            backend_object_handles: BTreeMap::new(),
            free_extents: BTreeMap::new(),
            allocator_owned_spans: BTreeSet::new(),
            #[cfg(feature = "workload-measurement")]
            observed_allocator_pages: 0,
            #[cfg(feature = "workload-measurement")]
            observed_peak_allocator_pages: 0,
            slot_backings: BTreeMap::new(),
            #[cfg(feature = "e07-lifetime-retain")]
            lifetime_history: BTreeMap::new(),
            slot_backing_ids: BTreeMap::new(),
            next_span: 1,
            next_alloc_page: 0,
            global: BTreeMap::new(),
            views: HashMap::new(),
            next_view_id: 1,
            next_execution_epoch: 1,
            next_backing_id: 1,
            next_retire_ordinal: 1,
            next_cleanup_token: 1,
            // Watermarks default to u32::MAX (disabled). T10/T11 enable via setter.
            retire_watermark: u32::MAX,
            evict_watermark: 0,
            retired_resident_bytes: 0,
            logical_dirty_page_count: BTreeMap::new(),
        }
    }

    /// Install low-level backend geometry for synthetic/prelink embeddings.
    /// TxPlane bootstrap must use [`Self::configure_with_profile`]. Reconfiguring
    /// allocator geometry never discards an already installed profile.
    pub fn configure(&mut self, config: MemoryBackendConfig) {
        self.invalidate_host_publication();
        self.invalidate_access_revision();
        self.next_alloc_page = config.alloc_base_page;
        self.free_extents.clear();
        self.config = config;
        self.invalidate_translation_cache();
    }

    /// Install the host's residency choice. This is deliberately separate from
    /// execution-profile authority: it only decides whether eligible retired
    /// physical pages remain resident until their next reuse.
    pub fn set_retired_backing_reuse_policy(&mut self, policy: RetiredBackingReusePolicy) {
        self.invalidate_host_publication();
        self.retired_backing_reuse_policy = policy;
    }

    #[must_use]
    pub fn retired_backing_reuse_policy(&self) -> RetiredBackingReusePolicy {
        self.retired_backing_reuse_policy
    }

    /// Install the frozen address-space profile and matching backend geometry.
    /// Reject inconsistent configuration before allocating handles or pages.
    pub fn configure_with_profile(
        &mut self,
        config: MemoryBackendConfig,
        profile: AddressSpaceProfileV1,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        profile
            .validate()
            .map_err(|_| MemoryViewError::InvalidRange)?;
        if config.user_arena_base != profile.user_arena_base
            || config.slot_span != profile.slot_span
            || config.max_slots != profile.max_slots().min(ACTIVE_SLOTS)
            || config.alloc_base_page > config.alloc_limit_page
            || config.alloc_limit_page > config.backend_page_count
        {
            return Err(MemoryViewError::InvalidRange);
        }
        if !self.views.is_empty() || !self.spans.is_empty() || !self.global.is_empty() {
            return Err(MemoryViewError::InvalidRequest);
        }
        self.configure(config);
        self.address_profile = Some(profile);
        Ok(())
    }

    fn slot_base(&self, owner_slot: u32) -> Option<u32> {
        let base = self.config.slot_base(owner_slot)?;
        if let Some(profile) = self.address_profile {
            if owner_slot >= profile.max_slots().min(ACTIVE_SLOTS)
                || self.config.slot_span != profile.slot_span
                || profile.slot_base(owner_slot) != Some(base)
            {
                return None;
            }
        }
        Some(base)
    }

    /// KernelCode authority is tied to a kernel VA as well as physical backing.
    /// The production bootstrap freezes this profile before publishing pages;
    /// synthetic/prelink embeddings without a profile retain their own gate
    /// envelope. Allocator bounds are never used as a virtual kernel boundary.
    fn validate_kernel_code_page(&self, virtual_page: u32) -> Result<(), MemoryViewError> {
        if self
            .address_profile
            .is_some_and(|profile| virtual_page < profile.kernel_base / MEMORY_PAGE_SIZE)
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        // Callers have already checked page/range arithmetic against RV32 bounds.
        Ok(())
    }

    /// Immutable code backing may be shared, but its USER VA must still be in
    /// this view's own slot. Only the object arena is a shared USER VA range.
    fn validate_projection_address(
        &self,
        target: MemoryViewMetadata,
        address: u32,
        len: u32,
    ) -> Result<(), MemoryViewError> {
        if !target.is_user_view() {
            return Ok(());
        }
        if self.slot_base(target.owner_slot) != Some(target.slot_base) {
            return Err(MemoryViewError::InvalidView);
        }
        let start = u64::from(address);
        let end = start + u64::from(len);
        let slot_end = u64::from(target.slot_base) + u64::from(self.config.slot_span);
        if start >= u64::from(target.slot_base) && end <= slot_end {
            return Ok(());
        }
        if let Some(profile) = self.address_profile {
            if start >= u64::from(profile.object_arena_base)
                && end <= u64::from(profile.kernel_base)
            {
                return Ok(());
            }
            return Err(MemoryViewError::PermissionDenied);
        }
        // Legacy synthetic geometry has no object/kernel envelope. It still
        // cannot grant USER access to another slot (or straddle a slot edge).
        let arena_start = u64::from(self.config.user_arena_base);
        let arena_end =
            arena_start + u64::from(self.config.slot_span) * u64::from(self.config.max_slots);
        if start < arena_end && end > arena_start {
            return Err(MemoryViewError::PermissionDenied);
        }
        Ok(())
    }

    fn is_object_projection_range(&self, address: u32, len: u32) -> bool {
        let Some(end) = address.checked_add(len) else {
            return false;
        };
        self.address_profile.is_some_and(|profile| {
            address >= profile.object_arena_base && end <= profile.kernel_base
        })
    }

    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub(crate) fn g2_projection_delta(&self, before: &Self) -> (u64, u64, u64) {
        let mappings = |table: &Self| {
            table
                .views
                .iter()
                .flat_map(|(view, row)| {
                    row.projection
                        .iter()
                        .filter(|(page, _)| {
                            table.is_object_projection_range(
                                **page * MEMORY_PAGE_SIZE,
                                MEMORY_PAGE_SIZE,
                            )
                        })
                        .map(move |(page, perm)| ((*view, *page), *perm))
                })
                .collect::<BTreeMap<_, _>>()
        };
        let old = mappings(before);
        let new = mappings(self);
        let maps = new.iter().filter(|(k, v)| old.get(k) != Some(v)).count() as u64;
        let unmaps = old.iter().filter(|(k, v)| new.get(k) != Some(v)).count() as u64;
        let changes = new
            .iter()
            .filter(|(k, v)| old.get(k).is_some_and(|p| p != *v))
            .count() as u64;
        (maps, unmaps, changes)
    }

    /// Observe the admitted object authority at each USER resume, after normal
    /// Grant/MMU publication. Physical aliases share the same backend address.
    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub(crate) fn g2_object_authority(&self) -> Result<Vec<(u32, u32, u32)>, MemoryViewError> {
        let mut result = Vec::new();
        for (&view, row) in &self.views {
            for (&page, &perm) in &row.projection {
                let address = page * MEMORY_PAGE_SIZE;
                if perm & (PAGE_R | PAGE_U) == PAGE_R | PAGE_U
                    && self.is_object_projection_range(address, MEMORY_PAGE_SIZE)
                {
                    result.push((
                        view,
                        self.translate_user_one(view, address, MEMORY_PAGE_SIZE, AccessKind::Read)?,
                        u32::from(perm),
                    ));
                }
            }
        }
        Ok(result)
    }

    pub fn config(&self) -> MemoryBackendConfig {
        self.config
    }

    /// Sealed Guest geometry for Host execution-window construction. This does
    /// not grant authority; each alias still comes from the resolved projection.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn address_profile(&self) -> Option<AddressSpaceProfileV1> {
        self.address_profile
    }

    /// Revoke every address-space capability owned by this VM.
    ///
    /// Whole-VM reclaim is intentionally stronger than the guest-facing ordered
    /// destroy operations: a halted guest cannot cooperate, and retained spans
    /// are retained only across slots, not across destruction of the VM itself.
    /// Static backend geometry and monotonic handle cursors survive so a pooled
    /// instance can be bootstrapped again without making a stale handle live.
    pub fn reclaim_all(&mut self) {
        self.invalidate_host_publication();
        self.invalidate_access_revision();
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let _ = self.host_resident_pages.take();
        self.spans.clear();
        self.backend_kernel_pages = Arc::default();
        self.sealed_kernel_mappings = Arc::default();
        self.backend_private_owners.clear();
        self.runtime_dirty_pages.clear();
        self.runtime_dirty_bitmaps.clear();
        self.object_write_watch.clear();
        self.object_write_bitmaps.clear();
        self.object_write_cumulative.clear();
        self.object_dirty_receipts.clear();
        self.object_dirty_sources.clear();
        self.object_import_spans.clear();
        self.backend_object_handles.clear();
        self.free_extents.clear();
        self.allocator_owned_spans.clear();
        #[cfg(feature = "workload-measurement")]
        {
            self.observed_allocator_pages = 0;
            self.observed_peak_allocator_pages = 0;
        }
        self.slot_backings.clear();
        self.retired_resident_bytes = 0;
        #[cfg(feature = "e07-lifetime-retain")]
        self.lifetime_history.clear();
        // CALL_ENTER may abort before the Kernel claims the prepared root.
        // Its staging capability is transaction-local even in a pooled engine.
        self.initial_staging = None;
        self.global.clear();
        self.views.clear();
        self.next_alloc_page = self.config.alloc_base_page;
        self.invalidate_translation_cache();
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn diagnostic_views(&self) -> Vec<u32> {
        let mut ids = self.views.keys().copied().collect::<Vec<_>>();
        ids.sort_unstable();
        ids
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn diagnostic_object_pages(
        &self,
        memory: &GuestMemory,
    ) -> Vec<super::test_support::ObjectPageObservation> {
        let mut rows = Vec::new();
        for (view_id, view) in &self.views {
            for (virtual_page, perm) in &view.projection {
                let Some(binding) = self.global.get(virtual_page) else {
                    continue;
                };
                let Some(handle) = self.backend_object_handles.get(&binding.backend_page) else {
                    continue;
                };
                rows.push(super::test_support::ObjectPageObservation {
                    object_handle: *handle,
                    view: *view_id,
                    owner_slot: view.metadata.owner_slot,
                    generation: view.metadata.execution_epoch,
                    virtual_page: *virtual_page,
                    backend_page: binding.backend_page,
                    perm: u32::from(*perm),
                    immutable_backing: memory.is_shared_page(binding.backend_page),
                });
            }
        }
        rows.sort_by_key(|row| (row.view, row.virtual_page));
        rows
    }

    #[cfg(any(feature = "test-support", feature = "workload-measurement"))]
    pub(crate) fn diagnostic_live_counts(&self) -> Vec<(&'static str, u64)> {
        vec![
            ("views", self.views.len() as u64),
            ("spans", self.spans.len() as u64),
            ("global_mappings", self.global.len() as u64),
            ("private_owners", self.backend_private_owners.len() as u64),
            ("object_watches", self.object_write_watch.len() as u64),
            ("dirty_pages", self.runtime_dirty_pages.len() as u64),
            ("slot_backings", self.slot_backings.len() as u64),
            #[cfg(feature = "e07-lifetime-retain")]
            ("lifetime_history", self.lifetime_history.len() as u64),
            ("staging", u64::from(self.initial_staging.is_some())),
        ]
    }

    // ---------------------------------------------------------------- views

    #[cfg(feature = "test-support")]
    pub(crate) fn exhaust_view_ids_for_test(&mut self) {
        self.next_view_id = u32::MAX;
    }

    /// Snapshot physical page ownership for Host transaction initialization.
    /// Span identity, not just a reused physical address, distinguishes a new
    /// allocation from bytes that must already exist in the active canonical set.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn resident_page_spans(&self) -> BTreeMap<u32, u32> {
        self.spans
            .iter()
            .flat_map(|(&handle, span)| {
                (span.backend_page..span.backend_page + span.page_count)
                    .map(move |page| (page, handle))
            })
            .collect()
    }

    /// Final residency needs only page membership, not a second owner map.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn resident_pages(&self) -> Arc<BTreeSet<u32>> {
        Arc::clone(self.host_resident_pages.get_or_init(|| {
            Arc::new(
                self.spans
                    .values()
                    .flat_map(|span| span.backend_page..span.backend_page + span.page_count)
                    .collect(),
            )
        }))
    }

    /// Compare span ownership before expanding pages. Most MEMORY batches only
    /// change permissions/evidence: their existing spans need no page map or
    /// per-page tree lookup. A reused backend address with a new span handle is
    /// still fresh ownership and must never inherit its former owner's bytes.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn new_resident_pages_since(&self, previous: &Self) -> BTreeSet<u32> {
        // Preserve iteration order as well as identity: adopted spans can
        // overlap, and resident_page_spans resolves those in iteration order.
        let unchanged = self.spans.len() == previous.spans.len()
            && self.spans.iter().zip(previous.spans.iter()).all(
                |((handle, span), (old_handle, old))| {
                    handle == old_handle
                        && span.backend_page == old.backend_page
                        && span.page_count == old.page_count
                },
            );
        if unchanged {
            return BTreeSet::new();
        }
        let old = previous.resident_page_spans();
        self.resident_page_spans()
            .into_iter()
            .filter_map(|(page, span)| (old.get(&page) != Some(&span)).then_some(page))
            .collect()
    }

    pub fn create_view(
        &mut self,
        mut metadata: MemoryViewMetadata,
    ) -> Result<u32, MemoryViewError> {
        self.invalidate_host_publication();
        if metadata.is_user_view() {
            let slot_base = self
                .slot_base(metadata.owner_slot)
                .ok_or(MemoryViewError::InvalidRange)?;
            let slot_end = slot_base
                .checked_add(self.config.slot_span)
                .ok_or(MemoryViewError::InvalidRange)?;
            if metadata.slot_base != slot_base
                || metadata.stack_base < slot_base
                || metadata.stack_base >= metadata.stack_top
                || metadata.stack_top > slot_end
                || metadata.stack_top % txplane_abi::suite::stable_v1::layout::STACK_ALIGNMENT != 0
                || metadata.stack_base % txplane_abi::suite::stable_v1::layout::STACK_ALIGNMENT != 0
            {
                return Err(MemoryViewError::InvalidRequest);
            }
        }
        let view_id = self.next_view_id;
        if !is_live_opaque_id(view_id) {
            return Err(MemoryViewError::ResourceExhausted);
        }
        if metadata.is_user_view() {
            let epoch = self.next_execution_epoch;
            if epoch == 0 {
                return Err(MemoryViewError::ResourceExhausted);
            }
            metadata.execution_epoch = epoch;
            // u64 monotonic mint: zero value and wrap are both fail-closed.
            self.next_execution_epoch = epoch
                .checked_add(1)
                .ok_or(MemoryViewError::ResourceExhausted)?;
        }
        self.next_view_id += 1;
        self.views.insert(
            view_id,
            MemoryView {
                metadata,
                projection: BTreeMap::new(),
            },
        );
        self.access_revision = fresh_access_revision();
        Ok(view_id)
    }

    /// Create a view for a slot, deriving its geometry from the backend config.
    ///
    /// Until T2 supplies `DomainLayoutV1`, the SP window spans the whole
    /// slot; the narrower `[stack_base, stack_top]` arrives with the canonical
    /// slot layout.
    pub fn create_slot_view(&mut self, owner_slot: u32) -> Result<u32, MemoryViewError> {
        self.invalidate_host_publication();
        if owner_slot == SLOT_ID_NONE {
            return Err(MemoryViewError::InvalidRequest);
        }
        let slot_base = self
            .slot_base(owner_slot)
            .ok_or(MemoryViewError::InvalidRange)?;
        let stack_top = slot_base
            .checked_add(self.config.slot_span)
            .ok_or(MemoryViewError::InvalidRange)?;
        self.create_view(MemoryViewMetadata::user_slot(
            owner_slot, slot_base, slot_base, stack_top,
        ))
    }

    /// Destroy an already emptied view. The id stays permanently invalid.
    pub fn destroy_view(&mut self, view_id: u32) -> Result<u64, MemoryViewError> {
        self.invalidate_host_publication();
        let view = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        if !view.projection.is_empty() {
            return Err(MemoryViewError::ViewNotEmpty);
        }
        let owner_slot = view.metadata.owner_slot;
        self.views.remove(&view_id);
        self.object_plans.forget_view(view_id);
        if self
            .slot_backings
            .get(&owner_slot)
            .is_some_and(|backing| backing.active_view_id == Some(view_id))
        {
            self.slot_backings.remove(&owner_slot);
        }
        Ok(self.issue_scoped_cleanup_token())
    }

    pub fn resolve_view(&self, view_id: u32) -> Option<MemoryViewMetadata> {
        #[cfg(test)]
        LOGICAL_VIEW_LOOKUPS.with(|count| count.set(count.get() + 1));
        self.views.get(&view_id).map(|view| view.metadata)
    }

    /// Resolve once for a synchronous logical access, never across a table
    /// mutation or candidate publication. Only this module can mint the borrow.
    pub(crate) fn user_translation(
        &self,
        view_id: u32,
    ) -> Result<UserTranslation<'_>, MemoryViewError> {
        #[cfg(test)]
        LOGICAL_VIEW_LOOKUPS.with(|count| count.set(count.get() + 1));
        Ok(UserTranslation {
            tables: self,
            view: self
                .views
                .get(&view_id)
                .ok_or(MemoryViewError::InvalidView)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn take_logical_view_lookups_for_test() -> usize {
        LOGICAL_VIEW_LOOKUPS.with(|count| count.replace(0))
    }

    /// Number of USER software page-table projection entries. Detached
    /// measurement; never changes permissions or translations.
    #[cfg(feature = "workload-measurement")]
    pub(crate) fn observed_pte_count(&self, view_id: u32) -> Option<usize> {
        self.views.get(&view_id).map(|view| view.projection.len())
    }

    /// High-water mark of committed allocator-owned backend extents in this
    /// session. Includes private/object/retired spans; excludes adopted kernel
    /// images, metadata and host caches. Reserved bytes, not process RSS.
    #[cfg(feature = "workload-measurement")]
    pub fn observed_peak_allocator_bytes(&self) -> u64 {
        self.observed_peak_allocator_pages * u64::from(MEMORY_PAGE_SIZE)
    }

    /// Resolve an address to one unique live USER view for feature-gated
    /// conformance diagnostics. This does not participate in authorization.
    #[cfg(feature = "test-support")]
    pub(crate) fn diagnostic_view_for_address(
        &self,
        virtual_address: u32,
    ) -> Option<(u32, MemoryViewMetadata)> {
        let mut found = None;
        for (&view_id, view) in &self.views {
            if !view
                .metadata
                .owns_address(virtual_address, self.config.slot_span)
            {
                continue;
            }
            if found.is_some() {
                // Ambiguous evidence must fail closed instead of selecting an
                // iteration-order-dependent view from the HashMap.
                return None;
            }
            found = Some((view_id, view.metadata));
        }
        found
    }

    /// Record the stack window an installed image gave this view.
    ///
    /// `resolve_view` is the authority on `stack_base`/`stack_top`,
    /// so the kernel reads the window from there instead of being told it in a
    /// response. The interpreter's SP validation uses the same fields.
    pub fn set_view_stack_window(
        &mut self,
        view_id: u32,
        stack_base: u32,
        stack_top: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        if stack_top <= stack_base
            || stack_base % txplane_abi::suite::stable_v1::layout::STACK_ALIGNMENT != 0
            || stack_top % txplane_abi::suite::stable_v1::layout::STACK_ALIGNMENT != 0
        {
            return Err(MemoryViewError::InvalidRange);
        }
        let metadata = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?
            .metadata;
        let slot_end = metadata
            .slot_base
            .checked_add(self.config.slot_span)
            .ok_or(MemoryViewError::InvalidRange)?;
        if !metadata.is_user_view() || stack_base < metadata.slot_base || stack_top > slot_end {
            return Err(MemoryViewError::InvalidRange);
        }
        let view = self
            .views
            .get_mut(&view_id)
            .expect("view presence was checked");
        view.metadata.stack_base = stack_base;
        view.metadata.stack_top = stack_top;
        self.object_plans.forget_view(view_id);
        Ok(())
    }

    /// Slot span of the active address-space profile, for host placement work.
    pub fn slot_span(&self) -> u32 {
        self.config.slot_span
    }

    pub fn contains_view(&self, view_id: u32) -> bool {
        self.views.contains_key(&view_id)
    }

    pub fn view_perm(&self, view_id: u32, virtual_address: u32) -> Option<PagePermV1> {
        self.views
            .get(&view_id)?
            .projection
            .get(&(virtual_address / MEMORY_PAGE_SIZE))
            .copied()
    }

    /// Snapshot the already-validated projection for Host-MMU candidate
    /// construction. The caller may only translate these rows into D/F page
    /// protections; it must not add permissions or publish the candidate before
    /// every mapping succeeds.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn resolved_user_pages(
        &self,
        view_id: u32,
    ) -> Result<Vec<ResolvedUserPage>, MemoryViewError> {
        self.validate_user_view_authority(view_id)?;
        let view = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        view.projection
            .iter()
            .map(|(&virtual_page, &perm)| {
                let binding = self
                    .global
                    .get(&virtual_page)
                    .ok_or(MemoryViewError::NotMapped)?;
                Ok(ResolvedUserPage {
                    virtual_page,
                    backend_page: binding.backend_page,
                    perm,
                })
            })
            .collect()
    }

    /// Every live executable USER generation, in stable ViewID order. Host-MMU
    /// page-version publication must rebuild this complete alias set rather than
    /// updating only the view that initiated a memory transaction.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn executable_user_view_ids(&self) -> Vec<u32> {
        self.views
            .iter()
            .filter_map(|(&view_id, view)| {
                (view.metadata.is_user_view() && view.metadata.execution_epoch != 0)
                    .then_some(view_id)
            })
            .collect()
    }

    /// Resolve the complete KERNEL data map and the strictly smaller trusted
    /// fetch map. This is a projection of existing GlobalMap/classification
    /// authority, not a second permission source.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn resolved_kernel_pages(&self) -> Result<Vec<ResolvedKernelPage>, MemoryViewError> {
        self.global
            .iter()
            .map(|(&virtual_page, binding)| {
                let fetch = if binding.kernel_page == Some(KernelPageClass::Code) {
                    self.validate_kernel_code_page(virtual_page)?;
                    binding.perm & PAGE_X != 0 && !self.is_projected_anywhere(virtual_page)
                } else {
                    false
                };
                Ok(ResolvedKernelPage {
                    virtual_page,
                    backend_page: binding.backend_page,
                    perm: binding.perm,
                    fetch,
                })
            })
            .collect()
    }

    // ---------------------------------------------------------------- spans

    /// Wrap backend pages the host already populated (kernel image, contracts).
    pub fn adopt_backend_span(
        &mut self,
        backend_page: u32,
        page_count: u32,
    ) -> Result<u32, MemoryViewError> {
        self.invalidate_host_publication();
        if page_count == 0 {
            return Err(MemoryViewError::InvalidRange);
        }
        let end = backend_page
            .checked_add(page_count)
            .ok_or(MemoryViewError::InvalidRange)?;
        if end > self.config.backend_page_count {
            return Err(MemoryViewError::InvalidRange);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        self.lifetime_check_range(backend_page, page_count)?;
        self.insert_span(PageSpan {
            backend_page,
            page_count,
            host_retained: false,
        })
    }

    /// Allocate fresh backend pages. The caller zeroes them at commit time.
    /// First backend page of a live span, for the host's own placement work.
    pub fn span_backend_page(&self, span: u32) -> Option<(u32, u32)> {
        self.spans
            .get(&span)
            .map(|entry| (entry.backend_page, entry.page_count))
    }

    pub fn alloc_zero_span(
        &mut self,
        page_count: u32,
    ) -> Result<(u32, PendingWrite), MemoryViewError> {
        self.invalidate_host_publication();
        if page_count == 0 {
            return Err(MemoryViewError::InvalidRange);
        }
        let backend_page = self.allocate_backend_extent(page_count)?;
        let handle = self.insert_span(PageSpan {
            backend_page,
            page_count,
            host_retained: false,
        });
        let handle = match handle {
            Ok(handle) => handle,
            Err(error) => {
                self.release_backend_extent(backend_page, page_count);
                return Err(error);
            }
        };
        self.allocator_owned_spans.insert(handle);
        #[cfg(feature = "workload-measurement")]
        {
            self.observed_allocator_pages += u64::from(page_count);
            self.observed_peak_allocator_pages = self
                .observed_peak_allocator_pages
                .max(self.observed_allocator_pages);
        }
        Ok((
            handle,
            PendingWrite::Zero {
                backend_page,
                page_count,
            },
        ))
    }

    pub fn clone_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<(u32, PendingWrite), MemoryViewError> {
        self.invalidate_host_publication();
        let source = self.span_window(span, span_page_offset, page_count)?;
        let (handle, zero) = self.alloc_zero_span(page_count)?;
        let PendingWrite::Zero { backend_page, .. } = zero else {
            unreachable!("alloc_zero_span always returns a zero write");
        };
        if let Some(object) = self.object_import_spans.get(&span).copied() {
            self.register_object_watch_pages(object, backend_page..backend_page + page_count)?;
            self.object_import_spans.insert(handle, object);
        } else {
            // A service-managed Coin can be writable to KERNEL without an
            // ordinary USER AccessPlan. Its source already has a page watch,
            // but no import-span watch. Host clones must inherit both the
            // object identity and fixed evidence capacity before publication.
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            {
                let mut inherited = BTreeMap::<u32, Vec<u32>>::new();
                for offset in 0..page_count {
                    if let Some(object_id) =
                        self.backend_object_handles.get(&(source + offset)).copied()
                    {
                        inherited
                            .entry(object_id)
                            .or_default()
                            .push(backend_page + offset);
                    }
                }
                for (object_id, pages) in inherited {
                    self.register_object_watch_pages(object_id, pages)?;
                }
            }
            // Preserve the original Software-only path and its work. It uses
            // legacy write-watch evidence rather than Host prebound targets.
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            for offset in 0..page_count {
                if let Some(object_id) =
                    self.backend_object_handles.get(&(source + offset)).copied()
                {
                    self.backend_object_handles
                        .insert(backend_page + offset, object_id);
                }
            }
        }
        Ok((
            handle,
            PendingWrite::Copy {
                source_backend_page: source,
                destination_backend_page: backend_page,
                page_count,
            },
        ))
    }

    /// Zero through the backend handle, independent of any virtual alias.
    pub fn zero_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<PendingWrite, MemoryViewError> {
        self.invalidate_host_publication();
        let backend_page = self.span_window(span, span_page_offset, page_count)?;
        let entry = self.spans.get(&span).ok_or(MemoryViewError::InvalidSpan)?;
        if entry.host_retained {
            return Err(MemoryViewError::PermissionDenied);
        }
        if (0..page_count).any(|offset| {
            matches!(
                self.backend_kernel_pages.get(&(backend_page + offset)),
                Some(KernelPageClass::Code | KernelPageClass::ReadOnly)
            ) || self.global.values().any(|binding| {
                binding.backend_page == backend_page + offset && binding.perm & PAGE_X != 0
            })
        }) {
            return Err(MemoryViewError::PermissionDenied);
        }
        Ok(PendingWrite::Zero {
            backend_page,
            page_count,
        })
    }

    /// Invalidate a handle. It must not be bound or referenced any more.
    pub fn drop_span(&mut self, span: u32) -> Result<u64, MemoryViewError> {
        self.invalidate_host_publication();
        let Some(entry) = self.spans.get(&span).copied() else {
            return Err(MemoryViewError::InvalidSpan);
        };
        #[cfg(feature = "e07-lifetime-retain")]
        self.lifetime_check_range(entry.backend_page, entry.page_count)?;
        // Host-retained spans outlive the slot that borrowed them, so a slot release
        // must not take them down with it.
        if entry.host_retained {
            return Err(MemoryViewError::SpanRetained);
        }
        if self.global.values().any(|binding| binding.span == span) {
            return Err(MemoryViewError::SpanInUse);
        }
        if object_plan::ObjectPlans::ENABLED {
            let objects: BTreeSet<_> = (entry.backend_page..entry.backend_page + entry.page_count)
                .filter_map(|p| self.backend_object_handles.get(&p).copied())
                .map(ObjectIdentity::Imported)
                .collect();
            for object in objects {
                self.object_plans.forget_object(object);
            }
            self.object_plans.forget_object(ObjectIdentity::Span(span));
        }
        let allocator_owned = self.allocator_owned_spans.remove(&span);
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let _ = self.host_resident_pages.take();
        self.spans.remove(&span);
        self.object_import_spans.remove(&span);
        for page in entry.backend_page..entry.backend_page + entry.page_count {
            self.backend_object_handles.remove(&page);
            // Dropping an adopted span only invalidates a logical wrapper; the
            // externally owned backing page still exists and may be adopted
            // again.  Its trusted kernel classification must therefore remain.
            // Allocator-owned pages lose their identity when the physical
            // extent is actually returned to the free list.
            if allocator_owned {
                if self.backend_kernel_pages.contains_key(&page) {
                    Arc::make_mut(&mut self.backend_kernel_pages).remove(&page);
                }
                self.backend_object_handles.remove(&page);
            }
            self.backend_private_owners.remove(&page);
        }
        // Adopted spans are logical wrappers around externally owned pages and
        // must never enter the allocator's free list.
        if allocator_owned {
            #[cfg(feature = "workload-measurement")]
            {
                self.observed_allocator_pages -= u64::from(entry.page_count);
            }
            self.release_backend_extent(entry.backend_page, entry.page_count);
        }
        Ok(self.issue_scoped_cleanup_token())
    }

    /// Mark a span as host-retained, exempting it from `DROP_SPAN`.
    pub fn retain_span(&mut self, span: u32) -> Result<(), MemoryViewError> {
        #[cfg(feature = "e07-lifetime-retain")]
        {
            let entry = self.spans.get(&span).ok_or(MemoryViewError::InvalidSpan)?;
            self.lifetime_check_range(entry.backend_page, entry.page_count)?;
        }
        self.invalidate_host_publication();
        self.spans
            .get_mut(&span)
            .map(|entry| entry.host_retained = true)
            .ok_or(MemoryViewError::InvalidSpan)
    }

    pub fn span(&self, span: u32) -> Option<PageSpan> {
        self.spans.get(&span).copied()
    }

    // ------------------------------------------------------------ global map

    /// Publish a kernel-visible binding. `perm` must not carry `PAGE_U`.
    pub fn bind_global(
        &mut self,
        virtual_address: u32,
        page_count: u32,
        span: u32,
        span_page_offset: u32,
        page_perm: PagePermV1,
    ) -> Result<u64, MemoryViewError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut batch = mmu_flow_profile::batch_cost(CostOperation::BindGlobal, page_count);
        self.invalidate_host_publication();
        let first_page = validate_page_range(virtual_address, page_count)?;
        if page_perm & PAGE_U != 0 || !is_valid_page_perm(page_perm) {
            return Err(MemoryViewError::InvalidPermissions);
        }
        let backend_page = self.span_window(span, span_page_offset, page_count)?;
        let retained = self
            .spans
            .get(&span)
            .ok_or(MemoryViewError::InvalidSpan)?
            .host_retained;
        if retained && page_perm & PAGE_W != 0 {
            return Err(MemoryViewError::PermissionDenied);
        }
        // A bulk bind checks the immutable alias snapshot once. Preserve the
        // single-page path and the original per-page rejection order.
        let alias_conflicts: Option<Vec<u32>> = (page_count > 1).then(|| {
            let mut pages: Vec<_> = self
                .global
                .values()
                .filter(|binding| {
                    binding.backend_page >= backend_page
                        && binding.backend_page - backend_page < page_count
                        && ((binding.perm & PAGE_W != 0 && page_perm & PAGE_X != 0)
                            || (binding.perm & PAGE_X != 0 && page_perm & PAGE_W != 0))
                })
                .map(|binding| binding.backend_page)
                .collect();
            pages.sort_unstable();
            pages.dedup();
            pages
        });
        for offset in 0..page_count {
            if self.global.contains_key(&(first_page + offset)) {
                return Err(MemoryViewError::MappingConflict);
            }
            let page = backend_page + offset;
            if self.backend_kernel_pages.get(&page) == Some(&KernelPageClass::ReadOnly)
                && page_perm != PAGE_R
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            if self.backend_kernel_pages.get(&page) == Some(&KernelPageClass::Code) {
                self.validate_kernel_code_page(first_page + offset)?;
                if page_perm & (PAGE_R | PAGE_X) != (PAGE_R | PAGE_X) || page_perm & PAGE_W != 0 {
                    return Err(MemoryViewError::InvalidPermissions);
                }
            }
            if self.backend_private_owners.contains_key(&page) && page_perm & PAGE_X != 0 {
                return Err(MemoryViewError::PermissionDenied);
            }
            if alias_conflicts.as_ref().map_or_else(
                || {
                    self.global.values().any(|binding| {
                        binding.backend_page == page
                            && ((binding.perm & PAGE_W != 0 && page_perm & PAGE_X != 0)
                                || (binding.perm & PAGE_X != 0 && page_perm & PAGE_W != 0))
                    })
                },
                |conflicts| conflicts.binary_search(&page).is_ok(),
            ) {
                return Err(MemoryViewError::PermissionDenied);
            }
        }
        for offset in 0..page_count {
            // The cached `GlobalBinding.private_owner` stays slot-scoped so the
            // inspectable binding carries the owner slot; the sole production
            // authority in `backend_private_owners` records `{ backing_id,
            // member_index }`.
            let private_owner = self
                .backend_private_owners
                .get(&(backend_page + offset))
                .and_then(|owner| self.owner_slot_for_backing(owner.backing_id));
            let kernel_page = self
                .backend_kernel_pages
                .get(&(backend_page + offset))
                .copied();
            self.global.insert(
                first_page + offset,
                GlobalBinding {
                    span,
                    span_page: span_page_offset + offset,
                    backend_page: backend_page + offset,
                    perm: page_perm,
                    private_owner,
                    kernel_page,
                },
            );
        }
        self.invalidate_object_bindings(first_page, page_count);
        let token = self.issue_scoped_cleanup_token();
        #[cfg(feature = "mmu-flow-profile")]
        batch.succeeded(page_count);
        Ok(token)
    }

    /// Mark bound pages as kernel-private, so no view may ever project them.
    ///
    /// Host-side only: the memory operation set has nothing that reaches this, which
    /// is what makes the guarantee hold against a kernel that asks for the wrong
    /// thing rather than merely against one that does not ask.
    pub fn mark_kernel_only(
        &mut self,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        self.classify_kernel_pages(virtual_address, page_count, KernelPageClass::Data)
    }

    /// Mark immutable RX pages as the only pages KERNEL mode may execute.
    ///
    /// Like [`Self::mark_kernel_only`], this is host-only. Requiring RX without
    /// W at classification time keeps a malformed loader plan from blessing a
    /// writable page as trusted code. Every existing alias must also be RX,
    /// unprojected and inside the frozen kernel region, since classification
    /// follows physical backing to all of those aliases.
    pub fn mark_kernel_code(
        &mut self,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        self.classify_kernel_pages(virtual_address, page_count, KernelPageClass::Code)
    }

    /// Seal Host metadata as Kernel-only R/NX, including every physical alias.
    /// Classification survives unbind/rebind; guest requests cannot undo it.
    pub fn seal_kernel_read_only(
        &mut self,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let first = validate_page_range(virtual_address, page_count)?;
        let mut pages = Vec::new();
        for offset in 0..page_count {
            let binding = self
                .global
                .get(&(first + offset))
                .ok_or(MemoryViewError::NotMapped)?;
            if binding.private_owner.is_some() || binding.kernel_page == Some(KernelPageClass::Code)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            for (&alias_page, alias) in &self.global {
                if alias.backend_page == binding.backend_page
                    && (self.is_projected_anywhere(alias_page) || alias.perm & PAGE_X != 0)
                {
                    return Err(MemoryViewError::PermissionDenied);
                }
            }
            pages.push(binding.backend_page);
        }
        self.invalidate_access_revision();
        for page in pages {
            Arc::make_mut(&mut self.backend_kernel_pages).insert(page, KernelPageClass::ReadOnly);
            for binding in self
                .global
                .values_mut()
                .filter(|binding| binding.backend_page == page)
            {
                binding.kernel_page = Some(KernelPageClass::ReadOnly);
                binding.perm = PAGE_R;
            }
        }
        self.invalidate_translation_cache();
        Ok(())
    }

    /// Pin the boot-published identity as well as the physical permissions.
    pub fn pin_kernel_mappings(&mut self, address: u32, count: u32) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let first = validate_page_range(address, count)?;
        for page in first..first + count {
            let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
            if !matches!(
                binding.kernel_page,
                Some(KernelPageClass::Code | KernelPageClass::ReadOnly)
            ) {
                return Err(MemoryViewError::PermissionDenied);
            }
        }
        Arc::make_mut(&mut self.sealed_kernel_mappings).extend(first..first + count);
        Ok(())
    }

    fn classify_kernel_pages(
        &mut self,
        virtual_address: u32,
        page_count: u32,
        class: KernelPageClass,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let first_page = validate_page_range(virtual_address, page_count)?;
        // Index the immutable alias snapshot once for a bulk code range.
        // Ordering by VA within each backend preserves validation precedence.
        let mut code_aliases = Vec::new();
        if class == KernelPageClass::Code {
            code_aliases.extend(
                self.global
                    .iter()
                    .map(|(&va, binding)| (binding.backend_page, va, binding.perm)),
            );
            code_aliases.sort_unstable_by_key(|&(backend, va, _)| (backend, va));
        }
        // Keep the validated backend IDs in a flat temporary buffer. No table
        // authority is changed until the entire range and all aliases pass.
        let mut backend_pages = Vec::new();
        // Validate the whole range before changing any binding.
        for offset in 0..page_count {
            if class == KernelPageClass::Code {
                self.validate_kernel_code_page(first_page + offset)?;
            }
            let binding = self
                .global
                .get(&(first_page + offset))
                .ok_or(MemoryViewError::NotMapped)?;
            if self.is_projected_anywhere(first_page + offset) {
                return Err(MemoryViewError::PermissionDenied);
            }
            if binding.private_owner.is_some() {
                return Err(MemoryViewError::MappingConflict);
            }
            if binding.kernel_page.is_some() && binding.kernel_page != Some(class) {
                return Err(MemoryViewError::MappingConflict);
            }
            if class == KernelPageClass::Code {
                // Checking only the requested VA would let a valid kernel alias
                // bless a slot/object alias of the same physical page.
                let first =
                    code_aliases.partition_point(|&(backend, _, _)| backend < binding.backend_page);
                for &(_, alias_page, alias_perm) in code_aliases[first..]
                    .iter()
                    .take_while(|&&(backend, _, _)| backend == binding.backend_page)
                {
                    self.validate_kernel_code_page(alias_page)?;
                    if self.is_projected_anywhere(alias_page) {
                        return Err(MemoryViewError::PermissionDenied);
                    }
                    if alias_perm & (PAGE_R | PAGE_X) != (PAGE_R | PAGE_X)
                        || alias_perm & PAGE_W != 0
                    {
                        return Err(MemoryViewError::InvalidPermissions);
                    }
                }
            }
            backend_pages.push(binding.backend_page);
        }
        backend_pages.sort_unstable();
        backend_pages.dedup();
        self.invalidate_access_revision();
        let kernel_pages = Arc::make_mut(&mut self.backend_kernel_pages);
        for &backend_page in &backend_pages {
            kernel_pages.insert(backend_page, class);
        }
        // Update all aliases in one pass, including aliases outside the range.
        // Identity-mapped ELF extents usually cover consecutive physical pages.
        // Test that fact on the validated, sorted set before using its bounds.
        let first = backend_pages[0];
        let last = backend_pages[backend_pages.len() - 1];
        let dense = last - first == (backend_pages.len() - 1) as u32;
        for binding in self.global.values_mut() {
            let page = binding.backend_page;
            if (first..=last).contains(&page)
                && (dense || backend_pages.binary_search(&page).is_ok())
            {
                binding.kernel_page = Some(class);
            }
        }
        self.invalidate_translation_cache();
        Ok(())
    }

    /// Pin bound pages to one slot using their physical backend identity.
    ///
    /// The owner comes from trusted [`MemoryViewMetadata`], never from a guest
    /// flag. Once assigned it survives VA unbind/rebind, and every alias of the
    /// same backend page inherits the owner. Existing projections are accepted
    /// only when all of them already belong to that owner.
    pub fn mark_slot_private(
        &mut self,
        virtual_address: u32,
        page_count: u32,
        owner_slot: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();

        if owner_slot == SLOT_ID_NONE || self.slot_base(owner_slot).is_none() {
            return Err(MemoryViewError::InvalidRequest);
        }
        let first_page = validate_page_range(virtual_address, page_count)?;
        let mut backend_pages = Vec::with_capacity(page_count as usize);

        // The sole production authority records the stable backing identity plus
        // member index. Bulk slot marking predates per-member directory binding,
        // so the entry member defaults to 0; `publish_cold_backing_for_load_with_directory`
        // refines it later.
        let owner = PrivatePageOwner {
            backing_id: self.backing_id_for_slot(owner_slot)?,
            member_index: MemberIndex(0),
        };

        // One immutable snapshot replaces a full alias scan for every page.
        let executable_backends: BTreeSet<_> = self
            .global
            .values()
            .filter(|binding| binding.perm & PAGE_X != 0)
            .map(|binding| binding.backend_page)
            .collect();

        // Validate the entire range before publishing any owner metadata.
        for offset in 0..page_count {
            let page = first_page + offset;
            let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
            if binding.kernel_page.is_some() {
                return Err(MemoryViewError::PermissionDenied);
            }
            if binding.perm & PAGE_X != 0 || executable_backends.contains(&binding.backend_page) {
                return Err(MemoryViewError::InvalidPermissions);
            }
            if self
                .backend_private_owners
                .get(&binding.backend_page)
                .is_some_and(|existing| existing.backing_id != owner.backing_id)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            if self.views.values().any(|view| {
                view.projection.contains_key(&page) && view.metadata.owner_slot != owner_slot
            }) {
                return Err(MemoryViewError::PermissionDenied);
            }
            backend_pages.push(binding.backend_page);
        }

        backend_pages.sort_unstable();
        backend_pages.dedup();
        // RuntimeOnly evidence has fixed capacity once a backing is active.
        // Admitting a new private page here would make the first later store
        // choose between post-write allocation and missing evidence.  Candidate
        // construction publishes all private pages before activation instead.
        if self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly
            && self.slot_backings.get(&owner_slot).is_some_and(|backing| {
                backing.residency == BackingResidency::Active
                    && backend_pages
                        .iter()
                        .any(|page| !backing.private_page_members.contains_key(page))
            })
        {
            return Err(MemoryViewError::MappingConflict);
        }
        self.backend_authority_changed(&backend_pages);
        for &backend_page in &backend_pages {
            self.backend_private_owners.insert(backend_page, owner);
        }
        // Publish all aliases in one pass after the entire range is validated.
        for binding in self.global.values_mut() {
            if backend_pages.binary_search(&binding.backend_page).is_ok() {
                binding.private_owner = Some(owner_slot);
            }
        }
        self.access_revision = fresh_access_revision();
        Ok(())
    }

    /// Mint or return the stable backing identity for one slot.
    ///
    /// The first time a slot's pages are pinned private this mints a fresh
    /// `BackingId`; later calls return the same identity so retire/restore
    /// cycles keep a stable owner. Zero value and wrap are both fail-closed.
    pub fn backing_id_for_slot(&mut self, owner_slot: u32) -> Result<BackingId, MemoryViewError> {
        if let Some(id) = self.slot_backing_ids.get(&owner_slot) {
            return Ok(*id);
        }
        self.invalidate_host_publication();
        let value = self.next_backing_id;
        if value == 0 {
            return Err(MemoryViewError::ResourceExhausted);
        }
        let id = BackingId(value);
        self.next_backing_id = value
            .checked_add(1)
            .ok_or(MemoryViewError::ResourceExhausted)?;
        self.slot_backing_ids.insert(owner_slot, id);
        Ok(id)
    }

    /// Reverse the stable backing identity to its owning slot.
    pub fn owner_slot_for_backing(&self, backing_id: BackingId) -> Option<u32> {
        self.slot_backing_ids
            .iter()
            .find_map(|(slot, id)| (*id == backing_id).then_some(*slot))
    }

    /// Sole production owner authority for one backend page.
    pub fn private_owner(&self, backend_page: u32) -> Option<&PrivatePageOwner> {
        self.backend_private_owners.get(&backend_page)
    }

    /// Bind backend pages to a host watch identity for `ObjectWatch`
    /// permit resolution. Rejecting a double claim keeps object evidence from
    /// crossing two handles in one transaction.
    pub fn register_object_watch_pages(
        &mut self,
        object_handle: u32,
        backend_pages: impl IntoIterator<Item = u32>,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        // Zero is valid for internal watches. Real import handles are checked
        // separately, and Observe translates ObjectIDs through trusted imports.
        let mut backend_pages: Vec<u32> = backend_pages.into_iter().collect();
        backend_pages.sort_unstable();
        backend_pages.dedup();
        // Validate the complete claim before changing authority, so a duplicate
        // page cannot overwrite an existing object's handle on an error path.
        for &backend_page in &backend_pages {
            if self.backend_private_owners.contains_key(&backend_page)
                || self
                    .backend_object_handles
                    .get(&backend_page)
                    .is_some_and(|existing| *existing != object_handle)
            {
                return Err(MemoryViewError::MappingConflict);
            }
        }
        // Any capacity growth is deliberately before authority is published
        // and before a guest-visible write may use this watch.  Re-registering
        // a handle extends its page set without losing sticky evidence.
        let bitmap = self
            .object_write_bitmaps
            .get(&object_handle)
            .map(|existing| existing.with_additional_pages(&backend_pages))
            .unwrap_or_else(|| PreboundDirtyBitmap::new(backend_pages.clone()));
        self.backend_authority_changed(&backend_pages);
        self.object_plans
            .forget_object(ObjectIdentity::Imported(object_handle));
        for backend_page in backend_pages {
            self.backend_object_handles
                .insert(backend_page, object_handle);
        }
        self.object_write_watch.entry(object_handle).or_default();
        self.object_write_bitmaps.insert(object_handle, bitmap);
        // A scalar store may have cached an untracked permit for one of these
        // pages.  Publish the newly tracked evidence authority as a new cache
        // generation before any later store can reuse that permit.
        self.access_revision = fresh_access_revision();
        Ok(())
    }

    pub(crate) fn register_import_watch(
        &mut self,
        span: u32,
        handle: u32,
    ) -> Result<(), MemoryViewError> {
        if handle == 0
            || !self.spans.contains_key(&span)
            || self.object_import_spans.contains_key(&span)
        {
            return Err(MemoryViewError::InvalidRequest);
        }
        // Import registration is inert until a later HCALL_MEMORY clone binds
        // pages from this span into an object projection.  It changes neither
        // an active VA→backing mapping nor an active write target, so revoking
        // a published Host runtime here would turn STATE_IMPORT_TX into a
        // self-inflicted HostFault.  The clone transaction carries this record
        // into its candidate and atomically replaces the publication only when
        // it installs the newly reachable object pages.
        self.object_import_spans.insert(span, handle);
        self.object_write_watch.entry(handle).or_default();
        Ok(())
    }

    pub(crate) fn watched_span(&self, span: u32, handle: u32) -> bool {
        self.span_backend_page(span).is_some_and(|(base, count)| {
            count != 0
                && (base..base + count)
                    .all(|page| self.backend_object_handles.get(&page) == Some(&handle))
        })
    }

    /// Resolve the write authorization for one backend page under an active view.
    ///
    /// A slot-private page maps through the sole owner authority; a registered
    /// shared object maps through the object handle; everything else carries no
    /// evidence class. `execution_epoch` is taken from the authorizing view, so a
    /// stale view never mints a permit with an old generation.
    pub fn write_permit(
        &self,
        view_id: u32,
        backend_page: u32,
    ) -> Result<WritePermit, MemoryViewError> {
        #[cfg(feature = "e07-lifetime-retain")]
        self.lifetime_check_range(backend_page, 1)?;
        let private_owner = self.backend_private_owners.get(&backend_page).copied();
        let mut backing_epoch = None;
        let class = if let Some(owner) = private_owner {
            let owner_slot = self
                .owner_slot_for_backing(owner.backing_id)
                .ok_or(MemoryViewError::PermissionDenied)?;
            if self.backend_object_handles.contains_key(&backend_page) {
                return Err(MemoryViewError::PermissionDenied);
            }
            if let Some(backing) = self.slot_backings.get(&owner_slot) {
                if backing.residency != BackingResidency::Active
                    || backing.private_page_members.get(&backend_page)
                        != Some(&owner.member_index.0)
                {
                    return Err(MemoryViewError::PermissionDenied);
                }
                backing_epoch = Some(backing.execution_epoch);
            }
            WritePermitClass::SlotPrivate {
                owner_slot,
                member_index: owner.member_index.0,
            }
        } else if let Some(object_handle) = self.backend_object_handles.get(&backend_page) {
            if !self.object_write_watch.contains_key(object_handle) {
                return Err(MemoryViewError::PermissionDenied);
            }
            WritePermitClass::ObjectWatch {
                object_handle: *object_handle,
            }
        } else {
            WritePermitClass::None
        };
        // Host access resolves every permit before touching canonical bytes.
        // RuntimeOnly therefore treats a missing or mismatched fixed-capacity
        // record as an authorization failure here, rather than discovering it
        // only after a successful store reaches `record_write_evidence`.
        if self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly {
            let evidence_is_prebound = match class {
                WritePermitClass::SlotPrivate { member_index, .. } => {
                    private_owner.is_some_and(|owner| {
                        self.runtime_dirty_bitmaps
                            .get(&(owner.backing_id, MemberIndex(member_index)))
                            .is_some_and(|bitmap| bitmap.tracks(backend_page))
                    })
                }
                WritePermitClass::ObjectWatch { object_handle } => self
                    .object_write_bitmaps
                    .get(&object_handle)
                    .is_some_and(|bitmap| bitmap.tracks(backend_page)),
                WritePermitClass::None => true,
            };
            if !evidence_is_prebound {
                return Err(MemoryViewError::PermissionDenied);
            }
        }
        // Kernel/host pages carry no dirty authority, so their permit needs no
        // authorizing view (the active view can legitimately be a just-destroyed
        // slot view during HCALL processing). Slot-private and object pages do:
        // the epoch must come from the live view that authorized the write.
        let execution_epoch = match class {
            WritePermitClass::None => 0,
            WritePermitClass::SlotPrivate { .. } | WritePermitClass::ObjectWatch { .. } => {
                self.views
                    .get(&view_id)
                    .ok_or(MemoryViewError::InvalidView)?
                    .metadata
                    .execution_epoch
            }
        };
        Ok(WritePermit {
            view_id,
            execution_epoch,
            backend_page,
            class,
            private_owner,
            backing_epoch,
        })
    }

    /// Check a host-minted permit before cached reuse and again after the store.
    /// No bytes or evidence change on a stale identity/epoch/class rejection.
    pub fn validate_write_permit(&self, permit: &WritePermit) -> Result<(), MemoryViewError> {
        if self.write_permit(permit.view_id, permit.backend_page)? != *permit {
            return Err(MemoryViewError::PermissionDenied);
        }
        Ok(())
    }

    /// USER publication preparation only. Private pages reuse one owner, slot,
    /// backing/member and evidence location resolution; other classes retain
    /// the existing permit-then-target chain. The caller must still validate
    /// the USER projection before selecting writable pages.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn prepare_user_host_write_target(
        &self,
        view_id: u32,
        backend_page: u32,
    ) -> Result<super::host_mmu::publication::WriteTarget, HostWriteTargetPreparationError> {
        use super::host_mmu::publication::WriteTarget;
        use HostWriteTargetPreparationError::{Permit, Target};
        let Some(owner) = self.backend_private_owners.get(&backend_page) else {
            #[cfg(feature = "mmu-flow-profile")]
            mmu_flow_profile::write_prepare_class(
                false,
                self.backend_object_handles.contains_key(&backend_page),
            );
            host_write_part!(Permit, self.write_permit(view_id, backend_page)).map_err(Permit)?;
            return self.bind_host_write_target(backend_page).map_err(Target);
        };
        #[cfg(feature = "mmu-flow-profile")]
        mmu_flow_profile::write_prepare_class(true, false);
        let slot = host_write_owner_slot!(self, owner.backing_id)
            .ok_or(Permit(MemoryViewError::PermissionDenied))?;
        if self.backend_object_handles.contains_key(&backend_page) {
            return Err(Permit(MemoryViewError::PermissionDenied));
        }
        let backing = host_write_part!(Backing, self.slot_backings.get(&slot));
        if backing.is_some_and(|b| {
            b.residency != BackingResidency::Active
                || host_write_part!(Member, b.private_page_members.get(&backend_page))
                    != Some(&owner.member_index.0)
        }) {
            return Err(Permit(MemoryViewError::PermissionDenied));
        }
        // Pure lookup only: in compatibility mode defer a missing bitmap error
        // until after view validation, exactly as the original two-call chain.
        let location = host_write_part!(
            Bitmap,
            self.runtime_dirty_bitmaps
                .get(&(owner.backing_id, owner.member_index))
        )
        .and_then(|bitmap| {
            host_write_bitmap_index!(bitmap, backend_page)
                .ok()
                .map(|index| (bitmap, index))
        });
        if self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly && location.is_none() {
            return Err(Permit(MemoryViewError::PermissionDenied));
        }
        host_write_part!(View, self.views.get(&view_id))
            .ok_or(Permit(MemoryViewError::InvalidView))?;
        // write_permit accepts a missing backing in compatibility states;
        // bind_host_write_target does not. Keep that rejection in target stage.
        if backing.is_none() {
            return Err(Target(MemoryViewError::PermissionDenied));
        }
        let (bitmap, index) = location.ok_or(Target(MemoryViewError::PermissionDenied))?;
        #[cfg(feature = "mmu-flow-profile")]
        mmu_flow_profile::write_prepare_increment(
            mmu_flow_profile::Counter::HostWritePrepareEvidenceArcClones,
        );
        Ok(WriteTarget::Tracked {
            word: host_write_part!(ArcClone, std::sync::Arc::clone(&bitmap.words[index / 64].0)),
            mask: 1u64 << (index % 64),
        })
    }

    /// Publication-only binding of the final evidence location. Ordinary Host
    /// stores never translate a backing, mint a permit or look up an owner.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn bind_host_write_target(
        &self,
        backend_page: u32,
    ) -> Result<super::host_mmu::publication::WriteTarget, MemoryViewError> {
        use super::host_mmu::publication::WriteTarget;
        let bitmap = if let Some(owner) = self.backend_private_owners.get(&backend_page) {
            #[cfg(feature = "mmu-flow-profile")]
            mmu_flow_profile::write_prepare_class(true, false);
            if self.backend_object_handles.contains_key(&backend_page) {
                return Err(MemoryViewError::PermissionDenied);
            }
            let slot = host_write_owner_slot!(self, owner.backing_id)
                .ok_or(MemoryViewError::PermissionDenied)?;
            let backing = host_write_part!(Backing, self.slot_backings.get(&slot))
                .ok_or(MemoryViewError::PermissionDenied)?;
            if backing.residency != BackingResidency::Active
                || host_write_part!(Member, backing.private_page_members.get(&backend_page))
                    != Some(&owner.member_index.0)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            host_write_part!(
                Bitmap,
                self.runtime_dirty_bitmaps
                    .get(&(owner.backing_id, owner.member_index))
            )
        } else if let Some(handle) = self.backend_object_handles.get(&backend_page) {
            #[cfg(feature = "mmu-flow-profile")]
            mmu_flow_profile::write_prepare_class(false, true);
            host_write_part!(Bitmap, self.object_write_bitmaps.get(handle))
        } else {
            #[cfg(feature = "mmu-flow-profile")]
            mmu_flow_profile::write_prepare_class(false, false);
            // Explicitly untracked under the existing shared WritePermitClass
            // authority (e.g. Kernel stacks); not a missing tracked bitmap.
            return Ok(WriteTarget::Untracked);
        }
        .ok_or(MemoryViewError::PermissionDenied)?;
        let index = host_write_bitmap_index!(bitmap, backend_page)
            .map_err(|_| MemoryViewError::PermissionDenied)?;
        #[cfg(feature = "mmu-flow-profile")]
        mmu_flow_profile::write_prepare_increment(
            mmu_flow_profile::Counter::HostWritePrepareEvidenceArcClones,
        );
        Ok(WriteTarget::Tracked {
            word: host_write_part!(ArcClone, std::sync::Arc::clone(&bitmap.words[index / 64].0)),
            mask: 1u64 << (index % 64),
        })
    }

    fn invalidate_host_publication(&self) {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        self.host_publication.invalidate();
    }

    #[cfg(all(test, feature = "host-mmu"))]
    pub(crate) fn has_prebound_runtime_write_capacity_for_test(&self, backend_page: u32) -> bool {
        self.backend_private_owners
            .get(&backend_page)
            .is_some_and(|owner| {
                self.runtime_dirty_bitmaps
                    .get(&(owner.backing_id, owner.member_index))
                    .is_some_and(|bitmap| bitmap.tracks(backend_page))
            })
            || self
                .backend_object_handles
                .get(&backend_page)
                .is_some_and(|handle| {
                    self.object_write_bitmaps
                        .get(handle)
                        .is_some_and(|bitmap| bitmap.tracks(backend_page))
                })
    }

    #[cfg(any(
        feature = "test-support",
        feature = "e07-object-source",
        all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        )
    ))]
    pub(crate) fn is_object_backend_page(&self, page: u32) -> bool {
        self.backend_object_handles.contains_key(&page)
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn diagnostic_object_handle(&self, backend_page: u32) -> Option<u32> {
        self.backend_object_handles.get(&backend_page).copied()
    }

    #[cfg(all(
        test,
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn fail_write_evidence_after_for_test(
        &mut self,
        successful_records: usize,
        probe: fn(),
    ) {
        self.write_evidence_failure = Some((successful_records, probe));
    }

    /// Apply the single evidence sink after a successful `Execution` write.
    ///
    /// Exactly one authority is updated: a slot-private page marks the owning
    /// backing/member `DirtyBitmap`, a shared writable object marks the object
    /// watch, and a `None` permit marks nothing. `BaselineInit` is fail-closed:
    /// only `MemoryTransaction` may mint an unpublished-page baseline, and it must
    /// never select this sink, so a published page cannot bypass dirty/watch by
    /// choosing `BaselineInit` here.
    pub fn record_write_evidence(
        &mut self,
        permit: &WritePermit,
        intent: WriteIntent,
    ) -> Result<(), MemoryViewError> {
        if matches!(intent, WriteIntent::BaselineInit) {
            return Err(MemoryViewError::InvalidRequest);
        }
        self.validate_write_permit(permit)?;
        self.record_validated_write_evidence(permit)
    }

    /// Finish a Software scalar store using its already validated permit.
    /// The caller resolves or reuses the permit under this revision before
    /// writing bytes. Mapping, view, backing, watch and evidence-mode changes
    /// invalidate the revision; GuestMemory scalar stores change none of them.
    /// Keep the revision check even for untracked pages: a later object binding
    /// must not reuse an old `None` permit to skip its write evidence.
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    pub(crate) fn record_software_write_evidence_at_revision(
        &mut self,
        permit: &WritePermit,
        access_revision: u64,
    ) -> Result<(), MemoryViewError> {
        if self.access_revision != access_revision {
            return Err(MemoryViewError::PermissionDenied);
        }
        self.record_validated_write_evidence(permit)
    }

    fn record_validated_write_evidence(
        &mut self,
        permit: &WritePermit,
    ) -> Result<(), MemoryViewError> {
        #[cfg(all(
            test,
            feature = "host-mmu",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        if let Some((remaining, probe)) = &mut self.write_evidence_failure {
            probe();
            if *remaining == 0 {
                return Err(MemoryViewError::InvalidRequest);
            }
            *remaining -= 1;
        }
        // A `None` permit records no evidence, so it needs no live authorizing
        // view and carries no stale-generation check.
        if permit.class == WritePermitClass::None {
            return Ok(());
        }
        match permit.class {
            WritePermitClass::SlotPrivate {
                owner_slot,
                member_index,
            } => {
                let backing_id = self
                    .slot_backing_ids
                    .get(&owner_slot)
                    .copied()
                    .ok_or(MemoryViewError::PermissionDenied)?;
                let key = (backing_id, MemberIndex(member_index));
                match self.dirty_evidence_source {
                    DirtyEvidenceSource::SoftwareCompatibility => {
                        self.runtime_dirty_pages
                            .entry(key)
                            .or_default()
                            .insert(permit.backend_page);
                    }
                    DirtyEvidenceSource::RuntimeOnly => {
                        self.runtime_dirty_bitmaps
                            .get_mut(&key)
                            .ok_or(MemoryViewError::PermissionDenied)?
                            .mark(permit.backend_page)?;
                    }
                }
            }
            WritePermitClass::ObjectWatch { object_handle } => match self.dirty_evidence_source {
                DirtyEvidenceSource::SoftwareCompatibility => {
                    self.object_write_watch
                        .get_mut(&object_handle)
                        .ok_or(MemoryViewError::PermissionDenied)?
                        .insert(permit.backend_page);
                }
                DirtyEvidenceSource::RuntimeOnly => {
                    self.object_write_bitmaps
                        .get_mut(&object_handle)
                        .ok_or(MemoryViewError::PermissionDenied)?
                        .mark(permit.backend_page)?;
                }
            },
            WritePermitClass::None => {}
        }
        Ok(())
    }

    /// Legacy/software compatibility evidence for one member of one backing.
    ///
    /// `RuntimeOnly` records are intentionally not mirrored here, because that
    /// mirror would reintroduce a post-write tree allocation. Consumers that
    /// need backend-neutral diagnostics should use
    /// [`Self::dirty_page_snapshot_for_member`].
    pub fn dirty_pages_for_member(
        &self,
        backing_id: BackingId,
        member_index: MemberIndex,
    ) -> Option<&BTreeSet<u32>> {
        self.runtime_dirty_pages.get(&(backing_id, member_index)).map(|pages| -> &BTreeSet<u32> { pages })
    }

    /// Legacy/software compatibility evidence for one object handle.
    /// RuntimeOnly diagnostics are exposed by
    /// [`Self::object_watch_dirty_page_snapshot`].
    pub fn object_watch_dirty_pages(&self, object_handle: u32) -> Option<&BTreeSet<u32>> {
        self.object_write_watch.get(&object_handle).map(|pages| -> &BTreeSet<u32> { pages })
    }

    /// Backend-neutral diagnostic snapshot of one member's write evidence.
    /// The allocated return value is a query/diagnostic boundary, never the
    /// successful-write hot path.
    pub fn dirty_page_snapshot_for_member(
        &self,
        backing_id: BackingId,
        member_index: MemberIndex,
    ) -> Option<Vec<u32>> {
        match self.dirty_evidence_source {
            DirtyEvidenceSource::SoftwareCompatibility => self
                .runtime_dirty_pages
                .get(&(backing_id, member_index))
                .map(|pages| pages.iter().copied().collect()),
            DirtyEvidenceSource::RuntimeOnly => self
                .runtime_dirty_bitmaps
                .get(&(backing_id, member_index))
                .map(|pages| pages.marked_pages().collect()),
        }
    }

    /// Backend-neutral diagnostic snapshot of one shared object's sticky
    /// write evidence.  See [`Self::dirty_page_snapshot_for_member`] for why
    /// this is a snapshot rather than a borrowed set.
    pub fn object_watch_dirty_page_snapshot(&self, object_handle: u32) -> Option<Vec<u32>> {
        let mut pages = self.object_write_cumulative.get(&object_handle).cloned().unwrap_or_default();
        match self.dirty_evidence_source {
            DirtyEvidenceSource::SoftwareCompatibility => pages.extend(self.object_write_watch.get(&object_handle)?),
            DirtyEvidenceSource::RuntimeOnly => pages.extend(self.object_write_bitmaps.get(&object_handle)?.marked_pages()),
        }
        Some(pages.into_iter().collect())
    }

    /// Batch query: for each object handle, return whether it has been written.
    ///
    /// Returns a vector of booleans in the same order as `object_handles`.
    /// An unknown handle is missing authority, not evidence of no writes.
    pub fn batch_object_watch(&self, object_handles: &[u32]) -> Result<Vec<bool>, MemoryViewError> {
        object_handles
            .iter()
            .map(|handle| {
                if !self.object_write_watch.contains_key(handle) {
                    return Err(MemoryViewError::InvalidRequest);
                }
                Ok(self.object_write_cumulative.get(handle).is_some_and(|pages| !pages.is_empty())
                    || match self.dirty_evidence_source {
                    DirtyEvidenceSource::SoftwareCompatibility => self
                        .object_write_watch
                        .get(handle)
                        .is_some_and(|pages| !pages.is_empty()),
                    DirtyEvidenceSource::RuntimeOnly => self
                        .object_write_bitmaps
                        .get(handle)
                        .is_some_and(|pages| !pages.is_empty()),
                })
            })
            .collect()
    }

    /// Revoke a kernel binding. No user projection may survive in the range.
    pub fn unbind_global(
        &mut self,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<u64, MemoryViewError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut batch = mmu_flow_profile::batch_cost(CostOperation::UnbindGlobal, page_count);
        self.invalidate_host_publication();
        let first_page = validate_page_range(virtual_address, page_count)?;
        for offset in 0..page_count {
            let page = first_page + offset;
            if self.sealed_kernel_mappings.contains(&page) {
                return Err(MemoryViewError::PermissionDenied);
            }
            if !self.global.contains_key(&page) {
                return Err(MemoryViewError::NotMapped);
            }
            if self.is_projected_anywhere(page) {
                return Err(MemoryViewError::SpanInUse);
            }
        }
        self.invalidate_object_bindings(first_page, page_count);
        for offset in 0..page_count {
            self.global.remove(&(first_page + offset));
        }
        let token = self.issue_scoped_cleanup_token();
        #[cfg(feature = "mmu-flow-profile")]
        batch.succeeded(page_count);
        Ok(token)
    }

    pub fn global_binding(&self, virtual_address: u32) -> Option<GlobalBinding> {
        self.global
            .get(&(virtual_address / MEMORY_PAGE_SIZE))
            .copied()
    }

    // ------------------------------------------------------- view projection

    /// Experiment input only: derive the admitted object pages from the real
    /// projection. No permissions, identities, epochs or map entries are changed.
    #[cfg(test)]
    pub(crate) fn transport_object_ranges(
        &self,
        view_id: u32,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        let view = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        let mut pages = BTreeSet::new();
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let mut translated = 0;
        for (&page, &perm) in &view.projection {
            let va = page
                .checked_mul(MEMORY_PAGE_SIZE)
                .ok_or(MemoryViewError::InvalidRange)?;
            if perm & (PAGE_R | PAGE_U) == PAGE_R | PAGE_U
                && self.is_object_projection_range(va, MEMORY_PAGE_SIZE)
            {
                let physical =
                    self.translate_user_one(view_id, va, MEMORY_PAGE_SIZE, AccessKind::Read)?;
                #[cfg(all(
                    feature = "e07-transport",
                    any(feature = "e07-probe-count", feature = "e07-probe-trace")
                ))]
                {
                    translated += 1;
                }
                pages.insert(physical);
            }
        }
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        crate::opt008_probe::projection(
            view_id,
            self.access_revision,
            view.projection.len(),
            translated,
        );
        Ok(pages.into_iter().map(|p| (p, MEMORY_PAGE_SIZE)).collect())
    }

    /// Publish or replace a user projection. `perm` must carry `PAGE_U` and stay
    /// within the `GlobalMap` permissions of the same range.
    pub fn set_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
        page_perm: PagePermV1,
    ) -> Result<u64, MemoryViewError> {
        if page_count
            .checked_mul(MEMORY_PAGE_SIZE)
            .is_some_and(|len| self.is_object_projection_range(virtual_address, len))
        {
            return self.set_pages_perm_batch(
                view_id,
                &[GuestPermissionRun {
                    address: virtual_address,
                    pages: page_count,
                    before: None,
                    after: Some(page_perm),
                }],
            );
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut batch = mmu_flow_profile::batch_cost(CostOperation::SetViewPerm, page_count);
        self.invalidate_host_publication();
        let first_page = validate_page_range(virtual_address, page_count)?;
        if page_perm & PAGE_U == 0 || !is_valid_page_perm(page_perm) {
            return Err(MemoryViewError::InvalidPermissions);
        }
        let target = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?
            .metadata;
        let byte_len = page_count
            .checked_mul(MEMORY_PAGE_SIZE)
            .ok_or(MemoryViewError::InvalidRange)?;
        self.validate_projection_address(target, virtual_address, byte_len)?;
        let object_projection = self.is_object_projection_range(virtual_address, byte_len);
        let requested = page_perm & !PAGE_U;
        for offset in 0..page_count {
            let binding = self
                .global
                .get(&(first_page + offset))
                .ok_or(MemoryViewError::NotMapped)?;
            // A kernel-private page stays invisible to USER in every view, whatever
            // its binding permits (T1 §2.1 / §6.2).
            if binding.kernel_page.is_some() {
                return Err(MemoryViewError::PermissionDenied);
            }
            if !object_projection
                && binding
                    .private_owner
                    .is_some_and(|owner| owner != target.owner_slot)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            if binding.perm & requested != requested {
                return Err(MemoryViewError::PermissionDenied);
            }
        }
        // A writable USER mapping is private by definition. The owner is
        // derived from the host-created view and pinned to the backend before
        // the projection becomes visible.
        if page_perm & PAGE_W != 0 && target.is_user_view() && !object_projection {
            self.mark_slot_private(virtual_address, page_count, target.owner_slot)?;
        }
        let projection = &mut self
            .views
            .get_mut(&view_id)
            .expect("view presence was checked")
            .projection;
        for offset in 0..page_count {
            projection.insert(first_page + offset, page_perm);
        }
        self.projection_changed(view_id, first_page, page_count);
        let token = self.issue_scoped_cleanup_token();
        #[cfg(feature = "mmu-flow-profile")]
        batch.succeeded(page_count);
        Ok(token)
    }

    pub fn clear_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<u64, MemoryViewError> {
        if page_count
            .checked_mul(MEMORY_PAGE_SIZE)
            .is_some_and(|len| self.is_object_projection_range(virtual_address, len))
        {
            return self.set_pages_perm_batch(
                view_id,
                &[GuestPermissionRun {
                    address: virtual_address,
                    pages: page_count,
                    before: None,
                    after: None,
                }],
            );
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut batch = mmu_flow_profile::batch_cost(CostOperation::ClearViewPerm, page_count);
        self.invalidate_host_publication();
        let first_page = validate_page_range(virtual_address, page_count)?;
        let projection = &mut self
            .views
            .get_mut(&view_id)
            .ok_or(MemoryViewError::InvalidView)?
            .projection;
        let mut changed = false;
        #[cfg(feature = "mmu-flow-profile")]
        let mut removed_pages = 0u32;
        for offset in 0..page_count {
            let removed = projection.remove(&(first_page + offset)).is_some();
            changed |= removed;
            #[cfg(feature = "mmu-flow-profile")]
            if removed {
                removed_pages += 1;
            }
        }
        // Clearing an already empty/sparse range is an idempotent convergence
        // operation. Do not advance even host-only bookkeeping for a no-op.
        let token = if changed {
            self.projection_changed(view_id, first_page, page_count);
            self.issue_scoped_cleanup_token()
        } else {
            0
        };
        #[cfg(feature = "mmu-flow-profile")]
        batch.succeeded(removed_pages);
        Ok(token)
    }

    /// Validate all host authority carried by a prospective USER view.
    ///
    /// Context installation calls this before changing any machine state. The
    /// per-access translator repeats the page-owner checks, so even a corrupted
    /// or legacy projection cannot become a runtime bypass.
    pub fn validate_user_view_authority(&self, view_id: u32) -> Result<(), MemoryViewError> {
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _opt008 = crate::opt008_probe::span("authority_calls");
        let view = self
            .views
            .get(&view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        let metadata = view.metadata;
        if !metadata.is_user_view()
            || self.slot_base(metadata.owner_slot) != Some(metadata.slot_base)
        {
            return Err(MemoryViewError::InvalidView);
        }
        let slot_end = metadata
            .slot_base
            .checked_add(self.config.slot_span)
            .ok_or(MemoryViewError::InvalidRange)?;
        if metadata.stack_base < metadata.slot_base
            || metadata.stack_top > slot_end
            || metadata.stack_base >= metadata.stack_top
        {
            return Err(MemoryViewError::InvalidRange);
        }

        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        crate::opt008_probe::count("authority_projection_pages", view.projection.len() as u64);
        #[cfg(feature = "mmu-flow-profile")]
        mmu_flow_profile::increment_by(
            mmu_flow_profile::Counter::AuthorityProjectionPages,
            view.projection.len() as u64,
        );
        for (page, projection) in &view.projection {
            let address = page * MEMORY_PAGE_SIZE;
            self.validate_projection_address(metadata, address, MEMORY_PAGE_SIZE)?;
            let object_projection = self.is_object_projection_range(address, MEMORY_PAGE_SIZE);
            let binding = self.global.get(page).ok_or(MemoryViewError::NotMapped)?;
            let requested = projection & !PAGE_U;
            if projection & PAGE_U == 0
                || !is_valid_page_perm(*projection)
                || binding.perm & requested != requested
                || binding.kernel_page.is_some()
                || (!object_projection
                    && (binding
                        .private_owner
                        .is_some_and(|owner| owner != metadata.owner_slot)
                        || (projection & PAGE_W != 0
                            && binding.private_owner != Some(metadata.owner_slot))))
            {
                return Err(MemoryViewError::PermissionDenied);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------- translation

    /// USER access: the active view must project the whole range with `PAGE_U`
    /// plus the required `R/W/X` bits.
    pub fn translate_user(
        &self,
        view_id: u32,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_user.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_user.requested_bytes", len as usize);
        self.user_translation(view_id)?
            .translate(virtual_address, len, access)
    }

    /// USER single-page access. This is the hot path for RV32 fetch/LW/SW and
    /// intentionally mirrors [`Self::translate_user`] without allocating a
    /// one-element segment vector.
    pub fn translate_user_one(
        &self,
        view_id: u32,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_user_one.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_user_one.requested_bytes", len as usize);
        self.user_translation(view_id)?
            .translate_one(virtual_address, len, access)
    }

    /// KERNEL data access: the `GlobalMap` binding decides, so the kernel can
    /// read and write every live slot page without needing `PAGE_U`.
    pub fn translate_kernel(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel.requested_bytes", len as usize);
        let required = access.required_bits();
        self.walk(virtual_address, len, |_, binding| {
            if binding.perm & required != required {
                return Err(MemoryViewError::PermissionDenied);
            }
            Ok(())
        })
    }

    pub fn translate_kernel_one(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel_one.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel_one.requested_bytes", len as usize);
        let (page, offset) = single_page(virtual_address, len)?;
        let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
        let required = access.required_bits();
        if binding.perm & required != required {
            return Err(MemoryViewError::PermissionDenied);
        }
        backend_address(binding, offset)
    }

    /// KERNEL access restricted to pages explicitly classified by the host as
    /// trusted kernel pages. Used for HCALL top-level buffers and kernel-owned
    /// service records; absence of a USER projection is not authority.
    pub fn translate_kernel_only(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel_only.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel_only.requested_bytes", len as usize);
        let required = access.required_bits();
        self.walk(virtual_address, len, |page, binding| {
            if binding.perm & required != required {
                return Err(MemoryViewError::PermissionDenied);
            }
            if binding.kernel_page.is_none() {
                return Err(MemoryViewError::PermissionDenied);
            }
            if self.is_projected_anywhere(page) {
                return Err(MemoryViewError::PermissionDenied);
            }
            Ok(())
        })
    }

    pub fn translate_kernel_only_one(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel_only_one.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel_only_one.requested_bytes", len as usize);
        let (page, offset) = single_page(virtual_address, len)?;
        let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
        let required = access.required_bits();
        if binding.perm & required != required
            || binding.kernel_page.is_none()
            || self.is_projected_anywhere(page)
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        backend_address(binding, offset)
    }

    /// KERNEL instruction fetch: only immutable pages blessed as kernel code
    /// by the host loader may execute. A slot/object RX page is rejected even
    /// when no USER view currently projects it. Recheck the frozen VA boundary
    /// here as well, so stale/corrupt alias metadata cannot grant execution.
    pub fn translate_kernel_code(
        &self,
        virtual_address: u32,
        len: u32,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel_code.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel_code.requested_bytes", len as usize);
        self.walk(virtual_address, len, |page, binding| {
            self.validate_kernel_code_page(page)?;
            if binding.kernel_page != Some(KernelPageClass::Code)
                || binding.perm & PAGE_X == 0
                || self.is_projected_anywhere(page)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            Ok(())
        })
    }

    pub fn translate_kernel_code_one(
        &self,
        virtual_address: u32,
        len: u32,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("translate_kernel_code_one.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        super::host_cost::count("translate_kernel_code_one.requested_bytes", len as usize);
        let (page, offset) = single_page(virtual_address, len)?;
        let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
        self.validate_kernel_code_page(page)?;
        if binding.kernel_page != Some(KernelPageClass::Code)
            || binding.perm & PAGE_X == 0
            || self.is_projected_anywhere(page)
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        backend_address(binding, offset)
    }

    pub fn validate_user_range(
        &self,
        view_id: u32,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<(), MemoryViewError> {
        self.translate_user(view_id, virtual_address, len, access)
            .map(|_| ())
    }

    pub fn validate_kernel_range(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<(), MemoryViewError> {
        self.translate_kernel(virtual_address, len, access)
            .map(|_| ())
    }

    pub fn validate_kernel_only_range(
        &self,
        virtual_address: u32,
        len: u32,
        access: AccessKind,
    ) -> Result<(), MemoryViewError> {
        self.translate_kernel_only(virtual_address, len, access)
            .map(|_| ())
    }

    pub fn validate_kernel_code_range(
        &self,
        virtual_address: u32,
        len: u32,
    ) -> Result<(), MemoryViewError> {
        self.translate_kernel_code(virtual_address, len).map(|_| ())
    }

    /// Backend page of a kernel binding, for writes that must bypass every
    /// virtual alias (the control page).
    pub fn kernel_backend_address(
        &self,
        virtual_address: u32,
        len: u32,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        self.walk(virtual_address, len, |_, _| Ok(()))
    }

    /// Resolve one aligned, fully mapped bootstrap page without allocating a range vector.
    pub(super) fn bootstrap_backend_page(&self, address: u32) -> Result<u32, MemoryViewError> {
        let page = validate_page_range(address, 1)?;
        let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
        Ok(backend_address(binding, 0)? / MEMORY_PAGE_SIZE)
    }

    /// Host-only control-channel translation. Unlike ordinary KERNEL writes,
    /// this accepts only sealed read-only kernel pages which are absent from
    /// every USER projection. Callers must additionally narrow this authority
    /// through a bootstrap-registered control region.
    #[cfg(feature = "host-mmu")]
    pub fn translate_host_control(
        &self,
        virtual_address: u32,
        len: u32,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        self.walk(virtual_address, len, |page, binding| {
            if binding.kernel_page != Some(KernelPageClass::ReadOnly)
                || binding.perm != PAGE_R
                || self.is_projected_anywhere(page)
            {
                return Err(MemoryViewError::PermissionDenied);
            }
            Ok(())
        })
    }

    // ------------------------------------------------ backing/dirty lifecycle

    /// One-way selection for backends with complete execution write evidence.
    /// Host candidates select this before preparing retirement/baseline state;
    /// publication carries the selection into the live table and all probes.
    pub fn require_runtime_write_evidence(&mut self) {
        if self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly {
            return;
        }
        // Switching evidence sources changes whether a permit is valid even
        // when its VA mapping and owner identity are unchanged.
        self.invalidate_translation_cache();
        self.dirty_evidence_source = DirtyEvidenceSource::RuntimeOnly;
    }

    /// Rebind every published backing's fixed-capacity evidence in an
    /// unpublished candidate before Host execution can begin.  This is needed
    /// when a software-built table is cloned into its first Host candidate:
    /// publication established ownership, while the candidate establishes the
    /// RuntimeOnly evidence authority it will actually consume.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn prepare_runtime_write_evidence(&mut self) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let owner_slots = self.slot_backings.keys().copied().collect::<Vec<_>>();
        for owner_slot in owner_slots {
            self.prepare_runtime_dirty_bitmaps(owner_slot)?;
        }
        Ok(())
    }

    /// Allocate and bind fixed-capacity slot evidence before the backing can be
    /// used for execution writes.  The page/member directory is authoritative;
    /// a missing or later-added page cannot silently grow the record after a
    /// guest-visible store.
    fn prepare_runtime_dirty_bitmaps(&mut self, owner_slot: u32) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let backing_id = self
            .slot_backing_ids
            .get(&owner_slot)
            .copied()
            .ok_or(MemoryViewError::PermissionDenied)?;
        let private_page_members = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?
            .private_page_members
            .clone();

        // Re-publication can refine a single-member legacy layout into a
        // member directory.  Preserve marks from an already prepared record;
        // this function is also safe for a future candidate-side extension
        // that occurs before the new projection becomes visible.
        let previous_by_member: BTreeMap<MemberIndex, PreboundDirtyBitmap> = self
            .runtime_dirty_bitmaps
            .iter()
            .filter_map(|((id, member_index), bitmap)| {
                (*id == backing_id).then_some((*member_index, bitmap.clone()))
            })
            .collect();

        let mut pages_by_member: BTreeMap<MemberIndex, Vec<u32>> = BTreeMap::new();
        for (backend_page, member_index) in private_page_members {
            pages_by_member
                .entry(MemberIndex(member_index))
                .or_default()
                .push(backend_page);
        }
        self.runtime_dirty_bitmaps
            .retain(|(id, _), _| *id != backing_id);
        for (member_index, backend_pages) in pages_by_member {
            let mut bitmap = PreboundDirtyBitmap::new(backend_pages);
            if let Some(previous) = previous_by_member.get(&member_index) {
                for backend_page in previous.marked_pages() {
                    bitmap
                        .mark(backend_page)
                        .expect("a retained mark belongs to the republished member directory");
                }
            }
            self.runtime_dirty_bitmaps
                .insert((backing_id, member_index), bitmap);
        }
        // Fixed-capacity evidence membership is part of WritePermit validity.
        // Bind cached software permits to the newly prepared directory.
        self.access_revision = fresh_access_revision();
        Ok(())
    }

    /// Dirty pages reported by the selected evidence source for one slot's trusted
    /// private backing. Shared/object pages have no private owner and are
    /// therefore excluded even if the backend observed writes to them.
    pub fn dirty_backend_pages(&self, owner_slot: u32, memory: &GuestMemory) -> Vec<u32> {
        #[cfg(feature = "g5-metadata-diagnostics")]
        if super::metadata_diagnostics::in_scope("freeze_scan") {
            return self.diagnostic_owner_scan(owner_slot, memory, true, "freeze");
        }
        self.backend_private_owners
            .iter()
            .filter_map(|(page, owner)| {
                (self.owner_slot_for_backing(owner.backing_id) == Some(owner_slot)
                    && match self.dirty_evidence_source {
                        DirtyEvidenceSource::SoftwareCompatibility => memory.is_page_dirty(*page),
                        DirtyEvidenceSource::RuntimeOnly => self
                            .runtime_dirty_bitmaps
                            .get(&(owner.backing_id, owner.member_index))
                            .is_some_and(|pages| pages.contains(*page)),
                    })
                .then_some(*page)
            })
            .collect()
    }

    /// Establish a clean baseline after all image bytes and relocations land.
    pub fn reset_dirty_for_owner(&mut self, owner_slot: u32, memory: &mut GuestMemory) {
        self.invalidate_host_publication();
        let backing_id = self.slot_backing_ids.get(&owner_slot).copied();
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        let pages = self
            .backend_private_owners
            .iter()
            .filter_map(|(page, owner)| {
                (self.owner_slot_for_backing(owner.backing_id) == Some(owner_slot)).then_some(*page)
            })
            .collect::<Vec<_>>();
        #[cfg(feature = "g5-metadata-diagnostics")]
        let pages = self.diagnostic_owner_scan(owner_slot, memory, false, "reset");
        memory.clear_dirty_pages(pages);
        if let Some(backing_id) = backing_id {
            self.runtime_dirty_pages
                .retain(|(id, _), _| *id != backing_id);
            for ((id, _), bitmap) in &mut self.runtime_dirty_bitmaps {
                if *id == backing_id {
                    bitmap.clear();
                }
            }
        }
        if let Some(backing) = self.slot_backings.get_mut(&owner_slot) {
            backing.frozen_dirty_pages_by_member.clear();
        }
    }

    /// Harvest per-member dirty-page groups for one slot's trusted backing.
    ///
    /// Host always harvests runtime evidence, even when there were no writes.
    /// Software compatibility may consult the physical bitmap for legacy raw
    /// fixture writes; that fallback is never selected by an active Host table.
    fn freeze_dirty_pages_by_member(
        &mut self,
        owner_slot: u32,
        memory: &mut GuestMemory,
    ) -> Vec<BTreeSet<u32>> {
        self.invalidate_host_publication();
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .expect("backing presence was checked");
        let member_count = backing
            .private_page_members
            .values()
            .copied()
            .max()
            .map_or(1, |highest| highest as usize + 1);

        let backing_id = self
            .slot_backing_ids
            .get(&owner_slot)
            .copied()
            .expect("active backing has a stable identity");
        let mut groups: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); member_count];
        let used_runtime_evidence = self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly;
        for member_index in 0..member_count {
            if let Some(pages) = self
                .runtime_dirty_bitmaps
                .get(&(backing_id, MemberIndex(member_index as u32)))
            {
                groups[member_index].extend(pages.marked_pages());
            }
        }

        // VM execution records exact backing/member evidence through WritePermit.
        // The physical bitmap remains only as a compatibility fallback for older
        // host-side fixtures that write GuestMemory directly, outside execution.
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _scan_scope = super::metadata_diagnostics::Scope::enter("freeze_scan");
        let dirty_pages = if used_runtime_evidence {
            groups
                .iter()
                .flat_map(|pages| pages.iter().copied())
                .collect()
        } else {
            self.dirty_backend_pages(owner_slot, memory)
        };
        memory.clear_dirty_pages(dirty_pages.iter().copied());

        if used_runtime_evidence {
            for ((id, _), bitmap) in &mut self.runtime_dirty_bitmaps {
                if *id == backing_id {
                    bitmap.clear();
                }
            }
        } else {
            for backend_page in dirty_pages {
                if let Some(member_index) = backing.private_page_members.get(&backend_page) {
                    groups[*member_index as usize].insert(backend_page);
                }
            }
        }

        // T16: accumulate logical dirty-page count across all members.
        // Per US-7: total logical dirty pages accumulates across retire cycles;
        // never removed by evict (elastic) and only zeroed by restore/replace.
        let frozen_len = groups.iter().map(|set| set.len() as u32).sum();
        let entry = self.logical_dirty_page_count.entry(owner_slot).or_insert(0);
        *entry = entry.saturating_add(frozen_len);

        groups
    }

    /// Publish a fully initialized cold backing. The caller invokes this only in
    /// shadow state, after baseline bytes, relocations and permissions validate.
    pub fn publish_cold_backing(
        &mut self,
        owner_slot: u32,
        domain_image_handle: u32,
        view_id: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        self.publish_cold_backing_for_load(
            owner_slot,
            domain_image_handle,
            Self::legacy_backing_key(domain_image_handle),
            view_id,
        )
    }

    pub fn publish_cold_backing_for_load(
        &mut self,
        owner_slot: u32,
        domain_load_handle: u32,
        domain_load_key: [u8; 32],
        view_id: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let metadata = self
            .resolve_view(view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        if metadata.owner_slot != owner_slot
            || domain_load_handle == 0
            || domain_load_key == [0; 32]
        {
            return Err(MemoryViewError::InvalidRequest);
        }
        if let Some(existing) = self.slot_backings.get(&owner_slot) {
            let evicted_same_domain = existing.residency == BackingResidency::Evicted
                && existing.domain_load_key == domain_load_key;
            if !evicted_same_domain {
                return Err(MemoryViewError::MappingConflict);
            }
        }
        let slot_first = metadata.slot_base / MEMORY_PAGE_SIZE;
        let slot_last = metadata
            .slot_base
            .checked_add(self.config.slot_span)
            .ok_or(MemoryViewError::InvalidRange)?
            / MEMORY_PAGE_SIZE;
        let private_spans = self
            .allocator_owned_spans
            .iter()
            .copied()
            .filter(|span| {
                self.spans.get(span).is_some_and(|entry| {
                    !entry.host_retained
                        && self.global.iter().any(|(page, binding)| {
                            binding.span == *span
                                && ((*page >= slot_first && *page < slot_last)
                                    || binding.private_owner == Some(owner_slot))
                        })
                })
            })
            .collect();
        let slot_bindings: BTreeMap<u32, GlobalBinding> = self
            .global
            .range(slot_first..slot_last)
            .map(|(page, binding)| (*page, *binding))
            .collect();
        let slot_projection = self
            .views
            .get(&view_id)
            .expect("view presence was checked")
            .projection
            .range(slot_first..slot_last)
            .map(|(page, perm)| (*page, *perm))
            .collect();
        let private_page_members: BTreeMap<u32, u32> = slot_bindings
            .values()
            .filter(|binding| binding.private_owner == Some(owner_slot))
            .map(|binding| (binding.backend_page, 0))
            .collect();
        // Single-member legacy exposure: every private page belongs to canonical
        // member 0, ordered by backend page so the byte transfer stays canonical.
        let canonical_page_order: Vec<u32> = private_page_members.keys().copied().collect();
        let member_page_count = canonical_page_order.len();
        self.slot_backings.insert(
            owner_slot,
            SlotBacking {
                #[cfg(feature = "e07-lifetime-retain")]
                lifetime_pinned: false,
                domain_image_handle: domain_load_handle,
                domain_load_key,
                residency: BackingResidency::Active,
                active_view_id: Some(view_id),
                execution_epoch: metadata.execution_epoch,
                retire_ordinal: None,
                private_spans,
                frozen_dirty_pages_by_member: Vec::new(),
                member_count: 1,
                private_page_members,
                #[cfg(feature = "restore-lookup-diagnostics")]
                restore_lookup_index: super::restore_lookup_diagnostics::Index::build(
                    &slot_bindings,
                    "cold",
                ),
                slot_bindings,
                slot_projection,
                canonical_page_order,
                canonical_member_of_page: vec![0u32; member_page_count],
                store_backing_id: None,
                store_lease: None,
            },
        );
        self.prepare_runtime_dirty_bitmaps(owner_slot)?;
        Ok(())
    }

    pub fn publish_cold_backing_for_load_with_directory(
        &mut self,
        owner_slot: u32,
        domain_load_handle: u32,
        domain_load_key: [u8; 32],
        view_id: u32,
        directory: &MemberDirectoryBlueprint,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let slot_base = self
            .resolve_view(view_id)
            .ok_or(MemoryViewError::InvalidView)?
            .slot_base;
        let mut explicit = BTreeMap::new();
        let mut canonical_order = Vec::new();
        let mut canonical_member = Vec::new();
        for (member_position, member) in directory.members.iter().enumerate() {
            let member_base = slot_base
                .checked_add(member.member_base_offset)
                .ok_or(MemoryViewError::InvalidRange)?;
            for page in &member.pages {
                if !page.class.is_slot_private() {
                    continue;
                }
                let virtual_page = member_base
                    .checked_add(page.member_page_offset)
                    .ok_or(MemoryViewError::InvalidRange)?
                    / MEMORY_PAGE_SIZE;
                let binding = self
                    .global
                    .get(&virtual_page)
                    .ok_or(MemoryViewError::NotMapped)?;
                if binding.private_owner != Some(owner_slot)
                    || explicit
                        .insert(binding.backend_page, member.member_index.0)
                        .is_some()
                {
                    return Err(MemoryViewError::MappingConflict);
                }
                canonical_order.push(binding.backend_page);
                canonical_member.push(member_position as u32);
            }
        }
        self.publish_cold_backing_for_load(
            owner_slot,
            domain_load_handle,
            domain_load_key,
            view_id,
        )?;
        // Refine the per-page member index in the sole production owner authority.
        for (&backend_page, &member_index) in &explicit {
            if let Some(owner) = self.backend_private_owners.get_mut(&backend_page) {
                owner.member_index = MemberIndex(member_index);
            }
        }
        let backing = self
            .slot_backings
            .get_mut(&owner_slot)
            .expect("cold backing was just published");
        backing.private_page_members = explicit;
        backing.member_count = directory.members.len();
        backing.canonical_page_order = canonical_order;
        backing.canonical_member_of_page = canonical_member;
        // The base publication establishes a single-member legacy record;
        // replace it before the backing becomes usable with the final,
        // directory-derived member layout.
        self.prepare_runtime_dirty_bitmaps(owner_slot)?;
        Ok(())
    }

    pub fn backing_probe(&self, owner_slot: u32, memory: &GuestMemory) -> Option<SlotBackingProbe> {
        let backing = self.slot_backings.get(&owner_slot)?;
        Some(SlotBackingProbe {
            owner_slot,
            domain_image_handle: backing.domain_image_handle,
            residency: backing.residency,
            active_view_id: backing.active_view_id,
            execution_epoch: backing.execution_epoch,
            retire_ordinal: backing.retire_ordinal,
            dirty_backend_pages: self.dirty_backend_pages(owner_slot, memory),
            frozen_dirty_pages_by_member: backing
                .frozen_dirty_pages_by_member
                .iter()
                .map(|set| set.iter().copied().collect())
                .collect(),
            // Legacy flat view: collect all member sets into one sorted Vec.
            frozen_dirty_backend_pages: backing
                .frozen_dirty_pages_by_member
                .iter()
                .flat_map(|set| set.iter().copied())
                .collect::<Vec<u32>>(),
        })
    }

    pub fn backing_identity(&self, owner_slot: u32) -> Option<(u32, BackingResidency, usize)> {
        self.slot_backings.get(&owner_slot).map(|backing| {
            (
                backing.domain_image_handle,
                backing.residency,
                backing.member_count,
            )
        })
    }

    /// Return the execution epoch of the current active backing for one slot.
    /// Zero when the slot has no active view. Used by the DTLB to tag entries
    /// with the backing generation (T23 / US-5).
    pub fn backing_execution_epoch(&self, owner_slot: u32) -> u64 {
        self.slot_backings
            .get(&owner_slot)
            .filter(|b| b.residency == BackingResidency::Active)
            .map(|b| b.execution_epoch)
            .unwrap_or(0)
    }

    /// T25 / US-5: the current global execution epoch, i.e. the epoch of the
    /// most recently created view (`next_execution_epoch - 1`). The mint is
    /// fail-closed on overflow, so `next_execution_epoch` can never wrap back to
    /// zero and `current_execution_epoch` can never decrease.
    ///
    /// Before any view is created (`next_execution_epoch == 1`), returns 0
    /// (no active backing).
    pub fn current_execution_epoch(&self) -> u64 {
        self.next_execution_epoch.saturating_sub(1)
    }

    #[cfg(all(
        test,
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn advance_view_epoch_for_host_test(&mut self, view_id: u32) {
        self.invalidate_host_publication();
        self.views
            .get_mut(&view_id)
            .unwrap()
            .metadata
            .execution_epoch += 1;
    }

    pub fn backing_load_identity(&self, owner_slot: u32) -> Option<([u8; 32], BackingResidency)> {
        self.slot_backings
            .get(&owner_slot)
            .map(|backing| (backing.domain_load_key, backing.residency))
    }

    /// Owner slots whose backing is parked in the RETIRED state. The reclaim
    /// path (`dispose_slot_backings`) iterates exactly this set to detach bytes.
    pub fn retired_backing_owners(&self) -> Vec<u32> {
        self.slot_backings
            .iter()
            .filter_map(|(owner, backing)| {
                (backing.residency == BackingResidency::Retired).then_some(*owner)
            })
            .collect()
    }

    /// After the ledger closes its material borrow window, freeze any root or
    /// suspended backing still resident. Reuse the normal retirement operation;
    /// no frame, grant or guest execution state is synthesized here.
    pub(crate) fn retire_remaining_backings(
        &mut self,
        memory: &mut GuestMemory,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let views: Vec<_> = self
            .slot_backings
            .values()
            .filter(|backing| backing.residency == BackingResidency::Active)
            .filter_map(|backing| backing.active_view_id)
            .collect();
        for view in views {
            self.retire_view_backing(view, memory)?;
        }
        Ok(())
    }

    /// Record that a slot's backing was leased out of the factory store, so the
    /// reclaim path can re-attach its bytes (`retire_leased`/`quarantine_leased`)
    /// rather than publishing a fresh store backing.
    pub fn set_backing_store_lease(
        &mut self,
        owner_slot: u32,
        store_backing_id: BackingId,
        lease: TransactionLease,
    ) {
        self.invalidate_host_publication();
        if let Some(backing) = self.slot_backings.get_mut(&owner_slot) {
            backing.store_backing_id = Some(store_backing_id);
            backing.store_lease = Some(lease);
        }
    }

    /// The store backing/lease this slot holds, if its backing was leased from
    /// the factory store rather than cold-built in this VM.
    pub fn backing_store_lease(&self, owner_slot: u32) -> Option<(BackingId, TransactionLease)> {
        let backing = self.slot_backings.get(&owner_slot)?;
        Some((backing.store_backing_id?, backing.store_lease?))
    }

    /// Include nonresident leases too: eviction removes physical pages, not the
    /// obligation to settle a factory-issued lease at transaction termination.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn backing_store_leases(
        &self,
    ) -> Result<Vec<(BackingId, TransactionLease)>, String> {
        let mut leases = Vec::new();
        for backing in self.slot_backings.values() {
            match (backing.store_backing_id, backing.store_lease) {
                (None, None) => {}
                (Some(id), Some(lease)) if !leases.iter().any(|(old, _)| *old == id) => {
                    leases.push((id, lease));
                }
                _ => return Err("incomplete or duplicate backing lease ownership".into()),
            }
        }
        Ok(leases)
    }

    /// The absolute slot-private backend pages of a published backing in store
    /// canonical order, so a resident restore can map store-relative page
    /// indices back onto the freshly allocated spans.
    pub fn canonical_page_order(&self, owner_slot: u32) -> Option<&[u32]> {
        self.slot_backings
            .get(&owner_slot)
            .map(|backing| backing.canonical_page_order.as_slice())
    }

    /// Absolute backend page for a canonical store-relative page index.
    pub fn canonical_backend_page(&self, owner_slot: u32, index: u32) -> Option<u32> {
        self.slot_backings
            .get(&owner_slot)?
            .canonical_page_order
            .get(index as usize)
            .copied()
    }

    /// Canonical member position for a canonical store-relative page index, so a
    /// cross-transaction restore can map a store's per-member frozen-dirty set
    /// back onto freshly allocated absolute pages without assuming any identity
    /// between `member_position` and the transaction-local `MemberIndex`.
    pub fn canonical_member_of_page(&self, owner_slot: u32, index: u32) -> Option<u32> {
        self.slot_backings
            .get(&owner_slot)?
            .canonical_member_of_page
            .get(index as usize)
            .copied()
    }

    /// Snapshot every byte/dirty fact the reclaim path needs to detach a retired
    /// backing into the factory store: the stable key, canonical page order, and
    /// the frozen dirty set converted from absolute backend pages into store
    /// coordinates (canonical member position + relative page index).
    pub fn retired_backing_store_snapshot(
        &self,
        owner_slot: u32,
    ) -> Result<RetiredBackingStoreSnapshot, MemoryViewError> {
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if backing.residency != BackingResidency::Retired {
            return Err(MemoryViewError::MappingConflict);
        }
        let index_of: BTreeMap<u32, u32> = backing
            .canonical_page_order
            .iter()
            .enumerate()
            .map(|(index, backend_page)| (*backend_page, index as u32))
            .collect();
        let member_count = backing.member_count as u32;
        let mut frozen_by_member: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for frozen_pages in backing.frozen_dirty_pages_by_member.iter() {
            for abs_page in frozen_pages {
                let canonical_index = *index_of.get(abs_page).ok_or(MemoryViewError::NotMapped)?;
                let canonical_member = *backing
                    .canonical_member_of_page
                    .get(canonical_index as usize)
                    .ok_or(MemoryViewError::NotMapped)?;
                frozen_by_member
                    .entry(canonical_member)
                    .or_default()
                    .insert(canonical_index);
            }
        }
        let frozen: Vec<(MemberIndex, Vec<u32>)> = (0..member_count)
            .filter_map(|member| {
                frozen_by_member
                    .get(&member)
                    .map(|pages| (MemberIndex(member), pages.iter().copied().collect()))
            })
            .collect();
        Ok(RetiredBackingStoreSnapshot {
            domain_load_key: backing.domain_load_key,
            member_count,
            canonical_page_order: backing.canonical_page_order.clone(),
            frozen_by_member: frozen,
            store_backing_id: backing.store_backing_id,
            store_lease: backing.store_lease,
        })
    }

    /// RETIRED → ACTIVE without reallocating its resident private spans.
    ///
    /// Only the canonical slot projection is restored. Frame/object grants are
    /// intentionally absent, the old view remains dead, and the caller receives
    /// exactly the frozen dirty pages that need baseline reconstruction.
    pub fn restore_retired_backing(
        &mut self,
        owner_slot: u32,
        domain_image_handle: u32,
        view_id: u32,
    ) -> Result<Vec<ResidentRestorePage>, MemoryViewError> {
        self.invalidate_host_publication();
        self.restore_retired_backing_for_load(
            owner_slot,
            Self::legacy_backing_key(domain_image_handle),
            view_id,
        )
    }

    pub fn restore_retired_backing_for_load(
        &mut self,
        owner_slot: u32,
        domain_load_key: [u8; 32],
        view_id: u32,
    ) -> Result<Vec<ResidentRestorePage>, MemoryViewError> {
        #[cfg(feature = "restore-lookup-diagnostics")]
        let mut restore_diagnostic = super::restore_lookup_diagnostics::Attempt::start(owner_slot);
        self.invalidate_host_publication();
        let metadata = self
            .resolve_view(view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        #[cfg(feature = "restore-lookup-diagnostics")]
        let _restore_clone_scope = super::restore_lookup_diagnostics::CloneScope::enter("restore");
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?
            .clone();
        #[cfg(feature = "g5-metadata-diagnostics")]
        let backing = {
            let source = self
                .slot_backings
                .get(&owner_slot)
                .ok_or(MemoryViewError::NotMapped)?;
            super::metadata_diagnostics::observed_clone(
                "backing",
                source,
                source.slot_bindings.len(),
            )
        };
        #[cfg(feature = "e07-lifetime-retain")]
        if backing.lifetime_pinned {
            return Err(MemoryViewError::PermissionDenied);
        }
        if metadata.owner_slot != owner_slot
            || backing.domain_load_key != domain_load_key
            || backing.residency != BackingResidency::Retired
            || backing.active_view_id.is_some()
            || metadata.execution_epoch <= backing.execution_epoch
        {
            return Err(MemoryViewError::MappingConflict);
        }
        if !self
            .views
            .get(&view_id)
            .is_some_and(|view| view.projection.is_empty())
            || backing
                .slot_bindings
                .keys()
                .any(|page| self.global.contains_key(page))
            || backing.slot_bindings.values().any(|binding| {
                !self.spans.contains_key(&binding.span)
                    || self
                        .backend_private_owners
                        .get(&binding.backend_page)
                        .is_some_and(|owner| {
                            self.owner_slot_for_backing(owner.backing_id) != Some(owner_slot)
                        })
            })
        {
            return Err(MemoryViewError::MappingConflict);
        }

        #[cfg(feature = "restore-lookup-diagnostics")]
        restore_diagnostic.guards_passed(
            backing
                .frozen_dirty_pages_by_member
                .iter()
                .map(BTreeSet::len)
                .sum(),
            backing.slot_bindings.len(),
        );
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        let slot_bindings = backing.slot_bindings.clone();
        #[cfg(feature = "g5-metadata-diagnostics")]
        let slot_bindings = super::metadata_diagnostics::observed_clone(
            "lookup_map",
            &backing.slot_bindings,
            backing.slot_bindings.len(),
        );
        #[cfg(feature = "restore-lookup-diagnostics")]
        restore_diagnostic.start_scan();
        let mut dirty_pages = Vec::new();
        for (member_index, member_pages) in backing.frozen_dirty_pages_by_member.iter().enumerate()
        {
            for backend_page in member_pages {
                let r = slot_bindings
                    .iter()
                    .find_map(|(virtual_page, binding)| {
                        #[cfg(feature = "restore-lookup-diagnostics")]
                        restore_diagnostic.step();
                        (binding.backend_page == *backend_page).then_some(ResidentRestorePage {
                            backend_page: *backend_page,
                            virtual_address: virtual_page * MEMORY_PAGE_SIZE,
                            member_index: member_index as u32,
                        })
                    })
                    .ok_or(MemoryViewError::NotMapped);
                dirty_pages.push(r?);
            }
        }

        #[cfg(feature = "restore-lookup-diagnostics")]
        restore_diagnostic.shadow(
            &slot_bindings,
            &backing.frozen_dirty_pages_by_member,
            &dirty_pages,
            &backing.restore_lookup_index,
        );

        self.access_revision = fresh_access_revision();
        self.object_plans.forget_view(view_id);
        // RETIRED -> ACTIVE keeps the pages but removes them from the retired
        // watermark. A later retirement must count them only once.
        self.retired_resident_bytes = self.retired_resident_bytes.saturating_sub(
            backing
                .private_spans
                .iter()
                .filter_map(|s| self.spans.get(s))
                .map(|s| s.page_count * MEMORY_PAGE_SIZE)
                .sum::<u32>(),
        );
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        self.global.extend(backing.slot_bindings.clone());
        #[cfg(feature = "g5-metadata-diagnostics")]
        Self::diagnostic_extend_global(&mut self.global, &backing.slot_bindings);
        self.views
            .get_mut(&view_id)
            .expect("view presence was checked")
            .projection = backing.slot_projection.clone();
        let backing = self
            .slot_backings
            .get_mut(&owner_slot)
            .expect("backing presence was checked");
        backing.residency = BackingResidency::Active;
        backing.active_view_id = Some(view_id);
        backing.execution_epoch = metadata.execution_epoch;
        backing.retire_ordinal = None;
        backing.frozen_dirty_pages_by_member.clear();
        // T17: restore zeroes the logical dirty count — the pages have been
        // rebuilt from the artifact, so the old dirtiness is resolved.
        self.logical_dirty_page_count.remove(&owner_slot);
        self.access_revision = fresh_access_revision();
        #[cfg(feature = "restore-lookup-diagnostics")]
        restore_diagnostic.success();
        Ok(dirty_pages)
    }

    /// ACTIVE → RETIRED. Every projection and slot/private alias is removed;
    /// allocator-owned spans remain resident and the dirty set becomes immutable.
    /// Retire one active view's backing: RETIRED state, frozen dirty set.
    pub fn retire_view_backing(
        &mut self,
        view_id: u32,
        memory: &mut GuestMemory,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        self.deactivate_view_backing(view_id, memory)
    }

    /// RETIRED/* → EMPTY/NONE, immediately followed by a cold CREATE in the
    /// same shadow transaction for cross-domain replacement.
    pub fn replace_retired_backing(&mut self, owner_slot: u32) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if !matches!(
            backing.residency,
            BackingResidency::Retired | BackingResidency::Evicted
        ) || backing.active_view_id.is_some()
        {
            return Err(MemoryViewError::MappingConflict);
        }
        if self
            .views
            .values()
            .any(|view| view.metadata.owner_slot == owner_slot)
            || self
                .global
                .values()
                .any(|binding| binding.private_owner == Some(owner_slot))
        {
            return Err(MemoryViewError::MappingConflict);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        if backing.lifetime_pinned {
            return self.lifetime_archive(owner_slot, None);
        }
        let released_bytes = if backing.residency == BackingResidency::Retired {
            backing
                .private_spans
                .iter()
                .filter_map(|s| self.spans.get(s))
                .map(|s| s.page_count * MEMORY_PAGE_SIZE)
                .sum::<u32>()
        } else {
            0
        };
        let spans = backing.private_spans.clone();
        for span in spans {
            self.drop_span(span)?;
        }
        self.slot_backings.remove(&owner_slot);
        self.retired_resident_bytes = self.retired_resident_bytes.saturating_sub(released_bytes);
        if let Some(backing_id) = self.slot_backing_ids.get(&owner_slot).copied() {
            self.runtime_dirty_pages
                .retain(|(id, _), _| *id != backing_id);
            self.runtime_dirty_bitmaps
                .retain(|(id, _), _| *id != backing_id);
        }
        // T18: replace removes the slot entirely, so drop its logical
        // dirty-page count too. The cold build that follows starts clean.
        self.logical_dirty_page_count.remove(&owner_slot);
        Ok(())
    }

    /// RETIRED → EVICTED test/host hook. T3-VM-15 owns policy; this primitive
    /// only performs the already-authorized physical reclamation.
    pub fn evict_retired_backing(&mut self, owner_slot: u32) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("eviction.evict.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.eviction_evict");
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if backing.residency != BackingResidency::Retired {
            return Err(MemoryViewError::MappingConflict);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        if backing.lifetime_pinned {
            return Err(MemoryViewError::PermissionDenied);
        }
        let spans = backing.private_spans.clone();
        // T13: compute bytes BEFORE drop_span removes the entries from self.spans.
        let evicted_bytes = spans
            .iter()
            .map(|&span_id| {
                self.spans
                    .get(&span_id)
                    .map(|s| s.page_count * MEMORY_PAGE_SIZE)
                    .unwrap_or(0)
            })
            .sum::<u32>();
        for span in &spans {
            self.drop_span(*span)?;
        }
        let backing = self
            .slot_backings
            .get_mut(&owner_slot)
            .expect("backing presence was checked");
        backing.residency = BackingResidency::Evicted;
        backing.private_spans.clear();
        backing.slot_bindings.clear();
        backing.slot_projection.clear();
        if let Some(backing_id) = self.slot_backing_ids.get(&owner_slot).copied() {
            self.runtime_dirty_pages
                .retain(|(id, _), _| *id != backing_id);
            self.runtime_dirty_bitmaps
                .retain(|(id, _), _| *id != backing_id);
        }
        // T19 / US-7: logical_dirty_page_count is intentionally NOT cleared.
        // Evict is elastic — it reclaims physical pages but does not change
        // the logical dirtiness fact. The count is removed only by restore
        // (T17) or replace (T18).
        self.retired_resident_bytes = self.retired_resident_bytes.saturating_sub(evicted_bytes);
        Ok(())
    }

    // ------------------------------------------------ watermarks (US-3 / T10)

    /// Set the high/low eviction watermarks in bytes.
    ///
    /// When `retired_resident_bytes > retire_watermark`, `needs_eviction()`
    /// returns the oldest RETIRED slot. Eviction continues until
    /// `retired_resident_bytes < evict_watermark`.
    ///
    /// Invariant: `evict_watermark <= retire_watermark`.
    /// Pass `retire_watermark = u32::MAX` to disable eviction.
    pub fn set_eviction_watermarks(
        &mut self,
        retire_watermark: u32,
        evict_watermark: u32,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        if evict_watermark > retire_watermark {
            return Err(MemoryViewError::InvalidRequest);
        }
        self.retire_watermark = retire_watermark;
        self.evict_watermark = evict_watermark;
        Ok(())
    }

    /// Bytes of physical pages retained by RETIRED backings.
    pub fn retired_resident_bytes(&self) -> u32 {
        self.retired_resident_bytes
    }

    /// Return the oldest RETIRED slot that should be evicted, or None.
    /// Eviction is triggered when retired_resident_bytes > retire_watermark
    /// and stopped when retired_resident_bytes < evict_watermark.
    pub fn needs_eviction(&self) -> Option<u32> {
        if self.retired_resident_bytes <= self.retire_watermark {
            return None;
        }
        if self.retired_resident_bytes < self.evict_watermark {
            return None;
        }
        self.slot_backings
            .iter()
            .filter(|(_, b)| {
                #[cfg(feature = "e07-lifetime-retain")]
                if b.lifetime_pinned {
                    return false;
                }
                b.residency == BackingResidency::Retired
            })
            .min_by_key(|(_, b)| b.retire_ordinal)
            .map(|(slot, _)| *slot)
    }

    /// Set the logical dirty-page count for one owner slot.
    /// Called internally by retire; exposed for test access.
    pub fn set_logical_dirty_page_count(&mut self, owner_slot: u32, count: u32) {
        self.invalidate_host_publication();
        if count == 0 {
            self.logical_dirty_page_count.remove(&owner_slot);
        } else {
            self.logical_dirty_page_count.insert(owner_slot, count);
        }
    }

    /// Read the logical dirty-page count for one owner slot.
    pub fn logical_dirty_page_count(&self, owner_slot: u32) -> u32 {
        *self.logical_dirty_page_count.get(&owner_slot).unwrap_or(&0)
    }

    fn deactivate_view_backing(
        &mut self,
        view_id: u32,
        memory: &mut GuestMemory,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let owner_slot = self.active_backing_owner(view_id)?;
        let frozen_by_member = self.freeze_dirty_pages_by_member(owner_slot, memory);
        self.deactivate_view_backing_inner(view_id, frozen_by_member)
    }

    pub(crate) fn active_backing_owner(&self, view_id: u32) -> Result<u32, MemoryViewError> {
        let metadata = self
            .resolve_view(view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        let owner_slot = metadata.owner_slot;
        let backing = self
            .slot_backings
            .get(&owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if backing.residency != BackingResidency::Active || backing.active_view_id != Some(view_id)
        {
            return Err(MemoryViewError::MappingConflict);
        }
        Ok(owner_slot)
    }

    fn deactivate_view_backing_inner(
        &mut self,
        view_id: u32,
        frozen_by_member: Vec<BTreeSet<u32>>,
    ) -> Result<(), MemoryViewError> {
        self.invalidate_host_publication();
        let metadata = self
            .resolve_view(view_id)
            .ok_or(MemoryViewError::InvalidView)?;
        let owner_slot = self.active_backing_owner(view_id)?;
        let retire_ordinal = self.next_retire_ordinal;
        if retire_ordinal == 0 {
            return Err(MemoryViewError::ResourceExhausted);
        }
        let slot_first = metadata.slot_base / MEMORY_PAGE_SIZE;
        let slot_last = metadata
            .slot_base
            .checked_add(self.config.slot_span)
            .ok_or(MemoryViewError::InvalidRange)?
            / MEMORY_PAGE_SIZE;
        let slot_bindings = self
            .global
            .range(slot_first..slot_last)
            .map(|(page, binding)| (*page, *binding))
            .collect::<BTreeMap<_, _>>();
        let slot_projection = self
            .views
            .get(&view_id)
            .expect("view presence was checked")
            .projection
            .range(slot_first..slot_last)
            .map(|(page, perm)| (*page, *perm))
            .collect::<BTreeMap<_, _>>();
        self.next_retire_ordinal = retire_ordinal.checked_add(1).unwrap_or(0);
        // Revoke the complete view, including object projections outside the slot.
        self.views
            .get_mut(&view_id)
            .expect("view presence was checked")
            .projection
            .clear();

        let aliases: Vec<u32> = self
            .global
            .iter()
            .filter_map(|(page, binding)| {
                ((*page >= slot_first && *page < slot_last)
                    || binding.private_owner == Some(owner_slot))
                .then_some(*page)
            })
            .collect();
        for page in &aliases {
            if object_plan::ObjectPlans::ENABLED {
                let affected: Vec<_> = self
                    .views
                    .iter()
                    .filter_map(|(id, v)| v.projection.contains_key(page).then_some(*id))
                    .collect();
                for id in affected {
                    self.object_plans.forget_view(id);
                }
                self.invalidate_object_bindings(*page, 1);
            }
            for view in self.views.values_mut() {
                view.projection.remove(page);
            }
        }
        for page in aliases {
            self.global.remove(&page);
        }
        self.views.remove(&view_id);
        self.object_plans.forget_view(view_id);
        self.issue_scoped_cleanup_token();

        let backing = self
            .slot_backings
            .get_mut(&owner_slot)
            .expect("backing presence was checked");
        backing.residency = BackingResidency::Retired;
        #[cfg(feature = "e07-lifetime-retain")]
        {
            backing.lifetime_pinned = !self
                .initial_staging
                .is_some_and(|(slot, _)| slot == owner_slot);
        }
        backing.active_view_id = None;
        backing.retire_ordinal = Some(retire_ordinal);
        backing.frozen_dirty_pages_by_member = frozen_by_member.clone();
        backing.slot_bindings = slot_bindings;
        #[cfg(feature = "restore-lookup-diagnostics")]
        {
            backing.restore_lookup_index.refresh(&backing.slot_bindings);
        }
        backing.slot_projection = slot_projection;

        // US-3 / T11: account physical bytes held by the retired backing.
        // private_spans are still resident — they are dropped only on evict.
        let retired_bytes = backing
            .private_spans
            .iter()
            .map(|&span_id| {
                self.spans
                    .get(&span_id)
                    .map(|s| s.page_count * MEMORY_PAGE_SIZE)
                    .unwrap_or(0)
            })
            .sum::<u32>();
        self.retired_resident_bytes = self.retired_resident_bytes.saturating_add(retired_bytes);

        Ok(())
    }

    pub fn is_projected_anywhere(&self, page: u32) -> bool {
        self.views
            .values()
            .any(|view| view.projection.contains_key(&page))
    }

    fn invalidate_translation_cache(&mut self) {
        self.invalidate_host_publication();
        self.invalidate_access_revision();
    }

    pub fn issue_cleanup_token(&mut self) -> u64 {
        self.invalidate_host_publication();
        self.invalidate_access_revision();
        let token = self.next_cleanup_token;
        self.next_cleanup_token = self.next_cleanup_token.wrapping_add(1).max(1);
        token
    }

    #[inline(always)]
    pub(crate) fn access_revision(&self) -> u64 {
        self.access_revision
    }

    fn invalidate_access_revision(&mut self) {
        self.object_plans.clear();
        self.access_revision = fresh_access_revision();
    }

    // Known local publishers invalidate only the affected derived plans. The
    // public cleanup-token API remains a conservative invalidation boundary.
    fn issue_scoped_cleanup_token(&mut self) -> u64 {
        self.invalidate_host_publication();
        self.access_revision = fresh_access_revision();
        let token = self.next_cleanup_token;
        self.next_cleanup_token = self.next_cleanup_token.wrapping_add(1).max(1);
        token
    }

    // ------------------------------------------------------------- internals

    fn insert_span(&mut self, span: PageSpan) -> Result<u32, MemoryViewError> {
        self.invalidate_host_publication();
        let handle = self.next_span;
        if !is_live_opaque_id(handle) {
            return Err(MemoryViewError::ResourceExhausted);
        }
        self.next_span += 1;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let _ = self.host_resident_pages.take();
        self.spans.insert(handle, span);
        Ok(handle)
    }

    fn allocate_backend_extent(&mut self, page_count: u32) -> Result<u32, MemoryViewError> {
        self.invalidate_host_publication();
        loop {
            if let Some((start, extent_pages)) = self
                .free_extents
                .iter()
                .find(|(_, extent_pages)| **extent_pages >= page_count)
                .map(|(start, extent_pages)| (*start, *extent_pages))
            {
                self.free_extents.remove(&start);
                if extent_pages > page_count {
                    self.free_extents
                        .insert(start + page_count, extent_pages - page_count);
                }
                return Ok(start);
            }

            let backend_page = self.next_alloc_page;
            let end = backend_page
                .checked_add(page_count)
                .ok_or(MemoryViewError::ResourceExhausted)?;
            let limit = self
                .config
                .alloc_limit_page
                .min(self.config.backend_page_count);
            if limit != 0 && end <= limit {
                self.next_alloc_page = end;
                return Ok(backend_page);
            }

            let victim = self
                .slot_backings
                .iter()
                .filter(|(_, backing)| {
                    #[cfg(feature = "e07-lifetime-retain")]
                    if backing.lifetime_pinned {
                        return false;
                    }
                    backing.residency == BackingResidency::Retired
                })
                .min_by_key(|(owner, backing)| {
                    (backing.retire_ordinal.unwrap_or(u64::MAX), **owner)
                })
                .map(|(owner, _)| *owner)
                .ok_or(MemoryViewError::ResourceExhausted)?;
            self.evict_retired_backing(victim)?;
        }
    }

    fn release_backend_extent(&mut self, backend_page: u32, page_count: u32) {
        self.invalidate_host_publication();
        let mut start = backend_page;
        let mut count = page_count;

        if let Some((previous_start, previous_count)) = self
            .free_extents
            .range(..backend_page)
            .next_back()
            .map(|(start, count)| (*start, *count))
        {
            if previous_start + previous_count == backend_page {
                start = previous_start;
                count += previous_count;
                self.free_extents.remove(&previous_start);
            }
        }
        if let Some(next_count) = self.free_extents.remove(&(start + count)) {
            count += next_count;
        }
        if start + count == self.next_alloc_page {
            self.next_alloc_page = start;
            return;
        }
        self.free_extents.insert(start, count);
    }

    #[cfg(feature = "e07-lifetime-retain")]
    pub(crate) fn lifetime_is_pinned(&self, slot: u32) -> bool {
        self.slot_backings
            .get(&slot)
            .is_some_and(|b| b.lifetime_pinned)
    }

    #[cfg(feature = "e07-lifetime-retain")]
    fn lifetime_check_range(&self, first: u32, count: u32) -> Result<(), MemoryViewError> {
        for page in first
            ..first
                .checked_add(count)
                .ok_or(MemoryViewError::InvalidRange)?
        {
            if let Some(owner) = self.backend_private_owners.get(&page) {
                if self.lifetime_history.contains_key(&owner.backing_id)
                    || self
                        .owner_slot_for_backing(owner.backing_id)
                        .is_some_and(|slot| self.lifetime_is_pinned(slot))
                {
                    return Err(MemoryViewError::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    /// Move metadata only. GuestMemory and allocator retain every old page.
    /// Called in the unpublished MemoryTransaction candidate, before cold build.
    #[cfg(feature = "e07-lifetime-retain")]
    pub(crate) fn lifetime_archive(
        &mut self,
        slot: u32,
        new_view: Option<u32>,
    ) -> Result<(), MemoryViewError> {
        let backing = self
            .slot_backings
            .get(&slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if !backing.lifetime_pinned
            || backing.residency != BackingResidency::Retired
            || backing.active_view_id.is_some()
            || self.global.values().any(|b| b.private_owner == Some(slot))
            || self.views.iter().any(|(id, view)| {
                view.metadata.owner_slot == slot
                    && (Some(*id) != new_view
                        || !view.projection.is_empty()
                        || view.metadata.execution_epoch <= backing.execution_epoch)
            })
        {
            return Err(MemoryViewError::MappingConflict);
        }
        if let Some(id) = new_view {
            if !self.resolve_view(id).is_some_and(|v| v.owner_slot == slot) {
                return Err(MemoryViewError::InvalidView);
            }
        }
        let id = *self
            .slot_backing_ids
            .get(&slot)
            .ok_or(MemoryViewError::NotMapped)?;
        if self.lifetime_history.contains_key(&id) {
            return Err(MemoryViewError::MappingConflict);
        }
        self.invalidate_translation_cache();
        let backing = self.slot_backings.remove(&slot).expect("validated backing");
        self.lifetime_history.insert(id, (slot, backing));
        self.slot_backing_ids.remove(&slot);
        self.runtime_dirty_pages.retain(|(key, _), _| *key != id);
        self.runtime_dirty_bitmaps.retain(|(key, _), _| *key != id);
        self.logical_dirty_page_count.remove(&slot);
        Ok(())
    }

    /// Legacy unit fixtures have no DomainImageTable. Rebuild their zero baseline
    /// through the real allocator/publication APIs; production MEMORY tests below
    /// exercise artifact recipes and atomic candidate publication separately.
    #[cfg(all(test, feature = "e07-lifetime-retain"))]
    pub(crate) fn test_cold_reactivate_retained(
        &mut self,
        memory: &mut GuestMemory,
        slot: u32,
        view: u32,
        directory: Option<&MemberDirectoryBlueprint>,
    ) {
        let old = self.slot_backings[&slot].clone();
        let id = self.slot_backing_ids[&slot];
        let bytes: Vec<_> = old
            .canonical_page_order
            .iter()
            .map(|p| {
                (
                    *p,
                    memory
                        .read_bytes(*p * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(
            self.restore_retired_backing_for_load(slot, old.domain_load_key, view),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            self.evict_retired_backing(slot),
            Err(MemoryViewError::PermissionDenied)
        );
        self.lifetime_archive(slot, Some(view)).unwrap();
        let mut fresh_pages = BTreeMap::new();
        for (va, binding) in &old.slot_bindings {
            let address = *va * MEMORY_PAGE_SIZE;
            if old.private_page_members.contains_key(&binding.backend_page) {
                let span = *fresh_pages.entry(binding.backend_page).or_insert_with(|| {
                    let (span, _) = self.alloc_zero_span(1).unwrap();
                    let page = self.span_backend_page(span).unwrap().0;
                    memory
                        .write_bytes(page * MEMORY_PAGE_SIZE, &vec![0; MEMORY_PAGE_SIZE as usize])
                        .unwrap();
                    span
                });
                self.bind_global(address, 1, span, 0, binding.perm).unwrap();
            } else if self.global_binding(address).is_none() {
                self.bind_global(address, 1, binding.span, binding.span_page, binding.perm)
                    .unwrap();
            }
        }
        for (va, perm) in &old.slot_projection {
            self.set_view_perm(view, *va * MEMORY_PAGE_SIZE, 1, *perm)
                .unwrap();
        }
        self.backing_id_for_slot(slot).unwrap();
        if let Some(directory) = directory {
            self.publish_cold_backing_for_load_with_directory(
                slot,
                old.domain_image_handle,
                old.domain_load_key,
                view,
                directory,
            )
            .unwrap();
        } else {
            self.publish_cold_backing_for_load(
                slot,
                old.domain_image_handle,
                old.domain_load_key,
                view,
            )
            .unwrap();
        }
        assert_ne!(self.slot_backing_ids[&slot], id);
        assert!(self.slot_backings[&slot].execution_epoch > old.execution_epoch);
        assert_eq!(
            self.lifetime_history[&id].1.frozen_dirty_pages_by_member,
            old.frozen_dirty_pages_by_member
        );
        assert_eq!(self.logical_dirty_page_count(slot), 0);
        for (page, bytes) in bytes {
            assert_eq!(
                memory
                    .read_bytes(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                    .unwrap(),
                bytes
            );
            assert!(
                !self.slot_backings[&slot]
                    .canonical_page_order
                    .contains(&page)
            );
            assert!(self.write_permit(view, page).is_err());
        }
        for span in old.private_spans {
            assert_eq!(self.drop_span(span), Err(MemoryViewError::PermissionDenied));
        }
    }

    #[cfg(feature = "e07-lifetime-retain")]
    pub(crate) fn lifetime_history_leases(&self) -> Vec<(BackingId, TransactionLease)> {
        self.lifetime_history
            .iter()
            .filter_map(|(id, (_, b))| b.store_lease.map(|l| (*id, l)))
            .collect()
    }

    #[cfg(feature = "e07-lifetime-retain")]
    pub(crate) fn lifetime_settled(&mut self, id: BackingId) {
        self.lifetime_history
            .get_mut(&id)
            .expect("owned history")
            .1
            .store_lease = None;
    }

    #[cfg(all(
        feature = "e07-lifetime",
        feature = "workload-measurement",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub fn lifetime_diagnostics(&self, read_word: impl Fn(u32) -> Option<u32>) -> serde_json::Value {
        let describe = |id: BackingId, slot: u32, b: &SlotBacking| {
            serde_json::json!({"local_id": id.0, "slot": slot, "epoch": b.execution_epoch,
                "state": format!("{:?}", b.residency), "leased": b.store_lease.is_some(),
                "pages": b.canonical_page_order.iter().map(|p| serde_json::json!({
                    "page": p, "word": read_word(*p)
                })).collect::<Vec<_>>()})
        };
        let current: Vec<_> = self
            .slot_backings
            .iter()
            .map(|(s, b)| describe(self.slot_backing_ids[s], *s, b))
            .collect();
        #[cfg(feature = "e07-lifetime-retain")]
        let history: Vec<_> = self
            .lifetime_history
            .iter()
            .map(|(id, (s, b))| describe(*id, *s, b))
            .collect();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        let history: Vec<serde_json::Value> = Vec::new();
        serde_json::json!({"policy": if cfg!(feature = "e07-lifetime-retain") {"retain"} else {"reclaim"},
            "current": current, "history": history, "retired_resident_bytes": self.retired_resident_bytes})
    }

    /// First backend page of `[span_page_offset, span_page_offset + page_count)`.
    fn span_window(
        &self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<u32, MemoryViewError> {
        if page_count == 0 {
            return Err(MemoryViewError::InvalidRange);
        }
        let entry = self.spans.get(&span).ok_or(MemoryViewError::InvalidSpan)?;
        let end = span_page_offset
            .checked_add(page_count)
            .ok_or(MemoryViewError::InvalidRange)?;
        if end > entry.page_count {
            return Err(MemoryViewError::InvalidRange);
        }
        let first = entry
            .backend_page
            .checked_add(span_page_offset)
            .ok_or(MemoryViewError::InvalidRange)?;
        #[cfg(feature = "e07-lifetime-retain")]
        self.lifetime_check_range(first, page_count)?;
        Ok(first)
    }

    /// Walk every page of `[address, address + len)`, checking `inspect` and
    /// collecting `(backend address, chunk length)` pairs.
    fn walk(
        &self,
        virtual_address: u32,
        len: u32,
        mut inspect: impl FnMut(u32, &GlobalBinding) -> Result<(), MemoryViewError>,
    ) -> Result<Vec<(u32, u32)>, MemoryViewError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = virtual_address
            .checked_add(len)
            .ok_or(MemoryViewError::InvalidRange)?;
        let mut cursor = virtual_address;
        let mut translated = Vec::new();
        while cursor < end {
            let page = cursor / MEMORY_PAGE_SIZE;
            let offset = cursor % MEMORY_PAGE_SIZE;
            let chunk_len = (end - cursor).min(MEMORY_PAGE_SIZE - offset);
            let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
            inspect(page, binding)?;
            let backend = binding
                .backend_page
                .checked_mul(MEMORY_PAGE_SIZE)
                .and_then(|base| base.checked_add(offset))
                .ok_or(MemoryViewError::InvalidRange)?;
            translated.push((backend, chunk_len));
            cursor = cursor
                .checked_add(chunk_len)
                .ok_or(MemoryViewError::InvalidRange)?;
        }
        Ok(translated)
    }
}

fn single_page(virtual_address: u32, len: u32) -> Result<(u32, u32), MemoryViewError> {
    if len == 0 {
        return Err(MemoryViewError::InvalidRequest);
    }
    let end = virtual_address
        .checked_add(len)
        .ok_or(MemoryViewError::InvalidRange)?;
    let last = end.checked_sub(1).ok_or(MemoryViewError::InvalidRange)?;
    let page = virtual_address / MEMORY_PAGE_SIZE;
    if page != last / MEMORY_PAGE_SIZE {
        return Err(MemoryViewError::InvalidRange);
    }
    Ok((page, virtual_address % MEMORY_PAGE_SIZE))
}

fn backend_address(binding: &GlobalBinding, offset: u32) -> Result<u32, MemoryViewError> {
    binding
        .backend_page
        .checked_mul(MEMORY_PAGE_SIZE)
        .and_then(|base| base.checked_add(offset))
        .ok_or(MemoryViewError::InvalidRange)
}

/// Page-granular range check shared by every mapping operation.
fn validate_page_range(virtual_address: u32, page_count: u32) -> Result<u32, MemoryViewError> {
    if page_count == 0 || virtual_address % MEMORY_PAGE_SIZE != 0 {
        return Err(MemoryViewError::InvalidRange);
    }
    let len = page_count
        .checked_mul(MEMORY_PAGE_SIZE)
        .ok_or(MemoryViewError::InvalidRange)?;
    virtual_address
        .checked_add(len)
        .ok_or(MemoryViewError::InvalidRange)?;
    Ok(virtual_address / MEMORY_PAGE_SIZE)
}

/// Host bootstrap helper: adopt identity-mapped backend pages, bind them for the
/// kernel, and optionally project them into a view for USER mode.
///
/// The guest can only reach the same result through `HCALL_MEMORY_*`; this path
/// exists because the initial image is loaded natively before the guest runs.
pub fn bootstrap_identity_pages(
    table: &mut MemoryViewTable,
    virtual_address: u32,
    page_count: u32,
    kernel_perm: PagePermV1,
    user_view: Option<(u32, PagePermV1)>,
) -> Result<(), MemoryViewError> {
    let span = table.adopt_backend_span(virtual_address / MEMORY_PAGE_SIZE, page_count)?;
    table.bind_global(virtual_address, page_count, span, 0, kernel_perm)?;
    if let Some((view_id, user_perm)) = user_view {
        table.set_view_perm(view_id, virtual_address, page_count, user_perm)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn reclaim_revokes_unclaimed_initial_staging_without_reusing_handles() {
        let mut table = table();
        let old_view = table.create_slot_view(0).unwrap();
        table.initial_staging = Some((0, [7; 32]));
        table.reclaim_all();
        assert_eq!(table.initial_staging, None);
        assert!(table.resolve_view(old_view).is_none());
        assert!(table.backing_load_identity(0).is_none());
        let new_view = table.create_slot_view(0).unwrap();
        assert_ne!(
            new_view, old_view,
            "reclaim must not revive old capabilities"
        );
    }
    #[test]
    fn kernel_classification_snapshots_detach_before_candidate_mutation() {
        let mut original = table();
        bind_page(&mut original, 0x1000, PAGE_R | PAGE_W);
        bind_page(&mut original, 0x2000, PAGE_R | PAGE_W);
        original.mark_kernel_only(0x1000, 1).unwrap();
        let mut candidate = original.clone();
        assert!(Arc::ptr_eq(
            &original.backend_kernel_pages,
            &candidate.backend_kernel_pages
        ));
        candidate.mark_kernel_only(0x2000, 1).unwrap();
        assert!(!Arc::ptr_eq(
            &original.backend_kernel_pages,
            &candidate.backend_kernel_pages
        ));
        assert_eq!(original.global_binding(0x2000).unwrap().kernel_page, None);
        assert_eq!(
            candidate.global_binding(0x2000).unwrap().kernel_page,
            Some(KernelPageClass::Data)
        );
        assert_eq!(original.backend_kernel_pages.len(), 1);
        candidate.reclaim_all();
        assert_eq!(original.backend_kernel_pages.len(), 1);
    }
    use super::*;
    use crate::core::domain_load::{
        MemberDirectoryEntry, MemberIndex, MemberPageBlueprint, MemberPageClass, MemberState,
        PageResetBaseV1, PageResetRecipeV1,
    };

    const BACKEND_PAGES: u32 = 0x10;

    fn table() -> MemoryViewTable {
        let mut table = MemoryViewTable::new();
        table.configure(MemoryBackendConfig {
            backend_page_count: BACKEND_PAGES,
            alloc_base_page: 8,
            alloc_limit_page: BACKEND_PAGES,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });
        table
    }

    fn boot_view(table: &mut MemoryViewTable) -> u32 {
        table
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap()
    }

    fn kernel_profile_table() -> MemoryViewTable {
        let mut table = table();
        table
            .configure_with_profile(
                table.config(),
                AddressSpaceProfileV1 {
                    version: AddressSpaceProfileV1::VERSION,
                    user_arena_base: 0x4000,
                    slot_span: 0x4000,
                    object_arena_base: 0xC000,
                    kernel_base: 0xE000,
                },
            )
            .unwrap();
        table
    }

    fn bind_page(table: &mut MemoryViewTable, va: u32, page_perm: PagePermV1) -> u32 {
        let span = table.adopt_backend_span(va / MEMORY_PAGE_SIZE, 1).unwrap();
        table.bind_global(va, 1, span, 0, page_perm).unwrap();
        span
    }

    #[test]
    fn bootstrap_page_classification_respects_physical_holes_and_aliases() {
        for last_page in [3, 5] {
            let mut table = table();
            let first = table.adopt_backend_span(2, 1).unwrap();
            let last = table.adopt_backend_span(last_page, 1).unwrap();
            let other = table.adopt_backend_span(4, 1).unwrap();
            for (va, span) in [(0x1000, first), (0x2000, last), (0x3000, last), (0x4000, other)] {
                table.bind_global(va, 1, span, 0, PAGE_R).unwrap();
            }
            table.mark_kernel_only(0x1000, 2).unwrap();
            for va in [0x1000, 0x2000, 0x3000] {
                assert_eq!(table.global_binding(va).unwrap().kernel_page, Some(KernelPageClass::Data));
            }
            assert_eq!(table.global_binding(0x4000).unwrap().kernel_page, None);
            assert_eq!(table.bootstrap_backend_page(0x3000), Ok(last_page));
            assert_eq!(table.bootstrap_backend_page(0x3001), Err(MemoryViewError::InvalidRange));
            assert_eq!(table.bootstrap_backend_page(0x5000), Err(MemoryViewError::NotMapped));
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn object_observation_reads_published_permissions_and_revocation() {
        let mut table = kernel_profile_table();
        let first = table.create_slot_view(0).unwrap();
        let second = table.create_slot_view(1).unwrap();
        bind_page(&mut table, 0xC000, PAGE_R | PAGE_W);
        table.register_object_watch_pages(7, [12]).unwrap();
        let mut memory = GuestMemory::new_sparse(0x20000);
        memory
            .adopt_shared_page(12, std::sync::Arc::new([0; 4096]))
            .unwrap();
        table
            .set_view_perm(first, 0xC000, 1, PAGE_U | PAGE_R)
            .unwrap();
        table
            .set_view_perm(second, 0xC000, 1, PAGE_U | PAGE_R)
            .unwrap();
        let shared = table.diagnostic_object_pages(&memory);
        assert_eq!(shared.len(), 2);
        assert!(
            shared
                .iter()
                .all(|p| p.object_handle == 7 && p.backend_page == 12 && p.immutable_backing)
        );
        assert!(shared.iter().all(|p| p.perm == u32::from(PAGE_U | PAGE_R)));
        table.clear_view_perm(first, 0xC000, 1).unwrap();
        let revoked = table.diagnostic_object_pages(&memory);
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0].view, second);
        assert_eq!(shared.len(), 2); // Earlier detached evidence is immutable.
    }

    fn three_member_page_directory() -> MemberDirectoryBlueprint {
        let members = (0..3)
            .map(|member_index| MemberDirectoryEntry {
                member_index: MemberIndex(member_index),
                package_id: 1,
                unit_index: member_index,
                contract_artifact_id: u64::from(member_index) + 1,
                code_artifact_id: u64::from(member_index) + 1,
                artifact_digest: [member_index as u8 + 1; 32],
                member_base_offset: member_index * MEMORY_PAGE_SIZE,
                initial_sp_offset: (member_index + 1) * MEMORY_PAGE_SIZE,
                runtime_data_offset: 0,
                first_link: 0,
                link_count: 0,
                state: MemberState::declared(),
                pages: vec![MemberPageBlueprint {
                    member_page_offset: 0,
                    class: MemberPageClass::Data,
                    reset: Some(PageResetRecipeV1 {
                        base: PageResetBaseV1::ZeroPage,
                        relocations: Vec::new(),
                        runtime_patches: Vec::new(),
                    }),
                }],
            })
            .collect();
        MemberDirectoryBlueprint {
            members,
            link_span: 0,
            domain_span: 3 * MEMORY_PAGE_SIZE,
        }
    }

    #[test]
    fn invalid_member_directory_publication_is_atomic() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        bootstrap_identity_pages(&mut table, 0x4000, 3, PAGE_R | PAGE_W, None).unwrap();
        table.mark_slot_private(0x4000, 3, 0).unwrap();
        table
            .set_view_perm(view, 0x4000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let mut directory = three_member_page_directory();
        directory.members[2].pages[0].member_page_offset = MEMORY_PAGE_SIZE;

        assert!(
            table
                .publish_cold_backing_for_load_with_directory(
                    0,
                    7,
                    MemoryViewTable::legacy_backing_key(7),
                    view,
                    &directory,
                )
                .is_err()
        );
        assert!(table.backing_probe(0, &GuestMemory::new(1)).is_none());
    }

    /// A slot cannot claim as private a backend page already owned by a different
    /// backing. This replaces the legacy `GuestMemory.mark_dirty_page` cross-slot
    /// rejection: the ownership authority is the single `backend_private_owners`
    /// map, and a foreign claim fails closed.
    #[test]
    fn cross_slot_private_claim_rejected() {
        let mut table = table();
        let span = table.adopt_backend_span(7, 1).unwrap();
        table
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x8000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();

        table.mark_slot_private(0x4000, 1, 0).unwrap();
        assert!(table.private_owner(7).is_some(), "slot 0 owns page 7");

        assert_eq!(
            table.mark_slot_private(0x8000, 1, 1),
            Err(MemoryViewError::PermissionDenied),
            "slot 1 must not claim slot 0's private page"
        );
    }

    #[test]
    fn batch_private_marking_updates_noncontiguous_and_duplicate_aliases() {
        let mut table = table();
        let first = table.adopt_backend_span(7, 1).unwrap();
        let second = table.adopt_backend_span(6, 1).unwrap();
        for (va, span) in [
            (0x4000, first),
            (0x5000, second),
            (0x6000, first),
            (0x8000, first),
            (0x9000, second),
        ] {
            table.bind_global(va, 1, span, 0, PAGE_R | PAGE_W).unwrap();
        }
        bind_page(&mut table, 0xa000, PAGE_R | PAGE_W);

        table.mark_slot_private(0x4000, 3, 0).unwrap();
        for va in [0x4000, 0x5000, 0x6000, 0x8000, 0x9000] {
            assert_eq!(table.global_binding(va).unwrap().private_owner, Some(0));
        }
        assert_eq!(table.global_binding(0xa000).unwrap().private_owner, None);
        assert_eq!(table.private_owner(6), table.private_owner(7));
        assert!(table.private_owner(6).is_some());
    }

    #[test]
    fn batch_private_marking_rejects_executable_alias_before_publication() {
        let mut table = table();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);
        let shared = table.adopt_backend_span(5, 1).unwrap();
        table.bind_global(0x5000, 1, shared, 0, PAGE_R).unwrap();
        table
            .bind_global(0x9000, 1, shared, 0, PAGE_R | PAGE_X)
            .unwrap();

        assert_eq!(
            table.mark_slot_private(0x4000, 2, 0),
            Err(MemoryViewError::InvalidPermissions)
        );
        assert!(table.backend_private_owners.is_empty());
        assert!(
            table
                .global
                .values()
                .all(|binding| binding.private_owner.is_none())
        );
    }

    #[test]
    fn batch_private_marking_missing_last_page_does_not_publish_owners() {
        let mut table = table();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);
        bind_page(&mut table, 0x5000, PAGE_R | PAGE_W);
        assert_eq!(
            table.mark_slot_private(0x4000, 3, 0),
            Err(MemoryViewError::NotMapped)
        );
        assert!(table.backend_private_owners.is_empty());
        assert!(
            table
                .global
                .values()
                .all(|binding| binding.private_owner.is_none())
        );
    }

    #[test]
    fn full_profile_configuration_is_checked_before_publication() {
        let config = table().config();
        let profile = AddressSpaceProfileV1 {
            version: AddressSpaceProfileV1::VERSION,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            object_arena_base: 0xC000,
            kernel_base: 0xE000,
        };
        let mut table = MemoryViewTable::new();
        for invalid in [
            MemoryBackendConfig {
                max_slots: 1,
                ..config
            },
            MemoryBackendConfig {
                max_slots: 3,
                ..config
            },
            MemoryBackendConfig {
                user_arena_base: 0x8000,
                ..config
            },
            MemoryBackendConfig {
                slot_span: 0x8000,
                ..config
            },
            MemoryBackendConfig {
                alloc_limit_page: BACKEND_PAGES + 1,
                ..config
            },
        ] {
            let before = format!("{table:?}");
            assert_eq!(
                table.configure_with_profile(invalid, profile),
                Err(MemoryViewError::InvalidRange)
            );
            assert_eq!(format!("{table:?}"), before);
        }
        table.configure_with_profile(config, profile).unwrap();
        table.create_slot_view(1).unwrap();
        let before = format!("{table:?}");
        assert_eq!(
            table.configure_with_profile(config, profile),
            Err(MemoryViewError::InvalidRequest)
        );
        assert_eq!(format!("{table:?}"), before);
        table.configure(MemoryBackendConfig {
            max_slots: 3,
            ..config
        });
        assert_eq!(
            table.create_slot_view(2),
            Err(MemoryViewError::InvalidRange)
        );
    }

    #[test]
    fn activation_budget_is_distinct_from_geometry_and_rejections_preserve_identifiers() {
        use txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
        let profile = ADDRESS_SPACE_PROFILE_V1;
        assert_eq!(profile.slot_span, 0x0100_0000);
        assert_eq!(profile.max_slots(), 248);
        assert_eq!(ACTIVE_SLOTS, 31);
        let config = MemoryBackendConfig {
            backend_page_count: 1 << 20,
            alloc_base_page: 8,
            alloc_limit_page: 16,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: ACTIVE_SLOTS,
        };
        let mut table = MemoryViewTable::new();
        for max_slots in [0, 30, 32, profile.max_slots()] {
            assert_eq!(
                table.configure_with_profile(
                    MemoryBackendConfig {
                        max_slots,
                        ..config
                    },
                    profile
                ),
                Err(MemoryViewError::InvalidRange),
            );
            assert!(table.views.is_empty() && table.spans.is_empty() && table.global.is_empty());
        }
        table.configure_with_profile(config, profile).unwrap();
        let expected_view = table.next_view_id;
        let expected_epoch = table.next_execution_epoch;
        let expected_revision = table.access_revision;
        for owner_slot in [31, 247, 248] {
            assert_eq!(
                table.create_slot_view(owner_slot),
                Err(MemoryViewError::InvalidRange)
            );
            let slot_base = profile.user_arena_base + owner_slot * profile.slot_span;
            assert_eq!(
                table.create_view(MemoryViewMetadata::user_slot(
                    owner_slot,
                    slot_base,
                    slot_base,
                    slot_base + profile.slot_span,
                )),
                Err(MemoryViewError::InvalidRange),
            );
            assert_eq!(table.next_view_id, expected_view);
            assert_eq!(table.next_execution_epoch, expected_epoch);
            assert_eq!(table.access_revision, expected_revision);
            assert!(table.views.is_empty() && table.spans.is_empty() && table.global.is_empty());
        }
        let view = table.create_slot_view(30).unwrap();
        let metadata = table.resolve_view(view).unwrap();
        assert_eq!(view, expected_view);
        assert_eq!(metadata.execution_epoch, expected_epoch);
        assert_eq!(metadata.slot_base, profile.slot_base(30).unwrap());
        assert!(
            table.spans.is_empty() && table.global.is_empty(),
            "empty slots allocate no backing"
        );
        table.configure(MemoryBackendConfig {
            max_slots: profile.max_slots(),
            ..config
        });
        assert_eq!(
            table.create_slot_view(31),
            Err(MemoryViewError::InvalidRange)
        );
    }

    #[test]
    fn shared_code_backing_requires_owner_slot_virtual_addresses() {
        let mut table = table();
        let a = table.create_slot_view(0).unwrap();
        let b = table.create_slot_view(1).unwrap();
        let span = bind_page(&mut table, 0x4000, PAGE_R | PAGE_X);
        table
            .bind_global(0x8000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        table
            .set_view_perm(a, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        table
            .set_view_perm(b, 0x8000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        assert_eq!(
            table.global_binding(0x4000).unwrap().backend_page,
            table.global_binding(0x8000).unwrap().backend_page
        );
        for perm in [PAGE_U | PAGE_R, PAGE_U | PAGE_R | PAGE_X] {
            let before = format!("{table:?}");
            assert_eq!(
                table.set_view_perm(a, 0x8000, 1, perm),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(format!("{table:?}"), before);
        }
        // Corrupt only the private test table: the complete view scan and the
        // ordinary translator must independently reject a stale projection.
        table
            .views
            .get_mut(&a)
            .unwrap()
            .projection
            .insert(8, PAGE_U | PAGE_R | PAGE_X);
        assert_eq!(
            table.validate_user_view_authority(a),
            Err(MemoryViewError::PermissionDenied)
        );
        for access in [AccessKind::Read, AccessKind::Execute] {
            assert_eq!(
                table.translate_user(a, 0x8000, 4, access),
                Err(MemoryViewError::PermissionDenied)
            );
        }
    }

    #[test]
    fn profile_allows_shared_objects_but_not_slot_tail_or_unclassified_kernel_pages() {
        let mut table = table();
        let profile = AddressSpaceProfileV1 {
            version: AddressSpaceProfileV1::VERSION,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            object_arena_base: 0xD000, // 0xC000..0xD000 is an incomplete slot tail.
            kernel_base: 0xF000,
        };
        table
            .configure_with_profile(table.config(), profile)
            .unwrap();
        let a = table.create_slot_view(0).unwrap();
        let b = table.create_slot_view(1).unwrap();
        for address in [0x2000, 0x7000, 0x8000, 0xC000, 0xD000, 0xF000] {
            bind_page(&mut table, address, PAGE_R);
        }
        for view in [a, b] {
            table
                .set_view_perm(view, 0xD000, 1, PAGE_U | PAGE_R)
                .unwrap();
            for address in [0x2000, 0xC000, 0xF000] {
                assert_eq!(
                    table.set_view_perm(view, address, 1, PAGE_U | PAGE_R),
                    Err(MemoryViewError::PermissionDenied)
                );
            }
        }
        let before = format!("{table:?}");
        assert_eq!(
            table.set_view_perm(a, 0x7000, 2, PAGE_U | PAGE_R),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            format!("{table:?}"),
            before,
            "no partial projection at the slot edge"
        );
    }

    /// A kernel-private page is unprojectable, not merely unprojected.
    ///
    /// Permissions alone cannot express this: the page below is bound `R|W`, so a
    /// request for `U|R|W` satisfies the binding. Without the marker one
    /// `SET_VIEW_PERM` would hand kernel memory to USER, which is what T1
    /// §2.1 and §6.2 forbid in *every* view.
    #[test]
    fn a_kernel_only_page_can_never_be_projected() {
        let mut table = table();
        let slot_base = 0x4000;
        let view = table
            .create_view(MemoryViewMetadata::user_slot(
                0,
                slot_base,
                slot_base,
                slot_base + 0x1000,
            ))
            .unwrap();

        // Same permissions, one marked and one not: only the marker separates them.
        bind_page(&mut table, 0x1000, PAGE_R | PAGE_W);
        bind_page(&mut table, 0x2000, PAGE_R | PAGE_W);
        table.mark_kernel_only(0x1000, 1).unwrap();

        assert_eq!(
            table.set_view_perm(view, 0x1000, 1, PAGE_U | PAGE_R | PAGE_W),
            Err(MemoryViewError::PermissionDenied),
            "a kernel-private page must not be projectable"
        );
        assert!(
            table
                .set_view_perm(view, 0x2000, 1, PAGE_U | PAGE_R | PAGE_W)
                .is_ok(),
            "an unmarked page with the same binding stays projectable"
        );
        // Read-only is no loophole either: the marker is about visibility, not writes.
        assert_eq!(
            table.set_view_perm(view, 0x1000, 1, PAGE_U | PAGE_R),
            Err(MemoryViewError::PermissionDenied)
        );
        // And the page must be bound before it can be marked at all.
        assert_eq!(
            table.mark_kernel_only(0x3000, 1),
            Err(MemoryViewError::NotMapped)
        );
    }

    #[test]
    fn writable_backing_keeps_its_slot_owner_across_rebind() {
        let mut table = table();
        let slot_a = table.create_slot_view(0).unwrap();
        let slot_b = table.create_slot_view(1).unwrap();
        let span = bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);

        table
            .set_view_perm(slot_a, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        assert_eq!(table.global_binding(0x4000).unwrap().private_owner, Some(0));

        table.clear_view_perm(slot_a, 0x4000, 1).unwrap();
        table.unbind_global(0x4000, 1).unwrap();
        assert_eq!(
            table.bind_global(0x8000, 1, span, 0, PAGE_R | PAGE_X),
            Err(MemoryViewError::PermissionDenied),
            "slot-private backing can never be rebound executable"
        );
        table
            .bind_global(0x8000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        assert_eq!(
            table.global_binding(0x8000).unwrap().private_owner,
            Some(0),
            "VA rebinding must not erase the physical page owner"
        );
        assert_eq!(
            table.set_view_perm(slot_b, 0x8000, 1, PAGE_U | PAGE_R),
            Err(MemoryViewError::PermissionDenied),
            "another slot cannot obtain even a read-only alias of private backing"
        );
        assert_eq!(
            table.mark_kernel_only(0x8000, 1),
            Err(MemoryViewError::MappingConflict),
            "slot-private backing cannot be reclassified as trusted kernel memory"
        );
    }

    #[test]
    fn object_arena_write_authority_can_move_between_user_views() {
        let mut table = kernel_profile_table();
        let slot_a = table.create_slot_view(0).unwrap();
        let slot_b = table.create_slot_view(1).unwrap();
        bind_page(&mut table, 0xC000, PAGE_R | PAGE_W);

        table
            .set_view_perm(slot_a, 0xC000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        assert_eq!(table.global_binding(0xC000).unwrap().private_owner, None);
        table.clear_view_perm(slot_a, 0xC000, 1).unwrap();
        table
            .set_view_perm(slot_b, 0xC000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.validate_user_view_authority(slot_b).unwrap();
        table
            .translate_user(slot_b, 0xC000, 4, AccessKind::Write)
            .unwrap();
    }

    #[test]
    fn user_view_authority_scan_rejects_foreign_and_kernel_pages() {
        let mut table = table();
        let slot_a = table.create_slot_view(0).unwrap();
        let slot_b = table.create_slot_view(1).unwrap();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);
        bind_page(&mut table, 0x1000, PAGE_R);
        table
            .set_view_perm(slot_a, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.mark_kernel_only(0x1000, 1).unwrap();

        // Public projection APIs reject both cases. Inject them directly here
        // to prove Context/runtime validation also fails closed if a stale or
        // corrupted table somehow reaches the privilege boundary.
        table
            .views
            .get_mut(&slot_b)
            .unwrap()
            .projection
            .insert(0x4000 / MEMORY_PAGE_SIZE, PAGE_U | PAGE_R);
        assert_eq!(
            table.validate_user_view_authority(slot_b),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            table.translate_user(slot_b, 0x4000, 4, AccessKind::Read),
            Err(MemoryViewError::PermissionDenied)
        );

        let projection = &mut table.views.get_mut(&slot_b).unwrap().projection;
        projection.remove(&(0x4000 / MEMORY_PAGE_SIZE));
        projection.insert(0x1000 / MEMORY_PAGE_SIZE, PAGE_U | PAGE_R);
        assert_eq!(
            table.validate_user_view_authority(slot_b),
            Err(MemoryViewError::PermissionDenied)
        );
    }

    #[cfg(not(any(
        feature = "host-mmu",
        feature = "e06-transport",
        feature = "e07-transport"
    )))]
    #[test]
    fn uncached_software_context_always_rechecks_authority() {
        assert_eq!(std::mem::size_of::<object_plan::ObjectPlans>(), 0);
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.check_published_user_view(view).unwrap();
        table.remember_context_boundary(view, 0x4000, 0x5000);
        assert!(!table.published_context_matches(view, 0x4000, 0x5000));

        // Even a stale projection injected without a mutation notification
        // must be rejected on the next boundary's full authority scan.
        bind_page(&mut table, 0x1000, PAGE_R);
        table.mark_kernel_only(0x1000, 1).unwrap();
        table
            .views
            .get_mut(&view)
            .unwrap()
            .projection
            .insert(0x1000 / MEMORY_PAGE_SIZE, PAGE_U | PAGE_R);
        assert_eq!(
            table.check_published_user_view(view),
            Err(MemoryViewError::PermissionDenied)
        );
        table.views.get_mut(&view).unwrap().projection.clear();
        table.destroy_view(view).unwrap();
        assert_eq!(
            table.check_published_user_view(view),
            Err(MemoryViewError::InvalidView)
        );
    }

    #[test]
    fn stack_window_must_be_aligned_and_stay_inside_the_owner_slot() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        assert_eq!(
            table.set_view_stack_window(view, 0x5008, 0x6000),
            Err(MemoryViewError::InvalidRange)
        );
        assert_eq!(
            table.set_view_stack_window(view, 0x7000, 0x9000),
            Err(MemoryViewError::InvalidRange)
        );
        table.set_view_stack_window(view, 0x7000, 0x8000).unwrap();
    }

    #[test]
    fn ids_start_at_one_and_zero_never_resolves() {
        let mut table = table();
        assert_eq!(table.resolve_view(0), None);
        assert_eq!(boot_view(&mut table), 1);
        assert_eq!(table.span(0), None);
    }

    #[test]
    fn destroyed_view_ids_are_not_reused() {
        let mut table = table();
        let first = boot_view(&mut table);
        table.destroy_view(first).unwrap();
        assert_eq!(table.resolve_view(first), None);
        assert_eq!(table.destroy_view(first), Err(MemoryViewError::InvalidView));
        let second = boot_view(&mut table);
        assert!(second > first);
    }

    #[test]
    fn destroy_requires_an_empty_projection() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bind_page(&mut table, 0x4000, PAGE_R);
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert_eq!(table.destroy_view(view), Err(MemoryViewError::ViewNotEmpty));
        table.clear_view_perm(view, 0x4000, 1).unwrap();
        table.destroy_view(view).unwrap();
    }

    /// A user projection may never exceed the kernel binding it rests on.
    #[test]
    fn projection_cannot_exceed_the_global_binding() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bind_page(&mut table, 0x4000, PAGE_R);
        assert_eq!(
            table.set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W),
            Err(MemoryViewError::PermissionDenied)
        );
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
    }

    #[test]
    fn projection_requires_user_bit_and_forbids_write_execute() {
        let mut table = table();
        let view = boot_view(&mut table);
        bind_page(&mut table, 0x1000, PAGE_R | PAGE_W);
        assert_eq!(
            table.set_view_perm(view, 0x1000, 1, PAGE_R),
            Err(MemoryViewError::InvalidPermissions),
            "a user projection must carry PAGE_U"
        );
        assert_eq!(
            table.set_view_perm(view, 0x1000, 1, PAGE_U | PAGE_W | PAGE_X),
            Err(MemoryViewError::InvalidPermissions),
            "W^X"
        );
    }

    #[test]
    fn binding_rejects_the_user_bit_and_double_binding() {
        let mut table = table();
        let span = table.adopt_backend_span(1, 1).unwrap();
        assert_eq!(
            table.bind_global(0x1000, 1, span, 0, PAGE_U | PAGE_R),
            Err(MemoryViewError::InvalidPermissions)
        );
        table.bind_global(0x1000, 1, span, 0, PAGE_R).unwrap();
        assert_eq!(
            table.bind_global(0x1000, 1, span, 0, PAGE_R),
            Err(MemoryViewError::MappingConflict)
        );
    }

    #[test]
    fn physical_aliases_cannot_form_a_write_execute_pair() {
        let mut aliases = table();
        let span = aliases.adopt_backend_span(1, 1).unwrap();
        aliases
            .bind_global(0x1000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        assert_eq!(
            aliases.bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::PermissionDenied),
            "an RW alias must not coexist with an RX alias"
        );
        aliases.bind_global(0x2000, 1, span, 0, PAGE_R).unwrap();

        let mut reverse = table();
        let span = reverse.adopt_backend_span(1, 1).unwrap();
        reverse
            .bind_global(0x1000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        assert_eq!(
            reverse.bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_X),
            Err(MemoryViewError::PermissionDenied),
            "the check must not depend on alias publication order"
        );
    }

    #[test]
    fn batch_binding_checks_exact_backend_window_and_publishes_atomically() {
        for (requested, existing) in [
            (PAGE_R | PAGE_W, PAGE_R | PAGE_X),
            (PAGE_R | PAGE_X, PAGE_R | PAGE_W),
        ] {
            let mut table = table();
            let span = table.adopt_backend_span(2, 4).unwrap();
            table.bind_global(0x1000, 1, span, 0, existing).unwrap();
            table.bind_global(0x2000, 1, span, 3, existing).unwrap();
            table.bind_global(0x9000, 1, span, 2, existing).unwrap();
            let before = format!("{table:?}");
            assert_eq!(
                table.bind_global(0x4000, 2, span, 1, requested),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(format!("{table:?}"), before);
            table.unbind_global(0x9000, 1).unwrap();
            table.bind_global(0x4000, 2, span, 1, requested).unwrap();
            assert_eq!(table.global_binding(0x4000).unwrap().backend_page, 3);
            assert_eq!(table.global_binding(0x5000).unwrap().backend_page, 4);
            table.bind_global(0xa000, 2, span, 1, PAGE_R).unwrap();
        }
    }

    #[test]
    fn batch_binding_preserves_page_order_error_precedence() {
        let mut table = table();
        let span = table.adopt_backend_span(2, 3).unwrap();
        table
            .bind_global(0x1000, 1, span, 2, PAGE_R | PAGE_X)
            .unwrap();
        table
            .bind_global(0x9000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        bind_page(&mut table, 0x5000, PAGE_R);
        let before = format!("{table:?}");
        assert_eq!(
            table.bind_global(0x4000, 3, span, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(format!("{table:?}"), before);
        bind_page(&mut table, 0x4000, PAGE_R);
        assert_eq!(
            table.bind_global(0x4000, 3, span, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::MappingConflict)
        );
    }

    #[test]
    fn kernel_code_backing_survives_rebind_and_never_becomes_writable() {
        let mut table = table();
        let span = table.adopt_backend_span(1, 1).unwrap();
        table
            .bind_global(0x1000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        table.mark_kernel_code(0x1000, 1).unwrap();
        table.unbind_global(0x1000, 1).unwrap();

        assert_eq!(
            table.bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::InvalidPermissions)
        );
        table
            .bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        assert_eq!(
            table.global_binding(0x2000).unwrap().kernel_page,
            Some(KernelPageClass::Code)
        );

        table.unbind_global(0x2000, 1).unwrap();
        table.drop_span(span).unwrap();
        let replacement_handle = table.adopt_backend_span(1, 1).unwrap();
        assert_eq!(
            table.bind_global(0x3000, 1, replacement_handle, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::InvalidPermissions),
            "dropping an adopted handle must not declassify external backing"
        );
        table
            .bind_global(0x3000, 1, replacement_handle, 0, PAGE_R | PAGE_X)
            .unwrap();
        assert_eq!(
            table.global_binding(0x3000).unwrap().kernel_page,
            Some(KernelPageClass::Code)
        );
    }

    #[test]
    fn kernel_code_classification_obeys_frozen_profile_and_is_atomic() {
        let mut table = kernel_profile_table();
        for address in [0x2000, 0x4000, 0x8000, 0xC000, 0xD000, 0xE000] {
            bind_page(&mut table, address, PAGE_R | PAGE_X);
        }
        bind_page(&mut table, 0xF000, PAGE_R | PAGE_W);
        for address in [0x2000, 0x4000, 0x8000, 0xC000, 0xD000] {
            let before = format!("{table:?}");
            assert_eq!(
                table.mark_kernel_code(address, 1),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(
                table.translate_kernel_code(address, 4),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(format!("{table:?}"), before);
        }
        for (address, pages, error) in [
            (0xD000, 2, MemoryViewError::PermissionDenied), // straddles kernel_base
            (0xE000, 2, MemoryViewError::InvalidPermissions), // valid first page, RW second
            (0xE000, 0, MemoryViewError::InvalidRange),
            (0xE001, 1, MemoryViewError::InvalidRange),
            (0xFFFF_F000, 2, MemoryViewError::InvalidRange),
        ] {
            let before = format!("{table:?}");
            assert_eq!(table.mark_kernel_code(address, pages), Err(error));
            assert_eq!(
                format!("{table:?}"),
                before,
                "classification must be all-or-nothing"
            );
        }
        table.mark_kernel_code(0xE000, 1).unwrap();
        assert!(table.translate_kernel_code(0xE000, 4).is_ok());
        assert!(table.translate_kernel_code(0xEFFF, 1).is_ok());
        assert_eq!(
            table.translate_kernel_code(0xEFFC, 8),
            Err(MemoryViewError::PermissionDenied)
        );
        // Reconfiguring allocator geometry cannot remove the frozen VA boundary.
        table.configure(table.config());
        assert_eq!(
            table.mark_kernel_code(0xD000, 1),
            Err(MemoryViewError::PermissionDenied)
        );
    }

    #[test]
    fn kernel_code_classification_validates_existing_aliases_before_publication() {
        let mut table = kernel_profile_table();
        let first = bind_page(&mut table, 0xE000, PAGE_R | PAGE_X);
        let second = bind_page(&mut table, 0xF000, PAGE_R | PAGE_X);
        table
            .bind_global(0xC000, 1, second, 0, PAGE_R | PAGE_X)
            .unwrap();
        let before = format!("{table:?}");
        assert_eq!(
            table.mark_kernel_code(0xE000, 2),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            format!("{table:?}"),
            before,
            "the second page's object alias must not partially classify the first"
        );
        table.unbind_global(0xC000, 1).unwrap();

        // All aliases must obey the same immutable RX contract as future rebinds.
        table.bind_global(0x10000, 1, first, 0, PAGE_R).unwrap();
        let before = format!("{table:?}");
        assert_eq!(
            table.mark_kernel_code(0xE000, 2),
            Err(MemoryViewError::InvalidPermissions)
        );
        assert_eq!(format!("{table:?}"), before);
        table.unbind_global(0x10000, 1).unwrap();
        table
            .bind_global(0x10000, 1, first, 0, PAGE_R | PAGE_X)
            .unwrap();
        table.mark_kernel_code(0xE000, 2).unwrap();
        for address in [0xE000, 0xF000, 0x10000] {
            assert_eq!(
                table.global_binding(address).unwrap().kernel_page,
                Some(KernelPageClass::Code)
            );
            assert!(table.translate_kernel_code(address, 4).is_ok());
        }

        // VA order need not imply sorted or unique backend pages. Classifying
        // a range with repeated backing must also update aliases outside it.
        let third = table.adopt_backend_span(13, 1).unwrap();
        table
            .bind_global(0x11000, 1, third, 0, PAGE_R | PAGE_X)
            .unwrap();
        table
            .bind_global(0x12000, 1, first, 0, PAGE_R | PAGE_X)
            .unwrap();
        table
            .bind_global(0x13000, 1, third, 0, PAGE_R | PAGE_X)
            .unwrap();
        table.mark_kernel_code(0x11000, 3).unwrap();
        for address in [0xE000, 0x10000, 0x11000, 0x12000, 0x13000] {
            assert_eq!(
                table.global_binding(address).unwrap().kernel_page,
                Some(KernelPageClass::Code)
            );
            assert!(table.translate_kernel_code(address, 4).is_ok());
        }
    }

    #[test]
    fn kernel_code_cannot_be_rebound_or_fetched_through_an_outside_alias() {
        let mut table = kernel_profile_table();
        let span = bind_page(&mut table, 0xE000, PAGE_R | PAGE_X);
        table.mark_kernel_code(0xE000, 1).unwrap();
        let classified = table.global_binding(0xE000).unwrap();
        table.unbind_global(0xE000, 1).unwrap();
        for address in [0x4000, 0xC000, 0xD000] {
            let before = format!("{table:?}");
            assert_eq!(
                table.bind_global(address, 1, span, 0, PAGE_R | PAGE_X),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(
                format!("{table:?}"),
                before,
                "rejected rebind must not change metadata or cleanup tokens"
            );
        }
        table
            .bind_global(0xF000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        assert!(table.translate_kernel_code(0xF000, 4).is_ok());

        // Inject stale metadata privately; production APIs above cannot create it.
        // The fetch translator must still check the VA, not only the physical tag.
        table.global.insert(0xC000 / MEMORY_PAGE_SIZE, classified);
        assert!(table.translate_kernel(0xC000, 4, AccessKind::Read).is_ok());
        assert_eq!(
            table.translate_kernel_code(0xC000, 4),
            Err(MemoryViewError::PermissionDenied)
        );
        assert!(table.translate_kernel_code(0xF000, 4).is_ok());
    }

    #[test]
    fn kernel_code_classification_rejects_a_projected_alias_in_synthetic_layouts() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        let span = bind_page(&mut table, 0x1000, PAGE_R | PAGE_X);
        table
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let before = format!("{table:?}");
        assert_eq!(
            table.mark_kernel_code(0x1000, 1),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(format!("{table:?}"), before);
        assert!(
            table
                .translate_user(view, 0x4000, 4, AccessKind::Execute)
                .is_ok()
        );
    }

    #[test]
    fn retained_canonical_pages_are_immutable() {
        let mut table = table();
        let span = table.adopt_backend_span(1, 1).unwrap();
        table.retain_span(span).unwrap();

        table
            .bind_global(0x1000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        assert_eq!(
            table.bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_W),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            table.zero_span(span, 0, 1),
            Err(MemoryViewError::PermissionDenied),
            "a memory operation cannot mutate an artifact/template span"
        );
    }

    #[test]
    fn unbind_requires_every_projection_to_be_cleared_first() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bind_page(&mut table, 0x4000, PAGE_R);
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert_eq!(
            table.unbind_global(0x4000, 1),
            Err(MemoryViewError::SpanInUse)
        );
        table.clear_view_perm(view, 0x4000, 1).unwrap();
        table.unbind_global(0x4000, 1).unwrap();
        assert!(table.global_binding(0x4000).is_none());
    }

    #[test]
    fn sparse_whole_range_clear_is_idempotent_and_set_converges_exactly() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        for address in [0x4000, 0x5000, 0x6000, 0x7000] {
            bind_page(&mut table, address, PAGE_R);
        }
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        table
            .set_view_perm(view, 0x6000, 1, PAGE_U | PAGE_R)
            .unwrap();

        assert_ne!(
            table.clear_view_perm(view, 0x4000, 4).unwrap(),
            0,
            "removing present pages produces one cleanup capability"
        );
        for address in [0x4000, 0x5000, 0x6000, 0x7000] {
            assert_eq!(table.view_perm(view, address), None);
        }
        let cleared = format!("{table:?}");
        assert_eq!(table.clear_view_perm(view, 0x4000, 4), Ok(0));
        assert_eq!(
            format!("{table:?}"),
            cleared,
            "repeating CLEAR must not mutate mappings, ids, or cleanup bookkeeping"
        );

        // Stable callers can rebuild the exact authoritative set after clearing;
        // holes and permissions not named by SET remain absent.
        table
            .set_view_perm(view, 0x7000, 1, PAGE_U | PAGE_R)
            .unwrap();
        table
            .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert_eq!(table.view_perm(view, 0x4000), None);
        assert_eq!(table.view_perm(view, 0x5000), Some(PAGE_U | PAGE_R));
        assert_eq!(table.view_perm(view, 0x6000), None);
        assert_eq!(table.view_perm(view, 0x7000), Some(PAGE_U | PAGE_R));
    }

    #[test]
    fn dropping_a_bound_span_is_refused_and_handles_are_not_reused() {
        let mut table = table();
        let span = bind_page(&mut table, 0x1000, PAGE_R);
        assert_eq!(table.drop_span(span), Err(MemoryViewError::SpanInUse));
        table.unbind_global(0x1000, 1).unwrap();
        table.drop_span(span).unwrap();
        assert_eq!(table.drop_span(span), Err(MemoryViewError::InvalidSpan));
        let next = table.adopt_backend_span(1, 1).unwrap();
        assert!(next > span);
    }

    fn private_evidence_fixture() -> (MemoryViewTable, GuestMemory, u32, u32, u32) {
        let mut table = table();
        let memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let user = table.create_slot_view(0).unwrap();
        let kernel = table
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        let (span, _) = table.alloc_zero_span(1).unwrap();
        table
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(user, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, user).unwrap();
        let page = table.span_backend_page(span).unwrap().0;
        (table, memory, user, kernel, page)
    }

    #[test]
    fn runtime_write_evidence_uses_prebound_slot_bitmap_not_legacy_tree() {
        let (mut table, mut memory, user, _, page) = private_evidence_fixture();
        let backing_id = table.backing_id_for_slot(0).unwrap();
        table.require_runtime_write_evidence();

        assert!(
            table
                .runtime_dirty_bitmaps
                .contains_key(&(backing_id, MemberIndex(0)))
        );
        let bitmap = table
            .runtime_dirty_bitmaps
            .get(&(backing_id, MemberIndex(0)))
            .unwrap();
        assert!(bitmap.tracks(page));
        assert!(
            !bitmap.contains(page),
            "a prepared page is not dirty until its authorized write completes"
        );
        let permit = table.write_permit(user, page).unwrap();
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();

        assert!(table.runtime_dirty_pages.is_empty());
        assert_eq!(
            table.dirty_page_snapshot_for_member(backing_id, MemberIndex(0)),
            Some(vec![page])
        );
        assert_eq!(table.dirty_backend_pages(0, &memory), vec![page]);

        table.retire_view_backing(user, &mut memory).unwrap();
        assert!(table.runtime_dirty_pages.is_empty());
        assert_eq!(
            table
                .backing_probe(0, &memory)
                .unwrap()
                .frozen_dirty_backend_pages,
            vec![page]
        );
        assert!(
            table
                .runtime_dirty_bitmaps
                .get(&(backing_id, MemberIndex(0)))
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn assert_host_user_target_matches_original(table: &MemoryViewTable, view: u32, page: u32) {
        use super::super::host_mmu::publication::WriteTarget;
        use HostWriteTargetPreparationError::{Permit, Target};
        let before = format!("{table:?}");
        let reference = table
            .write_permit(view, page)
            .map_err(Permit)
            .and_then(|_| table.bind_host_write_target(page).map_err(Target));
        #[cfg(feature = "mmu-flow-profile")]
        mmu_flow_profile::reset();
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = mmu_flow_profile::WritePublicationProfile::default();
        #[cfg(feature = "mmu-flow-profile")]
        let mut binding = profile.binding(Some(view), page);
        let actual = table.prepare_user_host_write_target(view, page);
        #[cfg(feature = "mmu-flow-profile")]
        {
            use mmu_flow_profile::Counter;
            if let Ok(target) = &actual {
                binding.succeeded(matches!(target, WriteTarget::Tracked { .. }));
            }
            drop(binding);
            let snapshot = mmu_flow_profile::snapshot();
            assert!(!snapshot.overflowed);
            assert!(snapshot.events.is_empty());
            assert_eq!(snapshot.counter(Counter::HostWritePrepareBindings), 1);
            assert_eq!(
                snapshot.counter(Counter::HostWritePrepareFailures),
                u64::from(actual.is_err())
            );
            assert_eq!(
                snapshot.counter(Counter::HostWritePrepareTrackedResults)
                    + snapshot.counter(Counter::HostWritePrepareUntrackedResults)
                    + snapshot.counter(Counter::HostWritePrepareFailures),
                1
            );
            assert_eq!(
                snapshot.counter(Counter::HostWritePrepareUserPrivateBindings)
                    + snapshot.counter(Counter::HostWritePrepareUserObjectBindings)
                    + snapshot.counter(Counter::HostWritePrepareUserUntrackedBindings),
                1
            );
            assert_eq!(
                snapshot.counter(Counter::HostWritePrepareEvidenceArcClones),
                snapshot.counter(Counter::HostWritePrepareTrackedResults)
            );
        }
        match (reference, actual) {
            (
                Ok(WriteTarget::Tracked { word: a, mask: x }),
                Ok(WriteTarget::Tracked { word: b, mask: y }),
            ) => {
                assert!(std::sync::Arc::ptr_eq(&a, &b));
                assert_eq!(x, y);
            }
            (Ok(WriteTarget::Untracked), Ok(WriteTarget::Untracked)) => {}
            (Err(a), Err(b)) => assert_eq!(a, b),
            pair => panic!("target/reference mismatch: {pair:?}"),
        }
        assert_eq!(
            format!("{table:?}"),
            before,
            "preparation must not dirty or mutate tables"
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_user_write_target_matches_original_private_failure_matrix() {
        for runtime in [false, true] {
            for corruption in 0..18 {
                let (mut table, _, user, _, page) = private_evidence_fixture();
                if runtime {
                    table.require_runtime_write_evidence();
                }
                let owner = *table.backend_private_owners.get(&page).unwrap();
                let key = (owner.backing_id, owner.member_index);
                match corruption {
                    0 => {}
                    1 => {
                        table.slot_backing_ids.remove(&0);
                    }
                    2 => {
                        table.backend_object_handles.insert(page, 41);
                    }
                    3 => {
                        table.slot_backings.remove(&0);
                    }
                    4 => {
                        table.slot_backings.get_mut(&0).unwrap().residency =
                            BackingResidency::Retired;
                    }
                    5 => {
                        table.slot_backings.get_mut(&0).unwrap().residency =
                            BackingResidency::Evicted;
                    }
                    6 => {
                        table
                            .backend_private_owners
                            .get_mut(&page)
                            .unwrap()
                            .member_index = MemberIndex(9);
                    }
                    7 => {
                        table
                            .slot_backings
                            .get_mut(&0)
                            .unwrap()
                            .private_page_members
                            .clear();
                    }
                    8 => {
                        table.runtime_dirty_bitmaps.remove(&key);
                    }
                    9 => {
                        table
                            .runtime_dirty_bitmaps
                            .insert(key, PreboundDirtyBitmap::new(vec![]));
                    }
                    10 => {
                        table
                            .runtime_dirty_bitmaps
                            .insert(key, PreboundDirtyBitmap::new(vec![page + 1]));
                    }
                    11 => {
                        table.views.remove(&user);
                    }
                    12 => {
                        table.views.remove(&user);
                        table.runtime_dirty_bitmaps.remove(&key);
                    }
                    13 => {
                        table.views.remove(&user);
                        table.slot_backings.remove(&0);
                    }
                    14 => {
                        table.views.remove(&user);
                        table.slot_backing_ids.remove(&0);
                    }
                    15 => {
                        table.slot_backings.get_mut(&0).unwrap().execution_epoch += 1;
                    }
                    16 => {
                        table.backend_private_owners.remove(&page);
                    }
                    17 => {
                        table
                            .backend_private_owners
                            .get_mut(&page)
                            .unwrap()
                            .member_index = MemberIndex(9);
                        table
                            .slot_backings
                            .get_mut(&0)
                            .unwrap()
                            .private_page_members
                            .insert(page, 9);
                    }
                    _ => unreachable!(),
                }
                assert_host_user_target_matches_original(&table, user, page);
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_user_write_target_preserves_object_and_untracked_chain() {
        for runtime in [false, true] {
            for corruption in 0..5 {
                let (mut table, _, user, _, _) = private_evidence_fixture();
                table.register_object_watch_pages(41, [7]).unwrap();
                if runtime {
                    table.require_runtime_write_evidence();
                }
                match corruption {
                    0 => {}
                    1 => {
                        table.object_write_watch.remove(&41);
                    }
                    2 => {
                        table.object_write_bitmaps.remove(&41);
                    }
                    3 => {
                        table.backend_object_handles.insert(7, 42);
                    }
                    4 => {
                        table.views.remove(&user);
                    }
                    _ => unreachable!(),
                }
                assert_host_user_target_matches_original(&table, user, 7);
                assert_host_user_target_matches_original(&table, 0, 6);
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_user_write_target_rebinds_candidate_words_and_preserves_reset() {
        use super::super::host_mmu::publication::WriteTarget;
        let (mut table, mut memory, user, _, page) = private_evidence_fixture();
        table.require_runtime_write_evidence();
        let original = table.prepare_user_host_write_target(user, page).unwrap();
        let mut next = table.clone();
        let candidate = next.prepare_user_host_write_target(user, page).unwrap();
        let (WriteTarget::Tracked { word: a, mask: x }, WriteTarget::Tracked { word: b, mask: y }) =
            (original, candidate)
        else {
            panic!("tracked fixture")
        };
        assert!(!std::sync::Arc::ptr_eq(&a, &b));
        assert_eq!(x, y);
        // Candidate evidence never writes into the old publication's word.
        b.fetch_or(y, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(a.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_ne!(b.load(std::sync::atomic::Ordering::Relaxed) & y, 0);
        next.reset_dirty_for_owner(0, &mut memory);
        assert_eq!(b.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_host_user_target_matches_original(&next, user, page);
        table.retire_view_backing(user, &mut memory).unwrap();
        assert_host_user_target_matches_original(&table, user, page);
    }

    #[cfg(feature = "e07-object-source")]
    #[test]
    fn consecutive_software_marks_survive_clones_removals_and_drains() {
        let mut live = SoftwareDirtyPages::default();
        live.insert(0);
        live.insert(19);
        live.insert(19);
        let mut snapshot = live.clone();
        live.remove(&19);
        live.insert(19);
        assert_eq!(live.iter().copied().collect::<Vec<_>>(), [0, 19]);
        snapshot.remove(&0);
        snapshot.insert(19);
        assert_eq!(snapshot.iter().copied().collect::<Vec<_>>(), [19]);
        live.clear();
        live.insert(19);
        assert_eq!(live.iter().copied().collect::<Vec<_>>(), [19]);
        snapshot.remove(&19);
        assert!(snapshot.is_empty());
        assert!(live.contains(&19));
    }

    #[test]
    fn runtime_write_evidence_uses_prebound_object_bitmap_not_legacy_tree() {
        let (mut table, _, user, _, _) = private_evidence_fixture();
        const OBJECT_HANDLE: u32 = 41;
        const OBJECT_PAGE: u32 = 7;
        const SECOND_OBJECT_PAGE: u32 = 6;
        table
            .register_object_watch_pages(OBJECT_HANDLE, [OBJECT_PAGE])
            .unwrap();
        table.require_runtime_write_evidence();

        let permit = table.write_permit(user, OBJECT_PAGE).unwrap();
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();

        assert!(table.object_write_watch[&OBJECT_HANDLE].is_empty());
        assert_eq!(
            table.object_watch_dirty_page_snapshot(OBJECT_HANDLE),
            Some(vec![OBJECT_PAGE])
        );
        assert_eq!(table.batch_object_watch(&[OBJECT_HANDLE]), Ok(vec![true]));

        // Extending an object at its next binding boundary preserves sticky
        // evidence already observed; the later write still only flips a bit.
        table
            .register_object_watch_pages(OBJECT_HANDLE, [SECOND_OBJECT_PAGE])
            .unwrap();
        assert_eq!(
            table.object_watch_dirty_page_snapshot(OBJECT_HANDLE),
            Some(vec![OBJECT_PAGE])
        );
        let second_permit = table.write_permit(user, SECOND_OBJECT_PAGE).unwrap();
        table
            .record_write_evidence(&second_permit, WriteIntent::Execution)
            .unwrap();
        assert!(table.object_write_watch[&OBJECT_HANDLE].is_empty());
        assert_eq!(
            table.object_watch_dirty_page_snapshot(OBJECT_HANDLE),
            Some(vec![SECOND_OBJECT_PAGE, OBJECT_PAGE])
        );
    }

    #[test]
    fn runtime_active_backing_rejects_unprepared_private_write_page() {
        let (mut table, _, user, _, _) = private_evidence_fixture();
        table.require_runtime_write_evidence();
        let (span, _) = table.alloc_zero_span(1).unwrap();
        table
            .bind_global(0x5000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();

        assert_eq!(
            table.set_view_perm(user, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W),
            Err(MemoryViewError::MappingConflict)
        );
        assert_eq!(table.view_perm(user, 0x5000), None);
        assert_eq!(
            table.global_binding(0x5000).unwrap().private_owner,
            None,
            "a rejected post-publication page must not acquire a private owner"
        );
    }

    #[test]
    fn runtime_write_permit_requires_prebound_evidence_before_store() {
        let (mut table, _, user, _, page) = private_evidence_fixture();
        let backing_id = table.backing_id_for_slot(0).unwrap();
        table.require_runtime_write_evidence();
        table
            .runtime_dirty_bitmaps
            .remove(&(backing_id, MemberIndex(0)));
        assert_eq!(
            table.write_permit(user, page),
            Err(MemoryViewError::PermissionDenied),
            "a missing slot bitmap must be rejected before a Host store"
        );
        assert!(table.runtime_dirty_pages.is_empty());

        let (mut table, _, user, _, page) = private_evidence_fixture();
        let backing_id = table.backing_id_for_slot(0).unwrap();
        table.require_runtime_write_evidence();
        table.runtime_dirty_bitmaps.insert(
            (backing_id, MemberIndex(0)),
            PreboundDirtyBitmap::new(Vec::new()),
        );
        assert_eq!(
            table.write_permit(user, page),
            Err(MemoryViewError::PermissionDenied),
            "a slot bitmap without this page must be rejected before a Host store"
        );
        assert!(table.runtime_dirty_pages.is_empty());

        let (mut table, _, user, _, _) = private_evidence_fixture();
        table.register_object_watch_pages(41, [7]).unwrap();
        table.require_runtime_write_evidence();
        table.object_write_bitmaps.remove(&41);
        assert_eq!(
            table.write_permit(user, 7),
            Err(MemoryViewError::PermissionDenied),
            "a missing object bitmap must be rejected before a Host store"
        );
        assert!(table.object_write_watch[&41].is_empty());

        let (mut table, _, user, _, _) = private_evidence_fixture();
        table.register_object_watch_pages(41, [7]).unwrap();
        table.require_runtime_write_evidence();
        table
            .object_write_bitmaps
            .insert(41, PreboundDirtyBitmap::new(Vec::new()));
        assert_eq!(
            table.write_permit(user, 7),
            Err(MemoryViewError::PermissionDenied),
            "an object bitmap without this page must be rejected before a Host store"
        );
        assert!(table.object_write_watch[&41].is_empty());
    }

    #[test]
    fn prebound_runtime_bitmaps_match_legacy_evidence_without_runtime_tree_mirroring() {
        fn slot_trace(runtime_only: bool) -> Vec<u32> {
            let (mut table, _, user, _, page) = private_evidence_fixture();
            let backing_id = table.backing_id_for_slot(0).unwrap();
            if runtime_only {
                table.require_runtime_write_evidence();
            }
            let permit = table.write_permit(user, page).unwrap();
            table
                .record_write_evidence(&permit, WriteIntent::Execution)
                .unwrap();
            table
                .dirty_page_snapshot_for_member(backing_id, MemberIndex(0))
                .unwrap()
        }

        fn object_trace(runtime_only: bool) -> Vec<u32> {
            let (mut table, _, user, _, _) = private_evidence_fixture();
            table.register_object_watch_pages(41, [6, 7]).unwrap();
            if runtime_only {
                table.require_runtime_write_evidence();
            }
            for page in [7, 6] {
                let permit = table.write_permit(user, page).unwrap();
                table
                    .record_write_evidence(&permit, WriteIntent::Execution)
                    .unwrap();
            }
            table.object_watch_dirty_page_snapshot(41).unwrap()
        }

        assert_eq!(slot_trace(false), slot_trace(true));
        assert_eq!(object_trace(false), object_trace(true));
    }

    #[test]
    fn host_write_evidence_rejects_lost_or_changed_private_owner() {
        for corruption in 0..3 {
            let (mut table, _, _, kernel, page) = private_evidence_fixture();
            let permit = table.write_permit(kernel, page).unwrap();
            match corruption {
                0 => {
                    table.slot_backing_ids.remove(&0);
                }
                1 => {
                    table
                        .backend_private_owners
                        .get_mut(&page)
                        .unwrap()
                        .member_index = MemberIndex(9);
                }
                _ => {
                    table.backend_private_owners.remove(&page);
                }
            }
            let before = format!("{table:?}");
            assert!(
                table
                    .record_write_evidence(&permit, WriteIntent::Execution)
                    .is_err(),
                "lost/changed owner must not silently succeed"
            );
            assert_eq!(
                format!("{table:?}"),
                before,
                "rejected evidence must not modify either sink"
            );
        }
    }

    #[test]
    fn host_write_evidence_rejects_lost_object_watch_or_page_binding() {
        for remove_watch in [false, true] {
            let (mut table, _, user, _, _) = private_evidence_fixture();
            table.register_object_watch_pages(41, [7]).unwrap();
            let permit = table.write_permit(user, 7).unwrap();
            if remove_watch {
                table.object_write_watch.remove(&41);
            } else {
                table.backend_object_handles.insert(7, 42);
            }
            let before = format!("{table:?}");
            assert!(
                table
                    .record_write_evidence(&permit, WriteIntent::Execution)
                    .is_err()
            );
            assert_eq!(
                format!("{table:?}"),
                before,
                "recording must not recreate missing authority"
            );
        }
    }

    #[test]
    fn host_write_evidence_cannot_downgrade_or_reuse_untracked_permit() {
        let (mut table, _, user, _, page) = private_evidence_fixture();
        let mut tracked = table.write_permit(user, page).unwrap();
        tracked.class = WritePermitClass::None;
        assert!(
            table
                .record_write_evidence(&tracked, WriteIntent::Execution)
                .is_err()
        );
        let old_untracked = table.write_permit(0, 7).unwrap();
        let revision = table.access_revision();
        table.register_object_watch_pages(41, [7]).unwrap();
        assert_ne!(table.access_revision(), revision);
        assert!(
            table
                .record_write_evidence(&old_untracked, WriteIntent::Execution)
                .is_err()
        );
        assert!(table.object_watch_dirty_pages(41).unwrap().is_empty());
    }

    #[test]
    fn host_write_evidence_kernel_permit_expires_on_target_restore() {
        let (mut table, mut memory, user, kernel, page) = private_evidence_fixture();
        let permit = table.write_permit(kernel, page).unwrap();
        table.retire_view_backing(user, &mut memory).unwrap();
        let restored = table.create_slot_view(0).unwrap();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        table.restore_retired_backing(0, 7, restored).unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        table.test_cold_reactivate_retained(&mut memory, 0, restored, None);
        let before = format!("{table:?}");
        assert!(
            table
                .record_write_evidence(&permit, WriteIntent::Execution)
                .is_err(),
            "unchanged Kernel view cannot revive a permit for an older target backing epoch"
        );
        assert_eq!(format!("{table:?}"), before);
        let fresh_page = table.global_binding(0x4000).unwrap().backend_page;
        let fresh = table.write_permit(kernel, fresh_page).unwrap();
        table
            .record_write_evidence(&fresh, WriteIntent::Execution)
            .unwrap();
    }

    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    mod software_evidence_revision_tests {
        use super::*;

        #[test]
        fn valid_revision_records_private_object_and_untracked_writes() {
            for runtime_only in [false, true] {
                let (mut table, _, user, _, page) = private_evidence_fixture();
                let backing_id = table.backing_id_for_slot(0).unwrap();
                table.register_object_watch_pages(41, [7]).unwrap();
                if runtime_only {
                    table.require_runtime_write_evidence();
                }
                let revision = table.access_revision();
                for backend_page in [page, 7, 6] {
                    let permit = table.write_permit(user, backend_page).unwrap();
                    table
                        .record_software_write_evidence_at_revision(&permit, revision)
                        .unwrap();
                }
                let private_pages = if runtime_only {
                    table.dirty_page_snapshot_for_member(backing_id, MemberIndex(0))
                } else {
                    Some(
                        table.runtime_dirty_pages[&(backing_id, MemberIndex(0))]
                            .iter()
                            .copied()
                            .collect(),
                    )
                };
                let object_pages = if runtime_only {
                    table.object_watch_dirty_page_snapshot(41)
                } else {
                    Some(
                        table
                            .object_watch_dirty_pages(41)
                            .unwrap()
                            .iter()
                            .copied()
                            .collect(),
                    )
                };
                assert_eq!(private_pages, Some(vec![page]));
                assert_eq!(object_pages, Some(vec![7]));
                assert_eq!(table.access_revision(), revision);
            }
        }

        #[test]
        fn permission_or_evidence_mode_change_rejects_old_revision() {
            for change_mode in [false, true] {
                let (mut table, _, user, _, page) = private_evidence_fixture();
                let permit = table.write_permit(user, page).unwrap();
                let revision = table.access_revision();
                let epoch = table.current_execution_epoch();
                if change_mode {
                    table.require_runtime_write_evidence();
                } else {
                    table.clear_view_perm(user, 0x4000, 1).unwrap();
                }
                assert_eq!(table.current_execution_epoch(), epoch);
                let before = format!("{table:?}");
                assert_eq!(
                    table.record_software_write_evidence_at_revision(&permit, revision),
                    Err(MemoryViewError::PermissionDenied)
                );
                assert_eq!(format!("{table:?}"), before);
            }
        }

        #[test]
        fn untracked_permit_cannot_skip_a_new_object_watch() {
            let (mut table, _, user, _, _) = private_evidence_fixture();
            let permit = table.write_permit(user, 7).unwrap();
            assert_eq!(permit.class(), WritePermitClass::None);
            let revision = table.access_revision();
            table.register_object_watch_pages(41, [7]).unwrap();
            assert_eq!(
                table.record_software_write_evidence_at_revision(&permit, revision),
                Err(MemoryViewError::PermissionDenied)
            );
            assert!(table.object_watch_dirty_pages(41).unwrap().is_empty());
            let fresh = table.write_permit(user, 7).unwrap();
            table
                .record_software_write_evidence_at_revision(&fresh, table.access_revision())
                .unwrap();
            assert_eq!(
                table
                    .object_watch_dirty_pages(41)
                    .unwrap()
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![7]
            );
        }

        #[test]
        fn kernel_permit_cannot_survive_target_restore_or_table_replacement() {
            let (mut table, mut memory, user, kernel, page) = private_evidence_fixture();
            let permit = table.write_permit(kernel, page).unwrap();
            let revision = table.access_revision();
            table.retire_view_backing(user, &mut memory).unwrap();
            let restored = table.create_slot_view(0).unwrap();
            #[cfg(not(feature = "e07-lifetime-retain"))]
            table.restore_retired_backing(0, 7, restored).unwrap();
            #[cfg(feature = "e07-lifetime-retain")]
            table.test_cold_reactivate_retained(&mut memory, 0, restored, None);
            let before = format!("{table:?}");
            assert_eq!(
                table.record_software_write_evidence_at_revision(&permit, revision),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(format!("{table:?}"), before);

            let fresh_page = table.global_binding(0x4000).unwrap().backend_page;
            let fresh = table.write_permit(kernel, fresh_page).unwrap();
            let revision = table.access_revision();
            table
                .record_software_write_evidence_at_revision(&fresh, revision)
                .unwrap();
            table = MemoryViewTable::new();
            assert_eq!(
                table.record_software_write_evidence_at_revision(&fresh, revision),
                Err(MemoryViewError::PermissionDenied)
            );
        }
    }

    #[test]
    fn host_write_evidence_empty_runtime_never_harvests_software_dirty() {
        let (mut table, mut memory, user, _, page) = private_evidence_fixture();
        table.require_runtime_write_evidence();
        memory
            .write_bytes(page * MEMORY_PAGE_SIZE, &[0xAB])
            .unwrap();
        assert!(memory.is_page_dirty(page));
        assert!(table.dirty_backend_pages(0, &memory).is_empty());
        table.retire_view_backing(user, &mut memory).unwrap();
        assert!(
            table
                .backing_probe(0, &memory)
                .unwrap()
                .frozen_dirty_backend_pages
                .is_empty()
        );
        assert_eq!(table.logical_dirty_page_count(0), 0);
    }

    #[test]
    fn host_write_evidence_runtime_survives_clear_software_bitmap_until_restore() {
        let (mut table, mut memory, user, kernel, page) = private_evidence_fixture();
        table.require_runtime_write_evidence();
        let permit = table.write_permit(kernel, page).unwrap();
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();
        memory.clear_dirty_pages([page]);
        assert!(!memory.is_page_dirty(page));
        assert_eq!(table.dirty_backend_pages(0, &memory), [page]);
        table.retire_view_backing(user, &mut memory).unwrap();
        assert_eq!(
            table
                .backing_probe(0, &memory)
                .unwrap()
                .frozen_dirty_backend_pages,
            [page]
        );
        assert_eq!(table.logical_dirty_page_count(0), 1);
        assert!(table.dirty_backend_pages(0, &memory).is_empty());
        let restored = table.create_slot_view(0).unwrap();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        table.restore_retired_backing(0, 7, restored).unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        table.test_cold_reactivate_retained(&mut memory, 0, restored, None);
        assert_eq!(table.logical_dirty_page_count(0), 0);
        assert!(
            table
                .backing_probe(0, &memory)
                .unwrap()
                .frozen_dirty_backend_pages
                .is_empty()
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_write_evidence_missing_identity_quarantines_before_scalar_or_range_store() {
        use crate::core::host_mmu::{access, state::HostMmuRuntime};
        use crate::core::memory_access::AccessFault;
        use crate::core::memory_txn::MemoryTransaction;

        for range_store in [false, true] {
            let (mut table, memory, user, _, page) = private_evidence_fixture();
            let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
            let candidate = runtime
                .prepare_transaction(
                    MemoryTransaction::begin(&table),
                    &mut table,
                    &memory,
                    Some(user),
                )
                .unwrap();
            runtime.install(candidate).unwrap();
            let context = access::HostAccessContext::User {
                publication_id: runtime.publication_id(),
                view_id: user,
                execution_epoch: table.resolve_view(user).unwrap().execution_epoch,
                canonical_generation: runtime.canonical().generation(),
                source_guest_pc: 0x4000,
            };
            // Production ownership mutators invalidate before editing. A raw
            // private-field corruption probe must model that boundary too.
            table.invalidate_host_publication();
            table.slot_backing_ids.remove(&0);
            let result = if range_store {
                access::write_bytes(&mut runtime, &mut table, context, 0x4000, &[0xAB; 4])
            } else {
                access::write_scalar(&mut runtime, &mut table, context, 0x4000, &[0xAB; 4])
            };
            assert!(
                result.as_ref().err().is_some_and(AccessFault::is_terminal),
                "{result:?}"
            );
            assert!(runtime.is_poisoned());
            assert_eq!(
                &runtime.canonical().snapshot_page(page).unwrap().unwrap()[..4],
                &[0; 4]
            );
            assert!(access::read_scalar::<4>(&runtime, &table, context, 0x4000).is_err());
            assert!(table.runtime_dirty_pages.is_empty());
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn observed_allocator_highwater_counts_owned_extents_and_resets() {
        let mut table = table();
        table.adopt_backend_span(0, 1).unwrap();
        assert_eq!(table.observed_peak_allocator_bytes(), 0);
        let (a, _) = table.alloc_zero_span(2).unwrap();
        let (b, _) = table.alloc_zero_span(1).unwrap();
        assert_eq!(
            table.observed_peak_allocator_bytes(),
            3 * u64::from(MEMORY_PAGE_SIZE)
        );
        table.drop_span(a).unwrap();
        table.drop_span(b).unwrap();
        assert_eq!(
            table.observed_peak_allocator_bytes(),
            3 * u64::from(MEMORY_PAGE_SIZE)
        );
        table.alloc_zero_span(1).unwrap();
        assert_eq!(
            table.observed_peak_allocator_bytes(),
            3 * u64::from(MEMORY_PAGE_SIZE)
        );
        table.reclaim_all();
        assert_eq!(table.observed_peak_allocator_bytes(), 0);
    }

    #[test]
    fn dirty_authority_converges_aliases_and_freezes_on_retire() {
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let view = table.create_slot_view(0).unwrap();
        let (private, _) = table.alloc_zero_span(1).unwrap();
        table
            .bind_global(0x4000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x1000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();
        table.reset_dirty_for_owner(0, &mut memory);

        let user_backend = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        let kernel_alias_backend = table
            .translate_kernel(0x1000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        assert_eq!(user_backend, kernel_alias_backend);
        // USER store, Kernel alias write, parameter copy and envelope/return
        // writes all converge in the host memory backend's physical dirty log.
        for len in [4, 16, 32, 8] {
            memory
                .write_bytes(user_backend, &vec![0xA5; len as usize])
                .unwrap();
        }
        assert_eq!(
            table.dirty_backend_pages(0, &memory),
            vec![user_backend / MEMORY_PAGE_SIZE]
        );

        // A writable shared/object page has no private owner and is not charged
        // to the slot's backing dirty set.
        let shared = table.adopt_backend_span(2, 1).unwrap();
        table
            .bind_global(0x2000, 1, shared, 0, PAGE_R | PAGE_W)
            .unwrap();
        memory
            .write_bytes(2 * MEMORY_PAGE_SIZE, &[0x5A; 4])
            .unwrap();
        assert_eq!(table.dirty_backend_pages(0, &memory).len(), 1);

        table.retire_view_backing(view, &mut memory).unwrap();
        assert_eq!(table.resolve_view(view), None);
        assert!(table.global_binding(0x1000).is_none());
        assert!(table.global_binding(0x4000).is_none());
        let probe = table.backing_probe(0, &memory).unwrap();
        assert_eq!(probe.residency, BackingResidency::Retired);
        assert!(probe.dirty_backend_pages.is_empty());
        assert_eq!(
            probe.frozen_dirty_backend_pages,
            vec![user_backend / MEMORY_PAGE_SIZE]
        );
    }

    #[test]
    fn allocator_reuses_merged_extents_without_reusing_handles() {
        let mut table = table();
        let (first, _) = table.alloc_zero_span(4).unwrap();
        assert_eq!(table.span(first).unwrap().backend_page, 8);
        table.drop_span(first).unwrap();

        let (second, _) = table.alloc_zero_span(2).unwrap();
        let (third, _) = table.alloc_zero_span(2).unwrap();
        assert_eq!(table.span(second).unwrap().backend_page, 8);
        assert_eq!(table.span(third).unwrap().backend_page, 10);
        assert!(second > first && third > second);
        assert_eq!(
            table.span(first),
            None,
            "old handle stays invalid after reuse"
        );

        table.drop_span(second).unwrap();
        table.drop_span(third).unwrap();
        let (merged, _) = table.alloc_zero_span(4).unwrap();
        assert_eq!(table.span(merged).unwrap().backend_page, 8);

        table.drop_span(merged).unwrap();
        for _ in 0..64 {
            let (handle, _) = table.alloc_zero_span(8).unwrap();
            table.drop_span(handle).unwrap();
        }
    }

    #[test]
    fn allocation_pressure_evicts_the_oldest_retired_generation_deterministically() {
        let mut table = MemoryViewTable::new();
        table.configure(MemoryBackendConfig {
            backend_page_count: 12,
            alloc_base_page: 10,
            alloc_limit_page: 12,
            user_arena_base: 0x4000,
            slot_span: 0x1000,
            max_slots: 2,
        });
        let mut memory = GuestMemory::new(12 * MEMORY_PAGE_SIZE as usize);
        let mut ordinals = Vec::new();
        for slot in 0..2 {
            let view = table.create_slot_view(slot).unwrap();
            let (span, _) = table.alloc_zero_span(1).unwrap();
            let base = 0x4000 + slot * MEMORY_PAGE_SIZE;
            table
                .bind_global(base, 1, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            table
                .set_view_perm(view, base, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            table.publish_cold_backing(slot, slot + 1, view).unwrap();
            table.retire_view_backing(view, &mut memory).unwrap();
            let probe = table.backing_probe(slot, &memory).unwrap();
            assert_eq!(probe.owner_slot, slot);
            ordinals.push(probe.retire_ordinal.unwrap());
        }
        assert!(ordinals[0] < ordinals[1]);

        #[cfg(feature = "e07-lifetime-retain")]
        {
            let before = format!("{table:?}");
            assert_eq!(
                table.alloc_zero_span(1),
                Err(MemoryViewError::ResourceExhausted)
            );
            assert_eq!(format!("{table:?}"), before);
            for slot in 0..2 {
                assert_eq!(
                    table.evict_retired_backing(slot),
                    Err(MemoryViewError::PermissionDenied)
                );
                assert_eq!(
                    table.backing_probe(slot, &memory).unwrap().residency,
                    BackingResidency::Retired
                );
            }
            assert_eq!(table.retired_resident_bytes(), 2 * MEMORY_PAGE_SIZE);
        }
        #[cfg(not(feature = "e07-lifetime-retain"))]
        {
            let (replacement, zero) = table.alloc_zero_span(1).unwrap();
            assert_eq!(table.span(replacement).unwrap().backend_page, 10);
            assert_eq!(
                zero,
                PendingWrite::Zero {
                    backend_page: 10,
                    page_count: 1,
                },
                "reused physical pages are cleared before the new span can publish"
            );
            assert_eq!(
                table.backing_probe(0, &memory).unwrap().residency,
                BackingResidency::Evicted
            );
            assert_eq!(
                table.backing_probe(1, &memory).unwrap().residency,
                BackingResidency::Retired
            );
        }
    }

    #[test]
    fn allocation_stays_inside_the_backend_and_reports_exhaustion() {
        let mut table = table();
        let (span, write) = table.alloc_zero_span(4).unwrap();
        assert_eq!(
            write,
            PendingWrite::Zero {
                backend_page: 8,
                page_count: 4
            }
        );
        assert_eq!(
            table.span(span),
            Some(PageSpan {
                backend_page: 8,
                page_count: 4,
                host_retained: false
            })
        );
        assert_eq!(
            table.alloc_zero_span(8),
            Err(MemoryViewError::ResourceExhausted)
        );
    }

    /// The allocator stays inside its own window, even when the backend has
    /// more pages that natively loaded images own.
    #[test]
    fn allocation_never_leaves_its_window() {
        let mut table = MemoryViewTable::new();
        table.configure(MemoryBackendConfig {
            backend_page_count: 0x100,
            alloc_base_page: 8,
            alloc_limit_page: 10,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });
        table.alloc_zero_span(2).unwrap();
        assert_eq!(
            table.alloc_zero_span(1),
            Err(MemoryViewError::ResourceExhausted),
            "the window is exhausted even though the backend has room"
        );
        // Pages above the window are still available to the host loader.
        table.adopt_backend_span(0x80, 1).unwrap();
    }

    #[test]
    fn cloning_copies_a_window_of_an_existing_span() {
        let mut table = table();
        let (source, _) = table.alloc_zero_span(4).unwrap();
        table.register_object_watch_pages(0, 8..12).unwrap();
        let (clone, write) = table.clone_span(source, 2, 2).unwrap();
        assert_ne!(clone, source);
        assert_eq!(
            write,
            PendingWrite::Copy {
                source_backend_page: 10,
                destination_backend_page: 12,
                page_count: 2
            }
        );
        assert_eq!(
            table.clone_span(source, 3, 2),
            Err(MemoryViewError::InvalidRange),
            "the window must stay inside the span"
        );
        assert_eq!(table.backend_object_handles.get(&12), Some(&0));
        assert_eq!(table.backend_object_handles.get(&13), Some(&0));
        table.drop_span(clone).unwrap();
        assert!(!table.backend_object_handles.contains_key(&12));
        assert!(!table.backend_object_handles.contains_key(&13));

        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            use crate::core::host_mmu::publication::{PublishedAccessContext, WriteTarget};
            // Model Coin materialization: watched retained inputs do not have
            // ordinary USER root-argument write clauses/import-span watches.
            // One subspan has two distinct handles (including zero) and a hole.
            let mut table = kernel_profile_table();
            let boot = boot_view(&mut table);
            let user = table.create_slot_view(0).unwrap();
            let (source, _) = table.alloc_zero_span(3).unwrap();
            table.register_object_watch_pages(0, [8]).unwrap();
            table.register_object_watch_pages(41, [10]).unwrap();
            table.require_runtime_write_evidence();
            let source_permit = table.write_permit(boot, 8).unwrap();
            table
                .record_write_evidence(&source_permit, WriteIntent::Execution)
                .unwrap();
            assert!(!table.object_import_spans.contains_key(&source));

            let (clone, _) = table.clone_span(source, 0, 3).unwrap();
            assert_eq!(table.span_backend_page(clone), Some((11, 3)));
            assert_eq!(table.backend_object_handles.get(&11), Some(&0));
            assert!(!table.backend_object_handles.contains_key(&12));
            assert_eq!(table.backend_object_handles.get(&13), Some(&41));
            assert!(matches!(
                table.bind_host_write_target(11),
                Ok(WriteTarget::Tracked { .. })
            ));
            assert!(matches!(
                table.bind_host_write_target(12),
                Ok(WriteTarget::Untracked)
            ));
            assert!(matches!(
                table.bind_host_write_target(13),
                Ok(WriteTarget::Tracked { .. })
            ));
            assert_eq!(
                table.object_watch_dirty_page_snapshot(0),
                Some(vec![8]),
                "capacity growth preserves prior evidence without dirtying the clone"
            );
            assert_eq!(table.object_watch_dirty_page_snapshot(41), Some(vec![]));
            // Repeated cloning follows the same page-watch path and must also
            // prebind its newly allocated page, without reviving an old permit.
            let (second, _) = table.clone_span(clone, 2, 1).unwrap();
            assert_eq!(table.span_backend_page(second), Some((14, 1)));
            assert!(matches!(
                table.bind_host_write_target(14),
                Ok(WriteTarget::Tracked { .. })
            ));
            for (page, owner) in [(11, 0), (13, 41), (14, 41)] {
                let permit = table.write_permit(boot, page).unwrap();
                assert_eq!(
                    permit.class,
                    WritePermitClass::ObjectWatch {
                        object_handle: owner
                    }
                );
                table
                    .record_write_evidence(&permit, WriteIntent::Execution)
                    .unwrap();
            }
            assert_eq!(table.object_watch_dirty_page_snapshot(0), Some(vec![8, 11]));
            assert_eq!(
                table.object_watch_dirty_page_snapshot(41),
                Some(vec![13, 14])
            );
            assert!(table.object_write_watch[&0].is_empty());
            assert!(table.object_write_watch[&41].is_empty());

            // KERNEL needs a writable object clone even while USER may only
            // read it. Complete Host publication must accept the fixed target
            // without granting USER write rights or replacing it with Untracked.
            table
                .bind_global(0xC000, 1, clone, 0, PAGE_R | PAGE_W)
                .unwrap();
            table
                .bind_global(0xD000, 1, second, 0, PAGE_R | PAGE_W)
                .unwrap();
            table
                .set_view_perm(user, 0xC000, 1, PAGE_U | PAGE_R)
                .unwrap();
            assert!(table.translate_kernel(0xC000, 4, AccessKind::Write).is_ok());
            assert!(
                table
                    .translate_user(user, 0xC000, 4, AccessKind::Read)
                    .is_ok()
            );
            assert_eq!(
                table.translate_user(user, 0xC000, 4, AccessKind::Write),
                Err(MemoryViewError::PermissionDenied)
            );
            let publication = PublishedAccessContext::prepare(&mut table, 1, None).unwrap();
            assert!(publication.matches(&table));
            assert_eq!(table.view_perm(user, 0xC000), Some(PAGE_U | PAGE_R));
            assert_eq!(table.object_watch_dirty_page_snapshot(0), Some(vec![8, 11]));
            assert_eq!(
                table.object_watch_dirty_page_snapshot(41),
                Some(vec![13, 14])
            );
        }
    }

    #[test]
    fn user_and_kernel_translation_disagree_on_the_same_page() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);

        // Kernel may write through the binding even with no projection at all.
        table
            .validate_kernel_range(0x4000, 4, AccessKind::Write)
            .unwrap();
        assert_eq!(
            table.validate_user_range(view, 0x4000, 4, AccessKind::Read),
            Err(MemoryViewError::PermissionDenied)
        );

        // A read-only projection grants reads but not writes.
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        table
            .validate_user_range(view, 0x4000, 4, AccessKind::Read)
            .unwrap();
        assert_eq!(
            table.validate_user_range(view, 0x4000, 4, AccessKind::Write),
            Err(MemoryViewError::PermissionDenied)
        );
    }

    #[test]
    fn borrowed_user_translation_preserves_scalar_and_range_rules() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        let span = table.adopt_backend_span(7, 2).unwrap();
        table
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R)
            .unwrap();
        MemoryViewTable::take_logical_view_lookups_for_test();
        let translation = table.user_translation(view).unwrap();
        for (address, access, expected) in [
            (0x4004, AccessKind::Read, Ok(0x7004)),
            (0x4004, AccessKind::Write, Ok(0x7004)),
            (
                0x4004,
                AccessKind::Execute,
                Err(MemoryViewError::PermissionDenied),
            ),
            (0x5004, AccessKind::Read, Ok(0x8004)),
            (
                0x5004,
                AccessKind::Write,
                Err(MemoryViewError::PermissionDenied),
            ),
            (0x6000, AccessKind::Read, Err(MemoryViewError::NotMapped)),
        ] {
            assert_eq!(translation.translate_one(address, 4, access), expected);
            assert_eq!(
                translation.translate(address, 4, access),
                expected.map(|at| vec![(at, 4)])
            );
        }
        assert_eq!(
            translation.translate(0x4ff0, 32, AccessKind::Read),
            Ok(vec![(0x7ff0, 16), (0x8000, 16)])
        );
        assert_eq!(
            translation.translate(0x4ff0, 32, AccessKind::Write),
            Err(MemoryViewError::PermissionDenied)
        );
        assert_eq!(
            translation.translate_one(0x4ff0, 32, AccessKind::Read),
            Err(MemoryViewError::InvalidRange)
        );
        assert_eq!(
            translation.translate_one(0x4000, 0, AccessKind::Read),
            Err(MemoryViewError::InvalidRequest)
        );
        assert_eq!(
            translation.translate(u32::MAX, 0, AccessKind::Read),
            Ok(vec![])
        );
        for len in [1, 4, u32::MAX] {
            assert_eq!(
                translation.translate_one(u32::MAX, len, AccessKind::Read),
                Err(MemoryViewError::InvalidRange)
            );
            assert_eq!(
                translation.translate(u32::MAX, len, AccessKind::Read),
                Err(MemoryViewError::InvalidRange)
            );
        }
        assert_eq!(MemoryViewTable::take_logical_view_lookups_for_test(), 1);
        // The public software wrappers retain InvalidView precedence even for
        // empty/overflowing ranges; the borrowed translator is not mintable.
        assert_eq!(
            table.translate_user(0, u32::MAX, 0, AccessKind::Read),
            Err(MemoryViewError::InvalidView)
        );
        assert_eq!(
            table.translate_user_one(0, u32::MAX, 4, AccessKind::Read),
            Err(MemoryViewError::InvalidView)
        );
    }

    #[test]
    fn borrowed_user_translation_still_checks_every_page_authority() {
        let mut original = kernel_profile_table();
        let view = original.create_slot_view(0).unwrap();
        bind_page(&mut original, 0x4000, PAGE_R | PAGE_W);
        original
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        for damage in 0..7 {
            let mut table = original.clone();
            // Public APIs reject these inconsistent states. Inject directly
            // to keep the per-access fail-closed checks from being optimized out.
            match damage {
                0 => {
                    table.global.get_mut(&4).unwrap().kernel_page = Some(KernelPageClass::Data);
                }
                1 => {
                    table.global.get_mut(&4).unwrap().private_owner = Some(1);
                }
                2 => {
                    table.global.get_mut(&4).unwrap().private_owner = None;
                }
                3 => {
                    table.global.get_mut(&4).unwrap().perm = PAGE_R;
                }
                4 => {
                    table
                        .views
                        .get_mut(&view)
                        .unwrap()
                        .projection
                        .insert(4, PAGE_R | PAGE_W);
                }
                5 => {
                    table
                        .views
                        .get_mut(&view)
                        .unwrap()
                        .projection
                        .insert(4, PAGE_U | PAGE_R);
                }
                6 => {
                    table.views.get_mut(&view).unwrap().projection.remove(&4);
                }
                _ => unreachable!(),
            }
            let translation = table.user_translation(view).unwrap();
            assert_eq!(
                translation.translate_one(0x4000, 4, AccessKind::Write),
                Err(MemoryViewError::PermissionDenied),
                "damage={damage}"
            );
            assert_eq!(
                translation.translate(0x4000, 4, AccessKind::Write),
                Err(MemoryViewError::PermissionDenied),
                "damage={damage}"
            );
        }
    }

    #[test]
    fn borrowed_user_translation_reborrows_after_revoke_rebind_and_destroy() {
        let mut table = table();
        let view = table.create_slot_view(0).unwrap();
        bind_page(&mut table, 0x4000, PAGE_R | PAGE_W);
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let epoch = table.resolve_view(view).unwrap().execution_epoch;
        let revision = table.access_revision();
        assert_eq!(
            table
                .user_translation(view)
                .unwrap()
                .translate_one(0x4004, 4, AccessKind::Read),
            Ok(0x4004)
        );
        // Permissions can change without changing this view's epoch. A cache
        // keyed only by (ViewID, epoch, VA) would wrongly retain the old grant.
        table.clear_view_perm(view, 0x4000, 1).unwrap();
        assert_eq!(table.resolve_view(view).unwrap().execution_epoch, epoch);
        assert_ne!(
            table.access_revision(),
            revision,
            "a successful permission revoke must invalidate cached translations"
        );
        assert_eq!(
            table
                .user_translation(view)
                .unwrap()
                .translate_one(0x4004, 4, AccessKind::Read),
            Err(MemoryViewError::PermissionDenied)
        );
        table.unbind_global(0x4000, 1).unwrap();
        let replacement = table.adopt_backend_span(7, 1).unwrap();
        table
            .bind_global(0x4000, 1, replacement, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert_eq!(
            table
                .user_translation(view)
                .unwrap()
                .translate_one(0x4004, 4, AccessKind::Read),
            Ok(0x7004)
        );
        table.clear_view_perm(view, 0x4000, 1).unwrap();
        table.destroy_view(view).unwrap();
        assert!(matches!(
            table.user_translation(view),
            Err(MemoryViewError::InvalidView)
        ));
    }

    /// HCALL top-level buffers require a host classification, not merely the
    /// current absence of a USER projection.
    #[test]
    fn kernel_only_checks_require_host_classification() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bind_page(&mut table, 0x1000, PAGE_R | PAGE_W);
        assert_eq!(
            table.validate_kernel_only_range(0x1000, 4, AccessKind::Read),
            Err(MemoryViewError::PermissionDenied),
            "an unprojected ordinary page is not a trusted kernel buffer"
        );
        // Ordinary KERNEL data access still follows the GlobalMap permission.
        table
            .validate_kernel_range(0x1000, 4, AccessKind::Read)
            .unwrap();

        table
            .set_view_perm(view, 0x1000, 1, PAGE_U | PAGE_R)
            .unwrap();
        assert_eq!(
            table.validate_kernel_only_range(0x1000, 4, AccessKind::Read),
            Err(MemoryViewError::PermissionDenied),
            "the page is now user visible"
        );

        bind_page(&mut table, 0x2000, PAGE_R | PAGE_W);
        table.mark_kernel_only(0x2000, 1).unwrap();
        table
            .validate_kernel_only_range(0x2000, 4, AccessKind::Read)
            .unwrap();
    }

    #[test]
    fn kernel_fetch_requires_explicit_immutable_code_class() {
        let mut table = table();
        bind_page(&mut table, 0x1000, PAGE_R | PAGE_X);
        bind_page(&mut table, 0x2000, PAGE_R | PAGE_X);
        bind_page(&mut table, 0x3000, PAGE_R | PAGE_W);

        assert_eq!(
            table.validate_kernel_code_range(0x1000, 4),
            Err(MemoryViewError::PermissionDenied),
            "an unprojected RX page is not trusted kernel code"
        );
        table.mark_kernel_only(0x1000, 1).unwrap();
        assert_eq!(
            table.validate_kernel_code_range(0x1000, 4),
            Err(MemoryViewError::PermissionDenied),
            "kernel data classification does not grant execute authority"
        );

        table.mark_kernel_code(0x2000, 1).unwrap();
        table.validate_kernel_code_range(0x2000, 4).unwrap();
        assert_eq!(
            table.mark_kernel_code(0x3000, 1),
            Err(MemoryViewError::InvalidPermissions),
            "writable pages cannot be classified as immutable kernel code"
        );
    }

    #[test]
    fn translation_is_wrap_checked_and_zero_length_is_free() {
        let mut table = table();
        bind_page(&mut table, 0x1000, PAGE_R);
        assert!(
            table
                .translate_kernel(0x1000, 0, AccessKind::Read)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            table.translate_kernel(0xFFFF_FFF0, 32, AccessKind::Read),
            Err(MemoryViewError::InvalidRange)
        );
    }

    #[test]
    fn translation_crosses_pages_and_follows_non_identity_backends() {
        let mut table = table();
        let span = table.adopt_backend_span(4, 2).unwrap();
        table.bind_global(0x1000, 2, span, 0, PAGE_R).unwrap();
        let chunks = table
            .translate_kernel(0x1FF0, 32, AccessKind::Read)
            .unwrap();
        assert_eq!(chunks, vec![(0x4FF0, 16), (0x5000, 16)]);
    }

    #[test]
    fn slot_views_derive_their_geometry_from_the_backend_config() {
        let mut table = table();
        let view = table.create_slot_view(1).unwrap();
        let metadata = table.resolve_view(view).unwrap();
        assert_eq!(metadata.owner_slot, 1);
        assert_eq!(metadata.slot_base, 0x8000);
        assert_eq!(metadata.stack_top, 0xC000);
        assert!(metadata.is_user_view());
        assert_eq!(
            table.create_slot_view(SLOT_ID_NONE),
            Err(MemoryViewError::InvalidRequest)
        );
        assert_eq!(
            table.create_slot_view(2),
            Err(MemoryViewError::InvalidRange),
            "the first slot beyond the frozen profile is invalid"
        );
        assert_eq!(
            table.create_view(MemoryViewMetadata::user_slot(1, 0x4000, 0x8000, 0xC000,)),
            Err(MemoryViewError::InvalidRequest),
            "a caller cannot forge slot geometry for a valid owner"
        );
    }

    #[test]
    fn bootstrap_helper_binds_and_optionally_projects() {
        let mut table = table();
        let view = table
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x4000, 0x8000))
            .unwrap();
        bootstrap_identity_pages(
            &mut table,
            0x4000,
            1,
            PAGE_R | PAGE_X,
            Some((view, PAGE_U | PAGE_R | PAGE_X)),
        )
        .unwrap();
        table
            .validate_user_range(view, 0x4000, 4, AccessKind::Execute)
            .unwrap();
        assert_eq!(table.global_binding(0x4000).unwrap().backend_page, 4);
    }

    #[test]
    fn multi_member_dirty_pages_restored_per_member() {
        // Three-member domain simulation:
        //   Member 0: VA page 0x04 (0x4000-0x4FFF)
        //   Member 1: VA page 0x05 (0x5000-0x5FFF)
        //   Member 2: VA page 0x06 (0x6000-0x6FFF)
        // Only member 0 is written to; members 1 and 2 stay clean.
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let view = table.create_slot_view(0).unwrap();

        // Bind three private pages, one per member.
        let (private, _) = table.alloc_zero_span(3).unwrap();
        table
            .bind_global(0x4000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x5000, 1, private, 1, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x6000, 1, private, 2, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();

        table
            .publish_cold_backing_for_load_with_directory(
                0,
                7,
                MemoryViewTable::legacy_backing_key(7),
                view,
                &three_member_page_directory(),
            )
            .unwrap();

        // Establish clean baseline.
        table.reset_dirty_for_owner(0, &mut memory);
        assert_eq!(table.dirty_backend_pages(0, &memory), Vec::<u32>::new());

        // Write to member 0's page only.
        let member0_backend = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        memory.write_bytes(member0_backend, &[0xAA; 4]).unwrap();
        let permit = table
            .write_permit(view, member0_backend / MEMORY_PAGE_SIZE)
            .unwrap();
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();

        // Member 1 and 2 stay untouched.
        assert_eq!(
            table.dirty_backend_pages(0, &memory),
            vec![member0_backend / MEMORY_PAGE_SIZE]
        );

        // Retire — harvest should group the single dirty page into member 0.
        table.retire_view_backing(view, &mut memory).unwrap();

        let probe = table.backing_probe(0, &memory).unwrap();
        assert_eq!(probe.residency, BackingResidency::Retired);

        // Per-member frozen dirty groups: member 0 has the dirty page,
        // members 1 and 2 are empty.
        assert_eq!(probe.frozen_dirty_pages_by_member.len(), 3);
        assert_eq!(
            probe.frozen_dirty_pages_by_member[0],
            vec![member0_backend / MEMORY_PAGE_SIZE]
        );
        assert!(probe.frozen_dirty_pages_by_member[1].is_empty());
        assert!(probe.frozen_dirty_pages_by_member[2].is_empty());

        // Flat legacy view still collects all groups.
        assert_eq!(
            probe.frozen_dirty_backend_pages,
            vec![member0_backend / MEMORY_PAGE_SIZE]
        );

        // Restore: only member 0's dirty page should appear in the
        // ResidentRestorePage list, with member_index == 0.
        let restore_view = table.create_slot_view(0).unwrap();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        {
            let restored = table.restore_retired_backing(0, 7, restore_view).unwrap();
            assert_eq!(restored.len(), 1);
            assert_eq!(restored[0].backend_page, member0_backend / MEMORY_PAGE_SIZE);
            assert_eq!(restored[0].virtual_address, 0x4000);
            assert_eq!(restored[0].member_index, 0);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        {
            table.test_cold_reactivate_retained(
                &mut memory,
                0,
                restore_view,
                Some(&three_member_page_directory()),
            );
            let fresh = table.backing_probe(0, &memory).unwrap();
            assert!(fresh.frozen_dirty_pages_by_member.is_empty());
            assert_eq!(table.slot_backings[&0].member_count, 3);
            table.require_runtime_write_evidence();
            let id = table.slot_backing_ids[&0];
            for member in 0..3 {
                assert_eq!(
                    table.dirty_page_snapshot_for_member(id, MemberIndex(member)),
                    Some(Vec::new())
                );
            }
            let page = table.global_binding(0x6000).unwrap().backend_page;
            let permit = table.write_permit(restore_view, page).unwrap();
            table
                .record_write_evidence(&permit, WriteIntent::Execution)
                .unwrap();
            table
                .retire_view_backing(restore_view, &mut memory)
                .unwrap();
            let next = table.backing_probe(0, &memory).unwrap();
            assert_eq!(
                next.frozen_dirty_pages_by_member,
                [vec![], vec![], vec![page]]
            );
        }
    }

    #[test]
    fn runtime_prebinding_uses_final_member_directory_before_any_write() {
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let view = table.create_slot_view(0).unwrap();
        let (private, _) = table.alloc_zero_span(3).unwrap();
        for (offset, virtual_address) in [0x4000, 0x5000, 0x6000].into_iter().enumerate() {
            table
                .bind_global(virtual_address, 1, private, offset as u32, PAGE_R | PAGE_W)
                .unwrap();
        }
        table.mark_slot_private(0x4000, 3, 0).unwrap();
        table
            .set_view_perm(view, 0x4000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table
            .publish_cold_backing_for_load_with_directory(
                0,
                7,
                MemoryViewTable::legacy_backing_key(7),
                view,
                &three_member_page_directory(),
            )
            .unwrap();
        table.require_runtime_write_evidence();

        let backing_id = table.backing_id_for_slot(0).unwrap();
        for member_index in 0..3 {
            assert!(
                table
                    .runtime_dirty_bitmaps
                    .contains_key(&(backing_id, MemberIndex(member_index)))
            );
        }
        let member2_page = table
            .translate_user(view, 0x6000, 4, AccessKind::Write)
            .unwrap()[0]
            .0
            / MEMORY_PAGE_SIZE;
        let permit = table.write_permit(view, member2_page).unwrap();
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();

        assert!(table.runtime_dirty_pages.is_empty());
        assert_eq!(
            table.dirty_page_snapshot_for_member(backing_id, MemberIndex(0)),
            Some(Vec::new())
        );
        assert_eq!(
            table.dirty_page_snapshot_for_member(backing_id, MemberIndex(2)),
            Some(vec![member2_page])
        );
        table.retire_view_backing(view, &mut memory).unwrap();
        let probe = table.backing_probe(0, &memory).unwrap();
        assert!(probe.frozen_dirty_pages_by_member[0].is_empty());
        assert!(probe.frozen_dirty_pages_by_member[1].is_empty());
        assert_eq!(probe.frozen_dirty_pages_by_member[2], [member2_page]);
    }

    #[test]
    fn multi_member_dirty_pages_restored_two_members() {
        // Two members written, one clean. Verifies correct member_index
        // propagation through the restore path.
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let view = table.create_slot_view(0).unwrap();

        let (private, _) = table.alloc_zero_span(3).unwrap();
        table
            .bind_global(0x4000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x5000, 1, private, 1, PAGE_R | PAGE_W)
            .unwrap();
        table
            .bind_global(0x6000, 1, private, 2, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();

        table
            .publish_cold_backing_for_load_with_directory(
                0,
                7,
                MemoryViewTable::legacy_backing_key(7),
                view,
                &three_member_page_directory(),
            )
            .unwrap();

        table.reset_dirty_for_owner(0, &mut memory);

        // Write to members 0 and 2 only.
        let b0 = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        let b2 = table
            .translate_user(view, 0x6000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        memory.write_bytes(b0, &[0xBB; 4]).unwrap();
        memory.write_bytes(b2, &[0xCC; 4]).unwrap();

        table.retire_view_backing(view, &mut memory).unwrap();

        let probe = table.backing_probe(0, &memory).unwrap();
        assert_eq!(probe.frozen_dirty_pages_by_member.len(), 3);
        assert_eq!(
            probe.frozen_dirty_pages_by_member[0],
            vec![b0 / MEMORY_PAGE_SIZE]
        );
        assert!(probe.frozen_dirty_pages_by_member[1].is_empty());
        assert_eq!(
            probe.frozen_dirty_pages_by_member[2],
            vec![b2 / MEMORY_PAGE_SIZE]
        );

        let restore_view = table.create_slot_view(0).unwrap();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        {
            let restored = table.restore_retired_backing(0, 7, restore_view).unwrap();
            assert_eq!(restored.len(), 2);
            let by_member: std::collections::HashMap<u32, &ResidentRestorePage> =
                restored.iter().map(|r| (r.member_index, r)).collect();
            assert_eq!(by_member[&0].backend_page, b0 / MEMORY_PAGE_SIZE);
            assert_eq!(by_member[&0].virtual_address, 0x4000);
            assert_eq!(by_member[&2].backend_page, b2 / MEMORY_PAGE_SIZE);
            assert_eq!(by_member[&2].virtual_address, 0x6000);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        {
            table.test_cold_reactivate_retained(
                &mut memory,
                0,
                restore_view,
                Some(&three_member_page_directory()),
            );
            let fresh = table.backing_probe(0, &memory).unwrap();
            assert!(fresh.frozen_dirty_pages_by_member.is_empty());
            assert_eq!(table.slot_backings[&0].member_count, 3);
            table.require_runtime_write_evidence();
            let id = table.slot_backing_ids[&0];
            for member in 0..3 {
                assert_eq!(
                    table.dirty_page_snapshot_for_member(id, MemberIndex(member)),
                    Some(Vec::new())
                );
            }
            let page = table.global_binding(0x6000).unwrap().backend_page;
            let permit = table.write_permit(restore_view, page).unwrap();
            table
                .record_write_evidence(&permit, WriteIntent::Execution)
                .unwrap();
            table
                .retire_view_backing(restore_view, &mut memory)
                .unwrap();
            let next = table.backing_probe(0, &memory).unwrap();
            assert_eq!(
                next.frozen_dirty_pages_by_member,
                [vec![], vec![], vec![page]]
            );
        }
    }

    #[test]
    fn retired_resident_bytes_exceeds_watermark_triggers_evict() {
        // Set watermarks: retire at 1 page, stop at 0 pages.
        // Each backing has 2 private spans × 1 page each = 2 pages.
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);

        table.set_eviction_watermarks(MEMORY_PAGE_SIZE, 0).unwrap();

        // Create and retire slot 0.
        let view0 = table.create_slot_view(0).unwrap();
        let (private0, _) = table.alloc_zero_span(2).unwrap();
        table
            .bind_global(0x4000, 2, private0, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view0, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view0).unwrap();
        table.retire_view_backing(view0, &mut memory).unwrap();

        // Two pages from slot 0's backing.
        assert_eq!(table.retired_resident_bytes(), 2 * MEMORY_PAGE_SIZE);
        #[cfg(feature = "e07-lifetime-retain")]
        {
            assert!(table.needs_eviction().is_none());
            assert_eq!(
                table.evict_retired_backing(0),
                Err(MemoryViewError::PermissionDenied)
            );
            assert_eq!(table.retired_resident_bytes(), 2 * MEMORY_PAGE_SIZE);
            assert!(table.span(private0).is_some());
            table.reclaim_all();
            assert_eq!(table.retired_resident_bytes(), 0);
        }
        #[cfg(not(feature = "e07-lifetime-retain"))]
        {
            assert!(table.needs_eviction().is_some());

            // Evict slot 0 (oldest RETIRED).
            table.evict_retired_backing(0).unwrap();
            assert_eq!(table.retired_resident_bytes(), 0);
            assert!(table.needs_eviction().is_none());
        }
    }

    #[test]
    fn evicted_logical_dirty_count_survives_evict() {
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);

        let view = table.create_slot_view(0).unwrap();
        let (private, _) = table.alloc_zero_span(1).unwrap();
        table
            .bind_global(0x4000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();
        table.reset_dirty_for_owner(0, &mut memory);

        // Resolve VA to backend page, then write.
        let backend = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        memory.write_bytes(backend, &[0xFF; 4]).unwrap();
        assert_eq!(table.dirty_backend_pages(0, &memory).len(), 1);

        // Retire: logical count accumulates.
        table.retire_view_backing(view, &mut memory).unwrap();
        assert_eq!(table.logical_dirty_page_count(0), 1);

        // Evict: logical count MUST survive.
        #[cfg(not(feature = "e07-lifetime-retain"))]
        table.evict_retired_backing(0).unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        {
            assert_eq!(
                table.evict_retired_backing(0),
                Err(MemoryViewError::PermissionDenied)
            );
            assert!(table.span(private).is_some());
            assert_eq!(memory.read_bytes(backend, 4).unwrap(), [0xFF; 4]);
            assert_eq!(
                table.backing_probe(0, &memory).unwrap().residency,
                BackingResidency::Retired
            );
        }
        assert_eq!(
            table.logical_dirty_page_count(0),
            1,
            "evict is elastic — logical dirty count persists"
        );
    }

    #[test]
    fn restore_zeroes_logical_dirty_count() {
        let mut table = table();
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);

        let view = table.create_slot_view(0).unwrap();
        let (private, _) = table.alloc_zero_span(1).unwrap();
        table
            .bind_global(0x4000, 1, private, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();
        table.reset_dirty_for_owner(0, &mut memory);

        let backend = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;
        memory.write_bytes(backend, &[0xFF; 4]).unwrap();
        table.retire_view_backing(view, &mut memory).unwrap();
        assert_eq!(table.logical_dirty_page_count(0), 1);

        // Restore zeroes the count.
        let restore_view = table.create_slot_view(0).unwrap();
        #[cfg(not(feature = "e07-lifetime-retain"))]
        table.restore_retired_backing(0, 7, restore_view).unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        table.test_cold_reactivate_retained(&mut memory, 0, restore_view, None);
        assert_eq!(
            table.logical_dirty_page_count(0),
            0,
            "restore resolves the dirty pages from artifact"
        );
    }
}

#[cfg(all(test, feature = "e07-lifetime-retain"))]
mod lifetime_tests {
    use super::*;

    fn retired() -> (MemoryViewTable, GuestMemory, u32, u32, u32) {
        let mut table = MemoryViewTable::new();
        table.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 8,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let view = table.create_slot_view(0).unwrap();
        let (span, _) = table.alloc_zero_span(2).unwrap();
        let page = table.span_backend_page(span).unwrap().0;
        let alias = table.adopt_backend_span(page, 2).unwrap();
        table
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();
        memory
            .store_word(page * MEMORY_PAGE_SIZE, 0xa5000042)
            .unwrap();
        table.retire_view_backing(view, &mut memory).unwrap();
        assert!(table.resolve_view(view).is_none());
        (table, memory, span, alias, page)
    }

    fn denied(table: &mut MemoryViewTable, span: u32, alias: u32, page: u32) {
        for handle in [span, alias] {
            assert!(table.drop_span(handle).is_err());
            assert!(table.retain_span(handle).is_err());
            assert!(table.zero_span(handle, 0, 1).is_err());
            assert!(table.clone_span(handle, 0, 1).is_err());
            assert!(
                table
                    .bind_global(0x4000, 1, handle, 0, PAGE_R | PAGE_W)
                    .is_err()
            );
        }
        assert!(table.adopt_backend_span(page, 1).is_err());
        assert!(table.write_permit(0, page).is_err());
    }

    #[test]
    fn g5_retain_restore_moves_ownership_and_preserves_real_bytes() {
        let (mut table, memory, span, alias, page) = retired();
        let old_id = table.slot_backing_ids[&0];
        let frozen = table.slot_backings[&0].frozen_dirty_pages_by_member.clone();
        denied(&mut table, span, alias, page);
        let new_view = table.create_slot_view(0).unwrap();
        assert!(table.restore_retired_backing(0, 7, new_view).is_err());
        table.lifetime_archive(0, Some(new_view)).unwrap();
        denied(&mut table, span, alias, page);
        assert_eq!(
            table.lifetime_history[&old_id]
                .1
                .frozen_dirty_pages_by_member,
            frozen
        );
        let (fresh, _) = table.alloc_zero_span(2).unwrap();
        table
            .bind_global(0x4000, 2, fresh, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(new_view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, new_view).unwrap();
        assert_ne!(table.slot_backing_ids[&0], old_id);
        assert_ne!(table.span_backend_page(fresh).unwrap().0, page);
        assert_eq!(
            memory.load_word(page * MEMORY_PAGE_SIZE).unwrap(),
            0xa5000042
        );
        assert_eq!(table.backend_private_owners[&page].backing_id, old_id);
        assert_eq!(table.lifetime_history.len(), 1);
        table.reclaim_all();
        assert!(table.lifetime_history.is_empty());
        assert!(table.backend_private_owners.is_empty());
    }

    #[test]
    fn g5_retain_replace_and_pressure_cannot_evict_history() {
        let (mut table, memory, span, alias, page) = retired();
        table.set_eviction_watermarks(1, 0).unwrap();
        assert!(table.needs_eviction().is_none());
        assert!(table.evict_retired_backing(0).is_err());
        assert!(table.alloc_zero_span(7).is_err());
        table.replace_retired_backing(0).unwrap();
        assert!(table.backing_identity(0).is_none());
        denied(&mut table, span, alias, page);
        assert!(table.alloc_zero_span(7).is_err());
        assert_eq!(table.lifetime_history.len(), 1);
        assert_eq!(table.retired_resident_bytes(), 2 * MEMORY_PAGE_SIZE);
        assert_eq!(
            memory.load_word(page * MEMORY_PAGE_SIZE).unwrap(),
            0xa5000042
        );
        // The Slot is free while the previous backing remains physically owned.
        let view = table.create_slot_view(0).unwrap();
        let (new_span, _) = table.alloc_zero_span(2).unwrap();
        table
            .bind_global(0x4000, 2, new_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 99, view).unwrap();
        assert_ne!(table.span_backend_page(new_span).unwrap().0, page);
    }

    #[test]
    fn g5_retain_failed_candidate_leaves_published_owner_intact() {
        let (table, memory, _, _, page) = retired();
        let old_id = table.slot_backing_ids[&0];
        let mut candidate = table.clone();
        candidate.replace_retired_backing(0).unwrap();
        assert!(candidate.alloc_zero_span(7).is_err());
        drop(candidate);
        assert_eq!(table.slot_backing_ids[&0], old_id);
        assert!(table.lifetime_history.is_empty());
        assert!(table.lifetime_is_pinned(0));
        assert_eq!(
            memory.load_word(page * MEMORY_PAGE_SIZE).unwrap(),
            0xa5000042
        );
    }
}

#[cfg(all(test, feature = "e07-lifetime"))]
#[path = "g5_p2_view_tests.rs"]
mod lifetime_p2_view_tests;
