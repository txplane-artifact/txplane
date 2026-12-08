//! Guest physical memory: dense `Vec` for moderate sizes, two-level sparse pages for large maps.

// Page pointers handed to the hot loops; the crate denies `unsafe_code` everywhere else.
#![allow(unsafe_code)]

const PAGE_SIZE: usize = 4096;

#[cfg(feature = "e07-transport-isolated")]
#[path = "g2_isolated.rs"]
mod isolated;
#[cfg(feature = "e07-transport-isolated")]
pub use isolated::G2Transport;
#[cfg(feature = "e07-transport-isolated")]
pub(crate) use isolated::g2_static_transport_name;

// Binds only the physical storage lifetime. GuestVA permissions and static code proofs are independent.
#[cfg(any(test, feature = "software-fetch-cache"))]
static NEXT_BACKING_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(any(test, feature = "software-fetch-cache"))]
fn fresh_backing_id() -> u64 {
    NEXT_BACKING_ID
        .fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |value| value.checked_add(1),
        )
        .expect("guest backing identity exhausted")
}
/// Prefer a flat buffer up to this size (fib / Linux ELF benches).
const DENSE_MAX_BYTES: usize = 512 * 1024 * 1024;

/// 10+10 bits of page index → full 4 GiB / 4 KiB coverage without hashing.
const L1_BITS: u32 = 10;
const L2_BITS: u32 = 10;
const L1_SIZE: usize = 1 << L1_BITS;
const L2_SIZE: usize = 1 << L2_BITS;

type PageBox = Box<[u8; PAGE_SIZE]>;
pub type SharedPage = std::sync::Arc<[u8; PAGE_SIZE]>;

/// Physical page locations cached for one execution loop carry neither GuestVA permissions nor static code proofs.
#[derive(Default)]
#[cfg(any(test, feature = "software-fetch-cache"))]
pub(crate) struct SharedFetchPageCache {
    identity: (u64, u64),
    index: u32,
    page: Option<SharedPage>,
}
// Every frozen backing keeps the resolved address of its immutable allocation.
// Only write faults and lifecycle operations inspect which owner keeps it alive.
#[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
mod frozen_page {
    use super::{PageBox, SharedPage, PAGE_SIZE, securely_zero_bytes};
    use std::{ptr::NonNull, sync::Arc};

    #[derive(Clone, Debug)]
    pub(super) enum Owner {
        Shared(SharedPage),
        #[cfg(feature = "e07-object-source")]
        Ledger(SharedPage),
        Protected(Arc<PageBox>),
    }

    #[repr(C)]
    #[derive(Debug)]
    pub(super) struct FrozenPage {
        data: NonNull<[u8; PAGE_SIZE]>,
        owner: Owner,
    }
    impl FrozenPage {
        pub(super) fn new(owner: Owner) -> Self {
            let bytes = match &owner {
                Owner::Shared(bytes) => bytes.as_ref(),
                #[cfg(feature = "e07-object-source")]
                Owner::Ledger(bytes) => bytes.as_ref(),
                Owner::Protected(bytes) => bytes.as_ref().as_ref(),
            };
            Self { data: NonNull::from(bytes), owner }
        }
        pub(super) fn owner(&self) -> &Owner { &self.owner }
        pub(super) fn into_owner(self) -> Owner { self.owner }
        pub(super) fn scrub_exclusively_owned(&mut self) {
            if let Owner::Protected(page) = &mut self.owner
                && let Some(bytes) = Arc::get_mut(page)
            {
                securely_zero_bytes(bytes.as_mut_slice());
                self.data = NonNull::from(bytes.as_ref());
            }
        }
    }
    impl Clone for FrozenPage {
        fn clone(&self) -> Self { Self::new(self.owner.clone()) }
    }
    impl AsRef<[u8; PAGE_SIZE]> for FrozenPage {
        #[inline(always)]
        fn as_ref(&self) -> &[u8; PAGE_SIZE] {
            // SAFETY: while this handle is shared its owner pins read-only data.
            // A write consumes the handle; another live owner forces a split.
            unsafe { self.data.as_ref() }
        }
    }
    // SAFETY: each constructible owner is a thread-safe Arc that keeps the
    // addressed memory live. Scrubbing needs exclusive access and a sole owner.
    unsafe impl Send for FrozenPage {}
    unsafe impl Sync for FrozenPage {}
}
#[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
use frozen_page::{FrozenPage, Owner as FrozenOwner};

#[derive(Debug, Clone)]
enum SparsePage {
    Private(PageBox),
    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    Frozen(FrozenPage),
    #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
    Shared(SharedPage),
    #[cfg(all(feature = "e07-object-source", not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))))]
    PrivateSource(SharedPage),
}

impl SparsePage {
    #[inline(always)]
    fn immutable(&self) -> Option<&SharedPage> {
        #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
        if let Self::Frozen(page) = self && let FrozenOwner::Shared(owner) = page.owner() {
            return Some(owner);
        }
        #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
        if let Self::Shared(page) = self { return Some(page); }
        None
    }
}
type L2Table = Box<[Option<SparsePage>; L2_SIZE]>;

#[cfg(not(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
#[cfg_attr(feature = "outline-page-allocation", inline(never))]
#[cfg_attr(not(feature = "outline-page-allocation"), inline(always))]
fn new_l2_table() -> L2Table {
    Box::new(std::array::from_fn(|_| None))
}

#[cfg(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
#[cold]
#[inline(never)]
fn new_l2_table() -> L2Table {
    std::iter::repeat_with(|| None)
        .take(L2_SIZE)
        .collect::<Box<[_]>>()
        .try_into()
        .unwrap_or_else(|_| unreachable!("L2 has exactly L2_SIZE entries"))
}

#[derive(Debug, Clone)]
struct SparsePages {
    l1: Box<[Option<L2Table>; L1_SIZE]>,
}

impl SparsePages {
    fn new() -> Self {
        Self {
            l1: Box::new(std::array::from_fn(|_| None)),
        }
    }

    #[inline(always)]
    fn split(page: u32) -> (usize, usize) {
        let hi = (page >> L2_BITS) as usize;
        let lo = (page as usize) & (L2_SIZE - 1);
        (hi, lo)
    }

    #[inline(always)]
    fn entry(&self, page: u32) -> Option<&SparsePage> {
        let (hi, lo) = Self::split(page);
        self.l1.get(hi)?.as_ref()?.get(lo)?.as_ref()
    }

    #[inline(always)]
    fn get(&self, page: u32) -> Option<&[u8; PAGE_SIZE]> {
        self.entry(page).map(|entry| match entry {
            SparsePage::Private(bytes) => bytes.as_ref(),
            #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
            SparsePage::Frozen(page) => page.as_ref(),
            #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
            SparsePage::Shared(bytes) => bytes.as_ref(),
            #[cfg(all(feature = "e07-object-source", not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))))]
            SparsePage::PrivateSource(source) => source.as_ref(),
        })
    }

    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    #[inline(always)]
    fn arm_cow_page(&mut self, index: u32) {
        let (hi, lo) = Self::split(index);
        let slot = &mut self.l1[hi].as_mut().expect("preflighted table")[lo];
        match slot {
            Some(SparsePage::Private(_)) => {
                let Some(SparsePage::Private(page)) = slot.take() else { unreachable!() };
                #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                crate::e07_transport::add("cow_metadata_allocations", 1);
                *slot = Some(SparsePage::Frozen(FrozenPage::new(FrozenOwner::Protected(std::sync::Arc::new(page)))));
            }
            Some(SparsePage::Frozen(page)) if !matches!(page.owner(), FrozenOwner::Shared(_)) => {}
            _ => unreachable!("preflighted writable page"),
        }
    }

    #[cfg(feature = "e07-object-source")]
    fn materialize_ledger(source: &SharedPage) -> PageBox {
        #[cfg(feature = "e07-phase-timing")]
        let _phase = crate::e07_phase::span(crate::e07_phase::Kind::SourceMaterialization);
        #[cfg(all(feature = "e07-transport", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
        {
            crate::e07_transport::add("source_first_write_pages", 1);
            crate::e07_transport::add("source_first_write_bytes", PAGE_SIZE as u64);
            if crate::e07_transport::transport_name() == "ipc-cow-rw" {
                crate::e07_transport::add("cow_first_write_pages", 1);
                crate::e07_transport::add("cow_split_pages", 1);
            }
        }
        Box::new(**source)
    }

    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    #[cold]
    #[inline(never)]
    fn writable_on_first_access(entry: &mut Option<SparsePage>) -> Result<&mut PageBox, String> {
        let private = match entry.take() {
            None => Box::new([0; PAGE_SIZE]),
            Some(SparsePage::Private(_)) => unreachable!("ordinary writes stay in the caller"),
            Some(SparsePage::Frozen(source)) => match source.into_owner() {
            FrozenOwner::Shared(owner) => {
                *entry = Some(SparsePage::Frozen(FrozenPage::new(FrozenOwner::Shared(owner))));
                return Err("immutable shared backend page cannot be written".into());
            }
            #[cfg(feature = "e07-object-source")]
            FrozenOwner::Ledger(bytes) => Self::materialize_ledger(&bytes),
            FrozenOwner::Protected(backing) => {
                #[cfg(feature = "e07-phase-timing")]
                let _phase = crate::e07_phase::span(crate::e07_phase::Kind::CowFirstWrite);
                #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                {
                    crate::e07_transport::add("cow_ownership_checks", 1);
                    crate::e07_transport::add("cow_first_write_pages", 1);
                }
                match std::sync::Arc::try_unwrap(backing) {
                    Ok(page) => {
                        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                        crate::e07_transport::add("cow_unique_pages", 1);
                        page
                    }
                    Err(shared) => {
                        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                        crate::e07_transport::add("cow_split_pages", 1);
                        shared.as_ref().clone()
                    }
                }
            }
            },
        };
        // The payload was moved or copied once before publishing its writable state.
        let SparsePage::Private(bytes) = entry.insert(SparsePage::Private(private)) else { unreachable!() };
        Ok(bytes)
    }

    #[cfg(all(feature = "e07-object-source", not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))))]
    #[cold]
    #[inline(never)]
    fn writable_on_first_access(entry: &mut Option<SparsePage>) -> Result<&mut PageBox, String> {
        let bytes = match entry {
            None => Box::new([0; PAGE_SIZE]),
            Some(SparsePage::PrivateSource(source)) => Self::materialize_ledger(source),
            Some(SparsePage::Shared(_)) => return Err("immutable shared backend page cannot be written".into()),
            Some(SparsePage::Private(_)) => unreachable!("private writes complete in the caller"),
        };
        let SparsePage::Private(bytes) = entry.insert(SparsePage::Private(bytes)) else { unreachable!() };
        Ok(bytes)
    }

    #[cfg(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    #[inline(always)]
    fn get_or_alloc(&mut self, page: u32) -> Result<&mut PageBox, String> {
        let (hi, lo) = Self::split(page);
        match &mut self.l1[hi] {
            Some(table) => match &mut table[lo] {
                Some(SparsePage::Private(page)) => Ok(page),
                entry => Self::writable_on_first_access(entry),
            },
            missing => Self::allocate_table_and_page(missing, lo),
        }
    }

    #[cfg(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    #[cold]
    #[inline(never)]
    fn allocate_table_and_page(slot: &mut Option<L2Table>, lo: usize) -> Result<&mut PageBox, String> {
        let table = slot.insert(new_l2_table());
        Self::writable_on_first_access(&mut table[lo])
    }

    #[cfg(not(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
    #[inline(always)]
    fn get_or_alloc(&mut self, page: u32) -> Result<&mut PageBox, String> {
        let (hi, lo) = Self::split(page);
        let l2 = self.l1[hi].get_or_insert_with(new_l2_table);
        let entry = &mut l2[lo];
        let slot = entry.get_or_insert_with(|| SparsePage::Private(Box::new([0u8; PAGE_SIZE])));
        match slot {
            SparsePage::Private(bytes) => Ok(bytes),
            SparsePage::Shared(_) => Err("immutable shared backend page cannot be written".into()),
        }
    }

    /// Overwrite every resident page before releasing its allocation.
    fn zero_and_release(&mut self) {
        for table in self.l1.iter_mut().filter_map(Option::as_mut) {
            for page in table.iter_mut().filter_map(Option::as_mut) {
                #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                if let SparsePage::Frozen(page) = page {
                    page.scrub_exclusively_owned();
                }
                if let SparsePage::Private(page) = page {
                    securely_zero_bytes(page.as_mut_slice());
                    #[cfg(feature = "workload-measurement")]
                    super::host_cost::count("reclaim.private_released_bytes", PAGE_SIZE);
                }
            }
        }
        *self = Self::new();
    }
}

#[derive(Debug, Clone)]
enum Backend {
    Dense(Vec<u8>),
    Sparse(SparsePages),
}

/// Byte-addressable guest memory covering `[0, size)`.
#[derive(Debug)]
pub struct GuestMemory {
    #[cfg(feature = "e06-transport")]
    pub(crate) transport: super::e06_transport::Buffers,
    #[cfg(feature = "e07-transport")]
    pub(crate) g2_last_view: Option<u32>,
    #[cfg(feature = "e07-transport")]
    g2_prepared: std::collections::BTreeMap<
        u32,
        (
            std::sync::Arc<super::memory_view::PreparedObjectPageList>,
            usize,
        ),
    >,
    backend: Backend,
    #[cfg(any(test, feature = "software-fetch-cache"))]
    backing_id: u64,
    #[cfg(any(test, feature = "software-fetch-cache"))]
    backing_generation: u64,
    /// Host-backend dirty log, one bit per physical page.
    ///
    /// TxPlane's interpreter only performs ordinary backend writes; it does not
    /// maintain slot dirty state in the RV32 instruction path.  The lifecycle
    /// layer filters this physical log by trusted backing ownership when it
    /// resets or harvests a slot.
    dirty_words: Vec<u64>,
    /// Logical address-space size in bytes.
    pub size: usize,
}

impl Clone for GuestMemory {
    fn clone(&self) -> Self {
        Self {
            #[cfg(feature = "e06-transport")]
            transport: self.transport.clone(),
            #[cfg(feature = "e07-transport")]
            g2_last_view: self.g2_last_view,
            #[cfg(feature = "e07-transport")]
            g2_prepared: Default::default(),
            backend: self.backend.clone(),
            #[cfg(any(test, feature = "software-fetch-cache"))]
            backing_id: fresh_backing_id(),
            #[cfg(any(test, feature = "software-fetch-cache"))]
            backing_generation: 0,
            dirty_words: self.dirty_words.clone(),
            size: self.size,
        }
    }
}

impl GuestMemory {
    #[cfg(feature = "test-support")]
    pub(crate) fn diagnostic_nonzero_bytes(&self) -> u64 {
        let count = |bytes: &[u8]| bytes.iter().filter(|b| **b != 0).count() as u64;
        match &self.backend {
            Backend::Dense(bytes) => count(bytes),
            Backend::Sparse(pages) => pages
                .l1
                .iter()
                .flatten()
                .flat_map(|t| t.iter().flatten())
                .map(|p| match p {
                    SparsePage::Private(b) => count(b.as_ref()),
                    #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
                    SparsePage::Shared(b) => count(b.as_ref()),
                    #[cfg(all(feature = "e07-object-source", not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))))]
                    SparsePage::PrivateSource(bytes) => count(bytes.as_ref()),
                    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                    SparsePage::Frozen(page) => count(page.as_ref()),
                })
                .sum(),
        }
    }

    #[cfg(any(test, feature = "software-fetch-cache"))]
    #[inline(always)]
    pub(crate) fn load_instruction_word_cached(
        &self,
        address: u32,
        cache: &mut SharedFetchPageCache,
    ) -> Result<u32, String> {
        self.in_range(address, 4)?;
        let offset = Self::page_off(address);
        if offset > PAGE_SIZE - 4 || self.is_dense() {
            return self.load_word(address);
        }
        let index = Self::page_index(address);
        let identity = self.backing_identity();
        if cache.identity != identity || cache.index != index {
            cache.page = self.shared_page(index);
            cache.identity = identity;
            cache.index = index;
        }
        if let Some(page) = &cache.page {
            return Ok(u32::from_le_bytes([
                page[offset],
                page[offset + 1],
                page[offset + 2],
                page[offset + 3],
            ]));
        }
        // Private pages use the original read path. Caching whether a page is absent or private stores neither
        // bytes nor authorization.
        self.load_word(address)
    }

    #[cfg(any(test, feature = "software-fetch-cache"))]
    #[inline(always)]
    pub(crate) fn backing_identity(&self) -> (u64, u64) {
        (self.backing_id, self.backing_generation)
    }

    #[cfg(any(test, feature = "software-fetch-cache"))]
    fn invalidate_backing_positions(&mut self) {
        if let Some(next) = self.backing_generation.checked_add(1) {
            self.backing_generation = next;
        } else {
            self.backing_id = fresh_backing_id();
            self.backing_generation = 0;
        }
    }
    #[inline(always)]
    pub fn is_shared_page(&self, page: u32) -> bool {
        matches!(&self.backend, Backend::Sparse(pages) if pages.entry(page).and_then(SparsePage::immutable).is_some())
    }

    /// A fresh sparse backing page reads as zero and allocates on first write.
    /// This describes backing only: callers must still validate VA permissions.
    #[cfg(test)]
    pub(crate) fn is_unmaterialized_page(&self, page: u32) -> bool {
        (page as u64 + 1) * PAGE_SIZE as u64 <= self.logical_len() as u64
            && matches!(&self.backend, Backend::Sparse(pages) if pages.entry(page).is_none())
    }

    pub(crate) fn shared_page(&self, page: u32) -> Option<SharedPage> {
        match &self.backend {
            Backend::Sparse(pages) => pages.entry(page).and_then(SparsePage::immutable).cloned(),
            _ => None,
        }
    }

    /// Only an in-range absent sparse page is known zero without reading bytes.
    /// Dense and materialized pages must retain the normal import path.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn is_implicit_zero_page(&self, page: u32) -> bool {
        (page as u64 + 1) * PAGE_SIZE as u64 <= self.size as u64
            && matches!(&self.backend, Backend::Sparse(pages) if pages.entry(page).is_none())
    }

    #[cfg(feature = "e07-object-source")]
    pub(crate) fn private_source_page(&self, page: u32) -> Option<SharedPage> {
        match &self.backend {
            Backend::Sparse(pages) => match pages.entry(page) {
                #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                Some(SparsePage::Frozen(page)) => match page.owner() { FrozenOwner::Ledger(source) => Some(source.clone()), _ => None },
                #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
                Some(SparsePage::PrivateSource(source)) => Some(source.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Install a logical private clone without copying its immutable source.
    /// Used for object CLONE and scratch publication, never to grant permissions.
    #[cfg(feature = "e07-object-source")]
    pub(crate) fn adopt_private_source(&mut self, index: u32, source: SharedPage) -> Result<(), String> {
        let address = index.checked_mul(PAGE_SIZE as u32).ok_or("page offset overflow")?;
        self.writable_range(address, PAGE_SIZE)?;
        #[cfg(feature = "e07-transport")]
        self.g2_invalidate_page(index);
        let Backend::Sparse(pages) = &mut self.backend else {
            return Err("private source requires sparse memory".into());
        };
        let (hi, lo) = SparsePages::split(index);
        let slot = &mut pages.l1[hi].get_or_insert_with(new_l2_table)[lo];
        if let Some(SparsePage::Private(old)) = slot.as_mut() {
            securely_zero_bytes(old.as_mut_slice());
        }
        #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
        { *slot = Some(SparsePage::Frozen(FrozenPage::new(FrozenOwner::Ledger(source)))); }
        #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
        { *slot = Some(SparsePage::PrivateSource(source)); }
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        Ok(())
    }

    /// Publish a host-owned immutable page without copying; direct writes fail.
    pub fn adopt_shared_page(&mut self, index: u32, page: SharedPage) -> Result<(), String> {
        let start = usize::try_from(index)
            .map_err(|_| "page index overflow")?
            .checked_mul(PAGE_SIZE)
            .ok_or("page offset overflow")?;
        if start
            .checked_add(PAGE_SIZE)
            .is_none_or(|end| end > self.size)
        {
            return Err("shared page out of range".into());
        }
        #[cfg(feature = "e07-transport")]
        self.g2_invalidate_page(index);
        let Backend::Sparse(pages) = &mut self.backend else {
            return Err("shared backing requires sparse memory".into());
        };
        if pages.get(index).is_some() {
            return Err("shared backing would replace a live page".into());
        }
        let (hi, lo) = SparsePages::split(index);
        let table = pages.l1[hi].get_or_insert_with(new_l2_table);
        #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
        { table[lo] = Some(SparsePage::Frozen(FrozenPage::new(FrozenOwner::Shared(page)))); }
        #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
        { table[lo] = Some(SparsePage::Shared(page)); }
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        Ok(())
    }

    /// Keep experiment projection/transport code out of CONTEXT's common commit
    /// path, including under fat LTO. Every artifact calls the same static entry;
    /// the selected transport is still compiled, never selected at runtime.
    #[cfg(feature = "e07-transport")]
    #[inline(never)]
    #[unsafe(link_section = ".text.e07_g2_boundary")]
    pub(crate) fn g2_enter(
        &mut self,
        views: &mut super::memory_view::MemoryViewTable,
        view: u32,
        _packet_len: u32,
    ) -> Result<(), String> {
        let crossing = self.g2_last_view.is_some_and(|previous| previous != view);
        // Include the direct path's view lookup and dispatch. Initial root entry carries no IPC object.
        #[cfg(feature = "e07-phase-timing")]
        let _crossing = crossing.then(|| crate::e07_phase::span(crate::e07_phase::Kind::Crossing));
        #[cfg(feature = "e07-transport-isolated")]
        let needs_pages = crossing && isolated::needs_page_list();
        #[cfg(not(feature = "e07-transport-isolated"))]
        let needs_pages = crossing && cfg!(any(feature = "e07-ipc-copy", feature = "e07-ipc-cow-rw"));

        // CallGate has validated the target and its authority. Only a physical
        // page operation needs the additional backing preflight.
        let plan = if needs_pages {
            Some(self.g2_page_plan(views, view)?)
        } else {
            if !views.contains_view(view) {
                return Err("G2 object projection rejected: InvalidView".into());
            }
            None
        };
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let authority = views
            .g2_object_authority()
            .map_err(|error| format!("G2 authority projection rejected: {error:?}"))?;
        let ranges = plan.as_ref().map_or(&[][..], |p| p.ranges.as_slice());
        self.g2_transport_prepared(ranges, view)?;
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_transport::authority(view, &authority, crossing);
            crate::e07_transport::parameters_entered(view, _packet_len);
        }
        Ok(())
    }

    #[cfg(feature = "e07-transport")]
    pub(super) fn g2_page_plan(
        &mut self,
        views: &mut super::memory_view::MemoryViewTable,
        view: u32,
    ) -> Result<std::sync::Arc<super::memory_view::PreparedObjectPageList>, String> {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let preparation = crate::opt008_probe::span("prepare_calls");
        #[cfg(feature = "e07-phase-timing")]
        let _phase = crate::e07_phase::span(crate::e07_phase::Kind::BoundaryPreparation);
        let ranges = views
            .prepared_object_pages(view)
            .map_err(|error| format!("G2 object projection rejected: {error:?}"))?;
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        drop(preparation);
        self.g2_prepare(views, &ranges)?;
        Ok(ranges)
    }

    // Backing events revoke only plans containing the affected page. Copy and
    // CoW transport replace an existing page with another valid page and retain
    // these extent facts; authority is always checked against MemoryView first.
    #[cfg(feature = "e07-transport")]
    fn g2_invalidate_page(&mut self, page: u32) {
        self.g2_prepared.retain(|_, (plan, _)| {
            plan.ranges
                .binary_search_by_key(&page, |(a, _)| *a / PAGE_SIZE as u32)
                .is_err()
        });
    }

    #[cfg(feature = "e07-transport")]
    fn g2_validate_ranges(&self, ranges: &[(u32, u32)]) -> Result<(), String> {
        if ranges.is_empty() {
            return Ok(());
        }
        let Backend::Sparse(pages) = &self.backend else {
            return Err("G2 requires sparse backing".into());
        };
        for &(address, len) in ranges {
            if len != PAGE_SIZE as u32 || address % len != 0 {
                return Err("G2 object transport requires isolated pages".into());
            }
            self.in_range(address, PAGE_SIZE)?;
            match pages.entry(address / len) {
                None => return Err("G2 object transport source absent".into()),
                #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                Some(page) if page.immutable().is_some() => {
                    return Err("immutable shared backend range cannot be written".into());
                }
                Some(_) => {}
            }
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::opt008_probe::count("physical_preflight_pages", ranges.len() as u64);
        Ok(())
    }

    #[cfg(feature = "e07-transport")]
    fn g2_prepare(
        &mut self,
        views: &super::memory_view::MemoryViewTable,
        plan: &std::sync::Arc<super::memory_view::PreparedObjectPageList>,
    ) -> Result<(), String> {
        // g2_enter just obtained this checked plan, with no mutation between
        // preparation and consumption. Do not repeat the object generation walk.
        debug_assert!(views.prepared_is_current(plan));
        if self
            .g2_prepared
            .get(&plan.view)
            .is_some_and(|(p, size)| p.generation == plan.generation && *size == self.size)
        {
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::opt008_probe::count("physical_preflight_hits", 1);
            return Ok(());
        }
        self.g2_validate_ranges(&plan.ranges)?;
        self.g2_prepared
            .retain(|_, (p, _)| views.prepared_is_current(p));
        self.g2_prepared
            .insert(plan.view, (std::sync::Arc::clone(plan), self.size));
        Ok(())
    }

    /// Unprepared test entry retains the complete fail-closed preflight. The
    /// production gate consumes a current plan plus live physical extent facts.
    #[cfg(all(test, feature = "e07-transport"))]
    pub(crate) fn g2_transport(&mut self, ranges: &[(u32, u32)], view: u32) -> Result<(), String> {
        if self.g2_last_view.is_some_and(|old| old != view) {
            self.g2_validate_ranges(ranges)?;
        }
        self.g2_transport_prepared(ranges, view)
    }

    /// G2: atomically replace physical buffers after the normal CONTEXT checks.
    #[cfg(feature = "e07-transport")]
    #[inline(never)]
    #[unsafe(link_section = ".text.e07_g2_boundary")]
    fn g2_transport_prepared(&mut self, ranges: &[(u32, u32)], view: u32) -> Result<(), String> {
        #[cfg(feature = "e07-phase-timing")]
        let _phase = crate::e07_phase::span(crate::e07_phase::Kind::Transport);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _clock = crate::e07_transport::clock();
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_transport::track(view);
        let crossing = self.g2_last_view.is_some_and(|old| old != view);
        if crossing {
            #[cfg(feature = "e07-transport-isolated")]
            isolated::apply(self, ranges, view)?;
            #[cfg(feature = "e07-ipc-copy")]
            if !ranges.is_empty() {
                // One bulk clone per page, no extra intermediate buffer. The
                // copied allocation becomes the actual receiver backing; the
                // logical page identity preserves dirty/effect provenance.
                #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                {
                    crate::opt008_probe::count("transport_temporary_vec_allocations", 1);
                    crate::opt008_probe::count("transport_page_allocations", ranges.len() as u64);
                }
                let copies: Vec<_> = ranges
                    .iter()
                    .map(|&(address, _)| {
                        let copy = self.copy_page(address / PAGE_SIZE as u32);
                        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                        {
                            crate::e07_transport::add("ipc_copy_bytes", PAGE_SIZE as u64);
                            #[cfg(feature = "e07-object-source")]
                            if self.private_source_page(address / PAGE_SIZE as u32).is_some() {
                                // This copy also materializes the first receiver;
                                // a subset of ipc_copy_bytes, never added twice.
                                crate::e07_transport::add("source_transport_copy_bytes", PAGE_SIZE as u64);
                            }
                        }
                        (
                            address / PAGE_SIZE as u32,
                            copy,
                        )
                    })
                    .collect();
                let Backend::Sparse(pages) = &mut self.backend else {
                    unreachable!()
                };
                for (index, copy) in copies {
                    let (hi, lo) = SparsePages::split(index);
                    let slot = &mut pages.l1[hi].as_mut().unwrap()[lo];
                    if let Some(SparsePage::Private(old)) = slot.as_mut() {
                        securely_zero_bytes(old.as_mut_slice());
                    }
                    *slot = Some(SparsePage::Private(copy));
                }
                #[cfg(any(test, feature = "software-fetch-cache"))]
                self.invalidate_backing_positions();
            }
            #[cfg(feature = "e07-ipc-cow-rw")]
            if !ranges.is_empty() {
                let Backend::Sparse(pages) = &mut self.backend else {
                    unreachable!()
                };
                for &(address, _) in ranges {
                    pages.arm_cow_page(address / PAGE_SIZE as u32);
                }
            }
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                crate::e07_transport::add("crossings", 1);
                crate::e07_transport::add("transport_operation_pages", ranges.len() as u64);
                #[cfg(feature = "e07-ipc-cow-rw")]
                crate::e07_transport::add("cow_armed_pages", ranges.len() as u64);
                crate::e07_transport::peak(
                    "peak_transport_extra_pages",
                    if cfg!(feature = "e07-ipc-copy") {
                        ranges.len() as u64
                    } else {
                        0
                    },
                );
                crate::e07_transport::event(view, ranges);
            }
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_transport::resume(view);
        self.g2_last_view = Some(view);
        Ok(())
    }

    pub(crate) fn writable_range(&self, address: u32, len: usize) -> Result<(), String> {
        self.in_range(address, len)?;
        if len != 0 {
            let last = ((u64::from(address) + len as u64 - 1) / PAGE_SIZE as u64) as u32;
            if (address / PAGE_SIZE as u32..=last).any(|page| self.is_shared_page(page)) {
                return Err("immutable shared backend range cannot be written".into());
            }
        }
        Ok(())
    }
    pub fn new(size: usize) -> Self {
        let backend = if size > 0 && size <= DENSE_MAX_BYTES {
            Backend::Dense(vec![0u8; size])
        } else {
            Backend::Sparse(SparsePages::new())
        };
        Self::with_backend(size, backend)
    }

    /// Build a sparse guest memory regardless of logical size.
    ///
    /// Used by the memory transaction commit to stage only the pages a batch
    /// touches, so a shadow commit never copies the full resident backing —
    /// including every clean page (AD-3/AD-5 forbid that shallow-copy pattern).
    fn with_backend(size: usize, backend: Backend) -> Self {
        let page_count = size.saturating_add(PAGE_SIZE - 1) / PAGE_SIZE;
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        let dirty_words = vec![0; page_count.saturating_add(63) / 64];
        #[cfg(feature = "g5-metadata-diagnostics")]
        let dirty_words = if super::metadata_diagnostics::in_scope("staging_new") {
            let n = page_count.saturating_add(63) / 64;
            super::metadata_diagnostics::measure("m3.initial_zero_alloc", n, n * 8, || vec![0; n])
        } else {
            vec![0; page_count.saturating_add(63) / 64]
        };
        Self::with_backend_and_dirty_words(size, backend, dirty_words)
    }

    fn with_backend_and_dirty_words(size: usize, backend: Backend, dirty_words: Vec<u64>) -> Self {
        Self {
            #[cfg(feature = "e06-transport")]
            transport: Default::default(),
            #[cfg(feature = "e07-transport")]
            g2_last_view: None,
            #[cfg(feature = "e07-transport")]
            g2_prepared: Default::default(),
            backend,
            #[cfg(any(test, feature = "software-fetch-cache"))]
            backing_id: fresh_backing_id(),
            #[cfg(any(test, feature = "software-fetch-cache"))]
            backing_generation: 0,
            dirty_words,
            size,
        }
    }

    /// Sparse-only staging memory: page allocations are lazy, so constructing it
    /// never materializes a byte beyond the pages a caller adopts into it.
    pub fn new_sparse(size: usize) -> Self {
        Self::with_backend(size, Backend::Sparse(SparsePages::new()))
    }

    /// Empty sparse pages with an independent snapshot of the current dirty log.
    /// Commit must preserve unrelated dirty bits, but does not need a temporary
    /// zero log that would immediately be replaced by this snapshot.
    pub(crate) fn staging_memory(&self) -> Self {
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        let dirty_words = self.clone_dirty_words();
        #[cfg(feature = "g5-metadata-diagnostics")]
        let dirty_words = self.diagnostic_clone_bitmap("initial");
        Self::with_backend_and_dirty_words(
            self.size,
            Backend::Sparse(SparsePages::new()),
            dirty_words,
        )
    }

    /// Non-destructive snapshot of one physical page's bytes. Unmapped sparse
    /// pages read as zero, matching the interpreter's read semantics.
    pub fn copy_page(&self, page: u32) -> Box<[u8; PAGE_SIZE]> {
        let mut out = Box::new([0u8; PAGE_SIZE]);
        match &self.backend {
            Backend::Dense(mem) => {
                let start = (page as usize).saturating_mul(PAGE_SIZE);
                if start.saturating_add(PAGE_SIZE) <= mem.len() {
                    #[cfg(feature = "page-restore-copy-diagnostics")]
                    {
                        let source: &[u8; PAGE_SIZE] = mem[start..start + PAGE_SIZE]
                            .try_into()
                            .expect("checked fixed page slice");
                        let copy_clock = super::page_restore_copy_diagnostics::payload_clock();
                        std::hint::black_box::<&mut [u8; PAGE_SIZE]>(out.as_mut())
                            .copy_from_slice(std::hint::black_box::<&[u8; PAGE_SIZE]>(source));
                        std::hint::black_box(&out);
                        super::page_restore_copy_diagnostics::payload_done(copy_clock);
                    }
                    #[cfg(not(feature = "page-restore-copy-diagnostics"))]
                    out.copy_from_slice(&mem[start..start + PAGE_SIZE]);
                    #[cfg(feature = "workload-measurement")]
                    super::host_cost::count("copy.page_snapshot_bytes", PAGE_SIZE);
                }
            }
            Backend::Sparse(pages) => {
                if let Some(existing) = pages.get(page) {
                    #[cfg(feature = "page-restore-copy-diagnostics")]
                    {
                        let copy_clock = super::page_restore_copy_diagnostics::payload_clock();
                        std::hint::black_box::<&mut [u8; PAGE_SIZE]>(out.as_mut())
                            .copy_from_slice(std::hint::black_box::<&[u8; PAGE_SIZE]>(existing));
                        std::hint::black_box(&out);
                        super::page_restore_copy_diagnostics::payload_done(copy_clock);
                    }
                    #[cfg(not(feature = "page-restore-copy-diagnostics"))]
                    out.copy_from_slice(&existing[..]);
                    #[cfg(feature = "workload-measurement")]
                    super::host_cost::count("copy.page_snapshot_bytes", PAGE_SIZE);
                }
            }
        }
        out
    }

    /// Clone the host-backend dirty log so a shadow commit can stage dirty-bit
    /// operations without duplicating resident bytes.
    #[cfg(feature = "g5-metadata-diagnostics")]
    pub(crate) fn diagnostic_clone_bitmap(&self, label: &str) -> Vec<u64> {
        super::metadata_diagnostics::bitmap_clone(label, &self.dirty_words)
    }
    #[cfg(feature = "g5-metadata-diagnostics")]
    pub(crate) fn diagnostic_initial_bitmap(&mut self, source: &Self) {
        let next = source.diagnostic_clone_bitmap("initial");
        let old = std::mem::replace(&mut self.dirty_words, next);
        super::metadata_diagnostics::measure(
            "m3.initial_zero_drop",
            old.len(),
            old.len() * 8,
            || drop(old),
        );
    }
    pub fn clone_dirty_words(&self) -> Vec<u64> {
        self.dirty_words.clone()
    }

    /// Overwrite the host-backend dirty log with a version staged by a commit.
    pub fn overwrite_dirty_words(&mut self, words: Vec<u64>) {
        debug_assert_eq!(words.len(), self.dirty_words.len());
        self.dirty_words = words;
    }

    /// Publish a staged dirty log without copying its allocation. Both memories
    /// keep a valid bitmap: the consumed staging memory reclaims the old log.
    /// Call only after all fallible page adoption has succeeded.
    pub(crate) fn publish_dirty_words_from(&mut self, staged: &mut Self) {
        debug_assert_eq!(staged.dirty_words.len(), self.dirty_words.len());
        std::mem::swap(&mut self.dirty_words, &mut staged.dirty_words);
    }

    pub fn logical_len(&self) -> usize {
        self.size
    }

    /// Securely clear every resident byte owned by this VM.
    ///
    /// Dense memory keeps its allocation for a later pooled run, while sparse
    /// memory releases every resident page after overwriting it. Unallocated
    /// sparse pages already read as zero and need no work. Volatile stores keep
    /// the overwrite from being removed as a dead store immediately before a
    /// sparse page is freed.
    pub fn reclaim(&mut self) {
        #[cfg(feature = "e07-transport")]
        {
            self.g2_last_view = None;
            self.g2_prepared.clear();
        }
        #[cfg(feature = "e06-transport")]
        {
            self.transport_discard();
            self.transport = Default::default();
        }
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("reclaim.inclusive_ns");
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        match &mut self.backend {
            Backend::Dense(memory) => securely_zero_bytes(memory),
            Backend::Sparse(pages) => pages.zero_and_release(),
        }
        self.dirty_words.fill(0);
    }

    #[inline(always)]
    pub fn is_dense(&self) -> bool {
        matches!(self.backend, Backend::Dense(_))
    }

    /// Pointer to dense backing store (valid for the lifetime of `self`).
    #[inline(always)]
    pub fn dense_ptr(&self) -> Option<*const u8> {
        match &self.backend {
            Backend::Dense(mem) => Some(mem.as_ptr()),
            Backend::Sparse(_) => None,
        }
    }

    pub const PAGE_SIZE: usize = PAGE_SIZE;

    /// Pointer to a sparse page's bytes, if mapped.
    ///
    /// Heap addresses inside page boxes stay stable for the lifetime of that page.
    #[inline(always)]
    pub fn sparse_page_ptr(&self, page_index: u32) -> Option<*const u8> {
        match &self.backend {
            Backend::Sparse(pages) => pages.get(page_index).map(|p| p.as_ptr() as *const u8),
            Backend::Dense(mem) => {
                let start = (page_index as usize).saturating_mul(PAGE_SIZE);
                if start < mem.len() {
                    Some(unsafe { mem.as_ptr().add(start) })
                } else {
                    None
                }
            }
        }
    }

    /// Mutable pointer to a sparse page, allocating on demand.
    ///
    /// Returns `(ptr, newly_allocated)`.
    #[inline(always)]
    pub fn sparse_page_mut_ptr(&mut self, page_index: u32) -> (*mut u8, bool) {
        match &mut self.backend {
            Backend::Sparse(pages) => {
                let newly = pages.get(page_index).is_none();
                let Ok(page) = pages.get_or_alloc(page_index) else {
                    return (std::ptr::null_mut(), false);
                };
                (page.as_mut_ptr(), newly)
            }
            Backend::Dense(mem) => {
                let start = (page_index as usize).saturating_mul(PAGE_SIZE);
                if start < mem.len() {
                    (unsafe { mem.as_mut_ptr().add(start) }, false)
                } else {
                    (std::ptr::null_mut(), false)
                }
            }
        }
    }

    /// PC value used to signal clean halt (out of bounds for the fetch loop).
    pub fn halt_pc(&self) -> u32 {
        if self.size >= (u32::MAX as usize) {
            u32::MAX
        } else {
            self.size as u32
        }
    }

    #[inline(always)]
    fn in_range(&self, addr: u32, len: usize) -> Result<(), String> {
        let end = (addr as u64).saturating_add(len as u64);
        if end > self.size as u64 {
            return Err(format!(
                "Memory access out of bounds: addr=0x{addr:08X} len={len} size=0x{:X}",
                self.size
            ));
        }
        Ok(())
    }

    #[inline(always)]
    fn page_index(addr: u32) -> u32 {
        addr >> 12
    }

    #[inline(always)]
    fn page_off(addr: u32) -> usize {
        (addr as usize) & (PAGE_SIZE - 1)
    }

    #[inline(always)]
    fn mark_dirty_range(&mut self, addr: u32, len: usize, _slot_id: u32, _epoch: u32) {
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        crate::e07_transport::dirty(addr, len);
        if len == 0 {
            return;
        }
        let first = Self::page_index(addr);
        let last = Self::page_index(addr.wrapping_add((len - 1) as u32));
        for page in first..=last {
            let word = page as usize / 64;
            let bit = page % 64;
            self.dirty_words[word] |= 1u64 << bit;
        }
    }

    /// Whether the host backend observed a write to this physical page since
    /// the last lifecycle reset/harvest.
    #[inline]
    pub fn is_page_dirty(&self, page: u32) -> bool {
        self.dirty_words
            .get(page as usize / 64)
            .is_some_and(|word| word & (1u64 << (page % 64)) != 0)
    }

    /// Reset selected physical dirty bits after a canonical baseline is ready
    /// or a retired generation has been harvested.
    pub fn clear_dirty_pages(&mut self, pages: impl IntoIterator<Item = u32>) {
        for page in pages {
            if let Some(word) = self.dirty_words.get_mut(page as usize / 64) {
                *word &= !(1u64 << (page % 64));
            }
        }
    }

    /// Restore a private bootstrap page to its implicit zero baseline. Sparse
    /// memory allocates backing only on the next write; old bytes are scrubbed
    /// before release. This does not change any virtual permission or view.
    pub(crate) fn reset_zero_page(&mut self, index: u32) -> Result<(), String> {
        let address = index.checked_mul(PAGE_SIZE as u32).ok_or("page overflow")?;
        self.in_range(address, PAGE_SIZE)?;
        if self.is_shared_page(index) {
            return Err("cannot reset immutable shared backing".into());
        }
        #[cfg(feature = "e07-transport")]
        self.g2_invalidate_page(index);
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        match &mut self.backend {
            Backend::Sparse(pages) => {
                let (hi, lo) = SparsePages::split(index);
                if let Some(table) = pages.l1[hi].as_mut() {
                    if let Some(SparsePage::Private(page)) = &mut table[lo] {
                        securely_zero_bytes(page.as_mut_slice());
                    }
                    table[lo] = None;
                }
            }
            Backend::Dense(bytes) => {
                securely_zero_bytes(&mut bytes[address as usize..address as usize + PAGE_SIZE]);
            }
        }
        self.clear_dirty_pages([index]);
        Ok(())
    }

    /// Adopt a caller-owned arena page box at `page_index`, transferring exclusive
    /// ownership of its bytes into this guest memory.
    ///
    /// The sparse backend stores the box by value, preserving its heap address so
    /// a previously derived page pointer stays valid for the lifetime of the page.
    /// The dense backend copies the bytes into its contiguous buffer.
    pub fn adopt_page(
        &mut self,
        page_index: u32,
        page: Box<[u8; PAGE_SIZE]>,
    ) -> Result<(), String> {
        if self.is_shared_page(page_index) {
            return Err("cannot replace immutable shared backing".into());
        }
        #[cfg(feature = "e07-transport")]
        self.g2_invalidate_page(page_index);
        // Invalidate before replacing or freeing the old allocation. Invalidate on failure too, to avoid dangling
        // locations.
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        match &mut self.backend {
            Backend::Sparse(pages) => {
                let (hi, lo) = SparsePages::split(page_index);
                let l2 = pages
                    .l1
                    .get_mut(hi)
                    .ok_or_else(|| format!("adopt_page: page {page_index} is out of range"))?;
                let l2 = l2.get_or_insert_with(new_l2_table);
                l2[lo] = Some(SparsePage::Private(page));
            }
            Backend::Dense(mem) => {
                let start = (page_index as usize).saturating_mul(PAGE_SIZE);
                if start.saturating_add(PAGE_SIZE) > mem.len() {
                    return Err(format!(
                        "adopt_page out of bounds: page=0x{page_index:X} size=0x{:X}",
                        self.size
                    ));
                }
                mem[start..start + PAGE_SIZE].copy_from_slice(&page[..]);
                #[cfg(feature = "workload-measurement")]
                super::host_cost::count("copy.dense_adopt_bytes", PAGE_SIZE);
            }
        }
        Ok(())
    }

    /// Release the page at `page_index`, transferring exclusive ownership of its
    /// bytes back to the caller. An unmapped sparse page yields `None`.
    pub fn release_page(&mut self, page_index: u32) -> Option<Box<[u8; PAGE_SIZE]>> {
        #[cfg(feature = "e07-transport")]
        self.g2_invalidate_page(page_index);
        #[cfg(any(test, feature = "software-fetch-cache"))]
        self.invalidate_backing_positions();
        match &mut self.backend {
            Backend::Sparse(pages) => {
                let (hi, lo) = SparsePages::split(page_index);
                let entry = pages.l1.get_mut(hi)?.as_mut()?.get_mut(lo)?;
                if entry.as_ref().and_then(SparsePage::immutable).is_some() {
                    return None;
                }
                match entry.take()? {
                    SparsePage::Private(p) => Some(p),
                    #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
                    SparsePage::Shared(_) => unreachable!(),
                    #[cfg(all(feature = "e07-object-source", not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))))]
                    SparsePage::PrivateSource(page) => Some(Box::new(*page)),
                    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                    SparsePage::Frozen(page) => match page.into_owner() {
                        FrozenOwner::Shared(_) => unreachable!(),
                        #[cfg(feature = "e07-object-source")]
                        FrozenOwner::Ledger(source) => Some(Box::new(*source)),
                        FrozenOwner::Protected(owner) => Some(std::sync::Arc::try_unwrap(owner)
                            .unwrap_or_else(|other| other.as_ref().clone())),
                    },
                }
            }
            Backend::Dense(mem) => {
                let start = (page_index as usize).saturating_mul(PAGE_SIZE);
                if start.saturating_add(PAGE_SIZE) > mem.len() {
                    return None;
                }
                let mut page = Box::new([0u8; PAGE_SIZE]);
                page.as_mut_slice()
                    .copy_from_slice(&mem[start..start + PAGE_SIZE]);
                mem[start..start + PAGE_SIZE].fill(0);
                #[cfg(feature = "workload-measurement")]
                {
                    super::host_cost::count("copy.dense_release_bytes", PAGE_SIZE);
                    super::host_cost::count("zero.dense_release_bytes", PAGE_SIZE);
                }
                Some(page)
            }
        }
    }

    #[inline(always)]
    pub fn load_byte(&self, addr: u32) -> Result<u8, String> {
        self.in_range(addr, 1)?;
        #[cfg(feature = "e06-transport")]
        if let Some(byte) = self.transport.read(addr) {
            return Ok(byte);
        }
        Ok(match &self.backend {
            Backend::Dense(mem) => mem[addr as usize],
            Backend::Sparse(pages) => {
                let page = Self::page_index(addr);
                let off = Self::page_off(addr);
                pages.get(page).map(|p| p[off]).unwrap_or(0)
            }
        })
    }

    // Preserve scalar-write diagnostics when the single page lookup rejects
    // immutable storage instead of writable_range rejecting it beforehand.
    #[cold]
    fn scalar_write_error(error: String) -> String {
        if error == "immutable shared backend page cannot be written" {
            "immutable shared backend range cannot be written".into()
        } else {
            error
        }
    }

    #[inline(always)]
    pub fn store_byte(&mut self, addr: u32, value: u8) -> Result<(), String> {
        // Transport may intercept writes before get_or_alloc; retain its full
        // preflight. Ordinary single-page stores validate Shared on acquisition.
        #[cfg(feature = "e06-transport")]
        self.writable_range(addr, 1)?;
        #[cfg(not(feature = "e06-transport"))]
        self.in_range(addr, 1)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.write(addr, value) {
            self.mark_dirty_range(addr, 1, 0, 0);
            return Ok(());
        }
        match &mut self.backend {
            Backend::Dense(mem) => mem[addr as usize] = value,
            Backend::Sparse(pages) => {
                let page = Self::page_index(addr);
                let off = Self::page_off(addr);
                pages.get_or_alloc(page).map_err(Self::scalar_write_error)?[off] = value;
            }
        }
        self.mark_dirty_range(addr, 1, 0, 0);
        Ok(())
    }

    #[inline(always)]
    pub fn load_halfword(&self, addr: u32) -> Result<u16, String> {
        self.in_range(addr, 2)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, 2) {
            return Ok(u16::from_le_bytes([
                self.load_byte(addr)?,
                self.load_byte(addr + 1)?,
            ]));
        }
        if (addr & 1) == 0 {
            match &self.backend {
                Backend::Dense(mem) => {
                    let i = addr as usize;
                    return Ok(u16::from_le_bytes([mem[i], mem[i + 1]]));
                }
                Backend::Sparse(pages) if Self::page_off(addr) <= PAGE_SIZE - 2 => {
                    let page = Self::page_index(addr);
                    let off = Self::page_off(addr);
                    return Ok(match pages.get(page) {
                        Some(p) => u16::from_le_bytes([p[off], p[off + 1]]),
                        None => 0,
                    });
                }
                _ => {}
            }
        }
        let b0 = self.load_byte(addr)? as u16;
        let b1 = self.load_byte(addr.wrapping_add(1))? as u16;
        Ok(b0 | (b1 << 8))
    }

    #[inline(always)]
    pub fn store_halfword(&mut self, addr: u32, value: u16) -> Result<(), String> {
        // Transport may intercept writes before get_or_alloc; retain its full
        // preflight. Ordinary single-page stores validate Shared on acquisition.
        #[cfg(feature = "e06-transport")]
        self.writable_range(addr, 2)?;
        #[cfg(not(feature = "e06-transport"))]
        self.in_range(addr, 2)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, 2) {
            for (i, b) in value.to_le_bytes().iter().enumerate() {
                self.store_byte(addr + i as u32, *b)?;
            }
            return Ok(());
        }
        let bytes = value.to_le_bytes();
        if (addr & 1) == 0 {
            match &mut self.backend {
                Backend::Dense(mem) => {
                    let i = addr as usize;
                    mem[i] = bytes[0];
                    mem[i + 1] = bytes[1];
                    self.mark_dirty_range(addr, 2, 0, 0);
                    return Ok(());
                }
                Backend::Sparse(pages) if Self::page_off(addr) <= PAGE_SIZE - 2 => {
                    let page = Self::page_index(addr);
                    let off = Self::page_off(addr);
                    let p = pages.get_or_alloc(page).map_err(Self::scalar_write_error)?;
                    p[off] = bytes[0];
                    p[off + 1] = bytes[1];
                    self.mark_dirty_range(addr, 2, 0, 0);
                    return Ok(());
                }
                _ => {}
            }
        }
        // The fallback may cross a page: validate all destinations before writing.
        self.writable_range(addr, 2)?;
        self.store_byte(addr, bytes[0])?;
        self.store_byte(addr.wrapping_add(1), bytes[1])?;
        Ok(())
    }

    /// Read a word after the caller resolves execute permission. The G2 object
    /// transport adds data backing states; fetching ordinary code needs only
    /// the two executable backing shapes. The fallback retains physical read
    /// semantics for other page states, dense memory and page crossings.
    #[inline(always)]
    pub(crate) fn load_instruction_word(&self, addr: u32) -> Result<u32, String> {
        #[cfg(all(feature = "e07-transport", not(feature = "e06-transport")))]
        {
            let off = Self::page_off(addr);
            if off <= PAGE_SIZE - 4 && let Backend::Sparse(pages) = &self.backend {
                self.in_range(addr, 4)?;
                #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                let bytes = match pages.get(Self::page_index(addr)) {
                    Some(page) => page,
                    None => return Ok(0),
                };
                #[cfg(not(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend")))]
                let bytes = match pages.entry(Self::page_index(addr)) {
                    Some(SparsePage::Shared(page)) => page.as_ref(),
                    Some(SparsePage::Private(page)) => page.as_ref(),
                    None => return Ok(0),
                    #[cfg(any(feature = "e07-object-source", feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
                    Some(_) => return self.g2_other_instruction_word(addr),
                };
                return Ok(u32::from_le_bytes(bytes[off..off + 4].try_into().expect("four-byte instruction")));
            }
            self.g2_other_instruction_word(addr)
        }
        #[cfg(not(all(feature = "e07-transport", not(feature = "e06-transport"))))]
        self.load_word(addr)
    }

    #[cfg(all(feature = "e07-transport", not(feature = "e06-transport")))]
    #[inline(never)]
    fn g2_other_instruction_word(&self, addr: u32) -> Result<u32, String> {
        self.load_word(addr)
    }

    #[inline(always)]
    pub fn load_word(&self, addr: u32) -> Result<u32, String> {
        self.in_range(addr, 4)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, 4) {
            return Ok(u32::from_le_bytes([
                self.load_byte(addr)?,
                self.load_byte(addr + 1)?,
                self.load_byte(addr + 2)?,
                self.load_byte(addr + 3)?,
            ]));
        }
        if (addr & 3) == 0 {
            match &self.backend {
                Backend::Dense(mem) => {
                    let i = addr as usize;
                    return Ok(u32::from_le_bytes(
                        mem[i..i + 4].try_into().expect("four-byte word"),
                    ));
                }
                Backend::Sparse(pages) if Self::page_off(addr) <= PAGE_SIZE - 4 => {
                    let page = Self::page_index(addr);
                    let off = Self::page_off(addr);
                    return Ok(match pages.get(page) {
                        Some(p) => {
                            u32::from_le_bytes(p[off..off + 4].try_into().expect("four-byte word"))
                        }
                        None => 0,
                    });
                }
                _ => {}
            }
        }
        let b0 = self.load_byte(addr)? as u32;
        let b1 = self.load_byte(addr.wrapping_add(1))? as u32;
        let b2 = self.load_byte(addr.wrapping_add(2))? as u32;
        let b3 = self.load_byte(addr.wrapping_add(3))? as u32;
        Ok(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
    }

    #[inline(always)]
    pub fn store_word(&mut self, addr: u32, value: u32) -> Result<(), String> {
        // Transport may intercept writes before get_or_alloc; retain its full
        // preflight. Ordinary single-page stores validate Shared on acquisition.
        #[cfg(feature = "e06-transport")]
        self.writable_range(addr, 4)?;
        #[cfg(not(feature = "e06-transport"))]
        self.in_range(addr, 4)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, 4) {
            for (i, b) in value.to_le_bytes().iter().enumerate() {
                self.store_byte(addr + i as u32, *b)?;
            }
            return Ok(());
        }
        let bytes = value.to_le_bytes();
        if (addr & 3) == 0 {
            match &mut self.backend {
                Backend::Dense(mem) => {
                    let i = addr as usize;
                    mem[i..i + 4].copy_from_slice(&bytes);
                    self.mark_dirty_range(addr, 4, 0, 0);
                    return Ok(());
                }
                Backend::Sparse(pages) if Self::page_off(addr) <= PAGE_SIZE - 4 => {
                    let page = Self::page_index(addr);
                    let off = Self::page_off(addr);
                    let p = pages.get_or_alloc(page).map_err(Self::scalar_write_error)?;
                    p[off..off + 4].copy_from_slice(&bytes);
                    self.mark_dirty_range(addr, 4, 0, 0);
                    return Ok(());
                }
                _ => {}
            }
        }
        // The fallback may cross a page: validate all destinations before writing.
        self.writable_range(addr, 4)?;
        for (i, b) in bytes.into_iter().enumerate() {
            self.store_byte(addr.wrapping_add(i as u32), b)?;
        }
        Ok(())
    }

    pub fn write_bytes(&mut self, addr: u32, data: &[u8]) -> Result<(), String> {
        self.writable_range(addr, data.len())?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, data.len()) {
            for (i, b) in data.iter().enumerate() {
                self.store_byte(addr + i as u32, *b)?;
            }
            return Ok(());
        }
        match &mut self.backend {
            Backend::Dense(mem) => {
                let start = addr as usize;
                mem[start..start + data.len()].copy_from_slice(data);
                #[cfg(feature = "workload-measurement")]
                super::host_cost::count("copy.bulk_write_bytes", data.len());
            }
            Backend::Sparse(pages) => {
                let mut cursor = addr;
                let mut rest = data;
                while !rest.is_empty() {
                    let off = Self::page_off(cursor);
                    let span = (PAGE_SIZE - off).min(rest.len());
                    let page = pages.get_or_alloc(Self::page_index(cursor))?;
                    page[off..off + span].copy_from_slice(&rest[..span]);
                    #[cfg(feature = "workload-measurement")]
                    super::host_cost::count("copy.bulk_write_bytes", span);
                    cursor = cursor.wrapping_add(span as u32);
                    rest = &rest[span..];
                }
            }
        }
        self.mark_dirty_range(addr, data.len(), 0, 0);
        Ok(())
    }

    pub fn fill_bytes(&mut self, addr: u32, len: usize, value: u8) -> Result<(), String> {
        self.writable_range(addr, len)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, len) {
            for i in 0..len {
                self.store_byte(addr + i as u32, value)?;
            }
            return Ok(());
        }
        match &mut self.backend {
            Backend::Dense(mem) => {
                let start = addr as usize;
                mem[start..start + len].fill(value);
                #[cfg(feature = "workload-measurement")]
                super::host_cost::count("fill.bulk_bytes", len);
            }
            Backend::Sparse(pages) => {
                let mut cursor = addr;
                let mut remaining = len;
                while remaining > 0 {
                    let off = Self::page_off(cursor);
                    let span = (PAGE_SIZE - off).min(remaining);
                    let page = pages.get_or_alloc(Self::page_index(cursor))?;
                    page[off..off + span].fill(value);
                    #[cfg(feature = "workload-measurement")]
                    super::host_cost::count("fill.bulk_bytes", span);
                    cursor = cursor.wrapping_add(span as u32);
                    remaining -= span;
                }
            }
        }
        self.mark_dirty_range(addr, len, 0, 0);
        Ok(())
    }

    /// Copy `[addr, addr + len)` out of guest memory; unmapped sparse pages read as zero.
    pub fn read_bytes(&self, addr: u32, len: usize) -> Result<Vec<u8>, String> {
        self.in_range(addr, len)?;
        #[cfg(feature = "e06-transport")]
        if self.transport.overlaps(addr, len) {
            return (0..len).map(|i| self.load_byte(addr + i as u32)).collect();
        }
        let mut out = vec![0u8; len];
        match &self.backend {
            Backend::Dense(mem) => {
                let start = addr as usize;
                out.copy_from_slice(&mem[start..start + len]);
                #[cfg(feature = "workload-measurement")]
                super::host_cost::count("copy.bulk_read_bytes", len);
            }
            Backend::Sparse(pages) => {
                let mut cursor = addr;
                let mut written = 0usize;
                while written < len {
                    let off = Self::page_off(cursor);
                    let span = (PAGE_SIZE - off).min(len - written);
                    if let Some(page) = pages.get(Self::page_index(cursor)) {
                        out[written..written + span].copy_from_slice(&page[off..off + span]);
                        #[cfg(feature = "workload-measurement")]
                        super::host_cost::count("copy.bulk_read_bytes", span);
                    }
                    cursor = cursor.wrapping_add(span as u32);
                    written += span;
                }
            }
        }
        Ok(out)
    }
}

/// Zero in cache-line-sized volatile writes, then fence compiler reordering.
///
/// `[u8; 64]` has byte alignment, so each chunk pointer is valid for this store
/// regardless of the backing allocation's alignment.
pub fn securely_zero_bytes(bytes: &mut [u8]) {
    #[cfg(feature = "workload-measurement")]
    let _cost = super::host_cost::span("zero.secure_inclusive_ns");
    #[cfg(feature = "workload-measurement")]
    super::host_cost::count("zero.secure_bytes", bytes.len());
    const CHUNK: usize = 64;
    let mut chunks = bytes.chunks_exact_mut(CHUNK);
    for chunk in &mut chunks {
        // SAFETY: `chunk` is exactly CHUNK initialized bytes, `[u8; CHUNK]` has
        // alignment one, and the mutable slice guarantees exclusive access.
        unsafe {
            std::ptr::write_volatile(chunk.as_mut_ptr().cast::<[u8; CHUNK]>(), [0; CHUNK]);
        }
    }
    for byte in chunks.into_remainder() {
        // SAFETY: every byte comes from the same exclusive mutable slice.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(feature = "host-mmu")]
    fn implicit_zero_requires_absent_sparse_in_range_backing() {
        let mut memory = GuestMemory::new_sparse(PAGE_SIZE * 3);
        assert!(memory.is_implicit_zero_page(0));
        assert!(!memory.is_implicit_zero_page(3));
        assert!(!memory.is_implicit_zero_page(u32::MAX));
        memory.store_word(0, 0).unwrap();
        assert!(!memory.is_implicit_zero_page(0));
        memory
            .adopt_shared_page(1, std::sync::Arc::new([0; PAGE_SIZE]))
            .unwrap();
        assert!(!memory.is_implicit_zero_page(1));
        assert!(!GuestMemory::new(PAGE_SIZE).is_implicit_zero_page(0));
    }

    #[test]
    fn zero_reset_is_lazy_and_removes_old_generation_bytes() {
        let mut memory = GuestMemory::new(1usize << 32);
        let page = 123;
        let address = page * PAGE_SIZE as u32;
        memory.reset_zero_page(page).unwrap();
        assert!(memory.sparse_page_ptr(page).is_none());
        assert_eq!(memory.load_word(address).unwrap(), 0);
        memory.store_word(address, 0x12345678).unwrap();
        assert!(memory.sparse_page_ptr(page).is_some());
        memory.reset_zero_page(page).unwrap();
        assert!(memory.sparse_page_ptr(page).is_none());
        assert!(!memory.is_page_dirty(page));
        assert_eq!(memory.load_word(address).unwrap(), 0);
        memory.store_word(address + 4, 9).unwrap();
        assert_eq!(memory.load_word(address).unwrap(), 0);
        assert_eq!(memory.load_word(address + 4).unwrap(), 9);
        let immutable = std::sync::Arc::new([7; PAGE_SIZE]);
        memory.adopt_shared_page(page + 1, immutable).unwrap();
        assert!(memory.reset_zero_page(page + 1).is_err());
        assert_eq!(memory.load_byte(address + PAGE_SIZE as u32).unwrap(), 7);
    }

    #[test]
    fn published_dirty_bitmap_owns_staging_allocation_and_survives_scratch_reclaim() {
        let mut canonical = GuestMemory::new_sparse(1usize << 32);
        canonical.store_byte(4096, 9).unwrap();
        let mut staged = canonical.staging_memory();
        assert_eq!(staged.clone_dirty_words(), canonical.clone_dirty_words());
        assert_ne!(staged.dirty_words.as_ptr(), canonical.dirty_words.as_ptr());
        assert!(staged.is_unmaterialized_page(1));
        assert_eq!(staged.load_byte(4096).unwrap(), 0);
        for page in [0u32, 63, 64, (1 << 20) - 1] {
            staged.store_byte(page * 4096, 7).unwrap();
            assert!(!canonical.is_page_dirty(page));
        }
        let old_ptr = canonical.dirty_words.as_ptr();
        let staged_ptr = staged.dirty_words.as_ptr();
        let expected = staged.clone_dirty_words();
        canonical.publish_dirty_words_from(&mut staged);
        assert_eq!(canonical.dirty_words.as_ptr(), staged_ptr);
        assert_eq!(staged.dirty_words.as_ptr(), old_ptr);
        assert_eq!(canonical.dirty_words, expected);
        assert!(staged.is_page_dirty(1));
        staged.reclaim();
        drop(staged);
        assert_eq!(canonical.dirty_words, expected);
        canonical.store_byte(8192, 3).unwrap();
        assert!(canonical.is_page_dirty(2));
        assert_eq!(canonical.load_byte(4096).unwrap(), 9);
    }

    #[test]
    fn published_clear_only_bitmap_and_zero_length_memory_remain_valid() {
        for size in [0, PAGE_SIZE, 131 * PAGE_SIZE] {
            let mut canonical = GuestMemory::new_sparse(size);
            let mut staged = GuestMemory::new_sparse(size);
            if size != 0 {
                canonical.store_byte(0, 1).unwrap();
            }
            let snapshot = canonical.staging_memory();
            assert_eq!(snapshot.logical_len(), size);
            assert_eq!(snapshot.clone_dirty_words(), canonical.clone_dirty_words());
            if size != 0 {
                assert!(snapshot.is_unmaterialized_page(0));
            }
            let words = canonical.dirty_words.len();
            canonical.publish_dirty_words_from(&mut staged);
            assert_eq!(canonical.dirty_words.len(), words);
            assert_eq!(staged.dirty_words.len(), words);
            assert!(canonical.dirty_words.iter().all(|word| *word == 0));
            staged.reclaim();
            canonical.reclaim();
        }
    }

    #[test]
    fn lazy_zero_backing_materializes_only_written_pages_and_does_not_hide_old_data() {
        let mut memory = GuestMemory::new_sparse(4 * PAGE_SIZE);
        assert!(memory.is_unmaterialized_page(2));
        assert_eq!(memory.load_word((2 * PAGE_SIZE) as u32).unwrap(), 0);
        assert!(memory.is_unmaterialized_page(2));
        memory
            .store_word((2 * PAGE_SIZE) as u32, 0x12345678)
            .unwrap();
        assert!(!memory.is_unmaterialized_page(2));
        assert_eq!(
            memory.load_word((2 * PAGE_SIZE) as u32).unwrap(),
            0x12345678
        );
        assert!(memory.is_unmaterialized_page(1));
        assert!(!memory.is_unmaterialized_page(4));
        let dense = GuestMemory::new(4 * PAGE_SIZE);
        assert!(!dense.is_unmaterialized_page(0));
        memory
            .adopt_shared_page(0, std::sync::Arc::new([0; PAGE_SIZE]))
            .unwrap();
        assert!(!memory.is_unmaterialized_page(0));
        assert!(memory.store_word(0, 1).is_err());
    }

    #[test]
    fn shared_fetch_cache_reuses_page_without_owning_authorization() {
        let page = std::sync::Arc::new([0x13; PAGE_SIZE]);
        let mut memory = GuestMemory::new_sparse(2 * PAGE_SIZE);
        memory.adopt_shared_page(0, page.clone()).unwrap();
        let mut cache = SharedFetchPageCache::default();
        assert_eq!(std::sync::Arc::strong_count(&page), 2);
        for address in [0, 4, 4092, 1, 0] {
            assert_eq!(
                memory.load_instruction_word_cached(address, &mut cache),
                memory.load_word(address)
            );
            assert!(std::sync::Arc::ptr_eq(cache.page.as_ref().unwrap(), &page));
            assert_eq!(std::sync::Arc::strong_count(&page), 3);
        }
        // Check the current logical range even on a hit. A live physical page does not imply permission to access
        // it.
        memory.size = 3;
        assert!(memory.load_instruction_word_cached(0, &mut cache).is_err());
        memory.size = 2 * PAGE_SIZE;
        assert!(memory.store_word(0, 0).is_err());
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x13131313
        );
        drop(cache);
        assert_eq!(std::sync::Arc::strong_count(&page), 2);
    }

    #[test]
    fn shared_fetch_cache_rebinds_after_backing_lifecycle_changes() {
        let mut memory = GuestMemory::new_sparse(2 * PAGE_SIZE);
        let mut cache = SharedFetchPageCache::default();
        memory
            .adopt_shared_page(0, std::sync::Arc::new([1; PAGE_SIZE]))
            .unwrap();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x01010101
        );
        let mut other = GuestMemory::new_sparse(2 * PAGE_SIZE);
        other
            .adopt_shared_page(0, std::sync::Arc::new([2; PAGE_SIZE]))
            .unwrap();
        assert_eq!(
            other.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x02020202
        );
        assert_eq!(cache.identity, other.backing_identity());
        let cloned = memory.clone();
        assert_eq!(
            cloned.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x01010101
        );
        assert_eq!(cache.identity, cloned.backing_identity());
        memory.reclaim();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0
        );
        assert!(cache.page.is_none());
        memory
            .adopt_shared_page(0, std::sync::Arc::new([3; PAGE_SIZE]))
            .unwrap();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x03030303
        );
        assert!(memory.release_page(0).is_none());
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x03030303
        );
        assert_eq!(cache.identity, memory.backing_identity());
        memory.reclaim();
        memory.adopt_page(0, Box::new([4; PAGE_SIZE])).unwrap();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0x04040404
        );
        assert!(cache.page.is_none());
        memory.store_word(0, 5).unwrap();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            5
        );
        memory.release_page(0).unwrap();
        assert_eq!(
            memory.load_instruction_word_cached(0, &mut cache).unwrap(),
            0
        );
    }

    #[test]
    fn shared_fetch_cache_matches_original_reads_at_page_and_address_limits() {
        let mut cache = SharedFetchPageCache::default();
        for mut memory in [
            GuestMemory::new(3 * PAGE_SIZE),
            GuestMemory::new_sparse(3 * PAGE_SIZE),
        ] {
            memory.write_bytes(4092, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
            for address in [
                0,
                4092,
                4093,
                4094,
                4095,
                4096,
                8192,
                12284,
                12285,
                u32::MAX,
            ] {
                assert_eq!(
                    memory.load_instruction_word_cached(address, &mut cache),
                    memory.load_word(address)
                );
            }
            memory.store_word(0, 7).unwrap();
            assert_eq!(
                memory.load_instruction_word_cached(0, &mut cache).unwrap(),
                7
            );
        }
        let mut memory = GuestMemory::new_sparse(1usize << 32);
        for (index, value) in [(0, 1), (1, 2), (0xfffff, 3)] {
            memory
                .adopt_shared_page(index, std::sync::Arc::new([value; PAGE_SIZE]))
                .unwrap();
        }
        for address in [
            0,
            4092,
            4093,
            4094,
            4095,
            4096,
            0xffff_fffc,
            0xffff_fffd,
            0xffff_ffff,
            0,
        ] {
            assert_eq!(
                memory.load_instruction_word_cached(address, &mut cache),
                memory.load_word(address)
            );
        }
    }

    #[test]
    fn backing_identity_tracks_replacement_release_reclaim_and_clone() {
        use super::*;

        for mut memory in [GuestMemory::new(8192), GuestMemory::new_sparse(8192)] {
            let born = memory.backing_identity();
            memory.store_word(0, 7).unwrap();
            // Ordinary writes and lazy allocation leave existing pages in place. The location generation tracks
            // placement, not content.
            assert_eq!(memory.backing_identity(), born);
            let copy = memory.clone();
            assert_ne!(copy.backing_identity(), born);
            assert_eq!(copy.load_word(0).unwrap(), 7);
            memory.adopt_page(0, Box::new([1; PAGE_SIZE])).unwrap();
            let replaced = memory.backing_identity();
            assert_ne!(replaced, born);
            memory.release_page(0).unwrap();
            let released = memory.backing_identity();
            assert_ne!(released, replaced);
            memory.reclaim();
            assert_ne!(memory.backing_identity(), released);
            let old_id = memory.backing_identity().0;
            memory.backing_generation = u64::MAX;
            memory.reclaim();
            assert_ne!(memory.backing_identity().0, old_id);
            assert_eq!(memory.backing_identity().1, 0);
        }
        let mut memory = GuestMemory::new_sparse(8192);
        let born = memory.backing_identity();
        memory
            .adopt_shared_page(0, std::sync::Arc::new([2; PAGE_SIZE]))
            .unwrap();
        assert_ne!(memory.backing_identity(), born);
        assert!(memory.adopt_page(0, Box::new([3; PAGE_SIZE])).is_err());
        assert_eq!(memory.load_byte(0).unwrap(), 2);
        let before_release = memory.backing_identity();
        assert!(memory.release_page(0).is_none());
        assert_ne!(memory.backing_identity(), before_release);
        assert_eq!(memory.load_byte(0).unwrap(), 2);
    }

    use super::*;

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn diagnostic_copies_and_reclaim_count_real_resident_bytes_only() {
        let session = super::super::host_cost::Session::start();
        let mut memory = GuestMemory::new_sparse(3 * PAGE_SIZE);
        // Reading an absent page returns zeros without copying resident bytes.
        assert_eq!(memory.read_bytes(PAGE_SIZE as u32, 7).unwrap(), vec![0; 7]);
        memory.write_bytes(0, &[1, 2, 3]).unwrap();
        assert_eq!(memory.read_bytes(0, 3).unwrap(), vec![1, 2, 3]);
        assert!(memory.write_bytes((3 * PAGE_SIZE) as u32, &[0]).is_err());
        memory
            .adopt_shared_page(2, std::sync::Arc::new([9; PAGE_SIZE]))
            .unwrap();
        memory.reclaim();
        let rows = session.finish();
        assert_eq!(rows["copy.bulk_write_bytes"].1, 3);
        assert_eq!(rows["copy.bulk_read_bytes"].1, 3);
        assert_eq!(rows["zero.secure_bytes"].1, PAGE_SIZE as u64);
        assert_eq!(rows["reclaim.private_released_bytes"].1, PAGE_SIZE as u64);
    }

    #[test]
    fn shared_backing_is_zero_copy_immutable_and_survives_session_reclaim() {
        let shared = std::sync::Arc::new([0x5a; PAGE_SIZE]);
        let mut first = GuestMemory::new_sparse(3 * PAGE_SIZE);
        let mut second = GuestMemory::new_sparse(3 * PAGE_SIZE);
        first.adopt_shared_page(1, shared.clone()).unwrap();
        second.adopt_shared_page(2, shared.clone()).unwrap();
        assert_eq!(first.sparse_page_ptr(1), second.sparse_page_ptr(2));
        assert!(first.sparse_page_mut_ptr(1).0.is_null());
        first.store_word(4092, 7).unwrap();
        assert!(first.write_bytes(4092, &[9; 8]).is_err());
        assert_eq!(
            first.load_word(4092).unwrap(),
            7,
            "failed mixed write must be atomic"
        );
        assert!(first.store_byte(4096, 0).is_err());
        assert!(first.fill_bytes(4096, PAGE_SIZE, 0).is_err());
        assert!(first.adopt_page(1, Box::new([0; PAGE_SIZE])).is_err());
        assert!(first.release_page(1).is_none());
        let private = first.copy_page(1);
        first.adopt_page(2, private).unwrap();
        first.store_word(8192, 3).unwrap();
        assert_eq!(first.load_word(4096).unwrap(), 0x5a5a5a5a);
        first.reclaim();
        assert_eq!(second.load_word(8192).unwrap(), 0x5a5a5a5a);
        assert_eq!(*shared, [0x5a; PAGE_SIZE]);
    }

    #[test]
    fn scalar_stores_reject_shared_pages_without_bytes_or_dirty_changes() {
        let mut memory = GuestMemory::new_sparse(3 * PAGE_SIZE);
        memory
            .store_word((PAGE_SIZE - 4) as u32, 0x1122_3344)
            .unwrap();
        let shared = std::sync::Arc::new([0x5a; PAGE_SIZE]);
        memory.adopt_shared_page(1, shared.clone()).unwrap();
        memory.clear_dirty_pages([0, 1, 2]);
        assert_eq!(
            memory.store_byte(PAGE_SIZE as u32, 0).unwrap_err(),
            "immutable shared backend range cannot be written"
        );
        assert!(memory.store_halfword(PAGE_SIZE as u32, 0).is_err());
        assert!(memory.store_word(PAGE_SIZE as u32, 0).is_err());
        assert!(memory.store_halfword((PAGE_SIZE - 1) as u32, 0).is_err());
        for tail in 1..4 {
            assert!(memory.store_word((PAGE_SIZE - tail) as u32, 0).is_err());
        }
        assert_eq!(
            memory.load_word((PAGE_SIZE - 4) as u32).unwrap(),
            0x1122_3344
        );
        assert_eq!(*shared, [0x5a; PAGE_SIZE]);
        assert!(!memory.is_page_dirty(0));
        assert!(!memory.is_page_dirty(1));
        assert!(memory.store_word((3 * PAGE_SIZE - 2) as u32, 0).is_err());
        assert!(!memory.is_page_dirty(2));
        assert!(memory.sparse_page_ptr(2).is_none());
        memory
            .store_word((2 * PAGE_SIZE) as u32, 0xaabb_ccdd)
            .unwrap();
        assert_eq!(
            memory.load_word((2 * PAGE_SIZE) as u32).unwrap(),
            0xaabb_ccdd
        );
        assert!(memory.is_page_dirty(2));
    }

    #[test]
    fn reclaim_zeroes_dense_memory_without_changing_its_size() {
        let mut memory = GuestMemory::new(2 * PAGE_SIZE);
        memory.fill_bytes(0, 2 * PAGE_SIZE, 0xA5).unwrap();

        memory.reclaim();

        assert_eq!(memory.logical_len(), 2 * PAGE_SIZE);
        assert_eq!(
            memory.read_bytes(0, 2 * PAGE_SIZE).unwrap(),
            vec![0; 2 * PAGE_SIZE]
        );
    }

    #[test]
    fn reclaim_zeroes_and_releases_sparse_pages() {
        let mut memory = GuestMemory::new(1usize << 32);
        let address = 0x4001_0040;
        memory.write_bytes(address, &[0x5A; 128]).unwrap();
        assert!(memory.sparse_page_ptr(address >> 12).is_some());

        memory.reclaim();

        assert_eq!(memory.read_bytes(address, 128).unwrap(), vec![0; 128]);
        assert!(memory.sparse_page_ptr(address >> 12).is_none());
    }

    #[test]
    fn dense_word_roundtrip() {
        let mut m = GuestMemory::new(4096);
        m.store_word(0x100, 0xAABB_CCDD).unwrap();
        assert_eq!(m.load_word(0x100).unwrap(), 0xAABB_CCDD);
    }

    #[test]
    fn backend_dirty_log_tracks_physical_pages_and_supports_harvest_reset() {
        let mut memory = GuestMemory::new(3 * PAGE_SIZE);
        memory
            .write_bytes((PAGE_SIZE - 2) as u32, &[1, 2, 3, 4])
            .unwrap();
        assert!(memory.is_page_dirty(0));
        assert!(memory.is_page_dirty(1));
        assert!(!memory.is_page_dirty(2));

        memory.clear_dirty_pages([0]);
        assert!(!memory.is_page_dirty(0));
        assert!(memory.is_page_dirty(1));

        memory.reclaim();
        assert!(!memory.is_page_dirty(1));
    }

    #[test]
    fn sparse_high_address() {
        let mut m = GuestMemory::new(1usize << 32);
        m.store_word(0x4001_0000, 0x1122_3344).unwrap();
        assert_eq!(m.load_word(0x4001_0000).unwrap(), 0x1122_3344);
        // Cross L2 boundary within L1.
        m.store_word(0x4000_0FFC, 0x1).unwrap();
        m.store_word(0x4000_1000, 0x2).unwrap();
        assert_eq!(m.load_word(0x4000_0FFC).unwrap(), 0x1);
        assert_eq!(m.load_word(0x4000_1000).unwrap(), 0x2);
    }

    /// The bulk paths copy page by page, so the interesting cases are the partial
    /// pages at either end of a span.
    #[test]
    fn sparse_bulk_transfers_span_pages() {
        let mut m = GuestMemory::new(1usize << 32);
        let base = 0x7000_0F00;
        let data: Vec<u8> = (0..3 * PAGE_SIZE + 777).map(|i| (i % 251) as u8).collect();

        m.write_bytes(base, &data).unwrap();
        assert_eq!(m.read_bytes(base, data.len()).unwrap(), data);
        assert_eq!(m.load_byte(base - 1).unwrap(), 0, "wrote before the span");
        assert_eq!(
            m.load_byte(base + data.len() as u32).unwrap(),
            0,
            "wrote past the span"
        );

        m.fill_bytes(base + 10, 2 * PAGE_SIZE, 0xAB).unwrap();
        let after = m.read_bytes(base, data.len()).unwrap();
        assert_eq!(after[..10], data[..10]);
        assert!(after[10..10 + 2 * PAGE_SIZE].iter().all(|b| *b == 0xAB));
        assert_eq!(after[10 + 2 * PAGE_SIZE..], data[10 + 2 * PAGE_SIZE..]);
    }

    /// An unmapped sparse page reads as zero rather than failing.
    #[test]
    fn sparse_read_of_unmapped_pages_is_zero() {
        let mut m = GuestMemory::new(1usize << 32);
        m.store_byte(0x8000_1000, 0x5A).unwrap();

        let out = m.read_bytes(0x8000_0000, 3 * PAGE_SIZE).unwrap();
        assert_eq!(out[PAGE_SIZE], 0x5A);
        assert!(out[..PAGE_SIZE].iter().all(|b| *b == 0));
        assert!(out[PAGE_SIZE + 1..].iter().all(|b| *b == 0));
    }

    /// Adopting a page box transfers its bytes into the sparse backend in a way
    /// that keeps the box's heap address stable, and releasing it hands the same
    /// bytes back to the caller.
    #[test]
    fn sparse_adopt_and_release_preserves_page_bytes_and_address() {
        let page_index = 0x1_2345u32;
        let mut page = Box::new([0u8; PAGE_SIZE]);
        page[0] = 0x5A;
        page[PAGE_SIZE - 1] = 0xA5;
        let heap_addr = page.as_ptr() as usize;

        let mut m = GuestMemory::new(1usize << 32);
        m.adopt_page(page_index, page).unwrap();

        // The page is now readable through the guest facade at the same heap
        // address (sparse boxes are moved by value, not reallocated).
        assert_eq!(
            m.sparse_page_ptr(page_index).map(|p| p as usize),
            Some(heap_addr)
        );
        let bytes = m.read_bytes(page_index << 12, PAGE_SIZE).unwrap();
        assert_eq!(bytes[0], 0x5A);
        assert_eq!(bytes[PAGE_SIZE - 1], 0xA5);

        let released = m.release_page(page_index).unwrap();
        assert_eq!(released[0], 0x5A);
        assert_eq!(released[PAGE_SIZE - 1], 0xA5);
        assert!(m.sparse_page_ptr(page_index).is_none());
        assert_eq!(m.read_bytes(page_index << 12, 4).unwrap(), vec![0; 4]);
    }

    /// Dense memory adopts a page by copying its bytes and releases it back as a
    /// freshly allocated box, keeping both paths semantics-compatible.
    #[test]
    fn dense_adopt_and_release_copy_roundtrip() {
        let mut page = Box::new([0u8; PAGE_SIZE]);
        page[3] = 0x77;
        let mut m = GuestMemory::new(2 * PAGE_SIZE);
        m.adopt_page(1, page).unwrap();
        assert_eq!(m.read_bytes(PAGE_SIZE as u32 + 3, 1).unwrap(), vec![0x77]);

        let released = m.release_page(1).unwrap();
        assert_eq!(released[3], 0x77);
        // Dense release zeroes the source range.
        assert_eq!(m.read_bytes(PAGE_SIZE as u32 + 3, 1).unwrap(), vec![0]);
        m.adopt_page(0, released).unwrap();
        assert_eq!(m.read_bytes(3, 1).unwrap(), vec![0x77]);
    }
}

#[cfg(all(test, feature = "e07-transport"))]
mod g2_tests {
    use super::*;

    #[cfg(feature = "e07-object-source")]
    #[test]
    fn g2_immutable_source_fork_roundtrip_and_discard() {
        let committed = std::sync::Arc::new([0x37; PAGE_SIZE]);
        let mut memory = GuestMemory::new_sparse(3 * PAGE_SIZE);
        memory.adopt_shared_page(0, committed.clone()).unwrap();
        memory.adopt_private_source(1, committed.clone()).unwrap();
        assert!(std::sync::Arc::ptr_eq(&committed, &memory.private_source_page(1).unwrap()));
        memory.g2_transport(&[(4096, 4096)], 1).unwrap();
        memory.g2_transport(&[(4096, 4096)], 2).unwrap();
        memory.store_word(4096, 0x12345678).unwrap();
        memory.g2_transport(&[(4096, 4096)], 1).unwrap();
        assert_eq!(memory.load_word(4096).unwrap(), 0x12345678);
        assert!(committed.iter().all(|&b| b == 0x37));
        memory.g2_transport(&[(4096, 4096)], 2).unwrap();
        memory.store_word(4100, 0xabcdef01).unwrap();
        memory.g2_transport(&[(4096, 4096)], 1).unwrap();
        assert_eq!(memory.load_word(4100).unwrap(), 0xabcdef01);
        memory.reclaim();
        assert!(committed.iter().all(|&b| b == 0x37));
    }
    #[test]
    fn g2_instruction_word_matches_physical_reads_across_backings_and_edges() {
        let mut memory = GuestMemory::new_sparse(4 * PAGE_SIZE);
        memory.store_word(0, 0xa5c39713).unwrap();
        memory.adopt_shared_page(1, std::sync::Arc::new([0xb3; PAGE_SIZE])).unwrap();
        #[cfg(feature = "e07-object-source")]
        memory.adopt_private_source(2, std::sync::Arc::new([0x47; PAGE_SIZE])).unwrap();
        for address in [0, 1, 2, 4093, 4094, 4095, 4096, 8192, 12288, 16380, 16383, u32::MAX] {
            assert_eq!(memory.load_instruction_word(address), memory.load_word(address));
        }
        #[cfg(any(feature = "e07-ipc-cow-rw", all(feature = "e07-cow-backend", g2_cow)))]
        {
            memory.g2_transport(&[(0, PAGE_SIZE as u32)], 1).unwrap();
            memory.g2_transport(&[(0, PAGE_SIZE as u32)], 2).unwrap();
            assert_eq!(memory.load_instruction_word(0).unwrap(), 0xa5c39713);
        }
        let mut dense = GuestMemory::new(12);
        dense.store_word(4, 0x2397b113).unwrap();
        assert_eq!(dense.load_instruction_word(4), dense.load_word(4));
        assert_eq!(dense.load_instruction_word(10), dense.load_word(10));
    }

    #[test]
    fn g2_entry_rejects_projection_before_transport_mutation() {
        let mut memory = GuestMemory::new_sparse(8192);
        memory.store_word(4096, 7).unwrap();
        let original = memory.sparse_page_ptr(1).unwrap();
        memory.g2_last_view = Some(1);
        let mut views = super::super::memory_view::MemoryViewTable::new();
        assert!(memory.g2_enter(&mut views, u32::MAX, 260).is_err());
        assert_eq!(memory.sparse_page_ptr(1).unwrap(), original);
        assert_eq!(memory.load_word(4096).unwrap(), 7);
        assert_eq!(memory.g2_last_view, Some(1));
    }

    #[test]
    fn g2_transport_actual_backing_and_latest_return() {
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(4096, 7).unwrap();
        let original = m.sparse_page_ptr(1).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        if crate::e07_transport::transport_name() == "ipc-copy-buffer" {
            assert_ne!(m.sparse_page_ptr(1).unwrap(), original);
        } else {
            assert_eq!(m.sparse_page_ptr(1).unwrap(), original);
        }
        m.store_word(4096, 42).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        assert_eq!(m.load_word(4096).unwrap(), 42);
        assert!(m.is_page_dirty(1));
        m.reclaim();
        assert_eq!(m.load_word(4096).unwrap(), 0);
        assert_eq!(m.g2_last_view, None);
    }
    #[test]
    fn g2_invalid_transport_is_atomic() {
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(0, 7).unwrap();
        m.g2_transport(&[(0, 4096)], 1).unwrap();
        let original = m.sparse_page_ptr(0).unwrap();
        for ranges in [
            vec![(0, 4096), (8192, 4096)],
            vec![(1, 4096)],
            vec![(0, 256)],
        ] {
            assert!(m.g2_transport(&ranges, 2).is_err());
            assert_eq!(m.sparse_page_ptr(0).unwrap(), original);
            assert_eq!(m.g2_last_view, Some(1));
            assert_eq!(m.load_word(0).unwrap(), 7);
        }
    }
    #[cfg(any(feature = "e07-ipc-cow-rw", all(feature = "e07-cow-backend", g2_cow)))]
    #[test]
    fn g2_cow_rejects_immutable_page_before_arming_the_first_page() {
        let mut memory = GuestMemory::new_sparse(2 * PAGE_SIZE);
        memory.store_word(0, 19).unwrap();
        let source = std::sync::Arc::new([0x7e; PAGE_SIZE]);
        memory.adopt_shared_page(1, source.clone()).unwrap();
        let ranges = [(0, PAGE_SIZE as u32), (PAGE_SIZE as u32, PAGE_SIZE as u32)];
        memory.g2_transport(&ranges, 1).unwrap();
        assert_eq!(
            memory.g2_transport(&ranges, 2).unwrap_err(),
            "immutable shared backend range cannot be written"
        );
        let Backend::Sparse(pages) = &memory.backend else { unreachable!() };
        assert!(matches!(pages.entry(0), Some(SparsePage::Private(_))));
        assert_eq!(memory.g2_last_view, Some(1));
        assert_eq!(memory.load_word(0).unwrap(), 19);
        assert!(std::sync::Arc::ptr_eq(&source, &memory.shared_page(1).unwrap()));
    }
    #[cfg(any(feature = "e07-ipc-cow-rw", all(feature = "e07-cow-backend", g2_cow)))]
    #[test]
    fn g2_cow_unique_reuses_and_real_owner_splits() {
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(4096, 7).unwrap();
        let original = m.sparse_page_ptr(1).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        m.store_word(4096, 42).unwrap();
        assert_eq!(m.sparse_page_ptr(1).unwrap(), original);
        // Sharing is re-established at the next boundary, not by keeping a
        // unique written page on the refcounted per-store path indefinitely.
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        let other = m.clone(); // A real owner, used only to exercise the split branch.
        m.store_word(4096, 99).unwrap();
        assert_ne!(m.sparse_page_ptr(1).unwrap(), original);
        assert_eq!(other.load_word(4096).unwrap(), 42);
        assert_eq!(m.load_word(4096).unwrap(), 99);
    }
    #[cfg(all(
        any(feature = "e07-ipc-cow-rw", all(feature = "e07-cow-backend", g2_cow)),
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    #[test]
    fn g2_cow_probe_counts_first_write_per_owner_and_rearm() {
        crate::e07_transport::reset();
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(4096, 7).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        m.store_word(4096, 42).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        let owner = m.clone();
        m.store_word(4096, 99).unwrap();
        assert_eq!(owner.load_word(4096).unwrap(), 42);
        let counts = crate::e07_transport::snapshot()["counts"].clone();
        assert_eq!(counts["cow_first_write_pages"], 2);
        assert_eq!(counts["cow_unique_pages"], 1);
        assert_eq!(counts["cow_split_pages"], 1);
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        m.store_word(4096, 100).unwrap();
        let counts = crate::e07_transport::snapshot()["counts"].clone();
        assert_eq!(counts["cow_first_write_pages"], 3);
        assert_eq!(counts["cow_unique_pages"], 2);
        assert_eq!(counts["cow_split_pages"], 1);

        crate::e07_transport::reset();
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(4096, 7).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        let mut owner = m.clone(); // Each real owner retains its own first-write observation.
        m.store_word(4096, 42).unwrap();
        owner.store_word(4096, 99).unwrap();
        assert_eq!(m.load_word(4096).unwrap(), 42);
        assert_eq!(owner.load_word(4096).unwrap(), 99);
        let counts = crate::e07_transport::snapshot()["counts"].clone();
        assert_eq!(counts["cow_first_write_pages"], 2);
        assert_eq!(counts["cow_unique_pages"], 1);
        assert_eq!(counts["cow_split_pages"], 1);
    }
    #[cfg(any(feature = "e07-ipc-cow-rw", all(feature = "e07-cow-backend", g2_cow)))]
    #[test]
    fn g2_cow_resolves_once_per_page_and_keeps_private_writes_direct() {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_transport::reset();
        let mut m = GuestMemory::new_sparse(8192);
        m.store_word(4096, 7).unwrap();
        let original = m.sparse_page_ptr(1).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        for offset in (0..PAGE_SIZE).step_by(4) {
            m.store_word(4096 + offset as u32, offset as u32).unwrap();
        }
        let Backend::Sparse(pages) = &m.backend else {
            unreachable!()
        };
        assert!(matches!(pages.entry(1), Some(SparsePage::Private(_))));
        assert_eq!(m.sparse_page_ptr(1).unwrap(), original);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        assert_eq!(crate::e07_transport::snapshot()["counts"]["cow_ownership_checks"], 1);
        // A later boundary re-arms the page. The next write checks ownership
        // once again, then preserves the direct private path for the whole page.
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.store_word(4096, 99).unwrap();
        assert_eq!(m.sparse_page_ptr(1).unwrap(), original);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        assert_eq!(crate::e07_transport::snapshot()["counts"]["cow_ownership_checks"], 2);
    }
    #[cfg(any(
        feature = "e07-ipc-copy",
        all(
            feature = "e07-transport-isolated",
            not(feature = "e07-cow-backend"),
            g2_copy
        )
    ))]
    #[test]
    fn g2_copy_does_not_pollute_shared_source() {
        let mut m = GuestMemory::new_sparse(8192);
        let source = std::sync::Arc::new([7; 4096]);
        m.adopt_shared_page(1, source.clone()).unwrap();
        m.g2_transport(&[(4096, 4096)], 1).unwrap();
        m.g2_transport(&[(4096, 4096)], 2).unwrap();
        assert_eq!(m.load_byte(4096).unwrap(), 7);
        assert_ne!(m.sparse_page_ptr(1).unwrap(), source.as_ptr());
        m.store_byte(4096, 42).unwrap(); // Physical test; real RO projection still denies USER stores.
        assert_eq!(source[0], 7);
    }
}

#[cfg(all(test, feature = "e07-transport"))]
mod g2_authority_tests {
    use crate::core::{
        call_gate::VmPrivateStateV1, memory_view::MemoryBackendConfig, vm_state::VMState,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};
    #[test]
    fn g2_transport_never_grants_ro_or_stale_view_write_authority() {
        let mut state = VMState::new(0x10000);
        state.memory = super::GuestMemory::new_sparse(0x10000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 1,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        state
            .memory_views
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state.memory_views.mark_slot_private(0x4000, 1, 0).unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_R | PAGE_U)
            .unwrap();
        let mut private = VmPrivateStateV1::new(1000, view);
        private.enter_user_mode();
        state.install_private_state(private);
        state.memory.store_word(0x1000, 123).unwrap();
        state.memory.g2_transport(&[(0x1000, 4096)], 91).unwrap();
        state.memory.g2_transport(&[(0x1000, 4096)], view).unwrap();
        let mut value = Vec::new();
        state.load_bytes(&mut value, 0x4000, 4).unwrap();
        assert_eq!(value, 123u32.to_le_bytes());
        assert!(state.store_word(0x4000, 456).is_err());
        state.memory_views.clear_view_perm(view, 0x4000, 1).unwrap();
        assert!(state.load_bytes(&mut Vec::new(), 0x4000, 4).is_err());
        assert!(state.store_word(0x4000, 456).is_err());
        assert_eq!(state.memory.load_word(0x1000).unwrap(), 123);
        state.memory_views.destroy_view(view).unwrap();
        assert!(
            state
                .memory_views
                .set_view_perm(view, 0x4000, 1, PAGE_R | PAGE_U | PAGE_W)
                .is_err()
        );
    }
}
