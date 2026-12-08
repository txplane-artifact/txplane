//! Publishing images into the TxPlane address space.
//!
//! T2 §7 makes loading a page-table transaction: the host instantiates pages,
//! applies permissions, and any failure leaves existing views untouched and the slot
//! out of `READY`. Pages become guest-visible only through a `PageSpan` bound in the
//! `GlobalMap` and, for user memory, projected into one `MemoryView` — never by
//! writing the backing store and hoping the tables agree.
//!
//! Two entry points: the kernel image is bound kernel-only and never projected
//! (§3), while a contract is bound and then projected into its slot's view with
//! `PAGE_U`.

use super::module_runtime::{LOADED_MODULE_TABLE_ADDRESS, loaded_module_header};
use txplane_abi::suite::stable_v1::core::{
    PAGE_R, PAGE_U, PAGE_W, PAGE_X, PagePermV1, is_valid_page_perm,
};
use txplane_abi::suite::stable_v1::domain_image::DomainLayoutV1;
use txplane_abi::suite::stable_v1::layout::{
    AddressSpaceProfileV1, KernelImageLayoutV1, LayoutError, TXPLANE_SLOT_IMAGE_OFFSET,
    derive_kernel_entry,
};
use txplane_abi::suite::stable_v1::layout::{
    CanonicalSlotRegionsV1, LayoutSizesV1, POOL_ABI_RESERVATION_BASE,
    POOL_ABI_RESERVATION_END_EXCLUSIVE, canonical_slot_regions, canonical_slot_regions_gk,
};
use txplane_abi::suite::stable_v1::ledger::TX_EXECUTION_INPUT_VA;
use txplane_abi::suite::stable_v1::pool::pool_deploy::POOL_ASP_OFFSET;
use txplane_abi::suite::stable_v1::service_cap::{SERVICE_CAP_TABLE_OFFSET, ServiceCapTableV1};
use txplane_abi::suite::stable_v1::slot::slot_allocator::{
    SLOT_OCCUPANCY_LOG_OFFSET, SlotOccupancyLogV1,
};

use super::elf_loader::{ElfFile, loadable_va_mappings, resolve_entry_at_base};
use super::memory_view::{MEMORY_PAGE_SIZE, MemoryViewTable};
use super::vm_state::VMState;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

type ImagePages = Arc<[Arc<[u8; 4096]>]>;

fn zero_template() -> &'static Arc<[u8; 4096]> {
    static ZERO: std::sync::OnceLock<Arc<[u8; 4096]>> = std::sync::OnceLock::new();
    ZERO.get_or_init(|| Arc::new([0; 4096]))
}

/// Reserved/BSS pages share one immutable template, not one allocation per
/// maximum-capacity page. Only pages containing actual ELF bytes are prepared.
fn kernel_page_templates(elf: &ElfFile, planned: &[PlannedPage]) -> Result<ImagePages, LoadError> {
    let mut pages = vec![Arc::clone(zero_template()); planned.len()];
    for header in &elf.program_headers {
        if header.r#type != 1 || header.filesz == 0 {
            continue;
        }
        let end = (header.offset as usize)
            .checked_add(header.filesz as usize)
            .ok_or_else(|| LoadError::Placement("ELF range overflow".into()))?;
        let source = elf
            .data()
            .get(header.offset as usize..end)
            .ok_or_else(|| LoadError::Placement("ELF file range exceeds source".into()))?;
        for (index, page) in planned.iter().enumerate() {
            let start = u64::from(page.va).max(u64::from(header.vaddr));
            let end =
                (u64::from(page.va) + 4096).min(u64::from(header.vaddr) + source.len() as u64);
            if start >= end {
                continue;
            }
            let from = (start - u64::from(header.vaddr)) as usize;
            let target = (start - u64::from(page.va)) as usize;
            let bytes = &source[from..from + (end - start) as usize];
            if !Arc::ptr_eq(&pages[index], zero_template()) || bytes.iter().any(|byte| *byte != 0) {
                Arc::make_mut(&mut pages[index])[target..target + bytes.len()]
                    .copy_from_slice(bytes);
            }
        }
    }
    Ok(pages.into())
}

#[derive(Clone, Debug)]
struct CachedImagePages {
    pages: ImagePages,
    // Computed from immutable bytes once, never from transaction-owned memory.
    zero: Arc<[bool]>,
}

/// Factory-owned immutable source pages. No VA bindings, views, transaction
/// state or dirty memory are retained here. Reclaim may drop every live page.
#[derive(Clone, Debug, Default)]
pub struct ImagePageCache(Arc<Mutex<ImagePageCacheState>>);

#[derive(Debug, Default)]
struct ImagePageCacheState {
    pages: BTreeMap<[u8; 32], CachedImagePages>,
    bytes: usize,
    builds: u64,
    private_page_copies: u64,
    materialized_bytes: u64,
}

impl ImagePageCache {
    pub fn clear(&self) {
        let mut state = self.0.lock().expect("image page cache poisoned");
        state.pages.clear();
        state.bytes = 0;
    }
    pub fn counters(&self) -> (u64, u64, u64) {
        let state = self.0.lock().expect("image page cache poisoned");
        (
            state.builds,
            state.private_page_copies,
            state.materialized_bytes,
        )
    }

    fn pages(
        &self,
        key: [u8; 32],
        build: impl FnOnce() -> Result<ImagePages, LoadError>,
    ) -> Result<ImagePages, LoadError> {
        self.cached_pages(key, build).map(|cached| cached.pages)
    }

    fn cached_pages(
        &self,
        key: [u8; 32],
        build: impl FnOnce() -> Result<ImagePages, LoadError>,
    ) -> Result<CachedImagePages, LoadError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| LoadError::Backend("image cache poisoned".into()))?;
        if let Some(pages) = state.pages.get(&key) {
            return Ok(pages.clone());
        }
        let pages = build()?;
        let bytes = pages
            .iter()
            .filter(|page| !Arc::ptr_eq(page, zero_template()))
            .count()
            * 4096;
        let cached = CachedImagePages {
            zero: pages
                .iter()
                .map(|page| {
                    Arc::ptr_eq(page, zero_template()) || page.iter().all(|byte| *byte == 0)
                })
                .collect(),
            pages,
        };
        state.builds += 1;
        state.materialized_bytes += bytes as u64;
        const BUDGET: usize = 32 * 1024 * 1024;
        if bytes <= BUDGET {
            if state.bytes + bytes > BUDGET {
                state.pages.clear();
                state.bytes = 0;
            }
            state.bytes += bytes;
            state.pages.insert(key, cached.clone());
        }
        Ok(cached)
    }

    pub(crate) fn module_pages(&self, image: &[u8]) -> Result<ImagePages, LoadError> {
        let mut identity = b"TxPlane/ModulePagesV1\0".to_vec();
        identity.extend_from_slice(image);
        self.pages(
            txplane_abi::suite::stable_v1::artifact::sha256_digest(&identity),
            || {
                Ok(image
                    .chunks(4096)
                    .map(|chunk| {
                        let mut page = [0; 4096];
                        page[..chunk.len()].copy_from_slice(chunk);
                        Arc::new(page)
                    })
                    .collect())
            },
        )
    }

    fn note_private_copy(&self) {
        let mut state = self.0.lock().expect("image page cache poisoned");
        state.private_page_copies += 1;
        state.materialized_bytes += 4096;
    }
}

/// Suite 2 maps the single ABI-directory page containing ServiceCap and DMT0.
/// T7/T8 module images start at the next page and are mapped only by Suite 3 paths.
const ABI_DIRECTORY_PAGE_OFFSET: u32 = SERVICE_CAP_TABLE_OFFSET & !(MEMORY_PAGE_SIZE - 1);

/// Frozen kernel pages whose presence and ELF permissions are part of artifact
/// admission, rather than something the host may repair while loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelPageRole {
    Boot,
    UnifiedEntry,
}

/// Why an image could not be published. Nothing is published on any of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The address-space profile is not internally valid.
    InvalidAddressSpaceProfile(LayoutError),
    /// The kernel layout is not internally valid.
    InvalidKernelLayout(LayoutError),
    /// The kernel must start at the boot address frozen by the active profile.
    KernelEntryMismatch { expected: u32, actual: u32 },
    /// ELF segments must avoid VM-exclusive ABI pages even if permissions match.
    KernelAbiReservationOverlap { page: u32 },
    /// A page required by the frozen kernel artifact contract has no `PT_LOAD`.
    KernelPageMissing { role: KernelPageRole, va: u32 },
    /// A required kernel page is present, but its ELF permissions differ from L1.
    KernelPagePermissions {
        role: KernelPageRole,
        va: u32,
        expected: PagePermV1,
        actual: PagePermV1,
    },
    /// The ELF declares no loadable segment.
    NothingToLoad,
    /// A segment's page permissions are not expressible, i.e. they break W^X.
    PagePermissions { va: u32, elf_flags: u32 },
    /// Two segments want different permissions on one page. Page granularity means
    /// one of them would silently lose; the artifact must page-align the change.
    MixedPagePermissions {
        page: u32,
        first: PagePermV1,
        second: PagePermV1,
    },
    /// The image does not fit the region it was asked to occupy.
    OutsideRegion { va: u32, end: u32 },
    /// A slot id outside the profile's arena.
    UnknownSlot(u32),
    /// The view table refused a span, binding or projection.
    Backend(String),
    /// The backing store refused the bytes.
    Placement(String),
}

/// Where a published contract ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotPlacement {
    pub slot_id: u32,
    pub slot_base: u32,
    /// Load base of the image inside the slot.
    pub image_base: u32,
    /// Entry PC the kernel should hand to `HCALL_CONTEXT`.
    pub entry_pc: u32,
    pub pages: u32,
}

/// One page of the plan: where it goes and what it may do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedPage {
    va: u32,
    kernel_perm: PagePermV1,
}

/// Initial page contents used for cached publication: zero first, then place file bytes in PT_LOAD order.
fn materialize_kernel_pages(
    elf: &ElfFile,
    planned: &[PlannedPage],
) -> Result<Vec<[u8; 4096]>, LoadError> {
    let mut bytes = vec![[0; 4096]; planned.len()];
    for header in &elf.program_headers {
        if header.r#type != 1 || header.filesz == 0 {
            continue;
        }
        let end = (header.offset as usize)
            .checked_add(header.filesz as usize)
            .ok_or_else(|| LoadError::Placement("ELF range overflow".into()))?;
        let source = elf
            .data()
            .get(header.offset as usize..end)
            .ok_or_else(|| LoadError::Placement("ELF file range exceeds source".into()))?;
        for (index, page) in planned.iter().enumerate() {
            let start = u64::from(page.va).max(u64::from(header.vaddr));
            let end =
                (u64::from(page.va) + 4096).min(u64::from(header.vaddr) + source.len() as u64);
            if start >= end {
                continue;
            }
            let target = (start - u64::from(page.va)) as usize;
            let from = (start - u64::from(header.vaddr)) as usize;
            let len = (end - start) as usize;
            bytes[index][target..target + len].copy_from_slice(&source[from..from + len]);
        }
    }
    Ok(bytes)
}

/// Generate read-only templates from the production ELF page plan, excluding Host control pages and writable state.
pub(crate) fn immutable_kernel_pages(
    elf: &ElfFile,
) -> Result<Vec<(u32, PagePermV1, super::guest_memory::SharedPage)>, LoadError> {
    use txplane_abi::suite::stable_v1::layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_IMAGE_LAYOUT_V1};
    let mut plan = plan_kernel_artifact(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, elf)?;
    let control = ADDRESS_SPACE_PROFILE_V1.kernel_base + KERNEL_IMAGE_LAYOUT_V1.control_page_offset;
    let control_end = u64::from(control) + u64::from(KERNEL_IMAGE_LAYOUT_V1.control_page_size);
    plan.retain(|page| {
        page.kernel_perm & PAGE_W == 0 && !(page.va >= control && u64::from(page.va) < control_end)
    });
    let bytes = materialize_kernel_pages(elf, &plan)?;
    Ok(plan
        .into_iter()
        .zip(bytes)
        .map(|(page, bytes)| (page.va, page.kernel_perm, Arc::new(bytes)))
        .collect())
}

/// Page-level conditional helper proof for the selected Kernel. The callback cannot retain the borrowed proof or
/// use it as installation permission for an entry ABI or Host binding.
pub fn with_kernel_helper_proofs<T>(
    elf: &ElfFile,
    consume: impl FnOnce(
        &txplane_abi::support::rv32_module::ConditionalHelperSet<'_>,
    ) -> Result<T, String>,
) -> Result<T, String> {
    use txplane_abi::{
        suite::stable_v1::{
            hook::*,
            layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_BASE, KERNEL_IMAGE_LAYOUT_V1},
        },
        support::{
            rv32_module::{
                KernelHostProfile, KernelWritableRegion, ModuleInput, ReadOnlyRegion,
                prove_security_helpers,
            },
            rv32_verify::{ExecutableRegion, MAX_EXECUTABLE_BYTES},
        },
    };
    validate_kernel_artifact(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, elf)
        .map_err(|error| format!("Kernel helper layout: {error:?}"))?;
    // Project only ELF pages. Mutable VM ABI and control records supply neither known read-only contents nor global
    // helper write permission. Each entry contract grants access to its own buffers.
    let mut plan = plan_kernel_artifact(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, elf)
        .map_err(|error| format!("Kernel helper pages: {error:?}"))?;
    if plan.len() > MAX_EXECUTABLE_BYTES as usize / MEMORY_PAGE_SIZE as usize {
        return Err("Kernel helper mapped image exceeds analysis limit".into());
    }
    plan.sort_unstable_by_key(|page| page.va);
    // Mutable contents are not proof inputs: only their allowed address ranges
    // enter KernelWritableRegion. Do not allocate/zero the capacity reservation
    // just to discard its bytes below.
    let mut writable: Vec<KernelWritableRegion> = Vec::new();
    for page in plan.iter().filter(|page| page.kernel_perm & PAGE_W != 0) {
        if let Some(last) = writable.last_mut() {
            if u64::from(last.address) + u64::from(last.memory_size) == u64::from(page.va) {
                last.memory_size += MEMORY_PAGE_SIZE;
                continue;
            }
        }
        writable.push(KernelWritableRegion {
            address: page.va,
            memory_size: MEMORY_PAGE_SIZE,
        });
    }
    plan.retain(|page| page.kernel_perm & PAGE_W == 0);
    let bytes = materialize_kernel_pages(elf, &plan)
        .map_err(|error| format!("Kernel helper bytes: {error:?}"))?;
    let mut runs: Vec<(u32, PagePermV1, Vec<u8>)> = Vec::new();
    for (page, bytes) in plan.iter().zip(bytes) {
        if let Some((base, perm, contents)) = runs.last_mut() {
            if *perm == page.kernel_perm
                && u64::from(*base) + contents.len() as u64 == u64::from(page.va)
            {
                contents.extend_from_slice(&bytes);
                continue;
            }
        }
        runs.push((page.va, page.kernel_perm, bytes.to_vec()));
    }
    let mut executable = Vec::new();
    let mut readonly = Vec::new();
    for (address, perm, bytes) in &runs {
        if perm & PAGE_X != 0 {
            executable.push(ExecutableRegion {
                address: *address,
                bytes,
                memory_size: bytes.len() as u32,
            });
        } else {
            readonly.push(ReadOnlyRegion {
                address: *address,
                bytes,
            });
        }
    }
    let entries = [
        KERNEL_BASE + SECURITY_HELPER_REF_LEN_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_REF_READ_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
        KERNEL_BASE + SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
    ];
    let proof = prove_security_helpers(
        ModuleInput {
            executable: &executable,
            readonly: &readonly,
            entries: &entries,
            declared_stack: 1024,
        },
        &writable,
        &entries,
        KernelHostProfile::StableV1Production,
    )
    .map_err(|error| format!("Kernel helper closure: {error:?}"))?;
    consume(&proof)
}

/// Turn an ELF's segments into one permission per page, rejecting anything the
/// page-granular tables cannot express faithfully.
fn plan_pages(
    elf: &ElfFile,
    image_base: u32,
    region: (u32, u32),
) -> Result<Vec<PlannedPage>, LoadError> {
    let mut planned: Vec<PlannedPage> = Vec::new();
    let mut permissions = BTreeMap::new();
    for (start, end, elf_flags) in loadable_va_mappings(elf, image_base) {
        if start < region.0 || end > region.1 {
            return Err(LoadError::OutsideRegion { va: start, end });
        }
        let perm = PagePermV1::try_from(elf_flags).unwrap_or(0);
        if perm == 0 || !is_valid_page_perm(perm) {
            return Err(LoadError::PagePermissions {
                va: start,
                elf_flags,
            });
        }
        for va in (start..end).step_by(MEMORY_PAGE_SIZE as usize) {
            match permissions.get(&va).copied() {
                Some(existing) if existing != perm => {
                    return Err(LoadError::MixedPagePermissions {
                        page: va,
                        first: existing,
                        second: perm,
                    });
                }
                Some(_) => {}
                None => {
                    permissions.insert(va, perm);
                    planned.push(PlannedPage {
                        va,
                        kernel_perm: perm,
                    });
                }
            }
        }
    }
    if planned.is_empty() {
        return Err(LoadError::NothingToLoad);
    }
    Ok(planned)
}

/// Add every page touched by a host-declared kernel region.
///
/// ABI regions are byte ranges, while `GlobalMap` bindings are page ranges. Round
/// outward here, before any binding is published, and preserve W^X when a declared
/// region overlaps an ELF page.
fn plan_declared_region(
    planned: &mut Vec<PlannedPage>,
    permissions: &mut BTreeMap<u32, PagePermV1>,
    base: u32,
    size: u32,
    perm: PagePermV1,
) -> Result<(), LoadError> {
    if size == 0 {
        return Ok(());
    }

    let mask = MEMORY_PAGE_SIZE - 1;
    let first = base & !mask;
    let byte_end = base.checked_add(size).ok_or(LoadError::OutsideRegion {
        va: base,
        end: u32::MAX,
    })?;
    let page_end = byte_end.checked_add(mask).ok_or(LoadError::OutsideRegion {
        va: base,
        end: u32::MAX,
    })? & !mask;

    for va in (first..page_end).step_by(MEMORY_PAGE_SIZE as usize) {
        match permissions.get(&va).copied() {
            Some(existing) if existing != perm => {
                return Err(LoadError::MixedPagePermissions {
                    page: va,
                    first: existing,
                    second: perm,
                });
            }
            Some(_) => {}
            None => {
                permissions.insert(va, perm);
                planned.push(PlannedPage {
                    va,
                    kernel_perm: perm,
                });
            }
        }
    }
    Ok(())
}

fn require_kernel_region(
    planned: &[PlannedPage],
    role: KernelPageRole,
    base: u32,
    size: u32,
    expected: PagePermV1,
) -> Result<(), LoadError> {
    let mask = MEMORY_PAGE_SIZE - 1;
    let first = base & !mask;
    if size == 0 {
        return Err(LoadError::KernelPageMissing { role, va: first });
    }
    let byte_end = base.checked_add(size).ok_or(LoadError::OutsideRegion {
        va: base,
        end: u32::MAX,
    })?;
    let page_end = byte_end.checked_add(mask).ok_or(LoadError::OutsideRegion {
        va: base,
        end: u32::MAX,
    })? & !mask;

    for va in (first..page_end).step_by(MEMORY_PAGE_SIZE as usize) {
        let Some(actual) = planned
            .iter()
            .find(|page| page.va == va)
            .map(|page| page.kernel_perm)
        else {
            return Err(LoadError::KernelPageMissing { role, va });
        };
        if actual != expected {
            return Err(LoadError::KernelPagePermissions {
                role,
                va,
                expected,
                actual,
            });
        }
    }
    Ok(())
}

/// Build and validate the immutable part of the formal kernel publication plan.
///
/// The boot code and unified entry are properties of the admitted ELF artifact. The
/// host supplies the stack, control page and `KernelState` from the frozen layout,
/// while refusing any ELF segment that gives those pages conflicting permissions.
fn plan_kernel_artifact(
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
) -> Result<Vec<PlannedPage>, LoadError> {
    profile
        .validate()
        .map_err(LoadError::InvalidAddressSpaceProfile)?;
    let entry =
        derive_kernel_entry(profile.kernel_base, layout).map_err(LoadError::InvalidKernelLayout)?;
    if elf.header.entry != profile.kernel_base {
        return Err(LoadError::KernelEntryMismatch {
            expected: profile.kernel_base,
            actual: elf.header.entry,
        });
    }

    let region = (
        profile.kernel_base,
        profile.kernel_base.saturating_add(layout.kernel_span),
    );
    // Kernel PT_LOAD addresses are absolute, so the placement base is zero.
    let planned = plan_pages(elf, 0, region)?;
    require_kernel_region(
        &planned,
        KernelPageRole::Boot,
        profile.kernel_base,
        MEMORY_PAGE_SIZE,
        PAGE_R | PAGE_X,
    )?;
    require_kernel_region(
        &planned,
        KernelPageRole::UnifiedEntry,
        entry.entry_pc,
        MEMORY_PAGE_SIZE,
        PAGE_R | PAGE_X,
    )?;
    Ok(planned)
}

/// Complete the pure kernel plan with regions owned by the active VM layout.
///
/// Keeping this separate from publication lets CLI/bootstrap reject an ELF that
/// collides with the synthesized stack, ABI seal page, control page or `KernelState`
/// before the VM backend is configured or a boot view is created.
pub(crate) fn plan_kernel_image(
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
) -> Result<Vec<PlannedPage>, LoadError> {
    let mut planned = plan_kernel_artifact(profile, layout, elf)?;
    // Keep first-seen publication order, but avoid rescanning every preceding
    // page for each expanded reservation (quadratic in the reserved capacity).
    let mut permissions = planned.iter().map(|p| (p.va, p.kernel_perm)).collect();
    let stack_base = profile.kernel_base + layout.stack_base_offset;
    let control_page = profile.kernel_base + layout.control_page_offset;
    let abi_prefix_size =
        control_page
            .checked_sub(POOL_ABI_RESERVATION_BASE)
            .ok_or(LoadError::OutsideRegion {
                va: POOL_ABI_RESERVATION_BASE,
                end: control_page,
            })?;
    let abi_metadata_base = POOL_ABI_RESERVATION_BASE + ABI_DIRECTORY_PAGE_OFFSET;
    // Merging equal permissions establishes permission compatibility only. The ABI reservation contains module
    // contexts, outputs and dedicated stacks. It cannot also serve as a helper's writable ELF globals. This check
    // still allows a separate ELF-provided Kernel boot stack.
    if let Some(page) = planned.iter().find(|page| {
        page.va < POOL_ABI_RESERVATION_END_EXCLUSIVE
            && u64::from(page.va) + u64::from(MEMORY_PAGE_SIZE)
                > u64::from(POOL_ABI_RESERVATION_BASE)
    }) {
        return Err(LoadError::KernelAbiReservationOverlap { page: page.va });
    }
    let occupancy_log = POOL_ABI_RESERVATION_BASE + SLOT_OCCUPANCY_LOG_OFFSET;
    // The control page is kernel read-only: the interpreter publishes
    // `TrapRecordV1` through the backend binding. Giving the kernel write authority
    // here would let it forge the record it is about to be handed. Other mutable
    // public ABI records and import buffers remain NX. The optional module
    // image pool is deliberately not mapped here: executable module bytes require a
    // separate admission result rather than a zero-filled bootstrap mapping.
    // The selected Profile is likewise mapped by runtime publication according
    // to its validated actual length, rather than its maximum reservation.
    for (base, size, perm) in [
        (stack_base, layout.stack_size, PAGE_R | PAGE_W),
        // EntryMetadata is imported through TX input. DLT and input extension
        // pages are prepared from actual factory lengths, never capacity.
        // Host seal, process tables and trusted-kernel records preceding the
        // control page. The ASP itself lives at ABI+POOL_ASP_OFFSET.
        (POOL_ABI_RESERVATION_BASE, abi_prefix_size, PAGE_R | PAGE_W),
        (control_page, layout.control_page_size, PAGE_R),
        (
            txplane_abi::suite::stable_v1::layout::KERNEL_METADATA_PAGE_VA,
            txplane_abi::suite::stable_v1::layout::KERNEL_METADATA_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (
            txplane_abi::suite::stable_v1::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_VA,
            txplane_abi::suite::stable_v1::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (abi_metadata_base, MEMORY_PAGE_SIZE, PAGE_R | PAGE_W),
        (
            LOADED_MODULE_TABLE_ADDRESS,
            MEMORY_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (
            super::module_runtime::image_seal::ADDRESS,
            MEMORY_PAGE_SIZE,
            PAGE_R | PAGE_W,
        ),
        (TX_EXECUTION_INPUT_VA, MEMORY_PAGE_SIZE, PAGE_R | PAGE_W),
        (occupancy_log, SlotOccupancyLogV1::BYTE_LEN, PAGE_R | PAGE_W),
        (
            txplane_abi::suite::stable_v1::layout::KERNEL_STATE_VA,
            txplane_abi::suite::stable_v1::layout::KERNEL_STATE_SIZE,
            PAGE_R | PAGE_W,
        ),
    ] {
        plan_declared_region(&mut planned, &mut permissions, base, size, perm)?;
    }
    Ok(planned)
}

/// Validate a kernel ELF against the active profile without changing VM state.
///
/// CLI preflight, embedders and the authoritative publisher all use this same
/// function so artifact admission cannot drift between entry paths.
pub fn validate_kernel_artifact(
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
) -> Result<(), LoadError> {
    validate_kernel_configuration(elf)?;
    plan_kernel_image(profile, layout, elf).map(|_| ())
}

pub(super) fn validate_kernel_configuration(elf: &ElfFile) -> Result<(), LoadError> {
    if !txplane_abi::configuration::kernel_execution_config_matches(elf.data()) {
        return Err(LoadError::Placement(
            "Kernel execution configuration identity must match and occupy one readonly PT_LOAD".into(),
        ));
    }
    // In-memory ElfFile fixtures/embedders can also supply parsed headers.
    // Validate that the headers the publisher will consume retain the carrier.
    let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
    let offset = memchr::memmem::find(elf.data(), note).expect("validated identity") as u64;
    let end = offset + note.len() as u64;
    let mut carriers = elf.program_headers().iter().filter(|header| {
        header.r#type == 1 && u64::from(header.offset) <= offset
            && end <= u64::from(header.offset) + u64::from(header.filesz)
    });
    if !carriers.next().is_some_and(|header| {
        header.flags & 4 != 0 && header.flags & 2 == 0 && header.filesz <= header.memsz
    }) || carriers.next().is_some() {
        return Err(LoadError::Placement("Kernel execution configuration identity has invalid parsed carrier".into()));
    }
    Ok(())
}

/// Adopt, bind and (optionally) project every planned page on a staged table.
fn publish_pages(
    tables: &mut MemoryViewTable,
    planned: &[PlannedPage],
    user_view: Option<u32>,
) -> Result<(), LoadError> {
    let backend = |error| LoadError::Backend(format!("{error:?}"));
    // One span per contiguous, identically protected extent. Page permissions
    // remain explicit; holes and permission boundaries never join an extent.
    for run in planned.chunk_by(|a, b| {
        a.va.checked_add(MEMORY_PAGE_SIZE) == Some(b.va) && a.kernel_perm == b.kernel_perm
    }) {
        let page = &run[0];
        let count = run.len() as u32;
        let span = tables
            .adopt_backend_span(page.va / MEMORY_PAGE_SIZE, count)
            .map_err(backend)?;
        tables
            .bind_global(page.va, count, span, 0, page.kernel_perm)
            .map_err(backend)?;
        if let Some(view_id) = user_view {
            tables
                .set_view_perm(view_id, page.va, count, PAGE_U | page.kernel_perm)
                .map_err(backend)?;
        }
    }
    Ok(())
}

/// Copy the ELF's bytes into the pages a staged table has just bound.
///
/// Resolved through the bindings rather than assuming the mapping is the identity,
/// so the loader keeps working for any future placement.
fn place_bytes(
    state: &mut VMState,
    tables: &MemoryViewTable,
    elf: &ElfFile,
    image_base: u32,
) -> Result<(), LoadError> {
    const PT_LOAD: u32 = 1;
    for header in &elf.program_headers {
        if header.r#type != PT_LOAD || header.memsz == 0 {
            continue;
        }
        let va = image_base.wrapping_add(header.vaddr);
        let file_start = header.offset as usize;
        let file_end = file_start.saturating_add(header.filesz as usize);
        if file_end > elf.data.len() {
            return Err(LoadError::Placement(format!(
                "PT_LOAD file range escapes the artifact at vaddr=0x{:08X}",
                header.vaddr
            )));
        }
        // `memsz > filesz` is `.bss`: the page came from the backing store, which the
        // host zeroes for the whole image below.
        write_through(state, tables, va, &elf.data[file_start..file_end])?;
    }
    Ok(())
}

/// Zero every planned page before the segment bytes land on it.
fn zero_pages(
    state: &mut VMState,
    tables: &MemoryViewTable,
    planned: &[PlannedPage],
) -> Result<(), LoadError> {
    for page in planned {
        reset_zero_page(state, tables, page.va)?;
    }
    Ok(())
}

fn reset_zero_page(
    state: &mut VMState,
    tables: &MemoryViewTable,
    va: u32,
) -> Result<(), LoadError> {
    let page = tables
        .bootstrap_backend_page(va)
        .map_err(|error| LoadError::Backend(format!("{error:?}")))?;
    state
        .memory
        .reset_zero_page(page)
        .map_err(LoadError::Placement)
}

/// Prepare only the actual bytes of a trusted bootstrap carrier. This runs
/// before Host activation and before Kernel entry; reclaim revokes and clears
/// these mappings before the next transaction can reuse the VM.
pub(crate) fn prepare_bootstrap_kernel_buffer(
    state: &mut VMState,
    address: u32,
    length: u32,
) -> Result<(), String> {
    state.ensure_bootstrap_memory("prepare_bootstrap_kernel_buffer")?;
    if length == 0 {
        return Ok(());
    }
    let end = address
        .checked_add(length)
        .ok_or("bootstrap buffer wraps")?;
    if address < POOL_ABI_RESERVATION_BASE || end > POOL_ABI_RESERVATION_END_EXCLUSIVE {
        return Err("bootstrap buffer escapes ABI reservation".into());
    }
    let first = address / MEMORY_PAGE_SIZE;
    let last = (end - 1) / MEMORY_PAGE_SIZE;
    for page in first..=last {
        let va = page * MEMORY_PAGE_SIZE;
        if let Some(binding) = state.memory_views.global_binding(va) {
            if binding.perm != PAGE_R | PAGE_W
                || binding.kernel_page != Some(super::memory_view::KernelPageClass::Data)
            {
                return Err("bootstrap buffer has incompatible existing mapping".into());
            }
            continue;
        }
        super::memory_view::bootstrap_identity_pages(
            &mut state.memory_views,
            va,
            1,
            PAGE_R | PAGE_W,
            None,
        )
        .map_err(|error| format!("map bootstrap buffer: {error:?}"))?;
        state
            .memory_views
            .mark_kernel_only(va, 1)
            .map_err(|error| format!("classify bootstrap buffer: {error:?}"))?;
        state.memory.reset_zero_page(page)?;
    }
    Ok(())
}

// Permission/mapping validation precedes this optimization. Only an absent
// sparse backing can skip initialization; resident and dense pages are cleared.
#[cfg(test)]
fn fresh_zero_backing(
    state: &VMState,
    tables: &MemoryViewTable,
    va: u32,
) -> Result<bool, LoadError> {
    let segments = tables
        .kernel_backend_address(va, MEMORY_PAGE_SIZE)
        .map_err(|error| LoadError::Backend(format!("{error:?}")))?;
    Ok(segments.len() == 1
        && segments[0].1 == MEMORY_PAGE_SIZE
        && segments[0].0 % MEMORY_PAGE_SIZE == 0
        && state
            .memory
            .is_unmaterialized_page(segments[0].0 / MEMORY_PAGE_SIZE))
}

fn write_through(
    state: &mut VMState,
    tables: &MemoryViewTable,
    va: u32,
    data: &[u8],
) -> Result<(), LoadError> {
    if data.is_empty() {
        return Ok(());
    }
    let len = u32::try_from(data.len())
        .map_err(|_| LoadError::Placement("image segment exceeds RV32".to_string()))?;
    let segments = tables
        .kernel_backend_address(va, len)
        .map_err(|error| LoadError::Backend(format!("{error:?}")))?;
    let mut cursor = 0usize;
    for (physical, segment_len) in segments {
        let end = cursor + segment_len as usize;
        state
            .memory
            .write_bytes(physical, &data[cursor..end])
            .map_err(LoadError::Placement)?;
        cursor = end;
    }
    Ok(())
}

/// Seed only the current capability and loaded-module carriers. Stable hooks
/// are derived from the sealed Profile; HKT0/MHT0 are no longer published.
fn publish_empty_kernel_directories(
    state: &mut VMState,
    tables: &MemoryViewTable,
) -> Result<(), LoadError> {
    let service_caps = ServiceCapTableV1::empty_active();
    for (address, words) in [
        (
            ServiceCapTableV1::reservation_address(),
            [
                service_caps.magic,
                service_caps.version,
                service_caps.entry_count,
                service_caps.dispatch_count,
            ],
        ),
        (LOADED_MODULE_TABLE_ADDRESS, loaded_module_header(0)),
    ] {
        let mut encoded = [0u8; 16];
        for (index, word) in words.into_iter().enumerate() {
            let offset = index * 4;
            encoded[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        write_through(state, tables, address, &encoded)?;
    }
    Ok(())
}

/// Publish a contract into `slot_id` and project it into `view_id`.
///
/// The whole thing is staged on a copy of the view table, so a rejected image
/// leaves the live tables and every existing view untouched.
pub fn publish_contract(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    slot_id: u32,
    view_id: u32,
    elf: &ElfFile,
) -> Result<SlotPlacement, LoadError> {
    state
        .ensure_bootstrap_memory("publish_contract")
        .map_err(LoadError::Backend)?;
    let slot_base = profile
        .slot_base(slot_id)
        .ok_or(LoadError::UnknownSlot(slot_id))?;
    let slot_end = slot_base
        .checked_add(profile.slot_span)
        .ok_or(LoadError::UnknownSlot(slot_id))?;
    let image_base = slot_base + TXPLANE_SLOT_IMAGE_OFFSET;

    let planned = plan_pages(elf, image_base, (slot_base, slot_end))?;
    let mut tables = state.memory_views.clone();
    publish_pages(&mut tables, &planned, Some(view_id))?;
    zero_pages(state, &tables, &planned)?;
    place_bytes(state, &tables, elf, image_base)?;

    state.memory_views = tables;
    Ok(SlotPlacement {
        slot_id,
        slot_base,
        image_base,
        entry_pc: resolve_entry_at_base(elf, image_base),
        pages: planned.len() as u32,
    })
}

/// Publish the kernel image plus the host-owned regions its layout declares.
///
/// Kernel pages are bound in the `GlobalMap` and never projected, so USER mode
/// cannot see them in any view (§3). The stack, ABI seal page, control page and
/// control area come from the layout rather than from the artifact's segments.
/// This generic artifact publisher deliberately leaves policy/hook/module
/// directories absent; it must not silently choose an empty security policy for
/// its caller. Use [`publish_kernel_image_with_empty_directories`] only when the
/// caller has explicitly selected the no-policy bootstrap profile.
pub fn publish_kernel_image(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
) -> Result<(), LoadError> {
    publish_kernel_image_with_directory_seed(state, profile, layout, elf, false)
}

/// Publish a runnable kernel for the explicit no-policy bootstrap profile.
///
/// Suite 2 CAP0 and the current kernel's Suite 3 HKT0/MHT0/KMD0 extensions receive
/// canonical magic/version headers with zero rows. This is a policy choice by the
/// bootstrap caller, not an implicit side effect of generic ELF publication.
pub fn publish_kernel_image_with_empty_directories(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
) -> Result<(), LoadError> {
    publish_kernel_image_with_directory_seed(state, profile, layout, elf, true)
}

fn publish_kernel_image_with_directory_seed(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
    seed_empty_directories: bool,
) -> Result<(), LoadError> {
    state
        .ensure_bootstrap_memory("publish_kernel_image")
        .map_err(LoadError::Backend)?;
    validate_kernel_configuration(elf)?;
    publish_kernel_image_inner(
        state,
        profile,
        layout,
        elf,
        seed_empty_directories,
        None,
        None,
        None,
    )
}

pub(crate) fn publish_cached_kernel_image(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
    cache: &ImagePageCache,
) -> Result<(), LoadError> {
    state
        .ensure_bootstrap_memory("publish_kernel_image")
        .map_err(LoadError::Backend)?;
    validate_kernel_configuration(elf)?;
    publish_kernel_image_inner(state, profile, layout, elf, true, Some(cache), None, None)
}

/// The immutable runtime may supply an ELF content digest, never a page plan or
/// transaction permission. A foreign ELF falls back to the raw content hash.
#[cfg(not(feature = "host-mmu-only"))]
pub(crate) fn publish_runtime_kernel_image(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
    cache: &ImagePageCache,
    runtime: &super::module_runtime::ValidatedStableRuntimeImage,
) -> Result<(), LoadError> {
    state
        .ensure_bootstrap_memory("publish_kernel_image")
        .map_err(LoadError::Backend)?;
    if !runtime.kernel_configuration_matches(elf) {
        validate_kernel_configuration(elf)?;
    }
    publish_kernel_image_inner(
        state,
        profile,
        layout,
        elf,
        true,
        Some(cache),
        runtime.kernel_elf_digest(elf),
        None,
    )
}

pub(crate) fn publish_prepared_host_kernel_image(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    kernel: &super::host_kernel_content::PreparedHostKernelContent,
    cache: &ImagePageCache,
) -> Result<(), LoadError> {
    state
        .ensure_bootstrap_memory("publish_kernel_image")
        .map_err(LoadError::Backend)?;
    if !kernel.execution_configuration_matches() {
        return Err(LoadError::Placement(
            "Kernel execution configuration identity mismatch".into(),
        ));
    }
    let planned = kernel.page_plan(profile, layout)?;
    publish_kernel_image_inner(
        state,
        profile,
        layout,
        kernel.elf(),
        true,
        Some(cache),
        Some(kernel.digest()),
        Some(&planned),
    )
}

fn publish_kernel_image_inner(
    state: &mut VMState,
    profile: &AddressSpaceProfileV1,
    layout: &KernelImageLayoutV1,
    elf: &ElfFile,
    seed_empty_directories: bool,
    cache: Option<&ImagePageCache>,
    content_digest: Option<&[u8; 32]>,
    prepared_plan: Option<&[PlannedPage]>,
) -> Result<(), LoadError> {
    // Every caller checks bootstrap authority before inspecting Kernel content.
    // A prepared plan is borrowed only from the immutable content carrier above,
    // checked against this geometry. Raw ELF callers always run full validation.
    // Both paths finish validation before publishing any transaction mapping.
    let owned_plan;
    let planned = if let Some(plan) = prepared_plan {
        plan
    } else {
        owned_plan = plan_kernel_image(profile, layout, elf)?;
        &owned_plan
    };

    let mut tables = state.memory_views.clone();
    publish_pages(&mut tables, &planned, None)?;
    // Kernel pages are not merely unprojected — they are unprojectable. Without the
    // marker, a single `SET_VIEW_PERM` from the kernel would open its own memory to
    // USER, because a page bound `R|W` satisfies a requested `R|W`.
    for run in planned.chunk_by(|a, b| {
        a.va.checked_add(MEMORY_PAGE_SIZE) == Some(b.va) && a.kernel_perm == b.kernel_perm
    }) {
        let page = &run[0];
        let count = run.len() as u32;
        let classified = if page.kernel_perm & PAGE_X != 0 {
            tables.mark_kernel_code(page.va, count)
        } else {
            tables.mark_kernel_only(page.va, count)
        };
        classified.map_err(|error| LoadError::Backend(format!("{error:?}")))?;
    }
    // This is host-written session state, never ordinary mutable Kernel data.
    // Seal the physical classification as well as the current R/NX binding so
    // rebind cannot make TrapRecord writable, and Host control permits can be
    // issued without weakening their ReadOnly classification check.
    tables
        .seal_kernel_read_only(
            profile.kernel_base + layout.control_page_offset,
            layout.control_page_size / MEMORY_PAGE_SIZE,
        )
        .map_err(|error| LoadError::Backend(format!("{error:?}")))?;
    if let Some(cache) = cache {
        let mut identity = b"TxPlane/KernelPagesV1\0".to_vec();
        let digest = content_digest
            .copied()
            .unwrap_or_else(|| txplane_abi::suite::stable_v1::artifact::sha256_digest(elf.data()));
        identity.extend_from_slice(&digest);
        // Bind the *validated complete plan*, including reserved zero pages.
        for page in planned {
            identity.extend_from_slice(&page.va.to_le_bytes());
            identity.extend_from_slice(&page.kernel_perm.to_le_bytes());
        }
        let pages = cache.cached_pages(
            txplane_abi::suite::stable_v1::artifact::sha256_digest(&identity),
            || kernel_page_templates(elf, &planned),
        )?;
        let control_base = profile.kernel_base + layout.control_page_offset;
        let control_end = u64::from(control_base) + u64::from(layout.control_page_size);
        for ((page, bytes), is_zero) in planned
            .iter()
            .zip(pages.pages.iter())
            .zip(pages.zero.iter())
        {
            // Guest-read-only is not host-immutable: TrapRecord and the entry
            // stamp belong to this session and are published by the CallGate.
            let host_control = page.va >= control_base && u64::from(page.va) < control_end;
            if page.kernel_perm & PAGE_W != 0 || host_control {
                if *is_zero {
                    reset_zero_page(state, &tables, page.va)?;
                } else {
                    write_through(state, &tables, page.va, bytes.as_ref())?;
                    cache.note_private_copy();
                }
            } else {
                let backend_page = tables
                    .bootstrap_backend_page(page.va)
                    .map_err(|error| LoadError::Backend(format!("{error:?}")))?;
                state
                    .memory
                    .adopt_shared_page(backend_page, Arc::clone(bytes))
                    .map_err(LoadError::Placement)?;
            }
        }
    } else {
        zero_pages(state, &tables, &planned)?;
        place_bytes(state, &tables, elf, 0)?;
    }
    if seed_empty_directories {
        publish_empty_kernel_directories(state, &tables)?;
    }
    write_through(
        state,
        &tables,
        POOL_ABI_RESERVATION_BASE + POOL_ASP_OFFSET,
        &profile.to_le_bytes(),
    )?;
    state.memory_views = tables;
    Ok(())
}

/// The permission bits a contract page may carry, for diagnostics.
pub const CONTRACT_PAGE_PERMS: [PagePermV1; 3] = [PAGE_R, PAGE_R | PAGE_W, PAGE_R | PAGE_X];

/// One region of a domain instantiated in a slot.
///
/// The five regions of `DomainLayoutV1`, each starting on its own page so W^X
/// holds per page: code is the only executable one, and everything the guest may
/// write comes after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageRegion {
    pub kind: RegionKind,
    pub base: u32,
    pub pages: u32,
    /// Kernel permissions; the user projection is these plus `PAGE_U`.
    pub perm: PagePermV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// Shared from the artifact: bound, never copied.
    Code,
    /// Shared from the artifact.
    Rodata,
    /// Cloned per slot from the artifact's template, then relocated.
    Data,
    /// Fresh zero pages.
    Heap,
    /// Fresh zero pages.
    Stack,
}

/// Where a domain's regions land when its image is instantiated at `slot_base`.
///
/// Derived entirely from `DomainLayoutV1`, so two nodes computing it from the same
/// artifact and the same slot get the same addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotGeometry {
    pub image_base: u32,
    pub entry_pc: u32,
    pub regions: Vec<ImageRegion>,
    /// Top of the domain's stack, which the kernel hands to the context.
    pub stack_top: u32,
}

impl SlotGeometry {
    pub fn region(&self, kind: RegionKind) -> Option<&ImageRegion> {
        self.regions.iter().find(|region| region.kind == kind)
    }
}

/// Lay out a domain inside `slot_base` from its normalized layout.
///
/// All consumers use the shared canonical algorithm: stack at the slot top,
/// one unmapped guard page, and an unmapped gap after the heap.
pub fn plan_slot_geometry(
    layout: &DomainLayoutV1,
    domain_entry_offset: u32,
    slot_base: u32,
    slot_span: u32,
) -> Result<SlotGeometry, LoadError> {
    let canonical = canonical_slot_regions_gk(
        slot_base,
        slot_span,
        &LayoutSizesV1 {
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        },
    )
    .map_err(|_| LoadError::OutsideRegion {
        va: slot_base,
        end: slot_base.saturating_add(slot_span),
    })?;
    geometry_from_canonical(layout, domain_entry_offset, canonical)
}

/// T6 member layout starts at its frozen MemberBase instead of reserving the
/// legacy per-slot boot prefix. The supplied span is exactly this member's
/// canonical footprint, including its guard and stack.
pub fn plan_member_geometry(
    layout: &DomainLayoutV1,
    domain_entry_offset: u32,
    member_base: u32,
) -> Result<SlotGeometry, LoadError> {
    let member_span = layout.slot_footprint();
    let canonical = canonical_slot_regions(
        member_base,
        member_span,
        &LayoutSizesV1 {
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        },
    )
    .map_err(|_| LoadError::OutsideRegion {
        va: member_base,
        end: member_base.saturating_add(member_span),
    })?;
    geometry_from_canonical(layout, domain_entry_offset, canonical)
}

fn geometry_from_canonical(
    layout: &DomainLayoutV1,
    domain_entry_offset: u32,
    canonical: CanonicalSlotRegionsV1,
) -> Result<SlotGeometry, LoadError> {
    let image_base = canonical.code.base;
    let mut regions = Vec::new();
    for (kind, range, perm) in [
        (RegionKind::Code, canonical.code, PAGE_R | PAGE_X),
        (RegionKind::Rodata, canonical.rodata, PAGE_R),
        (RegionKind::Data, canonical.data, PAGE_R | PAGE_W),
        (RegionKind::Heap, canonical.heap, PAGE_R | PAGE_W),
        (RegionKind::Stack, canonical.stack, PAGE_R | PAGE_W),
    ] {
        if range.is_empty() {
            continue;
        }
        regions.push(ImageRegion {
            kind,
            base: range.base,
            pages: range.len() / MEMORY_PAGE_SIZE,
            perm,
        });
    }

    let code = regions
        .iter()
        .find(|region| region.kind == RegionKind::Code)
        .ok_or(LoadError::NothingToLoad)?;
    if domain_entry_offset
        .checked_add(4)
        .is_none_or(|end| end > layout.code_size)
        || domain_entry_offset % 4 != 0
    {
        return Err(LoadError::OutsideRegion {
            va: code.base,
            end: code.base.saturating_add(domain_entry_offset),
        });
    }
    Ok(SlotGeometry {
        image_base,
        entry_pc: code.base + domain_entry_offset,
        regions,
        stack_top: canonical.stack.end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::module_runtime::MODULE_IMAGE_POOL_ADDRESS;
    use txplane_abi::suite::stable_v1::layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_IMAGE_LAYOUT_V1};
    use txplane_abi::suite::stable_v1::ledger::TX_EXECUTION_INPUT_CAPACITY;

    #[test]
    fn image_extents_share_spans_only_across_contiguous_equal_permissions() {
        let mut tables = MemoryViewTable::default();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 32,
            alloc_base_page: 16,
            alloc_limit_page: 32,
            user_arena_base: 0x10000,
            slot_span: 0x4000,
            max_slots: 4,
        });
        let planned = [
            PlannedPage {
                va: 0x1000,
                kernel_perm: PAGE_R | PAGE_W,
            },
            PlannedPage {
                va: 0x2000,
                kernel_perm: PAGE_R | PAGE_W,
            },
            PlannedPage {
                va: 0x3000,
                kernel_perm: PAGE_R,
            },
            PlannedPage {
                va: 0x5000,
                kernel_perm: PAGE_R,
            },
        ];
        publish_pages(&mut tables, &planned, None).unwrap();
        let first = tables.global_binding(0x1000).unwrap();
        let second = tables.global_binding(0x2000).unwrap();
        let readonly = tables.global_binding(0x3000).unwrap();
        let after_hole = tables.global_binding(0x5000).unwrap();
        assert_eq!(first.span, second.span);
        assert_eq!((first.span_page, second.span_page), (0, 1));
        assert_ne!(second.span, readonly.span);
        assert_ne!(readonly.span, after_hole.span);
        assert_eq!(readonly.perm, PAGE_R);
        assert!(tables.global_binding(0x4000).is_none());
        assert_eq!(tables.span_backend_page(first.span).unwrap(), (1, 2));
    }

    #[test]
    fn reserved_zero_pages_stay_sparse_but_reused_pages_are_scrubbed() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let mut state = VMState::new(u32::MAX as usize + 1);
        let mut tables = state.memory_views.clone();
        tables.configure(MemoryBackendConfig {
            backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
            alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: profile.max_slots(),
        });
        let va = profile.kernel_base + KERNEL_IMAGE_LAYOUT_V1.stack_base_offset;
        let plan = [PlannedPage {
            va,
            kernel_perm: PAGE_R | PAGE_W,
        }];
        publish_pages(&mut tables, &plan, None).unwrap();
        assert!(fresh_zero_backing(&state, &tables, va).unwrap());
        zero_pages(&mut state, &tables, &plan).unwrap();
        assert!(fresh_zero_backing(&state, &tables, va).unwrap());
        write_through(&mut state, &tables, va, &[0xa5; 4]).unwrap();
        assert!(!fresh_zero_backing(&state, &tables, va).unwrap());
        zero_pages(&mut state, &tables, &plan).unwrap();
        let physical = tables.kernel_backend_address(va, 4).unwrap()[0].0;
        assert_eq!(state.memory.read_bytes(physical, 4).unwrap(), [0; 4]);
        assert!(fresh_zero_backing(&state, &tables, va + MEMORY_PAGE_SIZE).is_err());
    }

    #[test]
    fn kernel_page_materialization_preserves_segment_order_and_zero_fill() {
        let mut elf = synthetic_elf(&[(0xfc00_0000, 16, PF_R), (0xfc00_0008, 4, PF_R)]);
        let first = elf.program_headers[0].offset as usize;
        elf.data[first..first + 16].fill(0xa5);
        // The second segment overlays the middle four bytes of the first from a separate file range. Its BSS does
        // not zero them again.
        let second = elf.data.len() as u32;
        elf.data.extend_from_slice(&[1, 2, 3, 4]);
        elf.program_headers[1].offset = second;
        elf.program_headers[1].memsz = 8;
        let plan = plan_pages(&elf, 0, (0xfc00_0000, 0xfc00_1000)).unwrap();
        let pages = materialize_kernel_pages(&elf, &plan).unwrap();
        assert_eq!(pages.len(), 1);
        assert_eq!(&pages[0][..8], &[0xa5; 8]);
        assert_eq!(&pages[0][8..12], &[1, 2, 3, 4]);
        assert_eq!(&pages[0][12..16], &[0xa5; 4]);
        assert!(pages[0][16..].iter().all(|byte| *byte == 0));
        elf.program_headers[1].offset = u32::MAX;
        assert!(materialize_kernel_pages(&elf, &plan).is_err());
    }

    #[test]
    #[ignore = "requires TXPLANE_RISCV32_KERNEL from the current source build"]
    fn source_kernel_helpers_use_actual_mapped_pages() {
        use txplane_abi::suite::stable_v1::hook::SECURITY_HELPER_REF_LEN_OFFSET_V2;
        let path = std::env::var("TXPLANE_RISCV32_KERNEL").expect("TXPLANE_RISCV32_KERNEL must point to a source-built kernel ELF");
        let bytes = std::fs::read(path).unwrap();
        let mut elf = super::super::elf_loader::ElfParser::parse_data(&bytes).unwrap();
        let entries =
            with_kernel_helper_proofs(&elf, |proof| Ok(proof.entries().collect::<Vec<_>>()))
                .unwrap();
        assert_eq!(entries.len(), 4);
        println!("helper peaks for the mapped pages: {entries:?}");
        let address = ADDRESS_SPACE_PROFILE_V1.kernel_base + SECURITY_HELPER_REF_LEN_OFFSET_V2;
        let segment = elf
            .program_headers
            .iter()
            .find(|header| {
                header.r#type == 1
                    && address >= header.vaddr
                    && address - header.vaddr + 4 <= header.filesz
            })
            .unwrap();
        let offset = (segment.offset + address - segment.vaddr) as usize;
        elf.data[offset..offset + 4].copy_from_slice(&0x0005_00e7u32.to_le_bytes());
        let mut consumed = false;
        assert!(
            with_kernel_helper_proofs(&elf, |_| {
                consumed = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!consumed, "an unknown indirect call must not receive a closure proof");
    }

    /// One page cannot serve two permission sets: the artifact must page-align the
    /// change, which is exactly the defect that bit the kernel's own link script.
    #[test]
    fn a_page_shared_by_two_segments_is_rejected() {
        let elf = synthetic_elf(&[(0x0000, 0x40, PF_R | PF_X), (0x0040, 0x40, PF_R | PF_W)]);
        let error = plan_pages(&elf, 0x1000_0000, (0x1000_0000, 0x1040_0000)).unwrap_err();
        assert!(
            matches!(error, LoadError::MixedPagePermissions { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_writable_executable_segment_is_rejected() {
        let elf = synthetic_elf(&[(0x0000, 0x40, PF_R | PF_W | PF_X)]);
        let error = plan_pages(&elf, 0x1000_0000, (0x1000_0000, 0x1040_0000)).unwrap_err();
        assert!(
            matches!(error, LoadError::PagePermissions { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn an_image_larger_than_its_region_is_rejected() {
        let elf = synthetic_elf(&[(0x0000, 0x2000, PF_R | PF_X)]);
        let error = plan_pages(&elf, 0x1000_0000, (0x1000_0000, 0x1000_1000)).unwrap_err();
        assert!(
            matches!(error, LoadError::OutsideRegion { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn an_unaligned_declared_region_covers_both_touched_pages() {
        let mut planned: Vec<PlannedPage> = Vec::new();
        let mut permissions = planned.iter().map(|p| (p.va, p.kernel_perm)).collect();
        plan_declared_region(
            &mut planned,
            &mut permissions,
            0xFC00_0020,
            0x1000,
            PAGE_R | PAGE_W,
        )
        .unwrap();

        assert_eq!(
            planned.iter().map(|page| page.va).collect::<Vec<_>>(),
            vec![0xFC00_0000, 0xFC00_1000]
        );
        assert!(
            planned
                .iter()
                .all(|page| page.kernel_perm == PAGE_R | PAGE_W)
        );
    }

    #[test]
    fn configuration_record_requires_one_readonly_loadable_carrier() {
        use super::super::host_kernel_content::PreparedHostKernelContent;
        let good = valid_kernel_elf();
        validate_kernel_configuration(&good).unwrap();
        let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
        let offset = memchr::memmem::find(good.data(), note).unwrap();
        let index = good.program_headers.iter().position(|h| h.offset as usize == offset).unwrap();
        let mut outside = good.clone();
        outside.data[offset..offset + note.len()].fill(0);
        outside.data.extend_from_slice(note);
        let mut writable = good.clone();
        writable.program_headers[index].flags |= PF_W;
        let mut unreadable = good.clone();
        unreadable.program_headers[index].flags &= !PF_R;
        let mut aliased = good.clone();
        aliased.program_headers.push(aliased.program_headers[index].clone());
        for elf in [outside, writable, unreadable, aliased] {
            assert!(validate_kernel_configuration(&elf).is_err());
            assert!(!PreparedHostKernelContent::from_selected_elf(elf).execution_configuration_matches());
        }
    }

    #[test]
    fn direct_and_cached_publishers_reject_mixed_configuration_before_mapping() {
        use super::super::host_kernel_content::PreparedHostKernelContent;
        let mut elf = valid_kernel_elf();
        elf.data
            .extend_from_slice(&txplane_abi::configuration::EXECUTION_CONFIG_NOTE);
        let prepared = PreparedHostKernelContent::from_selected_elf(elf.clone());
        assert!(!prepared.execution_configuration_matches());
        let mut state = VMState::new(u32::MAX as usize + 1);
        let cache = ImagePageCache::default();
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        for result in [
            publish_kernel_image(&mut state, &profile, &layout, &elf),
            publish_kernel_image_with_empty_directories(&mut state, &profile, &layout, &elf),
            publish_cached_kernel_image(&mut state, &profile, &layout, &elf, &cache),
            publish_prepared_host_kernel_image(&mut state, &profile, &layout, &prepared, &cache),
        ] {
            assert!(
                matches!(result, Err(LoadError::Placement(ref reason)) if reason.contains("configuration identity")),
                "{result:?}"
            );
        }
    }

    #[test]
    fn prepared_plan_reuses_only_exact_immutable_content_and_geometry() {
        use super::super::host_kernel_content::PreparedHostKernelContent;
        let elf = valid_kernel_elf();
        let prepared = PreparedHostKernelContent::from_selected_elf(elf.clone());
        let first = prepared
            .page_plan(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1)
            .unwrap();
        let again = prepared
            .page_plan(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1)
            .unwrap();
        assert!(std::ptr::eq(first.as_ptr(), again.as_ptr()));
        assert_eq!(
            &*first,
            plan_kernel_image(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, &elf).unwrap()
        );

        let mut changed_layout = KERNEL_IMAGE_LAYOUT_V1;
        changed_layout.stack_size = 0;
        assert_eq!(
            prepared
                .page_plan(&ADDRESS_SPACE_PROFILE_V1, &changed_layout)
                .map(|p| p.into_owned()),
            plan_kernel_image(&ADDRESS_SPACE_PROFILE_V1, &changed_layout, &elf),
        );
        let mut changed_profile = ADDRESS_SPACE_PROFILE_V1;
        changed_profile.kernel_base = 0;
        assert!(
            prepared
                .page_plan(&changed_profile, &KERNEL_IMAGE_LAYOUT_V1)
                .is_err()
        );

        let mut foreign = elf;
        foreign.header.entry = 0;
        let rejected = PreparedHostKernelContent::from_selected_elf(foreign.clone());
        assert_eq!(
            rejected
                .page_plan(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1)
                .unwrap_err(),
            plan_kernel_image(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1, &foreign)
                .unwrap_err(),
        );
        assert!(
            prepared
                .page_plan(&ADDRESS_SPACE_PROFILE_V1, &KERNEL_IMAGE_LAYOUT_V1)
                .is_ok()
        );
    }

    #[test]
    fn a_declared_region_cannot_change_an_elf_pages_permissions() {
        let mut planned = vec![PlannedPage {
            va: 0xFC00_0000,
            kernel_perm: PAGE_R | PAGE_X,
        }];

        let mut permissions = planned.iter().map(|p| (p.va, p.kernel_perm)).collect();
        let error = plan_declared_region(
            &mut planned,
            &mut permissions,
            0xFC00_0020,
            0x1000,
            PAGE_R | PAGE_W,
        )
        .unwrap_err();
        assert_eq!(
            error,
            LoadError::MixedPagePermissions {
                page: 0xFC00_0000,
                first: PAGE_R | PAGE_X,
                second: PAGE_R | PAGE_W,
            }
        );
    }

    fn valid_kernel_elf() -> ElfFile {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        // The host is allowed to synthesize the stack from `KernelImageLayoutV1`;
        // omitting it here proves artifact admission does not revive the legacy
        // requirement that every kernel ELF carry a stack `PT_LOAD`.
        synthetic_elf(&[
            (profile.kernel_base, MEMORY_PAGE_SIZE, PF_R | PF_X),
            (
                profile.kernel_base + layout.entry_offset,
                MEMORY_PAGE_SIZE,
                PF_R | PF_X,
            ),
        ])
    }

    #[test]
    fn kernel_elf_cannot_alias_abi_reservation_even_with_matching_permissions() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let make = |base, size| {
            synthetic_elf(&[
                (profile.kernel_base, MEMORY_PAGE_SIZE, PF_R | PF_X),
                (
                    profile.kernel_base + layout.entry_offset,
                    MEMORY_PAGE_SIZE,
                    PF_R | PF_X,
                ),
                (base, size, PF_R | PF_W),
            ])
        };
        // The first, last and interior pages are exclusive. Page granularity cannot permit a segment to cross into
        // the reservation.
        for base in [
            POOL_ABI_RESERVATION_BASE,
            POOL_ABI_RESERVATION_BASE + 0x11000,
            POOL_ABI_RESERVATION_END_EXCLUSIVE - MEMORY_PAGE_SIZE,
        ] {
            assert_eq!(
                validate_kernel_artifact(&profile, &layout, &make(base, MEMORY_PAGE_SIZE)),
                Err(LoadError::KernelAbiReservationOverlap { page: base })
            );
        }
        assert_eq!(
            validate_kernel_artifact(
                &profile,
                &layout,
                &make(
                    POOL_ABI_RESERVATION_BASE - MEMORY_PAGE_SIZE,
                    2 * MEMORY_PAGE_SIZE
                )
            ),
            Err(LoadError::KernelAbiReservationOverlap {
                page: POOL_ABI_RESERVATION_BASE
            })
        );
        for base in [
            POOL_ABI_RESERVATION_BASE - MEMORY_PAGE_SIZE,
            POOL_ABI_RESERVATION_END_EXCLUSIVE,
            profile.kernel_base + layout.stack_base_offset,
        ] {
            validate_kernel_artifact(&profile, &layout, &make(base, MEMORY_PAGE_SIZE)).unwrap();
        }
        // Both cold and cached publication must fail before mapping, zeroing or updating any cache.
        let elf = make(POOL_ABI_RESERVATION_BASE + 0x11000, MEMORY_PAGE_SIZE);
        for cached in [false, true] {
            let mut state = VMState::new(u32::MAX as usize + 1);
            state.pc = 0x1234_5678;
            state
                .memory
                .write_bytes(profile.kernel_base, &[0xa5; 32])
                .unwrap();
            let before = format!("{:?}", state.memory_views);
            let cache = ImagePageCache::default();
            let result = if cached {
                publish_cached_kernel_image(&mut state, &profile, &layout, &elf, &cache)
            } else {
                publish_kernel_image(&mut state, &profile, &layout, &elf)
            };
            assert_eq!(
                result,
                Err(LoadError::KernelAbiReservationOverlap {
                    page: POOL_ABI_RESERVATION_BASE + 0x11000,
                })
            );
            assert_eq!(format!("{:?}", state.memory_views), before);
            assert_eq!(
                state.memory.read_bytes(profile.kernel_base, 32).unwrap(),
                [0xa5; 32]
            );
            assert_eq!(state.pc, 0x1234_5678);
            assert_eq!(cache.counters(), (0, 0, 0));
        }
    }

    #[test]
    fn kernel_entry_must_equal_frozen_kernel_base() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut elf = valid_kernel_elf();
        elf.header.entry = profile.kernel_base + 4;

        assert_eq!(
            validate_kernel_artifact(&profile, &layout, &elf),
            Err(LoadError::KernelEntryMismatch {
                expected: profile.kernel_base,
                actual: profile.kernel_base + 4,
            })
        );
    }

    #[test]
    fn larger_zero_capacity_does_not_allocate_or_copy_unused_backing() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let address = profile.kernel_base + 0x90000;
        let mut counts = Vec::new();
        for page_count in [1, 16] {
            let mut elf = valid_kernel_elf();
            elf.program_headers
                .push(super::super::elf_loader::ProgramHeader {
                    r#type: 1,
                    offset: 0,
                    vaddr: address,
                    paddr: address,
                    filesz: 0,
                    memsz: page_count * MEMORY_PAGE_SIZE,
                    flags: PF_R | PF_W,
                    align: MEMORY_PAGE_SIZE,
                });
            let mut state = VMState::new(u32::MAX as usize + 1);
            state.memory_views.configure(MemoryBackendConfig {
                backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
                alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
                alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                max_slots: profile.max_slots(),
            });
            let cache = ImagePageCache::default();
            publish_cached_kernel_image(&mut state, &profile, &layout, &elf, &cache).unwrap();
            counts.push(cache.counters());
            for offset in 0..page_count {
                assert!(
                    state
                        .memory
                        .sparse_page_ptr(address / MEMORY_PAGE_SIZE + offset)
                        .is_none()
                );
            }
            // The declared range is usable, but only an actual write materializes a page.
            let last = address + (page_count - 1) * MEMORY_PAGE_SIZE;
            state.write_backend_bytes(last, &[0x5a]).unwrap();
            assert_eq!(state.memory.read_bytes(last, 2).unwrap(), [0x5a, 0]);
            for offset in 0..page_count - 1 {
                assert!(
                    state
                        .memory
                        .sparse_page_ptr(address / MEMORY_PAGE_SIZE + offset)
                        .is_none()
                );
            }
        }
        assert_eq!(
            counts[0], counts[1],
            "maximum capacity changed fixed copy/allocation cost"
        );
    }

    #[test]
    fn cached_kernel_shares_only_immutable_pages_and_resets_private_pages() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let cache = ImagePageCache::default();
        let fresh = || {
            let mut state = VMState::new(u32::MAX as usize + 1);
            state.memory_views.configure(MemoryBackendConfig {
                backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
                alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
                alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                max_slots: profile.max_slots(),
            });
            state
        };
        let elf = valid_kernel_elf();
        let mut cold = fresh();
        publish_cached_kernel_image(&mut cold, &profile, &layout, &elf, &cache).unwrap();
        let counts = cache.counters();
        let stack = profile.kernel_base + layout.stack_base_offset;
        assert!(
            cold.memory
                .sparse_page_ptr(stack / MEMORY_PAGE_SIZE)
                .is_none()
        );
        cold.write_backend_bytes(stack, &[0xa5; 32]).unwrap();
        let capacity = txplane_abi::suite::stable_v1::capacity_observation::CapacityObservationV1::diagnostic_page_address();
        cold.write_backend_bytes(capacity, &[0xa5; 64]).unwrap();
        let mut warm = fresh();
        publish_cached_kernel_image(&mut warm, &profile, &layout, &elf, &cache).unwrap();
        assert_eq!(cache.counters().0, counts.0);
        assert_eq!(cache.counters().1, counts.1 * 2);
        let code_page = profile.kernel_base / MEMORY_PAGE_SIZE;
        assert!(Arc::ptr_eq(
            &cold.memory.shared_page(code_page).unwrap(),
            &warm.memory.shared_page(code_page).unwrap()
        ));
        assert!(warm.memory.write_bytes(profile.kernel_base, &[1]).is_err());
        assert!(
            warm.memory
                .sparse_page_ptr(stack / MEMORY_PAGE_SIZE)
                .is_none()
        );
        assert_eq!(warm.memory.read_bytes(stack, 32).unwrap(), [0; 32]);
        assert_eq!(cold.memory.read_bytes(stack, 32).unwrap(), [0xa5; 32]);
        assert_eq!(warm.memory.read_bytes(capacity, 64).unwrap(), [0; 64]);
        assert_eq!(cold.memory.read_bytes(capacity, 64).unwrap(), [0xa5; 64]);
        let control = profile.kernel_base + layout.control_page_offset;
        for state in [&cold, &warm] {
            assert_eq!(
                state
                    .memory_views
                    .global_binding(control)
                    .unwrap()
                    .kernel_page,
                Some(super::super::memory_view::KernelPageClass::ReadOnly)
            );
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            assert!(
                state
                    .memory_views
                    .translate_host_control(control, MEMORY_PAGE_SIZE)
                    .is_ok()
            );
        }
        warm.write_backend_bytes(control, &[0x42; 32]).unwrap();
        assert_eq!(cold.memory.read_bytes(control, 32).unwrap(), [0; 32]);
        {
            use super::super::host_kernel_content::PreparedHostKernelContent;
            // Include the marker before either cache population: the digest must
            // describe exactly the same source, not a trusted caller's label.
            let mut bytes = elf.data().to_vec();
            bytes.extend_from_slice(b"TXPLANE_ABI_SUITE_7");
            bytes.extend_from_slice(
                &txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE,
            );
            let sealed = PreparedHostKernelContent::parse(&bytes).unwrap();
            let raw = super::super::elf_loader::ElfParser::parse_data(&bytes).unwrap();
            let cache = ImagePageCache::default();
            let mut first = fresh();
            publish_cached_kernel_image(&mut first, &profile, &layout, &raw, &cache).unwrap();
            let before = cache.counters();
            first.write_backend_bytes(control, &[0x5a; 32]).unwrap();
            first.write_backend_bytes(stack, &[0xa5; 32]).unwrap();
            let mut second = fresh();
            publish_prepared_host_kernel_image(&mut second, &profile, &layout, &sealed, &cache)
                .unwrap();
            assert_eq!(cache.counters().0, before.0);
            assert!(Arc::ptr_eq(
                &first.memory.shared_page(code_page).unwrap(),
                &second.memory.shared_page(code_page).unwrap()
            ));
            assert_eq!(second.memory.read_bytes(control, 32).unwrap(), [0; 32]);
            assert_eq!(second.memory.read_bytes(stack, 32).unwrap(), [0; 32]);
            assert!(
                second
                    .memory
                    .write_bytes(profile.kernel_base, &[1])
                    .is_err()
            );

            // Sealed content is not layout or entry admission. Reject before
            // publication even if content facts were successfully constructed.
            bytes[24..28].copy_from_slice(&(profile.kernel_base + 4).to_le_bytes());
            let bad = PreparedHostKernelContent::parse(&bytes).unwrap();
            let before = cache.counters();
            let mut rejected = fresh();
            assert!(
                publish_prepared_host_kernel_image(&mut rejected, &profile, &layout, &bad, &cache)
                    .is_err()
            );
            assert_eq!(cache.counters(), before);
            assert!(
                rejected
                    .memory_views
                    .global_binding(profile.kernel_base)
                    .is_none()
            );
            let mut detached = sealed.elf().clone();
            detached.header.entry += 4;
            assert!(
                publish_cached_kernel_image(&mut fresh(), &profile, &layout, &detached, &cache)
                    .is_err()
            );
            assert_eq!(sealed.elf().header.entry, profile.kernel_base);
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_bootstrap_guard_valid_cached_kernel_still_initializes_before_publication() {
        use crate::core::memory_backend::MemoryBackendState;
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut state = VMState::new(u32::MAX as usize + 1);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
            alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: profile.max_slots(),
        });
        state.initialize_host_mmu_runtime().unwrap();
        let cache = ImagePageCache::default();
        publish_cached_kernel_image(&mut state, &profile, &layout, &valid_kernel_elf(), &cache)
            .unwrap();
        assert_eq!(
            state.memory_backend_state(),
            MemoryBackendState::HostBootstrap
        );
        assert!(cache.counters().0 > 0);
        assert!(
            state
                .memory
                .shared_page(profile.kernel_base / MEMORY_PAGE_SIZE)
                .is_some()
        );
        assert_eq!(
            state
                .memory_views
                .global_binding(profile.kernel_base)
                .unwrap()
                .kernel_page,
            Some(crate::core::memory_view::KernelPageClass::Code)
        );
        let stack = profile.kernel_base + layout.stack_base_offset;
        state.write_backend_bytes(stack, &[0xAB; 4]).unwrap();
        assert_eq!(state.load_word(stack).unwrap(), 0xABAB_ABAB);
    }

    #[test]
    fn immutable_module_page_cache_keys_all_source_bytes() {
        let cache = ImagePageCache::default();
        let source = vec![0xa5; 4097];
        let first = cache.module_pages(&source).unwrap();
        let second = cache.module_pages(&source).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.counters().0, 1);
        assert_eq!(first[1][0], 0xa5);
        assert!(first[1][1..].iter().all(|byte| *byte == 0));
        let mut different = source;
        different[4096] ^= 1;
        let third = cache.module_pages(&different).unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(cache.counters().0, 2);
        assert_eq!(first[1][0], 0xa5);
    }

    #[test]
    fn kernel_required_elf_pages_match_frozen_layout() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        validate_kernel_artifact(&profile, &layout, &valid_kernel_elf())
            .expect("the frozen boot/entry layout must be admitted");

        let boot = profile.kernel_base;
        let stack = profile.kernel_base + layout.stack_base_offset;
        let entry = profile.kernel_base + layout.entry_offset;
        let cases = [
            (
                "missing boot",
                vec![
                    (stack, layout.stack_size, PF_R | PF_W),
                    (entry, MEMORY_PAGE_SIZE, PF_R | PF_X),
                ],
                LoadError::KernelPageMissing {
                    role: KernelPageRole::Boot,
                    va: boot,
                },
            ),
            (
                "boot is not RX",
                vec![
                    (boot, MEMORY_PAGE_SIZE, PF_R | PF_W),
                    (stack, layout.stack_size, PF_R | PF_W),
                    (entry, MEMORY_PAGE_SIZE, PF_R | PF_X),
                ],
                LoadError::KernelPagePermissions {
                    role: KernelPageRole::Boot,
                    va: boot,
                    expected: PAGE_R | PAGE_X,
                    actual: PAGE_R | PAGE_W,
                },
            ),
            (
                "missing unified entry",
                vec![
                    (boot, MEMORY_PAGE_SIZE, PF_R | PF_X),
                    (stack, layout.stack_size, PF_R | PF_W),
                ],
                LoadError::KernelPageMissing {
                    role: KernelPageRole::UnifiedEntry,
                    va: entry,
                },
            ),
            (
                "unified entry is not RX",
                vec![
                    (boot, MEMORY_PAGE_SIZE, PF_R | PF_X),
                    (stack, layout.stack_size, PF_R | PF_W),
                    (entry, MEMORY_PAGE_SIZE, PF_R | PF_W),
                ],
                LoadError::KernelPagePermissions {
                    role: KernelPageRole::UnifiedEntry,
                    va: entry,
                    expected: PAGE_R | PAGE_X,
                    actual: PAGE_R | PAGE_W,
                },
            ),
        ];

        for (name, segments, expected) in cases {
            let mut elf = synthetic_elf(&segments);
            // Keep entry validation from masking the page condition under test.
            elf.header.entry = profile.kernel_base;
            assert_eq!(
                validate_kernel_artifact(&profile, &layout, &elf),
                Err(expected),
                "{name}"
            );
        }
    }

    #[test]
    fn rejected_kernel_admission_changes_neither_tables_nor_backing() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let stack = profile.kernel_base + layout.stack_base_offset;
        let elf = synthetic_elf(&[
            (profile.kernel_base, MEMORY_PAGE_SIZE, PF_R | PF_X),
            (stack, layout.stack_size, PF_R | PF_X),
            (
                profile.kernel_base + layout.entry_offset,
                MEMORY_PAGE_SIZE,
                PF_R | PF_X,
            ),
        ]);

        let mut state = VMState::new(u32::MAX as usize + 1);
        let sentinel = [0xA5; 32];
        state
            .memory
            .write_bytes(profile.kernel_base, &sentinel)
            .expect("seed kernel backing");
        state.pc = 0x1234_5678;
        let tables_before = format!("{:?}", state.memory_views);
        let bytes_before = state
            .memory
            .read_bytes(profile.kernel_base, sentinel.len())
            .expect("snapshot kernel backing");

        let error = publish_kernel_image(&mut state, &profile, &layout, &elf).unwrap_err();
        assert_eq!(
            error,
            LoadError::MixedPagePermissions {
                page: stack,
                first: PAGE_R | PAGE_X,
                second: PAGE_R | PAGE_W,
            }
        );
        assert_eq!(format!("{:?}", state.memory_views), tables_before);
        assert_eq!(
            state
                .memory
                .read_bytes(profile.kernel_base, sentinel.len())
                .unwrap(),
            bytes_before
        );
        assert_eq!(state.pc, 0x1234_5678);
    }

    #[test]
    fn bootstrap_buffers_follow_actual_lengths_and_reclaim_unused_directory_and_input_pages() {
        use txplane_abi::suite::stable_v1::domain::{DomainLayoutEntryV1, DomainLayoutTableV1};
        use txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_TABLE_OFFSET;
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let elf = valid_kernel_elf();
        let mut state = VMState::new(u32::MAX as usize + 1);
        for (input_len, rows) in [(128, 1), (TX_EXECUTION_INPUT_CAPACITY, 64), (128, 1)] {
            state.memory_views.configure(MemoryBackendConfig {
                backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
                alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
                alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
                user_arena_base: profile.user_arena_base,
                slot_span: profile.slot_span,
                max_slots: txplane_abi::suite::stable_v1::resource_budget::ACTIVE_SLOTS,
            });
            publish_kernel_image_with_empty_directories(&mut state, &profile, &layout, &elf)
                .unwrap();
            let directory = DomainLayoutTableV1::reservation_address();
            assert!(state.memory_views.global_binding(directory).is_none());
            assert!(
                state
                    .memory_views
                    .global_binding(POOL_ABI_RESERVATION_BASE + ENTRY_ABI_TABLE_OFFSET)
                    .is_none()
            );
            assert!(
                state
                    .memory_views
                    .global_binding(TX_EXECUTION_INPUT_VA + MEMORY_PAGE_SIZE)
                    .is_none()
            );
            let directory_len = 16 + rows * DomainLayoutEntryV1::BYTE_LEN;
            prepare_bootstrap_kernel_buffer(&mut state, directory, directory_len).unwrap();
            prepare_bootstrap_kernel_buffer(&mut state, TX_EXECUTION_INPUT_VA, input_len).unwrap();
            for (address, length, reservation) in [
                (
                    TX_EXECUTION_INPUT_VA,
                    input_len,
                    TX_EXECUTION_INPUT_CAPACITY,
                ),
                (directory, directory_len, DomainLayoutTableV1::BYTE_LEN),
            ] {
                let first = address / MEMORY_PAGE_SIZE;
                let used_end = (address + length).div_ceil(MEMORY_PAGE_SIZE);
                let end = (address + reservation).div_ceil(MEMORY_PAGE_SIZE);
                for page in first..end {
                    let binding = state.memory_views.global_binding(page * MEMORY_PAGE_SIZE);
                    assert_eq!(
                        binding.is_some(),
                        page < used_end,
                        "address={address:#x} page={page}"
                    );
                    if let Some(binding) = binding {
                        assert_eq!(
                            binding.kernel_page,
                            Some(super::super::memory_view::KernelPageClass::Data)
                        );
                        assert_eq!(binding.perm, PAGE_R | PAGE_W);
                        assert!(state.memory.sparse_page_ptr(binding.backend_page).is_none());
                    }
                }
                state
                    .write_backend_bytes(address + length - 1, &[0xa5])
                    .unwrap();
            }
            // Retained zero templates and future small imports cannot observe
            // bytes from the previous larger transaction.
            state.reclaim().unwrap();
            assert!(state.memory_views.global_binding(directory).is_none());
            assert!(
                state
                    .memory_views
                    .global_binding(TX_EXECUTION_INPUT_VA)
                    .is_none()
            );
        }
    }

    #[test]
    fn generic_kernel_publication_does_not_choose_an_empty_security_policy() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut state = VMState::new(u32::MAX as usize + 1);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
            alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: profile.max_slots(),
        });

        publish_kernel_image(&mut state, &profile, &layout, &valid_kernel_elf())
            .expect("publish the kernel artifact without a policy choice");

        for address in [
            POOL_ABI_RESERVATION_BASE + 0x11900, // retired HKT0
            POOL_ABI_RESERVATION_BASE + 0x11ca0, // retired MHT0
            ServiceCapTableV1::reservation_address(),
            LOADED_MODULE_TABLE_ADDRESS,
        ] {
            let segments = state
                .memory_views
                .kernel_backend_address(address, 16)
                .expect("the ABI directory page is backed");
            let mut header = Vec::new();
            for (physical, len) in segments {
                header.extend_from_slice(
                    &state
                        .memory
                        .read_bytes(physical, len as usize)
                        .expect("read an absent directory header"),
                );
            }
            assert_eq!(
                header, [0; 16],
                "generic artifact publication must leave policy selection to its caller"
            );
        }
    }

    #[test]
    fn capacity_diagnostics_are_zero_kernel_only_and_isolated_from_import_bytes() {
        use txplane_abi::suite::stable_v1::capacity_observation::{
            CAPACITY_OBSERVATION_MAGIC, CapacityObservationV1,
        };
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut state = VMState::new(u32::MAX as usize + 1);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
            alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: profile.max_slots(),
        });
        publish_kernel_image_with_empty_directories(
            &mut state,
            &profile,
            &layout,
            &valid_kernel_elf(),
        )
        .unwrap();
        let address = CapacityObservationV1::diagnostic_page_address();
        let read = |state: &VMState| {
            let mut words = [0; 16];
            for (index, word) in words.iter_mut().enumerate() {
                *word = state.load_word(address + index as u32 * 4).unwrap();
            }
            words
        };
        assert_eq!(
            read(&state),
            [0; 16],
            "old Kernel publishes no capacity record"
        );
        // Nonzero importer bytes, including a completely valid-looking stamp
        // at the retired address, must never become a Kernel observation.
        prepare_bootstrap_kernel_buffer(
            &mut state,
            TX_EXECUTION_INPUT_VA,
            TX_EXECUTION_INPUT_CAPACITY,
        )
        .unwrap();
        state
            .write_backend_bytes(
                TX_EXECUTION_INPUT_VA,
                &vec![0xa5; TX_EXECUTION_INPUT_CAPACITY as usize],
            )
            .unwrap();
        let forged: [u32; 16] = [
            CAPACITY_OBSERVATION_MAGIC,
            1,
            1,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let bytes: Vec<_> = forged.iter().flat_map(|word| word.to_le_bytes()).collect();
        state
            .write_backend_bytes(TX_EXECUTION_INPUT_VA + 0x120, &bytes)
            .unwrap();
        assert_eq!(
            read(&state),
            [0; 16],
            "IMPORT_TX cannot forge capacity evidence"
        );
        assert_eq!(
            state.memory_views.global_binding(address).unwrap().perm,
            PAGE_R | PAGE_W
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(address, 64, AccessKind::Execute)
                .is_err()
        );
        let base = profile.slot_base(0).unwrap();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                0,
                base,
                base,
                base + profile.slot_span,
            ))
            .unwrap();
        for access in [AccessKind::Read, AccessKind::Write, AccessKind::Execute] {
            assert!(
                state
                    .memory_views
                    .validate_user_range(view, address, 64, access)
                    .is_err()
            );
        }
        state.write_backend_bytes(address, &bytes).unwrap();
        assert_eq!(read(&state), forged);
        // Fresh-session cache reset is covered separately by
        // cached_kernel_shares_only_immutable_pages_and_resets_private_pages.
    }

    #[test]
    fn publishing_kernel_enforces_frozen_service_permissions() {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut state = VMState::new(u32::MAX as usize + 1);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: u32::MAX / MEMORY_PAGE_SIZE + 1,
            alloc_base_page: profile.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: profile.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: profile.user_arena_base,
            slot_span: profile.slot_span,
            max_slots: profile.max_slots(),
        });

        publish_kernel_image_with_empty_directories(
            &mut state,
            &profile,
            &layout,
            &valid_kernel_elf(),
        )
        .expect("publish valid frozen kernel");

        for (name, va, expected) in [
            ("boot", profile.kernel_base, PAGE_R | PAGE_X),
            (
                "stack",
                profile.kernel_base + layout.stack_base_offset,
                PAGE_R | PAGE_W,
            ),
            (
                "unified entry",
                profile.kernel_base + layout.entry_offset,
                PAGE_R | PAGE_X,
            ),
            (
                "address-space seal",
                POOL_ABI_RESERVATION_BASE,
                PAGE_R | PAGE_W,
            ),
            (
                "kernel ABI directories",
                POOL_ABI_RESERVATION_BASE + ABI_DIRECTORY_PAGE_OFFSET,
                PAGE_R | PAGE_W,
            ),
            ("transaction input", TX_EXECUTION_INPUT_VA, PAGE_R | PAGE_W),
            (
                "security evidence",
                txplane_abi::suite::stable_v1::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_VA,
                PAGE_R | PAGE_W,
            ),
            (
                "slot occupancy log",
                POOL_ABI_RESERVATION_BASE + SLOT_OCCUPANCY_LOG_OFFSET,
                PAGE_R | PAGE_W,
            ),
            (
                "control",
                profile.kernel_base + layout.control_page_offset,
                PAGE_R,
            ),
            (
                "kernel state",
                txplane_abi::suite::stable_v1::layout::KERNEL_STATE_VA,
                PAGE_R | PAGE_W,
            ),
            (
                "kernel metadata",
                txplane_abi::suite::stable_v1::layout::KERNEL_METADATA_PAGE_VA,
                PAGE_R | PAGE_W,
            ),
        ] {
            assert_eq!(
                state
                    .memory_views
                    .global_binding(va)
                    .unwrap_or_else(|| panic!("missing {name} binding at 0x{va:08X}"))
                    .perm,
                expected,
                "{name}"
            );
        }

        // Importing the entire transaction window must not overwrite the
        // Kernel's already-initialized diagnostic record (the old page aliased it).
        use txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1;
        let evidence_address = SecurityExecutionEvidenceV1::metadata_page_address();
        let evidence_bytes = SecurityExecutionEvidenceV1::empty().to_le_bytes();
        state
            .write_backend_bytes(evidence_address, &evidence_bytes)
            .unwrap();
        prepare_bootstrap_kernel_buffer(
            &mut state,
            TX_EXECUTION_INPUT_VA,
            TX_EXECUTION_INPUT_CAPACITY,
        )
        .unwrap();
        state
            .write_backend_bytes(
                TX_EXECUTION_INPUT_VA,
                &vec![0xa5; TX_EXECUTION_INPUT_CAPACITY as usize],
            )
            .unwrap();
        let mut actual = Vec::new();
        for (physical, length) in state
            .memory_views
            .translate_kernel(
                evidence_address,
                evidence_bytes.len() as u32,
                AccessKind::Read,
            )
            .unwrap()
        {
            actual.extend(state.memory.read_bytes(physical, length as usize).unwrap());
        }
        assert_eq!(actual.as_slice(), &evidence_bytes);
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(evidence_address, 80, AccessKind::Execute,)
                .is_err()
        );

        let boot = profile.kernel_base;
        let stack = profile.kernel_base + layout.stack_base_offset;
        let entry = profile.kernel_base + layout.entry_offset;
        let control = profile.kernel_base + layout.control_page_offset;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        assert!(
            state
                .memory_views
                .translate_host_control(control, MEMORY_PAGE_SIZE)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_code_range(boot, 4)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_code_range(entry, 4)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(stack, 4, AccessKind::Write)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(stack, 4, AccessKind::Execute)
                .is_err()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(control, 4, AccessKind::Read)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(control, 4, AccessKind::Write)
                .is_err()
        );

        let profile_address = POOL_ABI_RESERVATION_BASE + POOL_ASP_OFFSET;
        let mut stamped = Vec::new();
        for (physical, len) in state
            .memory_views
            .kernel_backend_address(profile_address, AddressSpaceProfileV1::BYTE_LEN)
            .expect("the host profile stamp is backed")
        {
            stamped.extend_from_slice(
                &state
                    .memory
                    .read_bytes(physical, len as usize)
                    .expect("read the host profile stamp"),
            );
        }
        assert_eq!(
            AddressSpaceProfileV1::from_le_bytes(&stamped),
            Some(profile),
            "kernel publication must stamp the exact profile used to derive its mappings"
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(
                    profile_address,
                    AddressSpaceProfileV1::BYTE_LEN,
                    AccessKind::Read
                )
                .is_ok()
        );

        let read_kernel_bytes = |address: u32, length: u32| {
            let mut bytes = Vec::new();
            for (physical, len) in state
                .memory_views
                .kernel_backend_address(address, length)
                .expect("the kernel record is backed")
            {
                bytes.extend_from_slice(
                    &state
                        .memory
                        .read_bytes(physical, len as usize)
                        .expect("read the kernel record"),
                );
            }
            bytes
        };
        let service_caps = ServiceCapTableV1::empty_active();

        for (name, address, expected) in [
            ("hooks", POOL_ABI_RESERVATION_BASE + 0x11900, [0; 4]),
            (
                "mandatory hooks",
                POOL_ABI_RESERVATION_BASE + 0x11ca0,
                [0; 4],
            ),
            (
                "service capabilities",
                ServiceCapTableV1::reservation_address(),
                [
                    service_caps.magic,
                    service_caps.version,
                    service_caps.entry_count,
                    service_caps.dispatch_count,
                ],
            ),
            (
                "kernel modules",
                LOADED_MODULE_TABLE_ADDRESS,
                [u32::from_le_bytes(*b"KMD0"), 3, 0, 0],
            ),
        ] {
            let header = read_kernel_bytes(address, 16);
            let words = header
                .chunks_exact(4)
                .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
                .collect::<Vec<_>>();
            assert_eq!(
                words, expected,
                "the selected no-policy profile must publish canonical empty {name}"
            );
        }
        assert!(
            state
                .memory_views
                .global_binding(MODULE_IMAGE_POOL_ADDRESS)
                .is_none(),
            "unadmitted module image pages must not become executable during bootstrap"
        );
    }

    use super::super::memory_view::{AccessKind, MemoryBackendConfig, MemoryViewMetadata};

    const TEST_PROFILE: AddressSpaceProfileV1 = AddressSpaceProfileV1 {
        version: AddressSpaceProfileV1::VERSION,
        user_arena_base: 0x0040_0000,
        slot_span: 0x0004_0000,
        object_arena_base: 0x0080_0000,
        kernel_base: 0x00C0_0000,
    };

    fn state_with_view() -> (VMState, u32) {
        let mut state = VMState::new(0x0100_0000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x1000,
            alloc_base_page: TEST_PROFILE.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: TEST_PROFILE.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: TEST_PROFILE.user_arena_base,
            slot_span: TEST_PROFILE.slot_span,
            max_slots: TEST_PROFILE.max_slots(),
        });
        let slot_base = TEST_PROFILE.slot_base(0).unwrap();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                0,
                slot_base,
                slot_base,
                slot_base + TEST_PROFILE.slot_span,
            ))
            .expect("view");
        (state, view)
    }

    /// A published contract is reachable exactly as its segments say: the code page
    /// executes from USER mode, the data page is writable and not executable, and the
    /// bytes are actually in the backing store.
    #[test]
    fn publishing_makes_a_slot_runnable() {
        let (mut state, view) = state_with_view();
        // Two page-aligned segments, so no page mixes permissions.
        let elf = synthetic_elf(&[(0x0000, 0x20, PF_R | PF_X), (0x1000, 0x20, PF_R | PF_W)]);
        let placement =
            publish_contract(&mut state, &TEST_PROFILE, 0, view, &elf).expect("publish");

        assert_eq!(placement.slot_id, 0);
        assert_eq!(
            placement.image_base,
            placement.slot_base + TXPLANE_SLOT_IMAGE_OFFSET
        );
        assert_eq!(placement.entry_pc, placement.image_base);
        assert_eq!(placement.pages, 2);

        let code = placement.image_base;
        let data = placement.image_base + MEMORY_PAGE_SIZE;
        for (va, kind, allowed) in [
            (code, AccessKind::Execute, true),
            (code, AccessKind::Write, false),
            (data, AccessKind::Write, true),
            (data, AccessKind::Execute, false),
        ] {
            assert_eq!(
                state
                    .memory_views
                    .validate_user_range(view, va, 4, kind)
                    .is_ok(),
                allowed,
                "0x{va:08X} {kind:?}"
            );
        }
        // Kernel-class access reaches the same pages, and nothing leaked into a
        // kernel-only window.
        assert!(
            state
                .memory_views
                .validate_kernel_range(code, 4, AccessKind::Read)
                .is_ok()
        );
        assert!(
            state
                .memory_views
                .validate_kernel_only_range(code, 4, AccessKind::Read)
                .is_err()
        );
    }

    /// §7's transaction rule: a rejected image leaves the tables exactly as they
    /// were, with no half-published page.
    #[test]
    fn a_rejected_image_publishes_nothing() {
        let (mut state, view) = state_with_view();
        let good = synthetic_elf(&[(0x0000, 0x20, PF_R | PF_X)]);
        publish_contract(&mut state, &TEST_PROFILE, 0, view, &good).expect("publish");
        let before = format!("{:?}", state.memory_views);

        // Slot 1 has no view of its own here, and the image also breaks W^X.
        let bad = synthetic_elf(&[(0x0000, 0x20, PF_R | PF_W | PF_X)]);
        let error = publish_contract(&mut state, &TEST_PROFILE, 1, view, &bad).unwrap_err();
        assert!(
            matches!(error, LoadError::PagePermissions { .. }),
            "{error:?}"
        );
        assert_eq!(
            format!("{:?}", state.memory_views),
            before,
            "a rejected image changed the tables"
        );

        // An unknown slot is refused before anything is staged.
        let error = publish_contract(&mut state, &TEST_PROFILE, u32::MAX, view, &good).unwrap_err();
        assert!(matches!(error, LoadError::UnknownSlot(_)), "{error:?}");
        assert_eq!(format!("{:?}", state.memory_views), before);
    }

    pub(super) const PF_X: u32 = 1;
    pub(super) const PF_W: u32 = 2;
    pub(super) const PF_R: u32 = 4;

    /// Minimal ELF32 little-endian RISC-V object with the given PT_LOAD segments.
    pub(super) fn synthetic_elf(segments: &[(u32, u32, u32)]) -> ElfFile {
        let ph_off = 52usize;
        let ph_count = segments.len();
        let data_off = ph_off + ph_count * 32;
        let mut bytes = vec![0u8; data_off];

        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 1; // ELF32
        bytes[5] = 1; // little endian
        bytes[6] = 1; // version
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&0xF3u16.to_le_bytes()); // RISC-V
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&segments[0].0.to_le_bytes()); // entry
        bytes[28..32].copy_from_slice(&(ph_off as u32).to_le_bytes());
        bytes[40..42].copy_from_slice(&52u16.to_le_bytes()); // ehsize
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes()); // phentsize
        bytes[44..46].copy_from_slice(&(ph_count as u16).to_le_bytes());

        for (index, (vaddr, size, flags)) in segments.iter().enumerate() {
            let base = ph_off + index * 32;
            let file_offset = data_off as u32;
            bytes[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            bytes[base + 4..base + 8].copy_from_slice(&file_offset.to_le_bytes());
            bytes[base + 8..base + 12].copy_from_slice(&vaddr.to_le_bytes());
            bytes[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            bytes[base + 16..base + 20].copy_from_slice(&size.to_le_bytes()); // filesz
            bytes[base + 20..base + 24].copy_from_slice(&size.to_le_bytes()); // memsz
            bytes[base + 24..base + 28].copy_from_slice(&flags.to_le_bytes());
            bytes[base + 28..base + 32].copy_from_slice(&4u32.to_le_bytes()); // align
        }
        let payload = segments.iter().map(|(_, size, _)| *size).max().unwrap_or(0);
        bytes.resize(data_off + payload as usize, 0);
        // Give one readonly segment its own file payload for the identity.
        // Other segments may share their original bytes, but cannot alias this
        // record. Non-Kernel geometry fixtures need no configuration identity.
        let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
        if let Some((index, (_, size, _))) = segments.iter().enumerate().find(|(_, (_, size, flags))| {
            *size as usize >= note.len() && flags & PF_R != 0 && flags & PF_W == 0
        }) {
            let offset = bytes.len();
            let ph = ph_off + index * 32;
            bytes[ph + 4..ph + 8].copy_from_slice(&(offset as u32).to_le_bytes());
            bytes.resize(offset + *size as usize, 0);
            bytes[offset..offset + note.len()].copy_from_slice(note);
        }

        super::super::elf_loader::ElfParser::parse_data(&bytes).expect("synthetic ELF must parse")
    }
}
