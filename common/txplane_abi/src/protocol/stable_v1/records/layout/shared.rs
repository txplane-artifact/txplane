//! Frozen Layout V1 shared constants and bounds.
//!
//! **T2-ASP**: TxPlane kernel active geometry is the paper high-kernel profile
//! (`user < object < kernel`, power-of-two `slot_span`). Legacy low-kernel
//! GkSpawn (kernel @ 0, 96 MiB non-pow2 span) is retained only as test geometry.

use super::gate::{KERNEL_BASE, KERNEL_IMAGE_LAYOUT_V1};
use crate::protocol::stable_v1::records::pool::pool_deploy::PoolDeployError;

/// Guest mini-kernel image base (paper high-kernel; [`POOL_KERNEL_RESERVE`] below 4 GiB).
///
/// Not a literal of its own: the kernel base has exactly one definition, and every
/// address below derives from it. Restating it here is how a retarget once moved the
/// linked kernel without moving the pool addresses that describe the same region.
pub const POOL_KERNEL_BASE: u32 = KERNEL_BASE;
/// Kernel private VA size (`KernelReserve = 2^32 - kernel_base` = 64 MiB).
pub const POOL_KERNEL_RESERVE: u32 = crate::configuration::KERNEL_RESERVE;
/// SoftTrap / `guest_kernel_ecall_entry` offset from [`POOL_KERNEL_BASE`].
pub const POOL_KERNEL_ENTRY_OFFSET: u32 = KERNEL_IMAGE_LAYOUT_V1.entry_offset;
/// Absolute SoftTrap entry VA.
pub const POOL_KERNEL_ENTRY: u32 = POOL_KERNEL_BASE + POOL_KERNEL_ENTRY_OFFSET;

/// Exclusive end of the kernel private region as a `u32` (wraps to `0` == 2^32).
/// Prefer [`kernel_region_end_exclusive_u64`] for size checks.
pub const POOL_KERNEL_END_EXCLUSIVE: u32 = POOL_KERNEL_BASE.wrapping_add(POOL_KERNEL_RESERVE);

/// TxPlane boot-ABI reservation (host deploy seal + guest process table), inside kernel private VA.
pub const POOL_ABI_RESERVATION_BASE: u32 = POOL_KERNEL_BASE + gkostd::reservations::ABI_FROM_KERNEL; // 0xFD00_0000
pub const POOL_ABI_RESERVATION_SIZE: u32 = 0x0130_0000;
pub const POOL_ABI_RESERVATION_END_EXCLUSIVE: u32 =
    POOL_ABI_RESERVATION_BASE + POOL_ABI_RESERVATION_SIZE;

/// Stable directory placements. Reserved extents do not imply committed pages;
/// producers publish and map only the validated, actual-length contents.
pub const CONTRACT_DIRECTORY_OFFSET: u32 = 0x0000_4000;
pub const DOMAIN_DIRECTORY_OFFSET: u32 = 0x0000_6000;
pub const SERVICE_CAP_DIRECTORY_OFFSET: u32 = 0x0000_7000;
pub const HOOK_DIRECTORY_OFFSET: u32 = 0x0000_8000;
pub const ACTIVE_PROFILE_BLOB_OFFSET: u32 = gkostd::reservations::ACTIVE_PROFILE;
pub const EXECUTION_INPUT_OFFSET: u32 = gkostd::reservations::EXECUTION_INPUT;
pub const ENTRY_DIRECTORY_OFFSET: u32 = 0x0018_0000;

/// Stride between process slots (power of two; paper `slot_span`).
pub const POOL_PROCESS_SLOT_STRIDE: u32 = crate::configuration::SLOT_SPAN; // 16 MiB
/// Number of fixed process slots used by TxPlane kernel pid table (`1..=31`).
///
/// Paper `MaxSlots` from the active ASP may be larger; see
/// [`super::address_space::max_slots`].
pub const POOL_PROCESS_SLOT_COUNT: u32 = super::super::resource_budget::ACTIVE_SLOTS;

/// User slot page size for shared-spawn alignment (matches host hw-floor `PAGE_BYTES`).
pub const POOL_USER_PAGE_SIZE: u32 = 4096;

/// Size of the per-slot [`crate::protocol::stable_v1::records::slot::slot_boot_info::SlotBootInfo`] prefix.
pub const POOL_SLOT_BOOT_SIZE: u32 = 0x0001_0000;
/// Byte offset from the process slot base to the mapped ELF / `.text` region.
///
/// G7: TxPlane kernel `code_base = SlotBase + IMAGE_OFFSET` (boot prefix outside
/// `DomainLayoutV1`). Paper §3.2 ideal `code_base = S` is not used in-tree.
pub const POOL_SLOT_IMAGE_OFFSET: u32 = POOL_SLOT_BOOT_SIZE;
/// Initial user stack pointer is `slot_end - POOL_SLOT_INITIAL_SP_DELTA`.
///
/// 16 keeps RV32 ABI `sp` 16-byte alignment (`prepare_context_record` enforces it).
pub const POOL_SLOT_INITIAL_SP_DELTA: u32 = 16;

/// High-region I/O plane offset within each process slot (orch GET/PUT staging).
pub const POOL_SLOT_IO_OFFSET: u32 = POOL_PROCESS_SLOT_STRIDE - 0x2000; // 0x00FF_E000
/// Size of the per-slot I/O plane.
pub const POOL_SLOT_IO_SIZE: u32 = 0x0000_1000;

/// Minimum user process id.
pub const POOL_USER_PID_MIN: u32 = 1;
/// Maximum user process id (TxPlane kernel table depth).
pub const POOL_USER_PID_MAX: u32 = POOL_PROCESS_SLOT_COUNT;
/// First process entered after guest-kernel boot.
pub const POOL_USER_PID_INIT: u32 = POOL_USER_PID_MIN;

/// Exclusive end of kernel private VA as `u64` (`kernel_base + KernelReserve`, may be 2^32).
#[inline]
pub const fn kernel_region_end_exclusive_u64() -> u64 {
    (POOL_KERNEL_BASE as u64) + (POOL_KERNEL_RESERVE as u64)
}

/// Returns whether `pid` is a valid pool user process id (`1`..=`31`).
#[inline]
pub const fn is_valid_user_pid(pid: u32) -> bool {
    pid >= POOL_USER_PID_MIN && pid <= POOL_USER_PID_MAX
}

/// PCB / probe table index for `pid` (`1` → `0`, …, `31` → `30`).
#[inline]
pub const fn user_pid_to_slot_index(pid: u32) -> u32 {
    pid - POOL_USER_PID_MIN
}

/// Layout validation error for host loaders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLayoutError {
    KernelBaseMismatch,
    UserBaseBelowKernelEnd,
    UserBaseOutOfRange,
    SegmentBelowKernelEnd,
    SegmentAbovePoolEnd,
}

/// Returns whether `[start, start + size)` overlaps the kernel private region
/// (`[POOL_KERNEL_BASE, 2^32)`).
#[inline]
pub const fn overlaps_kernel_region(start: u32, size: u32) -> bool {
    if start >= POOL_KERNEL_BASE {
        return true;
    }
    if size == 0 {
        return false;
    }
    let end = (start as u64) + (size as u64);
    end > POOL_KERNEL_BASE as u64
}

/// Validates a DSO load base before PT_LOAD mapping.
pub const fn check_dso_base_allowed(
    base: u64,
    is_kernel_image: bool,
) -> Result<(), PoolLayoutError> {
    if is_kernel_image {
        if base != POOL_KERNEL_BASE as u64 {
            return Err(PoolLayoutError::KernelBaseMismatch);
        }
        return Ok(());
    }
    if base > u32::MAX as u64 {
        return Err(PoolLayoutError::UserBaseOutOfRange);
    }
    let base32 = base as u32;
    if base32 >= POOL_KERNEL_BASE {
        return Err(PoolLayoutError::UserBaseBelowKernelEnd);
    }
    Ok(())
}

/// Validates a PT_LOAD mapping at runtime VA `load_addr` with `memsz` bytes.
pub const fn check_pt_load_allowed(
    load_addr: u32,
    memsz: u32,
    is_kernel_image: bool,
) -> Result<(), PoolLayoutError> {
    if is_kernel_image {
        if load_addr < POOL_KERNEL_BASE {
            return Err(PoolLayoutError::KernelBaseMismatch);
        }
        let start = load_addr as u64;
        let end = start.saturating_add(memsz as u64);
        if end > kernel_region_end_exclusive_u64() {
            return Err(PoolLayoutError::SegmentAbovePoolEnd);
        }
        return Ok(());
    }
    if overlaps_kernel_region(load_addr, memsz) {
        return Err(PoolLayoutError::SegmentBelowKernelEnd);
    }
    Ok(())
}

/// Validates a named library slot for host deploy (kernel image uses slot `0`).
pub fn validate_library_slot(name: &str, slot_id: u32) -> Result<(), PoolDeployError> {
    if slot_id != 0 {
        return Err(PoolDeployError::InvalidSlotId);
    }
    let _ = name;
    Ok(())
}

const _: () = assert!(
    POOL_PROCESS_SLOT_STRIDE != 0
        && (POOL_PROCESS_SLOT_STRIDE & (POOL_PROCESS_SLOT_STRIDE - 1)) == 0
);
const _: () = assert!(POOL_KERNEL_BASE % POOL_USER_PAGE_SIZE == 0);
const _: () = assert!(POOL_ABI_RESERVATION_BASE > POOL_KERNEL_BASE);
const _: () = assert!(POOL_ABI_RESERVATION_END_EXCLUSIVE > POOL_ABI_RESERVATION_BASE);
const _: () =
    assert!((POOL_ABI_RESERVATION_END_EXCLUSIVE as u64) <= kernel_region_end_exclusive_u64());

// Validate reservations by their complete declared extents, even when only
// actual rows/pages are published. Capacity growth must never create aliases.
const ABI_DIRECTORY_REGIONS: &[(u32, u32)] = &[
    (0, 0x900), // deploy headers, handoff header and resident manifest
    (
        super::super::domain::domain_catalog::DOMAIN_CATALOG_OFFSET,
        super::super::domain::domain_catalog::DomainCatalogV1::BYTE_LEN,
    ),
    (
        super::super::slot::slot_allocator::SLOT_FREE_BITMAP_OFFSET,
        super::super::slot::slot_allocator::SlotFreeBitmapV1::BYTE_LEN,
    ),
    (
        super::super::pool::pool_process::POOL_PROCESS_PCB_ARRAY_OFFSET,
        POOL_PROCESS_SLOT_COUNT * super::super::pool::pool_process::POOL_PROCESS_PCB_SIZE,
    ),
    (
        super::super::pool::pool_user_return::POOL_USER_RETURN_FRAME_OFFSET,
        super::super::pool::pool_user_return::POOL_USER_RETURN_MAX_DEPTH
            * super::super::pool::pool_user_return::POOL_USER_RETURN_FRAME_STRIDE,
    ),
    (
        CONTRACT_DIRECTORY_OFFSET,
        super::super::contract_table::ContractTableV1::BYTE_LEN,
    ),
    (
        DOMAIN_DIRECTORY_OFFSET,
        super::super::domain_table::DomainTableV1::BYTE_LEN,
    ),
    (
        SERVICE_CAP_DIRECTORY_OFFSET,
        super::super::service_cap::ServiceCapTableV1::BYTE_LEN,
    ),
    (HOOK_DIRECTORY_OFFSET, 0x2000), // reserved Kernel-private hook directory
    (0x10000, 0x10000),              // control page, module ABI scratch and sealed image pool
    (
        super::super::slot::slot_allocator::SLOT_OCCUPANCY_LOG_OFFSET,
        super::super::slot::slot_allocator::SlotOccupancyLogV1::BYTE_LEN,
    ),
    (0x27000, 0x1000), // Kernel-private immutable module publication seal
    (
        super::super::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_VA - POOL_ABI_RESERVATION_BASE,
        super::super::hook::SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE,
    ),
    (
        super::gate::KERNEL_STATE_OFFSET - 0x0100_0000,
        super::gate::KERNEL_STATE_SIZE,
    ),
    (
        ACTIVE_PROFILE_BLOB_OFFSET,
        super::super::resource_budget::PROFILE_BYTES,
    ),
    (
        super::gate::KERNEL_METADATA_PAGE_VA - POOL_ABI_RESERVATION_BASE,
        super::gate::KERNEL_METADATA_PAGE_SIZE,
    ),
    (
        EXECUTION_INPUT_OFFSET,
        super::super::resource_budget::EXECUTION_INPUT_BYTES,
    ),
    (
        ENTRY_DIRECTORY_OFFSET,
        super::super::entry_abi::EntryAbiTableV1::BYTE_LEN,
    ),
    (
        super::super::domain::DOMAIN_LAYOUT_TABLE_OFFSET,
        super::super::domain::DomainLayoutTableV1::BYTE_LEN,
    ),
];

const fn reservations_disjoint(regions: &[(u32, u32)]) -> bool {
    let mut i = 0;
    while i < regions.len() {
        let (base, size) = regions[i];
        let Some(end) = base.checked_add(size) else {
            return false;
        };
        if size == 0 || end > POOL_ABI_RESERVATION_SIZE {
            return false;
        }
        let mut j = 0;
        while j < i {
            let (other, length) = regions[j];
            if base < other + length && other < end {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}
const _: () = assert!(reservations_disjoint(ABI_DIRECTORY_REGIONS));

#[cfg(test)]
mod capacity_layout_tests {
    use super::*;
    #[test]
    fn admission_layout_is_disjoint_without_changing_slot_geometry() {
        assert_eq!(POOL_PROCESS_SLOT_STRIDE, 0x0100_0000);
        assert_eq!(POOL_PROCESS_SLOT_COUNT, 31);
        assert_eq!(POOL_USER_PID_MAX, 31);
        assert!(reservations_disjoint(ABI_DIRECTORY_REGIONS));
        assert!(!reservations_disjoint(&[(0x28000, 32768), (0x28000, 4096)]));
        assert!(!reservations_disjoint(&[(u32::MAX - 1, 4)]));
        assert!(!reservations_disjoint(&[(POOL_ABI_RESERVATION_SIZE, 1)]));
    }
}
