// SPDX-License-Identifier: MPL-2.0

//! Host deploy boot header + OPH + AddressSpaceProfile volatile reads.

use kernel_abi::{
    layout::AddressSpaceProfileV1,
    pool_deploy::{POOL_ASP_OFFSET, POOL_OPH_OFFSET, PoolHostOph},
    pool_layout::POOL_ABI_RESERVATION_BASE,
    slot_allocator::SlotFreeBitmapV1,
};

/// Returns raw **oph** words regardless of magic (for seal validation in [`crate::boot`]).
pub fn read_host_deploy_oph_volatile() -> PoolHostOph {
    let base = POOL_ABI_RESERVATION_BASE + POOL_OPH_OFFSET;
    let word = |index: u32| gkostd::mm::guest::read_u32(base.wrapping_add(index * 4));
    PoolHostOph {
        magic: word(0),
        version: word(1),
        slot_id: word(2),
        phase: word(3),
        kernel_base: word(4),
        kernel_size: word(5),
        address_profile_version: word(6),
        reserved1: word(7),
    }
}

/// Returns the host-stamped [`AddressSpaceProfileV1`] @ `ABI+0x60` (T2-E).
pub fn read_host_address_space_profile() -> AddressSpaceProfileV1 {
    let base = POOL_ABI_RESERVATION_BASE + POOL_ASP_OFFSET;
    let word = |index: u32| gkostd::mm::guest::read_u32(base.wrapping_add(index * 4));
    AddressSpaceProfileV1 {
        version: word(0),
        user_arena_base: word(1),
        slot_span: word(2),
        object_arena_base: word(3),
        kernel_base: word(4),
    }
}

/// Returns the host-stamped [`SlotFreeBitmapV1`] (`SFB0`). Invalid magic is returned as-is.
pub fn read_host_slot_free_bitmap() -> SlotFreeBitmapV1 {
    let base = SlotFreeBitmapV1::reservation_address();
    let word = |index: u32| gkostd::mm::guest::read_u32(base.wrapping_add(index * 4));
    SlotFreeBitmapV1 {
        magic: word(0),
        version: word(1),
        max_slots: word(2),
        free_bits: word(3),
        template_bits: word(4),
    }
}
