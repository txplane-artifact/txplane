//! Pool and TxPlane layouts ([`PoolLayoutProfile`]).
//!
//! `GkSpawn` remains for the guest-kernel bootstrap geography; `TxPlane` derives every
//! address from [`crate::gate::ADDRESS_SPACE_PROFILE_V1`]. The retired ClassicDl wire
//! discriminant remains a non-executable tombstone.

pub mod address_space;
pub mod canonical_layout;
pub mod gk;
pub mod object_arena;
pub mod shared;
pub mod slot_layout;
pub mod txplane;

pub use address_space::{
    ADDRESS_SPACE_PROFILE_V1, ADDRESS_SPACE_PROFILE_V1_VERSION, AddressSpaceProfileV1, KERNEL_SPAWN_ADDRESS_SPACE_V1,
    TXPLANE_OBJECT_ARENA_RESERVE_PAPER, is_kernel_spawn_profile, kernel_reserve,
    legal_slots_disjoint_from_kernel_reserve, max_slots, paper_profile_for_kernel_reserve, profile_paper_ok,
    profile_struct_ok, slot_base, slot_end_exclusive, slot_overlaps_kernel_reserve,
};
pub use canonical_layout::{
    CanonicalLayoutError, CanonicalSlotRegionsV1, LayoutSizesV1, VaRangeV1, canonical_slot_regions,
    canonical_slot_regions_at_image, canonical_slot_regions_gk, g7_user_entry_pc,
    layout_sizes_fill_data_to_stack_guard, paper_user_stack_top,
};
pub use gk::{
    GK_PROCESS_SLOT_BASE, GK_PROCESS_SLOT_END_EXCLUSIVE, gk_entry_in_slot, gk_initial_sp_for_slot, gk_is_user_lib_base,
    gk_process_slot_base, gk_slot_end, gk_slot_image_base,
};
pub use object_arena::{
    ArenaRangeV1, ObjectArenaAllocator, ObjectArenaError, TXPLANE_OBJECT_ARENA_RESERVE, object_arena_end,
    object_arena_reserve, va_in_object_arena,
};
pub use shared::{
    POOL_ABI_RESERVATION_BASE, POOL_ABI_RESERVATION_END_EXCLUSIVE, POOL_ABI_RESERVATION_SIZE, POOL_KERNEL_BASE,
    POOL_KERNEL_END_EXCLUSIVE, POOL_KERNEL_ENTRY, POOL_KERNEL_ENTRY_OFFSET, POOL_KERNEL_RESERVE,
    POOL_PROCESS_SLOT_COUNT, POOL_PROCESS_SLOT_STRIDE, POOL_SLOT_BOOT_SIZE, POOL_SLOT_IMAGE_OFFSET,
    POOL_SLOT_INITIAL_SP_DELTA, POOL_SLOT_IO_OFFSET, POOL_SLOT_IO_SIZE, POOL_USER_PID_INIT, POOL_USER_PID_MAX,
    POOL_USER_PID_MIN, PoolLayoutError, is_valid_user_pid, kernel_region_end_exclusive_u64, overlaps_kernel_region,
    user_pid_to_slot_index, validate_library_slot,
};
pub use slot_layout::{SlotLayoutV1, regions_from_pcb, slot_layout_from_pcb, slot_layout_from_regions, slot_layout_gk};
pub use txplane::{
    TXPLANE_PROCESS_SLOT_BASE, TXPLANE_PROCESS_SLOT_END_EXCLUSIVE, TXPLANE_SLOT_IO_OFFSET, TXPLANE_SLOT_IO_SIZE,
    txplane_entry_in_slot, txplane_image_base, txplane_initial_sp, txplane_process_slot_base, txplane_slot_end_of,
    txplane_slot_io_base,
};

// Profile dispatch and flags share the same owner as the layout records.
pub use crate::selected_suite::layout::profile::*;
