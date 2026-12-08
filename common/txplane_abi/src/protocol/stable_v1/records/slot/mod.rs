//! Frozen Slot V1 wire and deterministic selection semantics.

pub mod slot_allocator;
pub mod slot_boot_info;
pub mod slot_frame_observe;

pub use slot_allocator::*;
pub use slot_boot_info::*;
pub use slot_frame_observe::*;
