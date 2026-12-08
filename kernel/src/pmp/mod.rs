//! Guest software PMP: CurrentSlot query wrapper and coarse slot copy bounds.
//!
//! **G6:** [`crate::kernel_state`] owns CurrentSlot. [`activate`] only
//! [`crate::kernel_state::set_current_slot`] — it does **not** retire the
//! activity pid via pfloor CSR. USER fine-grained R/W/X is Interp MemoryView.

mod activate;
mod shared;

pub use activate::activate;

/// Active user pid (CurrentSlot SSOT in [`crate::kernel_state`]).
#[inline(never)]
pub fn current_active_pid() -> u32 {
    crate::kernel_state::current_slot_id()
}

pub(crate) use shared::slot_contains_range;
