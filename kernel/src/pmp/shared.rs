//! Coarse M-mode copy bounds for a resident Stable V1 user slot.

use kernel_abi::layout::gk::{gk_process_slot_base, gk_slot_end};

/// Checks a half-open range against the selected resident slot.
///
/// Fine-grained R/W authority comes from the Gate-validated MemoryView and its
/// saved provenance; this helper is only a second boundary for Kernel copies.
pub(crate) fn slot_contains_range(pid: u32, addr: u32, len: u32) -> bool {
    if !kernel_abi::pool_layout::is_valid_user_pid(pid) || len == 0 {
        return false;
    }
    let start = gk_process_slot_base(pid);
    let end = gk_slot_end(pid);
    addr >= start
        && addr
            .checked_add(len)
            .is_some_and(|range_end| range_end <= end && range_end > addr)
}
