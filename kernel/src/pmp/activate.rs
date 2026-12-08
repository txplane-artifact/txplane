//! Slot activation: CurrentSlot only (G6). No pfloor CSR on the default path.

/// Slot activation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivateError {
    InvalidPid,
}

/// Sets CurrentSlot to `pid`. Does **not** commit pfloor CSR (G6 step 2–3).
///
/// USER enforce is Interp `active_memory_view` after `ensure_slot_user_view` +
/// `HCALL_CONTEXT`. Callers must follow that order; this fn only switches the
/// logical current pid.
///
/// Callers on boot/switch paths must ensure the PCB is already stamped.
pub fn activate(pid: u32) -> Result<(), ActivateError> {
    if !kernel_abi::pool_layout::is_valid_user_pid(pid) {
        return Err(ActivateError::InvalidPid);
    }

    crate::kernel_state::set_current_slot(pid);
    Ok(())
}
