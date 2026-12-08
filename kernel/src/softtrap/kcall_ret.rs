//! SoftTrap KCALL return sideband: formal ABI `A1 = output_len`.

/// Output length for the next SoftTrap `HCALL_CONTEXT` return (`A1`).
static KCALL_OUTPUT_LEN: gkostd::cell::SingleHartCell<u32> = gkostd::cell::SingleHartCell::new(0);

/// Clears pending output length at SoftTrap entry.
#[inline]
pub fn clear_output_len() {
    KCALL_OUTPUT_LEN.set(0);
}

/// Records `A1 = output_len` for a successful KCALL that produced bytes.
#[inline]
pub fn set_output_len(len: u32) {
    KCALL_OUTPUT_LEN.set(len);
}

/// Takes and clears the pending output length.
#[inline]
pub fn take_output_len() -> u32 {
    KCALL_OUTPUT_LEN.with_mut(|pending| core::mem::take(pending))
}
