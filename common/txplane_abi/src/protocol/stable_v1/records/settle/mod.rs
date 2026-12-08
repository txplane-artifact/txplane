//! Frozen Settle V1 host-readable settle/discard observe block.
//!
//! TxPlane kernel stamps this on the control page from settle hooks. **Not** tech-point-4
//! ledger rollback — only an observability hang-point so the host can assert
//! “discard requested” after user-error halt.

use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_VA;

/// Wire magic `"STTL"` (LE).
pub const SETTLE_OBSERVE_MAGIC: u32 = u32::from_le_bytes(*b"STTL");
/// Observe ABI version.
pub const SETTLE_OBSERVE_VERSION: u32 = 1;

/// Byte offset within the control page (after
/// [`TermSummaryV1`](crate::protocol::stable_v1::records::term::TermSummaryV1) @ `+0x100`).
///
/// TermSummary ends at `0x100 + 24 = 0x118`; FrameHistory starts at `0x180`.
pub const SETTLE_OBSERVE_PAGE_OFFSET: u32 = 0x118;

/// [`SettleObserveV1::flags`]: `on_user_error` requested candidate-effect discard.
pub const SETTLE_FLAG_DISCARD_REQUESTED: u32 = 1 << 0;
/// [`SettleObserveV1::flags`]: `on_halt` ran (every unified halt).
pub const SETTLE_FLAG_HALT_SEEN: u32 = 1 << 1;

/// 24-byte settle observe block (`SettleObserveV1`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleObserveV1 {
    pub magic: u32,
    pub version: u32,
    /// Times [`SETTLE_FLAG_DISCARD_REQUESTED`] was stamped this VM run (usually 0/1).
    pub discard_count: u32,
    /// Times halt hook ran.
    pub halt_count: u32,
    /// Last status passed to `on_user_error` (0 if never).
    pub last_user_error_status: u32,
    pub flags: u32,
}

impl SettleObserveV1 {
    pub const BYTE_LEN: usize = 24;

    #[inline]
    pub const fn control_page_address() -> u32 {
        GATE_CONTROL_PAGE_VA.wrapping_add(SETTLE_OBSERVE_PAGE_OFFSET)
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: SETTLE_OBSERVE_MAGIC,
            version: SETTLE_OBSERVE_VERSION,
            discard_count: 0,
            halt_count: 0,
            last_user_error_status: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn discard_requested(&self) -> bool {
        (self.flags & SETTLE_FLAG_DISCARD_REQUESTED) != 0
    }
}

const _: () = assert!(core::mem::size_of::<SettleObserveV1>() == SettleObserveV1::BYTE_LEN);
const _: () = assert!(SETTLE_OBSERVE_PAGE_OFFSET == 0x118);
const _: () = assert!(SETTLE_OBSERVE_PAGE_OFFSET + 24 <= 0x180);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_va() {
        assert_eq!(
            SettleObserveV1::control_page_address(),
            GATE_CONTROL_PAGE_VA + SETTLE_OBSERVE_PAGE_OFFSET
        );
        let s = SettleObserveV1::empty();
        assert_eq!(s.magic, SETTLE_OBSERVE_MAGIC);
        assert!(!s.discard_requested());
    }
}
