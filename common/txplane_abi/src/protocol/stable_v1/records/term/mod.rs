//! Frozen Term V1 trusted-kernel fail-stop summary.
//!
//! The kernel passes this record to `HCALL_EFFECT_FAIL_STOP`. The historical
//! control-page address remains decodable for old diagnostic artifacts, but the
//! formal control page is host-owned and kernel read-only.

use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_VA;

/// Wire magic `"TERM"` (LE).
pub const TERM_SUMMARY_MAGIC: u32 = u32::from_le_bytes(*b"TERM");
/// Summary ABI version.
pub const TERM_SUMMARY_VERSION: u32 = 1;

/// Byte offset of [`TermSummaryV1`] within the control page (after TrapRecord @ 0).
pub const TERM_SUMMARY_PAGE_OFFSET: u32 = 0x100;

/// `cause` when halt is a GK-internal abort (not a stamped
/// [`TrapCause`](crate::protocol::stable_v1::records::trap::TrapCause)).
pub const TERM_CAUSE_INTERNAL: u32 = 0xFFFF_0001;
/// `cause` when root user ends successfully via `KCALL_RETURN` → `sys_exit`.
pub const TERM_CAUSE_ROOT_EXIT: u32 = 0xFFFF_0002;
/// `cause` when a **non-root** `KCALL_RETURN` uses a failure `exit_code` (paper R2; no parent resume).
pub const TERM_CAUSE_RETURN_FAIL: u32 = 0xFFFF_0003;
/// `cause` when L1 policy `FilterResult::Deny` ends the transaction (T1-C2 / G11).
pub const TERM_CAUSE_POLICY_DENY: u32 = 0xFFFF_0004;

/// [`TermSummaryV1::flags`]: settle `on_user_error` requested discard (T1-C1).
pub const TERM_FLAG_DISCARD_REQUESTED: u32 = 1 << 0;
/// [`TermSummaryV1::flags`]: settle `on_halt` ran (T1-C1).
pub const TERM_FLAG_SETTLE_HALT: u32 = 1 << 1;

/// 24-byte termination summary (`TermSummaryV1`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermSummaryV1 {
    pub magic: u32,
    pub version: u32,
    /// Active user slot at halt (`0` if none).
    pub slot_id: u32,
    /// [`TrapCause`](crate::protocol::stable_v1::records::trap::TrapCause) as `u32`, or
    /// [`TERM_CAUSE_INTERNAL`] /
    /// [`TERM_CAUSE_ROOT_EXIT`] / [`TERM_CAUSE_RETURN_FAIL`] / [`TERM_CAUSE_POLICY_DENY`].
    pub cause: u32,
    /// Gate status / host exit code (bit pattern of signed `i32`).
    pub status: u32,
    /// [`TERM_FLAG_DISCARD_REQUESTED`] / [`TERM_FLAG_SETTLE_HALT`] (settle hooks).
    pub flags: u32,
}

impl TermSummaryV1 {
    pub const BYTE_LEN: usize = 24;

    #[inline]
    pub const fn control_page_address() -> u32 {
        GATE_CONTROL_PAGE_VA.wrapping_add(TERM_SUMMARY_PAGE_OFFSET)
    }

    /// Fixed-width little-endian image, as the materials buffer carries it.
    ///
    /// The summary travels as bytes in an HCALL request buffer, so producer and
    /// consumer need one codec rather than each poking at offsets.
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        for (index, value) in [
            self.magic,
            self.version,
            self.slot_id,
            self.cause,
            self.status,
            self.flags,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let word = |index: usize| {
            let offset = index * 4;
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        Some(Self {
            magic: word(0),
            version: word(1),
            slot_id: word(2),
            cause: word(3),
            status: word(4),
            flags: word(5),
        })
    }

    #[inline]
    pub const fn new(slot_id: u32, cause: u32, status: i32) -> Self {
        Self {
            magic: TERM_SUMMARY_MAGIC,
            version: TERM_SUMMARY_VERSION,
            slot_id,
            cause,
            status: status as u32,
            flags: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<TermSummaryV1>() == TermSummaryV1::BYTE_LEN);
const _: () = assert!(TERM_SUMMARY_PAGE_OFFSET >= 140);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_SIZE;

    #[test]
    fn term_summary_layout_and_va() {
        assert_eq!(TermSummaryV1::BYTE_LEN, 24);
        assert_eq!(
            TermSummaryV1::control_page_address(),
            GATE_CONTROL_PAGE_VA + TERM_SUMMARY_PAGE_OFFSET
        );
        assert!(
            TERM_SUMMARY_PAGE_OFFSET + TermSummaryV1::BYTE_LEN as u32 <= GATE_CONTROL_PAGE_SIZE
        );
        let s = TermSummaryV1::new(1, TERM_CAUSE_ROOT_EXIT, 1000);
        assert_eq!(s.magic, TERM_SUMMARY_MAGIC);
        assert_eq!(s.status, 1000);
        // The materials travel as bytes in an HCALL request buffer, so the codec
        // must round-trip exactly.
        assert_eq!(TermSummaryV1::from_le_bytes(&s.to_le_bytes()), Some(s));
        assert_eq!(&s.to_le_bytes()[0..4], &TERM_SUMMARY_MAGIC.to_le_bytes());
        assert_eq!(TermSummaryV1::from_le_bytes(&[0u8; 23]), None);
    }
}
