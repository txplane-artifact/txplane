//! Frozen Pool V1 host-MMU floor CSR protocol (`0x7c2`..=`0x7c7`).
//!
//! Guest-kernel (M-mode) stages operands, then commits with a write to [`PFLOOR_CSR_CTL`].
//! Status reads use `csrrw rd, csr, zero` (not `csrr`) because the prelink interpreter
//! sets `SUPPORT_ONLY_CSRRW` on the pool ISA config.
//! A control-register write commits the staged floor operation.

/// Commit / opcode register. Low byte = [`PFLOOR_OP_*`]; bit 8 = HRAC text phase ([`PFLOOR_CTL_PHASE_TEXT`]).
pub const PFLOOR_CSR_CTL: u32 = gkostd::pool_floor::CONTROL_CSR;
/// Target user pid (activate) or grant owner pid.
pub const PFLOOR_CSR_PID: u32 = gkostd::pool_floor::Operand::Pid as u32;
/// Grant range start (inclusive) / HRAC staging.
pub const PFLOOR_CSR_RANGE_LO: u32 = gkostd::pool_floor::Operand::RangeStart as u32;
/// Grant range end (exclusive).
pub const PFLOOR_CSR_RANGE_HI: u32 = gkostd::pool_floor::Operand::RangeEnd as u32;
/// Grant permission mask ([`PFLOOR_OP_GRANT_V2`]); low 8 bits used.
pub const PFLOOR_CSR_PERM: u32 = gkostd::pool_floor::Operand::Permissions as u32;
/// Last commit status: `0` success, else Linux-style negative errno as `u32`.
pub const PFLOOR_CSR_STATUS: u32 = gkostd::pool_floor::STATUS_CSR;

/// Applies the active slot page table for staged pid.
pub const PFLOOR_OP_ACTIVATE: u32 = 1;
/// Denies all user slot pages in the host data view.
pub const PFLOOR_OP_DEACTIVATE: u32 = 2;
/// Opens staged `[range_lo, range_hi)` in owner slot (legacy R|W).
pub const PFLOOR_OP_GRANT: u32 = 3;
/// Clears temporary grant windows.
pub const PFLOOR_OP_REVOKE_GRANT: u32 = 4;
/// Opens staged range with explicit [`PFLOOR_CSR_PERM`] bits.
pub const PFLOOR_OP_GRANT_V2: u32 = 5;
/// Activates staged [`PFLOOR_CSR_PID`], then opens a shared grant in one commit.
///
/// Grant owner pid is encoded in [`PFLOOR_CSR_PERM`] bits `[15:8]`; permission bits in `[7:0]`
/// (see [`pfloor_perm_wire`] / [`pfloor_grant_owner_from_perm_wire`]).
pub const PFLOOR_OP_ACTIVATE_GRANT_V2: u32 = 6;

/// When set in [`PFLOOR_CSR_CTL`], HRAC range uses text mask (not whole slot).
pub const PFLOOR_CTL_PHASE_TEXT: u32 = 1 << 8;

pub const PFLOOR_STATUS_OK: u32 = 0;

/// Packs grant owner + permission bits for [`PFLOOR_OP_ACTIVATE_GRANT_V2`].
#[inline]
pub const fn pfloor_perm_wire(grant_owner_pid: u32, grant_perm: u32) -> u32 {
    ((grant_owner_pid & 0xFF) << 8) | (grant_perm & 0xFF)
}

/// Grant owner pid staged in [`PFLOOR_CSR_PERM`] for [`PFLOOR_OP_ACTIVATE_GRANT_V2`].
#[inline]
pub const fn pfloor_grant_owner_from_perm_wire(perm: u32) -> u32 {
    (perm >> 8) & 0xFF
}

/// Grant permission bits (low byte) from [`PFLOOR_CSR_PERM`].
#[inline]
pub const fn pfloor_grant_perm_from_perm_wire(perm: u32) -> u32 {
    perm & 0xFF
}

#[inline]
pub const fn is_pfloor_csr(number: u32) -> bool {
    number >= PFLOOR_CSR_CTL && number <= PFLOOR_CSR_STATUS
}

#[inline]
pub const fn pfloor_op_from_ctl(ctl: u32) -> u32 {
    ctl & 0xFF
}

#[inline]
pub const fn pfloor_phase_is_text(ctl: u32) -> bool {
    (ctl & PFLOOR_CTL_PHASE_TEXT) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pfloor_csr_range_is_contiguous() {
        assert_eq!(PFLOOR_CSR_CTL, 0x7c2);
        assert_eq!(PFLOOR_CSR_STATUS, 0x7c7);
        assert!(is_pfloor_csr(0x7c2));
        assert!(is_pfloor_csr(0x7c7));
        assert!(!is_pfloor_csr(0x7c1));
    }

    #[test]
    fn pfloor_perm_wire_encodes_owner_and_perm() {
        assert_eq!(pfloor_perm_wire(1, 3), (1 << 8) | 3);
        assert_eq!(pfloor_grant_owner_from_perm_wire((2 << 8) | 1), 2);
        assert_eq!(pfloor_grant_perm_from_perm_wire((2 << 8) | 1), 1);
    }

    #[test]
    fn pfloor_ops_are_distinct_small_integers() {
        let ops = [
            PFLOOR_OP_ACTIVATE,
            PFLOOR_OP_DEACTIVATE,
            PFLOOR_OP_GRANT,
            PFLOOR_OP_REVOKE_GRANT,
            PFLOOR_OP_GRANT_V2,
            PFLOOR_OP_ACTIVATE_GRANT_V2,
        ];
        for (index, op) in ops.iter().enumerate() {
            assert_eq!(*op, index as u32 + 1);
        }
    }
}
