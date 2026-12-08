//! Guest-side Pool CSR instruction wrappers; not a wire protocol.
//!
//! Staging + commit for **optional** host PMP (`--features pfloor-csr`, HRAC probes).
//! Default TxPlane kernel spawn path does **not** call these (G6: MemoryView / GlobalMap).

use crate::suite::stable_v1::pool::pool_floor_csr::{
    PFLOOR_CTL_PHASE_TEXT, PFLOOR_OP_ACTIVATE, PFLOOR_OP_ACTIVATE_GRANT_V2, PFLOOR_OP_DEACTIVATE,
    PFLOOR_OP_GRANT_V2, PFLOOR_OP_REVOKE_GRANT, pfloor_perm_wire,
};
use gkostd::pool_floor::{Operand, commit};

/// Applies the active slot page table for `pid` on the host.
#[inline]
pub fn pfloor_activate(pid: u32) -> i32 {
    pfloor_activate_with_phase(pid, false)
}

/// Activates with HRAC text-phase range when `text_phase` is true.
#[inline]
pub fn pfloor_activate_text_phase(pid: u32) -> i32 {
    pfloor_activate_with_phase(pid, true)
}

#[inline]
pub fn pfloor_activate_with_phase(pid: u32, text_phase: bool) -> i32 {
    Operand::Pid.stage(pid);
    let ctl = PFLOOR_OP_ACTIVATE | if text_phase { PFLOOR_CTL_PHASE_TEXT } else { 0 };
    pfloor_status_as_i32(commit(ctl))
}

/// Denies all user slot pages in the host data view.
#[inline]
pub fn pfloor_deactivate() -> i32 {
    pfloor_status_as_i32(commit(PFLOOR_OP_DEACTIVATE))
}

/// Temporarily opens `[start, end_exclusive)` in owner slot (legacy R|W).
#[inline]
pub fn pfloor_grant(owner_pid: u32, start: u32, end_exclusive: u32) -> i32 {
    pfloor_grant_v2(owner_pid, start, end_exclusive, 0)
}

/// Temporarily opens `[start, end_exclusive)` with explicit permission bits in `perm`.
#[inline]
pub fn pfloor_grant_v2(owner_pid: u32, start: u32, end_exclusive: u32, perm: u32) -> i32 {
    Operand::Pid.stage(owner_pid);
    Operand::RangeStart.stage(start);
    Operand::RangeEnd.stage(end_exclusive);
    Operand::Permissions.stage(perm);
    pfloor_status_as_i32(commit(PFLOOR_OP_GRANT_V2))
}

/// Activates `active_pid`, then opens a parent shared grant (`grant_owner_pid`, range, perm) in one commit.
#[inline]
pub fn pfloor_activate_grant_v2(
    active_pid: u32,
    grant_owner_pid: u32,
    start: u32,
    end_exclusive: u32,
    grant_perm: u32,
) -> i32 {
    Operand::Pid.stage(active_pid);
    Operand::RangeStart.stage(start);
    Operand::RangeEnd.stage(end_exclusive);
    Operand::Permissions.stage(pfloor_perm_wire(grant_owner_pid, grant_perm));
    pfloor_status_as_i32(commit(PFLOOR_OP_ACTIVATE_GRANT_V2))
}

/// Clears temporary shared-grant windows on the host.
#[inline]
pub fn pfloor_revoke_grant() -> i32 {
    pfloor_status_as_i32(commit(PFLOOR_OP_REVOKE_GRANT))
}

#[inline]
fn pfloor_status_as_i32(status: u32) -> i32 {
    if status == 0 {
        0
    } else if status >= 0x8000_0000 {
        status as i32
    } else {
        -(status as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::stable_v1::pool::pool_floor_csr::{
        PFLOOR_OP_ACTIVATE, PFLOOR_OP_DEACTIVATE, PFLOOR_OP_GRANT, PFLOOR_OP_GRANT_V2,
        PFLOOR_OP_REVOKE_GRANT,
    };

    #[test]
    fn pfloor_guest_stubs_on_host_build() {
        assert_eq!(pfloor_activate(1), -38);
        assert_eq!(pfloor_deactivate(), -38);
        assert_eq!(pfloor_grant(1, 0x4000_0000, 0x4000_1000), -38);
        assert_eq!(pfloor_grant_v2(1, 0x4000_0000, 0x4000_1000, 1), -38);
        assert_eq!(
            pfloor_activate_grant_v2(4, 1, 0x4000_0000, 0x4000_1000, 1),
            -38
        );
        assert_eq!(pfloor_revoke_grant(), -38);
    }

    #[test]
    fn pfloor_op_constants_match_csr_module() {
        assert_eq!(PFLOOR_OP_ACTIVATE, 1);
        assert_eq!(PFLOOR_OP_DEACTIVATE, 2);
        assert_eq!(PFLOOR_OP_GRANT, 3);
        assert_eq!(PFLOOR_OP_REVOKE_GRANT, 4);
        assert_eq!(PFLOOR_OP_GRANT_V2, 5);
        assert_eq!(PFLOOR_OP_ACTIVATE_GRANT_V2, 6);
    }
}
