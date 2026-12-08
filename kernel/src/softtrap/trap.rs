//! SoftTrap view: prefer interpreter [`TrapRecordV1`], sync asm snapshot for CONTEXT return.

use kernel_abi::gate::{GATE_CONTROL_PAGE_VA, TrapRecordV1, softtrap_resume_pc};

use super::entry::SoftTrapUserGprs;

/// Injected GPR/CSR state at the SoftTrap `ecall` boundary (ADR-012 style, no stack trap frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftTrapView {
    /// Faulting instruction PC from the interpreter-owned TrapRecord.
    ///
    /// For an `ecall` this is the instruction which issued the KCALL; `user_pc`
    /// is the separately-derived resume address.  Call binding selection must
    /// use this value as its provenance, never a caller-supplied identity.
    pub trap_pc: u32,
    /// User resume PC (TrapRecord `trap_pc[+4]` when stamped; else capture-time `mepc`).
    pub user_pc: u32,
    /// User `ra` at trap entry.
    pub ra: u32,
    pub mcause: u32,
    pub sp: u32,
    pub gp: u32,
    pub tp: u32,
    pub a0: u32,
    pub a1: u32,
    pub a2: u32,
    pub a3: u32,
    pub a4: u32,
    pub a5: u32,
    pub a6: u32,
    pub a7: u32,
    /// TrapRecord cause; `0` means no stamp (Phase A: reject, do not dispatch KCALL).
    pub trap_cause: u32,
}

impl SoftTrapView {
    /// Zeroed view for host unit tests (KCallTable dispatch without TrapRecord).
    #[cfg(test)]
    pub const fn test_empty() -> Self {
        Self {
            trap_pc: 0,
            user_pc: 0,
            ra: 0,
            mcause: 0,
            sp: 0,
            gp: 0,
            tp: 0,
            a0: 0,
            a1: 0,
            a2: 0,
            a3: 0,
            a4: 0,
            a5: 0,
            a6: 0,
            a7: 0,
            trap_cause: 0,
        }
    }

    /// Builds a view at SoftTrap entry.
    ///
    /// When the interpreter stamped a non-zero cause, GPRs come from [`TrapRecordV1`]
    /// (formal wire), the asm snapshot is synced, and the active slot receives a
    /// [`crate::slot_context`] import (T1-A2) before KCallTable dispatch.
    #[inline(never)]
    pub fn capture() -> Self {
        let (mcause, mepc) = read_trap_csrs();
        if let Some(view) = Self::from_trap_record(mcause, mepc) {
            gkostd::trap::set_resume_pc(view.user_pc);
            let snap = gkostd::trap::snapshot();
            crate::slot_context::import_current_from_softtrap(view.user_pc, view.trap_cause, &snap);
            return view;
        }
        // No TrapRecord: keep asm GPRs for diagnostics; `trap_cause == 0` → unified halt.
        let gprs = gkostd::trap::snapshot();
        gkostd::trap::set_resume_pc(mepc);
        Self {
            trap_pc: mepc,
            user_pc: mepc,
            ra: gprs.ra,
            mcause,
            sp: gprs.sp,
            gp: gprs.gp,
            tp: gprs.tp,
            a0: gprs.a0,
            a1: gprs.a1,
            a2: gprs.a2,
            a3: gprs.a3,
            a4: gprs.a4,
            a5: gprs.a5,
            a6: gprs.a6,
            a7: gprs.a7,
            trap_cause: 0,
        }
    }

    fn from_trap_record(mcause: u32, mepc: u32) -> Option<Self> {
        let cause = gkostd::mm::guest::read_u32(GATE_CONTROL_PAGE_VA);
        if cause == 0 {
            return None;
        }
        let base = TrapRecordV1::control_page_address(GATE_CONTROL_PAGE_VA);
        let mut gpr = [0; TrapRecordV1::GPR_COUNT];
        for (index, slot) in gpr.iter_mut().enumerate() {
            *slot = gkostd::mm::guest::read_u32(base.wrapping_add(12).wrapping_add((index as u32) * 4));
        }
        let trap_pc = gkostd::mm::guest::read_u32(base.wrapping_add(4));
        // The control page is interpreter-owned: GK imports this immutable
        // mailbox but never acknowledges it by writing `cause`.  On a
        // successful HCALL_CONTEXT the VM consumes/clears the record before
        // returning to USER; a new transaction starts with a VM-zeroed page.
        // This keeps a forged or stale guest-side write from becoming part of
        // the TrapRecord lifecycle.
        let user_pc = softtrap_resume_pc(trap_pc, cause, mepc);

        gkostd::trap::replace_snapshot(SoftTrapUserGprs {
            sp: gpr[2],
            gp: gpr[3],
            tp: gpr[4],
            ra: gpr[1],
            a0: gpr[10],
            a1: gpr[11],
            a2: gpr[12],
            a3: gpr[13],
            a4: gpr[14],
            a5: gpr[15],
            a6: gpr[16],
            a7: gpr[17],
            callee_saved: [
                gpr[8], gpr[9], gpr[18], gpr[19], gpr[20], gpr[21], gpr[22], gpr[23], gpr[24], gpr[25], gpr[26],
                gpr[27],
            ],
            temps: [gpr[5], gpr[6], gpr[7], gpr[28], gpr[29], gpr[30], gpr[31]],
        });

        Some(Self {
            trap_pc,
            user_pc,
            ra: gpr[1],
            mcause,
            sp: gpr[2],
            gp: gpr[3],
            tp: gpr[4],
            a0: gpr[10],
            a1: gpr[11],
            a2: gpr[12],
            a3: gpr[13],
            a4: gpr[14],
            a5: gpr[15],
            a6: gpr[16],
            a7: gpr[17],
            trap_cause: cause,
        })
    }
}

/// Reads `mcause` / `mepc` at the trap boundary.
#[inline(never)]
pub(crate) fn read_trap_csrs() -> (u32, u32) {
    gkostd::trap::read_csrs()
}

#[cfg(test)]
mod tests {
    use super::super::entry::SoftTrapUserGprs;

    #[test]
    fn soft_trap_user_gprs_layout() {
        assert_eq!(core::mem::size_of::<SoftTrapUserGprs>(), 124);
    }
}
