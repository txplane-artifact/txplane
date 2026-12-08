//! Per-slot [`SavedUserContextV1`] table — TrapRecord → CurrentSlot (T1-A2 / G4-min).
//!
//! SoftTrap imports into the **active** pid before KCallTable dispatch. SoftTrap
//! resume and CALL parent save prefer this table over the asm scratch
//! [`crate::softtrap::SOFT_TRAP_USER_GPRS`]. Paper-complete frame/slot SM = TP3.

use kernel_abi::{
    gate::SavedUserContextV1,
    layout::{POOL_USER_PID_MAX, POOL_USER_PID_MIN},
};

use crate::softtrap::SoftTrapUserGprs;

/// One slot row: context + import metadata (TP1 min; not full SlotRecord).
#[derive(Clone, Copy, Debug)]
struct SlotCtxRow {
    valid: bool,
    /// Monotonic per successful import (host/unit observability).
    import_gen: u32,
    /// Active MemoryViewID under which Gate validated this TrapRecord.
    source_view_id: u32,
    ctx: SavedUserContextV1,
}

impl SlotCtxRow {
    const EMPTY: Self = Self {
        valid: false,
        import_gen: 0,
        source_view_id: 0,
        ctx: SavedUserContextV1::EMPTY,
    };
}

/// Index by pid (`1..=POOL_USER_PID_MAX`); pid 0 unused.
static SLOTS: gkostd::cell::SingleHartCell<[SlotCtxRow; (POOL_USER_PID_MAX as usize) + 1]> =
    gkostd::cell::SingleHartCell::new([SlotCtxRow::EMPTY; (POOL_USER_PID_MAX as usize) + 1]);

#[inline]
fn pid_ok(pid: u32) -> bool {
    (POOL_USER_PID_MIN..=POOL_USER_PID_MAX).contains(&pid)
}

/// Import TrapRecord-derived SoftTrap snapshot into `pid`'s SavedUserContext.
///
/// Call after `SoftTrapView::capture` has synced [`SoftTrapUserGprs`] from the
/// mailbox. Logical source is `CurrentSlot` (`pid`), not user payload.
pub fn import_from_softtrap(pid: u32, next_pc: u32, _trap_cause: u32, snap: &SoftTrapUserGprs) {
    if !pid_ok(pid) {
        return;
    }
    let ctx = SavedUserContextV1::from_softtrap_words(
        next_pc,
        snap.ra,
        snap.sp,
        snap.gp,
        snap.tp,
        snap.a0,
        snap.a1,
        snap.a2,
        snap.a3,
        snap.a4,
        snap.a5,
        snap.a6,
        snap.a7,
        &snap.callee_saved,
        &snap.temps,
    );
    SLOTS.with_mut(|slots| {
        let row = &mut slots[pid as usize];
        let next_gen = row
            .import_gen
            .checked_add(1)
            .expect("saved context generation exhausted");
        *row = SlotCtxRow {
            valid: true,
            import_gen: next_gen,
            source_view_id: crate::hcall::active_user_view_id(),
            ctx,
        };
    });
}

/// Import for the active user pid (`kernel_state` / PMP). No-op if no active slot.
pub fn import_current_from_softtrap(next_pc: u32, trap_cause: u32, snap: &SoftTrapUserGprs) {
    let pid = crate::kernel_state::current_slot_id();
    if pid == 0 {
        let pid = crate::pmp::current_active_pid();
        import_from_softtrap(pid, next_pc, trap_cause, snap);
        return;
    }
    import_from_softtrap(pid, next_pc, trap_cause, snap);
}

/// Returns a copy of the slot's last imported context, if valid.
#[inline]
pub fn get(pid: u32) -> Option<SavedUserContextV1> {
    if !pid_ok(pid) {
        return None;
    }
    let row = SLOTS.with(|slots| slots[pid as usize]);
    if row.valid { Some(row.ctx) } else { None }
}

/// Active slot's SavedUserContext (for SoftTrap CONTEXT resume).
#[inline]
pub fn get_current() -> Option<SavedUserContextV1> {
    let mut pid = crate::kernel_state::current_slot_id();
    if pid == 0 {
        pid = crate::pmp::current_active_pid();
    }
    get(pid)
}

/// Import generation for `pid` (`0` if never imported / invalid pid).
#[inline]
pub fn import_gen(pid: u32) -> u32 {
    if !pid_ok(pid) {
        return 0;
    }
    SLOTS.with(|slots| slots[pid as usize].import_gen)
}

/// MemoryViewID that authorized the slot's last trusted TrapRecord.
#[inline]
pub fn source_view_id(pid: u32) -> u32 {
    if !pid_ok(pid) {
        return 0;
    }
    SLOTS.with(|slots| slots[pid as usize].source_view_id)
}

/// Binding of the current trusted trap import, without copying its GPR image.
/// Invalidated slots and a rebuilt View cannot authorize an ordinary return.
pub(crate) fn binding_generation(pid: u32, view: u32) -> Option<u32> {
    if !pid_ok(pid) || view == 0 {
        return None;
    }
    SLOTS.with(|slots| {
        let row = &slots[pid as usize];
        (row.valid && row.source_view_id == view && row.import_gen != 0).then_some(row.import_gen)
    })
}

#[cfg(test)]
pub(crate) fn import_binding_for_test(pid: u32, view: u32) {
    import_from_softtrap(pid, 0x1004, 1, &SoftTrapUserGprs::default());
    SLOTS.with_mut(|slots| slots[pid as usize].source_view_id = view);
}

/// Clears one slot row (child FREE / test reset).
#[inline]
pub fn invalidate(pid: u32) {
    if !pid_ok(pid) {
        return;
    }
    SLOTS.with_mut(|slots| {
        let row = &mut slots[pid as usize];
        let kept_gen = row.import_gen;
        *row = SlotCtxRow {
            valid: false,
            import_gen: kept_gen,
            source_view_id: 0,
            ctx: SavedUserContextV1::EMPTY,
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::softtrap::SoftTrapUserGprs;

    #[test]
    fn two_imports_preserve_per_slot_snapshots() {
        let gen_a = import_gen(1);
        let gen_b = import_gen(2);
        let mut snap_a = SoftTrapUserGprs::default();
        snap_a.a0 = 0xA;
        snap_a.sp = 0x1000;
        let mut snap_b = SoftTrapUserGprs::default();
        snap_b.a0 = 0xB;
        snap_b.sp = 0x2000;

        import_from_softtrap(1, 0x1004, 1, &snap_a);
        import_from_softtrap(2, 0x2004, 1, &snap_b);

        let a = get(1).expect("pid1");
        let b = get(2).expect("pid2");
        assert_eq!(a.next_pc, 0x1004);
        assert_eq!(a.gpr[10], 0xA);
        assert_eq!(a.gpr[2], 0x1000);
        assert_eq!(b.next_pc, 0x2004);
        assert_eq!(b.gpr[10], 0xB);
        assert_ne!(a.gpr[10], b.gpr[10]);
        assert_eq!(import_gen(1), gen_a + 1);
        assert_eq!(import_gen(2), gen_b + 1);

        // Second trap on pid1 overwrites only pid1.
        snap_a.a0 = 0xAA;
        import_from_softtrap(1, 0x1014, 1, &snap_a);
        assert_eq!(get(1).unwrap().gpr[10], 0xAA);
        assert_eq!(get(1).unwrap().next_pc, 0x1014);
        assert_eq!(get(2).unwrap().gpr[10], 0xB);
        assert_eq!(import_gen(1), gen_a + 2);
    }

    #[test]
    fn trap_gpr_import_preserves_full_register_file() {
        let mut gpr = [0u32; 32];
        for (i, slot) in gpr.iter_mut().enumerate() {
            *slot = 0xA000 + i as u32;
        }
        gpr[0] = 0xFFFF_FFFF;

        let snapshot = SoftTrapUserGprs {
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
        };
        import_from_softtrap(3, 0x3004, 9, &snapshot);
        let ctx = get(3).expect("pid3");
        assert_eq!(ctx.next_pc, 0x3004);
        assert_eq!(ctx.gpr[0], 0);
        for i in 1..32 {
            assert_eq!(ctx.gpr[i], 0xA000 + i as u32, "gpr[{i}]");
        }
    }
}
