//! Per-slot [`SavedUserContextV1`] — TrapRecord import / CONTEXT resume (T1 §2.3, T3).
//!
//! Paper shape: `<next_pc, gpr[32]>`. TxPlane kernel T1-A2 (G4-min) imports on SoftTrap before
//! KCallTable; full frame/slot state machine remains tech point 3.

/// Kernel-held user resume image for one process slot (T3 `SavedUserContext`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedUserContextV1 {
    /// Resume PC (`trap_pc + 4` for KCALL; fault PC for physical faults).
    pub next_pc: u32,
    /// Full GPR file; `gpr[0]` is always zero.
    pub gpr: [u32; 32],
}

impl SavedUserContextV1 {
    pub const BYTE_LEN: usize = 4 + 32 * 4;
    pub const GPR_A0: usize = 10;
    pub const GPR_A1: usize = 11;
    pub const GPR_A2: usize = 12;
    pub const GPR_A3: usize = 13;

    pub const EMPTY: Self = Self {
        next_pc: 0,
        gpr: [0u32; 32],
    };

    /// Builds a context from SoftTrap-style partial snapshot words + resume PC.
    ///
    /// Layout matches TxPlane kernel `SoftTrapUserGprs` / CONTEXT restore packing.
    #[inline]
    pub const fn from_softtrap_words(
        next_pc: u32,
        ra: u32,
        sp: u32,
        gp: u32,
        tp: u32,
        a0: u32,
        a1: u32,
        a2: u32,
        a3: u32,
        a4: u32,
        a5: u32,
        a6: u32,
        a7: u32,
        callee_saved: &[u32; 12],
        temps: &[u32; 7],
    ) -> Self {
        let mut gpr = [0u32; 32];
        gpr[1] = ra;
        gpr[2] = sp;
        gpr[3] = gp;
        gpr[4] = tp;
        gpr[5] = temps[0];
        gpr[6] = temps[1];
        gpr[7] = temps[2];
        gpr[8] = callee_saved[0];
        gpr[9] = callee_saved[1];
        gpr[10] = a0;
        gpr[11] = a1;
        gpr[12] = a2;
        gpr[13] = a3;
        gpr[14] = a4;
        gpr[15] = a5;
        gpr[16] = a6;
        gpr[17] = a7;
        gpr[18] = callee_saved[2];
        gpr[19] = callee_saved[3];
        gpr[20] = callee_saved[4];
        gpr[21] = callee_saved[5];
        gpr[22] = callee_saved[6];
        gpr[23] = callee_saved[7];
        gpr[24] = callee_saved[8];
        gpr[25] = callee_saved[9];
        gpr[26] = callee_saved[10];
        gpr[27] = callee_saved[11];
        gpr[28] = temps[3];
        gpr[29] = temps[4];
        gpr[30] = temps[5];
        gpr[31] = temps[6];
        Self { next_pc, gpr }
    }

    /// Import from a TrapRecord-shaped GPR file and derived resume PC (T1 §2.3).
    #[inline]
    pub fn from_trap_gpr(next_pc: u32, gpr: &[u32; 32]) -> Self {
        let mut out = *gpr;
        out[0] = 0;
        Self { next_pc, gpr: out }
    }

    /// Parent result window captured at `KCALL_CALL` (`a2`/`a3`).
    #[inline]
    pub const fn result_window(&self) -> (u32, u32) {
        (self.gpr[Self::GPR_A2], self.gpr[Self::GPR_A3])
    }

    /// RETURN success overlay: preserve the full parent image and replace only `a0`/`a1`.
    #[inline]
    pub fn with_return_overlay(mut self, status: u32, result_len: u32) -> Self {
        self.gpr[0] = 0;
        self.gpr[Self::GPR_A0] = status;
        self.gpr[Self::GPR_A1] = result_len;
        self
    }
}

const _: () = assert!(size_of::<SavedUserContextV1>() == SavedUserContextV1::BYTE_LEN);

#[cfg(test)]
mod tests {
    use super::SavedUserContextV1;

    #[test]
    fn layout_matches_paper_next_pc_plus_gpr32() {
        assert_eq!(SavedUserContextV1::BYTE_LEN, 132);
        assert_eq!(size_of::<SavedUserContextV1>(), 132);
    }

    #[test]
    fn from_trap_gpr_forces_x0_zero() {
        let mut g = [0u32; 32];
        g[0] = 0xFFFF_FFFF;
        g[10] = 42;
        let ctx = SavedUserContextV1::from_trap_gpr(0x1004, &g);
        assert_eq!(ctx.gpr[0], 0);
        assert_eq!(ctx.gpr[10], 42);
        assert_eq!(ctx.next_pc, 0x1004);
    }

    #[test]
    fn from_softtrap_words_packs_a_and_callee() {
        let callee = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let temps = [20u32, 21, 22, 23, 24, 25, 26];
        let ctx = SavedUserContextV1::from_softtrap_words(
            0x2000, 0x30, 0x40, 0, 0, 10, 11, 12, 13, 14, 15, 16, 17, &callee, &temps,
        );
        assert_eq!(ctx.next_pc, 0x2000);
        assert_eq!(ctx.gpr[1], 0x30);
        assert_eq!(ctx.gpr[2], 0x40);
        assert_eq!(ctx.gpr[10], 10);
        assert_eq!(ctx.gpr[17], 17);
        assert_eq!(ctx.gpr[8], 1);
        assert_eq!(ctx.gpr[27], 12);
        assert_eq!(ctx.gpr[5], 20);
        assert_eq!(ctx.gpr[31], 26);
        assert_eq!(ctx.gpr[0], 0);
    }

    #[test]
    fn return_overlay_preserves_everything_except_a0_a1() {
        let mut gpr = [0u32; 32];
        for (i, slot) in gpr.iter_mut().enumerate() {
            *slot = 0x1000 + i as u32;
        }
        let ctx = SavedUserContextV1::from_trap_gpr(0x8040, &gpr);
        let overlaid = ctx.with_return_overlay(0, 12);
        assert_eq!(overlaid.next_pc, ctx.next_pc);
        for i in 0..32 {
            match i {
                0 => assert_eq!(overlaid.gpr[i], 0),
                SavedUserContextV1::GPR_A0 => assert_eq!(overlaid.gpr[i], 0),
                SavedUserContextV1::GPR_A1 => assert_eq!(overlaid.gpr[i], 12),
                _ => assert_eq!(overlaid.gpr[i], ctx.gpr[i], "gpr[{i}]"),
            }
        }
    }

    #[test]
    fn result_window_comes_from_call_a2_a3() {
        let mut gpr = [0u32; 32];
        gpr[SavedUserContextV1::GPR_A2] = 0x9000;
        gpr[SavedUserContextV1::GPR_A3] = 64;
        let ctx = SavedUserContextV1::from_trap_gpr(0x1004, &gpr);
        assert_eq!(ctx.result_window(), (0x9000, 64));
    }
}
