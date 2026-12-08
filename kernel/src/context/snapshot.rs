//! Callee-saved registers for copy-spawn parent resume (`s0`–`s11`).

/// Callee-saved registers restored on copy-spawn parent resume (`s0`–`s11`).
///
/// SoftTrap must restore the full RISC-V ABI callee-saved set: under release opt,
/// LLVM parks live locals (e.g. micro_b `parent_addend`) in `s3`+ across the
/// orchestration spawn `ecall`. Restoring only `s0`–`s2` left those as zero and
/// made micro_a exit 2000.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserCalleeSaved {
    pub s0: u32,
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    pub s5: u32,
    pub s6: u32,
    pub s7: u32,
    pub s8: u32,
    pub s9: u32,
    pub s10: u32,
    pub s11: u32,
}

impl UserCalleeSaved {
    /// Indices in PCB [`kernel_abi::pool_process::PoolProcessPcb::saved_regs`]
    /// (`x8`=`s0`, `x9`=`s1`, `x18`..=`x27` = `s2`..=`s11`).
    pub const PCB_SAVED_REG_INDICES: [usize; 12] = [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];

    /// PCB `saved_regs` slot used to persist trap `a0` across copy-spawn (`x10`).
    pub const PCB_TRAP_A0_INDEX: usize = 10;

    /// Builds from the consecutive SoftTrap / resume word block `[s0..s11]`.
    #[inline]
    pub const fn from_words(words: [u32; 12]) -> Self {
        Self {
            s0: words[0],
            s1: words[1],
            s2: words[2],
            s3: words[3],
            s4: words[4],
            s5: words[5],
            s6: words[6],
            s7: words[7],
            s8: words[8],
            s9: words[9],
            s10: words[10],
            s11: words[11],
        }
    }

    /// SoftTrap GPR alias for [`from_words`].
    #[inline]
    pub const fn from_soft_trap_words(words: [u32; 12]) -> Self {
        Self::from_words(words)
    }

    /// Consecutive `[s0..s11]` for SoftTrap staging / `mret` restore.
    #[inline]
    pub const fn as_words(self) -> [u32; 12] {
        [
            self.s0, self.s1, self.s2, self.s3, self.s4, self.s5, self.s6, self.s7, self.s8, self.s9, self.s10,
            self.s11,
        ]
    }

    /// Reads `s0`–`s11` from a validated PCB `saved_regs` guest address.
    #[inline]
    pub fn read_from_pcb_saved_regs_address(saved_regs: u32) -> Self {
        let mut words = [0u32; 12];
        for (i, slot) in words.iter_mut().enumerate() {
            *slot = gkostd::mm::guest::read_u32(saved_regs.wrapping_add((Self::PCB_SAVED_REG_INDICES[i] as u32) * 4));
        }
        Self::from_words(words)
    }

    /// Writes `s0`–`s11` and copy-spawn trap `a0` into a validated PCB address.
    ///
    /// Layout: `[8]=s0`, `[9]=s1`, `[10]=trap_a0`, `[18..27]=s2..s11`.
    ///
    #[inline]
    pub fn write_copy_spawn_parent_fields(self, saved_regs: u32, trap_a0: u32) {
        let words = self.as_words();
        gkostd::mm::guest::write_u32(saved_regs.wrapping_add(8 * 4), words[0]);
        gkostd::mm::guest::write_u32(saved_regs.wrapping_add(9 * 4), words[1]);
        gkostd::mm::guest::write_u32(saved_regs.wrapping_add((Self::PCB_TRAP_A0_INDEX as u32) * 4), trap_a0);
        for (index, value) in words.iter().copied().enumerate().skip(2) {
            gkostd::mm::guest::write_u32(
                saved_regs.wrapping_add((Self::PCB_SAVED_REG_INDICES[index] as u32) * 4),
                value,
            );
        }
    }

    /// Writes `s0`–`s11` into `pcb.saved_regs` (host / test helpers).
    #[cfg(test)]
    pub fn write_to_pcb_saved_regs(&self, saved_regs: &mut [u32; 32]) {
        let words = self.as_words();
        for (idx, value) in Self::PCB_SAVED_REG_INDICES.iter().zip(words) {
            saved_regs[*idx] = value;
        }
    }

    /// Reads `s0`–`s11` from `pcb.saved_regs` (host / test helpers).
    #[cfg(test)]
    pub fn read_from_pcb_saved_regs(saved_regs: &[u32; 32]) -> Self {
        let mut words = [0u32; 12];
        for (i, slot) in words.iter_mut().enumerate() {
            *slot = saved_regs[Self::PCB_SAVED_REG_INDICES[i]];
        }
        Self::from_words(words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callee_saved_pcb_roundtrip_preserves_s_regs() {
        let mut saved_regs = [0u32; 32];
        let cs = UserCalleeSaved {
            s0: 0x0100_1000,
            s1: 0x0100_0100,
            s2: 0x0100_0000,
            s3: 0xA,
            s4: 0xB,
            s5: 0,
            s6: 0,
            s7: 0,
            s8: 0,
            s9: 0,
            s10: 0,
            s11: 0xC,
        };
        cs.write_to_pcb_saved_regs(&mut saved_regs);
        assert_eq!(saved_regs[9], 0x0100_0100);
        assert_eq!(saved_regs[18], 0x0100_0000);
        assert_eq!(saved_regs[19], 0xA);
        assert_eq!(saved_regs[27], 0xC);
        assert_eq!(UserCalleeSaved::read_from_pcb_saved_regs(&saved_regs), cs);
    }

    #[test]
    fn copy_spawn_parent_fields_pack_trap_a0_at_x10() {
        let mut saved_regs = [0u32; 32];
        let cs = UserCalleeSaved {
            s0: 1,
            s1: 2,
            s2: 3,
            s3: 4,
            ..UserCalleeSaved::default()
        };
        cs.write_to_pcb_saved_regs(&mut saved_regs);
        saved_regs[UserCalleeSaved::PCB_TRAP_A0_INDEX] = 0xA0;
        assert_eq!(saved_regs[8], 1);
        assert_eq!(saved_regs[9], 2);
        assert_eq!(saved_regs[UserCalleeSaved::PCB_TRAP_A0_INDEX], 0xA0);
        assert_eq!(saved_regs[18], 3);
        assert_eq!(saved_regs[19], 4);
    }
}
