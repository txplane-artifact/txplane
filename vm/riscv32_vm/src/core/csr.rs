//! Control and Status Registers (CSRs), including PMP.

/// Number of PMP entries (RV32 typically 16; enough for pmpcfg0–3 + pmpaddr0–15).
pub const PMP_ENTRY_COUNT: usize = 16;

/// CSR addresses we implement (Privileged Spec).
pub mod addr {
    pub const MSTATUS: u16 = 0x300;
    pub const MISA: u16 = 0x301;
    pub const MIE: u16 = 0x304;
    pub const MTVEC: u16 = 0x305;
    pub const MSCRATCH: u16 = 0x340;
    pub const MEPC: u16 = 0x341;
    pub const MCAUSE: u16 = 0x342;
    pub const MTVAL: u16 = 0x343;
    pub const MIP: u16 = 0x344;

    pub const PMPCFG0: u16 = 0x3A0;
    pub const PMPCFG1: u16 = 0x3A1;
    pub const PMPCFG2: u16 = 0x3A2;
    pub const PMPCFG3: u16 = 0x3A3;

    pub const PMPADDR0: u16 = 0x3B0;
    // PMPADDR0 + i for i in 0..16

    pub const CYCLE: u16 = 0xC00;
    pub const INSTRET: u16 = 0xC02;
    pub const CYCLEH: u16 = 0xC80;
    pub const INSTRETH: u16 = 0xC82;

    pub const MCYCLE: u16 = 0xB00;
    pub const MINSTRET: u16 = 0xB02;
    pub const MCYCLEH: u16 = 0xB80;
    pub const MINSTRETH: u16 = 0xB82;

    pub const MVENDORID: u16 = 0xF11;
    pub const MARCHID: u16 = 0xF12;
    pub const MIMPID: u16 = 0xF13;
    pub const MHARTID: u16 = 0xF14;

    /// Pool host MMU floor control (txplane_abi); storage-only on this VM.
    pub const PFLOOR_CTL: u16 = 0x7C2;
    #[allow(dead_code)]
    pub const PFLOOR_PID: u16 = 0x7C3;
    #[allow(dead_code)]
    pub const PFLOOR_RANGE_LO: u16 = 0x7C4;
    #[allow(dead_code)]
    pub const PFLOOR_RANGE_HI: u16 = 0x7C5;
    #[allow(dead_code)]
    pub const PFLOOR_PERM: u16 = 0x7C6;
    pub const PFLOOR_STATUS: u16 = 0x7C7;
}

/// RV32IM: MXL=1 (32-bit), extensions I + M (no A).
const MISA_VALUE: u32 = (1 << 30) | (1 << 12) | (1 << 8);

#[derive(Debug, Clone)]
pub struct CsrFile {
    pub mstatus: u32,
    pub mie: u32,
    pub mtvec: u32,
    pub mscratch: u32,
    pub mepc: u32,
    pub mcause: u32,
    pub mtval: u32,
    pub mip: u32,
    /// Packed config bytes for entries 0..15 (same layout as pmpcfg CSRs).
    pub pmpcfg: [u8; PMP_ENTRY_COUNT],
    pub pmpaddr: [u32; PMP_ENTRY_COUNT],
    /// 64-bit counters (low/high exposed via *H CSRs).
    pub cycle: u64,
    pub instret: u64,
    /// Pool floor CSRs 0x7C2..=0x7C7 (no MMU enforcement; commit → status OK).
    pub pfloor: [u32; 6],
}

impl Default for CsrFile {
    fn default() -> Self {
        Self {
            mstatus: 0,
            mie: 0,
            mtvec: 0,
            mscratch: 0,
            mepc: 0,
            mcause: 0,
            mtval: 0,
            mip: 0,
            pmpcfg: [0; PMP_ENTRY_COUNT],
            pmpaddr: [0; PMP_ENTRY_COUNT],
            cycle: 0,
            instret: 0,
            pfloor: [0; 6],
        }
    }
}

impl CsrFile {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bump performance counters after each retired instruction.
    #[inline(always)]
    pub fn bump_counters(&mut self) {
        self.cycle = self.cycle.wrapping_add(1);
        self.instret = self.instret.wrapping_add(1);
    }

    /// Commit ordinary instructions accumulated inside a Host execution
    /// segment. The segment is flushed before every SYSTEM/CSR instruction, so
    /// architectural reads observe exactly the same counter values as eager
    /// per-instruction updates.
    #[inline(always)]
    pub fn bump_counters_by(&mut self, steps: u64) {
        self.cycle = self.cycle.wrapping_add(steps);
        self.instret = self.instret.wrapping_add(steps);
    }

    pub fn read(&self, csr: u16) -> Result<u32, String> {
        match csr {
            addr::MSTATUS => Ok(self.mstatus),
            addr::MISA => Ok(MISA_VALUE),
            addr::MIE => Ok(self.mie),
            addr::MTVEC => Ok(self.mtvec),
            addr::MSCRATCH => Ok(self.mscratch),
            addr::MEPC => Ok(self.mepc),
            addr::MCAUSE => Ok(self.mcause),
            addr::MTVAL => Ok(self.mtval),
            addr::MIP => Ok(self.mip),

            addr::PMPCFG0 => Ok(self.read_pmpcfg_word(0)),
            addr::PMPCFG1 => Ok(self.read_pmpcfg_word(1)),
            addr::PMPCFG2 => Ok(self.read_pmpcfg_word(2)),
            addr::PMPCFG3 => Ok(self.read_pmpcfg_word(3)),

            a if (addr::PMPADDR0..addr::PMPADDR0 + PMP_ENTRY_COUNT as u16).contains(&a) => {
                let i = (a - addr::PMPADDR0) as usize;
                Ok(self.pmpaddr[i])
            }

            addr::CYCLE | addr::MCYCLE => Ok(self.cycle as u32),
            addr::CYCLEH | addr::MCYCLEH => Ok((self.cycle >> 32) as u32),
            addr::INSTRET | addr::MINSTRET => Ok(self.instret as u32),
            addr::INSTRETH | addr::MINSTRETH => Ok((self.instret >> 32) as u32),

            addr::MVENDORID | addr::MARCHID | addr::MIMPID => Ok(0),
            addr::MHARTID => Ok(0),

            a if (addr::PFLOOR_CTL..=addr::PFLOOR_STATUS).contains(&a) => {
                Ok(self.pfloor[(a - addr::PFLOOR_CTL) as usize])
            }

            _ => Err(format!("Unimplemented CSR 0x{csr:03X}")),
        }
    }

    /// Write `new_val` into CSR (after CSRRW/RS/RC have computed the value).
    pub fn write(&mut self, csr: u16, new_val: u32) -> Result<(), String> {
        match csr {
            addr::MSTATUS => {
                self.mstatus = new_val;
                Ok(())
            }
            addr::MISA => Ok(()), // WARL / read-only in practice
            addr::MIE => {
                self.mie = new_val;
                Ok(())
            }
            addr::MTVEC => {
                // MODE in [1:0]; keep as WARL (accept Direct=0 / Vectored=1).
                self.mtvec = new_val & !0x2; // clear reserved bit 1 if set oddly — keep MODE 0/1
                Ok(())
            }
            addr::MSCRATCH => {
                self.mscratch = new_val;
                Ok(())
            }
            addr::MEPC => {
                // IALIGN=32: clear bit 0 (and bit 1 for non-C).
                self.mepc = new_val & !0x3;
                Ok(())
            }
            addr::MCAUSE => {
                self.mcause = new_val;
                Ok(())
            }
            addr::MTVAL => {
                self.mtval = new_val;
                Ok(())
            }
            addr::MIP => {
                // Many mip bits are read-only; allow software-writable subset loosely.
                self.mip = new_val;
                Ok(())
            }

            addr::PMPCFG0 => self.write_pmpcfg_word(0, new_val),
            addr::PMPCFG1 => self.write_pmpcfg_word(1, new_val),
            addr::PMPCFG2 => self.write_pmpcfg_word(2, new_val),
            addr::PMPCFG3 => self.write_pmpcfg_word(3, new_val),

            a if (addr::PMPADDR0..addr::PMPADDR0 + PMP_ENTRY_COUNT as u16).contains(&a) => {
                let i = (a - addr::PMPADDR0) as usize;
                if self.pmp_entry_locked(i) {
                    return Ok(()); // locked: ignore writes
                }
                // Also locked if next TOR entry is locked (spec: pmpaddr i locked when
                // entry i is locked OR entry i+1 is TOR and locked).
                if i + 1 < PMP_ENTRY_COUNT
                    && self.pmp_entry_locked(i + 1)
                    && self.pmp_address_matching(i + 1) == 1
                {
                    return Ok(());
                }
                self.pmpaddr[i] = new_val;
                Ok(())
            }

            // User/machine counters: allow M-mode writes to mcycle/minstret.
            addr::MCYCLE => {
                self.cycle = (self.cycle & !0xFFFF_FFFF) | u64::from(new_val);
                Ok(())
            }
            addr::MCYCLEH => {
                self.cycle = (self.cycle & 0xFFFF_FFFF) | (u64::from(new_val) << 32);
                Ok(())
            }
            addr::MINSTRET => {
                self.instret = (self.instret & !0xFFFF_FFFF) | u64::from(new_val);
                Ok(())
            }
            addr::MINSTRETH => {
                self.instret = (self.instret & 0xFFFF_FFFF) | (u64::from(new_val) << 32);
                Ok(())
            }
            // User aliases are typically read-only from U-mode; we run as M — still reject writes
            // to cycle/instret user CSRs to match common hardwiring.
            addr::CYCLE | addr::CYCLEH | addr::INSTRET | addr::INSTRETH => Ok(()),

            addr::MVENDORID | addr::MARCHID | addr::MIMPID | addr::MHARTID => Ok(()),

            a if (addr::PFLOOR_CTL..=addr::PFLOOR_STATUS).contains(&a) => {
                let i = (a - addr::PFLOOR_CTL) as usize;
                self.pfloor[i] = new_val;
                // Commit on CTL write: report success (no real host floor on this VM).
                if a == addr::PFLOOR_CTL {
                    self.pfloor[(addr::PFLOOR_STATUS - addr::PFLOOR_CTL) as usize] = 0;
                }
                Ok(())
            }

            _ => Err(format!("Unimplemented CSR 0x{csr:03X}")),
        }
    }

    fn read_pmpcfg_word(&self, cfg_index: usize) -> u32 {
        let base = cfg_index * 4;
        u32::from_le_bytes([
            self.pmpcfg[base],
            self.pmpcfg[base + 1],
            self.pmpcfg[base + 2],
            self.pmpcfg[base + 3],
        ])
    }

    fn write_pmpcfg_word(&mut self, cfg_index: usize, new_val: u32) -> Result<(), String> {
        let base = cfg_index * 4;
        let bytes = new_val.to_le_bytes();
        for off in 0..4 {
            let i = base + off;
            if self.pmp_entry_locked(i) {
                continue;
            }
            self.pmpcfg[i] = canonicalize_pmpcfg_byte(bytes[off]);
        }
        Ok(())
    }

    fn pmp_entry_locked(&self, index: usize) -> bool {
        self.pmpcfg[index] & 0x80 != 0
    }

    /// A field of pmpcfg: 0=OFF, 1=TOR, 2=NA4, 3=NAPOT.
    fn pmp_address_matching(&self, index: usize) -> u8 {
        (self.pmpcfg[index] >> 3) & 0x3
    }

    /// Return config byte for entry `i` (for tests / future enforcement).
    #[allow(dead_code)]
    pub fn pmp_cfg_byte(&self, index: usize) -> u8 {
        self.pmpcfg[index]
    }
}

/// Drop illegal W=1,R=0 encodings (reserved); leave as written otherwise.
fn canonicalize_pmpcfg_byte(b: u8) -> u8 {
    let r = b & 1;
    let w = (b >> 1) & 1;
    if w == 1 && r == 0 {
        // Reserved: clear W (common WARL behavior).
        b & !0x02
    } else {
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misa_is_rv32im() {
        let c = CsrFile::new();
        let v = c.read(addr::MISA).unwrap();
        assert_eq!(v >> 30, 1);
        assert_ne!(v & (1 << 8), 0); // I
        assert_ne!(v & (1 << 12), 0); // M
        assert_eq!(v & (1 << 0), 0); // A disabled
    }

    #[test]
    fn pmpcfg_and_pmpaddr_roundtrip() {
        let mut c = CsrFile::new();
        // R|W|X + NAPOT for entry 0
        c.write(addr::PMPCFG0, 0x0000_001F).unwrap();
        assert_eq!(c.read(addr::PMPCFG0).unwrap() & 0xFF, 0x1F);
        c.write(addr::PMPADDR0, 0x0FFF_FFFF).unwrap();
        assert_eq!(c.read(addr::PMPADDR0).unwrap(), 0x0FFF_FFFF);
    }

    #[test]
    fn pmp_lock_blocks_further_writes() {
        let mut c = CsrFile::new();
        c.write(addr::PMPADDR0, 0x55AA).unwrap();
        // Lock entry 0: L|R|W|X|NAPOT = 0x9F
        c.write(addr::PMPCFG0, 0x9F).unwrap();
        assert_eq!(c.pmp_cfg_byte(0), 0x9F);
        assert_eq!(c.read(addr::PMPADDR0).unwrap(), 0x55AA);

        c.write(addr::PMPCFG0, 0x00).unwrap();
        c.write(addr::PMPADDR0, 0x1234).unwrap();
        assert_eq!(c.pmp_cfg_byte(0), 0x9F);
        assert_eq!(c.read(addr::PMPADDR0).unwrap(), 0x55AA);
    }

    #[test]
    fn pmp_warl_rejects_w_without_r() {
        let mut c = CsrFile::new();
        c.write(addr::PMPCFG0, 0x02).unwrap(); // W only
        assert_eq!(c.pmp_cfg_byte(0) & 0x03, 0x00);
    }

    #[test]
    fn counters_bump() {
        let mut c = CsrFile::new();
        c.bump_counters();
        c.bump_counters();
        assert_eq!(c.read(addr::INSTRET).unwrap(), 2);
        assert_eq!(c.read(addr::CYCLE).unwrap(), 2);
    }
}
