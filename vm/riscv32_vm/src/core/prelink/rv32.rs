//! Minimal RV32I encoders for the host-synthesized trampoline / init stub.

pub const REG_ZERO: u32 = 0;
pub const REG_RA: u32 = 1;
pub const REG_SP: u32 = 2;
pub const REG_T0: u32 = 5;
pub const REG_A0: u32 = 10;
pub const REG_A1: u32 = 11;
pub const REG_A2: u32 = 12;
pub const REG_A7: u32 = 17;

pub const ECALL: u32 = 0x0000_0073;

#[inline]
pub fn lui(rd: u32, imm20: u32) -> u32 {
    0x37 | (rd << 7) | ((imm20 & 0xF_FFFF) << 12)
}

#[inline]
pub fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    0x13 | (rd << 7) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
}

#[inline]
pub fn lw(rd: u32, rs1: u32, imm: i32) -> u32 {
    0x03 | (rd << 7) | (0x2 << 12) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
}

#[inline]
pub fn sw(rs2: u32, rs1: u32, imm: i32) -> u32 {
    let imm = (imm as u32) & 0xFFF;
    0x23 | ((imm & 0x1F) << 7) | (0x2 << 12) | (rs1 << 15) | (rs2 << 20) | ((imm >> 5) << 25)
}

#[inline]
pub fn jalr(rd: u32, rs1: u32, imm: i32) -> u32 {
    0x67 | (rd << 7) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
}

/// `lui` + `addi` pair materializing a full 32-bit address into `rd`.
///
/// The `+0x800` bias compensates for `addi`'s sign-extended 12-bit immediate.
#[inline]
pub fn li(rd: u32, value: u32) -> [u32; 2] {
    let hi = value.wrapping_add(0x800) >> 12;
    let lo = ((value & 0xFFF) as i32) << 20 >> 20;
    [lui(rd, hi), addi(rd, rd, lo)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn li_materializes_signed_low_immediates() {
        for (value, words) in [
            (0, [0x0000_0537, 0x0005_0513]),
            (0x7ff, [0x0000_0537, 0x7ff5_0513]),
            (0x800, [0x0000_1537, 0x8005_0513]),
            (0x1234_5678, [0x1234_5537, 0x6785_0513]),
            (0x7214_0fff, [0x7214_1537, 0xfff5_0513]),
            (u32::MAX, [0x0000_0537, 0xfff5_0513]),
        ] {
            assert_eq!(li(REG_A0, value), words, "li a0, {value:#x}");
        }
    }

    #[test]
    fn load_store_words_match_rv32i_encoding() {
        assert_eq!(lw(REG_A0, REG_T0, 16), 0x0102_a503);
        assert_eq!(sw(REG_A0, REG_T0, 16), 0x00a2_a823);
        assert_eq!(lw(REG_A0, REG_T0, -4), 0xffc2_a503);
        assert_eq!(sw(REG_A0, REG_T0, -4), 0xfea2_ae23);
    }

    #[test]
    fn jalr_words_preserve_link_register_and_offset() {
        assert_eq!(jalr(REG_RA, REG_T0, 0), 0x0002_80e7);
        assert_eq!(jalr(REG_ZERO, REG_RA, 0), 0x0000_8067);
        assert_eq!(jalr(REG_RA, REG_T0, -4), 0xffc2_80e7);
    }
}
