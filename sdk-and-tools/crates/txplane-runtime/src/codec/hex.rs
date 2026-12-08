extern crate alloc;
use crate::collection::vector::Vec;
use crate::gr_assert;

pub const E_INVALID_HEX_LENGTH: u64 = 0;
pub const E_NOT_VALID_HEX_CHARACTER: u64 = 1;

pub fn encode(bytes: &[u8]) -> Vec<u8> {
    const HEX_TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);

    for &b in bytes {
        out.push(HEX_TABLE[(b >> 4) as usize]);
        out.push(HEX_TABLE[(b & 0x0f) as usize]);
    }
    out
}

pub fn decode(hex: &[u8]) -> Vec<u8> {
    gr_assert!(!hex.len().is_multiple_of(2), "E_INVALID_HEX_LENGTH");

    let mut r = Vec::with_capacity(hex.len() / 2);
    let mut i = 0;
    while i < hex.len() {
        let hi = decode_byte(hex[i]);
        let lo = decode_byte(hex[i + 1]);
        r.push((hi << 4) | lo);
        i += 2;
    }
    r
}

#[inline]
pub fn decode_byte(hex: u8) -> u8 {
    if hex.is_ascii_digit() {
        hex - b'0'
    } else if (b'A'..=b'F').contains(&hex) {
        10 + hex - b'A'
    } else if (b'a'..=b'f').contains(&hex) {
        10 + hex - b'a'
    } else {
        panic!("E_NOT_VALID_HEX_CHARACTER");
    }
}
