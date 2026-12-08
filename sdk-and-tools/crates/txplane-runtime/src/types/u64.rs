use crate::bcs;
use crate::string;
use crate::vector;

#[inline(always)]
pub fn bitwise_not(x: u64) -> u64 {
    x ^ max_value()
}

#[inline(always)]
pub fn max(x: u64, y: u64) -> u64 {
    crate::num_max!(x, y)
}

#[inline(always)]
pub fn min(x: u64, y: u64) -> u64 {
    crate::num_min!(x, y)
}

#[inline(always)]
pub fn diff(x: u64, y: u64) -> u64 {
    crate::num_diff!(x, y)
}

#[inline(always)]
pub fn divide_and_round_up(x: u64, y: u64) -> u64 {
    crate::num_divide_and_round_up!(x, y)
}

#[inline(always)]
pub fn pow(base: u64, exponent: u8) -> u64 {
    crate::num_pow!(base, exponent)
}

#[inline(always)]
pub fn sqrt(x: u64) -> u64 {
    crate::num_sqrt!(x, u128) as u64
}

#[inline(always)]
pub fn try_as_u8(x: u64) -> Option<u8> {
    if x <= u8::MAX as u64 {
        Some(x as u8)
    } else {
        None
    }
}

#[inline(always)]
pub fn try_as_u16(x: u64) -> Option<u16> {
    if x <= u16::MAX as u64 {
        Some(x as u16)
    } else {
        None
    }
}

#[inline(always)]
pub fn try_as_u32(x: u64) -> Option<u32> {
    if x <= u32::MAX as u64 {
        Some(x as u32)
    } else {
        None
    }
}

#[inline(always)]
pub fn to_string(x: u64) -> string::String {
    crate::num_to_string!(x)
}

#[inline(always)]
pub const fn max_value() -> u64 {
    0xFFFF_FFFF_FFFF_FFFF
}

#[inline(always)]
pub fn range_do<R, F: FnMut(u64) -> R>(start: u64, stop: u64, mut f: F) {
    crate::range_do!(start, stop, f);
}

#[inline(always)]
pub fn range_do_eq<R, F: FnMut(u64) -> R>(start: u64, stop: u64, mut f: F) {
    crate::range_do_eq!(start, stop, f);
}

#[inline(always)]
pub fn do_loop<R, F: FnMut(u64) -> R>(stop: u64, mut f: F) {
    crate::do_!(stop, f);
}

#[inline(always)]
pub fn do_loop_eq<R, F: FnMut(u64) -> R>(stop: u64, mut f: F) {
    crate::do_eq!(stop, f);
}

/// Serialize a u64 value to BCS format (little endian)
pub fn serialize_u64(value: u64) -> vector::Vec<u8> {
    let mut result = vector::Vec::new();
    result.extend_from_slice(&value.to_le_bytes());
    result
}

/// Deserialize a u64 value from BCS format (little endian)
pub fn deserialize_u64(bytes: &[u8]) -> bcs::BcsResult<u64> {
    if bytes.len() > 8 {
        return Err(bcs::BcsError::InvalidInput);
    }
    if bytes.len() < 8 {
        return Err(bcs::BcsError::InsufficientBytes);
    }
    let array: [u8; 8] = bytes[0..8]
        .try_into()
        .map_err(|_| bcs::BcsError::InsufficientBytes)?;
    Ok(u64::from_le_bytes(array))
}

impl bcs::BcsSerializable for u64 {
    const FIXED_SIZE: Option<usize> = Some(8);

    #[inline]
    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        vector::Vec::from(self.to_le_bytes())
    }

    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(&self.to_le_bytes())
    }
}

impl bcs::BcsDeserializable for u64 {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        deserialize_u64(reader.take(8)?)
    }
}

pub fn fast_ascii_to_u64(bytes: &[u8]) -> u64 {
    let mut value: u64 = 0;
    let mut i = 0;

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            panic!("Invalid digit found");
        }
        let digit = (bytes[i] - b'0') as u64;

        if value > (u64::MAX - digit) / 10 {
            panic!("u64 overflow");
        }

        value = value * 10 + digit;
        i += 1;
    }

    value
}
