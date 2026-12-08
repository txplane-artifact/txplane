use crate::bcs;
use crate::string;
use crate::vector;

#[inline(always)]
pub fn bitwise_not(x: u32) -> u32 {
    x ^ max_value()
}

#[inline(always)]
pub fn max(x: u32, y: u32) -> u32 {
    crate::num_max!(x, y)
}

#[inline(always)]
pub fn min(x: u32, y: u32) -> u32 {
    crate::num_min!(x, y)
}

#[inline(always)]
pub fn diff(x: u32, y: u32) -> u32 {
    crate::num_diff!(x, y)
}

#[inline(always)]
pub fn divide_and_round_up(x: u32, y: u32) -> u32 {
    crate::num_divide_and_round_up!(x, y)
}

#[inline(always)]
pub fn pow(base: u32, exponent: u8) -> u32 {
    crate::num_pow!(base, exponent)
}

#[inline(always)]
pub fn sqrt(x: u32) -> u32 {
    crate::num_sqrt!(x, u64) as u32
}

#[inline(always)]
pub fn try_as_u8(x: u32) -> Option<u8> {
    if x <= u8::MAX as u32 {
        Some(x as u8)
    } else {
        None
    }
}

#[inline(always)]
pub fn try_as_u16(x: u32) -> Option<u16> {
    if x <= u16::MAX as u32 {
        Some(x as u16)
    } else {
        None
    }
}

#[inline(always)]
pub fn to_string(x: u32) -> string::String {
    crate::num_to_string!(x)
}

#[inline(always)]
pub const fn max_value() -> u32 {
    0xFFFF_FFFF
}

#[inline(always)]
pub fn range_do<R, F: FnMut(u32) -> R>(start: u32, stop: u32, mut f: F) {
    crate::range_do!(start, stop, f);
}

#[inline(always)]
pub fn range_do_eq<R, F: FnMut(u32) -> R>(start: u32, stop: u32, mut f: F) {
    crate::range_do_eq!(start, stop, f);
}

#[inline(always)]
pub fn do_loop<R, F: FnMut(u32) -> R>(stop: u32, mut f: F) {
    crate::do_!(stop, f);
}

#[inline(always)]
pub fn do_loop_eq<R, F: FnMut(u32) -> R>(stop: u32, mut f: F) {
    crate::do_eq!(stop, f);
}

/// Serialize a u32 value to BCS format (little endian)
pub fn serialize_u32(value: u32) -> vector::Vec<u8> {
    let mut result = vector::Vec::new();
    result.extend_from_slice(&value.to_le_bytes());
    result
}

/// Deserialize a u32 value from BCS format (little endian)
pub fn deserialize_u32(bytes: &[u8]) -> bcs::BcsResult<u32> {
    if bytes.len() > 4 {
        return Err(bcs::BcsError::InvalidInput);
    }
    if bytes.len() < 4 {
        return Err(bcs::BcsError::InsufficientBytes);
    }
    let array: [u8; 4] = bytes[0..4]
        .try_into()
        .map_err(|_| bcs::BcsError::InsufficientBytes)?;
    Ok(u32::from_le_bytes(array))
}

impl bcs::BcsSerializable for u32 {
    const FIXED_SIZE: Option<usize> = Some(4);

    #[inline]
    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        vector::Vec::from(self.to_le_bytes())
    }

    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(&self.to_le_bytes())
    }
}

impl bcs::BcsDeserializable for u32 {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        deserialize_u32(reader.take(4)?)
    }
}
