use crate::bcs;
use crate::string;
use crate::vector;

#[inline(always)]
pub fn bitwise_not(x: u16) -> u16 {
    x ^ max_value()
}

#[inline(always)]
pub fn max(x: u16, y: u16) -> u16 {
    crate::num_max!(x, y)
}

#[inline(always)]
pub fn min(x: u16, y: u16) -> u16 {
    crate::num_min!(x, y)
}

#[inline(always)]
pub fn diff(x: u16, y: u16) -> u16 {
    crate::num_diff!(x, y)
}

#[inline(always)]
pub fn divide_and_round_up(x: u16, y: u16) -> u16 {
    crate::num_divide_and_round_up!(x, y)
}

#[inline(always)]
pub fn pow(base: u16, exponent: u8) -> u16 {
    crate::num_pow!(base, exponent)
}

#[inline(always)]
pub fn sqrt(x: u16) -> u16 {
    crate::num_sqrt!(x, u32) as u16
}

#[inline(always)]
pub fn try_as_u8(x: u16) -> Option<u8> {
    if x <= u8::MAX as u16 {
        Some(x as u8)
    } else {
        None
    }
}

#[inline(always)]
pub fn to_string(x: u16) -> string::String {
    crate::num_to_string!(x)
}

#[inline(always)]
pub const fn max_value() -> u16 {
    0xFFFF
}

#[inline(always)]
pub fn range_do<R, F: FnMut(u16) -> R>(start: u16, stop: u16, mut f: F) {
    crate::range_do!(start, stop, f);
}

#[inline(always)]
pub fn range_do_eq<R, F: FnMut(u16) -> R>(start: u16, stop: u16, mut f: F) {
    crate::range_do_eq!(start, stop, f);
}

#[inline(always)]
pub fn do_loop<R, F: FnMut(u16) -> R>(stop: u16, mut f: F) {
    crate::do_!(stop, f);
}

#[inline(always)]
pub fn do_loop_eq<R, F: FnMut(u16) -> R>(stop: u16, mut f: F) {
    crate::do_eq!(stop, f);
}

/// Serialize a u16 value to BCS format (little endian)
pub fn serialize_u16(value: u16) -> vector::Vec<u8> {
    let mut result = vector::Vec::new();
    result.extend_from_slice(&value.to_le_bytes());
    result
}

/// Deserialize a u16 value from BCS format (little endian)
pub fn deserialize_u16(bytes: &[u8]) -> bcs::BcsResult<u16> {
    if bytes.len() > 2 {
        return Err(bcs::BcsError::InvalidInput);
    }
    if bytes.len() < 2 {
        return Err(bcs::BcsError::InsufficientBytes);
    }
    let array: [u8; 2] = bytes[0..2]
        .try_into()
        .map_err(|_| bcs::BcsError::InsufficientBytes)?;
    Ok(u16::from_le_bytes(array))
}

impl bcs::BcsSerializable for u16 {
    const FIXED_SIZE: Option<usize> = Some(2);

    #[inline]
    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        vector::Vec::from(self.to_le_bytes())
    }

    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(&self.to_le_bytes())
    }
}

impl bcs::BcsDeserializable for u16 {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        deserialize_u16(reader.take(2)?)
    }
}
