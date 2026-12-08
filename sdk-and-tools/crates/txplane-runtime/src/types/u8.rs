use crate::bcs;
use crate::string;
use crate::vector;

#[inline(always)]
pub fn bitwise_not(x: u8) -> u8 {
    x ^ max_value()
}

#[inline(always)]
pub fn max(x: u8, y: u8) -> u8 {
    crate::num_max!(x, y)
}

#[inline(always)]
pub fn min(x: u8, y: u8) -> u8 {
    crate::num_min!(x, y)
}

#[inline(always)]
pub fn diff(x: u8, y: u8) -> u8 {
    crate::num_diff!(x, y)
}

#[inline(always)]
pub fn divide_and_round_up(x: u8, y: u8) -> u8 {
    crate::num_divide_and_round_up!(x, y)
}

#[inline(always)]
pub fn pow(base: u8, exponent: u8) -> u8 {
    crate::num_pow!(base, exponent)
}

#[inline(always)]
pub fn sqrt(x: u8) -> u8 {
    crate::num_sqrt!(x, u8)
}

#[inline(always)]
pub fn to_string(x: u8) -> string::String {
    crate::num_to_string!(x)
}

#[inline(always)]
pub const fn max_value() -> u8 {
    0xFF
}

#[inline(always)]
pub fn range_do<R, F: FnMut(u8) -> R>(start: u8, stop: u8, mut f: F) {
    crate::range_do!(start, stop, f);
}

#[inline(always)]
pub fn range_do_eq<R, F: FnMut(u8) -> R>(start: u8, stop: u8, mut f: F) {
    crate::range_do_eq!(start, stop, f);
}

#[inline(always)]
pub fn do_loop<R, F: FnMut(u8) -> R>(stop: u8, mut f: F) {
    crate::do_!(stop, f);
}

#[inline(always)]
pub fn do_loop_eq<R, F: FnMut(u8) -> R>(stop: u8, mut f: F) {
    crate::do_eq!(stop, f);
}

/// Serialize a u8 value to BCS format
pub fn serialize_u8(value: u8) -> vector::Vec<u8> {
    vector::Vec::from([value])
    // let mut result = vector::Vec::new();
    // result.push(value);
    // result
}

/// Deserialize a u8 value from BCS format
pub fn deserialize_u8(bytes: &[u8]) -> bcs::BcsResult<u8> {
    if bytes.len() > 1 {
        return Err(bcs::BcsError::InvalidInput);
    }
    if bytes.is_empty() {
        return Err(bcs::BcsError::InsufficientBytes);
    }
    Ok(bytes[0])
}

impl bcs::BcsSerializable for u8 {
    const FIXED_SIZE: Option<usize> = Some(1);

    #[inline]
    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        vector::Vec::from(self.to_le_bytes())
    }

    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(&self.to_le_bytes())
    }

    fn write_slice<W: bcs::BcsWriter + ?Sized>(
        values: &[Self],
        writer: &mut W,
    ) -> bcs::BcsResult<()> {
        writer.write(values)
    }
}

impl bcs::BcsDeserializable for u8 {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        deserialize_u8(reader.take(1)?)
    }

    fn read_vector(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<vector::Vec<Self>> {
        Ok(reader.read_bytes()?.to_vec())
    }
}
