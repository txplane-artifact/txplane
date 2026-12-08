use crate::bcs;
use crate::vector;
/// TxPlane address (32 bytes)
use core::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Address(pub [u8; Address::LENGTH]);

impl Address {
    pub(crate) const LENGTH: usize = 32;

    pub fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }
}

pub fn zero() -> Address {
    Address([0u8; Address::LENGTH])
}

pub const fn from_bytes(bytes: [u8; Address::LENGTH]) -> Address {
    Address(bytes)
}

pub const fn from_suffix(val: u64) -> Address {
    let bytes = [
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        (val >> 56) as u8,
        (val >> 48) as u8,
        (val >> 40) as u8,
        (val >> 32) as u8,
        (val >> 24) as u8,
        (val >> 16) as u8,
        (val >> 8) as u8,
        val as u8,
    ];
    from_bytes(bytes)
}

pub const fn from_u64(val: u64) -> Address {
    let bytes = [
        (val >> 56) as u8,
        (val >> 48) as u8,
        (val >> 40) as u8,
        (val >> 32) as u8,
        (val >> 24) as u8,
        (val >> 16) as u8,
        (val >> 8) as u8,
        val as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    from_bytes(bytes)
}

pub const fn length() -> u64 {
    Address::LENGTH as u64
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl Address {
    pub fn dummy(hint: u64) -> Self {
        let mut bytes = [0u8; Self::LENGTH];
        bytes[..8].copy_from_slice(&hint.to_le_bytes());
        Address(bytes)
    }
}

/// Serialize an address to BCS format
pub fn serialize_address(value: Address) -> vector::Vec<u8> {
    let mut result = vector::Vec::new();
    result.extend_from_slice(value.as_bytes());
    result
}

/// Deserialize an address from BCS format
pub fn deserialize_address(bytes: &[u8]) -> bcs::BcsResult<Address> {
    if bytes.len() > 32 {
        return Err(bcs::BcsError::InvalidInput);
    }
    if bytes.len() < 32 {
        // Assuming 32-byte addresses like TxPlane/Move
        return Err(bcs::BcsError::InsufficientBytes);
    }
    let array: [u8; 32] = bytes[0..32]
        .try_into()
        .map_err(|_| bcs::BcsError::InsufficientBytes)?;
    Ok(from_bytes(array))
}

impl bcs::BcsSerializable for Address {
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(self.as_bytes())
    }
}

impl bcs::BcsDeserializable for Address {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        deserialize_address(reader.take(32)?)
    }
}
