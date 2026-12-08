use crate::vector;

// ============================================================================
// 1. ERROR HANDLING
// ============================================================================

/// BCS serialization and deserialization errors
#[derive(Debug)]
pub enum BcsError {
    /// Invalid input data
    InvalidInput,
    /// Insufficient bytes for deserialization
    InsufficientBytes,
    /// Invalid ULEB128 encoding
    InvalidUleb128,
    /// Invalid vector length
    InvalidVectorLength,
    /// Invalid option encoding
    InvalidOption,
    /// Custom error message
    Custom,
}

impl core::fmt::Display for BcsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BcsError::InvalidInput => write!(f, "invalid input"),
            BcsError::InsufficientBytes => write!(f, "insufficient bytes for deserialization"),
            BcsError::InvalidUleb128 => write!(f, "invalid ULEB128 encoding"),
            BcsError::InvalidVectorLength => write!(f, "invalid vector length"),
            BcsError::InvalidOption => write!(f, "invalid Option encoding"),
            BcsError::Custom => write!(f, "BCS error"),
        }
    }
}

pub type BcsResult<T> = Result<T, BcsError>;

// ============================================================================
// 2. CORE TRAITS
// ============================================================================

/// Sink shared by all fields of an encoded value. No intermediate Vec is needed.
pub trait BcsWriter {
    fn write(&mut self, bytes: &[u8]) -> BcsResult<()>;
}

impl BcsWriter for vector::Vec<u8> {
    fn write(&mut self, bytes: &[u8]) -> BcsResult<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

struct LengthWriter(usize);
impl BcsWriter for LengthWriter {
    fn write(&mut self, bytes: &[u8]) -> BcsResult<()> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(BcsError::InvalidVectorLength)?;
        Ok(())
    }
}

struct SliceWriter<'a> {
    remaining: &'a mut [u8],
}
impl BcsWriter for SliceWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> BcsResult<()> {
        if bytes.len() > self.remaining.len() {
            return Err(BcsError::InsufficientBytes);
        }
        let (head, tail) = core::mem::take(&mut self.remaining).split_at_mut(bytes.len());
        head.copy_from_slice(bytes);
        self.remaining = tail;
        Ok(())
    }
}

/// Encode deterministically into one sink. Implementations must write identical
/// bytes on each call and propagate sink errors. Custom implementations formerly
/// providing `to_bcs_bytes` should implement `write_bcs` instead.
pub trait BcsSerializable {
    /// Exact encoded width for types whose representation is always fixed.
    /// Leave this unset for variable-length/custom encodings unless every
    /// successful write emits exactly this many bytes. This is not a size hint.
    const FIXED_SIZE: Option<usize> = None;

    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()>;

    fn to_bcs_bytes(&self) -> vector::Vec<u8> {
        let length = encoded_len(self).expect("BCS encoded length overflow");
        let mut result = vector::Vec::with_capacity(length);
        self.write_bcs(&mut result).expect("BCS encoding failed");
        result
    }

    /// Element hook permits u8 bulk writes without unsafe specialization.
    #[doc(hidden)]
    fn write_slice<W: BcsWriter + ?Sized>(values: &[Self], writer: &mut W) -> BcsResult<()>
    where
        Self: Sized,
    {
        for value in values {
            value.write_bcs(writer)?;
        }
        Ok(())
    }
}

/// Allocation-free encoded size. Fixed-width types need no encoding traversal.
#[inline]
pub fn encoded_len<T: BcsSerializable + ?Sized>(value: &T) -> BcsResult<usize> {
    if let Some(length) = T::FIXED_SIZE {
        return Ok(length);
    }
    let mut writer = LengthWriter(0);
    value.write_bcs(&mut writer)?;
    Ok(writer.0)
}

/// Append to an existing request or reusable Vec; does not clear its prefix.
/// Reserve `encoded_len(value)` additional bytes to avoid growth. On writer
/// failure a partial suffix may remain and must not be submitted.
pub fn encode_into<T: BcsSerializable + ?Sized, W: BcsWriter + ?Sized>(
    value: &T,
    writer: &mut W,
) -> BcsResult<()> {
    value.write_bcs(writer)
}

/// Encode into caller-owned storage, returning only the written prefix. Short
/// capacity is rejected before any writes. A custom encoder failure may leave
/// partial bytes; discard them. Use separate buffers for active nested calls.
pub fn encode_into_slice<'a, T: BcsSerializable + ?Sized>(
    value: &T,
    output: &'a mut [u8],
) -> BcsResult<&'a [u8]> {
    let length = encoded_len(value)?;
    let buffer = output
        .get_mut(..length)
        .ok_or(BcsError::InsufficientBytes)?;
    let mut writer = SliceWriter { remaining: buffer };
    value.write_bcs(&mut writer)?;
    if !writer.remaining.is_empty() {
        return Err(BcsError::InvalidInput);
    }
    Ok(&output[..length])
}

/// Cursor over one encoded value or a sequence of encoded fields.
///
/// Nested decoders advance this cursor directly; they never serialize values
/// again to discover their encoded length.
pub struct BcsReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> BcsReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    pub fn take(&mut self, length: usize) -> BcsResult<&'a [u8]> {
        let value = self
            .remaining()
            .get(..length)
            .ok_or(BcsError::InsufficientBytes)?;
        self.position += length;
        Ok(value)
    }

    pub fn read_length(&mut self) -> BcsResult<usize> {
        let (length, consumed) = deserialize_uleb128(self.remaining())?;
        let length = usize::try_from(length).map_err(|_| BcsError::InvalidVectorLength)?;
        self.position += consumed;
        Ok(length)
    }

    /// Borrow a length-prefixed byte vector after validating the complete range.
    pub fn read_bytes(&mut self) -> BcsResult<&'a [u8]> {
        let length = self.read_length()?;
        self.take(length)
    }

    /// Borrow a UTF-8 string without allocating.
    pub fn read_str(&mut self) -> BcsResult<&'a str> {
        core::str::from_utf8(self.read_bytes()?).map_err(|_| BcsError::InvalidInput)
    }

    pub fn finish(self) -> BcsResult<()> {
        if self.remaining().is_empty() {
            Ok(())
        } else {
            Err(BcsError::InvalidInput)
        }
    }
}

/// Trait for types that can be deserialized from the SDK's BCS format.
///
/// Implement `read_bcs` for nested decoding. `from_bcs_bytes` consumes exactly
/// one value and rejects trailing bytes. On error, discard the reader; partial
/// reads are not rolled back. Existing wire encodings (including u32 enum tags)
/// are unchanged.
pub trait BcsDeserializable: Sized {
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self>;

    #[doc(hidden)]
    fn read_vector(reader: &mut BcsReader<'_>) -> BcsResult<vector::Vec<Self>> {
        let length = reader.read_length()?;
        // Never allocate from an unchecked element count; custom types may
        // have variable-sized or even zero-sized encodings.
        let mut values = vector::Vec::new();
        for _ in 0..length {
            values.push(Self::read_bcs(reader)?);
        }
        Ok(values)
    }

    fn from_bcs_bytes(bytes: &[u8]) -> BcsResult<Self> {
        let mut reader = BcsReader::new(bytes);
        let value = Self::read_bcs(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }
}

/// Return the SDK BCS representation. Existing SDK wire rules (including
/// four-byte enum tags) are preserved; this is not an official-BCS format migration.
pub fn to_bytes<T>(value: &T) -> vector::Vec<u8>
where
    T: BcsSerializable + ?Sized,
{
    value.to_bcs_bytes()
}

/// Deserialize exactly one value from SDK BCS bytes.
pub fn from_bytes<T>(bytes: &[u8]) -> BcsResult<T>
where
    T: BcsDeserializable,
{
    T::from_bcs_bytes(bytes)
}

/// Deserialize ULEB128 encoded length
pub fn deserialize_uleb128(bytes: &[u8]) -> BcsResult<(u64, usize)> {
    let mut result = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        let digit = byte & 0x7f;
        // A u64 has only one usable bit in the tenth byte. Check before
        // shifting so overflow cannot silently decode as a smaller length.
        if index == 9 && byte > 1 {
            return Err(BcsError::InvalidUleb128);
        }
        result |= (digit as u64) << (index * 7);
        if byte & 0x80 == 0 {
            if index != 0 && digit == 0 {
                return Err(BcsError::InvalidUleb128);
            }
            return Ok((result, index + 1));
        }
    }

    Err(BcsError::InsufficientBytes)
}

/// Serialize a vector length using ULEB128 encoding
pub fn serialize_vec_length(length: u64) -> vector::Vec<u8> {
    let mut bytes =
        vector::Vec::with_capacity(((64 - length.leading_zeros()).max(1) as usize).div_ceil(7));
    write_vec_length(length, &mut bytes).expect("Vec sink cannot fail");
    bytes
}

pub fn write_vec_length<W: BcsWriter + ?Sized>(mut length: u64, writer: &mut W) -> BcsResult<()> {
    let mut bytes = [0u8; 10];
    let mut used = 0;
    loop {
        let mut byte = (length & 0x7f) as u8;
        length >>= 7;
        if length != 0 {
            byte |= 0x80;
        }
        bytes[used] = byte;
        used += 1;
        if length == 0 {
            break;
        }
    }
    writer.write(&bytes[..used])
}

/// Legacy callback adapter. Callbacks returning Vec may allocate per element;
/// prefer `to_bytes(values)` or `encode_into(values, writer)` for streaming.
/// Serialize a vector of values to BCS format
pub fn serialize_vec<T, F>(values: &[T], serialize_item: F) -> vector::Vec<u8>
where
    F: Fn(&T) -> vector::Vec<u8>,
{
    let mut result = vector::Vec::new();

    // Serialize length
    write_vec_length(values.len() as u64, &mut result).expect("Vec sink cannot fail");

    // Serialize each item
    for item in values.iter() {
        result.extend_from_slice(&serialize_item(item));
    }

    result
}

/// Deserialize a vector from BCS format
pub fn deserialize_vec<T>(bytes: &[u8]) -> BcsResult<vector::Vec<T>>
where
    T: BcsDeserializable,
{
    vector::Vec::<T>::from_bcs_bytes(bytes)
}

// Fixed byte arrays have a fixed wire length; no vector length prefix.
impl BcsSerializable for [u8; 256] {
    const FIXED_SIZE: Option<usize> = Some(256);

    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        writer.write(self)
    }
}

impl BcsDeserializable for [u8; 256] {
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self> {
        reader.take(256)?.try_into().map_err(|_| BcsError::InvalidInput)
    }
}

impl<const N: usize> BcsSerializable for [[u8; 256]; N] {
    const FIXED_SIZE: Option<usize> = Some(core::mem::size_of::<Self>());

    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        writer.write(self.as_flattened())
    }
}

impl<const N: usize> BcsDeserializable for [[u8; 256]; N] {
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self> {
        let bytes = reader.take(core::mem::size_of::<Self>())?;
        let mut blocks = [[0u8; 256]; N];
        blocks.as_flattened_mut().copy_from_slice(bytes);
        Ok(blocks)
    }
}

impl<T: BcsSerializable> BcsSerializable for [T] {
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        write_vec_length(self.len() as u64, writer)?;
        T::write_slice(self, writer)
    }
}

impl BcsSerializable for str {
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        self.as_bytes().write_bcs(writer)
    }
}

impl<T: BcsSerializable> BcsSerializable for vector::Vec<T> {
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        self.as_slice().write_bcs(writer)
    }
}

impl<T: BcsDeserializable> BcsDeserializable for vector::Vec<T> {
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self> {
        T::read_vector(reader)
    }
}

impl<T1, T2> BcsSerializable for (T1, T2)
where
    T1: BcsSerializable,
    T2: BcsSerializable,
{
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        self.0.write_bcs(writer)?;
        self.1.write_bcs(writer)?;
        Ok(())
    }
}

impl<T1, T2> BcsDeserializable for (T1, T2)
where
    T1: BcsDeserializable,
    T2: BcsDeserializable,
{
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self> {
        Ok((T1::read_bcs(reader)?, T2::read_bcs(reader)?))
    }
}

impl<T1, T2, T3> BcsSerializable for (T1, T2, T3)
where
    T1: BcsSerializable,
    T2: BcsSerializable,
    T3: BcsSerializable,
{
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        self.0.write_bcs(writer)?;
        self.1.write_bcs(writer)?;
        self.2.write_bcs(writer)?;
        Ok(())
    }
}

impl<T1, T2, T3> BcsDeserializable for (T1, T2, T3)
where
    T1: BcsDeserializable,
    T2: BcsDeserializable,
    T3: BcsDeserializable,
{
    fn read_bcs(reader: &mut BcsReader<'_>) -> BcsResult<Self> {
        Ok((
            T1::read_bcs(reader)?,
            T2::read_bcs(reader)?,
            T3::read_bcs(reader)?,
        ))
    }
}

impl<T1, T2, T3, T4> BcsSerializable for (T1, T2, T3, T4)
where
    T1: BcsSerializable,
    T2: BcsSerializable,
    T3: BcsSerializable,
    T4: BcsSerializable,
{
    fn write_bcs<W: BcsWriter + ?Sized>(&self, writer: &mut W) -> BcsResult<()> {
        self.0.write_bcs(writer)?;
        self.1.write_bcs(writer)?;
        self.2.write_bcs(writer)?;
        self.3.write_bcs(writer)?;
        Ok(())
    }
}

// ----------------------------------------------------
// Macros for Easy Struct Serialization
// ----------------------------------------------------

/// Helper macro to make any struct BCS serializable
/// Usage: make_bcs_serializable!(MyStruct { field1: u32, field2: bool });
#[macro_export]
macro_rules! make_bcs_serializable {
    ($struct_name:ident { $($field_name:ident: $field_type:ty),* $(,)? }) => {
        impl $crate::codec::BcsSerializable for $struct_name {
            fn write_bcs<W: $crate::codec::BcsWriter + ?Sized>(&self, writer: &mut W) -> $crate::codec::BcsResult<()> {
                $(
                    $crate::codec::BcsSerializable::write_bcs(&self.$field_name, writer)?;
                )*
                Ok(())
            }
        }
    };
}

/// Derive macro for automatic BCS serialization of structs
/// This allows any struct to be automatically serializable like in Move
#[macro_export]
macro_rules! derive_bcs {
    ($struct_name:ident { $($field_name:ident: $field_type:ty),* $(,)? }) => {
        impl $crate::codec::BcsSerializable for $struct_name {
            fn write_bcs<W: $crate::codec::BcsWriter + ?Sized>(&self, writer: &mut W) -> $crate::codec::BcsResult<()> {
                $(
                    $crate::codec::BcsSerializable::write_bcs(&self.$field_name, writer)?;
                )*
                Ok(())
            }
        }
    };
}

#[macro_export]
macro_rules! bcs_struct {
    ($struct_name:ident { $($field_name:ident: $field_type:ty),* $(,)? }) => {
        impl $crate::codec::BcsSerializable for $struct_name {
            fn write_bcs<W: $crate::codec::BcsWriter + ?Sized>(&self, writer: &mut W) -> $crate::codec::BcsResult<()> {
                $(
                    $crate::codec::BcsSerializable::write_bcs(&self.$field_name, writer)?;
                )*
                Ok(())
            }
        }

        impl BcsDeserializable for $struct_name {
            fn read_bcs(reader: &mut $crate::codec::BcsReader<'_>) -> BcsResult<Self> {
                $(
                    let $field_name = <$field_type>::read_bcs(reader)?;
                )*
                Ok(Self {
                    $(
                        $field_name,
                    )*
                })
            }
        }
    }
}
