use crate::ascii;
use crate::bcs::{self, BcsDeserializable, BcsSerializable};
use crate::gr_assert_err;
use crate::option::{self, Option};
use crate::vector::{self, VectorExt};

/// An invalid UTF8 encoding.
pub const EINVALID_UTF8: u64 = 1;
/// Index out of range.
pub const EINVALID_INDEX: u64 = 2;

/// A `String` holds a sequence of bytes which is guaranteed to be in utf8 format.
#[derive(PartialEq, Eq, Clone, Default)]
pub struct String {
    bytes: vector::Vec<u8>,
}

/// Creates a new string from a sequence of bytes. Aborts if the bytes do
/// not represent valid utf8.
pub fn utf8(bytes: vector::Vec<u8>) -> String {
    gr_assert_err!(internal_check_utf8(&bytes), EINVALID_UTF8);
    String { bytes }
}

/// Convert an ASCII string to a UTF8 string
pub fn from_ascii(s: ascii::String) -> String {
    String {
        bytes: s.into_bytes(),
    }
}

/// Tries to create a new string from a sequence of bytes.
pub fn try_utf8(bytes: vector::Vec<u8>) -> Option<String> {
    if internal_check_utf8(&bytes) {
        option::some(String { bytes })
    } else {
        option::none::<String>()
    }
}

impl String {
    /// Convert an UTF8 string to an ASCII string.
    /// Aborts if `s` is not valid ASCII
    pub fn to_ascii(self) -> ascii::String {
        ascii::from_bytes(self.bytes)
    }

    /// Returns a reference to the underlying byte vector.
    pub fn as_bytes(&self) -> &vector::Vec<u8> {
        &self.bytes
    }

    /// Unpack the `string` to get its underlying bytes.
    pub fn into_bytes(self) -> vector::Vec<u8> {
        self.bytes
    }

    /// Checks whether this string is empty.
    pub fn is_empty(&self) -> bool {
        //crate::vector::is_empty(&self.bytes)
        self.bytes.is_empty()
    }

    /// Returns the length of this string, in bytes.
    pub fn length(&self) -> usize {
        self.bytes.length()
    }

    /// Appends a string.
    pub fn append(&mut self, r: Self) {
        //crate::vector::append(&mut self.bytes, r.bytes);
        self.bytes.append(&mut r.into_bytes());
    }

    /// Appends bytes which must be in valid utf8 format.
    pub fn append_utf8(&mut self, bytes: vector::Vec<u8>) {
        self.append(utf8(bytes));
    }

    /// Insert the other string at the byte index in given string.
    /// The index must be at a valid utf8 char boundary.
    pub fn insert(&mut self, at: usize, o: Self) {
        let bytes = &self.bytes;
        gr_assert_err!(
            at <= bytes.length() && internal_is_char_boundary(bytes, at),
            EINVALID_INDEX
        );

        let l = self.length();
        let mut front = self.substring(0, at);
        let end = self.substring(at, l);
        front.append(o);
        front.append(end);
        *self = front;
    }

    /// Returns a sub-string using the given byte indices.
    /// The indices must be at valid utf8 char boundaries.
    pub fn substring(&self, i: usize, j: usize) -> Self {
        let bytes = &self.bytes;
        let l = bytes.length();
        gr_assert_err!(
            j <= l
                && i <= j
                && internal_is_char_boundary(bytes, i)
                && internal_is_char_boundary(bytes, j),
            EINVALID_INDEX
        );
        Self {
            bytes: internal_sub_string(bytes, i, j),
        }
    }

    /// Computes the index of the first occurrence of a string. Returns `s.length()`
    /// if no occurrence found.
    pub fn index_of(&self, r: &Self) -> usize {
        internal_index_of(&self.bytes, &r.bytes)
    }
}

// === Internal helper functions (native API in Move) ===

fn internal_check_utf8(v: &vector::Vec<u8>) -> bool {
    str::from_utf8(v.as_slice()).is_ok()
}

fn internal_is_char_boundary(v: &vector::Vec<u8>, i: usize) -> bool {
    match str::from_utf8(v.as_slice()) {
        Ok(s) => s.is_char_boundary(i),
        Err(_) => false,
    }
}

fn internal_sub_string(v: &[u8], i: usize, j: usize) -> vector::Vec<u8> {
    let mut sub = vector::Vec::empty();
    for item in v.iter().take(j).skip(i) {
        sub.push_back(*item);
    }
    sub
}

fn internal_index_of(v: &vector::Vec<u8>, r: &vector::Vec<u8>) -> usize {
    if r.is_empty() {
        return 0;
    }
    v.as_slice()
        .windows(r.length())
        .position(|window| window == r.as_slice())
        .unwrap_or(v.length())
}

pub fn bslice(s: &[u8]) -> &[u8] {
    s
}

// ============================================================================
// BCS IMPLEMENTATIONS
// ============================================================================

/// Serialize a UTF8 String to BCS format
pub fn serialize_string(value: &String) -> vector::Vec<u8> {
    // UTF8 String is serialized as a vector of bytes
    value.as_bytes().to_bcs_bytes()
}

/// Deserialize a UTF8 String from BCS format
pub fn deserialize_string(bytes: &[u8]) -> bcs::BcsResult<String> {
    <String as bcs::BcsDeserializable>::from_bcs_bytes(bytes)
}

impl BcsSerializable for String {
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        self.bytes.write_bcs(writer)
    }
}

impl BcsDeserializable for String {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        let bytes = reader.read_str()?.as_bytes();
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}
