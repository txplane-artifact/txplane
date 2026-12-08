use crate::bcs::{self, BcsSerializable};
use crate::gr_assert_err;
use crate::u8;
use crate::vector::{self, VectorExt};

pub const EINVALID_ASCII_CHARACTER: u64 = 0x10000;
pub const EINVALID_INDEX: u64 = 0x10001;

#[derive(PartialEq, Eq, Clone, Default)]
pub struct String {
    bytes: vector::Vec<u8>,
}

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub struct Char {
    byte: u8,
}

/// Convert a vector of bytes into a `String`. Panics if contains non-ASCII characters.
pub fn from_bytes(bytes: vector::Vec<u8>) -> String {
    gr_assert_err!(is_valid_bytes(&bytes), EINVALID_ASCII_CHARACTER);
    String { bytes }
}

/// Convert a vector of bytes into a `String`. Returns `Some` if all bytes are valid ASCII.
pub fn try_string(bytes: vector::Vec<u8>) -> Option<String> {
    if is_valid_bytes(&bytes) {
        Some(String { bytes })
    } else {
        None
    }
}

/// Check if all bytes are valid ASCII
fn is_valid_bytes(bytes: &vector::Vec<u8>) -> bool {
    vector::all(bytes, |byte| *byte <= 0x7F)
}

impl String {
    /// Returns `true` if all characters are printable
    pub fn all_characters_printable(&self) -> bool {
        vector::all(&self.bytes, |byte| is_printable_char(*byte))
    }

    /// Push a `Char` to the end of the string
    pub fn push_char(&mut self, char: Char) {
        self.bytes.push_back(char.byte);
    }

    /// Pop a `Char` from the end of the string
    pub fn pop_char(&mut self) -> Char {
        Char {
            byte: self.bytes.pop_back(),
        }
    }

    /// Get the length of the string in bytes
    pub fn length(&self) -> usize {
        self.bytes.length()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Append another string to the end
    pub fn append(&mut self, other: String) {
        self.bytes.append(&mut other.into_bytes());
    }

    /// Insert another string at the specified index
    pub fn insert(&mut self, at: usize, other: String) {
        gr_assert_err!(at <= self.length(), EINVALID_INDEX);

        let other_bytes = other.into_bytes();
        let mut temp_bytes = vector::Vec::new();

        // Take first 'at' bytes
        for i in 0..at {
            temp_bytes.push_back(*self.bytes.borrow(i));
        }

        // Insert other bytes
        for i in 0..other_bytes.length() {
            temp_bytes.push_back(*other_bytes.borrow(i));
        }

        // Append remaining bytes
        for i in at..self.length() {
            temp_bytes.push_back(*self.bytes.borrow(i));
        }

        self.bytes = temp_bytes;
    }

    /// Create a substring from range i to j
    pub fn substring(&self, i: usize, j: usize) -> Self {
        gr_assert_err!(i <= j && j <= self.length(), EINVALID_INDEX);

        let mut bytes = vector::Vec::new();
        for idx in i..j {
            bytes.push_back(*self.bytes.borrow(idx));
        }
        String { bytes }
    }

    /// Get the inner bytes
    pub fn as_bytes(&self) -> &vector::Vec<u8> {
        &self.bytes
    }

    /// Consume the string to get its bytes
    pub fn into_bytes(self) -> vector::Vec<u8> {
        self.bytes
    }

    /// Returns `true` if the string is empty
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
        //    crate::vector::is_empty(&self.bytes)
    }

    /// Convert to uppercase
    pub fn to_uppercase(&self) -> Self {
        let bytes = vector::map_ref(&self.bytes, |byte| char_to_uppercase(*byte));
        String { bytes }
    }

    /// Convert to lowercase
    pub fn to_lowercase(&self) -> Self {
        let bytes = vector::map_ref(&self.bytes, |byte| char_to_lowercase(*byte));
        String { bytes }
    }

    /// Find index of substring
    pub fn index_of(&self, substr: &String) -> usize {
        let n = self.length();
        let m = substr.length();

        if n < m {
            return n;
        }
        if m == 0 {
            return 0;
        }

        'outer: for i in 0..=(n - m) {
            for j in 0..m {
                if self.bytes.borrow(i + j) != substr.bytes.borrow(j) {
                    continue 'outer;
                }
            }
            return i;
        }

        n
    }
}

/// Create a `Char` from byte. Panics if not valid ASCII.
pub fn from_byte(byte: u8) -> Char {
    gr_assert_err!(byte <= 0x7F, EINVALID_ASCII_CHARACTER);
    Char { byte }
}

/// Check if byte is valid ASCII
pub fn is_valid_char(byte: u8) -> bool {
    byte <= 0x7F
}

/// Check if byte is printable ASCII
pub fn is_printable_char(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte)
}

/// Convert to uppercase
pub fn char_to_uppercase(byte: u8) -> u8 {
    if (0x61..=0x7A).contains(&byte) {
        byte - 0x20
    } else {
        byte
    }
}

/// Convert to lowercase
pub fn char_to_lowercase(byte: u8) -> u8 {
    if (0x41..=0x5A).contains(&byte) {
        byte + 0x20
    } else {
        byte
    }
}

impl Char {
    /// Get the underlying byte
    pub fn byte(&self) -> u8 {
        self.byte
    }
}

// Keep API identical to the original Move code
pub fn char(byte: u8) -> Char {
    from_byte(byte)
}

pub fn string(bytes: vector::Vec<u8>) -> String {
    from_bytes(bytes)
}

pub fn range_do(start: usize, end: usize, mut f: impl FnMut(usize)) {
    for i in start..end {
        f(i);
    }
}

/// Serialize an ASCII String to BCS format
pub fn serialize_string(value: &String) -> vector::Vec<u8> {
    // ASCII String is serialized as a vector of bytes
    value.as_bytes().to_bcs_bytes()
}

/// Deserialize an ASCII String from BCS format
pub fn deserialize_string(bytes: &[u8]) -> bcs::BcsResult<String> {
    <String as bcs::BcsDeserializable>::from_bcs_bytes(bytes)
}

/// Serialize an ASCII Char to BCS format
pub fn serialize_char(value: Char) -> vector::Vec<u8> {
    // ASCII Char is serialized as a single byte
    value.byte().to_bcs_bytes()
}

/// Deserialize an ASCII Char from BCS format
pub fn deserialize_char(bytes: &[u8]) -> bcs::BcsResult<Char> {
    <Char as bcs::BcsDeserializable>::from_bcs_bytes(bytes)
}

impl bcs::BcsSerializable for String {
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        self.bytes.write_bcs(writer)
    }
}

impl bcs::BcsDeserializable for String {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        let bytes = reader.read_bytes()?;
        if !bytes.is_ascii() {
            return Err(bcs::BcsError::InvalidInput);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

impl bcs::BcsSerializable for Char {
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        writer.write(&[self.byte])
    }
}

impl bcs::BcsDeserializable for Char {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        // First deserialize as a u8
        let byte = u8::read_bcs(reader)?;
        // Then validate and convert to ASCII Char
        if is_valid_char(byte) {
            Ok(from_byte(byte))
        } else {
            Err(bcs::BcsError::InvalidInput) // Invalid ASCII character
        }
    }
}
