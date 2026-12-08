use crate::collection::ascii::{self, String as AsciiString};
use crate::vector::Vec;
use crate::*;

/// ----------------------
/// URL Data Structure
/// ----------------------
/// Standard Uniform Resource Locator (URL) string.
/// TODO: validate URL format
#[abilities(store, copy, drop)]
pub struct Url {
    url: AsciiString,
}

impl Url {
    /// Get the inner URL string.
    /// Returns a clone to match Move's copy semantics.
    pub fn inner_url(&self) -> AsciiString {
        self.url.clone()
    }

    /// Update the inner URL.
    pub fn update(&mut self, url: AsciiString) {
        self.url = url;
    }
}

/// Create a new `Url` from an `AsciiString`.
/// No validation is performed.
pub fn new(url: AsciiString) -> Url {
    Url { url }
}

/// Create a `Url` with no validation from bytes.
/// Note: this will panic if `bytes` is not valid ASCII.
pub fn new_unsafe_from_bytes(bytes: Vec<u8>) -> Url {
    let url = ascii::from_bytes(bytes);
    Url { url }
}
