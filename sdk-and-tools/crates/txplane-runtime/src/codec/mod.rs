//! Deterministic BCS encode / decode (+ hex helpers).

pub mod bcs;
pub mod hex;

pub use bcs::{
    encode_into, encode_into_slice, encoded_len, from_bytes, to_bytes, BcsDeserializable, BcsError,
    BcsReader, BcsResult, BcsSerializable, BcsWriter,
};
