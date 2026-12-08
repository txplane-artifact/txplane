//! Unsupported legacy hash APIs retained for source compatibility.
//!
//! These functions always abort; they do not compute a digest. The formal
//! compute service currently exposes SHA-256 through
//! [`crate::call::service_compute_sha256`] / [`crate::hash::sha2_256`].
//! SHA-256 is a different algorithm, not a compatible replacement for either
//! Blake2b-256 or Keccak-256.

use crate::collection::vector::Vec;

/// Unsupported Blake2b-256 API: always aborts with code `0x5458_0001`.
#[deprecated(note = "Unsupported: always aborts; no formal Blake2b-256 service is available")]
pub fn blake2b256(data: &Vec<u8>) -> Vec<u8> {
    let _ = data;
    crate::runtime::unsupported::abort(b"crypto::blake2b256")
}

/// Unsupported Keccak-256 API: always aborts with code `0x5458_0001`.
#[deprecated(note = "Unsupported: always aborts; no formal Keccak-256 service is available")]
pub fn keccak256(data: &[u8]) -> Vec<u8> {
    let _ = data;
    crate::runtime::unsupported::abort(b"crypto::keccak256")
}
