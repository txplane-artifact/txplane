//! Unsupported legacy HMAC API retained for source compatibility.

use crate::collection::vector::Vec;

/// Unsupported HMAC-SHA3-256 API: always aborts with code `0x5458_0001`.
///
/// No formal HMAC-SHA3-256 service is available. Plain SHA-256 is not a MAC
/// and must not be substituted for this operation.
#[deprecated(note = "Unsupported: always aborts; no formal HMAC-SHA3-256 service is available")]
pub fn hmac_sha3_256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let _ = (key, msg);
    crate::runtime::unsupported::abort(b"crypto::hmac_sha3_256")
}
