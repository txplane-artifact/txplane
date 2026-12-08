//! Stateless SHA-256 and strict Ed25519 verification behind the Compute HCALLs.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub fn host_call_sha256_impl(msg: &[u8]) -> Result<Vec<u8>, String> {
    Ok(Sha256::digest(msg).to_vec())
}

pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Verify ordinary Ed25519 over the exact message bytes, including an empty message.
///
/// Uses the pinned dalek strict verification rule: reject undecodable keys,
/// noncanonical signature scalars and small-order keys/R points. This is neither
/// Ed25519ph nor Ed25519ctx. Width/cryptographic failures return false; the HCALL
/// adapter separately checks the request envelope and memory boundaries.
pub fn host_call_signature_verify_impl(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key_bytes) = <&[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(signature_bytes) = <&[u8; ED25519_SIGNATURE_LEN]>::try_from(signature) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(key_bytes) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(signature_bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(value: &str) -> Vec<u8> {
        if value == "-" {
            return Vec::new();
        }
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    struct Vector {
        key: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    }

    fn vectors() -> Vec<Vector> {
        include_str!("../test-vectors/ed25519-rfc8032.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                assert_eq!(fields.len(), 4);
                Vector {
                    key: decode_hex(fields[1]),
                    message: decode_hex(fields[2]),
                    signature: decode_hex(fields[3]),
                }
            })
            .collect()
    }

    #[test]
    fn hashes_with_sha256() {
        assert_eq!(
            host_call_sha256_impl(b"abc").unwrap(),
            decode_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn accepts_rfc8032_signatures_including_empty_message() {
        let cases = vectors();
        assert_eq!(cases.len(), 3);
        assert!(cases[0].message.is_empty());
        for case in cases {
            assert!(host_call_signature_verify_impl(
                &case.key,
                &case.message,
                &case.signature
            ));
        }
    }

    #[test]
    fn rejects_changed_message_signature_and_public_key() {
        let cases = vectors();
        for (index, case) in cases.iter().enumerate() {
            let mut changed_message = case.message.clone();
            changed_message.push(0);
            assert!(!host_call_signature_verify_impl(
                &case.key,
                &changed_message,
                &case.signature
            ));
            assert!(!host_call_signature_verify_impl(
                &cases[(index + 1) % cases.len()].key,
                &case.message,
                &case.signature
            ));
            for byte in 0..ED25519_SIGNATURE_LEN {
                let mut changed_signature = case.signature.clone();
                changed_signature[byte] ^= 1;
                assert!(!host_call_signature_verify_impl(
                    &case.key,
                    &case.message,
                    &changed_signature
                ));
            }
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        let case = &vectors()[1];
        for length in [0, 1, 31, 33, 64] {
            assert!(!host_call_signature_verify_impl(
                &vec![0; length],
                &case.message,
                &case.signature
            ));
        }
        for length in [0, 1, 32, 63, 65, 128] {
            assert!(!host_call_signature_verify_impl(
                &case.key,
                &case.message,
                &vec![0; length]
            ));
        }
        let invalid_key = [2u8; ED25519_PUBLIC_KEY_LEN];
        assert!(VerifyingKey::from_bytes(&invalid_key).is_err());
        assert!(!host_call_signature_verify_impl(
            &invalid_key,
            &case.message,
            &case.signature
        ));
    }

    #[test]
    fn rejects_noncanonical_scalar_and_small_order_points() {
        let case = &vectors()[1];
        let mut bad_scalar = case.signature.clone();
        bad_scalar[32..].fill(0xff);
        assert!(!host_call_signature_verify_impl(
            &case.key,
            &case.message,
            &bad_scalar
        ));

        // Identity public key, identity R, S=0 satisfies the weak-key equation
        // for arbitrary messages. Strict verification must reject it.
        let mut identity = [0u8; ED25519_PUBLIC_KEY_LEN];
        identity[0] = 1;
        let mut weak_signature = [0u8; ED25519_SIGNATURE_LEN];
        weak_signature[..32].copy_from_slice(&identity);
        assert!(!host_call_signature_verify_impl(
            &identity,
            &case.message,
            &weak_signature
        ));
        let mut small_r = case.signature.clone();
        small_r[..32].copy_from_slice(&identity);
        assert!(!host_call_signature_verify_impl(
            &case.key,
            &case.message,
            &small_r
        ));
    }

    #[test]
    fn a_digest_is_not_a_signature() {
        let case = &vectors()[1];
        let mut digest_pair = host_call_sha256_impl(&case.message).unwrap();
        digest_pair.extend(host_call_sha256_impl(&case.message).unwrap());
        assert!(!host_call_signature_verify_impl(
            &case.key,
            &case.message,
            &digest_pair
        ));
    }

    #[test]
    fn rejects_key_message_digest_forgery() {
        let case = &vectors()[1];
        // A fixed digest pair derived from this public key and message, without
        // a signing key. Correct widths must not make it a valid signature.
        let forgery = decode_hex(concat!(
            "f672b19b7e69ba224a700757f5db7138c112f7bdf6accdd0ef663a53585566f45",
            "a1cb9c79ca78c2d375d7115784069be5eb7d419dc2745e4cbfe1f4d079894b7"
        ));
        assert!(!host_call_signature_verify_impl(
            &case.key,
            &case.message,
            &forgery
        ));
    }
}
