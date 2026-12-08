// Ed25519 over an eight-byte application domain and six little-endian u32 fields.
// Wire signatures are sixteen little-endian words. Only public keys enter the Guest.
fn verify_words(domain: &[u8; 8], fields: &[u32], signature: &[u32], key: &[u8; 32]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    if fields.len() != 6 || signature.len() != 16 {
        return false;
    }
    let mut message = [0u8; 32];
    message[..8].copy_from_slice(domain);
    for (bytes, word) in message[8..].chunks_exact_mut(4).zip(fields) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    let mut bytes = [0u8; 64];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(signature) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    VerifyingKey::from_bytes(key).is_ok_and(|vk| {
        vk.verify_strict(&message, &Signature::from_bytes(&bytes))
            .is_ok()
    })
}
