use ed25519_dalek::{Signature, VerifyingKey};

// Public fixture attester, seed 00..1f. Never a production bridge key.
const KEY: [u8; 32] = [
    3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214, 48, 155,
    165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184,
];

fn read_packet(program: &Vec<u32>) -> ([u64; 8], [u8; 128]) {
    if program.len() != 32 {
        fail(1090, b"signed message length");
    }
    let mut data = [0u8; 128];
    for (i, v) in program.iter().enumerate() {
        data[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    let mut m = [0u64; 8];
    for i in 0..8 {
        m[i] = u64::from_le_bytes(data[8 * i..8 * i + 8].try_into().unwrap());
    }
    (m, data)
}

fn verify_packet(tag: &[u8; 8], data: &[u8; 128]) {
    let mut signed = [0u8; 72];
    signed[..8].copy_from_slice(tag);
    signed[8..].copy_from_slice(&data[..64]);
    let signature = Signature::from_bytes(data[64..].try_into().unwrap());
    let key = VerifyingKey::from_bytes(&KEY).unwrap_or_else(|_| fail(1092, b"attester key"));
    if key.verify_strict(&signed, &signature).is_err() {
        fail(1092, b"bridge signature");
    }
}
