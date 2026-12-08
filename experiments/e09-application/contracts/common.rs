// Shared serialization for the E09 fixture objects. All reads and writes use a live grant.
use txplane_runtime::{address, call, fail, object::ObjectHandle};

fn account(id: u64) -> address::Address {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&id.to_le_bytes());
    address::from_bytes(bytes)
}

fn uid(transaction: u64, ordinal: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(b"TxPlane/TXUID/v1");
    bytes[16..24].copy_from_slice(&transaction.to_le_bytes());
    bytes[24..].copy_from_slice(&ordinal.to_le_bytes());
    bytes
}

fn words<const N: usize>(object: ObjectHandle) -> [u64; N] {
    if object.length() as usize != 8 * N {
        fail(950, b"application object layout");
    }
    let mut values = [0; N];
    for (i, value) in values.iter_mut().enumerate() {
        let mut bytes = [0; 8];
        object.read_at((8 * i) as u32, &mut bytes);
        *value = u64::from_le_bytes(bytes);
    }
    values
}

fn write(object: ObjectHandle, words: &[u64]) {
    for (i, word) in words.iter().enumerate() {
        object.write_at((8 * i) as u32, &word.to_le_bytes());
    }
}

fn event(kind: u64, amount: u64, detail: u64) {
    let mut bytes = [0; 24];
    for (dest, word) in bytes.chunks_exact_mut(8).zip([kind, amount, detail]) {
        dest.copy_from_slice(&word.to_le_bytes());
    }
    if call::emit_event(1, &[], &bytes).is_err() {
        fail(951, b"application event");
    }
}
