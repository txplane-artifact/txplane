// Checked integer accounting shared by the four application-ledger fixtures.
include!("common.rs");

fn add(a: u64, b: u64) -> u64 {
    a.checked_add(b)
        .unwrap_or_else(|| fail(1000, b"accounting overflow"))
}

fn mul(a: u64, b: u64) -> u64 {
    a.checked_mul(b)
        .unwrap_or_else(|| fail(1000, b"accounting overflow"))
}

// A write of identical bytes still dirties an object. Keep reads and unchanged
// participant balances version-stable, including permissionless harvest calls.
fn store<const N: usize>(object: ObjectHandle, values: &[u64; N]) {
    if words::<N>(object) != *values {
        write(object, values);
    }
}

// Four operation bits, fourteen amount/name bits, fourteen bound/argument bits.
fn request(value: u32) -> (u32, u64, u64) {
    (
        value >> 28,
        u64::from((value >> 14) & 0x3fff),
        u64::from(value & 0x3fff),
    )
}
