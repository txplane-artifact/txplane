// SyntheticFunctionV1: shared Rust semantics, independently modelled in Python.
// No object access, placement choice, Host I/O or ledger updates in this file.
mod computation {
    include!("../w-mixed-state-guard-v2/compute.rs");
}
pub fn sum_words(words: &[u32]) -> u32 {
    computation::sum_words(words)
}
include!("request.rs");
pub const DATA_TYPE: u32 = 0x8000_0000;
pub const RESULT_TYPE: u32 = 0x8000_0001;

pub fn evaluate_with_scan(
    request: Request,
    identity: Identity,
    objects: &[Object<'_>; 5],
    mut scan: impl FnMut(&[u8]) -> Option<u32>,
) -> Result<[u8; RESULT_BYTES], u32> {
    // Four different data objects and a distinct result; no sampled prefixes,
    // duplicate aliases, extra body or stale previous-result substitution.
    if identity.frame == u32::MAX || identity.contract == u32::MAX {
        return Err(INVALID);
    }
    let mut total = 0u32;
    for (i, object) in objects.iter().enumerate() {
        if objects[..i].iter().any(|other| other.id == object.id)
            || object.kind != if i == 4 { RESULT_TYPE } else { DATA_TYPE }
            || object.bytes.len()
                != if i == 4 {
                    RESULT_BYTES
                } else {
                    request.s as usize / 4
                }
        {
            return Err(INVALID);
        }
        if i != 4 {
            total = total.wrapping_add(scan(object.bytes).ok_or(INVALID)?);
        }
    }
    let previous = objects[4].bytes;
    if word(previous, 0) != request.previous || word(previous, 4) != request.index {
        return Err(INVALID);
    }
    let value = computation::compute(
        total ^ request.nonce ^ request.previous ^ identity.frame,
        request.rounds,
    );
    let mut output = [0; RESULT_BYTES];
    for (chunk, value) in output.chunks_exact_mut(4).zip([
        value,
        request.index + 1,
        identity.frame,
        identity.contract,
    ]) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    Ok(output)
}
#[cfg(not(target_os = "none"))]
pub fn evaluate(
    request: Request,
    identity: Identity,
    objects: &[Object<'_>; 5],
) -> Result<[u8; RESULT_BYTES], u32> {
    evaluate_with_scan(request, identity, objects, computation::sum_bytes)
}
