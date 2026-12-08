// MixedStateScanV2: light u32 scan, separately parameterized scalar computation.
// Shared pure core, not a security product. The Python oracle is independent.
include!("material.rs");
include!("compute.rs");
pub const MAX_SCAN: usize = 1024 * 1024;
// The fresh experiment ledger registers B's two types in declared order.
// The independent transcript checker verifies both against the deployment.
pub const DATA_TYPE: u32 = 0x8000_0001;
pub const COUNTER_TYPE: u32 = 0x8000_0000;
pub const CONTROL_BYTES: usize = 28;
pub const MAX_CALLS: usize = 64;
#[inline]
pub fn word(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}
#[cfg(not(target_os = "none"))]
pub fn check<'a>(m: Material<'_>, objects: impl Iterator<Item = Object<'a>>) -> bool {
    check_with_scan(m, objects, sum_bytes)
}
/// The adapter resolves alignment once per object, not once per load. The
/// shared decision logic and every input word remain identical across paths.
pub fn check_with_scan<'a>(
    m: Material<'_>,
    objects: impl Iterator<Item = Object<'a>>,
    mut scan: impl FnMut(&[u8]) -> Option<u32>,
) -> bool {
    if m.arguments.len() != CONTROL_BYTES || m.ancestors.len() != 16 || m.grants.len() != 5 * 36 {
        return false;
    }
    let a = m.arguments;
    let s = word(a, 4) as usize;
    let rounds = word(a, 8);
    let index = word(a, 20);
    if word(a, 0) != 3
        || !(64..=MAX_SCAN).contains(&s)
        || s % 16 != 0
        || !(1..=4096).contains(&rounds)
        || index >= MAX_CALLS as u32
    {
        return false;
    }
    let [frame, source, destination, caller, callee, entry, _visibility] = m.identity;
    if frame != 2 * index + 2
        // Prelink canonicalizes artifact domain labels to transaction-local
        // IDs. Check the actual cross-domain relationship, not manifest IDs.
        || source == destination
        || source == u32::MAX
        || destination == u32::MAX
        || caller == callee
        || entry != 0
        || word(m.ancestors, 0) != 0
        || word(m.ancestors, 4) != source
        || word(m.ancestors, 8) != caller
        || word(m.ancestors, 12) != 0
    {
        return false;
    }
    let mut sum = 0u32;
    let mut count = 0;
    for (i, object) in objects.enumerate() {
        if i >= 5 {
            return false;
        }
        let grant = &m.grants[i * 36..(i + 1) * 36];
        let counter = i == 4;
        if word(grant, 0) != 3
            || word(grant, 4) == u32::MAX
            || word(grant, 8) == u32::MAX
            || word(grant, 12) != object.id
            || word(grant, 16) != if counter { 3 } else { 1 }
            || word(grant, 20) != 1
            || word(grant, 24) != if counter { 2 } else { 1 }
            || word(grant, 28) != if counter { 2 } else { 1 }
            || word(grant, 32) != object.type_id
            || object.type_id != if counter { COUNTER_TYPE } else { DATA_TYPE }
            || object.bytes.len() != if counter { 4 } else { s / 4 }
        {
            return false;
        }
        if counter {
            if word(object.bytes, 0) != word(a, 24) {
                return false;
            }
        } else {
            // Constant cheap work per word, no multiply/hash, no early success.
            // Every input word contributes to the runtime expected decision.
            let Some(value) = scan(object.bytes) else {
                return false;
            };
            sum = sum.wrapping_add(value);
        }
        count += 1;
    }
    count == 5 && compute(sum ^ word(a, 12), rounds) == word(a, 16)
}
