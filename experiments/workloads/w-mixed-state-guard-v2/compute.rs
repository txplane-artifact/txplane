// Pure G3/G4 computation. Adapters own authorization, extents and effects.
pub fn compute(mut x: u32, rounds: u32) -> u32 {
    for r in 0..rounds {
        x = x.wrapping_add(0x7f4a7c15).wrapping_add(r).rotate_left(7) ^ 0x85ebca6b;
    }
    x
}

/// Exactly one light scan. Increasing R does not read the bodies again.
#[inline]
pub fn sum_words(words: &[u32]) -> u32 {
    words
        .iter()
        .fold(0u32, |sum, &word| sum.wrapping_add(u32::from_le(word)))
}

#[cfg(not(target_os = "none"))]
pub fn sum_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.len() % 4 != 0 {
        return None;
    }
    Some(bytes.chunks_exact(4).fold(0u32, |sum, word| {
        sum.wrapping_add(u32::from_le_bytes(word.try_into().unwrap()))
    }))
}
