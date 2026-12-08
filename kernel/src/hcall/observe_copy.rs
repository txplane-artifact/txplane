//! The production Kernel-local predicate, independently host-testable without
//! linking the RV32 runtime. `maximum` comes from the shared ABI at its caller.

// Preserve this validation boundary in the final ELF. The caller's per-byte
// capacity guards must remain explicit for the conditional output proof.
#[inline(never)]
pub(crate) fn checked_observe_copy_length(cached_len: u32, required: u32, capacity: u32, maximum: u32) -> Option<u32> {
    if cached_len != required || cached_len > capacity || cached_len > maximum {
        return None;
    }
    Some(cached_len)
}

/// Copy the admitted prefix with constant offsets and an explicit capacity
/// premise at every store. A pointer-induction loop loses its output-region
/// relation in the bounded RV32 abstract interpreter once lengths exceed its
/// small value-set limit. No destination is touched before full validation.
#[inline(always)]
pub(crate) fn copy_observe_prefix(
    cached_len: u32,
    required: u32,
    capacity: u32,
    maximum: u32,
    mut copy_byte: impl FnMut(u32),
) -> Option<u32> {
    if maximum > 32 {
        return None;
    }
    let length = checked_observe_copy_length(cached_len, required, capacity, maximum)?;
    macro_rules! copy_at {
        ($($index:literal),+ $(,)?) => {$(
            if length <= $index {
                return Some(length);
            }
            if capacity <= $index {
                return None;
            }
            copy_byte($index);
        )+};
    }
    copy_at!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31,
    );
    Some(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_bitmap_copy_is_exact_and_invalid_cache_never_partially_writes() {
        for cached in 0..=33 {
            for required in 0..=33 {
                for capacity in 0..=33 {
                    let mut destination = [0x5a; 33];
                    let mut writes = [0u8; 33];
                    let result = copy_observe_prefix(cached, required, capacity, 32, |index| {
                        destination[index as usize] = index as u8;
                        writes[index as usize] += 1;
                    });
                    let valid = cached == required && cached <= capacity && cached <= 32;
                    assert_eq!(result, valid.then_some(cached));
                    for index in 0..33 {
                        let copied = valid && index < cached as usize;
                        assert_eq!(writes[index], u8::from(copied));
                        assert_eq!(destination[index], if copied { index as u8 } else { 0x5a });
                    }
                }
            }
        }
        assert_eq!(
            copy_observe_prefix(u32::MAX, u32::MAX, u32::MAX, 32, |_| panic!(
                "invalid cache must never write"
            )),
            None
        );
    }

    #[test]
    fn legal_lengths_and_damaged_cache_boundaries() {
        for maximum in 0..=8 {
            for required in 0..=maximum {
                for capacity in required..=maximum {
                    assert_eq!(
                        checked_observe_copy_length(required, required, capacity, maximum),
                        Some(required)
                    );
                }
            }
            for cached in 0..=10 {
                for required in 0..=10 {
                    for capacity in 0..=10 {
                        let expected = if cached == required && cached <= capacity && cached <= maximum {
                            Some(cached)
                        } else {
                            None
                        };
                        assert_eq!(
                            checked_observe_copy_length(cached, required, capacity, maximum),
                            expected
                        );
                    }
                }
            }
        }
        assert_eq!(checked_observe_copy_length(u32::MAX, u32::MAX, u32::MAX, 3), None);
        assert_eq!(checked_observe_copy_length(0, 0, 0, 3), Some(0));
    }
}
