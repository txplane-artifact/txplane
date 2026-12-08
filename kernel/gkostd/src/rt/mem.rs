// SPDX-License-Identifier: MPL-2.0

//! RV32IM compiler memory libcalls.
//!
//! These strong definitions prevent a prebuilt `compiler_builtins` compiled
//! with RV32C from entering the final Guest image.

/// # Safety
/// `dest` and `src` must be valid for `count` bytes and must not overlap.
#[cfg_attr(not(test), unsafe(no_mangle))]
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    let mut index = 0;
    // RV32IM requires aligned word accesses. Equal alignment lets both pointers
    // reach a word boundary together; unequal alignment keeps the byte loop.
    if (dest as usize & 3) == (src as usize & 3) {
        while index < count && (dest as usize + index) & 3 != 0 {
            // SAFETY: The prefix is strictly inside both caller-provided regions.
            unsafe {
                *dest.add(index).cast::<core::mem::MaybeUninit<u8>>() =
                    *src.add(index).cast::<core::mem::MaybeUninit<u8>>()
            };
            index += 1;
        }
        // Four aligned words amortize loop control on RV32IM without extending
        // either memory range. Explicit word accesses avoid a recursive libcall.
        while count - index >= 16 {
            // SAFETY: Both addresses are aligned; the entire 16-byte block is valid.
            unsafe {
                let source = src.add(index).cast::<core::mem::MaybeUninit<u32>>();
                let destination = dest.add(index).cast::<core::mem::MaybeUninit<u32>>();
                *destination = *source;
                *destination.add(1) = *source.add(1);
                *destination.add(2) = *source.add(2);
                *destination.add(3) = *source.add(3);
            }
            index += 16;
        }
        while count - index >= 4 {
            // SAFETY: Both pointers are aligned and all four bytes are in range.
            unsafe {
                *dest.add(index).cast::<core::mem::MaybeUninit<u32>>() =
                    *src.add(index).cast::<core::mem::MaybeUninit<u32>>()
            };
            index += 4;
        }
    }
    while index < count {
        // SAFETY: Caller guarantees both regions cover `count` bytes.
        unsafe {
            *dest.add(index).cast::<core::mem::MaybeUninit<u8>>() = *src.add(index).cast::<core::mem::MaybeUninit<u8>>()
        };
        index += 1;
    }
    dest
}

/// # Safety
/// `dest` and `src` must be valid for `count` bytes; overlap is allowed.
#[cfg_attr(not(test), unsafe(no_mangle))]
pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    if (dest as usize) > (src as usize) && (dest as usize) < (src as usize) + count {
        let mut index = count;
        while index > 0 {
            index -= 1;
            // SAFETY: Caller guarantees both regions cover `count` bytes.
            unsafe {
                *dest.add(index).cast::<core::mem::MaybeUninit<u8>>() =
                    *src.add(index).cast::<core::mem::MaybeUninit<u8>>()
            };
        }
        return dest;
    }
    // SAFETY: The selected direction is valid for this overlap relationship.
    unsafe { memcpy(dest, src, count) }
}

/// # Safety
/// `dest` must be valid for `count` bytes.
#[cfg_attr(not(test), unsafe(no_mangle))]
pub unsafe extern "C" fn memset(dest: *mut u8, value: i32, count: usize) -> *mut u8 {
    let byte = value as u8;
    let mut index = 0;
    while index < count && (dest as usize + index) & 3 != 0 {
        // SAFETY: The prefix is strictly inside the caller-provided region.
        unsafe { *dest.add(index) = byte };
        index += 1;
    }
    let word = u32::from(byte) * 0x0101_0101;
    while count - index >= 16 {
        // SAFETY: Aligned destination; all four words remain inside the region.
        unsafe {
            let destination = dest.add(index).cast::<u32>();
            *destination = word;
            *destination.add(1) = word;
            *destination.add(2) = word;
            *destination.add(3) = word;
        }
        index += 16;
    }
    while count - index >= 4 {
        // SAFETY: The destination is aligned and all four bytes are in range.
        unsafe { *dest.add(index).cast::<u32>() = word };
        index += 4;
    }
    while index < count {
        // SAFETY: Caller guarantees the region covers `count` bytes.
        unsafe { *dest.add(index) = byte };
        index += 1;
    }
    dest
}

/// # Safety
/// Both pointers must be valid for `count` bytes.
#[cfg_attr(not(test), unsafe(no_mangle))]
pub unsafe extern "C" fn memcmp(left: *const u8, right: *const u8, count: usize) -> i32 {
    let mut index = 0;
    while index < count {
        // SAFETY: Caller guarantees both regions cover `count` bytes.
        let (a, b) = unsafe { (*left.add(index), *right.add(index)) };
        if a != b {
            return a as i32 - b as i32;
        }
        index += 1;
    }
    0
}

/// # Safety
/// Both pointers must be valid for `count` bytes.
#[cfg_attr(not(test), unsafe(no_mangle))]
pub unsafe extern "C" fn bcmp(left: *const u8, right: *const u8, count: usize) -> i32 {
    // SAFETY: `memcmp` has the same pointer validity contract.
    unsafe { memcmp(left, right, count) }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use self::std::{vec, vec::Vec};
    use super::*;

    #[test]
    fn copy_and_fill_cover_alignment_tails_and_guards() {
        for source_offset in 0..4 {
            for destination_offset in 0..4 {
                for length in 0..130 {
                    let source: Vec<u8> = (0..160).map(|i| (i * 37) as u8).collect();
                    let mut actual = vec![0xa5; 160];
                    let mut expected = actual.clone();
                    expected[destination_offset..destination_offset + length]
                        .copy_from_slice(&source[source_offset..source_offset + length]);
                    // SAFETY: Separate allocations, valid ranges, including empty ranges.
                    let returned = unsafe {
                        memcpy(
                            actual.as_mut_ptr().add(destination_offset),
                            source.as_ptr().add(source_offset),
                            length,
                        )
                    };
                    assert_eq!(returned, actual.as_mut_ptr().wrapping_add(destination_offset));
                    assert_eq!(actual, expected);
                    for value in [0, 0x1234, -1] {
                        actual.fill(0xa5);
                        expected.fill(0xa5);
                        expected[destination_offset..destination_offset + length].fill(value as u8);
                        // SAFETY: Valid destination range; guard bytes are checked too.
                        let returned = unsafe { memset(actual.as_mut_ptr().add(destination_offset), value, length) };
                        assert_eq!(returned, actual.as_mut_ptr().wrapping_add(destination_offset));
                        assert_eq!(actual, expected);
                    }
                }
            }
        }
    }

    #[test]
    fn move_preserves_overlapping_ranges_in_both_directions() {
        for source in 0..8 {
            for destination in 0..8 {
                for length in 0..65 {
                    let mut actual: Vec<u8> = (0..80).collect();
                    let mut expected = actual.clone();
                    expected.copy_within(source..source + length, destination);
                    // SAFETY: Both ranges are valid and memmove permits overlap.
                    unsafe {
                        memmove(
                            actual.as_mut_ptr().add(destination),
                            actual.as_ptr().add(source),
                            length,
                        );
                    }
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}
