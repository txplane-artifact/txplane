// SPDX-License-Identifier: MPL-2.0

//! Borrowed byte views and bounded initialized storage usable outside the Kernel.
use core::mem::MaybeUninit;

/// An initialized prefix within caller-provided storage. Passing the backing
/// array by reference keeps large scratch allocations in place on RV32.
pub struct BorrowedPrefix<'a, T: Copy, const N: usize> {
    values: &'a mut [MaybeUninit<T>; N],
    len: usize,
}

impl<'a, T: Copy, const N: usize> BorrowedPrefix<'a, T, N> {
    #[inline(always)]
    pub fn new(values: &'a mut [MaybeUninit<T>; N]) -> Self {
        Self { values, len: 0 }
    }

    #[inline(always)]
    pub fn try_push(&mut self, value: T) -> bool {
        if self.len == N {
            return false;
        }
        self.values[self.len].write(value);
        self.len += 1;
        true
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[T] {
        // SAFETY: only try_push grows len, after writing the element. The
        // exclusive storage borrow prevents invalidating the initialized prefix.
        unsafe { core::slice::from_raw_parts(self.values.as_ptr().cast::<T>(), self.len) }
    }
}

/// Splits an immutable byte slice into its aligned word view and any edge bytes.
#[inline]
pub fn word_parts(bytes: &[u8]) -> (&[u8], &[u32], &[u8]) {
    // SAFETY: every u32 bit pattern is valid. align_to selects aligned words
    // entirely inside this initialized slice and preserves its shared lifetime.
    unsafe { bytes.align_to::<u32>() }
}

/// Tests every byte for zero, using aligned word loads for a word-aligned input.
#[inline]
pub fn is_zero(bytes: &[u8]) -> bool {
    if bytes.as_ptr() as usize & 3 == 0 {
        let words = bytes.len() / 4;
        let ptr = bytes.as_ptr().cast::<u32>();
        let mut i = 0;
        while words - i >= 16 {
            // SAFETY: all sixteen aligned words are inside the initialized slice.
            let bits = unsafe {
                ptr.add(i).read()
                    | ptr.add(i + 1).read()
                    | ptr.add(i + 2).read()
                    | ptr.add(i + 3).read()
                    | ptr.add(i + 4).read()
                    | ptr.add(i + 5).read()
                    | ptr.add(i + 6).read()
                    | ptr.add(i + 7).read()
                    | ptr.add(i + 8).read()
                    | ptr.add(i + 9).read()
                    | ptr.add(i + 10).read()
                    | ptr.add(i + 11).read()
                    | ptr.add(i + 12).read()
                    | ptr.add(i + 13).read()
                    | ptr.add(i + 14).read()
                    | ptr.add(i + 15).read()
            };
            if bits != 0 {
                return false;
            }
            i += 16;
        }
        if words - i >= 8 {
            // SAFETY: all eight aligned words are inside the initialized slice.
            let bits = unsafe {
                ptr.add(i).read()
                    | ptr.add(i + 1).read()
                    | ptr.add(i + 2).read()
                    | ptr.add(i + 3).read()
                    | ptr.add(i + 4).read()
                    | ptr.add(i + 5).read()
                    | ptr.add(i + 6).read()
                    | ptr.add(i + 7).read()
            };
            if bits != 0 {
                return false;
            }
            i += 8;
        }
        while i < words {
            // SAFETY: alignment was checked and i is below the word count.
            if unsafe { ptr.add(i).read() } != 0 {
                return false;
            }
            i += 1;
        }
        return bytes[words * 4..].iter().all(|b| *b == 0);
    }
    bytes.iter().all(|b| *b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_prefix_exposes_only_successful_writes() {
        let mut storage = [MaybeUninit::<u32>::uninit(); 2];
        let mut prefix = BorrowedPrefix::new(&mut storage);
        assert!(prefix.as_slice().is_empty());
        assert!(prefix.try_push(12));
        assert_eq!(prefix.as_slice(), &[12]);
        assert!(prefix.try_push(34));
        assert!(!prefix.try_push(56));
        assert_eq!(prefix.as_slice(), &[12, 34]);
        let mut empty = [];
        let mut zero = BorrowedPrefix::<u32, 0>::new(&mut empty);
        assert!(!zero.try_push(1));
        assert!(zero.as_slice().is_empty());
    }
}
