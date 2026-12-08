use super::return_value;

/// Ordinary entry return encoding for the selected Stable V1 profile.
pub trait EntryReturn {
    fn return_from_entry(self) -> !;
}

impl EntryReturn for () {
    #[inline(always)]
    fn return_from_entry(self) -> ! {
        return_value(&[])
    }
}

impl EntryReturn for u32 {
    #[inline(always)]
    fn return_from_entry(self) -> ! {
        return_value(&self.to_le_bytes())
    }
}

/// A fixed bytes256 value is emitted verbatim, without a BCS length prefix.
impl<const N: usize> EntryReturn for [u8; N] {
    #[inline(always)]
    fn return_from_entry(self) -> ! {
        const {
            assert!(
                N > 0 && N <= txplane_abi::suite::stable_v1::resource_budget::RETURN_BYTES as usize
            );
        }
        return_value(&self)
    }
}
impl<const N: usize> EntryReturn for &[u8; N] {
    #[inline(always)]
    fn return_from_entry(self) -> ! {
        const {
            assert!(
                N > 0 && N <= txplane_abi::suite::stable_v1::resource_budget::RETURN_BYTES as usize
            );
        }
        return_value(self)
    }
}

/// Ordinary dynamic byte return. Borrowing avoids constructing a maximum-size
/// array on the guest stack; encoding allocates only actual bytes.
/// The default declared body bound is 16 KiB; a contract manifest may narrow
/// it. The complete value area includes the eight-byte descriptor, so a single
/// Bytes value can carry at most 16,376 body bytes. Kernel validation enforces
/// both the selected entry's declared bound and the complete value budget.
impl EntryReturn for &[u8] {
    fn return_from_entry(self) -> ! {
        crate::entry_adapter::native_return_bounded_bytes(
            self,
            txplane_abi::suite::stable_v1::resource_budget::RETURN_BYTES,
        )
    }
}

/// Multiple bytes256 positions, bounded by the shared return-byte budget.
impl<const N: usize> EntryReturn for [[u8; 256]; N] {
    #[inline(always)]
    fn return_from_entry(self) -> ! {
        const {
            assert!(
                N > 0
                    && N * 256
                        <= txplane_abi::suite::stable_v1::resource_ledger::MAX_RETURN_BYTES
                            as usize
            );
        }
        return_value(self.as_flattened())
    }
}

// Scalar tuples use the selected profile's type-position budget. The wire is
// exactly their concatenated little-endian words, without a BCS length prefix.
macro_rules! scalar_tuple_return {
    ($($field:tt),+) => {
        impl EntryReturn for ($(scalar_tuple_return!(@ty $field),)+) {
            #[inline(always)]
            fn return_from_entry(self) -> ! {
                let words = [$(self.$field,)+];
                const { assert!(scalar_tuple_return!(@count $($field),+) <= super::ENTRY_SCALAR_LIMIT); }
                let mut bytes = [0u8; 4 * scalar_tuple_return!(@count $($field),+)];
                for (index, word) in words.iter().enumerate() {
                    bytes[index*4..index*4+4].copy_from_slice(&word.to_le_bytes());
                }
                return_value(&bytes)
            }
        }
    };
    (@ty $field:tt) => { u32 };
    (@count $($field:tt),+) => { <[()]>::len(&[$(scalar_tuple_return!(@unit $field)),+]) };
    (@unit $field:tt) => { () };
}
// Generate every tuple arity up to the selected 128-position profile. A
// future smaller profile still rejects out-of-budget tuples at compile time
// when their return method is instantiated.
macro_rules! scalar_tuple_returns {
    ([$($prefix:tt),*];) => {};
    ([$($prefix:tt),*]; $next:tt $(, $rest:tt)*) => {
        scalar_tuple_return!($($prefix,)* $next);
        scalar_tuple_returns!([$($prefix,)* $next]; $($rest),*);
    };
}
scalar_tuple_returns!([0]; 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127);
