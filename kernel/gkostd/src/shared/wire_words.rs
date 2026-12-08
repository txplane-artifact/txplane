// SPDX-License-Identifier: MPL-2.0

//! Little-endian records made entirely of projected u32 fields.

use core::{mem::size_of, ptr};

/// Checks that the projected words cover every byte of the owned record in
/// order. The comparison uses addresses only. The copy uses a fresh pointer
/// to the whole record after the field borrows have ended.
#[inline(always)]
fn native_layout<T, const BYTES: usize>(base: *const u8, fields: &[&mut u32]) -> bool {
    cfg!(target_endian = "little")
        && size_of::<T>() == BYTES
        && fields
            .iter()
            .enumerate()
            .all(|(i, word)| ptr::eq(ptr::from_ref(&**word).cast::<u8>(), base.wrapping_add(i * 4)))
}

/// Encodes the supplied fields in wire order. Padding is never read. The
/// wire size must be exactly four bytes per field.
#[inline(always)]
pub fn encode<T: Copy, const BYTES: usize, const WORDS: usize>(
    record: &mut T,
    project: for<'a> fn(&'a mut T) -> [&'a mut u32; WORDS],
) -> [u8; BYTES] {
    assert_eq!(WORDS.checked_mul(4), Some(BYTES));
    let base = ptr::from_ref(&*record).cast::<u8>();
    let fields = project(record);
    if native_layout::<T, BYTES>(base, &fields) {
        // SAFETY: the checked sequence of live u32 fields covers the entire
        // exclusively borrowed record with no gaps. All source bytes are initialized.
        // The disjoint destination is fully written before assume_init. Both pointers
        // are byte pointers and require no word alignment.
        let mut bytes = core::mem::MaybeUninit::<[u8; BYTES]>::uninit();
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::from_ref(&*record).cast::<u8>(),
                bytes.as_mut_ptr().cast::<u8>(),
                BYTES,
            );
            bytes.assume_init()
        }
    } else {
        let mut bytes = [0; BYTES];
        for (slot, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *slot = word.to_le_bytes();
        }
        bytes
    }
}

/// Decodes into the supplied fields of an initialized record. Padding and
/// any fields outside the projection are preserved. The input may start at
/// any byte address. The wire size must be four bytes per field.
#[inline(always)]
pub fn decode<T: Copy, const BYTES: usize, const WORDS: usize>(
    bytes: &[u8; BYTES],
    mut record: T,
    project: for<'a> fn(&'a mut T) -> [&'a mut u32; WORDS],
) -> T {
    assert_eq!(WORDS.checked_mul(4), Some(BYTES));
    let base = ptr::from_ref(&record).cast::<u8>();
    let fields = project(&mut record);
    if native_layout::<T, BYTES>(base, &fields) {
        // SAFETY: each covered part is writable as u32 through an exclusive
        // field reference and accepts every bit pattern. All BYTES are covered,
        // with no padding or unprojected fields. The borrows end before this
        // write through the owned record. The independent input is read as u8.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr::from_mut(&mut record).cast::<u8>(), BYTES);
        }
    } else {
        for (word, src) in fields.into_iter().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*src);
        }
    }
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Pair(u32, u32);

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Padded(u32, u8, u32);

    #[test]
    fn packed_record_matches_le_bytes_at_every_offset() {
        let mut value = Pair(0x1122_3344, 0xaabb_ccdd);
        let expected = [0x44, 0x33, 0x22, 0x11, 0xdd, 0xcc, 0xbb, 0xaa];
        let project: fn(&mut Pair) -> [&mut u32; 2] = |p| [&mut p.0, &mut p.1];
        assert_eq!(encode(&mut value, project), expected);
        let mut source = [0; 11];
        for start in 0..4 {
            source[start..start + 8].copy_from_slice(&expected);
            assert_eq!(
                decode(source[start..].first_chunk::<8>().unwrap(), Pair(0, 0), project),
                value
            );
        }
    }

    #[test]
    fn reordered_and_partial_projections_preserve_their_semantics() {
        let values = [2u8, 0, 0, 0, 1, 0, 0, 0];
        let reversed: fn(&mut Pair) -> [&mut u32; 2] = |p| [&mut p.1, &mut p.0];
        assert_eq!(encode(&mut Pair(1, 2), reversed), values);
        assert_eq!(decode(&values, Pair(0, 0), reversed), Pair(1, 2));
        let select: fn(&mut Padded) -> [&mut u32; 2] = |p| [&mut p.2, &mut p.0];
        assert_eq!(encode(&mut Padded(1, 0x5a, 2), select), values);
        assert_eq!(decode(&values, Padded(0, 0x5a, 0), select), Padded(1, 0x5a, 2));
        assert_eq!(decode(&[], Pair(1, 2), |_| []), Pair(1, 2));
    }
}
