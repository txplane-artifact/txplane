// SPDX-License-Identifier: MPL-2.0

//! Bounded byte and word access to the interpreter-owned guest address space.
//!
//! The VM translates every emitted load/store and fail-stops an unmapped or
//! permission-invalid access. These helpers never create a Rust reference to
//! externally mutable memory and never construct an arbitrary Rust `T` from
//! guest bytes.

/// Immutable VM-pinned guest bytes.
///
/// TxPlane installs these mappings before Kernel entry and keeps them R/NX
/// and immutable for the complete transaction. The wrapper validates address
/// arithmetic once and is the only API that exposes a slice view of such a
/// mapping.
#[derive(Clone, Copy)]
pub struct ReadOnlyMappedRegion {
    address: u32,
    length: u32,
}

/// Host-writable guest window used only for one synchronous machine call.
#[derive(Clone, Copy)]
pub struct WritableMappedRegion {
    address: u32,
    length: u32,
}

// These four reservations are part of the frozen TxPlane Kernel link map.
// Kernel-side const assertions keep the duplicated ABI values synchronized.
const ABI_BASE: u32 = crate::configuration::KERNEL_BASE + crate::reservations::ABI_FROM_KERNEL;
pub const TX_INPUT_ADDRESS: u32 = ABI_BASE + crate::reservations::EXECUTION_INPUT;
pub const TX_INPUT_CAPACITY: u32 = crate::configuration::EXECUTION_INPUT_BYTES;
pub const ACTIVE_PROFILE_ADDRESS: u32 = ABI_BASE + crate::reservations::ACTIVE_PROFILE;
pub const ACTIVE_PROFILE_CAPACITY: u32 = crate::configuration::PROFILE_BYTES;
pub const MODULE_IMAGE_SEAL_ADDRESS: u32 = 0xfd02_7000;
pub const MODULE_IMAGE_SEAL_CAPACITY: u32 = 0x0000_1000;
pub const MODULE_DIRECTORY_ADDRESS: u32 = 0xfd01_1000;
pub const MODULE_DIRECTORY_CAPACITY: u32 = 16 + 48 * 8;

impl WritableMappedRegion {
    /// Opens the sole Host-writable transaction-import reservation.
    pub fn tx_input(length: u32) -> Option<Self> {
        if length == 0 || length > TX_INPUT_CAPACITY {
            return None;
        }
        Some(Self {
            address: TX_INPUT_ADDRESS,
            length,
        })
    }

    pub(crate) const fn address(self) -> u32 {
        self.address
    }

    pub(crate) const fn length(self) -> u32 {
        self.length
    }
}

impl ReadOnlyMappedRegion {
    const fn fixed(address: u32, capacity: u32, length: u32) -> Option<Self> {
        if length == 0 || length > capacity {
            return None;
        }
        Some(Self { address, length })
    }

    /// Opens the immutable transaction input after STATE_IMPORT succeeds.
    pub const fn tx_input(length: u32) -> Option<Self> {
        Self::fixed(TX_INPUT_ADDRESS, TX_INPUT_CAPACITY, length)
    }

    /// Opens the Profile blob sealed by VM admission.
    pub const fn active_profile(length: u32) -> Option<Self> {
        Self::fixed(ACTIVE_PROFILE_ADDRESS, ACTIVE_PROFILE_CAPACITY, length)
    }

    /// Opens the immutable per-image digest seal.
    pub const fn module_image_seal(length: u32) -> Option<Self> {
        Self::fixed(MODULE_IMAGE_SEAL_ADDRESS, MODULE_IMAGE_SEAL_CAPACITY, length)
    }

    /// Opens the immutable loaded-module directory.
    pub const fn module_directory(length: u32) -> Option<Self> {
        Self::fixed(MODULE_DIRECTORY_ADDRESS, MODULE_DIRECTORY_CAPACITY, length)
    }

    /// Borrows the mapping for the transaction lifetime.
    pub fn as_slice(self) -> &'static [u8] {
        // SAFETY: TxPlane pins the admitted region R/NX and immutable before
        // entering the guest. The checked range remains mapped for the entire
        // Kernel execution and therefore outlives every returned borrow.
        unsafe { core::slice::from_raw_parts(self.address as *const u8, self.length as usize) }
    }
}

/// Reads one externally visible byte.
#[inline(always)]
pub fn read_u8(address: u32) -> u8 {
    // SAFETY: The interpreter owns translation/fault handling for this guest
    // address; `u8` has no invalid bit patterns and no reference escapes.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}

/// Writes one externally visible byte.
#[inline(always)]
pub fn write_u8(address: u32, value: u8) {
    // SAFETY: The interpreter owns translation/permission handling and the
    // volatile store does not create a Rust reference.
    unsafe { core::ptr::write_volatile(address as *mut u8, value) }
}

/// Reads one externally visible little-endian wire word.
///
/// Wire structures may place a 32-bit field at an unaligned byte offset. The
/// aligned fast path preserves the cost of an ordinary volatile word access;
/// packed fields use byte accesses so the boundary never performs an
/// unaligned raw `u32` load. The end-address check rejects wraparound before
/// touching memory.
#[inline(always)]
pub fn read_u32(address: u32) -> u32 {
    assert!(address.checked_add(3).is_some(), "guest u32 read wraps");
    if address & 3 == 0 {
        // SAFETY: Alignment was checked above. The interpreter owns
        // translation/fault handling and every `u32` bit pattern is valid.
        return u32::from_le(unsafe { core::ptr::read_volatile(address as *const u32) });
    }
    u32::from_le_bytes([
        read_u8(address),
        read_u8(address.wrapping_add(1)),
        read_u8(address.wrapping_add(2)),
        read_u8(address.wrapping_add(3)),
    ])
}

/// Writes one externally visible little-endian wire word.
///
/// Aligned fields use one volatile word store. The byte-wise fallback supports
/// packed wire fields without creating an unaligned raw `u32` access.
#[inline(always)]
pub fn write_u32(address: u32, value: u32) {
    assert!(address.checked_add(3).is_some(), "guest u32 write wraps");
    if address & 3 == 0 {
        // SAFETY: Alignment was checked above. The interpreter owns
        // translation/permission handling and no reference is created.
        unsafe { core::ptr::write_volatile(address as *mut u32, value.to_le()) };
        return;
    }
    for (offset, byte) in value.to_le_bytes().into_iter().enumerate() {
        write_u8(address.wrapping_add(offset as u32), byte);
    }
}

/// Writes an explicitly encoded sequence of little-endian ABI words.
///
/// This deliberately accepts words rather than an arbitrary `T`: padding,
/// references, enums with invalid discriminants, and host-native layout can
/// never cross the guest-memory boundary through this API.
pub fn write_words(address: u32, words: &[u32]) -> Result<(), ()> {
    if address & 3 != 0 {
        return Err(());
    }
    let byte_len = u32::try_from(words.len())
        .ok()
        .and_then(|length| length.checked_mul(4))
        .ok_or(())?;
    address.checked_add(byte_len).ok_or(())?;
    for (index, word) in words.iter().copied().enumerate() {
        write_u32(address.wrapping_add(index as u32 * 4), word);
    }
    Ok(())
}

/// Copies bytes from guest memory into a Kernel-owned slice.
pub fn copy_in(source: u32, destination: &mut [u8]) -> Result<(), ()> {
    let len = u32::try_from(destination.len()).map_err(|_| ())?;
    source.checked_add(len).ok_or(())?;
    let mut offset = 0usize;
    while offset < destination.len() && source.wrapping_add(offset as u32) & 3 != 0 {
        destination[offset] = read_u8(source.wrapping_add(offset as u32));
        offset += 1;
    }
    while offset + 4 <= destination.len() {
        destination[offset..offset + 4].copy_from_slice(&read_u32(source.wrapping_add(offset as u32)).to_le_bytes());
        offset += 4;
    }
    while offset < destination.len() {
        destination[offset] = read_u8(source.wrapping_add(offset as u32));
        offset += 1;
    }
    Ok(())
}

/// Copies initialized Kernel-owned bytes to guest memory.
pub fn copy_out(destination: u32, source: &[u8]) -> Result<(), ()> {
    let len = u32::try_from(source.len()).map_err(|_| ())?;
    destination.checked_add(len).ok_or(())?;
    let mut offset = 0usize;
    while offset < source.len() && destination.wrapping_add(offset as u32) & 3 != 0 {
        write_u8(destination.wrapping_add(offset as u32), source[offset]);
        offset += 1;
    }
    while offset + 4 <= source.len() {
        write_u32(
            destination.wrapping_add(offset as u32),
            u32::from_le_bytes([
                source[offset],
                source[offset + 1],
                source[offset + 2],
                source[offset + 3],
            ]),
        );
        offset += 4;
    }
    while offset < source.len() {
        write_u8(destination.wrapping_add(offset as u32), source[offset]);
        offset += 1;
    }
    Ok(())
}

/// Copies a non-overlapping byte range between two validated guest ranges.
pub fn copy_between(destination: u32, source: u32, len: u32) -> Result<(), ()> {
    let destination_end = destination.checked_add(len).ok_or(())?;
    let source_end = source.checked_add(len).ok_or(())?;
    if len != 0 && destination < source_end && source < destination_end {
        return Err(());
    }
    let mut offset = 0u32;
    while offset < len && ((destination.wrapping_add(offset) | source.wrapping_add(offset)) & 3 != 0) {
        write_u8(destination.wrapping_add(offset), read_u8(source.wrapping_add(offset)));
        offset += 1;
    }
    while offset.saturating_add(4) <= len {
        write_u32(destination.wrapping_add(offset), read_u32(source.wrapping_add(offset)));
        offset += 4;
    }
    while offset < len {
        write_u8(destination.wrapping_add(offset), read_u8(source.wrapping_add(offset)));
        offset += 1;
    }
    Ok(())
}

/// Clears one validated guest byte range.
pub fn zero(destination: u32, len: u32) -> Result<(), ()> {
    destination.checked_add(len).ok_or(())?;
    let mut offset = 0u32;
    while offset < len && destination.wrapping_add(offset) & 3 != 0 {
        write_u8(destination.wrapping_add(offset), 0);
        offset += 1;
    }
    while len - offset >= 32 {
        for word in 0..8 {
            write_u32(destination.wrapping_add(offset + word * 4), 0);
        }
        offset += 32;
    }
    while offset.saturating_add(4) <= len {
        write_u32(destination.wrapping_add(offset), 0);
        offset += 4;
    }
    while offset < len {
        write_u8(destination.wrapping_add(offset), 0);
        offset += 1;
    }
    Ok(())
}

/// Borrow a checked, immutable range while the owner is stopped. This trusted
/// Kernel boundary is synchronous: references cannot escape the callback.
/// The VM supplies translation/fault enforcement; the producer owns lifetime
/// and read-only policy. Call only for a pinned admitted invocation range.
pub fn with_synchronous_read_only_bytes<R>(address: u32, length: u32, consume: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if length == 0 {
        return (address == 0).then(|| consume(&[]));
    }
    if address == 0 || address.checked_add(length).is_none() {
        return None;
    }
    // SAFETY: Kernel producers pin the range before the synchronous hook chain;
    // USER is stopped, providers are read-only, no retained borrow is returned.
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
    Some(consume(bytes))
}

/// Lifetime owner for several discontiguous read-only facts in one trusted,
/// synchronous invocation. It cannot be constructed or retained by a caller.
pub struct SynchronousReadOnlyInvocation(());
impl SynchronousReadOnlyInvocation {
    pub fn bytes(&self, address: u32, length: u32) -> Option<&[u8]> {
        if length == 0 {
            return (address == 0).then_some(&[]);
        }
        if address == 0 || address.checked_add(length).is_none() {
            return None;
        }
        // SAFETY: same stopped-owner contract as with_synchronous_read_only_bytes.
        // The borrow is tied to the invocation owner, never 'static.
        Some(unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) })
    }
}
/// Reinterpret an already borrowed, word-aligned byte range without copying.
/// Alignment/extent is checked once; all u32 bit patterns are valid and the
/// returned borrow cannot outlive or mutate the original bytes.
#[inline]
pub fn aligned_words(bytes: &[u8]) -> Option<&[u32]> {
    if bytes.is_empty() {
        return Some(&[]);
    }
    if bytes.as_ptr().align_offset(core::mem::align_of::<u32>()) != 0 || bytes.len() % 4 != 0 {
        return None;
    }
    // SAFETY: the input borrow proves validity/lifetime, and alignment and
    // complete words were checked above. No references are retained.
    Some(unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast::<u32>(), bytes.len() / 4) })
}

/// Copy a byte schema efficiently even when its vector payload and destination
/// have different word alignment. Ordinary guest memcpy only word-copies when
/// BOTH alignments match; canonical byte layouts do not promise that property.
/// Uses only complete aligned words inside the source borrow, with bounded
/// byte prefix/tail. No overread, padding, allocation, or per-word range lookup.
#[cfg_attr(feature = "e07-host", crate::link_section_fn(".text.g3_reference_adapters"))]
pub fn copy_byte_slice(destination: &mut [u8], source: &[u8]) {
    assert_eq!(destination.len(), source.len());
    let count = source.len();
    let src = source.as_ptr();
    let dst = destination.as_mut_ptr();
    if (src as usize & 3) == (dst as usize & 3) {
        destination.copy_from_slice(source);
        return;
    }
    let mut index = 0;
    // Reach an aligned destination, then copy one complete word as bytes so
    // rounding the following source pointer down never escapes the slice.
    let prefix = (((4 - (dst as usize & 3)) & 3) + 4).min(count);
    while index < prefix {
        destination[index] = source[index];
        index += 1;
    }
    if count - index >= 8 {
        let offset = (src as usize + index) & 3;
        let right = offset * 8;
        let left = 32 - right;
        // SAFETY: index >= 4, so rounding down remains within source. The
        // loop admits only full aligned source words and destination words;
        // Rust's disjoint slice borrows exclude overlap and concurrent writes.
        unsafe {
            let mut input = src.add(index - offset).cast::<u32>();
            let mut previous = u32::from_le(*input);
            while count - index >= 8 {
                input = input.add(1);
                let next = u32::from_le(*input);
                *dst.add(index).cast::<u32>() = ((previous >> right) | (next << left)).to_le();
                previous = next;
                index += 4;
            }
        }
    }
    while index < count {
        destination[index] = source[index];
        index += 1;
    }
}

#[cfg(test)]
mod borrowed_bytes_tests {
    use super::*;

    #[test]
    fn aligned_word_view_is_a_borrow_not_a_copy() {
        let words = [1u32, 0x12345678];
        // SAFETY: the initialized word array consists of exactly eight bytes.
        let bytes = unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), 8) };
        assert_eq!(aligned_words(bytes).unwrap().as_ptr(), words.as_ptr());
        assert!(aligned_words(&bytes[1..5]).is_none());
        assert!(aligned_words(&bytes[..7]).is_none());
        assert_eq!(aligned_words(&[]), Some(&[][..]));
    }

    #[test]
    fn copy_preserves_every_alignment_tail_and_unwritten_byte() {
        let source = core::array::from_fn::<_, 192, _>(|i| (i * 37) as u8);
        for source_offset in 0..4 {
            for destination_offset in 0..4 {
                for length in 0..160 {
                    let mut got = [0xa5; 192];
                    let mut expected = got;
                    expected[destination_offset..destination_offset + length]
                        .copy_from_slice(&source[source_offset..source_offset + length]);
                    copy_byte_slice(
                        &mut got[destination_offset..destination_offset + length],
                        &source[source_offset..source_offset + length],
                    );
                    assert_eq!(got, expected);
                }
            }
        }
    }
}

pub fn with_synchronous_read_only_invocation<R>(consume: impl FnOnce(&SynchronousReadOnlyInvocation) -> R) -> R {
    consume(&SynchronousReadOnlyInvocation(()))
}
