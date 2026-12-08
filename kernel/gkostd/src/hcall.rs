// SPDX-License-Identifier: MPL-2.0

//! Raw RV32 HCALL instruction boundary.
//!
//! Product code should expose operation-specific wrappers with live typed
//! buffers. These raw functions remain unsafe so an arbitrary register tuple
//! cannot be presented as a sound safe API.

use crate::{
    cell::{PinnedBuffer, PinnedStorage},
    mm::guest::WritableMappedRegion,
};

/// Frozen machine-call operation admitted by the gkOSTD register boundary.
///
/// The private representation prevents a safe caller from issuing an arbitrary
/// `a7` value. ABI adapters must explicitly convert one of the operations the
/// current runtime implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operation(u32);

impl Operation {
    #[cfg(feature = "coin-host")]
    pub const COIN_NATIVE: Self = Self(0x8500_0001);
    #[cfg(feature = "e07-host")]
    pub const E07_NO_REENTRY: Self = Self(0x8500_0701);
    #[cfg(feature = "e07-host")]
    pub const E07_GRANT_SHAPE: Self = Self(0x8500_0702);
    #[cfg(feature = "e07-host")]
    pub const E07_SYNTHETIC: Self = Self(0x8500_0703);
    #[cfg(feature = "e07-host")]
    pub const E07_MIXED: Self = Self(0x8500_0704);
    #[cfg(feature = "e07-host")]
    pub const E07_FUNCTION: Self = Self(0x8500_0705);
    pub const CONTEXT: Self = Self(0x8000_0001);
    pub const MEMORY_BATCH: Self = Self(0x8100_0001);
    pub const MEMORY_CREATE_VIEW: Self = Self(0x8100_0002);
    pub const MEMORY_DESTROY_VIEW: Self = Self(0x8100_0003);
    pub const MEMORY_ALLOC_ZERO: Self = Self(0x8100_0101);
    pub const MEMORY_CLONE_SPAN: Self = Self(0x8100_0102);
    pub const MEMORY_BIND_GLOBAL: Self = Self(0x8100_0103);
    pub const MEMORY_SET_VIEW_PERM: Self = Self(0x8100_0104);
    pub const MEMORY_CLEAR_VIEW_PERM: Self = Self(0x8100_0105);
    pub const MEMORY_UNBIND_GLOBAL: Self = Self(0x8100_0106);
    pub const MEMORY_ZERO_SPAN: Self = Self(0x8100_0107);
    pub const MEMORY_DROP_SPAN: Self = Self(0x8100_0108);
    pub const MEMORY_MAP_IMAGE: Self = Self(0x8100_0109);
    pub const STATE_IMPORT_TX: Self = Self(0x8200_0001);
    pub const EFFECT_STAGE: Self = Self(0x8400_0001);
    pub const EFFECT_ABORT: Self = Self(0x8400_0002);
    pub const EFFECT_OBSERVE_OR_FAIL_STOP: Self = Self(0x8400_0003);

    /// Converts a wire opcode only when it belongs to the implemented set.
    pub const fn from_abi(value: u32) -> Option<Self> {
        match value {
            #[cfg(feature = "coin-host")]
            0x8500_0001 => Some(Self::COIN_NATIVE),
            0x8000_0001 => Some(Self::CONTEXT),
            0x8100_0001 => Some(Self::MEMORY_BATCH),
            0x8100_0002 => Some(Self::MEMORY_CREATE_VIEW),
            0x8100_0003 => Some(Self::MEMORY_DESTROY_VIEW),
            0x8100_0101 => Some(Self::MEMORY_ALLOC_ZERO),
            0x8100_0102 => Some(Self::MEMORY_CLONE_SPAN),
            0x8100_0103 => Some(Self::MEMORY_BIND_GLOBAL),
            0x8100_0104 => Some(Self::MEMORY_SET_VIEW_PERM),
            0x8100_0105 => Some(Self::MEMORY_CLEAR_VIEW_PERM),
            0x8100_0106 => Some(Self::MEMORY_UNBIND_GLOBAL),
            0x8100_0107 => Some(Self::MEMORY_ZERO_SPAN),
            0x8100_0108 => Some(Self::MEMORY_DROP_SPAN),
            0x8100_0109 => Some(Self::MEMORY_MAP_IMAGE),
            0x8200_0001 => Some(Self::STATE_IMPORT_TX),
            0x8400_0001 => Some(Self::EFFECT_STAGE),
            0x8400_0002 => Some(Self::EFFECT_ABORT),
            0x8400_0003 => Some(Self::EFFECT_OBSERVE_OR_FAIL_STOP),
            _ => None,
        }
    }

    const fn code(self) -> u32 {
        self.0
    }
}

/// Issues a unified HCALL whose request is an initialized byte buffer.
///
/// The shared HCALL gate treats `a0/a1` as input and `a2/a3` as an empty
/// response. The exclusive pinned borrow spans the entire synchronous call.
pub fn invoke_input<const N: usize>(op: Operation, request: &PinnedBuffer<[u8; N]>, request_len: u32) -> (u32, u32) {
    assert!((request_len as usize) <= N);
    request.with_address(|request_address| {
        // SAFETY: The pinned initialized byte range is live and exclusively
        // borrowed for the synchronous call; the response range is empty.
        unsafe { invoke_raw(op.code(), request_address as u32, request_len, 0, 0) }
    })
}

/// Issues a unified HCALL with initialized input bytes and byte-addressable
/// output. Any host bit pattern is valid in the response buffer.
pub fn invoke_buffers<const N: usize, const M: usize>(
    op: Operation,
    request: &PinnedBuffer<[u8; N]>,
    request_len: u32,
    response: &PinnedBuffer<[u8; M]>,
    response_capacity: u32,
) -> (u32, u32) {
    assert!((request_len as usize) <= N);
    assert!((response_capacity as usize) <= M);
    request.with_address(|request_address| {
        response.with_address(|response_address| {
            // SAFETY: Both byte buffers remain pinned and exclusively borrowed
            // for the synchronous call. Every possible output byte is valid.
            unsafe {
                invoke_inout_raw(
                    op.code(),
                    request_address as u32,
                    request_len,
                    response_address as u32,
                    response_capacity,
                )
            }
        })
    })
}

/// Issues an HCALL over exact-size address-only storage.
///
/// This variant is for frozen linker buffers and other storage that never
/// exposes a Rust reference. The request is initialized bytes and every output
/// byte is valid, so synchronous Host writes cannot violate a Rust alias.
pub fn invoke_storage_buffers<T: Copy, U: Copy>(
    op: Operation,
    request: &PinnedStorage<T>,
    request_len: u32,
    response: &PinnedStorage<U>,
    response_capacity: u32,
) -> (u32, u32) {
    assert!((request_len as usize) <= size_of::<T>());
    assert!((response_capacity as usize) <= size_of::<U>());
    // The frozen range ABI requires an empty range to use both zero address
    // and zero length. Do not expose the backing reservation for a zero-sized
    // request/response merely because the Rust storage itself is non-empty.
    let request_address = canonical_range_address(request.address(), request_len);
    let response_address = canonical_range_address(response.address(), response_capacity);
    // SAFETY: PinnedStorage never exposes references; both byte arrays remain
    // live and address-stable for the synchronous operation.
    unsafe {
        invoke_inout_raw(
            op.code(),
            request_address,
            request_len,
            response_address,
            response_capacity,
        )
    }
}

#[inline(always)]
fn canonical_range_address(address: usize, length: u32) -> u32 {
    if length == 0 { 0 } else { address as u32 }
}

/// Issues an HCALL over address-only typed storage.
///
/// `PinnedStorage` never exposes a Rust reference to either value, so the Host
/// may consume or replace their complete byte representations synchronously.
/// Callers decode response bytes explicitly after the call.
pub fn invoke_storage<T: Copy, U: Copy>(
    op: Operation,
    request: &PinnedStorage<T>,
    request_len: u32,
    response: &PinnedStorage<U>,
    response_capacity: u32,
) -> (u32, u32) {
    assert!((request_len as usize) <= size_of::<T>());
    assert!((response_capacity as usize) <= size_of::<U>());
    // SAFETY: Address-only storage is initialized and stable. No Rust
    // reference to either object can overlap the synchronous Host access.
    unsafe {
        invoke_inout_raw(
            op.code(),
            request.address() as u32,
            request_len,
            response.address() as u32,
            response_capacity,
        )
    }
}

/// Issues an HCALL whose request lives in address-only byte storage.
pub fn invoke_storage_input<const N: usize>(
    op: Operation,
    request: &PinnedStorage<[u8; N]>,
    request_len: u32,
) -> (u32, u32) {
    assert!((request_len as usize) <= N);
    // SAFETY: PinnedStorage exposes no Rust reference and remains live for the
    // complete synchronous call; the response range is empty.
    unsafe { invoke_raw(op.code(), request.address() as u32, request_len, 0, 0) }
}

/// Issues an HCALL that reads an initialized pinned value and uses explicit
/// trailing register arguments.
pub fn invoke_pinned_input<T>(
    op: Operation,
    request: &PinnedBuffer<T>,
    request_len: u32,
    a2: u32,
    a3: u32,
) -> (u32, u32) {
    assert!((request_len as usize) <= size_of::<T>());
    request.with_address(|address| {
        // SAFETY: The exclusive address guard spans the synchronous Host read;
        // no Rust reference to the pinned value is live during the call.
        unsafe { invoke_raw(op.code(), address as u32, request_len, a2, a3) }
    })
}

/// Issues an HCALL that fills one VM-installed writable window.
pub fn invoke_output_window(op: Operation, a0: u32, a1: u32, output: WritableMappedRegion) -> (u32, u32) {
    // SAFETY: WritableMappedRegion checked the live byte-addressable range and
    // no Rust reference to it is created across this synchronous call.
    unsafe { invoke_inout_raw(op.code(), a0, a1, output.address(), output.length()) }
}

/// Issues one HCALL with all four top-level argument registers.
///
/// # Safety
///
/// `op` must name a call admitted in the current execution phase. Every
/// non-empty guest range described by `a0..=a3` must remain mapped with the
/// required permissions for the whole synchronous call, with no conflicting
/// Rust reference live while the host may write it.
#[inline(never)]
unsafe fn invoke_raw(op: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> (u32, u32) {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (op, a0, a1, a2, a3);
        panic!("HCALL is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    {
        let status: u32;
        let out_a1: u32;
        // SAFETY: The caller establishes the operation and memory-range contract.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a7") op,
                in("a0") a0,
                in("a1") a1,
                inout("a2") a2 => _,
                inout("a3") a3 => _,
                lateout("a0") status,
                lateout("a1") out_a1,
            );
        }
        (status, out_a1)
    }
}

/// Issues one HCALL whose response registers are independent outputs.
///
/// # Safety
///
/// Has the same operation, mapping, permission and aliasing requirements as
/// [`invoke_raw`].
#[inline(never)]
unsafe fn invoke_inout_raw(op: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> (u32, u32) {
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (op, a0, a1, a2, a3);
        panic!("HCALL is available only on the RV32 guest")
    }
    #[cfg(target_arch = "riscv32")]
    {
        let status: u32;
        let out_a1: u32;
        // SAFETY: The caller establishes the operation and memory-range contract.
        unsafe {
            core::arch::asm!(
                "ecall",
                in("a7") op,
                in("a0") a0,
                in("a1") a1,
                in("a2") a2,
                in("a3") a3,
                lateout("a0") status,
                lateout("a1") out_a1,
            );
        }
        (status, out_a1)
    }
}

#[cfg(test)]
mod tests {
    use super::{Operation, canonical_range_address};

    #[test]
    fn operation_rejects_unknown_register_values() {
        assert_eq!(Operation::from_abi(0), None);
        assert_eq!(Operation::from_abi(0x8100_01ff), None);
        assert_eq!(Operation::from_abi(0x8100_0109), Some(Operation::MEMORY_MAP_IMAGE));
    }

    #[test]
    fn empty_ranges_use_the_frozen_zero_address_encoding() {
        assert_eq!(canonical_range_address(0x1234, 0), 0);
        assert_eq!(canonical_range_address(0x1234, 1), 0x1234);
    }
}

/// Synchronous read-only HCALL request. Borrowing does not copy the pinned
/// bytes; the native handler receives no writable response window.
pub fn invoke_borrowed_input(op: Operation, request: &[u8]) -> (u32, u32) {
    let address = if request.is_empty() { 0 } else { request.as_ptr() as u32 };
    // SAFETY: slice pins initialized read-only bytes across the synchronous
    // call and Host cannot mutate it through a response range.
    unsafe { invoke_raw(op.code(), address, request.len() as u32, 0, 0) }
}
