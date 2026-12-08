//! Guest-side helpers for the T8 FunctionKCall ABI.
//!
//! A function module is not a user BPA member and must not call the ordinary
//! user KCALL facade.  The module receives four checked RV32 words
//! (`request_ptr`, `request_len`, `result_ptr`, `result_capacity`) and returns
//! two words (`status`, `value`).  This crate keeps the pointer checks and the
//! stable compute HCALL wrapper in one small `no_std` dependency.

#![no_std]

// Function modules are linked without libc. Keep the compiler's byte-operation
// ABI inside the SDK so every module does not have to copy the same shims.
#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[doc(hidden)]
pub unsafe extern "C" fn memcpy(
    destination: *mut core::ffi::c_void,
    source: *const core::ffi::c_void,
    length: usize,
) -> *mut core::ffi::c_void {
    let (destination, source) = (destination.cast::<u8>(), source.cast::<u8>());
    let mut index = 0;
    while index < length {
        // SAFETY: the compiler supplies valid, non-overlapping ranges.
        unsafe {
            destination
                .add(index)
                .write_volatile(source.add(index).read_volatile());
        }
        index += 1;
    }
    destination.cast()
}

/// Compiler byte-copy ABI, including overlapping stack ranges.
///
/// # Safety
/// Both ranges must be valid for `length` bytes; the destination is writable.
#[cfg(any(target_arch = "riscv32", test))]
#[cfg_attr(target_arch = "riscv32", no_mangle)]
#[doc(hidden)]
pub unsafe extern "C" fn memmove(
    destination: *mut core::ffi::c_void,
    source: *const core::ffi::c_void,
    length: usize,
) -> *mut core::ffi::c_void {
    let (destination, source) = (destination.cast::<u8>(), source.cast::<u8>());
    if destination as usize <= source as usize {
        for index in 0..length {
            // SAFETY: ascending order preserves unread overlapping bytes.
            unsafe {
                destination
                    .add(index)
                    .write_volatile(source.add(index).read_volatile());
            }
        }
    } else {
        for index in (0..length).rev() {
            // SAFETY: descending order preserves unread overlapping bytes.
            unsafe {
                destination
                    .add(index)
                    .write_volatile(source.add(index).read_volatile());
            }
        }
    }
    destination.cast()
}

#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[doc(hidden)]
pub unsafe extern "C" fn memset(
    destination: *mut core::ffi::c_void,
    value: i32,
    length: usize,
) -> *mut core::ffi::c_void {
    let destination = destination.cast::<u8>();
    let mut index = 0;
    while index < length {
        // SAFETY: the compiler supplies a writable range of `length` bytes.
        unsafe { destination.add(index).write_volatile(value as u8) };
        index += 1;
    }
    destination.cast()
}

#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[doc(hidden)]
pub unsafe extern "C" fn bcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    length: usize,
) -> i32 {
    let (left, right) = (left.cast::<u8>(), right.cast::<u8>());
    let mut index = 0;
    while index < length {
        // SAFETY: the compiler supplies two readable ranges of `length` bytes.
        let (lhs, rhs) = unsafe {
            (
                left.add(index).read_volatile(),
                right.add(index).read_volatile(),
            )
        };
        if lhs != rhs {
            return i32::from(lhs) - i32::from(rhs);
        }
        index += 1;
    }
    0
}

pub use txplane_abi::suite::stable_v1::core::{HCALL_INVALID_ARGUMENT, HCALL_OK};
pub use txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256;

pub const FUNCTION_MODULE_OK: u32 = 0;
pub const FUNCTION_MODULE_ERROR: u32 = 1;

/// Pack the two return words into the RV32 ABI's `a0/a1` pair.
#[inline]
pub const fn return_words(status: u32, value: u32) -> u64 {
    (value as u64) << 32 | status as u64
}

#[inline]
pub const fn ok(result_len: u32) -> u64 {
    return_words(FUNCTION_MODULE_OK, result_len)
}

#[inline]
pub const fn error(error_code: u32) -> u64 {
    return_words(FUNCTION_MODULE_ERROR, error_code)
}

/// Turn a Mini-kernel-checked guest range into a read-only slice.
///
/// The caller must invoke this only with the range supplied by the kernel;
/// the helper still rejects null non-empty ranges and integer truncation.
///
/// # Safety
///
/// `address..address + length` must be a readable range that remains valid
/// until the returned slice is no longer used.  The Mini-kernel's function
/// dispatch performs this validation before entering the module.
#[inline]
pub unsafe fn request_slice<'a>(address: u32, length: u32) -> Option<&'a [u8]> {
    if length == 0 {
        return Some(&[]);
    }
    if address == 0 {
        return None;
    }
    let length = usize::try_from(length).ok()?;
    // SAFETY: the function-module ABI guarantees the checked range remains
    // valid until the module returns.
    Some(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
}

/// Turn a Mini-kernel-checked result range into a writable slice.
///
/// # Safety
///
/// `address..address + capacity` must be a writable range that remains valid
/// until the returned slice is no longer used.  The Mini-kernel's function
/// dispatch performs this validation before entering the module.
#[inline]
pub unsafe fn result_slice<'a>(address: u32, capacity: u32) -> Option<&'a mut [u8]> {
    if capacity == 0 {
        return if address == 0 { Some(&mut []) } else { None };
    }
    if address == 0 {
        return None;
    }
    let capacity = usize::try_from(capacity).ok()?;
    // SAFETY: the function-module ABI guarantees the checked writable range
    // remains valid until the module returns.
    Some(unsafe { core::slice::from_raw_parts_mut(address as *mut u8, capacity) })
}

/// Invoke the stable SHA-256 HCALL directly from a function module.
///
/// This deliberately does not route through `KCALL_SERVICE`: function
/// modules execute in the kernel domain and are only allowed to use HCALLs
/// explicitly listed in their artifact metadata.
#[inline]
pub fn compute_sha256(message: &[u8], output: &mut [u8; 32]) -> Result<(), u32> {
    #[cfg(target_arch = "riscv32")]
    {
        let input_ptr = if message.is_empty() {
            0
        } else {
            message.as_ptr() as u32
        };
        let output_ptr = output.as_mut_ptr() as u32;
        let status: u32;
        let output_len: u32;
        // SAFETY: both slices remain live for the synchronous HCALL and the
        // kernel validates their ranges before entering the host service.
        unsafe {
            core::arch::asm!(
                "ecall",
                inlateout("a0") input_ptr => status,
                inlateout("a1") message.len() as u32 => output_len,
                in("a2") output_ptr,
                in("a3") 32u32,
                in("a7") HCALL_COMPUTE_SHA256,
                options(nostack),
            );
        }
        if status == HCALL_OK && output_len == 32 {
            Ok(())
        } else {
            Err(status)
        }
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        let _ = (message, output);
        Err(HCALL_INVALID_ARGUMENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_memmove_preserves_overlap_and_guards() {
        let mut bytes = *b"0123456789";
        let ptr = bytes.as_mut_ptr();
        unsafe { memmove(ptr.add(2).cast(), ptr.cast(), 6) };
        assert_eq!(&bytes, b"0101234589");
        unsafe { memmove(ptr.cast(), ptr.add(2).cast(), 6) };
        assert_eq!(&bytes, b"0123454589");
        let before = bytes;
        unsafe { memmove(ptr.cast(), ptr.cast(), bytes.len()) };
        assert_eq!(bytes, before);
        unsafe { memmove(core::ptr::null_mut(), core::ptr::null(), 0) };
    }

    #[test]
    fn return_pair_matches_a0_a1_order() {
        assert_eq!(ok(7), 7u64 << 32);
        assert_eq!(error(0x8301), (0x8301u64 << 32) | 1);
    }

    #[test]
    fn host_compute_fails_closed() {
        let mut digest = [0; 32];
        assert_eq!(
            compute_sha256(b"x", &mut digest),
            Err(HCALL_INVALID_ARGUMENT)
        );
    }
}

/// Backend for the checked Core service dependency ABI.
pub mod objects;
