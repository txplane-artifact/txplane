//! Top-level KCALL buffer helpers (`A0`–`A3` formal wire).
//!
//! Variable-length payloads must live inside the verified input buffer at
//! relative offsets — never as nested guest naked pointers in the header.
//!
//! **G9:** Any KCALL that may issue `HCALL_MEMORY_*` against the **caller** view
//! must copy the typed request head into kernel-private storage *before* BATCH
//! (see `orch_trap::pin_call_request_head`).

use kernel_abi::gate::{STATUS_EINVAL, STATUS_OK};

use crate::softtrap::set_output_len;

/// Verified top-level input buffer (`A0`/`A1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputBuf {
    pub ptr: u32,
    pub len: u32,
}

impl InputBuf {
    /// Open a non-empty input buffer (rejects `ptr==0` or `len==0`).
    #[inline]
    pub fn open(ptr: u32, len: u32) -> Result<Self, i32> {
        if ptr == 0 || len == 0 {
            return Err(STATUS_EINVAL);
        }
        if ptr.checked_add(len).is_none() {
            return Err(STATUS_EINVAL);
        }
        Ok(Self { ptr, len })
    }

    /// Require at least `nbytes` in the buffer.
    #[inline]
    pub fn require_len(self, nbytes: u32) -> Result<(), i32> {
        if self.len < nbytes { Err(STATUS_EINVAL) } else { Ok(()) }
    }

    /// Validate `[off, off+len)` ⊂ input; return absolute pointer (or 0 if `len==0`).
    #[inline]
    pub fn relative_payload(self, off: u32, len: u32) -> Result<u32, i32> {
        if len == 0 {
            return Ok(0);
        }
        let Some(end) = off.checked_add(len) else {
            return Err(STATUS_EINVAL);
        };
        if end > self.len {
            return Err(STATUS_EINVAL);
        }
        // The interpreter validates the top-level interval.  Keep the nested
        // offset arithmetic in this helper as well: a wrapping pointer must
        // never turn an in-buffer relative payload into a different user map.
        let Some(abs) = self.ptr.checked_add(off) else {
            return Err(STATUS_EINVAL);
        };
        if self.ptr.checked_add(end).is_none() {
            return Err(STATUS_EINVAL);
        }
        Ok(abs)
    }

    /// Load a little-endian `u32` at a relative offset (must be in-range).
    #[inline]
    pub fn read_u32(self, off: u32) -> Result<u32, i32> {
        let ptr = self.relative_payload(off, 4)?;
        Ok(gkostd::mm::guest::read_u32(ptr))
    }
}

/// Copy initialized Kernel bytes into the top-level output buffer.
#[inline]
pub fn write_out_slice(out_ptr: u32, out_cap: u32, source: &[u8]) -> i32 {
    let Ok(nbytes) = u32::try_from(source.len()) else {
        return STATUS_EINVAL;
    };
    if nbytes == 0 {
        set_output_len(0);
        return STATUS_OK;
    }
    if out_ptr == 0 || out_cap < nbytes || out_ptr.checked_add(nbytes).is_none() {
        return STATUS_EINVAL;
    }
    if gkostd::mm::guest::copy_out(out_ptr, source).is_err() {
        return STATUS_EINVAL;
    }
    set_output_len(nbytes);
    STATUS_OK
}

/// Byte copy between guest VAs (word-fast path when aligned).
#[inline]
pub fn copy_bytes(dest: u32, src: u32, len: u32) -> Result<i32, i32> {
    if dest == 0 || src == 0 || len == 0 {
        return Err(STATUS_EINVAL);
    }
    if dest.checked_add(len).is_none() || src.checked_add(len).is_none() {
        return Err(STATUS_EINVAL);
    }
    gkostd::mm::guest::copy_between(dest, src, len).map_err(|()| STATUS_EINVAL)?;
    Ok(i32::try_from(len).unwrap_or(STATUS_EINVAL))
}

/// Zero `len` bytes at guest VA `dest`.
#[inline]
pub fn zero_bytes(dest: u32, len: u32) -> Result<(), i32> {
    if dest == 0 || len == 0 {
        return Err(STATUS_EINVAL);
    }
    if dest.checked_add(len).is_none() {
        return Err(STATUS_EINVAL);
    }
    gkostd::mm::guest::zero(dest, len).map_err(|()| STATUS_EINVAL)
}

/// Load a guest `u32` (caller must have validated the VA).
#[inline]
pub fn read_u32_abs(ptr: u32) -> u32 {
    gkostd::mm::guest::read_u32(ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_payload_rejects_nested_offset_and_address_wrap() {
        let normal = InputBuf { ptr: 0x1000, len: 16 };
        assert_eq!(normal.relative_payload(8, 8), Ok(0x1008));
        assert_eq!(normal.relative_payload(9, 8), Err(STATUS_EINVAL));

        // The top-level A0/A1 interval must remain non-wrapping when a
        // handler derives a nested user interval from it.
        let wrapping = InputBuf {
            ptr: u32::MAX - 3,
            len: 8,
        };
        assert_eq!(wrapping.relative_payload(0, 4), Err(STATUS_EINVAL));

        assert_eq!(InputBuf::open(u32::MAX - 3, 8), Err(STATUS_EINVAL));
        assert_eq!(copy_bytes(u32::MAX - 1, 0x1000, 4), Err(STATUS_EINVAL));
        assert_eq!(zero_bytes(u32::MAX - 1, 4), Err(STATUS_EINVAL));
    }
}
