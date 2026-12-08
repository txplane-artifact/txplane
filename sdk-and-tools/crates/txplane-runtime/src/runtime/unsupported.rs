//! Fail-closed bridge for source-compatible APIs that have no formal KCALL yet.

/// SDK error namespace: an API still uses semantics that the formal CallGate
/// ABI does not expose. This is a contract-visible PANIC, never a host/pool
/// syscall fallback.
pub(crate) const ERROR_UNSUPPORTED_KCALL_API: u32 = 0x5458_0001;

#[inline(never)]
pub(crate) fn abort(api: &'static [u8]) -> ! {
    crate::call::panic(ERROR_UNSUPPORTED_KCALL_API, api)
}

#[inline(never)]
pub(crate) fn abort_status(api: &'static [u8], status: i32) -> ! {
    let code = if status == 0 {
        ERROR_UNSUPPORTED_KCALL_API
    } else {
        status as u32
    };
    crate::call::panic(code, api)
}
