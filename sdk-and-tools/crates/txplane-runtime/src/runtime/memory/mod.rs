mod bump_alloc;
pub use bump_alloc::{arena_init, arena_init_if_needed, arena_reset};

// Contracts are freestanding RV32IM PIC ELFs, but LLVM may still lower ordinary Rust
// operations to the C memory primitives below. The implementations come from the
// toolchain's musl libc.a, renamed privately by build.rs so every final member can
// contain the needed routines without retaining a DT_NEEDED(libc.so) edge.
#[cfg(all(target_arch = "riscv32", target_os = "linux", target_env = "musl"))]
mod embedded_musl {
    use core::ffi::{c_int, c_void};

    unsafe extern "C" {
        fn __txplane_musl_bcmp(left: *const c_void, right: *const c_void, len: usize) -> c_int;
        fn __txplane_musl_memcmp(left: *const c_void, right: *const c_void, len: usize) -> c_int;
        fn __txplane_musl_memcpy(
            destination: *mut c_void,
            source: *const c_void,
            len: usize,
        ) -> *mut c_void;
        fn __txplane_musl_memmove(
            destination: *mut c_void,
            source: *const c_void,
            len: usize,
        ) -> *mut c_void;
        fn __txplane_musl_memset(destination: *mut c_void, value: c_int, len: usize)
            -> *mut c_void;
        fn __txplane_musl_strlen(value: *const u8) -> usize;
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn bcmp(left: *const c_void, right: *const c_void, len: usize) -> c_int {
        unsafe { __txplane_musl_bcmp(left, right, len) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcmp(
        left: *const c_void,
        right: *const c_void,
        len: usize,
    ) -> c_int {
        unsafe { __txplane_musl_memcmp(left, right, len) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcpy(
        destination: *mut c_void,
        source: *const c_void,
        len: usize,
    ) -> *mut c_void {
        unsafe { __txplane_musl_memcpy(destination, source, len) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memmove(
        destination: *mut c_void,
        source: *const c_void,
        len: usize,
    ) -> *mut c_void {
        unsafe { __txplane_musl_memmove(destination, source, len) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memset(
        destination: *mut c_void,
        value: c_int,
        len: usize,
    ) -> *mut c_void {
        unsafe { __txplane_musl_memset(destination, value, len) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strlen(value: *const u8) -> usize {
        unsafe { __txplane_musl_strlen(value) }
    }
}
