//! Historical positive error codes retained for source compatibility.
//!
//! Stable ABI V1 calls use [`crate::error::KcallError`] and
//! [`crate::error::KcallResult`], preserving the signed KCALL status.

///
/// The historical numeric values and conversion are retained for compatibility.
/// Converting a negative KCALL status loses its identity and yields
/// `Unsupported`; do not use this enum to decode current call results.
#[deprecated(
    note = "Legacy positive codes; use txplane_runtime::error::KcallError for signed KCALL statuses"
)]
#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RetCode {
    /// Operation succeeded
    Success = 0,
    /// Out of memory
    OutOfMemory = 1,
    /// Permission denied
    PermissionDenied = 2,
    /// Not found
    NotFound = 3,
    /// Version mismatch
    VersionMismatch = 4,
    /// Invalid handle
    InvalidHandle = 5,
    /// Schema error
    SchemaError = 6,
    /// Insufficient gas
    InsufficientGas = 7,
    /// Execution aborted
    Aborted = 8,
    /// Unsupported operation
    Unsupported = 9,
    /// Iterator reached end
    IteratorEnd = 10,
}

#[allow(deprecated)]
impl RetCode {
    /// Check if the return code indicates success
    #[inline]
    pub const fn is_success(self) -> bool {
        matches!(self, RetCode::Success)
    }
}

#[allow(deprecated)]
impl From<i32> for RetCode {
    /// Convert from i32 to RetCode
    ///
    /// Unknown error codes are mapped to Unsupported
    #[inline]
    fn from(v: i32) -> Self {
        match v {
            0 => RetCode::Success,
            1 => RetCode::OutOfMemory,
            2 => RetCode::PermissionDenied,
            3 => RetCode::NotFound,
            4 => RetCode::VersionMismatch,
            5 => RetCode::InvalidHandle,
            6 => RetCode::SchemaError,
            7 => RetCode::InsufficientGas,
            8 => RetCode::Aborted,
            9 => RetCode::Unsupported,
            10 => RetCode::IteratorEnd,
            _ => RetCode::Unsupported, // Unknown codes fold to unsupported
        }
    }
}

/// Historical result type with legacy positive error codes.
///
/// Current calls return [`crate::error::KcallResult`].
#[deprecated(note = "Use txplane_runtime::error::KcallResult for Stable ABI V1 calls")]
#[allow(deprecated)]
pub type AbiResult<T> = core::result::Result<T, RetCode>;
