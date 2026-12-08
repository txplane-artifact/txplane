//! Stable ABI V1 KCALL errors and abort helpers.
//!
//! Use [`KcallError`] / [`KcallResult`] for current calls. The deprecated
//! `RetCode` and `ProtocolError` names describe historical positive codes,
//! not the signed status returned by KCALL.

pub use crate::call::{KcallError, KcallResult};
#[allow(deprecated)] // Preserve the legacy import path without warning inside the SDK.
pub use crate::runtime::RetCode;
pub use crate::runtime::{assert, panic};

/// Historical alias; not a decoder for Stable ABI V1 status values.
#[deprecated(note = "Use KcallError; ProtocolError is the legacy positive-code RetCode enum")]
#[allow(deprecated)]
pub type ProtocolError = RetCode;

#[cfg(test)]
mod tests {
    use super::{KcallError, KcallResult};

    #[test]
    fn formal_error_exports_preserve_kcall_status() {
        let mut scratch = [];
        let result: KcallResult<usize> =
            crate::call::encode_invoke(1, &[], &mut scratch).map(|request| request.len());
        assert_eq!(
            result,
            Err(KcallError {
                status: crate::call::STATUS_ENOSPC,
            })
        );
        // The root and error-module exports must be the same types as call's.
        let root_result: crate::KcallResult<usize> = result;
        let error: crate::KcallError = root_result.unwrap_err();
        assert!(error.status < 0);
    }
}
