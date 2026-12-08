use std::fmt::{Display, Formatter};

/// Stable error codes returned across the SDK, chain, and VM boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ErrorCode {
    InvalidTransaction = 1,
    DuplicateTransaction = 2,
    ArtifactNotFound = 3,
    ArtifactDigestMismatch = 4,
    ArtifactConflict = 5,
    ObjectNotFound = 6,
    ObjectVersionMismatch = 7,
    ProfileNotFound = 8,
    ProfileBusy = 9,
    VmCreateFailed = 10,
    VmExecutionFailed = 11,
    UnsealedEffect = 12,
    InvalidEffect = 13,
    ResourceExhausted = 14,
    CommitFailed = 15,
    CodecError = 16,
    ManifestNotFound = 17,
    InvalidManifest = 18,
    InvalidAbi = 19,
    ResourceLimitExceeded = 20,
    VmCleanupFailed = 21,
    VmBackendUnavailable = 22,
    GasObjectImported = 23,
    DeploymentVerificationFailed = 24,
}

/// Structured error used by chain APIs. Protocol decisions use `code`, while
/// `message` is diagnostic text and must not be parsed by callers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainError {
    pub code: ErrorCode,
    pub message: String,
}

impl ChainError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl Display for ChainError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ChainError {}
