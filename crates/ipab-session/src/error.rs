//! Error types for `ipab-session`, mapping cleanly to ABI §8 `ErrorCode` and `Failure`.

use ipab_protocol::{Cid, Detail, ErrorCode, Failure, Id, ProtocolError, MAX_MISSING_CIDS_DETAIL};
use thiserror::Error;

/// Subsystem error returned by `ipab-session` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    #[error("{0}")]
    Protocol(#[from] ProtocolError),

    #[error("session.invalidProgram: {0}")]
    InvalidProgram(String),

    #[error("session.notFound: {0}")]
    NotFound(Id),

    #[error("session.notRunning: {0}")]
    NotRunning(Id),

    #[error("session.startFailed: {0}")]
    StartFailed(String),

    #[error("session.channelFailed: {0}")]
    ChannelFailed(String),

    #[error("session.timeout: {0}")]
    Timeout(String),

    #[error("session.invalidOffset: {0}")]
    InvalidOffset(String),

    #[error("kernel.busy: {0}")]
    Busy(String),

    #[error("trust.untrusted: {0}")]
    Untrusted(String),

    #[error("trust.unavailable: {0}")]
    TrustUnavailable(String),

    #[error("content.notFound: {0}")]
    ContentNotFound(String),

    #[error("content.incomplete: {message}")]
    ContentIncomplete { message: String, missing: Vec<Cid> },

    #[error("content.invalidGraph: {0}")]
    ContentInvalidGraph(String),

    #[error("content.digestMismatch: {0}")]
    ContentDigestMismatch(String),

    #[error("storage.failure: {0}")]
    StorageFailure(String),

    #[error("storage.full: {0}")]
    StorageFull(String),

    #[error("kernel.internalError: {0}")]
    Internal(String),
}

impl SessionError {
    /// Normative ABI §8 error code.
    pub fn code(&self) -> ErrorCode {
        match self {
            SessionError::Protocol(err) => err.code(),
            SessionError::InvalidProgram(_) => ErrorCode::SessionInvalidProgram,
            SessionError::NotFound(_) => ErrorCode::SessionNotFound,
            SessionError::NotRunning(_) => ErrorCode::SessionNotRunning,
            SessionError::StartFailed(_) => ErrorCode::SessionStartFailed,
            SessionError::ChannelFailed(_) => ErrorCode::SessionChannelFailed,
            SessionError::Timeout(_) => ErrorCode::SessionTimeout,
            SessionError::InvalidOffset(_) => ErrorCode::SessionInvalidOffset,
            SessionError::Busy(_) => ErrorCode::KernelBusy,
            SessionError::Untrusted(_) => ErrorCode::TrustUntrusted,
            SessionError::TrustUnavailable(_) => ErrorCode::TrustUnavailable,
            SessionError::ContentNotFound(_) => ErrorCode::ContentNotFound,
            SessionError::ContentIncomplete { .. } => ErrorCode::ContentIncomplete,
            SessionError::ContentInvalidGraph(_) => ErrorCode::ContentInvalidGraph,
            SessionError::ContentDigestMismatch(_) => ErrorCode::ContentDigestMismatch,
            SessionError::StorageFailure(_) => ErrorCode::StorageFailure,
            SessionError::StorageFull(_) => ErrorCode::StorageFull,
            SessionError::Internal(_) => ErrorCode::KernelInternalError,
        }
    }

    /// Normative ABI §8 HTTP status code.
    pub fn http_status(&self) -> u16 {
        self.code().http_status()
    }

    /// Convert to a closed ABI §8 `Failure` envelope.
    pub fn into_failure(self) -> Failure {
        match self {
            SessionError::Protocol(err) => err.into_failure(),
            SessionError::ContentIncomplete {
                message,
                mut missing,
            } => {
                missing.truncate(MAX_MISSING_CIDS_DETAIL);
                Failure::new(
                    ErrorCode::ContentIncomplete,
                    message,
                    Some(Detail::Missing { cids: missing }),
                )
            }
            other => {
                let code = other.code();
                Failure::new(code, other.to_string(), None)
            }
        }
    }
}
