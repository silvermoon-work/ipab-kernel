//! Error types for `ipab-trust`, mapping strictly to ABI §8 `ErrorCode` and `Detail`.

use ipab_protocol::{Detail, ErrorCode, Failure, ProtocolError, U64};
use thiserror::Error;

/// Unified result alias for `ipab-trust` operations.
pub type TrustResult<T> = Result<T, TrustError>;

/// Unified error type for `ipab-trust` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct TrustError {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<Detail>,
}

impl TrustError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(code: ErrorCode, message: impl Into<String>, detail: Detail) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Some(detail),
        }
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn detail(&self) -> Option<&Detail> {
        self.detail.as_ref()
    }

    pub fn http_status(&self) -> u16 {
        self.code.http_status()
    }

    pub fn into_failure(self) -> Failure {
        Failure::new(self.code, self.message, self.detail)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProtocolInvalidRequest, message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProtocolTooLarge, message)
    }

    pub fn invalid_credential(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TrustInvalidCredential, message)
    }

    pub fn invalid_signature(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TrustInvalidSignature, message)
    }

    pub fn untrusted(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TrustUntrusted, message)
    }

    pub fn generation_conflict(
        message: impl Into<String>,
        current_generation: U64,
        current_epoch: U64,
    ) -> Self {
        Self::with_detail(
            ErrorCode::TrustGenerationConflict,
            message,
            Detail::Authority {
                generation: current_generation,
                epoch: current_epoch,
            },
        )
    }

    pub fn epoch_conflict(
        message: impl Into<String>,
        current_generation: U64,
        current_epoch: U64,
    ) -> Self {
        Self::with_detail(
            ErrorCode::TrustEpochConflict,
            message,
            Detail::Authority {
                generation: current_generation,
                epoch: current_epoch,
            },
        )
    }

    pub fn counter_conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TrustCounterConflict, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TrustUnavailable, message)
    }

    pub fn storage_full(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StorageFull, message)
    }
}

impl From<ProtocolError> for TrustError {
    fn from(err: ProtocolError) -> Self {
        Self {
            code: err.code,
            message: err.message,
            detail: err.detail,
        }
    }
}
