//! Error types for `ipab-store`, mapping strictly to ABI §8 `ErrorCode` and `Detail`.

use ipab_protocol::{Detail, ErrorCode, Failure, ProtocolError};
use thiserror::Error;

/// Unified error type for `ipab-store` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct StoreError {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<Detail>,
}

impl StoreError {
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

    pub fn invalid_range(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProtocolInvalidRange, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContentNotFound, message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProtocolTooLarge, message)
    }

    pub fn unsatisfied_range(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContentUnsatisfiedRange, message)
    }

    pub fn wrong_kind(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContentWrongKind, message)
    }

    pub fn invalid_graph(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContentInvalidGraph, message)
    }

    pub fn digest_mismatch(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContentDigestMismatch, message)
    }

    pub fn storage_failure(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StorageFailure, message)
    }

    pub fn storage_full(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StorageFull, message)
    }
}

impl From<ProtocolError> for StoreError {
    fn from(err: ProtocolError) -> Self {
        Self {
            code: err.code,
            message: err.message,
            detail: err.detail,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        if matches!(
            err.kind(),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
        ) {
            return Self::storage_full("storage capacity exhausted");
        }
        Self::storage_failure(format!("I/O error: {}", err.kind()))
    }
}
