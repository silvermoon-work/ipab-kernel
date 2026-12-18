//! ABI §8 error codes, details, and failure envelope.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::cursor::Cursor;
use crate::primitives::{Cid, UInt, U64};

/// Closed set of 35 ABI 1.0.0 error codes (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    ProtocolInvalidRequest,
    ProtocolInvalidRange,
    TrustInvalidSignature,
    TrustUntrusted,
    ProtocolUnknownRoute,
    ContentNotFound,
    SessionNotFound,
    ProtocolWrongMethod,
    ProtocolTimeout,
    ContentHeadConflict,
    ContentPathConflict,
    ContentIncomplete,
    SessionNotRunning,
    EventsInvalidCursor,
    TrustGenerationConflict,
    TrustEpochConflict,
    TrustCounterConflict,
    ProtocolTooLarge,
    ProtocolUnsupportedMedia,
    ContentUnsatisfiedRange,
    ContentWrongKind,
    ContentInvalidGraph,
    ContentDigestMismatch,
    SessionInvalidProgram,
    SessionInvalidOffset,
    TrustInvalidCredential,
    ProtocolHeadersTooLarge,
    KernelInternalError,
    StorageFailure,
    SessionStartFailed,
    SessionChannelFailed,
    KernelBusy,
    TrustUnavailable,
    SessionTimeout,
    StorageFull,
}

impl ErrorCode {
    /// Exhaustive list of all 35 ABI 1.0.0 error codes.
    pub const ALL: [ErrorCode; 35] = [
        ErrorCode::ProtocolInvalidRequest,
        ErrorCode::ProtocolInvalidRange,
        ErrorCode::TrustInvalidSignature,
        ErrorCode::TrustUntrusted,
        ErrorCode::ProtocolUnknownRoute,
        ErrorCode::ContentNotFound,
        ErrorCode::SessionNotFound,
        ErrorCode::ProtocolWrongMethod,
        ErrorCode::ProtocolTimeout,
        ErrorCode::ContentHeadConflict,
        ErrorCode::ContentPathConflict,
        ErrorCode::ContentIncomplete,
        ErrorCode::SessionNotRunning,
        ErrorCode::EventsInvalidCursor,
        ErrorCode::TrustGenerationConflict,
        ErrorCode::TrustEpochConflict,
        ErrorCode::TrustCounterConflict,
        ErrorCode::ProtocolTooLarge,
        ErrorCode::ProtocolUnsupportedMedia,
        ErrorCode::ContentUnsatisfiedRange,
        ErrorCode::ContentWrongKind,
        ErrorCode::ContentInvalidGraph,
        ErrorCode::ContentDigestMismatch,
        ErrorCode::SessionInvalidProgram,
        ErrorCode::SessionInvalidOffset,
        ErrorCode::TrustInvalidCredential,
        ErrorCode::ProtocolHeadersTooLarge,
        ErrorCode::KernelInternalError,
        ErrorCode::StorageFailure,
        ErrorCode::SessionStartFailed,
        ErrorCode::SessionChannelFailed,
        ErrorCode::KernelBusy,
        ErrorCode::TrustUnavailable,
        ErrorCode::SessionTimeout,
        ErrorCode::StorageFull,
    ];

    /// Canonical wire string for this error code.
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::ProtocolInvalidRequest => "protocol.invalidRequest",
            ErrorCode::ProtocolInvalidRange => "protocol.invalidRange",
            ErrorCode::TrustInvalidSignature => "trust.invalidSignature",
            ErrorCode::TrustUntrusted => "trust.untrusted",
            ErrorCode::ProtocolUnknownRoute => "protocol.unknownRoute",
            ErrorCode::ContentNotFound => "content.notFound",
            ErrorCode::SessionNotFound => "session.notFound",
            ErrorCode::ProtocolWrongMethod => "protocol.wrongMethod",
            ErrorCode::ProtocolTimeout => "protocol.timeout",
            ErrorCode::ContentHeadConflict => "content.headConflict",
            ErrorCode::ContentPathConflict => "content.pathConflict",
            ErrorCode::ContentIncomplete => "content.incomplete",
            ErrorCode::SessionNotRunning => "session.notRunning",
            ErrorCode::EventsInvalidCursor => "events.invalidCursor",
            ErrorCode::TrustGenerationConflict => "trust.generationConflict",
            ErrorCode::TrustEpochConflict => "trust.epochConflict",
            ErrorCode::TrustCounterConflict => "trust.counterConflict",
            ErrorCode::ProtocolTooLarge => "protocol.tooLarge",
            ErrorCode::ProtocolUnsupportedMedia => "protocol.unsupportedMedia",
            ErrorCode::ContentUnsatisfiedRange => "content.unsatisfiedRange",
            ErrorCode::ContentWrongKind => "content.wrongKind",
            ErrorCode::ContentInvalidGraph => "content.invalidGraph",
            ErrorCode::ContentDigestMismatch => "content.digestMismatch",
            ErrorCode::SessionInvalidProgram => "session.invalidProgram",
            ErrorCode::SessionInvalidOffset => "session.invalidOffset",
            ErrorCode::TrustInvalidCredential => "trust.invalidCredential",
            ErrorCode::ProtocolHeadersTooLarge => "protocol.headersTooLarge",
            ErrorCode::KernelInternalError => "kernel.internalError",
            ErrorCode::StorageFailure => "storage.failure",
            ErrorCode::SessionStartFailed => "session.startFailed",
            ErrorCode::SessionChannelFailed => "session.channelFailed",
            ErrorCode::KernelBusy => "kernel.busy",
            ErrorCode::TrustUnavailable => "trust.unavailable",
            ErrorCode::SessionTimeout => "session.timeout",
            ErrorCode::StorageFull => "storage.full",
        }
    }

    /// Parse a canonical wire error code string.
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        match s {
            "protocol.invalidRequest" => Ok(ErrorCode::ProtocolInvalidRequest),
            "protocol.invalidRange" => Ok(ErrorCode::ProtocolInvalidRange),
            "trust.invalidSignature" => Ok(ErrorCode::TrustInvalidSignature),
            "trust.untrusted" => Ok(ErrorCode::TrustUntrusted),
            "protocol.unknownRoute" => Ok(ErrorCode::ProtocolUnknownRoute),
            "content.notFound" => Ok(ErrorCode::ContentNotFound),
            "session.notFound" => Ok(ErrorCode::SessionNotFound),
            "protocol.wrongMethod" => Ok(ErrorCode::ProtocolWrongMethod),
            "protocol.timeout" => Ok(ErrorCode::ProtocolTimeout),
            "content.headConflict" => Ok(ErrorCode::ContentHeadConflict),
            "content.pathConflict" => Ok(ErrorCode::ContentPathConflict),
            "content.incomplete" => Ok(ErrorCode::ContentIncomplete),
            "session.notRunning" => Ok(ErrorCode::SessionNotRunning),
            "events.invalidCursor" => Ok(ErrorCode::EventsInvalidCursor),
            "trust.generationConflict" => Ok(ErrorCode::TrustGenerationConflict),
            "trust.epochConflict" => Ok(ErrorCode::TrustEpochConflict),
            "trust.counterConflict" => Ok(ErrorCode::TrustCounterConflict),
            "protocol.tooLarge" => Ok(ErrorCode::ProtocolTooLarge),
            "protocol.unsupportedMedia" => Ok(ErrorCode::ProtocolUnsupportedMedia),
            "content.unsatisfiedRange" => Ok(ErrorCode::ContentUnsatisfiedRange),
            "content.wrongKind" => Ok(ErrorCode::ContentWrongKind),
            "content.invalidGraph" => Ok(ErrorCode::ContentInvalidGraph),
            "content.digestMismatch" => Ok(ErrorCode::ContentDigestMismatch),
            "session.invalidProgram" => Ok(ErrorCode::SessionInvalidProgram),
            "session.invalidOffset" => Ok(ErrorCode::SessionInvalidOffset),
            "trust.invalidCredential" => Ok(ErrorCode::TrustInvalidCredential),
            "protocol.headersTooLarge" => Ok(ErrorCode::ProtocolHeadersTooLarge),
            "kernel.internalError" => Ok(ErrorCode::KernelInternalError),
            "storage.failure" => Ok(ErrorCode::StorageFailure),
            "session.startFailed" => Ok(ErrorCode::SessionStartFailed),
            "session.channelFailed" => Ok(ErrorCode::SessionChannelFailed),
            "kernel.busy" => Ok(ErrorCode::KernelBusy),
            "trust.unavailable" => Ok(ErrorCode::TrustUnavailable),
            "session.timeout" => Ok(ErrorCode::SessionTimeout),
            "storage.full" => Ok(ErrorCode::StorageFull),
            _ => Err(ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                "unknown error code",
            )),
        }
    }

    /// Normative HTTP status code for this error code (§8).
    pub fn http_status(&self) -> u16 {
        match self {
            ErrorCode::ProtocolInvalidRequest | ErrorCode::ProtocolInvalidRange => 400,
            ErrorCode::TrustInvalidSignature | ErrorCode::TrustUntrusted => 403,
            ErrorCode::ProtocolUnknownRoute
            | ErrorCode::ContentNotFound
            | ErrorCode::SessionNotFound => 404,
            ErrorCode::ProtocolWrongMethod => 405,
            ErrorCode::ProtocolTimeout => 408,
            ErrorCode::ContentHeadConflict
            | ErrorCode::ContentPathConflict
            | ErrorCode::ContentIncomplete
            | ErrorCode::SessionNotRunning
            | ErrorCode::EventsInvalidCursor
            | ErrorCode::TrustGenerationConflict
            | ErrorCode::TrustEpochConflict
            | ErrorCode::TrustCounterConflict => 409,
            ErrorCode::ProtocolTooLarge => 413,
            ErrorCode::ProtocolUnsupportedMedia => 415,
            ErrorCode::ContentUnsatisfiedRange => 416,
            ErrorCode::ContentWrongKind
            | ErrorCode::ContentInvalidGraph
            | ErrorCode::ContentDigestMismatch
            | ErrorCode::SessionInvalidProgram
            | ErrorCode::SessionInvalidOffset
            | ErrorCode::TrustInvalidCredential => 422,
            ErrorCode::ProtocolHeadersTooLarge => 431,
            ErrorCode::KernelInternalError | ErrorCode::StorageFailure => 500,
            ErrorCode::SessionStartFailed | ErrorCode::SessionChannelFailed => 502,
            ErrorCode::KernelBusy | ErrorCode::TrustUnavailable => 503,
            ErrorCode::SessionTimeout => 504,
            ErrorCode::StorageFull => 507,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ErrorCode::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Validated RFC 6901 JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JsonPointer(String);

impl JsonPointer {
    /// Parse and validate an RFC 6901 JSON Pointer.
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        if !s.is_empty() {
            if !s.starts_with('/') {
                return Err(ProtocolError::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "JSON pointer must be empty or start with '/'",
                ));
            }
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'~' {
                    if i + 1 >= bytes.len() || !matches!(bytes[i + 1], b'0' | b'1') {
                        return Err(ProtocolError::new(
                            ErrorCode::ProtocolInvalidRequest,
                            "invalid '~' escape in JSON pointer",
                        ));
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for JsonPointer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for JsonPointer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        JsonPointer::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Structured diagnostic detail union (§8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    Field { pointer: JsonPointer },
    Head { actual: Cid },
    Path { index: UInt, actual: Option<Cid> },
    Missing { cids: Vec<Cid> },
    Cursor { earliest: Cursor, current: Cursor },
    Authority { generation: U64, epoch: U64 },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum DetailWire {
    Field {
        pointer: JsonPointer,
    },
    Head {
        actual: Cid,
    },
    Path {
        index: UInt,
        #[serde(default, with = "::serde_with::rust::double_option")]
        actual: Option<Option<Cid>>,
    },
    Missing {
        cids: Vec<Cid>,
    },
    Cursor {
        earliest: Cursor,
        current: Cursor,
    },
    Authority {
        generation: U64,
        epoch: U64,
    },
}

impl Serialize for Detail {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Detail::Field { pointer } => DetailWire::Field {
                pointer: pointer.clone(),
            },
            Detail::Head { actual } => DetailWire::Head {
                actual: actual.clone(),
            },
            Detail::Path { index, actual } => DetailWire::Path {
                index: *index,
                actual: Some(actual.clone()),
            },
            Detail::Missing { cids } => DetailWire::Missing { cids: cids.clone() },
            Detail::Cursor { earliest, current } => DetailWire::Cursor {
                earliest: earliest.clone(),
                current: current.clone(),
            },
            Detail::Authority { generation, epoch } => DetailWire::Authority {
                generation: *generation,
                epoch: *epoch,
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Detail {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: DetailWire = crate::json::object(deserializer)?;
        Ok(match wire {
            DetailWire::Field { pointer } => Detail::Field { pointer },
            DetailWire::Head { actual } => Detail::Head { actual },
            DetailWire::Path { index, actual } => Detail::Path {
                index,
                actual: actual.ok_or_else(|| serde::de::Error::missing_field("actual"))?,
            },
            DetailWire::Missing { cids } => Detail::Missing { cids },
            DetailWire::Cursor { earliest, current } => Detail::Cursor { earliest, current },
            DetailWire::Authority { generation, epoch } => Detail::Authority { generation, epoch },
        })
    }
}

/// Inner `error` object of a `Failure` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<Detail>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ErrorBodyWire {
    code: ErrorCode,
    message: String,
    #[serde(default, with = "::serde_with::rust::double_option")]
    detail: Option<Option<Detail>>,
}

impl Serialize for ErrorBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ErrorBodyWire {
            code: self.code,
            message: self.message.clone(),
            detail: Some(self.detail.clone()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ErrorBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ErrorBodyWire = crate::json::object(deserializer)?;
        let detail = wire
            .detail
            .ok_or_else(|| serde::de::Error::missing_field("detail"))?;
        Ok(Self {
            code: wire.code,
            message: wire.message,
            detail,
        })
    }
}

/// Top-level non-2xx JSON failure envelope (§8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub error: ErrorBody,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FailureWire {
    error: ErrorBody,
}

impl Failure {
    /// Construct a new failure envelope.
    pub fn new(code: ErrorCode, message: impl Into<String>, detail: Option<Detail>) -> Self {
        Self {
            error: ErrorBody {
                code,
                message: message.into(),
                detail,
            },
        }
    }

    /// Validate error code / detail pairing and structural bounds.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(Detail::Missing { cids }) = &self.error.detail {
            if cids.len() > crate::MAX_MISSING_CIDS_DETAIL {
                return Err(ProtocolError::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "missing CIDs detail exceeds 64-entry limit",
                ));
            }
        }

        let valid_pairing = match self.error.code {
            ErrorCode::ContentHeadConflict => {
                matches!(self.error.detail, Some(Detail::Head { .. }))
            }
            ErrorCode::ContentPathConflict => {
                matches!(self.error.detail, Some(Detail::Path { .. }))
            }
            ErrorCode::ContentIncomplete => {
                matches!(self.error.detail, Some(Detail::Missing { .. }))
            }
            ErrorCode::EventsInvalidCursor => {
                matches!(self.error.detail, Some(Detail::Cursor { .. }))
            }
            ErrorCode::TrustGenerationConflict | ErrorCode::TrustEpochConflict => {
                matches!(self.error.detail, Some(Detail::Authority { .. }))
            }
            _ => matches!(self.error.detail, None | Some(Detail::Field { .. })),
        };

        if !valid_pairing {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                format!(
                    "error code {} requires its matching structured detail",
                    self.error.code
                ),
            ));
        }

        Ok(())
    }
}

impl Serialize for Failure {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        FailureWire {
            error: self.error.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Failure {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: FailureWire = crate::json::object(deserializer)?;
        Ok(Self { error: wire.error })
    }
}

/// Protocol validation / wire-contract error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code:?}: {message}")]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<Detail>,
}

impl ProtocolError {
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

    pub fn http_status(&self) -> u16 {
        self.code.http_status()
    }

    pub fn into_failure(self) -> Failure {
        Failure::new(self.code, self.message, self.detail)
    }
}
