//! ABI §§2.2, 4.3 single HTTP byte-range parser and resolver.

use std::cmp::Ordering;

use crate::error::{ErrorCode, ProtocolError};

/// Parsed single HTTP byte range specification (`bytes=a-b`, `bytes=a-`, `bytes=-n`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteRange {
    /// `bytes=start-end` where `start <= end` (stored as canonical decimal digits to avoid overflow).
    Bounded { start: String, end: String },
    /// `bytes=start-`
    FromStart { start: String },
    /// `bytes=-suffix`
    Suffix { length: String },
}

/// Result of resolving an optional `ByteRange` against a total file length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeResolution {
    /// No `Range` header provided → HTTP 200.
    Full { length: u64 },
    /// Satisfiable single range → HTTP 206 (`start..=end` inclusive).
    Partial {
        start: u64,
        end: u64,
        total_length: u64,
    },
    /// Unsatisfiable range → HTTP 416 (`Content-Range: bytes */total_length`).
    Unsatisfied { total_length: u64 },
}

impl RangeResolution {
    /// HTTP status code (`200`, `206`, or `416`).
    pub fn http_status(&self) -> u16 {
        match self {
            RangeResolution::Full { .. } => 200,
            RangeResolution::Partial { .. } => 206,
            RangeResolution::Unsatisfied { .. } => 416,
        }
    }

    /// `Content-Range` header value for 206 or 416 (`None` for 200).
    pub fn content_range_header(&self) -> Option<String> {
        match self {
            RangeResolution::Full { .. } => None,
            RangeResolution::Partial {
                start,
                end,
                total_length,
            } => Some(format!("bytes {start}-{end}/{total_length}")),
            RangeResolution::Unsatisfied { total_length } => {
                Some(format!("bytes */{total_length}"))
            }
        }
    }

    /// Exact response `Content-Length` for 200 or 206 (`None` for 416 error body).
    pub fn content_length(&self) -> Option<u64> {
        match self {
            RangeResolution::Full { length } => Some(*length),
            RangeResolution::Partial { start, end, .. } => end.checked_sub(*start)?.checked_add(1),
            RangeResolution::Unsatisfied { .. } => None,
        }
    }
}

fn invalid_range(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRange, msg)
}

fn canonical_decimal(digits: &str) -> String {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn cmp_decimal(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Parse a single HTTP `Range` header value (§4.3).
/// Returns `protocol.invalidRange` (400) for syntax errors, unsupported units,
/// reversed endpoints, or multiple ranges.
pub fn parse_range_header(header: &str) -> Result<ByteRange, ProtocolError> {
    if !header
        .get(..6)
        .is_some_and(|unit| unit.eq_ignore_ascii_case("bytes="))
    {
        return Err(invalid_range("Range header must start with 'bytes='"));
    }
    let spec = &header[6..];
    if spec.contains(',') {
        return Err(invalid_range("multiple byte ranges are not supported"));
    }
    let (left, right) = spec
        .split_once('-')
        .ok_or_else(|| invalid_range("Range spec missing '-'"))?;
    if right.contains('-') {
        return Err(invalid_range("unexpected extra '-' in Range spec"));
    }
    if !left.bytes().all(|b| b.is_ascii_digit()) || !right.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_range("non-digit in Range endpoints"));
    }

    match (left.is_empty(), right.is_empty()) {
        (true, true) => Err(invalid_range("empty Range endpoints")),
        (true, false) => Ok(ByteRange::Suffix {
            length: canonical_decimal(right),
        }),
        (false, true) => Ok(ByteRange::FromStart {
            start: canonical_decimal(left),
        }),
        (false, false) => {
            let start = canonical_decimal(left);
            let end = canonical_decimal(right);
            if cmp_decimal(&start, &end) == Ordering::Greater {
                return Err(invalid_range("reversed Range endpoints"));
            }
            Ok(ByteRange::Bounded { start, end })
        }
    }
}

/// Resolve an optional parsed `ByteRange` against a known file length (§4.3).
pub fn resolve_range(range: Option<&ByteRange>, total_length: u64) -> RangeResolution {
    let Some(range) = range else {
        return RangeResolution::Full {
            length: total_length,
        };
    };

    if total_length == 0 {
        return RangeResolution::Unsatisfied { total_length: 0 };
    }
    let last = total_length - 1;

    match range {
        ByteRange::Bounded { start, end } => {
            let Ok(start_u64) = start.parse::<u64>() else {
                return RangeResolution::Unsatisfied { total_length };
            };
            if start_u64 >= total_length {
                return RangeResolution::Unsatisfied { total_length };
            }
            let end_u64 = match end.parse::<u64>() {
                Ok(v) => v.min(last),
                Err(_) => last,
            };
            RangeResolution::Partial {
                start: start_u64,
                end: end_u64,
                total_length,
            }
        }
        ByteRange::FromStart { start } => {
            let Ok(start_u64) = start.parse::<u64>() else {
                return RangeResolution::Unsatisfied { total_length };
            };
            if start_u64 >= total_length {
                return RangeResolution::Unsatisfied { total_length };
            }
            RangeResolution::Partial {
                start: start_u64,
                end: last,
                total_length,
            }
        }
        ByteRange::Suffix { length } => {
            if length == "0" {
                return RangeResolution::Unsatisfied { total_length };
            }
            let start_u64 = match length.parse::<u64>() {
                Ok(n) if n < total_length => total_length - n,
                _ => 0,
            };
            RangeResolution::Partial {
                start: start_u64,
                end: last,
                total_length,
            }
        }
    }
}
