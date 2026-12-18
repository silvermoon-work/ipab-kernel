//! ABI §3 primitive wire types.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ErrorCode, ProtocolError};

fn invalid_req(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// Closed empty JSON object `{}` (§3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Empty {}

impl Serialize for Empty {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map = serializer.serialize_map(Some(0))?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for Empty {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EmptyVisitor;

        impl<'de> Visitor<'de> for EmptyVisitor {
            type Value = Empty;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an empty JSON object {}")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                if map.next_key::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("unexpected field in Empty object"));
                }
                Ok(Empty {})
            }
        }

        deserializer.deserialize_map(EmptyVisitor)
    }
}

/// Unsigned 32-bit integer encoded as a JSON number `0..=4294967295` (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UInt(u32);

impl UInt {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for UInt {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl Serialize for UInt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for UInt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UIntVisitor;

        impl<'de> Visitor<'de> for UIntVisitor {
            type Value = UInt;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unsigned 32-bit integer JSON number")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(UInt)
                    .map_err(|_| E::custom("UInt out of range"))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(UInt)
                    .map_err(|_| E::custom("UInt out of range"))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() && v.fract() == 0.0 && v >= 0.0 && v <= u32::MAX as f64 {
                    Ok(UInt(v as u32))
                } else {
                    Err(E::custom("UInt must be an integer in 0..=4294967295"))
                }
            }
        }

        deserializer.deserialize_any(UIntVisitor)
    }
}

/// Unsigned 64-bit integer encoded as a canonical decimal string `0..=2^64-1` (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct U64(u64);

impl U64 {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u64::MAX);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    /// Parse a canonical decimal U64 string (no leading zeros except `"0"`).
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        if s == "0" {
            return Ok(Self(0));
        }
        let bytes = s.as_bytes();
        if bytes.is_empty() || !(b'1'..=b'9').contains(&bytes[0]) {
            return Err(invalid_req("invalid canonical U64 string"));
        }
        if !bytes[1..].iter().all(|b| b.is_ascii_digit()) {
            return Err(invalid_req("invalid characters in U64 string"));
        }
        let val = s.parse::<u64>().map_err(|_| invalid_req("U64 overflow"))?;
        Ok(Self(val))
    }

    /// Format as canonical decimal string.
    pub fn to_decimal_string(self) -> String {
        self.0.to_string()
    }
}

impl fmt::Display for U64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_decimal_string())
    }
}

impl Serialize for U64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_decimal_string())
    }
}

impl<'de> Deserialize<'de> for U64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        U64::parse(&s).map_err(de::Error::custom)
    }
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Strict UTC timestamp `YYYY-MM-DDTHH:mm:ss.sssZ` (§3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(String);

impl Time {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let b = s.as_bytes();
        if b.len() != 24 {
            return Err(invalid_req(
                "Time must be 24 characters YYYY-MM-DDTHH:mm:ss.sssZ",
            ));
        }
        if b[4] != b'-'
            || b[7] != b'-'
            || b[10] != b'T'
            || b[13] != b':'
            || b[16] != b':'
            || b[19] != b'.'
            || b[23] != b'Z'
        {
            return Err(invalid_req("invalid Time separators"));
        }
        for &idx in &[0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22] {
            if !b[idx].is_ascii_digit() {
                return Err(invalid_req("non-digit in Time"));
            }
        }
        let year: u32 = s[0..4].parse().map_err(|_| invalid_req("invalid year"))?;
        let month: u32 = s[5..7].parse().map_err(|_| invalid_req("invalid month"))?;
        let day: u32 = s[8..10].parse().map_err(|_| invalid_req("invalid day"))?;
        let hour: u32 = s[11..13].parse().map_err(|_| invalid_req("invalid hour"))?;
        let minute: u32 = s[14..16]
            .parse()
            .map_err(|_| invalid_req("invalid minute"))?;
        let second: u32 = s[17..19]
            .parse()
            .map_err(|_| invalid_req("invalid second"))?;

        if !(1..=12).contains(&month) {
            return Err(invalid_req("month out of range"));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(invalid_req("day out of range for month/year"));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(invalid_req("time-of-day out of range"));
        }

        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Time::parse(&s).map_err(de::Error::custom)
    }
}

pub(crate) fn is_canonical_lowercase_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    uuid::Uuid::parse_str(s).is_ok()
}

/// Lowercase canonical UUIDv4 identifier (§3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(String);

impl Id {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        if !is_canonical_lowercase_uuid(s) {
            return Err(invalid_req("Id must be a lowercase canonical UUIDv4"));
        }
        let b = s.as_bytes();
        if b[14] != b'4' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
            return Err(invalid_req("Id must be a RFC 4122 UUIDv4"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Id::parse(&s).map_err(de::Error::custom)
    }
}

/// Arbitrary binary bytes encoded as canonical unpadded RFC 4648 base64url (§3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Bytes(Vec<u8>);

impl Bytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn from_base64url(s: &str) -> Result<Self, ProtocolError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| invalid_req("invalid unpadded base64url"))?;
        if URL_SAFE_NO_PAD.encode(&decoded) != s {
            return Err(invalid_req("non-canonical base64url encoding"));
        }
        Ok(Self(decoded))
    }

    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64url())
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Bytes::from_base64url(&s).map_err(de::Error::custom)
    }
}

/// Canonical CIDv1 lowercase base32 (`b` prefix, unpadded, sha2-256 32-byte digest) (§3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cid(String);

impl Cid {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let bytes = s.as_bytes();
        if bytes.len() < 2 || bytes[0] != b'b' {
            return Err(invalid_req(
                "CID must be CIDv1 lowercase base32 with 'b' prefix",
            ));
        }
        if !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(invalid_req("CID contains non-base32lower characters"));
        }
        let parsed = cid::Cid::try_from(s).map_err(|_| invalid_req("invalid CID"))?;
        if parsed.version() != cid::Version::V1 {
            return Err(invalid_req("CID must be version 1"));
        }
        if parsed.hash().code() != 0x12 || parsed.hash().size() != 32 {
            return Err(invalid_req("CID must use sha2-256 with 32-byte digest"));
        }
        if parsed.to_string() != s {
            return Err(invalid_req("non-canonical CID encoding"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Multicodec code of this CID (e.g. 0x55 raw, 0x70 dag-pb, 0x71 dag-cbor).
    pub fn codec(&self) -> u64 {
        cid::Cid::try_from(self.0.as_str())
            .expect("Cid invariant guarantees valid CIDv1")
            .codec()
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Cid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Cid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Cid::parse(&s).map_err(de::Error::custom)
    }
}

fn parse_semver_numeric(s: &str) -> Result<u64, ProtocolError> {
    if s == "0" {
        return Ok(0);
    }
    let b = s.as_bytes();
    if b.is_empty() || !(b'1'..=b'9').contains(&b[0]) || !b[1..].iter().all(|c| c.is_ascii_digit())
    {
        return Err(invalid_req("invalid SemVer numeric identifier"));
    }
    s.parse::<u64>()
        .map_err(|_| invalid_req("SemVer numeric identifier overflow"))
}

fn validate_semver_ident(s: &str, allow_leading_zero_numeric: bool) -> Result<(), ProtocolError> {
    if s.is_empty() {
        return Err(invalid_req("empty SemVer identifier"));
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(invalid_req("invalid character in SemVer identifier"));
    }
    if !allow_leading_zero_numeric
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.len() > 1
        && s.starts_with('0')
    {
        return Err(invalid_req(
            "leading zero in numeric SemVer prerelease identifier",
        ));
    }
    Ok(())
}

/// Strict SemVer 2.0.0 version string (§3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemVer(String);

impl SemVer {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let (core_and_pre, build) = match s.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (s, None),
        };
        let (core, pre) = match core_and_pre.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (core_and_pre, None),
        };

        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or_else(|| invalid_req("missing SemVer major"))?;
        let minor = parts
            .next()
            .ok_or_else(|| invalid_req("missing SemVer minor"))?;
        let patch = parts
            .next()
            .ok_or_else(|| invalid_req("missing SemVer patch"))?;
        if parts.next().is_some() {
            return Err(invalid_req("too many SemVer core components"));
        }
        parse_semver_numeric(major)?;
        parse_semver_numeric(minor)?;
        parse_semver_numeric(patch)?;

        if let Some(pre) = pre {
            for ident in pre.split('.') {
                validate_semver_ident(ident, false)?;
            }
        }
        if let Some(build) = build {
            for ident in build.split('.') {
                validate_semver_ident(ident, true)?;
            }
        }

        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn major(&self) -> u64 {
        let first = self.0.split('.').next().expect("valid SemVer has major");
        first.parse().expect("valid SemVer major is u64")
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        SemVer::parse(&s).map_err(de::Error::custom)
    }
}
