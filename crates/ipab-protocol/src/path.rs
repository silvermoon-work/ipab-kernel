//! ABI §§2.2, 3, 4.1 path validation, bundle-relative paths, and GET target query decoding.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use unicode_normalization::is_nfc;

use crate::cursor::Target;
use crate::error::{ErrorCode, ProtocolError};
use crate::primitives::Cid;
use crate::{
    MAX_BUNDLE_PATH_UTF16_UNITS, MAX_PATH_BYTES, MAX_PATH_SEGMENTS, MAX_PATH_SEGMENT_BYTES,
};

fn invalid_path(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// Validated ABI tree path (§3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path(String);

impl Path {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        if s == "/" {
            return Ok(Self("/".to_string()));
        }
        if !s.starts_with('/') {
            return Err(invalid_path("Path must start with '/'"));
        }
        if s.ends_with('/') {
            return Err(invalid_path("non-root Path must not end with '/'"));
        }
        if s.len() > MAX_PATH_BYTES {
            return Err(invalid_path("Path exceeds 4096 UTF-8 bytes"));
        }
        let mut count = 0usize;
        for seg in s[1..].split('/') {
            count += 1;
            if count > MAX_PATH_SEGMENTS {
                return Err(invalid_path("Path exceeds 256 segments"));
            }
            validate_path_segment(seg)?;
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Logical path segments (empty for `/`).
    pub fn segments(&self) -> Vec<&str> {
        if self.is_root() {
            Vec::new()
        } else {
            self.0[1..].split('/').collect()
        }
    }

    /// Returns true if `self` is a strict ancestor of `other` on segment boundaries.
    pub fn is_ancestor_of(&self, other: &Path) -> bool {
        if self.0 == other.0 {
            return false;
        }
        if self.is_root() {
            return true;
        }
        other.0.starts_with(&self.0) && other.0.as_bytes().get(self.0.len()) == Some(&b'/')
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Path {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Path {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Path::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Validate a single logical directory entry / path segment (§3).
pub fn validate_path_segment(segment: &str) -> Result<(), ProtocolError> {
    if segment.is_empty() || segment.len() > MAX_PATH_SEGMENT_BYTES {
        return Err(invalid_path("path segment must be 1..=255 UTF-8 bytes"));
    }
    if segment == "." || segment == ".." {
        return Err(invalid_path("path segment cannot be '.' or '..'"));
    }
    for ch in segment.chars() {
        if ch == '/' || ch == '\\' || ch == '\0' || ch.is_control() {
            return Err(invalid_path("forbidden character in path segment"));
        }
    }
    if !is_nfc(segment) {
        return Err(invalid_path("path segment must be Unicode NFC"));
    }
    Ok(())
}

/// Validated bundle-relative file path (§4.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleRelativePath(String);

impl BundleRelativePath {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        if s.is_empty() || s.starts_with('/') || s.ends_with('/') {
            return Err(invalid_path("invalid bundle-relative path"));
        }
        if s.encode_utf16().count() > MAX_BUNDLE_PATH_UTF16_UNITS {
            return Err(invalid_path(
                "bundle-relative path exceeds 1024 UTF-16 code units",
            ));
        }
        let prefixed = format!("/{s}");
        let parsed = Path::parse(&prefixed)?;
        for seg in parsed.segments() {
            if seg.ends_with('.') || seg.ends_with(' ') {
                return Err(invalid_path(
                    "bundle-relative path segment must not end with '.' or space",
                ));
            }
            if seg.bytes().any(|b| {
                matches!(
                    b,
                    b':' | b'%' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b'#'
                )
            }) {
                return Err(invalid_path(
                    "forbidden character in bundle-relative path segment",
                ));
            }
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BundleRelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for BundleRelativePath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BundleRelativePath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        BundleRelativePath::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn is_lower_ancestor(a: &str, b: &str) -> bool {
    b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/')
}

/// Validate lowercase collision and ancestor constraints among bundle manifest paths
/// and `.bundle.yaml` / `.bundle-ignore` (§4.1).
pub fn validate_bundle_path_set(
    entry: &BundleRelativePath,
    type_path: &BundleRelativePath,
    preview: Option<&BundleRelativePath>,
) -> Result<(), ProtocolError> {
    let mut paths = vec![
        entry.as_str().to_lowercase(),
        type_path.as_str().to_lowercase(),
        ".bundle.yaml".to_string(),
        ".bundle-ignore".to_string(),
    ];
    if let Some(p) = preview {
        paths.push(p.as_str().to_lowercase());
    }

    for i in 0..paths.len() {
        for j in (i + 1)..paths.len() {
            let a = &paths[i];
            let b = &paths[j];
            if a == b || is_lower_ancestor(a, b) || is_lower_ancestor(b, a) {
                return Err(invalid_path(
                    "bundle paths collide or overlap on lowercase ancestor boundary",
                ));
            }
        }
    }
    Ok(())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a GET query `path` parameter once (leaving `+` literal) and validate as `Path`.
pub fn percent_decode_path_once(raw: &str) -> Result<Path, ProtocolError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(invalid_path("truncated percent-encoding in query path"));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| invalid_path("invalid hex digit in percent-encoding"))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| invalid_path("invalid hex digit in percent-encoding"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            if !(bytes[i].is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&bytes[i])) {
                return Err(invalid_path("query path byte must be percent-encoded"));
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out)
        .map_err(|_| invalid_path("percent-decoded query path is not valid UTF-8"))?;
    Path::parse(&decoded)
}

/// Parse a `GET /v1/content/{file,car}` query string (`root=...&path=...`).
pub fn parse_get_target_query(query: &str) -> Result<Target, ProtocolError> {
    if query.is_empty() {
        return Err(invalid_path("missing required query parameters"));
    }
    let mut root_raw: Option<&str> = None;
    let mut path_raw: Option<&str> = None;

    for pair in query.split('&') {
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| invalid_path("malformed query parameter"))?;
        match key {
            "root" => {
                if root_raw.is_some() {
                    return Err(invalid_path("duplicate 'root' query parameter"));
                }
                root_raw = Some(val);
            }
            "path" => {
                if path_raw.is_some() {
                    return Err(invalid_path("duplicate 'path' query parameter"));
                }
                path_raw = Some(val);
            }
            _ => return Err(invalid_path("unknown query parameter")),
        }
    }

    let root_str = root_raw.ok_or_else(|| invalid_path("missing 'root' query parameter"))?;
    let path_str = path_raw.ok_or_else(|| invalid_path("missing 'path' query parameter"))?;

    let root = if root_str == "head" {
        None
    } else {
        Some(Cid::parse(root_str)?)
    };
    let path = percent_decode_path_once(path_str)?;

    Ok(Target { root, path })
}
