//! RFC 8785 JSON Canonicalization Scheme (JCS) helpers.

use ipab_protocol::Bytes;
use sha2::{Digest, Sha256};

use crate::error::{TrustError, TrustResult};

/// Canonicalize a JSON value into an RFC 8785 JCS UTF-8 string.
pub fn canonicalize_json(value: &serde_json::Value) -> TrustResult<String> {
    serde_json_canonicalizer::to_string(value)
        .map_err(|_| TrustError::invalid_credential("failed to canonicalize JSON value"))
}

/// Canonicalize a JSON value with RFC 8785 JCS and compute its 32-byte SHA-256 digest.
pub fn canonicalize_json_digest(value: &serde_json::Value) -> TrustResult<(String, Bytes)> {
    let jcs = canonicalize_json(value)?;
    let digest = Sha256::digest(jcs.as_bytes());
    Ok((jcs, Bytes::new(digest.to_vec())))
}
