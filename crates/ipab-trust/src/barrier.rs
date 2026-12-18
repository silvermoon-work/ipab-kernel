//! Causal revocation barrier `B(G, L)` over RFC 8785 JCS (§7.3).

use ipab_protocol::{Bytes, KeyId, U64};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::TrustResult;
use crate::jcs::canonicalize_json;

/// Canonical empty barrier `B([], [])` encoded as unpadded base64url (§7.3).
pub const EMPTY_BARRIER_B64: &str = "ZD1UNxBCluIdkG7LFbLJatJ48gz8SvU7Ertgab2FNyY";

/// A single revocation watermark `(issuer_key_id, latest_counter)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    pub issuer: KeyId,
    pub counter: U64,
}

impl RevocationEntry {
    pub fn new(issuer: KeyId, counter: U64) -> Self {
        Self { issuer, counter }
    }
}

fn sorted_entries_value(entries: &[RevocationEntry]) -> Value {
    let mut sorted: Vec<&RevocationEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.issuer.as_str().cmp(b.issuer.as_str()));
    Value::Array(
        sorted
            .into_iter()
            .map(|entry| {
                Value::Array(vec![
                    Value::String(entry.issuer.as_str().to_string()),
                    Value::String(entry.counter.get().to_string()),
                ])
            })
            .collect(),
    )
}

/// Build the canonical RFC 8785 JCS UTF-8 string for `[G, L]`.
pub fn barrier_jcs(
    global: &[RevocationEntry],
    targeted: &[RevocationEntry],
) -> TrustResult<String> {
    let value = Value::Array(vec![
        sorted_entries_value(global),
        sorted_entries_value(targeted),
    ]);
    canonicalize_json(&value)
}

/// Compute the 32-byte causal revocation barrier `B(G, L) = SHA-256(UTF8(JCS([G, L])))`.
pub fn compute_barrier(
    global: &[RevocationEntry],
    targeted: &[RevocationEntry],
) -> TrustResult<Bytes> {
    let (_, digest) = compute_barrier_with_jcs(global, targeted)?;
    Ok(digest)
}

/// Compute both the canonical JCS string and 32-byte SHA-256 digest for `B(G, L)`.
pub fn compute_barrier_with_jcs(
    global: &[RevocationEntry],
    targeted: &[RevocationEntry],
) -> TrustResult<(String, Bytes)> {
    let jcs = barrier_jcs(global, targeted)?;
    let digest = Sha256::digest(jcs.as_bytes());
    Ok((jcs, Bytes::new(digest.to_vec())))
}
