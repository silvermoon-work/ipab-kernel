//! Strict Ed25519 public JWK, RFC 7638 thumbprint, and RFC 7515/8037 JWS Compact verifier.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use ipab_protocol::json::from_slice_strict;
use ipab_protocol::{
    parse_decision_jws, Bytes, Decision, Header, JwsTyp, KeyId, ParsedJws, PublicJwk, Roster,
    Signed, MAX_JWS_BYTES, MAX_ROSTER_MEMBERS,
};
use sha2::{Digest, Sha256};

use crate::error::{TrustError, TrustResult};

/// Validate a closed Ed25519 public JWK and return its raw 32-byte public key.
pub fn validate_public_jwk(jwk: &PublicJwk) -> TrustResult<[u8; 32]> {
    jwk.validate()
        .map_err(|_| TrustError::invalid_credential("invalid Ed25519 public JWK"))?;
    let bytes: [u8; 32] = jwk
        .x
        .as_slice()
        .try_into()
        .map_err(|_| TrustError::invalid_credential("Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| TrustError::invalid_credential("invalid Ed25519 public key point"))?;
    Ok(bytes)
}

/// Parse and strictly validate a closed Ed25519 public JWK from UTF-8 JSON bytes.
pub fn parse_public_jwk_strict(json_bytes: &[u8]) -> TrustResult<PublicJwk> {
    let jwk: PublicJwk = from_slice_strict(json_bytes)
        .map_err(|_| TrustError::invalid_credential("invalid Ed25519 public JWK JSON"))?;
    validate_public_jwk(&jwk)?;
    Ok(jwk)
}

/// Compute the RFC 7638 SHA-256 JWK thumbprint (`KeyId`) of a validated Ed25519 public JWK.
pub fn jwk_thumbprint(jwk: &PublicJwk) -> TrustResult<KeyId> {
    let bytes = validate_public_jwk(jwk)?;
    let x_b64 = URL_SAFE_NO_PAD.encode(bytes);
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    KeyId::parse(&URL_SAFE_NO_PAD.encode(digest))
        .map_err(|_| TrustError::invalid_credential("failed to encode JWK thumbprint"))
}

/// Verify an Ed25519 signature over the exact original ASCII JWS signing input.
pub fn verify_ed25519(
    public_key: &PublicJwk,
    signing_input: &[u8],
    signature: &[u8],
) -> TrustResult<()> {
    let key_bytes = validate_public_jwk(public_key)?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| TrustError::invalid_credential("invalid Ed25519 public key"))?;
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| TrustError::invalid_credential("Ed25519 signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(signing_input, &sig)
        .map_err(|_| TrustError::invalid_signature("Ed25519 signature verification failed"))
}

fn split_compact_jws(raw_jws: &str) -> TrustResult<(&str, &str, &str)> {
    if raw_jws.len() > MAX_JWS_BYTES {
        return Err(TrustError::too_large(
            "signed credential exceeds 64 KiB limit",
        ));
    }
    let mut parts = raw_jws.split('.');
    let h = parts
        .next()
        .ok_or_else(|| TrustError::invalid_credential("malformed compact JWS"))?;
    let p = parts
        .next()
        .ok_or_else(|| TrustError::invalid_credential("malformed compact JWS"))?;
    let sig = parts
        .next()
        .ok_or_else(|| TrustError::invalid_credential("malformed compact JWS"))?;
    if parts.next().is_some() || h.is_empty() || p.is_empty() || sig.is_empty() {
        return Err(TrustError::invalid_credential("malformed compact JWS"));
    }
    Ok((h, p, sig))
}

/// Parse, structurally validate, and cryptographically verify a raw compact Roster JWS
/// against the configured cold root key.
pub fn parse_and_verify_roster_jws(
    raw_jws: &str,
    root_key: &PublicJwk,
    root_id: &KeyId,
) -> TrustResult<ParsedJws<Roster>> {
    let (h_b64, p_b64, sig_b64) = split_compact_jws(raw_jws)?;
    let compact = Signed::parse(raw_jws)
        .map_err(|_| TrustError::invalid_credential("malformed compact JWS"))?;
    let h_bytes = Bytes::from_base64url(h_b64)
        .map_err(|_| TrustError::invalid_credential("invalid base64url in JWS header"))?;
    let p_bytes = Bytes::from_base64url(p_b64)
        .map_err(|_| TrustError::invalid_credential("invalid base64url in JWS payload"))?;
    let signature = Bytes::from_base64url(sig_b64)
        .map_err(|_| TrustError::invalid_credential("invalid base64url in JWS signature"))?;
    if signature.len() != 64 {
        return Err(TrustError::invalid_credential(
            "Ed25519 JWS signature must be 64 bytes",
        ));
    }

    let header: Header = from_slice_strict(h_bytes.as_slice())
        .map_err(|_| TrustError::invalid_credential("invalid JWS protected header"))?;
    if header.typ != JwsTyp::Roster {
        return Err(TrustError::invalid_credential("expected Roster JWS typ"));
    }

    let payload: Roster = from_slice_strict(p_bytes.as_slice())
        .map_err(|_| TrustError::invalid_credential("invalid Roster JWS payload"))?;
    if header.kid != payload.root {
        return Err(TrustError::invalid_credential(
            "Roster header kid must match payload root",
        ));
    }
    if payload.members.len() > MAX_ROSTER_MEMBERS {
        return Err(TrustError::too_large(
            "Roster exceeds maximum of 128 members",
        ));
    }
    payload
        .validate()
        .map_err(|_| TrustError::invalid_credential("invalid Roster payload"))?;

    for member in &payload.members {
        validate_public_jwk(&member.key)?;
        if jwk_thumbprint(&member.key)? == *root_id {
            return Err(TrustError::invalid_credential(
                "Roster members must not include the cold root key",
            ));
        }
    }

    if header.kid != *root_id || payload.root != *root_id {
        return Err(TrustError::invalid_signature(
            "Roster signer does not match configured root",
        ));
    }

    let signing_input = format!("{h_b64}.{p_b64}");
    verify_ed25519(root_key, signing_input.as_bytes(), signature.as_slice())?;

    Ok(ParsedJws {
        header,
        payload,
        signature,
        signing_input,
        compact,
    })
}

/// Parse and structurally validate a raw compact Decision JWS without cryptographic verification.
pub fn parse_decision_jws_raw(raw_jws: &str) -> TrustResult<ParsedJws<Decision>> {
    if raw_jws.len() > MAX_JWS_BYTES {
        return Err(TrustError::too_large(
            "signed credential exceeds 64 KiB limit",
        ));
    }
    let compact = Signed::parse(raw_jws)
        .map_err(|_| TrustError::invalid_credential("malformed compact JWS"))?;
    parse_decision_jws(&compact)
        .map_err(|_| TrustError::invalid_credential("invalid Decision JWS credential"))
}

/// Cryptographically verify a parsed Decision JWS against the issuer's current hot key.
pub fn verify_decision_jws(
    parsed: &ParsedJws<Decision>,
    issuer_key: &PublicJwk,
) -> TrustResult<()> {
    verify_ed25519(
        issuer_key,
        parsed.signing_input.as_bytes(),
        parsed.signature.as_slice(),
    )
}
