//! Shared deterministic cryptographic and fixture helpers for `ipab-trust` TDD tests.

#![allow(dead_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use ipab_protocol::{Bytes, Cid, Id, KeyId, Member, PublicJwk, U64};
use sha2::{Digest, Sha256};

/// Deterministic Ed25519 test keypair derived from a 32-byte seed.
#[derive(Clone)]
pub struct TestKeyPair {
    signing: SigningKey,
    pub jwk: PublicJwk,
    pub key_id: KeyId,
}

impl TestKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();
        let x_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
        let jwk = PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: Bytes::new(pub_bytes.to_vec()),
        };
        let thumbprint_input = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
        let digest = Sha256::digest(thumbprint_input.as_bytes());
        let key_id = KeyId::parse(&URL_SAFE_NO_PAD.encode(digest)).expect("valid 32-byte KeyId");
        Self {
            signing,
            jwk,
            key_id,
        }
    }

    pub fn from_seed_byte(tag: u8) -> Self {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = tag.wrapping_mul(31).wrapping_add(i as u8);
        }
        Self::from_seed(seed)
    }

    /// Sign arbitrary JSON strings for header and payload using Ed25519 over `b64(h).b64(p)`.
    pub fn sign_jws_json(&self, header_json: &str, payload_json: &str) -> String {
        let h_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        self.sign_raw_segments(&h_b64, &p_b64)
    }

    /// Sign pre-encoded base64url header and payload segments.
    pub fn sign_raw_segments(&self, h_b64: &str, p_b64: &str) -> String {
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.signing.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{sig_b64}")
    }
}

/// Deterministic valid UUIDv4 device ID.
pub fn device_id(n: u64) -> Id {
    let s = format!("00000000-0000-4000-8000-{n:012x}");
    Id::parse(&s).expect("valid UUIDv4")
}

/// Deterministic valid CIDv1 (dag-pb, sha2-256, base32lower).
pub fn app_cid(seed: u64) -> Cid {
    let digest = Sha256::digest(format!("ipab-trust-test-app-{seed}").as_bytes());
    let mh = multihash::Multihash::<64>::wrap(0x12, &digest).expect("valid sha2-256 multihash");
    let raw = cid::Cid::new_v1(0x70, mh);
    Cid::parse(&raw.to_string()).expect("valid ABI Cid")
}

/// Construct a signed compact Roster JWS.
pub fn sign_roster(
    root: &TestKeyPair,
    generation: u64,
    epoch: u64,
    members: &[(&Id, &TestKeyPair)],
) -> String {
    let mut sorted: Vec<Member> = members
        .iter()
        .map(|(id, kp)| Member {
            device_id: (*id).clone(),
            key: kp.jwk.clone(),
        })
        .collect();
    sorted.sort_by(|a, b| a.device_id.as_str().cmp(b.device_id.as_str()));

    let header = serde_json::json!({
        "alg": "EdDSA",
        "kid": root.key_id.as_str(),
        "typ": "ipab-roster-v1+jws"
    });
    let payload = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": generation.to_string(),
        "epoch": epoch.to_string(),
        "members": sorted
    });
    root.sign_jws_json(&header.to_string(), &payload.to_string())
}

/// Construct a signed compact Approve Decision JWS.
pub fn sign_approve(
    issuer: &TestKeyPair,
    root_id: &KeyId,
    epoch: u64,
    cid: &Cid,
    target: Option<&Id>,
    counter: u64,
    barrier_b64: &str,
) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA",
        "kid": issuer.key_id.as_str(),
        "typ": "ipab-decision-v1+jws"
    });
    let payload = serde_json::json!({
        "root": root_id.as_str(),
        "epoch": epoch.to_string(),
        "appCid": cid.as_str(),
        "deviceId": target.map(|d| d.as_str()),
        "action": "approve",
        "counter": counter.to_string(),
        "barrier": barrier_b64
    });
    issuer.sign_jws_json(&header.to_string(), &payload.to_string())
}

/// Construct a signed compact Revoke Decision JWS.
pub fn sign_revoke(
    issuer: &TestKeyPair,
    root_id: &KeyId,
    epoch: u64,
    cid: &Cid,
    target: Option<&Id>,
    counter: u64,
) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA",
        "kid": issuer.key_id.as_str(),
        "typ": "ipab-decision-v1+jws"
    });
    let payload = serde_json::json!({
        "root": root_id.as_str(),
        "epoch": epoch.to_string(),
        "appCid": cid.as_str(),
        "deviceId": target.map(|d| d.as_str()),
        "action": "revoke",
        "counter": counter.to_string()
    });
    issuer.sign_jws_json(&header.to_string(), &payload.to_string())
}

/// Independent reference calculation of `B(G, L)` for building test approval barriers.
pub fn expected_barrier_b64(global: &[(&KeyId, u64)], targeted: &[(&KeyId, u64)]) -> String {
    let mut g: Vec<(&str, String)> = global
        .iter()
        .map(|(k, c)| (k.as_str(), c.to_string()))
        .collect();
    g.sort_by(|a, b| a.0.cmp(b.0));

    let mut l: Vec<(&str, String)> = targeted
        .iter()
        .map(|(k, c)| (k.as_str(), c.to_string()))
        .collect();
    l.sort_by(|a, b| a.0.cmp(b.0));

    let val = serde_json::json!([
        g.into_iter()
            .map(|(k, c)| [k, c.as_str()].map(str::to_string))
            .collect::<Vec<_>>(),
        l.into_iter()
            .map(|(k, c)| [k, c.as_str()].map(str::to_string))
            .collect::<Vec<_>>()
    ]);
    let jcs = serde_json::to_string(&val).expect("serialize barrier array");
    let digest = Sha256::digest(jcs.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Assert that an error message does not leak host paths, key material, or raw payloads.
pub fn assert_safe_error_message(message: &str, forbidden_substrings: &[&str]) {
    assert!(!message.is_empty(), "error message should not be empty");
    for secret in forbidden_substrings {
        if !secret.is_empty() {
            assert!(
                !message.contains(secret),
                "error message leaked sensitive substring `{secret}`: {message}"
            );
        }
    }
}

/// Convenience helper for `U64::new`.
pub fn u64_val(n: u64) -> U64 {
    U64::new(n)
}
