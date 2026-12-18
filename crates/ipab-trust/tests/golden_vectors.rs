//! Golden vector verification covering ALL 32 locked vectors in `spec/golden-vectors/trust-jws.json`.

mod common;

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use ipab_protocol::{Bytes, Detail, ErrorCode, KeyId, PublicJwk, U64};
use ipab_trust::{
    canonicalize_json_digest, compute_barrier_with_jcs, jwk_thumbprint, RevocationEntry,
    TrustConfig, TrustStore,
};
use serde_json::Value;
use tempfile::TempDir;

const TRUST_JWS_JSON: &str = include_str!("../../../spec/golden-vectors/trust-jws.json");

fn load_suite() -> Value {
    serde_json::from_str(TRUST_JWS_JSON).expect("valid trust-jws.json")
}

fn vectors_by_id(suite: &Value) -> HashMap<String, &Value> {
    let mut map = HashMap::new();
    for v in suite["vectors"].as_array().expect("vectors array") {
        let id = v["id"].as_str().expect("vector id").to_string();
        assert!(
            map.insert(id.clone(), v).is_none(),
            "duplicate vector id {id}"
        );
    }
    map
}

fn parse_jwk_from_key_vector(v: &Value) -> PublicJwk {
    serde_json::from_value(v["expected"]["jwk"].clone()).expect("valid expected jwk")
}

#[test]
fn golden_suite_envelope_and_exact_32_vector_inventory() {
    let suite = load_suite();
    assert_eq!(suite["schemaVersion"].as_u64(), Some(1));
    assert_eq!(suite["specVersion"].as_str(), Some("1.0.0"));
    assert_eq!(suite["suite"].as_str(), Some("trust-jws"));

    let vectors = suite["vectors"].as_array().expect("vectors array");
    assert_eq!(
        vectors.len(),
        32,
        "expected exactly 32 locked trust vectors"
    );

    let mut ids = HashSet::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for v in vectors {
        let id = v["id"].as_str().expect("id");
        assert!(ids.insert(id), "duplicate vector id {id}");
        let kind = v["input"]["kind"].as_str().expect("kind");
        *counts.entry(kind).or_default() += 1;
    }

    assert_eq!(counts.get("key"), Some(&4));
    assert_eq!(counts.get("roster"), Some(&11));
    assert_eq!(counts.get("decision"), Some(&11));
    assert_eq!(counts.get("barrier"), Some(&5));
    assert_eq!(counts.get("jcs"), Some(&1));
}

#[test]
fn golden_all_4_key_vectors_jwk_and_rfc7638_thumbprints() {
    let suite = load_suite();
    let mut checked = 0usize;

    for v in suite["vectors"].as_array().unwrap() {
        if v["input"]["kind"].as_str() != Some("key") {
            continue;
        }
        let id = v["id"].as_str().unwrap();
        let seed_hex = v["input"]["seedHex"].as_str().unwrap();
        let seed_bytes = hex::decode(seed_hex).expect("valid seedHex");
        let seed: [u8; 32] = seed_bytes.try_into().expect("32-byte seed");
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();

        let derived_jwk = PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: Bytes::new(pub_bytes.to_vec()),
        };

        let expected_jwk = parse_jwk_from_key_vector(v);
        assert_eq!(derived_jwk, expected_jwk, "derived JWK mismatch for {id}");

        let expected_kid = v["expected"]["keyId"].as_str().unwrap();
        let actual_kid = jwk_thumbprint(&derived_jwk).expect("thumbprint must succeed");
        assert_eq!(actual_kid.as_str(), expected_kid, "KeyId mismatch for {id}");
        checked += 1;
    }

    assert_eq!(checked, 4);
}

#[test]
fn golden_all_5_barrier_vectors_jcs_and_sha256_digests() {
    let suite = load_suite();
    let mut checked = 0usize;

    for v in suite["vectors"].as_array().unwrap() {
        if v["input"]["kind"].as_str() != Some("barrier") {
            continue;
        }
        let id = v["id"].as_str().unwrap();
        let parse_list = |arr: &Value| -> Vec<RevocationEntry> {
            arr.as_array()
                .unwrap()
                .iter()
                .map(|pair| {
                    let p = pair.as_array().unwrap();
                    let issuer = KeyId::parse(p[0].as_str().unwrap()).unwrap();
                    let counter = U64::parse(p[1].as_str().unwrap()).unwrap();
                    RevocationEntry::new(issuer, counter)
                })
                .collect()
        };

        let g = parse_list(&v["input"]["G"]);
        let l = parse_list(&v["input"]["L"]);

        let (actual_jcs, actual_digest) =
            compute_barrier_with_jcs(&g, &l).expect("barrier computation must succeed");
        let expected_jcs = v["expected"]["jcs"].as_str().unwrap();
        let expected_digest = v["expected"]["digestBase64Url"].as_str().unwrap();

        assert_eq!(actual_jcs, expected_jcs, "JCS mismatch for {id}");
        assert_eq!(
            URL_SAFE_NO_PAD.encode(actual_digest.as_slice()),
            expected_digest,
            "digest mismatch for {id}"
        );
        assert_eq!(actual_digest.len(), 32);
        checked += 1;
    }

    assert_eq!(checked, 5);
}

#[test]
fn golden_jcs_utf16_vector() {
    let suite = load_suite();
    let by_id = vectors_by_id(&suite);
    let v = by_id["jcs-utf16"];

    let (actual_jcs, actual_digest) =
        canonicalize_json_digest(&v["input"]["value"]).expect("JCS canonicalization must succeed");
    assert_eq!(actual_jcs, v["expected"]["jcs"].as_str().unwrap());
    assert_eq!(
        URL_SAFE_NO_PAD.encode(actual_digest.as_slice()),
        v["expected"]["digestBase64Url"].as_str().unwrap()
    );
    assert_eq!(actual_digest.len(), 32);
}

#[test]
fn golden_all_11_roster_vectors() {
    let suite = load_suite();
    let by_id = vectors_by_id(&suite);
    let mut checked = 0usize;

    for v in suite["vectors"].as_array().unwrap() {
        if v["input"]["kind"].as_str() != Some("roster") {
            continue;
        }
        let id = v["id"].as_str().unwrap();
        let root_ref = v["input"]["rootKeyIdRef"].as_str().unwrap();
        let root_jwk = parse_jwk_from_key_vector(by_id[root_ref]);

        let tmp = TempDir::new().unwrap();
        let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root_jwk))
            .expect("open trust store");

        let mut expected_current_auth = None;
        if let Some(prev_id) = v["input"]["previousRosterId"].as_str() {
            let prev_jws = by_id[prev_id]["input"]["jws"].as_str().unwrap();
            let auth = store
                .install_raw(prev_jws)
                .unwrap_or_else(|e| panic!("prerequisite roster {prev_id} for {id} failed: {e}"));
            expected_current_auth = Some(auth);
        }

        let jws = v["input"]["jws"].as_str().unwrap();
        let res = store.install_raw(jws);

        if v["expected"]["valid"].as_bool().unwrap() {
            let auth = res.unwrap_or_else(|e| panic!("expected valid roster {id}, got err: {e}"));
            assert_eq!(auth.roster.as_ref().map(|s| s.as_str()), Some(jws));
            let inspected = store.inspect().expect("inspect after valid install");
            assert_eq!(inspected, auth, "inspect must match install for {id}");
        } else {
            let err = res.expect_err(&format!("expected invalid roster {id}"));
            let expected_code = ErrorCode::parse(v["expected"]["errorCode"].as_str().unwrap())
                .expect("valid errorCode");
            assert_eq!(err.code(), expected_code, "errorCode mismatch for {id}");
            assert_eq!(err.http_status(), expected_code.http_status());

            if matches!(
                expected_code,
                ErrorCode::TrustGenerationConflict | ErrorCode::TrustEpochConflict
            ) {
                let prev = expected_current_auth.expect("conflict must have current authority");
                assert_eq!(
                    err.detail(),
                    Some(&Detail::Authority {
                        generation: prev.generation,
                        epoch: prev.epoch,
                    }),
                    "conflict detail must carry current local authority for {id}"
                );
            }
        }
        checked += 1;
    }

    assert_eq!(checked, 11);
}

#[test]
fn golden_all_11_decision_vectors() {
    let suite = load_suite();
    let by_id = vectors_by_id(&suite);
    let root_jwk = parse_jwk_from_key_vector(by_id["key-root"]);
    let mut checked = 0usize;

    for v in suite["vectors"].as_array().unwrap() {
        if v["input"]["kind"].as_str() != Some("decision") {
            continue;
        }
        let id = v["id"].as_str().unwrap();
        let tmp = TempDir::new().unwrap();
        let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root_jwk.clone()))
            .expect("open trust store");

        let roster_id = v["input"]["rosterId"].as_str().unwrap();
        let roster_jws = by_id[roster_id]["input"]["jws"].as_str().unwrap();
        let installed_auth = store
            .install_raw(roster_jws)
            .unwrap_or_else(|e| panic!("install roster {roster_id} for {id} failed: {e}"));

        // Apply ONLY listed priorDecisionIds in order (never transitive prerequisites).
        for prior in v["input"]["priorDecisionIds"].as_array().unwrap() {
            let prior_id = prior.as_str().unwrap();
            let prior_jws = by_id[prior_id]["input"]["jws"].as_str().unwrap();
            store
                .apply_raw(prior_jws)
                .unwrap_or_else(|e| panic!("prior decision {prior_id} for {id} failed: {e}"));
        }

        let jws = v["input"]["jws"].as_str().unwrap();
        let res = store.apply_raw(jws);

        if v["expected"]["valid"].as_bool().unwrap() {
            let resp = res.unwrap_or_else(|e| panic!("expected valid decision {id}, got: {e}"));
            let expected_changed = v["expected"]["changed"].as_bool().unwrap();
            assert_eq!(
                resp.changed, expected_changed,
                "changed flag mismatch for {id}"
            );
        } else {
            let err = res.expect_err(&format!("expected invalid decision {id}"));
            let expected_code = ErrorCode::parse(v["expected"]["errorCode"].as_str().unwrap())
                .expect("valid errorCode");
            assert_eq!(err.code(), expected_code, "errorCode mismatch for {id}");
            assert_eq!(err.http_status(), expected_code.http_status());

            match expected_code {
                ErrorCode::TrustEpochConflict => {
                    assert_eq!(
                        err.detail(),
                        Some(&Detail::Authority {
                            generation: installed_auth.generation,
                            epoch: installed_auth.epoch,
                        }),
                        "epochConflict must carry current local authority for {id}"
                    );
                }
                ErrorCode::TrustCounterConflict => {
                    assert_eq!(
                        err.detail(),
                        None,
                        "counterConflict must have detail: null for {id}"
                    );
                }
                _ => {}
            }
        }
        checked += 1;
    }

    assert_eq!(checked, 11);
}
