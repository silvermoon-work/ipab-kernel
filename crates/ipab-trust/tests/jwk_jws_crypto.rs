//! Matrix Group C (C-1 through C-9): JWK, RFC 7638 Thumbprint & JWS Compact Verification.

mod common;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use common::{
    app_cid, assert_safe_error_message, device_id, sign_approve, sign_roster, TestKeyPair,
};
use ipab_protocol::{Bytes, ErrorCode, PublicJwk, MAX_JWS_BYTES};
use ipab_trust::{
    jwk_thumbprint, parse_public_jwk_strict, validate_public_jwk, TrustConfig, TrustStore,
    EMPTY_BARRIER_B64,
};
use tempfile::TempDir;

#[test]
fn c1_public_jwk_profile_closed_and_32_byte_x() {
    let kp = TestKeyPair::from_seed_byte(1);
    let x_b64 = URL_SAFE_NO_PAD.encode(kp.jwk.x.as_slice());

    // Valid closed JWK passes.
    let valid_json = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x_b64}"}}"#);
    let parsed = parse_public_jwk_strict(valid_json.as_bytes()).expect("valid public JWK");
    assert_eq!(parsed, kp.jwk);
    assert_eq!(validate_public_jwk(&parsed).unwrap(), kp.jwk.x.as_slice());

    // Invalid variants: private key `d`, extra metadata `use`/`kid`, wrong kty/crv, missing field, wrong types.
    let invalid_cases = [
        format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x_b64}","d":"{x_b64}"}}"#),
        format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x_b64}","use":"sig"}}"#),
        format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x_b64}","kid":"k1"}}"#),
        format!(r#"{{"kty":"EC","crv":"Ed25519","x":"{x_b64}"}}"#),
        format!(r#"{{"kty":"OKP","crv":"X25519","x":"{x_b64}"}}"#),
        format!(r#"{{"kty":"OKP","crv":"Ed448","x":"{x_b64}"}}"#),
        format!(r#"{{"kty":"OKP","x":"{x_b64}"}}"#),
        r#"{"kty":"OKP","crv":"Ed25519"}"#.to_string(),
        r#"{"kty":123,"crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#
            .to_string(),
    ];

    for raw in &invalid_cases {
        let err = parse_public_jwk_strict(raw.as_bytes())
            .expect_err(&format!("expected JWK rejection for {raw}"));
        assert_eq!(err.code(), ErrorCode::TrustInvalidCredential);
    }

    // 31-byte and 33-byte `x` must be rejected.
    let short_jwk = PublicJwk {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: Bytes::new(vec![7u8; 31]),
    };
    assert_eq!(
        validate_public_jwk(&short_jwk).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    let long_jwk = PublicJwk {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: Bytes::new(vec![7u8; 33]),
    };
    assert_eq!(
        validate_public_jwk(&long_jwk).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );
}

#[test]
fn c2_thumbprint_identity_property_order_and_uniqueness() {
    let kp1 = TestKeyPair::from_seed_byte(10);
    let kp2 = TestKeyPair::from_seed_byte(11);
    let x1 = URL_SAFE_NO_PAD.encode(kp1.jwk.x.as_slice());

    // Different JSON property orderings yield identical RFC 7638 thumbprints.
    let jwk_a = parse_public_jwk_strict(
        format!(r#"{{"x":"{x1}","kty":"OKP","crv":"Ed25519"}}"#).as_bytes(),
    )
    .unwrap();
    let jwk_b = parse_public_jwk_strict(
        format!(r#"{{"crv":"Ed25519","x":"{x1}","kty":"OKP"}}"#).as_bytes(),
    )
    .unwrap();

    let id_a = jwk_thumbprint(&jwk_a).unwrap();
    let id_b = jwk_thumbprint(&jwk_b).unwrap();
    assert_eq!(id_a, id_b);
    assert_eq!(id_a, kp1.key_id);
    assert_eq!(id_a.decode_bytes().unwrap().len(), 32);
    // Fingerprint is SHA-256 digest, never the raw public key bytes.
    assert_ne!(id_a.as_str(), x1);

    let id_2 = jwk_thumbprint(&kp2.jwk).unwrap();
    assert_ne!(id_a, id_2);
}

#[test]
fn c3_canonical_base64url_rejects_padding_standard_alphabet_and_nonzero_trailing_bits() {
    let root = TestKeyPair::from_seed_byte(20);
    let dev_a = TestKeyPair::from_seed_byte(21);
    let id_a = device_id(1);
    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    let valid_roster = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    let parts: Vec<&str> = valid_roster.split('.').collect();
    assert_eq!(parts.len(), 3);

    // Padded base64url signature.
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let padded_sig = URL_SAFE.encode(&sig_bytes);
    let jws_padded = format!("{}.{}.{}", parts[0], parts[1], padded_sig);
    assert_eq!(
        store.install_raw(&jws_padded).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Standard base64 alphabet (+ /).
    let std_sig = STANDARD.encode(&sig_bytes).replace('=', "");
    if std_sig != parts[2] {
        let jws_std = format!("{}.{}.{}", parts[0], parts[1], std_sig);
        assert_eq!(
            store.install_raw(&jws_std).unwrap_err().code(),
            ErrorCode::TrustInvalidCredential
        );
    }

    // Nonzero unused final bits in signature (64 bytes -> 86 base64url chars; last char has 4 unused bits).
    let mut bad_sig_chars: Vec<u8> = parts[2].as_bytes().to_vec();
    let last = *bad_sig_chars.last().unwrap();
    // Flip bit 0 of the 6-bit value by picking a neighboring base64url char with different low bit.
    *bad_sig_chars.last_mut().unwrap() = if last == b'A' { b'B' } else { b'A' };
    // Ensure decoded bytes could match or differ; specifically test nonzero low bit on valid encoding:
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let idx = alphabet.iter().position(|&c| c == last).unwrap();
    let noncanonical_idx = idx ^ 0x01; // flip lowest discarded bit (within the 4 trailing zero bits)
    *bad_sig_chars.last_mut().unwrap() = alphabet[noncanonical_idx];
    let noncanonical_sig = String::from_utf8(bad_sig_chars).unwrap();
    let jws_noncanon = format!("{}.{}.{}", parts[0], parts[1], noncanonical_sig);
    assert_eq!(
        store.install_raw(&jws_noncanon).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Whitespace inside segment.
    let jws_ws = format!(" {}.{}.{}", parts[0], parts[1], parts[2]);
    assert_eq!(
        store.install_raw(&jws_ws).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );
}

#[test]
fn c4_compact_envelope_and_64kib_size_boundary() {
    let root = TestKeyPair::from_seed_byte(30);
    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    // Malformed compact envelopes -> trust.invalidCredential (422).
    let malformed = [
        "",
        "onlyone",
        "two.parts",
        "a.b.c.d",
        ".payload.sig",
        "header..sig",
        "header.payload.",
        "header..sig", // detached payload
    ];
    for raw in malformed {
        let err = store.install_raw(raw).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::TrustInvalidCredential,
            "expected invalidCredential for `{raw}`"
        );
        assert_eq!(err.http_status(), 422);
    }

    let header = serde_json::json!({
        "alg": "EdDSA",
        "kid": root.key_id.as_str(),
        "typ": "ipab-roster-v1+jws"
    })
    .to_string();
    let payload = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "1",
        "epoch": "1",
        "members": []
    })
    .to_string();
    for size in [MAX_JWS_BYTES - 1, MAX_JWS_BYTES, MAX_JWS_BYTES + 1] {
        let mut exact = None;
        for header_padding in 0..3 {
            let padded_header = format!("{header}{}", " ".repeat(header_padding));
            let fixed = URL_SAFE_NO_PAD.encode(&padded_header).len() + 86 + 2;
            let payload_bytes = (size - fixed) * 3 / 4;
            for length in payload_bytes..=payload_bytes + 2 {
                let padded_payload = format!("{payload}{}", " ".repeat(length - payload.len()));
                if fixed + URL_SAFE_NO_PAD.encode(&padded_payload).len() == size {
                    exact = Some(root.sign_jws_json(&padded_header, &padded_payload));
                    break;
                }
            }
            if exact.is_some() {
                break;
            }
        }
        let signed = exact.expect("construct exact compact JWS boundary");
        assert_eq!(signed.len(), size);
        if size <= MAX_JWS_BYTES {
            store
                .install_raw(&signed)
                .expect("boundary credential accepted");
        } else {
            let err = store.install_raw(&signed).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ProtocolTooLarge);
            assert_eq!(err.http_status(), 413);
        }
    }

    // Oversized signed credential (> 64 KiB) -> protocol.tooLarge (413).
    let oversized = format!(
        "eyJhbGciOiJFZERTQSJ9.{}.{}",
        "A".repeat(MAX_JWS_BYTES),
        "A".repeat(86)
    );
    assert!(oversized.len() > MAX_JWS_BYTES);
    let err = store.install_raw(&oversized).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err.http_status(), 413);

    let err_apply = store.apply_raw(&oversized).unwrap_err();
    assert_eq!(err_apply.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err_apply.http_status(), 413);
}

#[test]
fn c5_closed_protected_header_rejects_extra_headers_and_alg_negotiation() {
    let root = TestKeyPair::from_seed_byte(40);
    let dev_a = TestKeyPair::from_seed_byte(41);
    let id_a = device_id(1);
    let cid = app_cid(1);

    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    let valid_roster_payload = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "1",
        "epoch": "1",
        "members": [{"deviceId": id_a.as_str(), "key": dev_a.jwk}]
    })
    .to_string();

    let disallowed_headers = [
        serde_json::json!({"alg": "none", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws"}),
        serde_json::json!({"alg": "ES256", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws"}),
        serde_json::json!({"alg": "eddsa", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-decision-v1+jws"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "IPAB-ROSTER-V1+JWS"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "cty": "json"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "crit": ["exp"]}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "b64": false}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "jwk": root.jwk}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "jku": "https://example.invalid/jwks"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str(), "typ": "ipab-roster-v1+jws", "x5u": "https://example.invalid/cert"}),
        serde_json::json!({"alg": "EdDSA", "kid": root.key_id.as_str()}), // missing typ
    ];

    for h in &disallowed_headers {
        let signed = root.sign_jws_json(&h.to_string(), &valid_roster_payload);
        let err = store.install_raw(&signed).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::TrustInvalidCredential,
            "header {h} must be rejected"
        );
    }

    // Install a valid roster, then try applying a Roster JWS to `trust.apply` (swapped typ).
    let valid_roster = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    store.install_raw(&valid_roster).expect("install valid");
    assert_eq!(
        store.apply_raw(&valid_roster).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Try installing a Decision JWS via `trust.install` (swapped typ).
    let valid_decision = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    assert_eq!(
        store.install_raw(&valid_decision).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );
}

#[test]
fn c6_strict_signed_json_rejects_duplicate_keys_bom_and_unknown_fields() {
    let root = TestKeyPair::from_seed_byte(50);
    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    let valid_header = serde_json::json!({
        "alg": "EdDSA",
        "kid": root.key_id.as_str(),
        "typ": "ipab-roster-v1+jws"
    })
    .to_string();

    // Duplicate key in payload (literal and escaped).
    let dup_payload = format!(
        r#"{{"root":"{r}","generation":"1","generation":"1","epoch":"1","members":[]}}"#,
        r = root.key_id.as_str()
    );
    let dup_escaped = format!(
        r#"{{"root":"{r}","generation":"1","\u0067eneration":"1","epoch":"1","members":[]}}"#,
        r = root.key_id.as_str()
    );
    // UTF-8 BOM prefix on payload.
    let bom_payload = format!(
        "\u{FEFF}{{\"root\":\"{r}\",\"generation\":\"1\",\"epoch\":\"1\",\"members\":[]}}",
        r = root.key_id.as_str()
    );
    // Unknown field in payload.
    let unknown_field = format!(
        r#"{{"root":"{r}","generation":"1","epoch":"1","members":[],"extra":true}}"#,
        r = root.key_id.as_str()
    );
    // Non-object JSON payload.
    let array_payload = "[]".to_string();

    for payload in [
        dup_payload,
        dup_escaped,
        bom_payload,
        unknown_field,
        array_payload,
    ] {
        let jws = root.sign_jws_json(&valid_header, &payload);
        let err = store.install_raw(&jws).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TrustInvalidCredential);
    }

    // Invalid UTF-8 in payload segment.
    let h_b64 = URL_SAFE_NO_PAD.encode(valid_header.as_bytes());
    let bad_utf8_p_b64 = URL_SAFE_NO_PAD.encode([0xff, 0xfe, 0xfd]);
    let bad_utf8_jws = root.sign_raw_segments(&h_b64, &bad_utf8_p_b64);
    assert_eq!(
        store.install_raw(&bad_utf8_jws).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // State remains completely unchanged.
    let auth = store.inspect().unwrap();
    assert_eq!(auth.generation.get(), 0);
    assert_eq!(auth.roster, None);
}

#[test]
fn c7_original_signing_input_accepts_reordered_whitespace_and_rejects_mutation() {
    let root = TestKeyPair::from_seed_byte(60);
    let dev_a = TestKeyPair::from_seed_byte(61);
    let id_a = device_id(1);
    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    // Non-JCS JSON with unusual key order, whitespace, and unicode-escaped ASCII letter.
    let header_non_jcs = format!(
        "{{ \"typ\" : \"ipab-roster-v1+jws\" , \"kid\" : \"{}\", \"alg\" : \"EdDSA\" }}",
        root.key_id.as_str()
    );
    let payload_non_jcs = format!(
        "{{ \"members\" : [ {{ \"key\": {{ \"x\": \"{}\", \"crv\": \"Ed25519\", \"kty\": \"OKP\" }}, \"deviceId\": \"{}\" }} ], \"epoch\": \"1\", \"\\u0067eneration\": \"1\", \"root\": \"{}\" }}",
        URL_SAFE_NO_PAD.encode(dev_a.jwk.x.as_slice()),
        id_a.as_str(),
        root.key_id.as_str()
    );

    let signed = root.sign_jws_json(&header_non_jcs, &payload_non_jcs);
    let auth = store
        .install_raw(&signed)
        .expect("original-byte signature must verify without JSON reordering");
    assert_eq!(
        auth.roster.as_ref().map(|s| s.as_str()),
        Some(signed.as_str())
    );

    // Mutate payload whitespace without re-signing -> trust.invalidSignature (403).
    let parts: Vec<&str> = signed.split('.').collect();
    let reencoded_payload = URL_SAFE_NO_PAD.encode(payload_non_jcs.replace(" : ", ":").as_bytes());
    let mutated = format!("{}.{}.{}", parts[0], reencoded_payload, parts[2]);
    let err = store.install_raw(&mutated).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustInvalidSignature);
    assert_eq!(err.http_status(), 403);
}

#[test]
fn c8_signature_and_chain_verification_boundaries() {
    let root = TestKeyPair::from_seed_byte(70);
    let wrong_root = TestKeyPair::from_seed_byte(71);
    let dev_a = TestKeyPair::from_seed_byte(72);
    let dev_unknown = TestKeyPair::from_seed_byte(73);
    let id_a = device_id(1);
    let cid = app_cid(7);

    let tmp = TempDir::new().unwrap();
    let store = TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone()))
        .expect("open");

    // 1. Roster signed by wrong root key (matching configured root in header/payload).
    let header_ok =
        serde_json::json!({"alg":"EdDSA","kid":root.key_id.as_str(),"typ":"ipab-roster-v1+jws"})
            .to_string();
    let payload_ok = serde_json::json!({"root":root.key_id.as_str(),"generation":"1","epoch":"1","members":[{"deviceId":id_a.as_str(),"key":dev_a.jwk}]}).to_string();
    let bad_sig_roster = wrong_root.sign_jws_json(&header_ok, &payload_ok);
    assert_eq!(
        store.install_raw(&bad_sig_roster).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // 2. Roster with wrong `kid` vs configured root (signed by wrong_root).
    let wrong_kid_roster = sign_roster(&wrong_root, 1, 1, &[(&id_a, &dev_a)]);
    assert_eq!(
        store.install_raw(&wrong_kid_roster).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // 3. Roster with mismatched `kid` != `payload.root` -> trust.invalidCredential.
    let mismatch_hdr = serde_json::json!({"alg":"EdDSA","kid":wrong_root.key_id.as_str(),"typ":"ipab-roster-v1+jws"}).to_string();
    let mismatch_roster = root.sign_jws_json(&mismatch_hdr, &payload_ok);
    assert_eq!(
        store.install_raw(&mismatch_roster).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Install valid roster.
    let valid_roster = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    store.install_raw(&valid_roster).expect("install");

    // 4. Cold root key CANNOT sign a Decision (even with a genuine Ed25519 signature).
    let root_signed_decision =
        sign_approve(&root, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    assert_eq!(
        store.apply_raw(&root_signed_decision).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // 5. Absent/unknown hot issuer fails with trust.invalidSignature (403).
    let unknown_decision = sign_approve(
        &dev_unknown,
        &root.key_id,
        1,
        &cid,
        None,
        1,
        EMPTY_BARRIER_B64,
    );
    assert_eq!(
        store.apply_raw(&unknown_decision).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // 6. Decision with wrong payload `root` fails with trust.invalidSignature.
    let wrong_root_decision = sign_approve(
        &dev_a,
        &wrong_root.key_id,
        1,
        &cid,
        None,
        1,
        EMPTY_BARRIER_B64,
    );
    assert_eq!(
        store.apply_raw(&wrong_root_decision).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // 7. Truncated (63-byte) signature -> trust.invalidCredential (422).
    let valid_dec = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    let parts: Vec<&str> = valid_dec.split('.').collect();
    let short_sig = URL_SAFE_NO_PAD.encode([0u8; 63]);
    let bad_len = format!("{}.{}.{}", parts[0], parts[1], short_sig);
    assert_eq!(
        store.apply_raw(&bad_len).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );
}

#[test]
fn c9_credential_payload_profile_and_safe_error_diagnostics() {
    let root = TestKeyPair::from_seed_byte(80);
    let dev_a = TestKeyPair::from_seed_byte(81);
    let id_a = device_id(1);
    let cid = app_cid(8);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("secret-host-path-trust");
    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).expect("open");
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .expect("install");

    let dec_hdr = serde_json::json!({
        "alg": "EdDSA",
        "kid": dev_a.key_id.as_str(),
        "typ": "ipab-decision-v1+jws"
    })
    .to_string();

    let bad_payloads = [
        // Numeric counter instead of canonical decimal string.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":1}),
        // Zero counter.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":"0"}),
        // Leading zero counter.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":"01"}),
        // Overflow U64 counter.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":"18446744073709551616"}),
        // Approve missing barrier.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"approve","counter":"1"}),
        // Approve with 31-byte barrier.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"approve","counter":"1","barrier":URL_SAFE_NO_PAD.encode([1u8;31])}),
        // Approve with 33-byte barrier.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"approve","counter":"1","barrier":URL_SAFE_NO_PAD.encode([1u8;33])}),
        // Revoke carrying approval-only `barrier`.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":"1","barrier":EMPTY_BARRIER_B64}),
        // Decision carrying `generation`.
        serde_json::json!({"root":root.key_id.as_str(),"epoch":"1","generation":"1","appCid":cid.as_str(),"deviceId":null,"action":"revoke","counter":"1"}),
    ];

    let x_b64 = URL_SAFE_NO_PAD.encode(root.jwk.x.as_slice());
    let dir_str = trust_dir.to_string_lossy().to_string();

    for payload in &bad_payloads {
        let jws = dev_a.sign_jws_json(&dec_hdr, &payload.to_string());
        let err = store.apply_raw(&jws).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::TrustInvalidCredential,
            "payload {payload} must fail invalidCredential"
        );
        assert_safe_error_message(&err.message, &[&dir_str, &x_b64, &jws]);
    }

    // Valid U64::MAX counter succeeds.
    let max_counter = sign_approve(
        &dev_a,
        &root.key_id,
        1,
        &cid,
        None,
        u64::MAX,
        EMPTY_BARRIER_B64,
    );
    assert!(
        store
            .apply_raw(&max_counter)
            .expect("u64::MAX valid")
            .changed
    );
}
