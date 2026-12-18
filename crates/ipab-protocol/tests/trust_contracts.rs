//! Phase 1 TDD tests: Trust domain wire contracts (T01–T12).

mod common;

use common::*;
use ipab_protocol::*;

#[test]
fn t01_key_id_signed_and_public_jwk() {
    let kid = KeyId::parse(KEY_ID_ROOT).unwrap();
    assert_eq!(kid.decode_bytes().unwrap().len(), 32);

    // Wrong decoded length (e.g. 1 byte) rejected.
    assert!(KeyId::parse("AA").is_err());

    let jwk_json = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{JWK_X_A}"}}"#);
    let jwk: PublicJwk = from_str_strict(&jwk_json).unwrap();
    assert!(jwk.validate().is_ok());

    // Reject private key `d`, extra keys, wrong kty/crv, wrong x length.
    for bad in [
        format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{JWK_X_A}","d":"{JWK_X_B}"}}"#),
        format!(r#"{{"kty":"OKP","crv":"Ed448","x":"{JWK_X_A}"}}"#),
        format!(r#"{{"kty":"EC","crv":"Ed25519","x":"{JWK_X_A}"}}"#),
        r#"{"kty":"OKP","crv":"Ed25519","x":"AA"}"#.to_string(),
    ] {
        assert!(
            from_str_strict::<PublicJwk>(&bad)
                .and_then(|j| j.validate().map(|_| j))
                .is_err(),
            "should reject JWK {bad}"
        );
    }
}

#[test]
fn t02_header_and_jws_structural_bounds() {
    let signed = Signed::parse(JWS_ROSTER_INITIAL).unwrap();
    let parsed = parse_roster_jws(&signed).unwrap();
    assert_eq!(parsed.header.alg, "EdDSA");
    assert_eq!(parsed.header.typ, JwsTyp::Roster);
    assert_eq!(parsed.header.kid.as_str(), KEY_ID_ROOT);
    assert_eq!(parsed.signature.len(), 64);
    assert_eq!(parsed.compact.as_str(), JWS_ROSTER_INITIAL);

    // Wrong context: passing a Roster JWS to parse_decision_jws must fail.
    assert!(parse_decision_jws(&signed).is_err());

    // JWS exceeding 64 KiB rejected.
    let huge = format!("a.{}.b", "A".repeat(MAX_JWS_BYTES));
    assert!(Signed::parse(&huge).is_err());

    // Must have exactly 3 non-empty segments.
    for bad in ["a.b", "a.b.c.d", ".b.c", "a..c", "a.b."] {
        assert!(Signed::parse(bad).is_err(), "should reject JWS {bad:?}");
    }
}

#[test]
fn t03_member_and_roster_invariants() {
    let signed = Signed::parse(JWS_ROSTER_INITIAL).unwrap();
    let parsed = parse_roster_jws(&signed).unwrap();
    assert!(parsed.payload.validate().is_ok());

    let mk_member = |id: &str, x: &str| Member {
        device_id: Id::parse(id).unwrap(),
        key: PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: Bytes::from_base64url(x).unwrap(),
        },
    };

    // Empty roster is structurally valid when 1 <= epoch <= generation.
    let empty_roster = Roster {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        generation: U64::MAX,
        epoch: U64::new(1),
        members: vec![],
    };
    assert!(empty_roster.validate().is_ok());

    // epoch > generation or epoch == 0 rejected.
    assert!(Roster {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        generation: U64::new(1),
        epoch: U64::new(2),
        members: vec![],
    }
    .validate()
    .is_err());
    assert!(Roster {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        generation: U64::new(1),
        epoch: U64::new(0),
        members: vec![],
    }
    .validate()
    .is_err());

    // Out-of-order deviceIds rejected.
    assert!(Roster {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        generation: U64::new(1),
        epoch: U64::new(1),
        members: vec![mk_member(UUID_V4_B, JWK_X_B), mk_member(UUID_V4_A, JWK_X_A)],
    }
    .validate()
    .is_err());

    // Duplicate deviceId or duplicate key rejected.
    assert!(Roster {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        generation: U64::new(1),
        epoch: U64::new(1),
        members: vec![mk_member(UUID_V4_A, JWK_X_A), mk_member(UUID_V4_B, JWK_X_A)],
    }
    .validate()
    .is_err());
}

#[test]
fn t04_subject_and_decision_variants() {
    let signed = Signed::parse(JWS_DECISION_APPROVE).unwrap();
    let parsed = parse_decision_jws(&signed).unwrap();
    assert!(parsed.payload.validate().is_ok());
    assert_eq!(parsed.payload.device_id, None);
    assert!(matches!(
        parsed.payload.action,
        DecisionAction::Approve { .. }
    ));

    // Zero counter rejected.
    assert!(Decision {
        root: KeyId::parse(KEY_ID_ROOT).unwrap(),
        epoch: U64::new(1),
        app_cid: Cid::parse(CID_DIR_UTF8).unwrap(),
        device_id: None,
        action: DecisionAction::Revoke { counter: U64::ZERO },
    }
    .validate()
    .is_err());

    // Barrier on revoke or missing barrier on approve rejected.
    let bad_revoke = format!(
        r#"{{"root":"{KEY_ID_ROOT}","epoch":"1","appCid":"{CID_DIR_UTF8}","deviceId":null,"action":"revoke","counter":"1","barrier":"{BARRIER_EMPTY}"}}"#
    );
    assert!(from_str_strict::<Decision>(&bad_revoke).is_err());

    let bad_approve = format!(
        r#"{{"root":"{KEY_ID_ROOT}","epoch":"1","appCid":"{CID_DIR_UTF8}","deviceId":null,"action":"approve","counter":"1"}}"#
    );
    assert!(from_str_strict::<Decision>(&bad_approve).is_err());
}

#[test]
fn t05_authority_and_trust_inspect() {
    let req: TrustInspectRequest = from_str_strict("{}").unwrap();
    assert_eq!(to_string_canonical(&req).unwrap(), "{}");

    let no_roster: Authority = from_str_strict(&format!(
        r#"{{"root":"{KEY_ID_ROOT}","generation":"0","epoch":"0","roster":null}}"#
    ))
    .unwrap();
    assert!(no_roster.validate().is_ok());

    let installed: Authority = from_str_strict(&format!(
        r#"{{"root":"{KEY_ID_ROOT}","generation":"1","epoch":"1","roster":"{JWS_ROSTER_INITIAL}"}}"#
    ))
    .unwrap();
    assert!(installed.validate().is_ok());

    // Mismatched outer generation vs signed Roster payload rejected.
    let mismatched: Authority = from_str_strict(&format!(
        r#"{{"root":"{KEY_ID_ROOT}","generation":"9","epoch":"1","roster":"{JWS_ROSTER_INITIAL}"}}"#
    ))
    .unwrap();
    assert!(mismatched.validate().is_err());
}

#[test]
fn t06_trust_install_request() {
    let header = format!(r#"{{"alg":"EdDSA","kid":"{KEY_ID_A}","typ":"ipab-roster-v1+jws"}}"#);
    let (_, rest) = JWS_ROSTER_INITIAL.split_once('.').unwrap();
    let mismatch = Signed::parse(&format!(
        "{}.{rest}",
        Bytes::new(header.into_bytes()).to_base64url()
    ))
    .unwrap();
    assert_eq!(
        parse_roster_jws(&mismatch).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );
    let req: TrustInstallRequest =
        from_str_strict(&format!(r#"{{"roster":"{JWS_ROSTER_INITIAL}"}}"#)).unwrap();
    assert_eq!(req.roster.as_str(), JWS_ROSTER_INITIAL);
}

#[test]
fn t07_verdict_and_trust_evaluate() {
    let req: TrustEvaluateRequest = from_str_strict(&format!(
        r#"{{"appCid":"{CID_DIR_UTF8}","deviceId":"{UUID_V4_A}"}}"#
    ))
    .unwrap();
    assert_eq!(req.device_id.as_str(), UUID_V4_A);

    // Null deviceId is NOT allowed for trust.evaluate.
    assert!(from_str_strict::<TrustEvaluateRequest>(&format!(
        r#"{{"appCid":"{CID_DIR_UTF8}","deviceId":null}}"#
    ))
    .is_err());

    for trusted in [true, false] {
        let v: Verdict = from_str_strict(&format!(
            r#"{{"trusted":{trusted},"epoch":"1","barrier":"{BARRIER_EMPTY}"}}"#
        ))
        .unwrap();
        assert!(v.validate().is_ok());
        assert_eq!(v.trusted, trusted);
    }
}

#[test]
fn t08_trust_apply_requires_signed_jws() {
    let req: TrustApplyRequest =
        from_str_strict(&format!(r#"{{"decision":"{JWS_DECISION_APPROVE}"}}"#)).unwrap();
    assert_eq!(req.decision.as_str(), JWS_DECISION_APPROVE);

    // Reject naked boolean or unsigned structured Decision object.
    assert!(from_str_strict::<TrustApplyRequest>(r#"{"trusted":true}"#).is_err());
    assert!(from_str_strict::<TrustApplyRequest>(&format!(
        r#"{{"decision":{{"root":"{KEY_ID_ROOT}","epoch":"1","appCid":"{CID_DIR_UTF8}","deviceId":null,"action":"revoke","counter":"1"}}}}"#
    ))
    .is_err());

    let resp: TrustApplyResponse = from_str_strict(r#"{"changed":false}"#).unwrap();
    assert!(!resp.changed);
}

#[test]
fn t09_evidence_and_trust_list_pagination() {
    let req: TrustListRequest = from_str_strict(&format!(
        r#"{{"appCid":"{CID_DIR_UTF8}","deviceId":null,"after":null,"limit":16}}"#
    ))
    .unwrap();
    assert!(req.validate().is_ok());

    for bad_limit in [0u32, 17] {
        let bad = TrustListRequest {
            app_cid: Cid::parse(CID_DIR_UTF8).unwrap(),
            device_id: None,
            after: None,
            limit: UInt::new(bad_limit),
        };
        assert!(bad.validate().is_err());
    }

    // Empty page and 32 records from 16 issuers both valid Evidence shapes.
    let empty: Evidence =
        from_str_strict(r#"{"epoch":"1","records":[],"next":null,"revision":"0"}"#).unwrap();
    assert!(empty.records.is_empty());

    let records32 = vec![Signed::parse(JWS_DECISION_APPROVE).unwrap(); 32];
    let full = Evidence {
        epoch: U64::new(1),
        records: records32,
        next: Some(KeyId::parse(KEY_ID_B).unwrap()),
        revision: U64::new(99),
    };
    let round_trip: Evidence = from_str_strict(&to_string_canonical(&full).unwrap()).unwrap();
    assert_eq!(round_trip.records.len(), 32);
    assert!(round_trip.validate_for(&req).is_err());
    let mut page = Evidence {
        records: vec![Signed::parse(JWS_DECISION_APPROVE).unwrap()],
        next: Some(KeyId::parse(KEY_ID_A).unwrap()),
        ..empty
    };
    page.validate_for(&req).unwrap();
    page.next = Some(KeyId::parse(KEY_ID_B).unwrap());
    assert!(page.validate_for(&req).is_err());
    page.next = None;
    page.records[0] = Signed::parse(JWS_ROSTER_INITIAL).unwrap();
    assert!(page.validate_for(&req).is_err());
}

#[test]
fn t10_trust_wire_distinctions() {
    // Distinct U64 string fields (generation, epoch, counter, revision) and global vs targeted scope.
    let global_json = format!(
        r#"{{"root":"{KEY_ID_ROOT}","epoch":"5","appCid":"{CID_DIR_UTF8}","deviceId":null,"action":"revoke","counter":"18446744073709551615"}}"#
    );
    let targeted_json = format!(
        r#"{{"root":"{KEY_ID_ROOT}","epoch":"5","appCid":"{CID_DIR_UTF8}","deviceId":"{UUID_V4_A}","action":"revoke","counter":"18446744073709551615"}}"#
    );
    let g: Decision = from_str_strict(&global_json).unwrap();
    let t: Decision = from_str_strict(&targeted_json).unwrap();
    assert_eq!(g.device_id, None);
    assert_eq!(t.device_id.as_ref().unwrap().as_str(), UUID_V4_A);
    assert_ne!(g, t);
}

#[test]
fn t11_credential_rejection_classification() {
    // Structural JWS failures map to trust.invalidCredential (422), not trust.invalidSignature (403).
    let wrong_context = Signed::parse(JWS_ROSTER_INITIAL).unwrap();
    let err = parse_decision_jws(&wrong_context).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustInvalidCredential);
    assert_eq!(err.http_status(), 422);

    assert_eq!(ErrorCode::TrustInvalidSignature.http_status(), 403);
    assert_eq!(ErrorCode::TrustGenerationConflict.http_status(), 409);
    assert_eq!(ErrorCode::TrustEpochConflict.http_status(), 409);
    assert_eq!(ErrorCode::TrustCounterConflict.http_status(), 409);
}

#[test]
fn t12_trust_runtime_limit_constants() {
    assert_eq!(MAX_ROSTER_MEMBERS, 128);
    assert_eq!(MAX_JWS_BYTES, 64 * 1024);
    assert_eq!(MAX_TRUST_LIST_ISSUERS, 16);
}
