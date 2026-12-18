//! Phase 1 TDD tests: Error Envelope, Detail variants (F01–F08), and all 35 ErrorCode mappings (E01–E35).

mod common;

use common::*;
use ipab_protocol::*;

// ---------------------------------------------------------------------------
// F01–F08: Failure Envelope & Detail Contracts
// ---------------------------------------------------------------------------

#[test]
fn f01_failure_envelope_and_required_detail_pairing() {
    let f = Failure::new(ErrorCode::ProtocolInvalidRequest, "bad input", None);
    assert!(f.validate().is_ok());
    let wire = to_string_canonical(&f).unwrap();
    assert_eq!(
        wire,
        r#"{"error":{"code":"protocol.invalidRequest","message":"bad input","detail":null}}"#
    );
    assert_eq!(from_str_strict::<Failure>(&wire).unwrap(), f);

    // Reject flattened errors, missing error/detail, extra keys, unknown code.
    for bad in [
        r#"{"code":"protocol.invalidRequest","message":"x","detail":null}"#,
        r#"{"error":{"code":"protocol.invalidRequest","message":"x"}}"#,
        r#"{"error":{"code":"protocol.invalidRequest","message":"x","detail":null},"extra":1}"#,
        r#"{"error":{"code":"unknown.code","message":"x","detail":null}}"#,
    ] {
        assert!(
            from_str_strict::<Failure>(bad).is_err(),
            "should reject {bad}"
        );
    }

    // E10–E12, E14–E16 MUST fail validation when detail is null or wrong kind.
    for code in [
        ErrorCode::ContentHeadConflict,
        ErrorCode::ContentPathConflict,
        ErrorCode::ContentIncomplete,
        ErrorCode::EventsInvalidCursor,
        ErrorCode::TrustGenerationConflict,
        ErrorCode::TrustEpochConflict,
    ] {
        assert!(
            Failure::new(code, "conflict", None).validate().is_err(),
            "{code:?} must require its specific Detail variant"
        );
        assert!(
            Failure::new(
                code,
                "conflict",
                Some(Detail::Field {
                    pointer: JsonPointer::parse("/x").unwrap(),
                })
            )
            .validate()
            .is_err(),
            "{code:?} must reject wrong Detail kind"
        );
    }
}

#[test]
fn f02_detail_null_is_explicit() {
    assert!(Failure::new(
        ErrorCode::KernelBusy,
        "busy",
        Some(Detail::Missing { cids: vec![] })
    )
    .validate()
    .is_err());
    assert!(!ErrorCode::parse("secret-input")
        .unwrap_err()
        .message
        .contains("secret-input"));
    assert!(from_str_strict::<Failure>(
        r#"{"error":{"code":"kernel.busy","message":"busy","detail":{}}}"#
    )
    .is_err());
    assert!(
        from_str_strict::<Failure>(r#"{"error":{"code":"kernel.busy","message":"busy"}}"#).is_err()
    );
}

#[test]
fn f03_detail_field_rfc6901_pointer() {
    for good in ["", "/", "/a/b", "/a~0b/c~1d", "/0"] {
        let p = JsonPointer::parse(good).unwrap();
        assert_eq!(p.as_str(), good);
    }
    for bad in ["a", "a/b", "/~", "/~2", "/a~b"] {
        assert!(
            JsonPointer::parse(bad).is_err(),
            "should reject pointer {bad:?}"
        );
    }

    let d: Detail = from_str_strict(r#"{"kind":"field","pointer":"/target/path"}"#).unwrap();
    assert!(matches!(d, Detail::Field { .. }));
}

#[test]
fn f04_detail_head() {
    let d: Detail =
        from_str_strict(&format!(r#"{{"kind":"head","actual":"{CID_DIR_UTF8}"}}"#)).unwrap();
    let f = Failure::new(ErrorCode::ContentHeadConflict, "head mismatch", Some(d));
    assert!(f.validate().is_ok());

    assert!(from_str_strict::<Detail>(r#"{"kind":"head","actual":null}"#).is_err());
}

#[test]
fn f05_detail_path() {
    let d_null: Detail = from_str_strict(r#"{"kind":"path","index":0,"actual":null}"#).unwrap();
    assert!(
        Failure::new(ErrorCode::ContentPathConflict, "path", Some(d_null))
            .validate()
            .is_ok()
    );

    let d_cid: Detail = from_str_strict(&format!(
        r#"{{"kind":"path","index":3,"actual":"{CID_FILE_1}"}}"#
    ))
    .unwrap();
    assert!(matches!(d_cid, Detail::Path { .. }));

    assert!(from_str_strict::<Detail>(r#"{"kind":"path","index":-1,"actual":null}"#).is_err());
    assert!(from_str_strict::<Detail>(r#"{"kind":"path","index":0}"#).is_err());
}

#[test]
fn f06_detail_missing_64_cid_cap() {
    let cid = Cid::parse(CID_FILE_1).unwrap();
    for count in [0usize, 1, 64] {
        let f = Failure::new(
            ErrorCode::ContentIncomplete,
            "missing blocks",
            Some(Detail::Missing {
                cids: vec![cid.clone(); count],
            }),
        );
        assert!(f.validate().is_ok());
    }
    let too_many = Failure::new(
        ErrorCode::ContentIncomplete,
        "missing blocks",
        Some(Detail::Missing {
            cids: vec![cid; 65],
        }),
    );
    assert!(too_many.validate().is_err());
}

#[test]
fn f07_detail_cursor() {
    let d: Detail = from_str_strict(&format!(
        r#"{{"kind":"cursor","earliest":"{CURSOR_0}","current":"{CURSOR_100}"}}"#
    ))
    .unwrap();
    assert!(Failure::new(ErrorCode::EventsInvalidCursor, "gap", Some(d))
        .validate()
        .is_ok());
}

#[test]
fn f08_detail_authority() {
    let d: Detail =
        from_str_strict(r#"{"kind":"authority","generation":"0","epoch":"0"}"#).unwrap();
    assert!(
        Failure::new(ErrorCode::TrustGenerationConflict, "gen", Some(d.clone()))
            .validate()
            .is_ok()
    );
    assert!(
        Failure::new(ErrorCode::TrustEpochConflict, "epoch", Some(d))
            .validate()
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// E01–E35: Exhaustive 35 ErrorCode ↔ HTTP Status Mapping
// ---------------------------------------------------------------------------

#[test]
fn e01_through_e35_exhaustive_error_code_mapping() {
    let expected: [(ErrorCode, &str, u16); 35] = [
        (
            ErrorCode::ProtocolInvalidRequest,
            "protocol.invalidRequest",
            400,
        ),
        (
            ErrorCode::ProtocolInvalidRange,
            "protocol.invalidRange",
            400,
        ),
        (
            ErrorCode::TrustInvalidSignature,
            "trust.invalidSignature",
            403,
        ),
        (ErrorCode::TrustUntrusted, "trust.untrusted", 403),
        (
            ErrorCode::ProtocolUnknownRoute,
            "protocol.unknownRoute",
            404,
        ),
        (ErrorCode::ContentNotFound, "content.notFound", 404),
        (ErrorCode::SessionNotFound, "session.notFound", 404),
        (ErrorCode::ProtocolWrongMethod, "protocol.wrongMethod", 405),
        (ErrorCode::ProtocolTimeout, "protocol.timeout", 408),
        (ErrorCode::ContentHeadConflict, "content.headConflict", 409),
        (ErrorCode::ContentPathConflict, "content.pathConflict", 409),
        (ErrorCode::ContentIncomplete, "content.incomplete", 409),
        (ErrorCode::SessionNotRunning, "session.notRunning", 409),
        (ErrorCode::EventsInvalidCursor, "events.invalidCursor", 409),
        (
            ErrorCode::TrustGenerationConflict,
            "trust.generationConflict",
            409,
        ),
        (ErrorCode::TrustEpochConflict, "trust.epochConflict", 409),
        (
            ErrorCode::TrustCounterConflict,
            "trust.counterConflict",
            409,
        ),
        (ErrorCode::ProtocolTooLarge, "protocol.tooLarge", 413),
        (
            ErrorCode::ProtocolUnsupportedMedia,
            "protocol.unsupportedMedia",
            415,
        ),
        (
            ErrorCode::ContentUnsatisfiedRange,
            "content.unsatisfiedRange",
            416,
        ),
        (ErrorCode::ContentWrongKind, "content.wrongKind", 422),
        (ErrorCode::ContentInvalidGraph, "content.invalidGraph", 422),
        (
            ErrorCode::ContentDigestMismatch,
            "content.digestMismatch",
            422,
        ),
        (
            ErrorCode::SessionInvalidProgram,
            "session.invalidProgram",
            422,
        ),
        (
            ErrorCode::SessionInvalidOffset,
            "session.invalidOffset",
            422,
        ),
        (
            ErrorCode::TrustInvalidCredential,
            "trust.invalidCredential",
            422,
        ),
        (
            ErrorCode::ProtocolHeadersTooLarge,
            "protocol.headersTooLarge",
            431,
        ),
        (ErrorCode::KernelInternalError, "kernel.internalError", 500),
        (ErrorCode::StorageFailure, "storage.failure", 500),
        (ErrorCode::SessionStartFailed, "session.startFailed", 502),
        (
            ErrorCode::SessionChannelFailed,
            "session.channelFailed",
            502,
        ),
        (ErrorCode::KernelBusy, "kernel.busy", 503),
        (ErrorCode::TrustUnavailable, "trust.unavailable", 503),
        (ErrorCode::SessionTimeout, "session.timeout", 504),
        (ErrorCode::StorageFull, "storage.full", 507),
    ];

    assert_eq!(ErrorCode::ALL.len(), 35);
    let mut seen_names = std::collections::HashSet::new();

    for (code, wire, status) in expected {
        assert!((400..600).contains(&status), "no 2xx failure mapping");
        assert!(seen_names.insert(wire), "duplicate wire name {wire}");
        assert_eq!(code.as_str(), wire);
        assert_eq!(code.http_status(), status);
        assert_eq!(ErrorCode::parse(wire).unwrap(), code);

        let json = to_string_canonical(&code).unwrap();
        assert_eq!(json, format!("\"{wire}\""));
        assert_eq!(from_str_strict::<ErrorCode>(&json).unwrap(), code);
    }

    assert!(ErrorCode::parse("protocol.unknown").is_err());
    assert!(ErrorCode::parse("PROTOCOL.INVALIDREQUEST").is_err());
}
