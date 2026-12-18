//! Phase 1 TDD tests: Session domain wire contracts (S01–S13).

mod common;

use common::*;
use ipab_protocol::*;

#[test]
fn invalid_log_span_and_session_table_order() {
    let window = LogWindow {
        first: U64::ZERO,
        next: U64::ZERO,
        end: U64::new(262145),
        data: Bytes::new(vec![]),
        cursor: Cursor::parse(CURSOR_0).unwrap(),
    };
    assert!(window.validate().is_err());
    let window = LogWindow {
        first: U64::new(u64::MAX - 1),
        next: U64::MAX,
        end: U64::MAX,
        data: Bytes::new(vec![0xff]),
        ..window
    };
    let mut request = SessionReadLogsRequest {
        session_id: Id::parse(UUID_V4_A).unwrap(),
        offset: Some(U64::ZERO),
        limit: UInt::new(1),
    };
    window.validate_for(&request).unwrap();
    request.offset = Some(U64::MAX);
    assert!(window.validate_for(&request).is_err());
    let old = LogWindow {
        first: U64::ZERO,
        next: U64::ZERO,
        end: U64::ZERO,
        data: Bytes::new(vec![]),
        cursor: window.cursor.clone(),
    };
    assert_eq!(
        old.validate_for(&request).unwrap_err().code(),
        ErrorCode::SessionInvalidOffset
    );
    let process = |id| Process {
        session_id: Id::parse(id).unwrap(),
        app_cid: Cid::parse(CID_DIR_UTF8).unwrap(),
        argv: vec![],
        started_at: Time::parse(TIME_VALID).unwrap(),
        state: State::Running,
    };
    let mut list = SessionListResponse {
        processes: vec![process(UUID_V4_B), process(UUID_V4_A)],
        cursor: window.cursor,
    };
    assert!(from_str_strict::<SessionListResponse>(&to_string_canonical(&list).unwrap()).is_err());
    list.processes.reverse();
    assert!(from_str_strict::<SessionListResponse>(&to_string_canonical(&list).unwrap()).is_ok());
}

#[test]
fn s01_exit_state_process_and_snapshot_unions() {
    for (json, expected) in [
        (
            r#"{"kind":"code","code":0}"#,
            Exit::Code { code: UInt::new(0) },
        ),
        (
            r#"{"kind":"signal","signal":9}"#,
            Exit::Signal {
                signal: UInt::new(9),
            },
        ),
        (r#"{"kind":"killed"}"#, Exit::Killed),
        (r#"{"kind":"unknown"}"#, Exit::Unknown),
    ] {
        let parsed: Exit = from_str_strict(json).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(to_string_canonical(&parsed).unwrap(), json);
    }

    // Reject mixed/invalid Exit variants.
    assert!(from_str_strict::<Exit>(r#"{"kind":"killed","code":1}"#).is_err());
    assert!(from_str_strict::<Exit>(r#"{"kind":"code"}"#).is_err());
    assert!(from_str_strict::<Exit>(r#"{"kind":"other"}"#).is_err());

    // All 3 State variants.
    assert_eq!(
        from_str_strict::<State>(r#"{"kind":"running"}"#).unwrap(),
        State::Running
    );
    assert_eq!(
        from_str_strict::<State>(r#"{"kind":"stopping"}"#).unwrap(),
        State::Stopping
    );
    let exited_json = format!(
        r#"{{"kind":"exited","endedAt":"{TIME_VALID}","exit":{{"kind":"code","code":0}}}}"#
    );
    assert!(from_str_strict::<State>(&exited_json).is_ok());
    assert!(from_str_strict::<State>(r#"{"kind":"exited"}"#).is_err());
    assert!(
        from_str_strict::<State>(&format!(r#"{{"kind":"running","endedAt":"{TIME_VALID}"}}"#))
            .is_err()
    );

    let snap_json = format!(
        r#"{{"process":{{"sessionId":"{UUID_V4_C}","appCid":"{CID_DIR_UTF8}","argv":["--flag","val"],"startedAt":"{TIME_VALID}","state":{{"kind":"running"}}}},"cursor":"{CURSOR_42}"}}"#
    );
    let snap: Snapshot = from_str_strict(&snap_json).unwrap();
    assert_eq!(snap.process.argv, vec!["--flag", "val"]);
    assert_eq!(snap.cursor.sequence().get(), 42);
}

#[test]
fn s02_session_start_closed_request_and_exact_argv() {
    let req: SessionStartRequest = from_str_strict(&format!(
        r#"{{"appCid":"{CID_DIR_UTF8}","argv":["a","b",""]}}"#
    ))
    .unwrap();
    assert!(req.validate().is_ok());
    assert_eq!(req.argv, vec!["a", "b", ""]);

    // Reject undeclared fields (env, workdir, target, interpreter).
    for extra in [
        format!(r#"{{"appCid":"{CID_DIR_UTF8}","argv":[],"env":{{}}}}"#),
        format!(r#"{{"appCid":"{CID_DIR_UTF8}","argv":[],"workdir":"/"}}"#),
        format!(r#"{{"appCid":"{CID_DIR_UTF8}","argv":[],"target":{{"root":null,"path":"/"}}}}"#),
        format!(r#"{{"appCid":"{CID_DIR_UTF8}","argv":[],"interpreter":"node"}}"#),
    ] {
        assert!(
            from_str_strict::<SessionStartRequest>(&extra).is_err(),
            "should reject {extra}"
        );
    }
}

#[test]
fn s03_argv_limits() {
    // Empty argv and empty string argument are valid.
    assert!(validate_argv(&[]).is_ok());
    assert!(validate_argv(&["".to_string()]).is_ok());

    // NUL byte rejected.
    assert!(validate_argv(&["bad\0arg".to_string()]).is_err());

    // 256 items valid, 257 invalid.
    assert!(validate_argv(&vec!["x".to_string(); 256]).is_ok());
    assert!(validate_argv(&vec!["x".to_string(); 257]).is_err());

    // Total UTF-8 content: 8192 bytes valid, 8193 invalid (including multibyte).
    assert!(validate_argv(&["a".repeat(8192)]).is_ok());
    assert!(validate_argv(&["a".repeat(8193)]).is_err());
    // 2048 * 4 = 8192 UTF-8 bytes (valid), + 1 byte = 8193 (invalid).
    assert!(validate_argv(&["😀".repeat(2048)]).is_ok());
    assert!(validate_argv(&[format!("{}a", "😀".repeat(2048))]).is_err());

    // Escape-heavy compact JSON > 9216 bytes even when raw UTF-8 <= 8192 bytes.
    // Each '"' escapes to '\"' (2 JSON bytes) while raw UTF-8 is 1 byte.
    // 4606 quotes -> raw UTF-8 = 4606 <= 8192, compact JSON = `["` + 9212 + `"]` = 9216 (valid).
    // 4607 quotes -> raw UTF-8 = 4607 <= 8192, compact JSON = 9218 > 9216 (invalid).
    assert!(validate_argv(&["\"".repeat(4606)]).is_ok());
    assert!(validate_argv(&["\"".repeat(4607)]).is_err());
}

#[test]
fn s04_session_inspect_request() {
    let req: SessionInspectRequest =
        from_str_strict(&format!(r#"{{"sessionId":"{UUID_V4_C}"}}"#)).unwrap();
    assert_eq!(req.session_id.as_str(), UUID_V4_C);
}

#[test]
fn s05_session_list_and_resource_constants() {
    let req: SessionListRequest = from_str_strict("{}").unwrap();
    assert_eq!(to_string_canonical(&req).unwrap(), "{}");

    let resp: SessionListResponse =
        from_str_strict(&format!(r#"{{"processes":[],"cursor":"{CURSOR_0}"}}"#)).unwrap();
    assert!(resp.processes.is_empty());

    assert_eq!(DEFAULT_MAX_ACTIVE_SESSIONS, 128);
    assert_eq!(DEFAULT_MAX_SESSION_TOMBSTONES, 256);
    assert_eq!(DEFAULT_TOMBSTONE_RETENTION_SECS, 60);
}

#[test]
fn s06_session_stop_and_kill_contracts() {
    let stop: SessionStopRequest =
        from_str_strict(&format!(r#"{{"sessionId":"{UUID_V4_C}"}}"#)).unwrap();
    let kill: SessionKillRequest =
        from_str_strict(&format!(r#"{{"sessionId":"{UUID_V4_C}"}}"#)).unwrap();
    assert_eq!(stop.session_id, kill.session_id);
}

#[test]
fn s07_payload_and_session_request_bounds() {
    let ok65535 = Payload {
        data: Bytes::new(vec![0xFF; 65_535]),
    };
    let ok65536 = Payload {
        data: Bytes::new(vec![0x00; 65_536]),
    };
    let bad65537 = Payload {
        data: Bytes::new(vec![0xAA; 65_537]),
    };
    assert!(ok65535.validate().is_ok());
    assert!(ok65536.validate().is_ok());
    assert!(bad65537.validate().is_err());

    let mk_req = |timeout: u32| SessionRequestParams {
        session_id: Id::parse(UUID_V4_C).unwrap(),
        payload: Payload {
            data: Bytes::new(vec![0x00, 0xFF, 0x80]),
        },
        timeout_milliseconds: UInt::new(timeout),
    };
    assert!(mk_req(0).validate().is_err());
    assert!(mk_req(1).validate().is_ok());
    assert!(mk_req(120_000).validate().is_ok());
    assert!(mk_req(120_001).validate().is_err());
}

#[test]
fn s08_session_notify_contract() {
    let req: SessionNotifyRequest = from_str_strict(&format!(
        r#"{{"sessionId":"{UUID_V4_C}","payload":{{"data":""}}}}"#
    ))
    .unwrap();
    assert!(req.validate().is_ok());

    let too_big = SessionNotifyRequest {
        session_id: Id::parse(UUID_V4_C).unwrap(),
        payload: Payload {
            data: Bytes::new(vec![1; 65_537]),
        },
    };
    assert!(too_big.validate().is_err());
}

#[test]
fn s09_session_read_logs_and_log_window() {
    let req: SessionReadLogsRequest = from_str_strict(&format!(
        r#"{{"sessionId":"{UUID_V4_C}","offset":null,"limit":262144}}"#
    ))
    .unwrap();
    assert!(req.validate().is_ok());

    for bad_limit in [0u32, 262_145] {
        let bad = SessionReadLogsRequest {
            session_id: Id::parse(UUID_V4_C).unwrap(),
            offset: None,
            limit: UInt::new(bad_limit),
        };
        assert!(bad.validate().is_err());
    }

    // High U64 offsets (> 2^32) without underflow; `first <= next <= end`.
    let win: LogWindow = from_str_strict(&format!(
        r#"{{"first":"10000000000","next":"10000000003","end":"10000000010","data":"b2sK","cursor":"{CURSOR_42}"}}"#
    ))
    .unwrap();
    assert!(win.validate().is_ok());

    // Inconsistent `first > next` rejected.
    let bad_win = LogWindow {
        first: U64::new(10),
        next: U64::new(5),
        end: U64::new(20),
        data: Bytes::new(vec![]),
        cursor: Cursor::parse(CURSOR_42).unwrap(),
    };
    assert!(bad_win.validate().is_err());
}

#[test]
fn s10_down_envelope_variants() {
    let req: Down = from_str_strict(&format!(
        r#"{{"kind":"request","id":"{UUID_V4_A}","payload":{{"data":"b2s"}}}}"#
    ))
    .unwrap();
    assert!(matches!(req, Down::Request { .. }));

    let notify: Down = from_str_strict(r#"{"kind":"notify","payload":{"data":""}}"#).unwrap();
    assert!(matches!(notify, Down::Notify { .. }));

    let stop: Down = from_str_strict(r#"{"kind":"stop"}"#).unwrap();
    assert_eq!(stop, Down::Stop);

    // Cross-variant fields rejected.
    assert!(from_str_strict::<Down>(&format!(
        r#"{{"kind":"notify","id":"{UUID_V4_A}","payload":{{"data":""}}}}"#
    ))
    .is_err());
    assert!(from_str_strict::<Down>(r#"{"kind":"stop","payload":{"data":""}}"#).is_err());
    assert!(from_str_strict::<Down>(r#"{"kind":"request","payload":{"data":""}}"#).is_err());
}

#[test]
fn s11_up_envelope_variants() {
    let resp: Up = from_str_strict(&format!(
        r#"{{"kind":"response","id":"{UUID_V4_A}","payload":{{"data":"b2s"}}}}"#
    ))
    .unwrap();
    assert!(matches!(resp, Up::Response { .. }));

    let msg: Up = from_str_strict(r#"{"kind":"message","payload":{"data":""}}"#).unwrap();
    assert!(matches!(msg, Up::Message { .. }));

    assert!(from_str_strict::<Up>(r#"{"kind":"error","message":"boom"}"#).is_err());
    assert!(from_str_strict::<Up>(r#"{"kind":"response","payload":{"data":""}}"#).is_err());
    assert!(from_str_strict::<Up>(&format!(
        r#"{{"kind":"message","id":"{UUID_V4_A}","payload":{{"data":""}}}}"#
    ))
    .is_err());
}

#[test]
fn s12_child_frame_128kib_ndjson_limits() {
    let base = br#"{"kind":"stop"}"#;
    // Exact 131072 bytes including trailing LF using legal JSON space padding.
    let mut exact = base.to_vec();
    exact.resize(131_071, b' ');
    exact.push(b'\n');
    assert_eq!(exact.len(), MAX_CHILD_FRAME_BYTES);
    assert_eq!(parse_down_frame(&exact).unwrap(), Down::Stop);

    // 131073 bytes including LF rejected.
    let mut too_big = base.to_vec();
    too_big.resize(131_072, b' ');
    too_big.push(b'\n');
    assert!(parse_down_frame(&too_big).is_err());

    // Reject missing LF, blank line, concatenated objects on one line.
    assert!(parse_down_frame(br#"{"kind":"stop"}"#).is_err());
    assert!(parse_down_frame(b"\n").is_err());
    assert!(parse_down_frame(br#"{"kind":"stop"}{"kind":"stop"}"#).is_err());

    let encoded = encode_down_frame(&Down::Stop).unwrap();
    assert_eq!(encoded, b"{\"kind\":\"stop\"}\n");
}

#[test]
fn s13_log_event_16kib_binary_limit() {
    let ok = SessionLogEvent {
        session_id: Id::parse(UUID_V4_C).unwrap(),
        offset: U64::new(5_000_000_000),
        data: Bytes::new(vec![0xFF; 16_384]),
    };
    assert!(ok.validate().is_ok());

    let too_big = SessionLogEvent {
        session_id: Id::parse(UUID_V4_C).unwrap(),
        offset: U64::new(5_000_000_000),
        data: Bytes::new(vec![0xFF; 16_385]),
    };
    assert!(too_big.validate().is_err());
}
