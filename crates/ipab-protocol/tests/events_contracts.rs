//! Phase 1 TDD tests: Events domain wire contracts, SSE filters, and replay rules (V01–V08).

mod common;

use common::*;
use ipab_protocol::*;

#[test]
fn sse_data_is_one_line_and_process_argv_is_bounded() {
    for raw in [b"{\n}", b"{\r}"] {
        assert!(SseFrame::parse_data(EventName::EventsCheckpoint, raw).is_err());
    }
    assert!(!EventName::parse("secret-input")
        .unwrap_err()
        .message
        .contains("secret-input"));
    let process = Process {
        session_id: Id::parse(UUID_V4_A).unwrap(),
        app_cid: Cid::parse(CID_DIR_UTF8).unwrap(),
        started_at: Time::parse(TIME_VALID).unwrap(),
        state: State::Running,
        argv: vec!["\0".into()],
    };
    assert!(SseFrame::parse_data(
        EventName::SessionStateChanged,
        to_string_canonical(&process).unwrap().as_bytes()
    )
    .is_err());
    let frame = SseFrame {
        id: Cursor::parse(CURSOR_42).unwrap(),
        event: EventName::SessionStateChanged,
        data: EventPayload::SessionStateChanged(process),
    };
    assert!(frame.format().is_err());
}

#[test]
fn v01_content_head_changed_payload() {
    let json = format!(r#"{{"previousHead":"{CID_EMPTY_FILE}","headCid":"{CID_DIR_UTF8}"}}"#);
    let payload = SseFrame::parse_data(EventName::ContentHeadChanged, json.as_bytes()).unwrap();
    assert!(matches!(payload, EventPayload::ContentHeadChanged(_)));

    // Cursor field must NOT be smuggled into data.
    let bad = format!(
        r#"{{"previousHead":"{CID_EMPTY_FILE}","headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}"}}"#
    );
    assert!(SseFrame::parse_data(EventName::ContentHeadChanged, bad.as_bytes()).is_err());
}

#[test]
fn v02_session_state_changed_payload() {
    let proc_json = format!(
        r#"{{"sessionId":"{UUID_V4_C}","appCid":"{CID_DIR_UTF8}","argv":["--x"],"startedAt":"{TIME_VALID}","state":{{"kind":"exited","endedAt":"{TIME_VALID}","exit":{{"kind":"killed"}}}}}}"#
    );
    let payload =
        SseFrame::parse_data(EventName::SessionStateChanged, proc_json.as_bytes()).unwrap();
    assert!(matches!(payload, EventPayload::SessionStateChanged(_)));

    // Snapshot wrapper is NOT allowed as session.stateChanged payload.
    let wrapped = format!(r#"{{"process":{proc_json},"cursor":"{CURSOR_42}"}}"#);
    assert!(SseFrame::parse_data(EventName::SessionStateChanged, wrapped.as_bytes()).is_err());
}

#[test]
fn v03_session_message_payload() {
    let json = format!(r#"{{"sessionId":"{UUID_V4_C}","payload":{{"data":"b2sK"}}}}"#);
    let payload = SseFrame::parse_data(EventName::SessionMessage, json.as_bytes()).unwrap();
    assert!(matches!(payload, EventPayload::SessionMessage(_)));

    // No request/response ID allowed.
    let bad =
        format!(r#"{{"sessionId":"{UUID_V4_C}","id":"{UUID_V4_A}","payload":{{"data":"b2sK"}}}}"#);
    assert!(SseFrame::parse_data(EventName::SessionMessage, bad.as_bytes()).is_err());
}

#[test]
fn v04_session_log_payload() {
    let json = format!(r#"{{"sessionId":"{UUID_V4_C}","offset":"0","data":"b2sK"}}"#);
    let payload = SseFrame::parse_data(EventName::SessionLog, json.as_bytes()).unwrap();
    assert!(matches!(payload, EventPayload::SessionLog(_)));
}

#[test]
fn v05_events_checkpoint_payload() {
    let payload = SseFrame::parse_data(EventName::EventsCheckpoint, b"{}").unwrap();
    assert_eq!(payload, EventPayload::EventsCheckpoint(Empty {}));
    assert!(SseFrame::parse_data(EventName::EventsCheckpoint, br#"{"x":1}"#).is_err());
}

#[test]
fn v06_topic_filters() {
    let q =
        parse_event_subscription_query("topics=session.*,content.headChanged&sessions=*").unwrap();
    assert!(q.matches(EventName::ContentHeadChanged, None));
    assert!(q.matches(EventName::SessionLog, Some(&Id::parse(UUID_V4_A).unwrap())));
    // Checkpoint is NEVER suppressed by topic filters.
    assert!(q.matches(EventName::EventsCheckpoint, None));

    // Exact 128 entries allowed, 129 rejected.
    let list128 = vec!["content.headChanged"; 128].join(",");
    assert!(parse_event_subscription_query(&format!("topics={list128}&sessions=*")).is_ok());
    let list129 = vec!["content.headChanged"; 129].join(",");
    assert!(parse_event_subscription_query(&format!("topics={list129}&sessions=*")).is_err());

    for bad in [
        "topics=&sessions=*",
        "topics=content.headChanged,&sessions=*",
        "topics=,content.headChanged&sessions=*",
        "topics=*,content.headChanged&sessions=*", // mixing '*' in list
        "topics=session.l*&sessions=*",            // partial wildcard
        "topics=Content.headChanged&sessions=*",   // wrong case
        "topics=unknown.event&sessions=*",         // unknown event
        "topics=unknown.*&sessions=*",             // unknown domain
    ] {
        assert!(
            parse_event_subscription_query(bad).is_err(),
            "should reject topic filter: {bad}"
        );
    }
}

#[test]
fn v07_session_filters_and_set_semantics() {
    let q = parse_event_subscription_query(&format!("topics=*&sessions={UUID_V4_A},{UUID_V4_A}"))
        .unwrap();
    let id_a = Id::parse(UUID_V4_A).unwrap();
    let id_b = Id::parse(UUID_V4_B).unwrap();

    // Session ID restricts session-domain events only, NOT content or checkpoint.
    assert!(q.matches(EventName::SessionLog, Some(&id_a)));
    assert!(!q.matches(EventName::SessionLog, Some(&id_b)));
    assert!(q.matches(EventName::ContentHeadChanged, None));
    assert!(q.matches(EventName::EventsCheckpoint, None));

    // 128 entries valid, 129 invalid.
    let s128 = vec![UUID_V4_A; 128].join(",");
    assert!(parse_event_subscription_query(&format!("topics=*&sessions={s128}")).is_ok());
    let s129 = vec![UUID_V4_A; 129].join(",");
    assert!(parse_event_subscription_query(&format!("topics=*&sessions={s129}")).is_err());

    // Missing, duplicate, or unknown query params rejected.
    for bad in [
        "topics=*",
        "sessions=*",
        "topics=*&sessions=*&extra=1",
        "topics=*&topics=*&sessions=*",
        "topics=*&sessions=not-a-uuid",
    ] {
        assert!(
            parse_event_subscription_query(bad).is_err(),
            "should reject subscription query: {bad}"
        );
    }
}

#[test]
fn v08_sse_frame_formatting_and_last_event_id_rules() {
    let frame = SseFrame {
        id: Cursor::parse(CURSOR_42).unwrap(),
        event: EventName::EventsCheckpoint,
        data: EventPayload::EventsCheckpoint(Empty {}),
    };
    let wire = frame.format().unwrap();
    assert_eq!(
        wire,
        format!("id: {CURSOR_42}\nevent: events.checkpoint\ndata: {{}}\n\n")
    );

    // Mismatched event name vs payload rejected.
    let mismatched = SseFrame {
        id: Cursor::parse(CURSOR_42).unwrap(),
        event: EventName::ContentHeadChanged,
        data: EventPayload::EventsCheckpoint(Empty {}),
    };
    assert!(mismatched.format().is_err());

    // Last-Event-ID evaluation.
    let earliest = Cursor::parse(CURSOR_0).unwrap();
    let current = Cursor::parse(CURSOR_100).unwrap();

    assert_eq!(
        evaluate_last_event_id(None, &earliest, &current).unwrap(),
        LastEventIdCheck::FollowFromCurrent
    );
    // Boundary equality at earliest and current are valid.
    assert_eq!(
        evaluate_last_event_id(Some(CURSOR_0), &earliest, &current).unwrap(),
        LastEventIdCheck::ReplayFrom(earliest.clone())
    );
    assert_eq!(
        evaluate_last_event_id(Some(CURSOR_100), &earliest, &current).unwrap(),
        LastEventIdCheck::ReplayFrom(current.clone())
    );

    // Malformed cursor -> 400 protocol.invalidRequest.
    let err400 = evaluate_last_event_id(Some("bad-cursor"), &earliest, &current).unwrap_err();
    assert_eq!(err400.code(), ErrorCode::ProtocolInvalidRequest);
    assert_eq!(err400.http_status(), 400);

    // Wrong boot, future (> current), evicted (< earliest) -> 409 events.invalidCursor with Detail::Cursor.
    let earliest_42 = Cursor::parse(CURSOR_42).unwrap();
    for bad_cursor in [
        CURSOR_OTHER_BOOT,
        CURSOR_MAX,
        CURSOR_0, // strictly below earliest_42
    ] {
        let err409 = evaluate_last_event_id(Some(bad_cursor), &earliest_42, &current).unwrap_err();
        assert_eq!(err409.code(), ErrorCode::EventsInvalidCursor);
        assert_eq!(err409.http_status(), 409);
        assert_eq!(
            err409.detail,
            Some(Detail::Cursor {
                earliest: earliest_42.clone(),
                current: current.clone(),
            })
        );
    }
}
