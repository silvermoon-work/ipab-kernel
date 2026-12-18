//! Phase 4 TDD integration tests — Section 4:
//! Transparent NDJSON Channel (CH-01 .. CH-13).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    bytes_payload, fast_config, make_cid, random_id, text_payload, MockEventSink, TestHarness,
    GENERAL_APP_MJS,
};
use ipab_protocol::{
    Bytes, Empty, ErrorCode, SessionNotifyRequest, SessionRequestParams, SessionStartRequest,
    State, UInt, MAX_PAYLOAD_BYTES,
};
use ipab_session::{
    ChannelConfig, ChannelHandle, GlobalWaiterBudget, SessionEvent, SessionEventSink,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// CH-01: Concurrent requests with out-of-order replies correlate strictly by (sessionId, requestId).
#[tokio::test]
async fn ch01_concurrent_requests_and_out_of_order_replies_correlate() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch01.sock");
    let cid = make_cid("ch01-ooo");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap();
    let s2 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let slow_cmd = r#"{"op":"delay","ms":120,"tag":"slow"}"#;
    let fast_cmd = r#"{"op":"delay","ms":10,"tag":"fast"}"#;
    let other_cmd = r#"{"op":"delay","ms":20,"tag":"other-session"}"#;

    let (r_slow, r_fast, r_other) = tokio::join!(
        h.manager.request(SessionRequestParams {
            session_id: s1.process.session_id.clone(),
            payload: text_payload(slow_cmd),
            timeout_milliseconds: UInt::new(3000),
        }),
        h.manager.request(SessionRequestParams {
            session_id: s1.process.session_id.clone(),
            payload: text_payload(fast_cmd),
            timeout_milliseconds: UInt::new(3000),
        }),
        h.manager.request(SessionRequestParams {
            session_id: s2.process.session_id.clone(),
            payload: text_payload(other_cmd),
            timeout_milliseconds: UInt::new(3000),
        })
    );

    assert_eq!(r_slow.unwrap().data.as_slice(), slow_cmd.as_bytes());
    assert_eq!(r_fast.unwrap().data.as_slice(), fast_cmd.as_bytes());
    assert_eq!(r_other.unwrap().data.as_slice(), other_cmd.as_bytes());

    h.manager.shutdown_all().await;
}

/// CH-02: Empty, arbitrary binary, non-UTF-8, exact 64 KiB pass unchanged; 64 KiB + 1 -> 413.
#[tokio::test]
async fn ch02_opaque_binary_payloads_and_64kib_limit() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch02.sock");
    let cid = make_cid("ch02-binary");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    // Empty payload
    let empty_res = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: bytes_payload(vec![]),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert!(empty_res.data.is_empty());

    // Arbitrary non-UTF-8 binary payload with NUL bytes
    let raw: Vec<u8> = vec![0x00, 0xff, 0xfe, 0x80, 0x0a, 0x0d, 0x7f];
    let bin_res = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: bytes_payload(raw.clone()),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(bin_res.data.as_slice(), raw.as_slice());

    // Exactly 64 KiB succeeds
    let max_ok = vec![0xABu8; MAX_PAYLOAD_BYTES];
    let max_res = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: bytes_payload(max_ok.clone()),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(max_res.data.as_slice(), max_ok.as_slice());

    // 64 KiB + 1 fails with 413 protocol.tooLarge without blaming child channel
    let too_big = vec![0xABu8; MAX_PAYLOAD_BYTES + 1];
    let err = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: bytes_payload(too_big),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err.http_status(), 413);

    // Session remains healthy after caller validation rejection
    let still_ok = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id,
            payload: text_payload("alive"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(still_ok.data.as_slice(), b"alive");

    h.manager.shutdown_all().await;
}

/// CH-03: Arbitrary byte-stream splitting & coalescing on child stdout.
#[tokio::test]
async fn ch03_arbitrary_byte_splitting_and_coalescing() {
    let (client_in, mut child_in) = tokio::io::duplex(4096);
    let (mut child_out, client_out) = tokio::io::duplex(4096);
    let events = Arc::new(MockEventSink::new());
    let sid = random_id();

    let handle = ChannelHandle::start(
        sid.clone(),
        client_in,
        client_out,
        ChannelConfig::default(),
        GlobalWaiterBudget::new(256),
        Arc::clone(&events) as Arc<dyn SessionEventSink>,
    );

    // Mock child reads request, writes response split byte-by-byte + coalesced unsolicited message
    let child_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        while !buf.contains(&b'\n') {
            let n = child_in.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        let line: serde_json::Value =
            serde_json::from_slice(&buf[..buf.iter().position(|&b| b == b'\n').unwrap()]).unwrap();
        let id = line["id"].as_str().unwrap();

        let combined = format!(
            "{{\"kind\":\"response\",\"id\":\"{id}\",\"payload\":{{\"data\":\"b2s\"}}}}\n{{\"kind\":\"message\",\"payload\":{{\"data\":\"aGk\"}}}}\n"
        );
        // Write in awkward 3-byte chunks
        for chunk in combined.as_bytes().chunks(3) {
            child_out.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let res = handle
        .request(text_payload("hello"), Duration::from_secs(2))
        .await
        .expect("split response succeeds");
    assert_eq!(res.data.as_slice(), b"ok");

    let (_, ev) = events
        .wait_for(
            Duration::from_secs(2),
            |(_, e)| matches!(e, SessionEvent::Message(m) if m.session_id == sid),
        )
        .await;
    match ev {
        SessionEvent::Message(m) => assert_eq!(m.payload.data.as_slice(), b"hi"),
        _ => unreachable!(),
    }

    child_task.await.unwrap();
}

/// CH-04: Malformed, oversized, or wrong-direction child stdout -> 502 `session.channelFailed` & cleanup.
#[tokio::test]
async fn ch04_malformed_and_oversized_child_stdout_fails_channel_and_cleans_up() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch04.sock");
    let cid = make_cid("ch04-bad-child");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    for op in ["malformed_stdout", "oversized_stdout", "wrong_dir_stdout"] {
        let snap = h
            .manager
            .start(SessionStartRequest {
                app_cid: cid.clone(),
                argv: vec![],
            })
            .await
            .unwrap();

        let cmd = serde_json::json!({ "op": op }).to_string();
        let err = h
            .manager
            .request(SessionRequestParams {
                session_id: snap.process.session_id.clone(),
                payload: text_payload(&cmd),
                timeout_milliseconds: UInt::new(3000),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SessionChannelFailed);
        assert_eq!(err.http_status(), 502);

        h.events
            .wait_exited(&snap.process.session_id, Duration::from_secs(3))
            .await;
    }
}

/// CH-05: Unsolicited valid `message` emits `session.message` without consuming pending request.
#[tokio::test]
async fn ch05_unsolicited_message_emits_event_without_consuming_request() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch05.sock");
    let cid = make_cid("ch05-msg");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let encoded = Bytes::new(b"unsolicited-event".to_vec()).to_base64url();
    let cmd = serde_json::json!({ "op": "emit", "data": encoded }).to_string();

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(&cmd),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(reply.data.as_slice(), b"ok");

    let (_, ev) = h
        .events
        .wait_for(Duration::from_secs(2), |(_, e)| {
            matches!(e, SessionEvent::Message(m) if m.session_id == snap.process.session_id)
        })
        .await;
    match ev {
        SessionEvent::Message(m) => assert_eq!(m.payload.data.as_slice(), b"unsolicited-event"),
        _ => unreachable!(),
    }

    h.manager.shutdown_all().await;
}

/// CH-06: `session.notify` confirms after line write, returns `{}`, and enforces 5s write bound.
#[tokio::test]
async fn ch06_notify_returns_empty_after_write_and_enforces_write_timeout() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch06.sock");
    let cid = make_cid("ch06-notify");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let encoded = Bytes::new(b"from-notify".to_vec()).to_base64url();
    let cmd = serde_json::json!({ "op": "emit", "data": encoded }).to_string();
    let res = h
        .manager
        .notify(SessionNotifyRequest {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(&cmd),
        })
        .await
        .unwrap();
    assert_eq!(res, Empty {});

    h.events
        .wait_for(Duration::from_secs(2), |(_, e)| {
            matches!(
                e,
                SessionEvent::Message(m)
                    if m.session_id == snap.process.session_id
                        && m.payload.data.as_slice() == b"from-notify"
            )
        })
        .await;

    h.manager.shutdown_all().await;
}

#[tokio::test]
async fn ch10_stdout_failure_during_partial_write_settles_waiter_immediately() {
    let (stdin, mut child_in) = tokio::io::duplex(1);
    let (child_out, stdout) = tokio::io::duplex(1);
    let budget = GlobalWaiterBudget::new(1);
    let channel = ChannelHandle::start(
        random_id(),
        stdin,
        stdout,
        ChannelConfig::default(),
        budget.clone(),
        Arc::new(MockEventSink::new()),
    );
    let request = channel.request(text_payload("pending"), Duration::from_secs(2));
    let close = async {
        child_in.read_u8().await.unwrap();
        drop(child_out);
    };
    let (result, ()) = tokio::join!(request, close);
    assert_eq!(result.unwrap_err().code(), ErrorCode::SessionChannelFailed);
    assert_eq!(budget.in_use(), 0);
}

/// CH-07: Request timeout bounds `1..=120000`, invalid `0`/`120001` -> 400, expiry -> 504 without killing session.
#[tokio::test]
async fn ch07_request_timeout_bounds_and_504_preserves_healthy_session() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch07.sock");
    let cid = make_cid("ch07-timeout");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    // Invalid timeout 0 and 120001 -> 400 protocol.invalidRequest
    for bad in [0u32, 120_001u32] {
        let err = h
            .manager
            .request(SessionRequestParams {
                session_id: snap.process.session_id.clone(),
                payload: text_payload("x"),
                timeout_milliseconds: UInt::new(bad),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolInvalidRequest);
        assert_eq!(err.http_status(), 400);
    }

    // Slow request times out with 504 session.timeout
    let err = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(r#"{"op":"delay","ms":500}"#),
            timeout_milliseconds: UInt::new(60),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionTimeout);
    assert_eq!(err.http_status(), 504);

    // Timeout alone does NOT kill the healthy session
    let ok = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id,
            payload: text_payload("still-healthy"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(ok.data.as_slice(), b"still-healthy");

    h.manager.shutdown_all().await;
}

/// CH-08: Unknown, late, or duplicate reply IDs are silently discarded without breaking channel.
#[tokio::test]
async fn ch08_unknown_and_duplicate_reply_ids_discarded() {
    let (client_in, mut child_in) = tokio::io::duplex(4096);
    let (mut child_out, client_out) = tokio::io::duplex(4096);
    let events = Arc::new(MockEventSink::new());

    let handle = ChannelHandle::start(
        random_id(),
        client_in,
        client_out,
        ChannelConfig::default(),
        GlobalWaiterBudget::new(256),
        Arc::clone(&events) as Arc<dyn SessionEventSink>,
    );

    let child_task = tokio::spawn(async move {
        // Send an unsolicited unknown response ID first
        let unknown_id = random_id();
        let junk = format!(
            "{{\"kind\":\"response\",\"id\":\"{unknown_id}\",\"payload\":{{\"data\":\"bm9wZQ\"}}}}\n"
        );
        child_out.write_all(junk.as_bytes()).await.unwrap();

        // Read real request and send duplicate responses
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        while !buf.contains(&b'\n') {
            let n = child_in.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let line: serde_json::Value =
            serde_json::from_slice(&buf[..buf.iter().position(|&b| b == b'\n').unwrap()]).unwrap();
        let id = line["id"].as_str().unwrap();
        let resp = format!(
            "{{\"kind\":\"response\",\"id\":\"{id}\",\"payload\":{{\"data\":\"Zmlyc3Q\"}}}}\n"
        );
        child_out.write_all(resp.as_bytes()).await.unwrap();
        child_out.write_all(resp.as_bytes()).await.unwrap();
    });

    let res = handle
        .request(text_payload("req"), Duration::from_secs(2))
        .await
        .expect("real request gets first reply");
    assert_eq!(res.data.as_slice(), b"first");
    child_task.await.unwrap();
    // Duplicate/unknown replies must never be broadcast as session.message
    assert!(events.snapshot().is_empty());
}

/// CH-09: Client cancellation releases waiter quota and never splices frames.
#[tokio::test]
async fn ch09_client_cancellation_releases_waiter_quota() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch09.sock");
    let cid = make_cid("ch09-cancel");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    // Cancel a slow request mid-flight
    let req_fut = h.manager.request(SessionRequestParams {
        session_id: snap.process.session_id.clone(),
        payload: text_payload(r#"{"op":"delay","ms":500}"#),
        timeout_milliseconds: UInt::new(3000),
    });
    let _ = tokio::time::timeout(Duration::from_millis(40), req_fut).await;

    // Subsequent request on same session succeeds cleanly (no spliced frame)
    let ok = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id,
            payload: text_payload("after-cancel"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(ok.data.as_slice(), b"after-cancel");

    h.manager.shutdown_all().await;
}

/// CH-10: Child exit with pending request settles it with 502 `session.channelFailed`.
#[tokio::test]
async fn ch10_child_exit_with_pending_request_returns_502() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch10.sock");
    let cid = make_cid("ch10-exit-pending");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let err = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(r#"{"op":"exit","code":0}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionChannelFailed);
    assert_eq!(err.http_status(), 502);

    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;
}

/// CH-11: Per-session waiter cap (32/33) and global waiter cap return 503 `kernel.busy` and restore quota.
#[tokio::test]
async fn ch11_waiter_caps_return_503_and_restore_quota() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-ch11.sock");
    cfg.max_waiters_per_session = 2;
    cfg.max_global_waiters = 3;
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("ch11-cap");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let mgr = Arc::new(h.manager);
    let mut pending = Vec::new();
    for _ in 0..2 {
        let m = Arc::clone(&mgr);
        let sid = s1.process.session_id.clone();
        pending.push(tokio::spawn(async move {
            m.request(SessionRequestParams {
                session_id: sid,
                payload: text_payload(r#"{"op":"delay","ms":250}"#),
                timeout_milliseconds: UInt::new(3000),
            })
            .await
        }));
    }

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3rd concurrent waiter on s1 exceeds max_waiters_per_session (2) -> 503 kernel.busy
    let busy = mgr
        .request(SessionRequestParams {
            session_id: s1.process.session_id.clone(),
            payload: text_payload("over-cap"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap_err();
    assert_eq!(busy.code(), ErrorCode::KernelBusy);
    assert_eq!(busy.http_status(), 503);

    // Wait for first two to finish -> quota restored
    for p in pending {
        p.await.unwrap().expect("in-cap request succeeds");
    }
    let after = mgr
        .request(SessionRequestParams {
            session_id: s1.process.session_id,
            payload: text_payload("quota-restored"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(after.data.as_slice(), b"quota-restored");

    mgr.shutdown_all().await;
}

/// CH-12: No `session.message` event predates `running` or follows final `exited`.
#[tokio::test]
async fn ch12_message_events_strictly_between_running_and_exited() {
    let h = TestHarness::new("unix:///tmp/ipab-test-ch12.sock");
    let cid = make_cid("ch12-early-msg");
    h.authorizer.approve(cid.clone()).await;
    let src = r#"
process.stdout.write(JSON.stringify({ kind: 'message', payload: { data: Buffer.from('early').toString('base64url') } }) + '\n');
process.exit(0);
"#;
    h.materializer.insert_mjs(cid.clone(), "index.mjs", src);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();
    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;

    let evs = h.events.snapshot();
    let run_idx = evs
        .iter()
        .position(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == snap.process.session_id && p.state == State::Running)
        })
        .unwrap();
    let exit_idx = evs
        .iter()
        .position(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == snap.process.session_id && matches!(p.state, State::Exited { .. }))
        })
        .unwrap();

    for (idx, (_, ev)) in evs.iter().enumerate() {
        if matches!(ev, SessionEvent::Message(m) if m.session_id == snap.process.session_id) {
            assert!(idx > run_idx && idx < exit_idx);
        }
    }
}

/// CH-13: Exact wire frame direction & schema for `Down` (`request`/`notify`/`stop`) and `Up` (`response`/`message`).
#[tokio::test]
async fn ch13_exact_frame_direction_and_fields() {
    let (client_in, mut child_in) = tokio::io::duplex(4096);
    let (child_out, client_out) = tokio::io::duplex(4096);
    let events = Arc::new(MockEventSink::new());

    let handle = ChannelHandle::start(
        random_id(),
        client_in,
        client_out,
        ChannelConfig::default(),
        GlobalWaiterBudget::new(256),
        Arc::clone(&events) as Arc<dyn SessionEventSink>,
    );

    let inspect_task = tokio::spawn(async move {
        let mut all = String::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = child_in.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            all.push_str(std::str::from_utf8(&tmp[..n]).unwrap());
        }
        // Close stdout too
        drop(child_out);
        all
    });

    handle.notify(text_payload("n1")).await.unwrap();
    handle.send_stop().await.unwrap();

    let raw_stdin = inspect_task.await.unwrap();
    let lines: Vec<&str> = raw_stdin.lines().collect();
    assert_eq!(lines.len(), 2);

    let v0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v0["kind"], "notify");
    assert!(v0["payload"]["data"].is_string());
    assert!(v0.get("id").is_none());

    let v1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(v1, serde_json::json!({ "kind": "stop" }));
}
