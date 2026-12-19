//! Phase 5 TDD Suite 4: Unified SSE event publication, monotonic `<boot>:<seq>` replay,
//! `Last-Event-ID` pre-open 409 validation, filtering, checkpoints, and slow-subscriber eviction.
//! Covers test-plan rows EVT-01–08.

#![cfg(unix)]

mod common;

use std::time::Duration;

use ipab_kernel::{KernelConfig, KernelDaemon};
use ipab_protocol::{
    Authority, Change, Condition, ContentCommitRequest, ContentCommitResponse, Detail, Empty,
    ErrorCode, HeadChangedEvent, KernelInfo, Path as IpabPath, Receipt, SessionStartRequest,
    Snapshot, TrustApplyRequest, TrustApplyResponse, TrustEvaluateRequest, TrustInstallRequest,
    Verdict,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

#[tokio::test]
async fn evt_03_07_initial_watermark_precedes_racing_publish_and_byte_eviction() {
    use ipab_kernel::{EventBus, EventRingConfig};
    use ipab_protocol::{parse_event_subscription_query, EventName, EventPayload};
    let query = parse_event_subscription_query("topics=*&sessions=*").unwrap();
    let bus = EventBus::new(EventRingConfig::default());
    let mut subscription = bus.subscribe(query.clone(), None).unwrap();
    let cid =
        ipab_protocol::Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
            .unwrap();
    let change = EventPayload::ContentHeadChanged(HeadChangedEvent {
        previous_head: cid.clone(),
        head_cid: cid,
    });
    let initial = bus.current_cursor();
    let next = bus.publish(change.clone());
    let checkpoint = subscription.next_frame().await.unwrap();
    assert_eq!(checkpoint.event, EventName::EventsCheckpoint);
    assert_eq!(checkpoint.id, initial);
    assert_eq!(subscription.next_frame().await.unwrap().id, next);
    let tiny = EventBus::new(EventRingConfig {
        max_bytes: 1,
        ..Default::default()
    });
    let mut lagging = tiny.subscribe(query, None).unwrap();
    let evicted = tiny.publish(change);
    assert_eq!(tiny.earliest_cursor(), evicted);
    assert!(lagging.next_frame().await.is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn evt_01_03_06_sse_initial_checkpoint_and_live_content_delivery() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-sse1")))
        .await
        .expect("start daemon");

    let mut sse = common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", None)
        .await
        .expect("SSE 200");

    // First frame without Last-Event-ID is an initial events.checkpoint at <boot>:0.
    let first = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("initial checkpoint");
    assert_eq!(first.event, "events.checkpoint");
    assert_eq!(first.data, "{}");
    let expected_initial = format!("{}:0", running.boot_id());
    assert_eq!(first.id.as_deref(), Some(expected_initial.as_str()));

    // Trigger a durable HEAD change and confirm live content.headChanged delivery.
    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v1/content/file",
        "application/octet-stream",
        b"live-sse-file",
    )
    .await
    .json();
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v1/content/commit",
        &ContentCommitRequest {
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/live.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let ev = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("headChanged event");
    assert_eq!(ev.event, "content.headChanged");
    assert_eq!(ev.id.as_deref(), Some(commit.cursor.to_string().as_str()));
    assert_eq!(
        commit.cursor.sequence().get(),
        1,
        "initial checkpoint must not allocate a sequence number"
    );
    let payload: HeadChangedEvent = serde_json::from_str(&ev.data).expect("HeadChangedEvent");
    assert_eq!(payload.previous_head, commit.previous_head);
    assert_eq!(payload.head_cid, commit.head_cid);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_01_session_events_state_message_and_log() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(10);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-sse-sess"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let dev_id = running.device_id().clone();

    let script = r#"
process.stderr.write("hello-stderr\n");
process.stdout.write(JSON.stringify({ kind: "message", payload: { data: "b2s" } }) + "\n");
setTimeout(() => process.exit(0), 50);
"#;
    let app_cid =
        common::upload_and_commit_node_bundle(running.endpoint(), "/apps/emitter", script).await;

    let roster_jws = keys.sign_roster(1, 1, &[(&dev_id, &keys.device_jwk)]);
    let _: Authority = common::post_control(
        running.endpoint(),
        "/v1/trust/install",
        &TrustInstallRequest { roster: roster_jws },
    )
    .await;
    let v: Verdict = common::post_control(
        running.endpoint(),
        "/v1/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_id.clone(),
        },
    )
    .await;
    let approve = keys.sign_approve(1, &app_cid, None, 1, &v.barrier.to_base64url());
    let _: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v1/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let mut sse =
        common::SseClient::connect(running.endpoint(), "topics=session.*&sessions=*", None)
            .await
            .expect("SSE 200");
    let _ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();

    let _snap: Snapshot = common::post_control(
        running.endpoint(),
        "/v1/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec!["arg1".to_string()],
        },
    )
    .await;

    let mut seen_state = 0usize;
    let mut seen_msg = false;
    let mut seen_log = false;
    let mut last_seq = 0u64;

    for _ in 0..12 {
        let ev = sse.next_event(Duration::from_secs(5)).await.expect("event");
        if ev.event == "events.checkpoint" {
            continue;
        }
        let id = ev.id.expect("business event has id");
        let seq: u64 = id.split(':').nth(1).unwrap().parse().unwrap();
        assert!(seq > last_seq, "sequences must be strictly monotonic");
        last_seq = seq;

        match ev.event.as_str() {
            "session.stateChanged" => seen_state += 1,
            "session.message" => seen_msg = true,
            "session.log" => seen_log = true,
            other => panic!("unexpected event under topics=session.*: {other}"),
        }
        if seen_state >= 2 && seen_msg && seen_log {
            break;
        }
    }
    assert!(seen_state >= 2, "expected running + exited stateChanged");
    assert!(seen_msg, "expected session.message");
    assert!(seen_log, "expected session.log");

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_03_06_last_event_id_replay_catchup_and_periodic_checkpoint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(tmp.path().join("wb-sse-replay"));
    cfg.checkpoint_interval = Duration::from_millis(150);
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    // Publish 3 commits -> sequences 1, 2, 3.
    let mut cursors = Vec::new();
    for i in 0..3 {
        let receipt: Receipt = common::post_raw(
            running.endpoint(),
            "/v1/content/file",
            "application/octet-stream",
            format!("item-{i}").as_bytes(),
        )
        .await
        .json();
        let c: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v1/content/commit",
            &ContentCommitRequest {
                expected_head: None,
                changes: vec![Change::Bind {
                    path: IpabPath::parse(&format!("/f{i}.txt")).unwrap(),
                    cid: receipt.cid,
                    expect: Condition::Absent,
                }],
            },
        )
        .await;
        cursors.push(c.cursor);
    }

    // Reconnect with Last-Event-ID = cursors[0] (<boot>:1) -> must replay 2 and 3, then catch-up checkpoint.
    let c0 = cursors[0].to_string();
    let c1 = cursors[1].to_string();
    let c2 = cursors[2].to_string();
    let mut sse =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", Some(c0.as_str()))
            .await
            .expect("SSE 200");

    let e2 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("replay 2");
    assert_eq!(e2.event, "content.headChanged");
    assert_eq!(e2.id.as_deref(), Some(c1.as_str()));

    let e3 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("replay 3");
    assert_eq!(e3.event, "content.headChanged");
    assert_eq!(e3.id.as_deref(), Some(c2.as_str()));

    let catchup = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("catch-up checkpoint");
    assert_eq!(catchup.event, "events.checkpoint");
    assert_eq!(catchup.data, "{}");
    // Catch-up checkpoint must emit the safe watermark ID without allocating a new sequence.
    assert_eq!(catchup.id.as_deref(), Some(c2.as_str()));

    // Wait for periodic idle checkpoint (~150ms) and verify it repeats the safe watermark ID.
    let periodic = sse
        .next_event(Duration::from_secs(2))
        .await
        .expect("periodic checkpoint");
    assert_eq!(periodic.event, "events.checkpoint");
    assert_eq!(periodic.data, "{}");
    assert_eq!(periodic.id.as_deref(), Some(c2.as_str()));

    // Publish a 4th commit after checkpoints and assert sequence numbers did not advance on checkpoints.
    let receipt4: Receipt = common::post_raw(
        running.endpoint(),
        "/v1/content/file",
        "application/octet-stream",
        b"item-3",
    )
    .await
    .json();
    let commit4: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v1/content/commit",
        &ContentCommitRequest {
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/f3.txt").unwrap(),
                cid: receipt4.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    assert_eq!(
        commit4.cursor.sequence().get(),
        4,
        "catch-up and periodic checkpoints must not consume sequence numbers"
    );
    let c3 = commit4.cursor.to_string();
    let e4 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("live event 4");
    assert_eq!(e4.event, "content.headChanged");
    assert_eq!(e4.id.as_deref(), Some(c3.as_str()));

    // Fully filtered replay must still emit a catch-up checkpoint at the advanced safe watermark.
    let mut filtered_sse = common::SseClient::connect(
        running.endpoint(),
        "topics=session.*&sessions=*",
        Some(c0.as_str()),
    )
    .await
    .expect("filtered SSE 200");
    let filtered_catchup = filtered_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("filtered catch-up checkpoint");
    assert_eq!(filtered_catchup.event, "events.checkpoint");
    assert_eq!(filtered_catchup.data, "{}");
    assert_eq!(filtered_catchup.id.as_deref(), Some(c3.as_str()));
    let info: KernelInfo =
        common::post_control(running.endpoint(), "/v1/kernel/inspect", &Empty {}).await;
    assert_eq!(
        info.cursor, commit4.cursor,
        "filtered catch-up checkpoint must not advance authoritative sequence"
    );

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_04_invalid_wrong_boot_ahead_and_expired_cursors_return_409_before_sse() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(tmp.path().join("wb-sse-409"));
    cfg.event_ring_max_events = 3;
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    // 1. Wrong boot UUID -> 409 events.invalidCursor before SSE
    let wrong_boot = "00000000-0000-4000-8000-000000000000:0";
    let err1 =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", Some(wrong_boot))
            .await
            .err()
            .expect("wrong boot must return 409");
    assert_eq!(err1.status, 409);
    let f1 = err1.failure();
    assert_eq!(f1.error.code, ErrorCode::EventsInvalidCursor);
    assert!(matches!(f1.error.detail, Some(Detail::Cursor { .. })));

    // 2. Ahead-of-current sequence -> 409 events.invalidCursor
    let ahead = format!("{}:999", running.boot_id());
    let err2 = common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", Some(&ahead))
        .await
        .err()
        .expect("ahead cursor must return 409");
    assert_eq!(err2.status, 409);
    assert_eq!(err2.failure().error.code, ErrorCode::EventsInvalidCursor);

    // 3. Publish 5 events into a 3-event ring so seq 0 & 1 are evicted -> 409 for <boot>:0
    for i in 0..5 {
        let receipt: Receipt = common::post_raw(
            running.endpoint(),
            "/v1/content/file",
            "application/octet-stream",
            format!("evict-{i}").as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v1/content/commit",
            &ContentCommitRequest {
                expected_head: None,
                changes: vec![Change::Bind {
                    path: IpabPath::parse(&format!("/e{i}.txt")).unwrap(),
                    cid: receipt.cid,
                    expect: Condition::Absent,
                }],
            },
        )
        .await;
    }
    let expired = format!("{}:0", running.boot_id());
    let err3 =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", Some(&expired))
            .await
            .err()
            .expect("expired cursor must return 409");
    assert_eq!(err3.status, 409);
    assert_eq!(err3.failure().error.code, ErrorCode::EventsInvalidCursor);

    // 4. Malformed cursor syntax -> 400 protocol.invalidRequest before SSE
    let err4 = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*",
        Some("not-a-cursor"),
    )
    .await
    .err()
    .expect("malformed cursor must return 400");
    assert_eq!(err4.status, 400);
    assert_eq!(err4.failure().error.code, ErrorCode::ProtocolInvalidRequest);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_05_topics_and_sessions_filtering() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-sse-filter")))
        .await
        .expect("start daemon");

    // Subscribe to topics=* with a specific session ID: content.headChanged MUST still arrive
    // because `sessions` only restricts session-domain events (§6).
    let fake_sid = "11111111-1111-4111-8111-111111111111";
    let mut sse = common::SseClient::connect(
        running.endpoint(),
        &format!("topics=*&sessions={fake_sid}"),
        None,
    )
    .await
    .expect("SSE 200");
    let _ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();

    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v1/content/file",
        "application/octet-stream",
        b"filter-check",
    )
    .await
    .json();
    let _: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v1/content/commit",
        &ContentCommitRequest {
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/filter.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let ev = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("content.headChanged delivered despite sessions filter");
    assert_eq!(ev.event, "content.headChanged");

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_07_slow_subscriber_disconnected_without_blocking_publisher() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(tmp.path().join("wb-sse-slow"));
    cfg.event_ring_max_events = 4;
    cfg.subscriber_max_pending_bytes = 512;
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    // Open a raw UDS subscriber and intentionally NEVER read from it.
    let mut slow_stream = UnixStream::connect(running.endpoint().path())
        .await
        .expect("connect slow subscriber");
    slow_stream
        .write_all(b"GET /v1/events?topics=*&sessions=* HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write GET");
    slow_stream.flush().await.expect("flush");

    // Healthy subscriber reading promptly.
    let mut fast = common::SseClient::connect(running.endpoint(), "topics=*&sessions=*", None)
        .await
        .expect("fast SSE 200");
    let _ckpt = fast.next_event(Duration::from_secs(3)).await.unwrap();

    // Publish 10 commits (exceeding ring capacity 4): publisher must not block, fast receives all.
    for i in 0..10 {
        let receipt: Receipt = common::post_raw(
            running.endpoint(),
            "/v1/content/file",
            "application/octet-stream",
            format!("burst-{i}").as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v1/content/commit",
            &ContentCommitRequest {
                expected_head: None,
                changes: vec![Change::Bind {
                    path: IpabPath::parse(&format!("/b{i}.txt")).unwrap(),
                    cid: receipt.cid,
                    expect: Condition::Absent,
                }],
            },
        )
        .await;
        let ev = fast
            .next_event(Duration::from_secs(3))
            .await
            .expect("fast subscriber keeps receiving");
        assert_eq!(ev.event, "content.headChanged");
    }

    drop(slow_stream);
    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn evt_02_08_snapshot_event_watermark_consistency() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-sse-wm")))
        .await
        .expect("start daemon");

    // Capture atomic (headCid, cursor) snapshot.
    let snap: KernelInfo =
        common::post_control(running.endpoint(), "/v1/kernel/inspect", &Empty {}).await;

    // Commit after snapshot.
    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v1/content/file",
        "application/octet-stream",
        b"after-snapshot",
    )
    .await
    .json();
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v1/content/commit",
        &ContentCommitRequest {
            expected_head: Some(snap.head_cid.clone()),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/after.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    // Subscribe from snapshot cursor -> must receive the exact transition without gaps.
    let snap_cursor = snap.cursor.to_string();
    let mut sse = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*",
        Some(snap_cursor.as_str()),
    )
    .await
    .expect("SSE 200");
    let ev = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("replayed headChanged");
    assert_eq!(ev.event, "content.headChanged");
    let hc: HeadChangedEvent = serde_json::from_str(&ev.data).unwrap();
    assert_eq!(hc.previous_head, snap.head_cid);
    assert_eq!(hc.head_cid, commit.head_cid);

    running.shutdown().await.expect("shutdown");
}
