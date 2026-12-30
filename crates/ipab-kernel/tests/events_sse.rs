//! Phase 5 TDD Suite 4: Unified SSE event publication, monotonic `<boot>:<seq>` replay,
//! `Last-Event-ID` pre-open 409 validation, filtering, checkpoints, and slow-subscriber eviction.
//! Covers test-plan rows EVT-01–08.

#![cfg(unix)]

mod common;

use std::time::Duration;

use ipab_kernel::{KernelConfig, KernelDaemon};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, HeadChangedEvent, KernelInfo,
};
use ipab_protocol::{
    to_string_canonical, Authority, Change, Condition, Detail, Empty, ErrorCode, Id,
    Path as IpabPath, Receipt, SessionStartRequest, Snapshot, TrustApplyRequest,
    TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest, TrustInstallRequest, Verdict, U64,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

#[tokio::test]
async fn evt_03_07_initial_watermark_precedes_racing_publish_and_byte_eviction() {
    use ipab_kernel::{EventBus, EventRingConfig};
    use ipab_protocol::EventName;
    let query: ipab_kernel::EventQuery =
        serde_json::from_value(serde_json::json!({"topics": "*", "sessions": "*", "roots": "*"}))
            .unwrap();
    let bus = EventBus::new(EventRingConfig::default());
    let mut subscription = bus.subscribe(query.clone(), None).unwrap();
    let cid =
        ipab_protocol::Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
            .unwrap();
    let next_cid =
        ipab_protocol::Cid::parse("bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu")
            .unwrap();
    let initial = bus.current_cursor();
    let next = bus.publish_head_changed("main", &cid, &next_cid);
    let checkpoint = subscription.next_frame().await.unwrap().unwrap();
    assert_eq!(checkpoint.event, EventName::EventsCheckpoint);
    assert_eq!(checkpoint.id, initial);
    assert_eq!(subscription.next_frame().await.unwrap().unwrap().id, next);
    let tiny = EventBus::new(EventRingConfig {
        max_bytes: 1,
        ..Default::default()
    });
    let mut lagging = tiny.subscribe(query, None).unwrap();
    let evicted = tiny.publish_head_changed("main", &cid, &next_cid);
    assert_eq!(tiny.earliest_cursor(), evicted);
    assert!(lagging.next_frame().await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn evt_01_03_06_sse_initial_checkpoint_and_live_content_delivery() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-sse1")))
        .await
        .expect("start daemon");

    let mut sse =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*&roots=*", None)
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
        "/v2/content/file",
        "application/octet-stream",
        b"live-sse-file",
    )
    .await
    .json();
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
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
        "/v2/trust/install",
        &TrustInstallRequest { roster: roster_jws },
    )
    .await;
    let v: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_id.clone(),
        },
    )
    .await;
    let approve = keys.sign_approve(1, &app_cid, None, 1, &v.barrier.to_base64url());
    let _: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let mut sse = common::SseClient::connect(
        running.endpoint(),
        "topics=session.*&sessions=*&roots=*",
        None,
    )
    .await
    .expect("SSE 200");
    let _ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();

    let _snap: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/start",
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
            "/v2/content/file",
            "application/octet-stream",
            format!("item-{i}").as_bytes(),
        )
        .await
        .json();
        let c: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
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
    let mut sse = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(c0.as_str()),
    )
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
        "/v2/content/file",
        "application/octet-stream",
        b"item-3",
    )
    .await
    .json();
    let commit4: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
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
    let e4 = loop {
        let ev = sse
            .next_event(Duration::from_secs(3))
            .await
            .expect("live event 4");
        if ev.event == "events.checkpoint" {
            continue;
        }
        break ev;
    };
    assert_eq!(e4.event, "content.headChanged");
    assert_eq!(e4.id.as_deref(), Some(c3.as_str()));

    // Fully filtered replay must still emit a catch-up checkpoint at the advanced safe watermark.
    let mut filtered_sse = common::SseClient::connect(
        running.endpoint(),
        "topics=session.*&sessions=*&roots=*",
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
        common::post_control(running.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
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
    let err1 = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(wrong_boot),
    )
    .await
    .err()
    .expect("wrong boot must return 409");
    assert_eq!(err1.status, 409);
    let f1 = err1.failure();
    assert_eq!(f1.error.code, ErrorCode::EventsInvalidCursor);
    assert!(matches!(f1.error.detail, Some(Detail::Cursor { .. })));

    // 2. Ahead-of-current sequence -> 409 events.invalidCursor
    let ahead = format!("{}:999", running.boot_id());
    let err2 = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(&ahead),
    )
    .await
    .err()
    .expect("ahead cursor must return 409");
    assert_eq!(err2.status, 409);
    assert_eq!(err2.failure().error.code, ErrorCode::EventsInvalidCursor);

    // 3. Publish 5 events into a 3-event ring so seq 0 & 1 are evicted -> 409 for <boot>:0
    for i in 0..5 {
        let receipt: Receipt = common::post_raw(
            running.endpoint(),
            "/v2/content/file",
            "application/octet-stream",
            format!("evict-{i}").as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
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
    let err3 = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(&expired),
    )
    .await
    .err()
    .expect("expired cursor must return 409");
    assert_eq!(err3.status, 409);
    assert_eq!(err3.failure().error.code, ErrorCode::EventsInvalidCursor);

    // 4. Malformed cursor syntax -> 400 protocol.invalidRequest before SSE
    let err4 = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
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
        &format!("topics=*&sessions={fake_sid}&roots=*"),
        None,
    )
    .await
    .expect("SSE 200");
    let _ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();

    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"filter-check",
    )
    .await
    .json();
    let _: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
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
        .write_all(
            b"GET /v2/events?topics=*&sessions=*&roots=* HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .expect("write GET");
    slow_stream.flush().await.expect("flush");

    // Healthy subscriber reading promptly.
    let mut fast =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*&roots=*", None)
            .await
            .expect("fast SSE 200");
    let _ckpt = fast.next_event(Duration::from_secs(3)).await.unwrap();

    // Publish 10 commits (exceeding ring capacity 4): publisher must not block, fast receives all.
    for i in 0..10 {
        let receipt: Receipt = common::post_raw(
            running.endpoint(),
            "/v2/content/file",
            "application/octet-stream",
            format!("burst-{i}").as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = common::post_control(
            running.endpoint(),
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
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
    let snap: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;

    // Commit after snapshot.
    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"after-snapshot",
    )
    .await
    .json();
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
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
        "topics=*&sessions=*&roots=*",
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

#[cfg(unix)]
#[tokio::test]
async fn trust_changed_trigger_silence_and_metadata_only() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(1);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-trust-sse"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    let info: KernelInfo =
        common::post_control(running.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id.clone();

    let mut sse =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*&roots=*", None)
            .await
            .expect("SSE 200");
    let ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ckpt.event, "events.checkpoint");

    // 1. Initial trust.install (gen=1, epoch=1) -> revision=1
    let r1 = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let _auth1: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1.clone() },
    )
    .await;

    let ev1 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("trust.changed after initial install");
    assert_eq!(ev1.event, "trust.changed");
    let raw1: serde_json::Value = serde_json::from_str(&ev1.data).unwrap();
    let mut keys1: Vec<&str> = raw1
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys1.sort();
    assert_eq!(keys1, vec!["epoch", "generation", "revision"]);
    let tc1: TrustChangedEvent = serde_json::from_str(&ev1.data).unwrap();
    assert_eq!(
        tc1,
        TrustChangedEvent {
            revision: U64::new(1),
            epoch: U64::new(1),
            generation: U64::new(1),
        }
    );

    // 2. Fresh trust.apply (approve, counter=10) -> revision=2, epoch=1, gen=1
    let app_cid =
        common::upload_and_commit_node_bundle(running.endpoint(), "/apps/t1", "process.exit(0);\n")
            .await;
    // Drain the content.headChanged from bundle upload.
    let hc_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(hc_ev.event, "content.headChanged");

    let approve10 = keys.sign_approve(1, &app_cid, None, 10, ipab_trust::EMPTY_BARRIER_B64);
    let resp: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve10.clone(),
        },
    )
    .await;
    assert!(resp.changed);

    let ev2 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("trust.changed after apply");
    assert_eq!(ev2.event, "trust.changed");
    let tc2: TrustChangedEvent = serde_json::from_str(&ev2.data).unwrap();
    assert_eq!(
        tc2,
        TrustChangedEvent {
            revision: U64::new(2),
            epoch: U64::new(1),
            generation: U64::new(1),
        }
    );

    // 3. Silence checks: idempotent install replay, idempotent apply replay, stale lower counter,
    // and failed conflicting writes must emit ZERO trust.changed events.
    let _: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;

    let dup_resp: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve10,
        },
    )
    .await;
    assert!(!dup_resp.changed);

    let stale_approve = keys.sign_approve(1, &app_cid, None, 5, ipab_trust::EMPTY_BARRIER_B64);
    let stale_resp: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: stale_approve,
        },
    )
    .await;
    assert!(!stale_resp.changed);

    // Failed write: conflicting roster at generation 1 (wrong member).
    let other_dev = Id::parse("99999999-9999-4999-8999-999999999999").unwrap();
    let bad_roster = keys.sign_roster(1, 1, &[(&other_dev, &keys.device_jwk)]);
    let bad_body = to_string_canonical(&TrustInstallRequest { roster: bad_roster }).unwrap();
    let bad_resp = common::post_raw(
        running.endpoint(),
        "/v2/trust/install",
        "application/json",
        bad_body.as_bytes(),
    )
    .await;
    assert_eq!(bad_resp.status, 409);

    // Publish an unrelated content.headChanged fence and verify it arrives next with ZERO trust.changed before it.
    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"fence",
    )
    .await
    .json();
    let _: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/fence.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let fence_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(
        fence_ev.event, "content.headChanged",
        "no trust.changed may be emitted for idempotent, stale, or failed trust writes"
    );

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn trust_changed_filtering_and_last_event_id_replay() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(2);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-trust-filter"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    let info: KernelInfo =
        common::post_control(running.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id.clone();
    let baseline_cursor = info.cursor.to_string();
    let unrelated_sid = "11111111-1111-4111-8111-111111111111";

    let mut sub_exact = common::SseClient::connect(
        running.endpoint(),
        &format!("topics=trust.changed&sessions={unrelated_sid}&roots=*"),
        None,
    )
    .await
    .expect("exact SSE");
    let mut sub_wild = common::SseClient::connect(
        running.endpoint(),
        &format!("topics=trust.*&sessions={unrelated_sid}&roots=*"),
        None,
    )
    .await
    .expect("wild SSE");
    let mut sub_content = common::SseClient::connect(
        running.endpoint(),
        "topics=content.*&sessions=*&roots=*",
        None,
    )
    .await
    .expect("content SSE");
    let mut sub_session = common::SseClient::connect(
        running.endpoint(),
        "topics=session.*&sessions=*&roots=*",
        None,
    )
    .await
    .expect("session SSE");

    // Consume initial checkpoints.
    for sub in [
        &mut sub_exact,
        &mut sub_wild,
        &mut sub_content,
        &mut sub_session,
    ] {
        let c = sub.next_event(Duration::from_secs(3)).await.unwrap();
        assert_eq!(c.event, "events.checkpoint");
    }

    // Trigger trust.install.
    let r1 = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let _: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;

    // Matching subscriptions receive trust.changed despite unrelated sessions filter.
    let ev_exact = sub_exact.next_event(Duration::from_secs(3)).await.unwrap();
    let ev_wild = sub_wild.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev_exact.event, "trust.changed");
    assert_eq!(ev_wild.event, "trust.changed");
    assert_eq!(ev_exact.id, ev_wild.id);
    assert_eq!(ev_exact.data, ev_wild.data);

    // Content fence verifies content.* did NOT receive trust.changed.
    let receipt: Receipt = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"content-fence",
    )
    .await
    .json();
    let _: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/cf.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let cf_ev = sub_content
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(
        cf_ev.event, "content.headChanged",
        "topics=content.* must exclude trust.changed"
    );

    // Replay from baseline_cursor via Last-Event-ID -> receives trust.changed then content.headChanged then checkpoint.
    let mut replay = common::SseClient::connect(
        running.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(&baseline_cursor),
    )
    .await
    .expect("replay SSE");
    let r_ev1 = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_ev1.event, "trust.changed");
    assert_eq!(r_ev1.id, ev_exact.id);
    let r_ev2 = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_ev2.event, "content.headChanged");
    let r_ckpt = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_ckpt.event, "events.checkpoint");
    assert_eq!(r_ckpt.id, r_ev2.id);

    // Replay strictly greater than trust.changed cursor excludes trust.changed.
    let tc_cursor = ev_exact.id.as_deref().unwrap();
    let mut replay_after = common::SseClient::connect(
        running.endpoint(),
        "topics=trust.*&sessions=*&roots=*",
        Some(tc_cursor),
    )
    .await
    .expect("replay after trust.changed");
    let after_ckpt = replay_after
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(after_ckpt.event, "events.checkpoint");
    assert_eq!(after_ckpt.id, r_ev2.id);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn trust_changed_serialized_under_shared_lock_with_session_start() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(3);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-trust-race"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    let info: KernelInfo =
        common::post_control(running.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id.clone();

    let app_cid = common::upload_and_commit_node_bundle(
        running.endpoint(),
        "/apps/race",
        "setTimeout(() => process.exit(0), 200);\n",
    )
    .await;

    // Install roster and approve app so it is initially trusted.
    let r1 = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let _: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;
    let approve = keys.sign_approve(1, &app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
    let _: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let mut sse =
        common::SseClient::connect(running.endpoint(), "topics=*&sessions=*&roots=*", None)
            .await
            .expect("SSE 200");
    let _ckpt = sse.next_event(Duration::from_secs(3)).await.unwrap();

    // Revoke the app, then immediately attempt session.start.
    // Because TrustGate holds the shared serialization lock across commit + EventBus publish,
    // by the time revoke returns and session.start runs authorize_launch, trust.changed is
    // already allocated in the unified EventBus and session.start is rejected with 403.
    let revoke = keys.sign_revoke(1, &app_cid, None, 1);
    let rev_resp: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest { decision: revoke },
    )
    .await;
    assert!(rev_resp.changed);

    let start_body = to_string_canonical(&SessionStartRequest {
        app_cid: app_cid.clone(),
        argv: vec![],
    })
    .unwrap();
    let start_resp = common::post_raw(
        running.endpoint(),
        "/v2/session/start",
        "application/json",
        start_body.as_bytes(),
    )
    .await;
    assert_eq!(start_resp.status, 403);
    assert_eq!(start_resp.failure().error.code, ErrorCode::TrustUntrusted);

    // Observe the trust.changed event on SSE.
    let tc_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(tc_ev.event, "trust.changed");
    let tc: TrustChangedEvent = serde_json::from_str(&tc_ev.data).unwrap();
    assert_eq!(tc.revision.get(), 3);
    assert_eq!(tc.epoch.get(), 1);
    assert_eq!(tc.generation.get(), 1);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn ker01_trust_gate_shared_lock_publishes_before_authorize_launch_observes_mutation() {
    use ipab_kernel::{EventBus, EventRingConfig, TrustGate, TrustLaunchAuthorizer};
    use ipab_protocol::Cid;
    use ipab_session::LaunchTrustAuthorizer;
    use ipab_trust::{TrustConfig, TrustStore};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};

    // Notify invokes this waker synchronously inside EventBus::publish. Poll final
    // authorization there, rather than hoping a scheduler hits the lock boundary.
    struct Probe {
        authorizer: TrustLaunchAuthorizer,
        cid: Cid,
        calls: AtomicUsize,
    }

    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            let mut auth = self.authorizer.authorize_launch(&self.cid);
            assert!(
                auth.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending(),
                "final launch authorization entered during trust publication"
            );
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(4);
    let local_device = Id::parse("22222222-2222-4222-8222-222222222222").unwrap();
    let app_cid =
        ipab_protocol::Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
            .unwrap();

    let store = TrustStore::open(TrustConfig::new(tmp.path(), keys.root_jwk.clone())).unwrap();
    let bus = Arc::new(EventBus::new(EventRingConfig::default()));
    let gate = Arc::new(TrustGate::new(
        Ok(store),
        local_device.clone(),
        Arc::clone(&bus),
    ));
    let probe = Arc::new(Probe {
        authorizer: TrustLaunchAuthorizer::new(Arc::clone(&gate)),
        cid: app_cid.clone(),
        calls: AtomicUsize::new(0),
    });
    let authorizer = &probe.authorizer;
    let waker = Waker::from(Arc::clone(&probe));
    let query = serde_json::from_value(serde_json::json!({
        "topics": ["trust.*"], "sessions": "*", "roots": ["main"],
    }))
    .unwrap();
    let mut sub = bus.subscribe(query, None).unwrap();
    sub.next_frame().await.unwrap();

    // Install roster + approve app.
    let mut install_event = Box::pin(sub.next_frame());
    assert!(install_event
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let r1 = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let gate_c = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        gate_c
            .install(&TrustInstallRequest { roster: r1 })
            .expect("install")
    })
    .await
    .unwrap();
    assert_eq!(bus.current_cursor().sequence().get(), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        install_event.await.unwrap().unwrap().id,
        bus.current_cursor()
    );

    let mut apply_event = Box::pin(sub.next_frame());
    assert!(apply_event
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let approve = keys.sign_approve(1, &app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
    let gate_c = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        gate_c
            .apply(&TrustApplyRequest { decision: approve })
            .expect("approve")
    })
    .await
    .unwrap();
    assert_eq!(bus.current_cursor().sequence().get(), 2);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
    assert_eq!(apply_event.await.unwrap().unwrap().id, bus.current_cursor());
    drop(sub);

    // Concurrently revoke and authorize_launch: if authorize_launch sees Untrusted,
    // EventBus sequence MUST ALREADY be >= 3 (no commit-to-publication lock gap).
    let revoke = keys.sign_revoke(1, &app_cid, None, 1);
    let gate_c = Arc::clone(&gate);
    let write_task = tokio::task::spawn_blocking(move || {
        gate_c
            .apply(&TrustApplyRequest { decision: revoke })
            .expect("revoke")
    });

    let auth_res = authorizer.authorize_launch(&app_cid).await;
    let seq_after_auth = bus.current_cursor().sequence().get();
    if auth_res.is_err() {
        assert!(
            seq_after_auth >= 3,
            "authorize_launch observed revocation before trust.changed was published (seq={seq_after_auth})"
        );
    }
    drop(auth_res);
    let resp = write_task.await.unwrap();
    assert!(resp.changed);
    assert_eq!(bus.current_cursor().sequence().get(), 3);

    // Subsequent authorize_launch MUST fail and cursor is already 3.
    assert!(authorizer.authorize_launch(&app_cid).await.is_err());
}
