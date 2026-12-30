//! ABI §9 Suite 5 — SSE Event Publication, `Last-Event-ID` Replay, Pre-Open 409 Validation,
//! `events.checkpoint` Safe Watermarks (`EVT-06`), Filters, Slow-Subscriber Eviction, and Snapshots.
//!
//! Pure black-box conformance tests over real `ipab-kernel` HTTP/1.1 + SSE UDS IPC.

mod common;

use std::time::Duration;

use common::{
    connect_ipc, find_node_binary, post_control, post_raw, upload_and_commit_node_bundle,
    DaemonProcess, SpawnOptions, SseClient, TestTrustFixture, WorkspaceTempDir,
};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, HeadChangedEvent, KernelInfo,
};
use ipab_protocol::{
    to_string_canonical, Authority, Change, Condition, Detail, Empty, ErrorCode, Evidence, Id,
    Path as IpabPath, Receipt, SessionIdRequest, SessionStartRequest, Snapshot, TrustApplyRequest,
    TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest, TrustInstallRequest,
    TrustListRequest, UInt, Verdict, U64,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn v2_interleaved_sessions_trust_and_heads_are_filtered_independently() {
    use ipab_protocol::v2::{self, RootSnapshot};
    use serde_json::json;

    let tmp = WorkspaceTempDir::new("s5-v2-mixed");
    let fixture = TestTrustFixture::generate(64);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb")).with_trust_root(&root_jwk))
            .await;
    let sock = daemon.socket_path();
    let app = upload_and_commit_node_bundle(sock, "/app", "setInterval(() => {}, 1000);\n").await;
    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let roster =
        |generation| fixture.sign_roster(generation, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: roster(1) },
    )
    .await;
    let verdict: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app.clone(),
            device_id: info.device_id.clone(),
        },
    )
    .await;
    let decision = fixture.sign_approve(
        &fixture.hot_a,
        1,
        &app,
        None,
        1,
        &verdict.barrier.to_base64url(),
    );
    let _: TrustApplyResponse =
        post_control(sock, "/v2/trust/apply", &TrustApplyRequest { decision }).await;
    let a: RootSnapshot = post_control(
        sock,
        "/v2/root/create",
        &json!({"initialCid":null,"ttlMs":null}),
    )
    .await;
    let b: RootSnapshot = post_control(
        sock,
        "/v2/root/create",
        &json!({"initialCid":null,"ttlMs":null}),
    )
    .await;
    let start_cursor = b.cursor.to_string();
    let start = || {
        let body = SessionStartRequest {
            app_cid: app.clone(),
            argv: vec![],
        };
        async move { post_control::<_, Snapshot>(sock, "/v2/session/start", &body).await }
    };
    let commit = |id: &str, path: &str| {
        let body = ContentCommitRequest {
            root_id: id.into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse(path).unwrap(),
                cid: app.clone(),
                expect: Condition::Absent,
            }],
        };
        async move { post_control::<_, ContentCommitResponse>(sock, "/v2/content/commit", &body).await }
    };

    let a1 = commit(&a.root_id, "/first").await;
    let matching = start().await.process.session_id;
    let b1 = commit(&b.root_id, "/other").await;
    let nonmatching = start().await.process.session_id;
    assert_ne!(matching, nonmatching);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: roster(2) },
    )
    .await;
    let fence = commit(&a.root_id, "/last").await;

    let mut all = SseClient::connect(sock, "topics=*&sessions=*&roots=*", Some(&start_cursor))
        .await
        .unwrap();
    let mut reference = Vec::new();
    loop {
        let frame = all.next_event(Duration::from_secs(3)).await.unwrap();
        if frame.event == "events.checkpoint" {
            assert_eq!(frame.id.as_deref(), Some(fence.cursor.to_string().as_str()));
            assert_eq!(frame.data, "{}");
            break;
        }
        let data = v2::event(&frame.event, frame.data.as_bytes()).unwrap();
        reference.push((frame, data));
    }
    let head_frames: Vec<_> = reference
        .iter()
        .filter(|(frame, _)| frame.event == "content.headChanged")
        .collect();
    assert_eq!(head_frames.len(), 3);
    for ((frame, data), (commit, previous)) in head_frames.into_iter().zip([
        (&a1, &a.head_cid),
        (&b1, &b.head_cid),
        (&fence, &a1.head_cid),
    ]) {
        assert_eq!(
            frame.id.as_deref(),
            Some(commit.cursor.to_string().as_str())
        );
        assert_eq!(
            *data,
            json!({"rootId":commit.root_id,"previousHead":previous,"headCid":commit.head_cid})
        );
    }
    assert_eq!(
        reference
            .iter()
            .filter(|(frame, _)| frame.event == "trust.changed")
            .count(),
        1
    );
    for id in [&matching, &nonmatching] {
        assert!(reference
            .iter()
            .any(|(frame, data)| frame.event == "session.stateChanged"
                && data["sessionId"] == id.as_str()));
    }
    let topics =
        "content.*,content.headChanged,session.*,session.stateChanged,trust.*,trust.changed";
    for (roots, heads) in [
        (a.root_id.as_str(), 2),
        ("*", 3),
        ("33333333-3333-4333-8333-333333333333", 0),
    ] {
        let query = format!("topics={topics}&sessions={matching}&roots={roots}");
        let params = v2::request("GET", &format!("/v2/events?{query}"), None)
            .unwrap()
            .params;
        let expected: Vec<_> = reference
            .iter()
            .filter(|(frame, data)| v2::delivers(&params, &frame.event, data))
            .collect();
        assert_eq!(
            expected
                .iter()
                .filter(|(f, _)| f.event == "content.headChanged")
                .count(),
            heads
        );
        assert_eq!(
            expected
                .iter()
                .filter(|(f, _)| f.event == "trust.changed")
                .count(),
            1
        );
        assert!(expected
            .iter()
            .any(|(f, data)| f.event == "session.stateChanged"
                && data["sessionId"] == matching.as_str()));
        assert!(!expected
            .iter()
            .any(|(_, data)| data["sessionId"] == nonmatching.as_str()));
        let mut filtered = SseClient::connect(sock, &query, Some(&start_cursor))
            .await
            .unwrap();
        for (frame, _) in expected {
            assert_eq!(
                &filtered.next_event(Duration::from_secs(3)).await.unwrap(),
                frame
            );
        }
        let checkpoint = filtered.next_event(Duration::from_secs(3)).await.unwrap();
        assert_eq!(checkpoint.event, "events.checkpoint");
        assert_eq!(
            checkpoint.id.as_deref(),
            Some(fence.cursor.to_string().as_str())
        );
        assert_eq!(checkpoint.data, "{}");
    }
}

#[tokio::test]
async fn v2_root_snapshot_replay_and_live_filter_share_one_watermark() {
    use ipab_protocol::v2::{self, RootSnapshot};
    use serde_json::json;

    let tmp = WorkspaceTempDir::new("s5-v2-roots");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();
    let created: RootSnapshot = post_control(
        sock,
        "/v2/root/create",
        &json!({"initialCid":null,"ttlMs":null}),
    )
    .await;
    let listed = post_raw(sock, "/v2/root/list", "application/json", b"{}").await;
    let list = v2::success("root.list", &listed.body).unwrap();
    assert_eq!(list["roots"][0]["rootId"], created.root_id);
    assert_eq!(list["cursor"], created.cursor.to_string());

    let receipt: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        b"rooted",
    )
    .await
    .json();
    let commit = |id: &str, path: &str| ContentCommitRequest {
        root_id: id.into(),
        expected_head: None,
        changes: vec![Change::Bind {
            path: IpabPath::parse(path).unwrap(),
            cid: receipt.cid.clone(),
            expect: Condition::Any,
        }],
    };
    let hidden: ContentCommitResponse =
        post_control(sock, "/v2/content/commit", &commit("main", "/main")).await;
    let first: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &commit(&created.root_id, "/first"),
    )
    .await;
    let query = format!(
        "topics=content.*,content.headChanged&sessions=*&roots={}",
        created.root_id
    );
    let mut replay = SseClient::connect(sock, &query, Some(&created.cursor.to_string()))
        .await
        .unwrap();
    let second: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &commit(&created.root_id, "/second"),
    )
    .await;
    assert!(hidden.cursor.sequence().get() < first.cursor.sequence().get());
    for (expected, previous) in [(&first, &created.head_cid), (&second, &first.head_cid)] {
        let frame = loop {
            let frame = replay.next_event(Duration::from_secs(3)).await.unwrap();
            if frame.event != "events.checkpoint" {
                break frame;
            }
            assert_eq!(frame.id.as_deref(), Some(first.cursor.to_string().as_str()));
        };
        assert_eq!(
            frame.id.as_deref(),
            Some(expected.cursor.to_string().as_str())
        );
        let data = v2::event(&frame.event, frame.data.as_bytes()).unwrap();
        assert_eq!(
            data,
            json!({
                "rootId": created.root_id, "previousHead": previous, "headCid": expected.head_cid,
            })
        );
    }

    let root_url = format!("/v2/content/file?rootId={}&path=%2Ffirst", created.root_id);
    let cid_url = format!("/v2/content/file?cid={}&path=%2Ffirst", second.head_cid);
    for url in [&root_url, &cid_url] {
        let file = common::get_raw(sock, url, &[("Range", "bytes=1-3")]).await;
        assert_eq!(
            (file.status, file.body.as_slice()),
            (206, b"oot".as_slice())
        );
        assert_eq!(file.header("ipab-root-cid"), Some(second.head_cid.as_str()));
        assert_eq!(file.header("ipab-node-cid"), Some(receipt.cid.as_str()));
    }
    let _: Empty = post_control(sock, "/v2/root/delete", &json!({"rootId": created.root_id})).await;
    assert_eq!(common::get_raw(sock, &root_url, &[]).await.status, 404);
    assert_eq!(common::get_raw(sock, &cid_url, &[]).await.body, b"rooted");
}

#[tokio::test]
async fn events_01_02_06_live_delivery_replay_checkpoint_and_snapshot_watermark() {
    let tmp = WorkspaceTempDir::new("s5-sse-live");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    let info0: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let boot = info0.cursor.boot().to_string();

    let mut sse = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");

    // Initial frame without Last-Event-ID is events.checkpoint at <boot>:0 without advancing sequence!
    let cp = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("initial checkpoint");
    assert_eq!(cp.event, "events.checkpoint");
    assert_eq!(cp.data, "{}");
    assert_eq!(cp.id.as_deref(), Some(format!("{boot}:0").as_str()));

    // Commit #1 and #2.
    let r1: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"e1")
        .await
        .json();
    let c1: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/e1.txt").unwrap(),
                cid: r1.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    assert_eq!(
        c1.cursor.sequence().get(),
        1,
        "events.checkpoint must NOT allocate a sequence number"
    );

    let ev1 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("live ev1");
    assert_eq!(ev1.event, "content.headChanged");
    assert_eq!(ev1.id.as_deref(), Some(c1.cursor.to_string().as_str()));
    let p1: HeadChangedEvent = serde_json::from_str(&ev1.data).unwrap();
    assert_eq!(p1.head_cid, c1.head_cid);

    let r2: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"e2")
        .await
        .json();
    let c2: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(c1.head_cid.clone()),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/e2.txt").unwrap(),
                cid: r2.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    let ev2 = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("live ev2");
    assert_eq!(ev2.id.as_deref(), Some(c2.cursor.to_string().as_str()));

    // Replay from Last-Event-ID = c1.cursor must deliver strictly later event c2, then live c3!
    let mut replay = SseClient::connect(
        sock,
        "topics=*&sessions=*&roots=*",
        Some(&c1.cursor.to_string()),
    )
    .await
    .expect("SSE replay 200");

    let replayed = replay
        .next_event(Duration::from_secs(3))
        .await
        .expect("replayed ev2");
    assert_eq!(replayed.event, "content.headChanged");
    assert_eq!(replayed.id.as_deref(), Some(c2.cursor.to_string().as_str()));

    let r3: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"e3")
        .await
        .json();
    let c3: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(c2.head_cid),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/e3.txt").unwrap(),
                cid: r3.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    // Skip any catch-up events.checkpoint emitted at the replay->live boundary.
    let live3 = loop {
        let ev = replay
            .next_event(Duration::from_secs(3))
            .await
            .expect("live ev3 after replay");
        if ev.event == "events.checkpoint" {
            assert_eq!(ev.id.as_deref(), Some(c2.cursor.to_string().as_str()));
            continue;
        }
        break ev;
    };
    assert_eq!(live3.event, "content.headChanged");
    assert_eq!(live3.id.as_deref(), Some(c3.cursor.to_string().as_str()));

    // Snapshot-event watermark consistency: kernel.inspect reflects c3's exact headCid and cursor.
    let info_final: ipab_protocol::v2::RootSnapshot = post_control(
        sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_final.head_cid, c3.head_cid);
    assert_eq!(info_final.cursor, c3.cursor);
}

#[tokio::test]
async fn events_03_invalid_ahead_and_old_boot_cursors_reject_before_sse() {
    let tmp = WorkspaceTempDir::new("s5-sse-409");
    let state_dir = tmp.path().join("wb");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let old_boot = info.cursor.boot().to_string();

    // Malformed cursor syntax -> 400 before SSE
    let bad_syntax = SseClient::connect(sock, "topics=*&sessions=*&roots=*", Some("not-a-cursor"))
        .await
        .err()
        .expect("malformed cursor must fail before SSE");
    assert_eq!(bad_syntax.status, 400);
    assert_eq!(
        bad_syntax.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    // Ahead cursor -> 409 events.invalidCursor with Detail::Cursor
    let ahead_id = format!("{old_boot}:99999");
    let ahead_err = SseClient::connect(sock, "topics=*&sessions=*&roots=*", Some(&ahead_id))
        .await
        .err()
        .expect("ahead cursor must fail with 409 before SSE");
    assert_eq!(ahead_err.status, 409);
    let failure = ahead_err.failure();
    assert_eq!(failure.error.code, ErrorCode::EventsInvalidCursor);
    assert!(matches!(failure.error.detail, Some(Detail::Cursor { .. })));

    // Restart daemon -> old boot cursor must be rejected with 409 events.invalidCursor!
    let _ = daemon.graceful_shutdown().await;
    let restarted = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let old_boot_cursor = format!("{old_boot}:0");
    let wrong_boot = SseClient::connect(
        restarted.socket_path(),
        "topics=*&sessions=*&roots=*",
        Some(&old_boot_cursor),
    )
    .await
    .err()
    .expect("old boot cursor must fail with 409");
    assert_eq!(wrong_boot.status, 409);
    assert_eq!(
        wrong_boot.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );
}

#[tokio::test]
async fn events_04_topic_session_filters_and_catchup_checkpoint_watermark() {
    let tmp = WorkspaceTempDir::new("s5-sse-filter");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    let info0: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let boot = info0.cursor.boot().to_string();

    // Commit two content changes (sequences 1 and 2).
    for name in ["/f1.txt", "/f2.txt"] {
        let r: Receipt = post_raw(
            sock,
            "/v2/content/file",
            "application/octet-stream",
            name.as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = post_control(
            sock,
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
                expected_head: None,
                changes: vec![Change::Bind {
                    path: IpabPath::parse(name).unwrap(),
                    cid: r.cid,
                    expect: Condition::Absent,
                }],
            },
        )
        .await;
    }

    // Subscribe from <boot>:0 filtering ONLY session.* events.
    // All content.headChanged events are filtered out, so server emits a catch-up events.checkpoint
    // carrying safe watermark <boot>:2 without allocating sequence 3!
    let mut filtered = SseClient::connect(
        sock,
        "topics=session.*&sessions=*&roots=*",
        Some(&format!("{boot}:0")),
    )
    .await
    .expect("filtered SSE 200");

    let catchup = filtered
        .next_event(Duration::from_secs(3))
        .await
        .expect("catch-up checkpoint");
    assert_eq!(catchup.event, "events.checkpoint");
    assert_eq!(catchup.id.as_deref(), Some(format!("{boot}:2").as_str()));

    // Next business event must still get sequence 3 (checkpoint did NOT advance sequence).
    let r3: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"f3")
        .await
        .json();
    let c3: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/f3.txt").unwrap(),
                cid: r3.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    assert_eq!(c3.cursor.sequence().get(), 3);

    // Filtered subscriber must NOT receive the content.headChanged event.
    assert!(
        filtered
            .try_next_event(Duration::from_millis(200))
            .await
            .is_err(),
        "content.headChanged must be filtered out of topics=session.*"
    );
}

#[tokio::test]
async fn events_05_slow_subscriber_disconnect_without_blocking_healthy_clients() {
    let tmp = WorkspaceTempDir::new("s5-sse-slow");
    let fixture = TestTrustFixture::generate(5);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    // Open a slow subscriber that connects to SSE, reads the 200 headers, and then NEVER reads again.
    let mut slow_stream = connect_ipc(sock).await.expect("connect slow SSE");
    slow_stream
        .write_all(
            b"GET /v2/events?topics=*&sessions=*&roots=* HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    slow_stream.flush().await.unwrap();
    let mut hdr_buf = [0u8; 256];
    let n = slow_stream.read(&mut hdr_buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 200"),
        "slow subscriber must open 200 SSE"
    );

    // Also open a healthy subscriber.
    let mut healthy = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("healthy SSE 200");
    let _ = healthy.next_event(Duration::from_secs(3)).await;

    // Launch a noisy Node app that writes ~36 MiB of stderr logs (> 32 MiB default event ring)
    // synchronously so all bytes are delivered before exit, evicting the stalled subscriber!
    let noisy_script = r#"
import fs from "node:fs";
const buf = Buffer.alloc(16 * 1024, 0x41);
for (let i = 0; i < 2350; i++) {
  let off = 0;
  while (off < buf.length) {
    try {
      off += fs.writeSync(2, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === "EAGAIN") continue;
      throw e;
    }
  }
}
process.exit(0);
"#;
    let app_cid = upload_and_commit_node_bundle(sock, "/apps/noisy", noisy_script).await;
    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let roster = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority =
        post_control(sock, "/v2/trust/install", &TrustInstallRequest { roster }).await;
    let v: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: info.device_id,
        },
    )
    .await;
    let approve = fixture.sign_approve(
        &fixture.hot_a,
        1,
        &app_cid,
        None,
        1,
        &v.barrier.to_base64url(),
    );
    let _: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let started: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;

    // Healthy subscriber and kernel.ping must keep making progress while slow subscriber stalls!
    let mut healthy_events = 0usize;
    let drain_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < drain_deadline {
        if let Some(ev) = healthy.next_event(Duration::from_secs(5)).await {
            healthy_events += 1;
            if ev.event == "session.stateChanged" && ev.data.contains("\"exited\"") {
                break;
            }
        } else {
            break;
        }
    }
    assert!(
        healthy_events >= 20,
        "healthy subscriber must keep receiving events (got {healthy_events})"
    );
    let _: Empty = post_control(sock, "/v2/kernel/ping", &Empty {}).await;

    let _ = post_raw(
        sock,
        "/v2/session/kill",
        "application/json",
        ipab_protocol::to_string_canonical(&SessionIdRequest {
            session_id: started.process.session_id,
        })
        .unwrap()
        .as_bytes(),
    )
    .await;

    // Drain any buffered kernel socket bytes from slow_stream; it must reach EOF (disconnected by server).
    let mut drain = vec![0u8; 64 * 1024];
    let disconnected = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match slow_stream.read(&mut drain).await {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        disconnected,
        "stalled slow subscriber whose unread events were evicted must be disconnected"
    );
}

#[tokio::test]
async fn trust_changed_01_02_03_install_apply_metadata_and_noop_silence() {
    let tmp = WorkspaceTempDir::new("s5-trust-sse-01");
    let fixture = TestTrustFixture::generate(61);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb")).with_trust_root(&root_jwk))
            .await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let dev_a = info.device_id.clone();
    let dev_b = Id::parse("22222222-2222-4222-8222-222222222222").unwrap();

    // Seed a content file to use as an appCid.
    let app_rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"app")
        .await
        .json();
    let app_cid = app_rec.cid;

    let mut sse = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let init_cp = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(init_cp.event, "events.checkpoint");

    // 1. Initial trust.install (gen=1, epoch=1) -> rev=1.
    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let install = TrustInstallRequest { roster: r1 };
    let (auth1, duplicate): (Authority, Authority) = tokio::join!(
        post_control(sock, "/v2/trust/install", &install),
        post_control(sock, "/v2/trust/install", &install),
    );
    assert_eq!(auth1, duplicate);
    assert_eq!(auth1.generation.get(), 1);
    assert_eq!(auth1.epoch.get(), 1);

    let ev1 = sse.next_event(Duration::from_secs(3)).await.unwrap();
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
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev1.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(1),
            epoch: U64::new(1),
            generation: U64::new(1),
        }
    );

    // 2. Pure expansion (gen=2, epoch=1) -> rev=2.
    let r2 = fixture.sign_roster(
        2,
        1,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_b, &fixture.hot_b.jwk)],
    );
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r2.clone() },
    )
    .await;
    let ev2 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev2.event, "trust.changed");
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev2.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(2),
            epoch: U64::new(1),
            generation: U64::new(2),
        }
    );

    // 3. Epoch-changing contraction (gen=4, epoch=3) -> rev=3.
    let r3 = fixture.sign_roster(4, 3, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r3.clone() },
    )
    .await;
    let ev3 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev3.event, "trust.changed");
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev3.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(3),
            epoch: U64::new(3),
            generation: U64::new(4),
        }
    );

    // 4. Fresh approval (counter=10) -> rev=4, epoch=3, gen=4.
    let empty_barrier = common::compute_barrier(&[], &[]);
    let appr10 = fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 10, &empty_barrier);
    let apply = TrustApplyRequest { decision: appr10 };
    let (first, second): (TrustApplyResponse, TrustApplyResponse) = tokio::join!(
        post_control(sock, "/v2/trust/apply", &apply),
        post_control(sock, "/v2/trust/apply", &apply),
    );
    assert_ne!(first.changed, second.changed);
    let ev4 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev4.event, "trust.changed");
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev4.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(4),
            epoch: U64::new(3),
            generation: U64::new(4),
        }
    );

    // 5. Fresh revocation (counter=1) -> rev=5.
    let rev1 = fixture.sign_revoke(&fixture.hot_a, 3, &app_cid, None, 1);
    let rev_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: rev1 },
    )
    .await;
    assert!(rev_resp.changed);
    let ev5 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev5.event, "trust.changed");
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev5.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(5),
            epoch: U64::new(3),
            generation: U64::new(4),
        }
    );

    // 6. Higher counter approval with stale barrier (remains untrusted, still mutates -> rev=6).
    let appr11 = fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 11, &empty_barrier);
    let appr11_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: appr11.clone(),
        },
    )
    .await;
    assert!(appr11_resp.changed);
    let ev6 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev6.event, "trust.changed");
    assert_eq!(
        serde_json::from_str::<TrustChangedEvent>(&ev6.data).unwrap(),
        TrustChangedEvent {
            revision: U64::new(6),
            epoch: U64::new(3),
            generation: U64::new(4),
        }
    );

    // Verify public trust.list revision matches committed revision 6 at quiescent point.
    let evidence: Evidence = post_control(
        sock,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence.revision.get(), 6);

    // 7. CON-03 silence checks: idempotent install replay, idempotent apply replay,
    // stale lower counter, and failed rollback write -> ZERO trust.changed events.
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r3 },
    )
    .await;
    let dup_apply: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: appr11 },
    )
    .await;
    assert!(!dup_apply.changed);

    let stale_apply_jws =
        fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 2, &empty_barrier);
    let stale_apply: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: stale_apply_jws,
        },
    )
    .await;
    assert!(!stale_apply.changed);

    let rollback = post_raw(
        sock,
        "/v2/trust/install",
        "application/json",
        to_string_canonical(&TrustInstallRequest { roster: r2 })
            .unwrap()
            .as_bytes(),
    )
    .await;
    assert_eq!(rollback.status, 409);

    let old_epoch = fixture.sign_revoke(&fixture.hot_a, 1, &app_cid, None, 50);
    let rejected = post_raw(
        sock,
        "/v2/trust/apply",
        "application/json",
        to_string_canonical(&TrustApplyRequest {
            decision: old_epoch,
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert_eq!(rejected.status, 409);

    // Fence: commit a content file and assert content.headChanged is the very next event.
    let fence_rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"f")
        .await
        .json();
    let fence: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/silence-fence.txt").unwrap(),
                cid: fence_rec.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let fence_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(
        fence_ev.event, "content.headChanged",
        "expected ZERO trust.changed events for no-op/stale/failed writes"
    );
    assert_eq!(fence.cursor.sequence().get(), 7);
    let checkpoint = sse.next_event(Duration::from_secs(20)).await.unwrap();
    assert_eq!(checkpoint.event, "events.checkpoint");
    assert_eq!(checkpoint.id, Some(fence.cursor.to_string()));
}

#[tokio::test]
async fn trust_changed_04_05_06_07_filters_replay_checkpoint_and_restart() {
    let tmp = WorkspaceTempDir::new("s5-trust-sse-04");
    let state_dir = tmp.path().join("wb");
    let fixture = TestTrustFixture::generate(62);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());

    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let info_root: ipab_protocol::v2::RootSnapshot = post_control(
        sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let dev_a = info.device_id.clone();
    let pre_cursor = info.cursor.to_string();
    let unrelated_sid = "33333333-3333-4333-8333-333333333333";

    let mut sub_exact = SseClient::connect(
        sock,
        &format!("topics=trust.changed&sessions={unrelated_sid}&roots={unrelated_sid}"),
        None,
    )
    .await
    .expect("exact");
    let mut sub_wild = SseClient::connect(
        sock,
        &format!("topics=trust.*&sessions={unrelated_sid}&roots={unrelated_sid}"),
        None,
    )
    .await
    .expect("wild");
    let mut sub_all = SseClient::connect(
        sock,
        &format!("topics=*&sessions={unrelated_sid}&roots=*"),
        None,
    )
    .await
    .expect("all");
    let mut sub_content = SseClient::connect(sock, "topics=content.*&sessions=*&roots=*", None)
        .await
        .expect("content");
    let mut sub_session = SseClient::connect(
        sock,
        &format!("topics=session.*&sessions=*&roots={unrelated_sid}"),
        None,
    )
    .await
    .expect("session");

    for s in [
        &mut sub_exact,
        &mut sub_wild,
        &mut sub_all,
        &mut sub_content,
        &mut sub_session,
    ] {
        let cp = s.next_event(Duration::from_secs(3)).await.unwrap();
        assert_eq!(cp.event, "events.checkpoint");
    }

    // Install roster -> trust.changed.
    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;

    let ev_exact = sub_exact.next_event(Duration::from_secs(3)).await.unwrap();
    let ev_wild = sub_wild.next_event(Duration::from_secs(3)).await.unwrap();
    let ev_all = sub_all.next_event(Duration::from_secs(3)).await.unwrap();
    for ev in [&ev_exact, &ev_wild, &ev_all] {
        assert_eq!(ev.event, "trust.changed");
        assert_eq!(ev.id, ev_exact.id);
        assert_eq!(ev.data, ev_exact.data);
    }

    // Content fence verifies content.* did not get trust.changed.
    let rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"x")
        .await
        .json();
    let commit: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/f.txt").unwrap(),
                cid: rec.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
    let cf = sub_content
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(cf.event, "content.headChanged");
    assert_eq!(cf.id.as_deref(), Some(commit.cursor.to_string().as_str()));

    let all_fence = sub_all.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(all_fence.event, "content.headChanged");
    // A timeout or disconnection cannot prove absence on filtered streams.
    for sub in [
        &mut sub_session,
        &mut sub_exact,
        &mut sub_wild,
        &mut sub_all,
        &mut sub_content,
    ] {
        let checkpoint = sub.next_event(Duration::from_secs(20)).await.unwrap();
        assert_eq!(checkpoint.event, "events.checkpoint");
        assert_eq!(checkpoint.id, Some(commit.cursor.to_string()));
    }

    // Replay from pre_cursor -> trust.changed, then content.headChanged, then checkpoint at commit.cursor.
    let mut replay = SseClient::connect(sock, "topics=*&sessions=*&roots=*", Some(&pre_cursor))
        .await
        .expect("replay");
    let r_ev1 = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_ev1.event, "trust.changed");
    assert_eq!(r_ev1.id, ev_exact.id);
    let r_ev2 = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_ev2.event, "content.headChanged");
    let r_cp = replay.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(r_cp.event, "events.checkpoint");
    assert_eq!(r_cp.id.as_deref(), Some(commit.cursor.to_string().as_str()));

    // Replay from trust.changed cursor excludes trust.changed itself.
    let tc_id = ev_exact.id.clone().unwrap();
    let mut replay_after =
        SseClient::connect(sock, "topics=trust.*&sessions=*&roots=*", Some(&tc_id))
            .await
            .expect("replay after tc");
    let cp_after = replay_after
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(cp_after.event, "events.checkpoint");
    assert_eq!(
        cp_after.id.as_deref(),
        Some(commit.cursor.to_string().as_str())
    );

    // Restart daemon: old-boot cursor returns 409; durable trust state & revision persist.
    drop(sub_exact);
    drop(sub_wild);
    drop(sub_all);
    drop(sub_content);
    drop(sub_session);
    drop(replay);
    drop(replay_after);
    drop(daemon);

    let daemon2 =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let sock2 = daemon2.socket_path();

    let err_old_boot = SseClient::connect(sock2, "topics=trust.*&sessions=*&roots=*", Some(&tc_id))
        .await
        .err()
        .expect("old-boot cursor must return 409");
    assert_eq!(err_old_boot.status, 409);
    assert_eq!(
        err_old_boot.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );

    let auth_after: Authority = post_control(sock2, "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(auth_after.generation.get(), 1);
    assert_eq!(auth_after.epoch.get(), 1);
    let evidence: Evidence = post_control(
        sock2,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: info_root.head_cid,
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence.revision.get(), 1);
}

#[tokio::test]
async fn trust_changed_08_concurrent_revoke_vs_session_start() {
    let tmp = WorkspaceTempDir::new("s5-trust-sse-08");
    let fixture = TestTrustFixture::generate(63);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    let app_cid = upload_and_commit_node_bundle(
        sock,
        "/apps/con08",
        "setTimeout(() => process.exit(0), 150);\n",
    )
    .await;
    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let roster = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority =
        post_control(sock, "/v2/trust/install", &TrustInstallRequest { roster }).await;

    let empty_barrier = common::compute_barrier(&[], &[]);
    let approve = fixture.sign_approve(&fixture.hot_a, 1, &app_cid, None, 1, &empty_barrier);
    let _: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let mut sse = SseClient::connect(sock, "topics=trust.*,session.*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let _ = sse.next_event(Duration::from_secs(3)).await.unwrap();

    // Race revoke against session.start concurrently.
    let revoke = fixture.sign_revoke(&fixture.hot_a, 1, &app_cid, None, 1);
    let rev_body = to_string_canonical(&TrustApplyRequest { decision: revoke }).unwrap();
    let start_body = to_string_canonical(&SessionStartRequest {
        app_cid: app_cid.clone(),
        argv: vec![],
    })
    .unwrap();

    let (rev_resp, start_resp) = tokio::join!(
        post_raw(
            sock,
            "/v2/trust/apply",
            "application/json",
            rev_body.as_bytes()
        ),
        post_raw(
            sock,
            "/v2/session/start",
            "application/json",
            start_body.as_bytes()
        ),
    );
    assert_eq!(rev_resp.status, 200);
    assert!(rev_resp.json::<TrustApplyResponse>().changed);
    assert!(
        start_resp.status == 200 || start_resp.status == 403,
        "concurrent session.start must either succeed before revoke or fail with 403 (got {})",
        start_resp.status
    );

    // Subsequent session.start after revocation MUST fail with 403 trust.untrusted.
    let after_resp = post_raw(
        sock,
        "/v2/session/start",
        "application/json",
        start_body.as_bytes(),
    )
    .await;
    assert_eq!(after_resp.status, 403);
    assert_eq!(after_resp.failure().error.code, ErrorCode::TrustUntrusted);

    // Observe trust.changed for revision 3.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut saw_trust_changed = false;
    while std::time::Instant::now() < deadline {
        if let Some(ev) = sse.next_event(Duration::from_secs(3)).await {
            if ev.event == "trust.changed" {
                let tc: TrustChangedEvent = serde_json::from_str(&ev.data).unwrap();
                assert_eq!(tc.revision.get(), 3);
                assert_eq!(tc.epoch.get(), 1);
                assert_eq!(tc.generation.get(), 1);
                saw_trust_changed = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(saw_trust_changed, "must receive trust.changed after revoke");
}
