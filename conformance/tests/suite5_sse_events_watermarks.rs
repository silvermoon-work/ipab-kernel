//! ABI §9 Suite 5 — SSE Event Publication, `Last-Event-ID` Replay, Pre-Open 409 Validation,
//! `events.checkpoint` Safe Watermarks (`EVT-06`), Filters, Slow-Subscriber Eviction, and Snapshots.
//!
//! Pure black-box conformance tests over real `ipab-kernel` HTTP/1.1 + SSE UDS IPC.

#![cfg(unix)]

mod common;

use std::time::Duration;

use common::{
    find_node_binary, post_control, post_raw, upload_and_commit_node_bundle, DaemonProcess,
    SpawnOptions, SseClient, TestTrustFixture, WorkspaceTempDir,
};
use ipab_protocol::{
    Authority, Change, Condition, ContentCommitRequest, ContentCommitResponse, Detail, Empty,
    ErrorCode, HeadChangedEvent, KernelInfo, Path as IpabPath, Receipt, SessionIdRequest,
    SessionStartRequest, Snapshot, TrustApplyRequest, TrustApplyResponse, TrustEvaluateRequest,
    TrustInstallRequest, Verdict,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[tokio::test]
async fn events_01_02_06_live_delivery_replay_checkpoint_and_snapshot_watermark() {
    let tmp = WorkspaceTempDir::new("s5-sse-live");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    let info0: KernelInfo = post_control(sock, "/v1/kernel/inspect", &Empty {}).await;
    let boot = info0.cursor.boot().to_string();

    let mut sse = SseClient::connect(sock, "topics=*&sessions=*", None)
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
    let r1: Receipt = post_raw(sock, "/v1/content/file", "application/octet-stream", b"e1")
        .await
        .json();
    let c1: ContentCommitResponse = post_control(
        sock,
        "/v1/content/commit",
        &ContentCommitRequest {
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

    let r2: Receipt = post_raw(sock, "/v1/content/file", "application/octet-stream", b"e2")
        .await
        .json();
    let c2: ContentCommitResponse = post_control(
        sock,
        "/v1/content/commit",
        &ContentCommitRequest {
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
    let mut replay = SseClient::connect(sock, "topics=*&sessions=*", Some(&c1.cursor.to_string()))
        .await
        .expect("SSE replay 200");

    let replayed = replay
        .next_event(Duration::from_secs(3))
        .await
        .expect("replayed ev2");
    assert_eq!(replayed.event, "content.headChanged");
    assert_eq!(replayed.id.as_deref(), Some(c2.cursor.to_string().as_str()));

    let r3: Receipt = post_raw(sock, "/v1/content/file", "application/octet-stream", b"e3")
        .await
        .json();
    let c3: ContentCommitResponse = post_control(
        sock,
        "/v1/content/commit",
        &ContentCommitRequest {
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
    let info_final: KernelInfo = post_control(sock, "/v1/kernel/inspect", &Empty {}).await;
    assert_eq!(info_final.head_cid, c3.head_cid);
    assert_eq!(info_final.cursor, c3.cursor);
}

#[tokio::test]
async fn events_03_invalid_ahead_and_old_boot_cursors_reject_before_sse() {
    let tmp = WorkspaceTempDir::new("s5-sse-409");
    let state_dir = tmp.path().join("wb");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v1/kernel/inspect", &Empty {}).await;
    let old_boot = info.cursor.boot().to_string();

    // Malformed cursor syntax -> 400 before SSE
    let bad_syntax = SseClient::connect(sock, "topics=*&sessions=*", Some("not-a-cursor"))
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
    let ahead_err = SseClient::connect(sock, "topics=*&sessions=*", Some(&ahead_id))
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
        "topics=*&sessions=*",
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

    let info0: KernelInfo = post_control(sock, "/v1/kernel/inspect", &Empty {}).await;
    let boot = info0.cursor.boot().to_string();

    // Commit two content changes (sequences 1 and 2).
    for name in ["/f1.txt", "/f2.txt"] {
        let r: Receipt = post_raw(
            sock,
            "/v1/content/file",
            "application/octet-stream",
            name.as_bytes(),
        )
        .await
        .json();
        let _: ContentCommitResponse = post_control(
            sock,
            "/v1/content/commit",
            &ContentCommitRequest {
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
        "topics=session.*&sessions=*",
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
    let r3: Receipt = post_raw(sock, "/v1/content/file", "application/octet-stream", b"f3")
        .await
        .json();
    let c3: ContentCommitResponse = post_control(
        sock,
        "/v1/content/commit",
        &ContentCommitRequest {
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
    let mut slow_stream = UnixStream::connect(sock).await.expect("connect slow SSE");
    slow_stream
        .write_all(b"GET /v1/events?topics=*&sessions=* HTTP/1.1\r\nHost: localhost\r\n\r\n")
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
    let mut healthy = SseClient::connect(sock, "topics=*&sessions=*", None)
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
    let info: KernelInfo = post_control(sock, "/v1/kernel/inspect", &Empty {}).await;
    let roster = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority =
        post_control(sock, "/v1/trust/install", &TrustInstallRequest { roster }).await;
    let v: Verdict = post_control(
        sock,
        "/v1/trust/evaluate",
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
        "/v1/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let started: Snapshot = post_control(
        sock,
        "/v1/session/start",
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
    let _: Empty = post_control(sock, "/v1/kernel/ping", &Empty {}).await;

    let _ = post_raw(
        sock,
        "/v1/session/kill",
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
