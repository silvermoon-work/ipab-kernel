//! ABI §9 Suite 4 — Supervised `.mjs` Sessions, NDJSON Requests/Out-of-Order Replies,
//! Read-Only Materialization, Binary Non-UTF-8 Stderr Ring, Tombstones, and Process-Group Reaping.
//!
//! Pure black-box conformance tests spawning the real `ipab-kernel` binary + real Node `.mjs` Bundles.

mod common;

use std::time::{Duration, Instant};

use common::{
    find_node_binary, post_control, post_raw, upload_and_commit_node_bundle, DaemonProcess,
    SpawnOptions, TestTrustFixture, WorkspaceTempDir,
};
use ipab_protocol::v2::KernelInfo;
use ipab_protocol::{
    to_string_canonical, Authority, Bytes, Empty, ErrorCode, Exit, LogWindow, Payload,
    SessionIdRequest, SessionListResponse, SessionNotifyRequest, SessionReadLogsRequest,
    SessionRequestParams, SessionStartRequest, Snapshot, State, TrustApplyRequest,
    TrustApplyResponse, TrustEvaluateRequest, TrustInstallRequest, UInt, Verdict,
};

async fn request(sock: &std::path::Path, params: &SessionRequestParams) -> Payload {
    let body = to_string_canonical(params).unwrap();
    let response = post_raw(
        sock,
        "/v2/session/request",
        "application/json",
        body.as_bytes(),
    )
    .await;
    if response.status != 200 {
        let session_id = params.session_id.clone();
        let snapshot: Snapshot = post_control(
            sock,
            "/v2/session/inspect",
            &SessionIdRequest {
                session_id: session_id.clone(),
            },
        )
        .await;
        let logs: LogWindow = post_control(
            sock,
            "/v2/session/readLogs",
            &SessionReadLogsRequest {
                session_id,
                offset: None,
                limit: UInt::new(4096),
            },
        )
        .await;
        panic!(
            "session request returned {}: {}; child state: {:?}; stderr: {:?}",
            response.status,
            String::from_utf8_lossy(&response.body),
            snapshot.process.state,
            String::from_utf8_lossy(logs.data.as_slice())
        );
    }
    assert_eq!(response.header("cache-control"), Some("no-store"));
    response.json()
}

async fn authorize_bundle(
    sock: &std::path::Path,
    fixture: &TestTrustFixture,
    app_cid: &ipab_protocol::Cid,
) {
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
        app_cid,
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
}

#[tokio::test]
async fn session_01_03_04_05_node_bundle_readonly_argv_out_of_order_and_tombstone() {
    let tmp = WorkspaceTempDir::new("s4-session-e2e");
    let fixture = TestTrustFixture::generate(1);
    let root_jwk_path = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk_path)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path().to_path_buf();

    // Real Node .mjs Bundle exercising:
    // - exact argv preservation
    // - read-only materialization check (attempting to write into bundle dir must fail)
    // - out-of-order concurrent request replies
    // - notify handling
    let app_script = r#"
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const bundleDir = path.dirname(fileURLToPath(import.meta.url));
let readonlyOk = false;
try {
  fs.writeFileSync(path.join(bundleDir, "should-fail.txt"), "nope");
} catch (e) {
  readonlyOk = true;
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const raw = Buffer.from(msg.payload.data, "base64url").toString("utf8");
    const req = JSON.parse(raw);
    const delayMs = req.delayMs || 0;
    setTimeout(() => {
      const replyData = Buffer.from(JSON.stringify({
        tag: req.tag,
        argv: process.argv.slice(2),
        readonlyOk,
      })).toString("base64url");
      process.stdout.write(JSON.stringify({
        kind: "response",
        id: msg.id,
        payload: { data: replyData }
      }) + "\n");
    }, delayMs);
  } else if (msg.kind === "notify") {
    const raw = Buffer.from(msg.payload.data, "base64url").toString("utf8");
    process.stderr.write("NOTIFY:" + raw + "\n");
  } else if (msg.kind === "stop") {
    process.exit(0);
  }
});
"#;

    let app_cid = upload_and_commit_node_bundle(&sock, "/apps/echo", app_script).await;

    // Untrusted start must fail closed with 403 trust.untrusted!
    let untrusted_body = to_string_canonical(&SessionStartRequest {
        app_cid: app_cid.clone(),
        argv: vec![],
    })
    .unwrap();
    let untrusted_resp = post_raw(
        &sock,
        "/v2/session/start",
        "application/json",
        untrusted_body.as_bytes(),
    )
    .await;
    assert_eq!(untrusted_resp.status, 403);
    assert_eq!(
        untrusted_resp.failure().error.code,
        ErrorCode::TrustUntrusted
    );

    // Authorize exact Bundle CID and launch with Unicode, spaces, and option-like argv.
    authorize_bundle(&sock, &fixture, &app_cid).await;
    let argv = vec![
        "--flag=val".to_string(),
        "hello world".to_string(),
        "中文参数".to_string(),
        "".to_string(),
    ];
    let started: Snapshot = post_control(
        &sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_cid.clone(),
            argv: argv.clone(),
        },
    )
    .await;
    assert_eq!(started.process.state, State::Running);
    assert_eq!(started.process.argv, argv);
    let sid = started.process.session_id.clone();

    // session.inspect & session.list must return identical original argv.
    let inspected: Snapshot = post_control(
        &sock,
        "/v2/session/inspect",
        &SessionIdRequest {
            session_id: sid.clone(),
        },
    )
    .await;
    assert_eq!(inspected.process.argv, argv);

    let listed: SessionListResponse = post_control(&sock, "/v2/session/list", &Empty {}).await;
    assert!(listed
        .processes
        .iter()
        .any(|s| s.session_id == sid && s.argv == argv));

    // Concurrent out-of-order requests: slow (120ms) and fast (0ms) must route to exact callers!
    let sock_a = sock.clone();
    let sock_b = sock.clone();
    let sid_a = sid.clone();
    let sid_b = sid.clone();
    let (res_slow, res_fast): (Payload, Payload) = tokio::join!(
        async move {
            request(
                &sock_a,
                &SessionRequestParams {
                    session_id: sid_a,
                    payload: Payload {
                        data: Bytes::new(br#"{"tag":"slow","delayMs":120}"#.to_vec()),
                    },
                    timeout_milliseconds: UInt::new(5000),
                },
            )
            .await
        },
        async move {
            request(
                &sock_b,
                &SessionRequestParams {
                    session_id: sid_b,
                    payload: Payload {
                        data: Bytes::new(br#"{"tag":"fast","delayMs":0}"#.to_vec()),
                    },
                    timeout_milliseconds: UInt::new(5000),
                },
            )
            .await
        }
    );

    let slow_val: serde_json::Value = serde_json::from_slice(res_slow.data.as_slice()).unwrap();
    let fast_val: serde_json::Value = serde_json::from_slice(res_fast.data.as_slice()).unwrap();
    assert_eq!(slow_val["tag"], "slow");
    assert_eq!(fast_val["tag"], "fast");
    assert_eq!(
        fast_val["readonlyOk"], true,
        "materialized Bundle directory must be read-only"
    );
    assert_eq!(fast_val["argv"], serde_json::json!(argv));

    // session.notify -> verify stderr received it.
    let _: Empty = post_control(
        &sock,
        "/v2/session/notify",
        &SessionNotifyRequest {
            session_id: sid.clone(),
            payload: Payload {
                data: Bytes::new(b"ping-notify".to_vec()),
            },
        },
    )
    .await;

    // Graceful stop and verify exited tombstone retention.
    let _: Snapshot = post_control(
        &sock,
        "/v2/session/stop",
        &SessionIdRequest {
            session_id: sid.clone(),
        },
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap: Snapshot = post_control(
            &sock,
            "/v2/session/inspect",
            &SessionIdRequest {
                session_id: sid.clone(),
            },
        )
        .await;
        if let State::Exited { exit, .. } = snap.process.state {
            assert_eq!(exit, Exit::Code { code: UInt::new(0) });
            break;
        }
        assert!(Instant::now() < deadline, "session did not exit after stop");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let logs: LogWindow = post_control(
        &sock,
        "/v2/session/readLogs",
        &SessionReadLogsRequest {
            session_id: sid,
            offset: None,
            limit: UInt::new(4096),
        },
    )
    .await;
    assert!(
        String::from_utf8_lossy(logs.data.as_slice()).contains("NOTIFY:ping-notify"),
        "stderr log must contain notify marker"
    );
}

#[tokio::test]
async fn session_07_09_binary_stderr_ring_truncation_and_process_group_reaping() {
    let tmp = WorkspaceTempDir::new("s4-ring-reap");
    let fixture = TestTrustFixture::generate(2);
    let root_jwk_path = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk_path)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    // Node Bundle that:
    // 1. Spawns a long-lived child process in the same process group.
    // 2. Writes > 300 KiB of raw binary (NUL + invalid UTF-8, no newlines) to stderr.
    // 3. Replies to a request with the descendant child PID.
    let script = r#"
import { spawn } from "node:child_process";
import readline from "node:readline";

const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 60000)"], {
  stdio: "ignore",
});

// Emit 300 KiB of non-UTF-8 binary data (0x00, 0xFF, 0xFE, 0x80) with no newlines.
const chunk = Buffer.alloc(16 * 1024);
for (let i = 0; i < chunk.length; i++) {
  chunk[i] = [0x00, 0xff, 0xfe, 0x80][i % 4];
}
for (let k = 0; k < 20; k++) {
  process.stderr.write(chunk);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const replyData = Buffer.from(JSON.stringify({ childPid: child.pid })).toString("base64url");
    process.stdout.write(JSON.stringify({
      kind: "response",
      id: msg.id,
      payload: { data: replyData }
    }) + "\n");
  }
});
"#;

    let app_cid = upload_and_commit_node_bundle(sock, "/apps/reap", script).await;
    authorize_bundle(sock, &fixture, &app_cid).await;

    let started: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;
    let sid = started.process.session_id;

    // Fetch descendant PID via request.
    let reply: Payload = request(
        sock,
        &SessionRequestParams {
            session_id: sid.clone(),
            payload: Payload {
                data: Bytes::new(b"{}".to_vec()),
            },
            timeout_milliseconds: UInt::new(5000),
        },
    )
    .await;
    let reply_val: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    let child_pid = reply_val["childPid"].as_u64().expect("childPid") as u32;
    assert!(child_pid > 0);

    // Wait for stderr ring to absorb all 320 KiB and wrap past 256 KiB (first > 0).
    let deadline = Instant::now() + Duration::from_secs(5);
    let logs = loop {
        let w: LogWindow = post_control(
            sock,
            "/v2/session/readLogs",
            &SessionReadLogsRequest {
                session_id: sid.clone(),
                offset: Some(ipab_protocol::U64::new(0)),
                limit: UInt::new(65536),
            },
        )
        .await;
        if w.first.get() > 0 && w.end.get() >= 300 * 1024 {
            break w;
        }
        assert!(
            Instant::now() < deadline,
            "stderr ring did not wrap in time"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    assert!(
        logs.first.get() > 0,
        "ring must truncate old bytes (first > 0)"
    );
    assert!(
        logs.end.get() - logs.first.get() <= 256 * 1024,
        "retained binary window must be <= 256 KiB"
    );
    assert_eq!(logs.data.as_slice().len(), 65536);
    // Verify non-UTF-8 binary pattern survived intact.
    assert!(logs.data.as_slice().contains(&0x00));
    assert!(logs.data.as_slice().contains(&0xff));

    // Kill the session and verify the entire process group (including descendant) is reaped!
    let _: Snapshot = post_control(
        sock,
        "/v2/session/kill",
        &SessionIdRequest {
            session_id: sid.clone(),
        },
    )
    .await;

    let reap_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap: Snapshot = post_control(
            sock,
            "/v2/session/inspect",
            &SessionIdRequest {
                session_id: sid.clone(),
            },
        )
        .await;
        if matches!(snap.process.state, State::Exited { .. }) {
            break;
        }
        assert!(
            Instant::now() < reap_deadline,
            "session did not exit after kill"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Confirm descendant PID is gone via OS liveness check (Unix kill(pid, 0) / Windows OpenProcess).
    assert!(
        !common::is_pid_alive(child_pid),
        "descendant process pid {child_pid} must be reaped before session reaches Exited"
    );
}
