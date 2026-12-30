//! ABI §9 Suite 7 — Per-Plane Concurrency Budgets (`503 kernel.busy`), Reserved Ping Slot,
//! and Graceful `SIGTERM` Daemon Shutdown Reaping Active Sessions & Releasing Socket/Lock.
//!
//! Pure black-box conformance tests over real `ipab-kernel` OS processes.

mod common;

use std::time::Duration;

use common::{
    find_node_binary, post_control, post_raw, upload_and_commit_node_bundle, DaemonProcess,
    SpawnOptions, SseClient, TestTrustFixture, WorkspaceTempDir,
};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse, KernelInfo};
use ipab_protocol::{
    Authority, Bytes, Change, Condition, Empty, ErrorCode, Path as IpabPath, Payload, Receipt,
    SessionRequestParams, SessionStartRequest, Snapshot, TrustApplyRequest, TrustApplyResponse,
    TrustEvaluateRequest, TrustInstallRequest, UInt, Verdict,
};

#[tokio::test]
async fn budget_01_subscription_saturation_503_kernel_busy_while_ping_and_data_stay_responsive() {
    let tmp = WorkspaceTempDir::new("s7-budgets");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    // Fill the entire ABI §2.3 default subscription budget (32 active SSE streams).
    let mut subs = Vec::with_capacity(32);
    for i in 0..32usize {
        let mut s = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
            .await
            .unwrap_or_else(|e| panic!("subscription #{i} should succeed, got {}", e.status));
        let cp = s
            .next_event(Duration::from_secs(3))
            .await
            .expect("initial checkpoint");
        assert_eq!(cp.event, "events.checkpoint");
        subs.push(s);
    }

    // 33rd SSE subscription must be rejected with 503 kernel.busy!
    let overflow = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .err()
        .expect("33rd subscription must fail with 503 kernel.busy");
    assert_eq!(overflow.status, 503);
    assert_eq!(overflow.failure().error.code, ErrorCode::KernelBusy);

    // While subscription plane is 100% saturated, reserved kernel.ping and independent data plane
    // MUST remain immediately responsive!
    let _: Empty = post_control(sock, "/v2/kernel/ping", &Empty {}).await;
    let rec: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        b"unblocked-data-plane",
    )
    .await
    .json();
    assert!(!rec.cid.as_str().is_empty());

    // Release one subscription slot and publish one event so the server immediately detects
    // the closed peer socket and reclaims the permit -> a new subscriber must be admitted cleanly!
    drop(subs.pop());
    let _: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/wake-sse.txt").unwrap(),
                cid: rec.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let mut recovered = None;
    for _ in 0..20 {
        match SseClient::connect(sock, "topics=*&sessions=*&roots=*", None).await {
            Ok(client) => {
                recovered = Some(client);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    let mut recovered = recovered.expect("freed subscription slot must accept new subscriber");
    let cp = recovered
        .next_event(Duration::from_secs(3))
        .await
        .expect("checkpoint on recovered slot");
    assert_eq!(cp.event, "events.checkpoint");
}

#[tokio::test]
async fn budget_05_graceful_sigterm_reaps_active_sessions_and_removes_socket_and_lock() {
    let tmp = WorkspaceTempDir::new("s7-sigterm");
    let state_dir = tmp.path().join("wb");
    let fixture = TestTrustFixture::generate(40);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());

    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(&state_dir)
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path().to_path_buf();

    // Long-running Node app that spawns a descendant and reports both PIDs via NDJSON request.
    let sleeper_script = r#"
import { spawn } from "node:child_process";
import readline from "node:readline";

const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 60000)"], {
  stdio: "ignore",
});

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const data = Buffer.from(JSON.stringify({
      leaderPid: process.pid,
      childPid: child.pid,
    })).toString("base64url");
    process.stdout.write(JSON.stringify({
      kind: "response",
      id: msg.id,
      payload: { data }
    }) + "\n");
  }
});
"#;

    let app_cid = upload_and_commit_node_bundle(&sock, "/apps/sleeper", sleeper_script).await;
    let info: KernelInfo = post_control(&sock, "/v2/kernel/inspect", &Empty {}).await;
    let roster = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority =
        post_control(&sock, "/v2/trust/install", &TrustInstallRequest { roster }).await;
    let v: Verdict = post_control(
        &sock,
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
        &sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;

    let started: Snapshot = post_control(
        &sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;

    let pids_payload: Payload = post_control(
        &sock,
        "/v2/session/request",
        &SessionRequestParams {
            session_id: started.process.session_id,
            payload: Payload {
                data: Bytes::new(b"{}".to_vec()),
            },
            timeout_milliseconds: UInt::new(5000),
        },
    )
    .await;
    let pids: serde_json::Value = serde_json::from_slice(pids_payload.data.as_slice()).unwrap();
    let leader_pid = pids["leaderPid"].as_u64().unwrap() as u32;
    let child_pid = pids["childPid"].as_u64().unwrap() as u32;

    // Shut down the real ipab-kernel OS daemon (SIGTERM on Unix, Job-close termination on Windows)!
    let status = daemon.graceful_shutdown().await;
    #[cfg(unix)]
    {
        assert!(
            status.success(),
            "ipab-kernel must exit cleanly (status 0) on SIGTERM, got {status}"
        );

        // Socket must be removed after graceful shutdown.
        assert!(
            !sock.exists(),
            "UDS socket {} must be removed on graceful SIGTERM shutdown",
            sock.display()
        );
    }
    #[cfg(windows)]
    let _ = status;

    // Both the Node leader and its descendant child must be completely reaped!
    for (label, pid) in [("leader", leader_pid), ("descendant", child_pid)] {
        #[cfg(windows)]
        tokio::time::timeout(Duration::from_secs(5), async {
            while common::is_pid_alive(pid) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Job-close termination must complete");
        assert!(
            !common::is_pid_alive(pid),
            "{label} process pid {pid} must be reaped during daemon shutdown"
        );
    }

    // Lock must be released: starting a new daemon on the same state_dir succeeds immediately.
    let restarted = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let _: Empty = post_control(restarted.socket_path(), "/v2/kernel/ping", &Empty {}).await;
}
