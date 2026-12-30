//! Phase 5 TDD Suite 5: Graceful shutdown (reaping active Node children + removing socket & lock)
//! and cross-subsystem failure isolation (corrupt trust DB -> 503 trust.unavailable while content stays healthy).
//! Covers test-plan rows LIFE-01–06.

#![cfg(unix)]

mod common;

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn life_03_missing_trust_cannot_reinitialize_after_successful_boot() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = KernelConfig::new(tmp.path().join("wb"));
    cfg.trust_root_jwk = Some(common::TestTrustKeys::generate(42).root_jwk);
    cfg.init_trust_if_missing = true;
    let daemon = KernelDaemon::start(cfg.clone()).await.unwrap();
    let _: Authority =
        common::post_control(daemon.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    daemon.shutdown().await.unwrap();
    std::fs::rename(cfg.state_dir.join("trust"), tmp.path().join("offline")).unwrap();
    let daemon = KernelDaemon::start(cfg).await.unwrap();
    let response = common::post_raw(
        daemon.endpoint(),
        "/v2/trust/inspect",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(response.status, 503);
    assert_eq!(response.failure().error.code, ErrorCode::TrustUnavailable);
    let _: Empty = common::post_control(daemon.endpoint(), "/v2/kernel/ping", &Empty {}).await;
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn life_05_shutdown_closes_reusable_connections_and_incomplete_uploads() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = KernelConfig::new(tmp.path().join("wb"));
    let daemon = KernelDaemon::start(cfg.clone()).await.unwrap();
    let mut control = tokio::net::UnixStream::connect(daemon.endpoint().path())
        .await
        .unwrap();
    control.write_all(b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}").await.unwrap();
    assert_eq!(common::read_http_response(&mut control).await.status, 200);
    let mut upload = tokio::net::UnixStream::connect(daemon.endpoint().path())
        .await
        .unwrap();
    upload.write_all(b"POST /v2/content/file HTTP/1.1\r\nHost: localhost\r\nContent-Length: 42\r\nContent-Type: application/octet-stream\r\nExpect: 100-continue\r\n\r\n").await.unwrap();
    assert_eq!(common::read_http_response(&mut upload).await.status, 100);
    tokio::time::timeout(Duration::from_secs(3), async {
        daemon.shutdown().await.unwrap();
        for mut stream in [control, upload] {
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
        KernelDaemon::start(cfg)
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    })
    .await
    .expect("shutdown must not wait for client I/O");
}

use ipab_kernel::{KernelConfig, KernelDaemon};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse, KernelInfo};
use ipab_protocol::{
    Authority, Change, Condition, Empty, ErrorCode, LogWindow, Path as IpabPath, Receipt,
    SessionReadLogsRequest, SessionStartRequest, Snapshot, TrustApplyRequest, TrustApplyResponse,
    TrustEvaluateRequest, TrustInstallRequest, UInt, Verdict,
};

#[cfg(unix)]
#[tokio::test]
async fn life_05_06_graceful_shutdown_reaps_node_child_and_removes_socket_and_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-shutdown");
    let keys = common::TestTrustKeys::generate(20);

    let mut cfg = KernelConfig::new(&state_dir);
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.stop_grace = Duration::from_millis(400);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let dev_id = running.device_id().clone();
    let sock_path = running.endpoint().path().to_path_buf();
    let old_boot = running.boot_id().to_string();

    // Long-running Node app that prints its PID to stderr and ignores stdin.
    let sleeper = r#"
process.stderr.write("PID=" + process.pid + "\n");
setInterval(() => {}, 10000);
"#;
    let app_cid =
        common::upload_and_commit_node_bundle(running.endpoint(), "/apps/sleeper", sleeper).await;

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

    let snap: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;

    // Wait briefly and extract child PID from stderr ring.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let logs: LogWindow = common::post_control(
        running.endpoint(),
        "/v2/session/readLogs",
        &SessionReadLogsRequest {
            session_id: snap.process.session_id,
            offset: None,
            limit: UInt::new(1024),
        },
    )
    .await;
    let text = String::from_utf8_lossy(logs.data.as_slice());
    let pid: i32 = text
        .lines()
        .find_map(|l| l.strip_prefix("PID="))
        .expect("child should report PID=...")
        .trim()
        .parse()
        .expect("numeric PID");

    let head_before: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;

    // Graceful shutdown must reap the Node child and remove the owned UDS socket & lock.
    running.shutdown().await.expect("graceful shutdown");

    assert!(
        !sock_path.exists(),
        "owned UDS socket must be removed on shutdown: {}",
        sock_path.display()
    );

    // Confirm the Node child is no longer alive (kill(pid, 0) returns ESRCH).
    #[allow(unsafe_code)]
    let alive = unsafe { libc::kill(pid, 0) == 0 };
    assert!(!alive, "Node child PID {pid} must be reaped on shutdown");

    // Immediate restart on the same state_dir succeeds with preserved deviceId & HEAD and new boot.
    let mut cfg2 = KernelConfig::new(&state_dir);
    cfg2.trust_root_jwk = Some(keys.root_jwk.clone());
    let restarted = KernelDaemon::start(cfg2).await.expect("restart daemon");
    let head_after: KernelInfo =
        common::post_control(restarted.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let head_after_root: ipab_protocol::v2::RootSnapshot = common::post_control(
        restarted.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(head_after.device_id, dev_id);
    assert_eq!(head_after_root.head_cid, head_before.head_cid);
    assert_ne!(restarted.boot_id(), old_boot);

    restarted.shutdown().await.expect("shutdown restarted");
}

#[cfg(unix)]
#[tokio::test]
async fn life_03_04_trust_db_corruption_isolated_as_503_while_content_stays_healthy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-corrupt-trust");
    let keys = common::TestTrustKeys::generate(30);

    // 1. Clean initial boot so trust DB is created on disk.
    let mut cfg1 = KernelConfig::new(&state_dir);
    cfg1.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg1.init_trust_if_missing = true;
    cfg1.node_path = Some(common::find_node_binary());
    let running1 = KernelDaemon::start(cfg1).await.expect("initial start");
    let app_cid = common::upload_and_commit_node_bundle(
        running1.endpoint(),
        "/apps/noop",
        "process.exit(0);\n",
    )
    .await;
    let canonical_dir = running1.state_dir().to_path_buf();
    running1.shutdown().await.expect("shutdown initial");

    // 2. Corrupt the isolated trust SQLite DB on disk (`<state_dir>/trust/trust.db`).
    let trust_db_path = canonical_dir
        .join("trust")
        .join(ipab_trust::TRUST_DB_FILENAME);
    assert!(
        trust_db_path.exists(),
        "isolated trust DB must exist at {}",
        trust_db_path.display()
    );
    std::fs::write(&trust_db_path, b"CORRUPTED-TRUST-DB-BYTES-NOT-SQLITE")
        .expect("corrupt trust db");

    // 3. Reopen daemon with init_trust_if_missing = false: daemon starts, trust fails closed (503).
    let mut cfg2 = KernelConfig::new(&state_dir);
    cfg2.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg2.init_trust_if_missing = false;
    cfg2.node_path = Some(common::find_node_binary());
    let running2 = KernelDaemon::start(cfg2)
        .await
        .expect("daemon should still start with isolated trust failure");

    // trust.inspect -> 503 trust.unavailable
    let t_resp = common::post_raw(
        running2.endpoint(),
        "/v2/trust/inspect",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(t_resp.status, 503);
    assert_eq!(t_resp.failure().error.code, ErrorCode::TrustUnavailable);

    // session.start -> 503 trust.unavailable (never fails open!)
    let start_body = serde_json::to_vec(&SessionStartRequest {
        app_cid,
        argv: vec![],
    })
    .unwrap();
    let s_resp = common::post_raw(
        running2.endpoint(),
        "/v2/session/start",
        "application/json",
        &start_body,
    )
    .await;
    assert_eq!(s_resp.status, 503);
    assert_eq!(s_resp.failure().error.code, ErrorCode::TrustUnavailable);

    // Meanwhile kernel.ping, kernel.inspect, and content plane stay 100% healthy!
    let _: Empty = common::post_control(running2.endpoint(), "/v2/kernel/ping", &Empty {}).await;
    let _: KernelInfo =
        common::post_control(running2.endpoint(), "/v2/kernel/inspect", &Empty {}).await;

    let receipt: Receipt = common::post_raw(
        running2.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"healthy-content-plane",
    )
    .await
    .json();
    let _: ContentCommitResponse = common::post_control(
        running2.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/still-works.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    running2.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn trust_root_inside_content_dir_fails_closed_while_external_readonly_root_succeeds() {
    let keys = common::TestTrustKeys::generate(88);
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("wb-cold-root");
    let content_dir = state_dir.join("content");
    // Test trust isolation with a valid content store, not an unrecognized nonempty directory.
    drop(ipab_store::ContentStore::open(ipab_store::StoreConfig::new(&content_dir)).unwrap());

    // Place root JWK inside `<state-dir>/content`: MUST fail closed (503 trust.unavailable).
    let bad_root_path = content_dir.join("root.jwk.json");
    std::fs::write(&bad_root_path, serde_json::to_vec(&keys.root_jwk).unwrap()).unwrap();

    let mut cfg_bad = KernelConfig::new(&state_dir);
    cfg_bad.trust_root_path = Some(bad_root_path);
    cfg_bad.init_trust_if_missing = true;
    let running_bad = KernelDaemon::start(cfg_bad).await.expect("daemon starts");
    let resp = common::post_raw(
        running_bad.endpoint(),
        "/v2/trust/inspect",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(resp.status, 503);
    assert_eq!(resp.failure().error.code, ErrorCode::TrustUnavailable);
    let _: Empty = common::post_control(running_bad.endpoint(), "/v2/kernel/ping", &Empty {}).await;
    running_bad.shutdown().await.expect("shutdown");

    // Place root JWK outside content dir (read-only 0400 on Unix): MUST succeed!
    let good_root_path = tmp.path().join("external-root.jwk.json");
    std::fs::write(&good_root_path, serde_json::to_vec(&keys.root_jwk).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&good_root_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    let mut cfg_good = KernelConfig::new(&state_dir);
    cfg_good.trust_root_path = Some(good_root_path);
    let uninitialized = KernelDaemon::start(cfg_good.clone()).await.unwrap();
    let response = common::post_raw(
        uninitialized.endpoint(),
        "/v2/trust/inspect",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(response.status, 503);
    assert!(!state_dir.join("trust.initialized").exists());
    uninitialized.shutdown().await.unwrap();

    cfg_good.init_trust_if_missing = true;
    let running_good = KernelDaemon::start(cfg_good).await.expect("daemon starts");
    let auth: ipab_protocol::Authority =
        common::post_control(running_good.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(auth.root, keys.root_kid);
    running_good.shutdown().await.expect("shutdown");
}
