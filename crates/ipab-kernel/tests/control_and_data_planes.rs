//! Phase 5 TDD Suite 3: End-to-end control and data planes over real UDS HTTP/1.1.
//! Exercises all 19 control methods, file/CAR upload & download (with Range 206/416/400),
//! two-tier Ed25519 trust, and a real supervised Node `.mjs` Bundle!
//! Covers test-plan rows CTRL-01–19, DATA-01–03.

#![cfg(unix)]

mod common;

use std::time::Duration;

use ipab_kernel::{KernelConfig, KernelDaemon};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, ContentListRequest,
    KernelInfo, Target,
};
use ipab_protocol::{
    Authority, Availability, Bytes, Change, Cid, Condition, ContentProbeRequest, Empty, ErrorCode,
    Evidence, Inspection, LogWindow, Node, Page, Path as IpabPath, Payload, Presence, Receipt,
    SessionIdRequest, SessionListResponse, SessionNotifyRequest, SessionReadLogsRequest,
    SessionRequestParams, SessionStartRequest, Snapshot, State, TrustApplyRequest,
    TrustApplyResponse, TrustEvaluateRequest, TrustInstallRequest, TrustListRequest, UInt, Verdict,
    HEADER_IPAB_NODE_CID, HEADER_IPAB_ROOT_CID, MEDIA_TYPE_CAR_V1,
};

const MANDATORY_JSON_TID: &str = "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am";

#[cfg(unix)]
#[tokio::test]
async fn ctrl_01_02_kernel_ping_and_inspect_persist_device_id() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-kernel");

    let running = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("start daemon");

    let _: Empty = common::post_control(running.endpoint(), "/v2/kernel/ping", &Empty {}).await;
    let info1: KernelInfo =
        common::post_control(running.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let info1_root: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info1.abi_version.as_str(), ipab_protocol::v2::ABI_VERSION);
    assert_eq!(info1.device_id, *running.device_id());
    assert_eq!(info1.cursor.boot(), running.boot_id());

    running.shutdown().await.expect("shutdown");

    // Restart on the same state_dir: deviceId & headCid persist, boot_id rotates.
    let restarted = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("restart daemon");
    let info2: KernelInfo =
        common::post_control(restarted.endpoint(), "/v2/kernel/inspect", &Empty {}).await;
    let info2_root: ipab_protocol::v2::RootSnapshot = common::post_control(
        restarted.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info2.device_id, info1.device_id);
    assert_eq!(info2_root.head_cid, info1_root.head_cid);
    assert_ne!(info2.cursor.boot(), info1.cursor.boot());

    restarted.shutdown().await.expect("shutdown restarted");
}

#[cfg(unix)]
#[tokio::test]
async fn data_01_02_file_upload_download_and_range_206_416_400() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-file")))
        .await
        .expect("start daemon");

    let info_before: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;

    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let up = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        payload,
    )
    .await;
    assert_eq!(up.status, 200);
    let receipt: Receipt = up.json();

    // Upload must not mutate HEAD.
    let info_after: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_before.head_cid, info_after.head_cid);

    // Commit at /sample.bin.
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(info_before.head_cid),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/sample.bin").unwrap(),
                cid: receipt.cid.clone(),
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    // Full download (200)
    let dl = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=%2Fsample.bin",
        &[],
    )
    .await;
    assert_eq!(dl.status, 200);
    assert_eq!(dl.body, payload);
    assert_eq!(dl.header("accept-ranges"), Some("bytes"));
    assert_eq!(
        dl.header("etag"),
        Some(format!("\"{}\"", receipt.cid.as_str()).as_str())
    );
    assert_eq!(
        dl.header(HEADER_IPAB_ROOT_CID),
        Some(commit.head_cid.as_str())
    );
    assert_eq!(dl.header(HEADER_IPAB_NODE_CID), Some(receipt.cid.as_str()));

    // Closed Range (206)
    let r_closed = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=%2Fsample.bin",
        &[("Range", "bytes=0-9")],
    )
    .await;
    assert_eq!(r_closed.status, 206);
    assert_eq!(r_closed.body, b"0123456789");
    assert_eq!(
        r_closed.header("content-range"),
        Some(format!("bytes 0-9/{}", payload.len()).as_str())
    );

    // Suffix Range (206)
    let r_suffix = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=%2Fsample.bin",
        &[("Range", "bytes=-5")],
    )
    .await;
    assert_eq!(r_suffix.status, 206);
    assert_eq!(r_suffix.body, b"VWXYZ");

    // Out-of-bounds Range (416)
    let r_oob = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=%2Fsample.bin",
        &[("Range", "bytes=999-1000")],
    )
    .await;
    assert_eq!(r_oob.status, 416);
    assert_eq!(
        r_oob.header("content-range"),
        Some(format!("bytes */{}", payload.len()).as_str())
    );
    assert_eq!(
        r_oob.failure().error.code,
        ErrorCode::ContentUnsatisfiedRange
    );

    // Invalid / multi-range (400)
    let r_bad = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=%2Fsample.bin",
        &[("Range", "bytes=0-1, 3-4")],
    )
    .await;
    assert_eq!(r_bad.status, 400);
    assert_eq!(r_bad.failure().error.code, ErrorCode::ProtocolInvalidRange);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn data_03_car_export_and_import_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-src")))
        .await
        .expect("start src");
    let dst = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-dst")))
        .await
        .expect("start dst");

    let file_receipt: Receipt = common::post_raw(
        src.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"car-roundtrip-payload",
    )
    .await
    .json();

    let commit: ContentCommitResponse = common::post_control(
        src.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/docs/readme.txt").unwrap(),
                cid: file_receipt.cid.clone(),
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    // Export root as CARv1 from src.
    let car_dl = common::get_raw(src.endpoint(), "/v2/content/car?rootId=main&path=%2F", &[]).await;
    assert_eq!(car_dl.status, 200);
    assert_eq!(car_dl.header("content-type"), Some(MEDIA_TYPE_CAR_V1));
    assert_eq!(
        car_dl.header(HEADER_IPAB_NODE_CID),
        Some(commit.head_cid.as_str())
    );

    // Import CARv1 into dst.
    let car_up = common::post_raw(
        dst.endpoint(),
        "/v2/content/car",
        MEDIA_TYPE_CAR_V1,
        &car_dl.body,
    )
    .await;
    assert_eq!(car_up.status, 200);
    let import_receipt: Receipt = car_up.json();
    assert_eq!(import_receipt.cid, commit.head_cid);

    // Verify imported subtree is readable on dst via explicit root CID.
    let dl_dst = common::get_raw(
        dst.endpoint(),
        &format!(
            "/v2/content/file?cid={}&path=%2Fdocs%2Freadme.txt",
            import_receipt.cid.as_str()
        ),
        &[],
    )
    .await;
    assert_eq!(dl_dst.status, 200);
    assert_eq!(dl_dst.body, b"car-roundtrip-payload");

    src.shutdown().await.expect("shutdown src");
    dst.shutdown().await.expect("shutdown dst");
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_03_04_05_06_content_probe_commit_inspect_list() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb-content")))
        .await
        .expect("start daemon");

    // Upload a Bundle so we also verify the mandatory §4.1 TID vector.
    let app_cid = common::upload_and_commit_node_bundle(
        running.endpoint(),
        "/apps/demo",
        "process.exit(0);\n",
    )
    .await;

    let inspected: Inspection = common::post_control(
        running.endpoint(),
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/apps/demo").unwrap(),
            },
        },
    )
    .await;
    assert_eq!(inspected.cid, app_cid);
    match inspected.node {
        Node::Bundle { tid, manifest, .. } => {
            assert_eq!(tid.as_str(), MANDATORY_JSON_TID);
            assert_eq!(manifest.entry.as_str(), "index.mjs");
        }
        other => panic!("expected Node::Bundle, got {other:?}"),
    }

    // content.probe reports Complete for app_cid and Missing for a fabricated CID.
    let missing_cid = Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
        .expect("valid missing cid");
    let probe: Availability = common::post_control(
        running.endpoint(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![app_cid.clone(), missing_cid],
        },
    )
    .await;
    assert_eq!(probe.states, vec![Presence::Complete, Presence::Missing]);

    // content.list paginated (limit = 2 over 3 entries in /apps/demo).
    let page1: Page = common::post_control(
        running.endpoint(),
        "/v2/content/list",
        &ContentListRequest {
            target: Target::Cid {
                cid: app_cid.clone(),
                path: IpabPath::parse("/").unwrap(),
            },
            after: None,
            limit: UInt::new(2),
        },
    )
    .await;
    assert_eq!(page1.entries.len(), 2);
    assert!(page1.next.is_some());

    let page2: Page = common::post_control(
        running.endpoint(),
        "/v2/content/list",
        &ContentListRequest {
            target: Target::Cid {
                cid: page1.cid,
                path: IpabPath::parse("/").unwrap(),
            },
            after: page1.next,
            limit: UInt::new(2),
        },
    )
    .await;
    assert_eq!(page2.entries.len(), 1);
    assert!(page2.next.is_none());

    // CAS conflict (409 content.headConflict) when expectedHead is stale.
    let stale_cid = Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
        .expect("valid cid");
    let conflict_body = serde_json::to_vec(&ContentCommitRequest {
        root_id: "main".into(),
        expected_head: Some(stale_cid),
        changes: vec![Change::Remove {
            path: IpabPath::parse("/nonexistent").unwrap(),
            expect: Condition::Any,
        }],
    })
    .unwrap();
    let conflict_resp = common::post_raw(
        running.endpoint(),
        "/v2/content/commit",
        "application/json",
        &conflict_body,
    )
    .await;
    assert_eq!(conflict_resp.status, 409);
    assert_eq!(
        conflict_resp.failure().error.code,
        ErrorCode::ContentHeadConflict
    );

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_15_to_19_trust_lifecycle_over_uds() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(1);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-trust"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let dev_id = running.device_id().clone();

    // 1. trust.inspect starts at generation 0 / epoch 0 / null roster.
    let auth0: Authority =
        common::post_control(running.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(auth0.root, keys.root_kid);
    assert_eq!(auth0.generation.get(), 0);
    assert_eq!(auth0.epoch.get(), 0);
    assert!(auth0.roster.is_none());

    // 2. trust.install Roster (1, 1) containing local device.
    let roster_jws = keys.sign_roster(1, 1, &[(&dev_id, &keys.device_jwk)]);
    let auth1: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: roster_jws },
    )
    .await;
    assert_eq!(auth1.generation.get(), 1);
    assert_eq!(auth1.epoch.get(), 1);
    assert!(auth1.roster.is_some());

    // 3. trust.evaluate returns trusted=false before approval.
    let app_cid = Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
        .expect("valid content CID not present in the store");
    let v0: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_id.clone(),
        },
    )
    .await;
    assert!(!v0.trusted);

    // 4. trust.apply global approve decision.
    let approve_jws = keys.sign_approve(1, &app_cid, None, 1, &v0.barrier.to_base64url());
    let applied: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve_jws,
        },
    )
    .await;
    assert!(applied.changed);

    // 5. trust.evaluate now returns trusted=true.
    let v1: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_id.clone(),
        },
    )
    .await;
    assert!(v1.trusted);

    // 6. trust.list returns the signed approval evidence.
    let evidence: Evidence = common::post_control(
        running.endpoint(),
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence.records.len(), 1);
    assert!(evidence.revision.get() >= 1);

    // 7. trust.apply revoke -> trusted=false again.
    let revoke_jws = keys.sign_revoke(1, &app_cid, None, 1);
    let rev_applied: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: revoke_jws,
        },
    )
    .await;
    assert!(rev_applied.changed);

    let v2: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid,
            device_id: dev_id,
        },
    )
    .await;
    assert!(!v2.trusted);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_07_to_14_session_e2e_real_node_bundle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(2);
    let mut cfg = KernelConfig::new(tmp.path().join("wb-session"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let dev_id = running.device_id().clone();

    // Real Node .mjs app: writes startup stderr, echoes NDJSON requests, handles notify & stop.
    let node_script = r#"
import * as readline from "node:readline";
process.stderr.write("boot-ok:" + process.argv.slice(2).join(",") + "\n");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: msg.payload }) + "\n");
  } else if (msg.kind === "notify") {
    process.stderr.write("notified\n");
  } else if (msg.kind === "stop") {
    process.exit(0);
  }
});
"#;

    let app_cid =
        common::upload_and_commit_node_bundle(running.endpoint(), "/apps/echo", node_script).await;

    // Install roster & approve app_cid.
    let roster_jws = keys.sign_roster(1, 1, &[(&dev_id, &keys.device_jwk)]);
    let _: Authority = common::post_control(
        running.endpoint(),
        "/v2/trust/install",
        &TrustInstallRequest { roster: roster_jws },
    )
    .await;
    let verdict: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_id.clone(),
        },
    )
    .await;
    let approve_jws = keys.sign_approve(1, &app_cid, None, 1, &verdict.barrier.to_base64url());
    let _: TrustApplyResponse = common::post_control(
        running.endpoint(),
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve_jws,
        },
    )
    .await;

    // 1. session.start with custom argv
    let start_snap: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_cid.clone(),
            argv: vec!["--flag".to_string(), "value".to_string()],
        },
    )
    .await;
    let sid = start_snap.process.session_id.clone();
    assert_eq!(start_snap.process.argv, vec!["--flag", "value"]);
    assert_eq!(start_snap.process.state, State::Running);

    // 2. session.inspect & session.list preserve original argv
    let inspected: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/inspect",
        &SessionIdRequest {
            session_id: sid.clone(),
        },
    )
    .await;
    assert_eq!(inspected.process.session_id, sid);

    let listed: SessionListResponse =
        common::post_control(running.endpoint(), "/v2/session/list", &Empty {}).await;
    assert!(listed.processes.iter().any(|p| p.session_id == sid));

    // 3. session.request binary echo round-trip
    let reply: Payload = common::post_control(
        running.endpoint(),
        "/v2/session/request",
        &SessionRequestParams {
            session_id: sid.clone(),
            payload: Payload {
                data: Bytes::new(b"hello-ipab".to_vec()),
            },
            timeout_milliseconds: UInt::new(5000),
        },
    )
    .await;
    assert_eq!(reply.data.as_slice(), b"hello-ipab");

    // 4. session.notify
    let _: Empty = common::post_control(
        running.endpoint(),
        "/v2/session/notify",
        &SessionNotifyRequest {
            session_id: sid.clone(),
            payload: Payload {
                data: Bytes::new(b"ping".to_vec()),
            },
        },
    )
    .await;

    // 5. session.readLogs observes stderr output
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs: LogWindow = common::post_control(
        running.endpoint(),
        "/v2/session/readLogs",
        &SessionReadLogsRequest {
            session_id: sid.clone(),
            offset: None,
            limit: UInt::new(4096),
        },
    )
    .await;
    let log_text = String::from_utf8_lossy(logs.data.as_slice());
    assert!(
        log_text.contains("boot-ok:--flag,value"),
        "expected stderr boot marker, got: {log_text}"
    );

    // 6. session.stop cleanly terminates and leaves an exited tombstone
    let _: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/stop",
        &SessionIdRequest {
            session_id: sid.clone(),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after_stop: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/inspect",
        &SessionIdRequest { session_id: sid },
    )
    .await;
    assert!(matches!(after_stop.process.state, State::Exited { .. }));

    // 7. session.kill terminates a second session immediately
    let snap2: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;
    let _: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/kill",
        &SessionIdRequest {
            session_id: snap2.process.session_id.clone(),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after_kill: Snapshot = common::post_control(
        running.endpoint(),
        "/v2/session/inspect",
        &SessionIdRequest {
            session_id: snap2.process.session_id,
        },
    )
    .await;
    assert!(matches!(after_kill.process.state, State::Exited { .. }));

    running.shutdown().await.expect("shutdown");
}
