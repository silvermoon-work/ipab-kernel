#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipab_kernel::{
    canonicalize_state_dir, derive_endpoint, Endpoint, KernelConfig, KernelDaemon,
    TrustApplyFaultHook, TrustApplyFaultPoint,
};
use ipab_protocol::v2::KernelInfo;
use ipab_protocol::{
    to_string_canonical, Authority, Cid, Empty, ErrorCode, Evidence, Id, SessionStartRequest,
    Snapshot, TrustApplyRequest, TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest,
    TrustInstallRequest, TrustListRequest, UInt, Verdict,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

const NODE_APP_SCRIPT: &str = "setTimeout(() => process.exit(0), 5000);\n";

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn kill_and_wait(&mut self) -> std::process::ExitStatus {
        let mut child = self.0.take().expect("child already reaped");
        child.kill().expect("send SIGKILL to child daemon");
        child.wait().expect("wait for SIGKILLed child daemon")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct QuiescentPreState {
    app_cid: Cid,
    local_device: Id,
    revision: u64,
    checkpoint_id: String,
    checkpoint_seq: u64,
    sse: common::SseClient,
}

impl QuiescentPreState {
    async fn assert_unpublished(&self, endpoint: &Endpoint) {
        // A fresh subscription snapshots the ring head, unlike a buffered periodic checkpoint.
        let mut probe = common::SseClient::connect(endpoint, "topics=*&sessions=*&roots=*", None)
            .await
            .expect("SSE probe while paused");
        let checkpoint = probe
            .next_event(Duration::from_secs(3))
            .await
            .expect("paused checkpoint");
        assert_eq!(checkpoint.event, "events.checkpoint");
        assert_eq!(checkpoint.id.as_ref(), Some(&self.checkpoint_id));
    }

    async fn assert_unchanged_until_eof(&mut self) {
        while let Some(ev) = self.sse.next_event(Duration::from_secs(3)).await {
            assert_eq!(ev.event, "events.checkpoint");
            assert_eq!(ev.id.as_ref(), Some(&self.checkpoint_id));
        }
    }
}

fn parse_cursor_seq(cursor: &str) -> (&str, u64) {
    let (boot, seq) = cursor
        .split_once(':')
        .unwrap_or_else(|| panic!("invalid cursor format: {cursor}"));
    (
        boot,
        seq.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid cursor seq in {cursor}: {e}")),
    )
}

async fn setup_quiescent_approved_state(
    endpoint: &Endpoint,
    boot_id: &str,
    keys: &common::TestTrustKeys,
) -> QuiescentPreState {
    let info: KernelInfo = common::post_control(endpoint, "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id;

    let app_cid =
        common::upload_and_commit_node_bundle(endpoint, "/apps/p0-1a", NODE_APP_SCRIPT).await;

    let roster = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let auth: Authority = common::post_control(
        endpoint,
        "/v2/trust/install",
        &TrustInstallRequest { roster },
    )
    .await;
    assert_eq!(auth.generation.get(), 1);
    assert_eq!(auth.epoch.get(), 1);
    assert!(auth.roster.is_some());

    let approve = keys.sign_approve(1, &app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
    let approve_resp: TrustApplyResponse = common::post_control(
        endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;
    assert!(approve_resp.changed);

    let evidence: Evidence = common::post_control(
        endpoint,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    let revision = evidence.revision.get();
    assert_eq!(
        revision, 2,
        "expected quiescent revision R=2 after roster install + approval"
    );
    assert_eq!(evidence.records.len(), 1);

    let verdict: Verdict = common::post_control(
        endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: local_device.clone(),
        },
    )
    .await;
    assert!(verdict.trusted, "pre-state app must be approved");

    let mut sse = common::SseClient::connect(endpoint, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let ckpt = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("initial SSE checkpoint");
    assert_eq!(ckpt.event, "events.checkpoint");
    let checkpoint_id = ckpt.id.expect("checkpoint cursor id");
    let (ckpt_boot, checkpoint_seq) = parse_cursor_seq(&checkpoint_id);
    assert_eq!(ckpt_boot, boot_id);

    QuiescentPreState {
        app_cid,
        local_device,
        revision,
        checkpoint_id,
        checkpoint_seq,
        sse,
    }
}

async fn write_raw_trust_apply_request(endpoint: &Endpoint, req: &TrustApplyRequest) -> UnixStream {
    let body = to_string_canonical(req).expect("canonicalize TrustApplyRequest");
    let mut raw = format!(
        "POST /v2/trust/apply HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body.as_bytes());

    let mut stream = UnixStream::connect(endpoint.path())
        .await
        .expect("connect raw caller UDS");
    stream
        .write_all(&raw)
        .await
        .expect("write raw trust.apply request");
    stream.flush().await.expect("flush raw trust.apply request");
    stream
}

/// Round 1 (P0-1a) — Path A:
/// Caller HTTP disconnect immediately after durable revocation commit, before EventBus append.
#[tokio::test]
async fn p0_1a_path_a_caller_http_disconnect_after_commit_before_event_append() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(41);

    let armed = Arc::new(AtomicBool::new(false));
    let hit_count = Arc::new(AtomicUsize::new(0));
    let (hit_tx, hit_rx) = std::sync::mpsc::channel::<()>();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let resume_rx = Arc::new(std::sync::Mutex::new(resume_rx));

    let hook = {
        let armed = Arc::clone(&armed);
        let hit_count = Arc::clone(&hit_count);
        let resume_rx = Arc::clone(&resume_rx);
        TrustApplyFaultHook::new(move |point| {
            if point == TrustApplyFaultPoint::AfterCommitBeforePublish
                && armed.load(Ordering::SeqCst)
            {
                hit_count.fetch_add(1, Ordering::SeqCst);
                let _ = hit_tx.send(());
                let rx = resume_rx.lock().expect("lock resume receiver");
                let _ = rx.recv();
            }
        })
    };

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1a-path-a"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(300);
    cfg.trust_apply_fault_hook = Some(hook);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let mut pre =
        setup_quiescent_approved_state(running.endpoint(), running.boot_id(), &keys).await;

    // Arm the post-commit / pre-publish fault boundary strictly for the revocation.
    armed.store(true, Ordering::SeqCst);

    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let caller_stream =
        write_raw_trust_apply_request(running.endpoint(), &TrustApplyRequest { decision: revoke })
            .await;

    // Wait for the exact post-commit / pre-publish boundary and assert it was hit.
    let hit = tokio::task::spawn_blocking(move || hit_rx.recv_timeout(Duration::from_secs(5)))
        .await
        .expect("join hit waiter");
    assert!(
        hit.is_ok(),
        "post-commit / pre-publish fault boundary must be hit"
    );
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);

    // Abruptly close/drop the caller's HTTP UDS connection while paused before EventBus::publish.
    drop(caller_stream);
    // The bounded HTTP reader masks post-body EOF. This tests caller loss, not
    // forced cancellation of the handler awaiting the independent blocking worker.
    pre.assert_unpublished(running.endpoint()).await;

    // Resume publication on the blocking worker.
    resume_tx.send(()).expect("resume post-commit publication");

    // Verify via fenced SSE transcript: between checkpoint C and the next checkpoint C2 after
    // publication, EXACTLY ONE `trust.changed` with `revision = R+1` is published (no duplicates,
    // no skipped/unseen event behind a checkpoint).
    let mut observed_trust_changed = Vec::new();
    let mut post_event_checkpoint = None;
    for _ in 0..16 {
        let ev = pre
            .sse
            .next_event(Duration::from_secs(3))
            .await
            .expect("SSE stream remained healthy");
        match ev.event.as_str() {
            "trust.changed" => {
                let id = ev.id.clone().expect("trust.changed cursor id");
                let (boot, seq) = parse_cursor_seq(&id);
                assert_eq!(boot, running.boot_id());
                let payload: TrustChangedEvent =
                    serde_json::from_str(&ev.data).expect("decode trust.changed");
                observed_trust_changed.push((seq, payload));
            }
            "events.checkpoint" => {
                let id = ev.id.clone().expect("checkpoint cursor id");
                let (boot, seq) = parse_cursor_seq(&id);
                assert_eq!(boot, running.boot_id());
                if observed_trust_changed.is_empty() {
                    assert_eq!(seq, pre.checkpoint_seq, "checkpoint overtook trust.changed");
                } else {
                    post_event_checkpoint = Some(seq);
                    break;
                }
            }
            other => panic!("unexpected SSE event during Path A: {other}"),
        }
    }

    assert_eq!(
        observed_trust_changed.len(),
        1,
        "expected exactly ONE trust.changed event, got: {observed_trust_changed:?}"
    );
    let (ev_seq, tc) = &observed_trust_changed[0];
    assert_eq!(
        *ev_seq,
        pre.checkpoint_seq + 1,
        "trust.changed must occupy the exact next sequence after checkpoint C"
    );
    assert_eq!(tc.revision.get(), pre.revision + 1);
    assert_eq!(tc.epoch.get(), 1);
    assert_eq!(tc.generation.get(), 1);
    assert_eq!(
        post_event_checkpoint,
        Some(pre.checkpoint_seq + 1),
        "subsequent checkpoint must fence at the exact published sequence with no unseen events"
    );

    // Verify trust.inspect, trust.list (revision = R+1), and trust.evaluate (revoked).
    let authority: Authority =
        common::post_control(running.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(authority.generation.get(), 1);
    assert_eq!(authority.epoch.get(), 1);
    assert!(authority.roster.is_some());

    let evidence: Evidence = common::post_control(
        running.endpoint(),
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: pre.app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence.revision.get(), pre.revision + 1);
    assert_eq!(evidence.records.len(), 2);

    let verdict: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    assert!(!verdict.trusted, "revoked app must evaluate as untrusted");

    // Verify subsequent session.start is rejected with 403 trust.untrusted.
    let start_body = to_string_canonical(&SessionStartRequest {
        app_cid: pre.app_cid.clone(),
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

    running.shutdown().await.expect("shutdown");
}

fn spawn_fault_child(
    state_dir: &std::path::Path,
    key_seed: u8,
    fault_point: &str,
    arm_on_call: usize,
) -> (ChildGuard, BufReader<std::process::ChildStdout>) {
    let exe = std::env::current_exe().expect("current test executable");
    let mut child = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "p0_1a_child_daemon_runner",
            "--nocapture",
        ])
        .env("IPAB_P0_1A_STATE_DIR", state_dir)
        .env("IPAB_P0_1A_KEY_SEED", key_seed.to_string())
        .env("IPAB_P0_1A_FAULT_POINT", fault_point)
        .env("IPAB_P0_1A_ARM_ON_CALL", arm_on_call.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child daemon test runner");

    let stdout = child.stdout.take().expect("child stdout pipe");
    (ChildGuard::new(child), BufReader::new(stdout))
}

async fn read_child_marker(
    reader: BufReader<std::process::ChildStdout>,
    prefix: &'static str,
) -> (BufReader<std::process::ChildStdout>, String) {
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read child stdout line");
                assert!(
                    n > 0,
                    "child daemon exited before emitting marker `{prefix}`"
                );
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    return (reader, rest.trim().to_string());
                }
            }
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for child marker `{prefix}`"))
    .expect("join child stdout reader")
}

/// Round 1 (P0-1a) — Path B:
/// Real OS SIGKILL immediately after durable revocation commit, before EventBus append and HTTP
/// response, followed by fresh daemon restart on the exact same state directory.
#[tokio::test]
async fn p0_1a_path_b_post_commit_sigkill_before_event_append_and_restart() {
    use std::os::unix::process::ExitStatusExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-p0-1a-path-b");
    let key_seed: u8 = 42;
    let keys = common::TestTrustKeys::generate(key_seed);

    let (mut child, stdout) =
        spawn_fault_child(&state_dir, key_seed, "after_commit_before_publish", 2);
    let (stdout, ready_payload) = read_child_marker(stdout, "P0_1A_READY ").await;
    let mut parts = ready_payload.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id").to_string();

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize child state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive child endpoint");

    let mut pre = setup_quiescent_approved_state(&old_endpoint, &old_boot_id, &keys).await;

    // Issue revocation (2nd trust.apply call -> triggers post-commit / pre-publish fault point).
    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let _caller_stream =
        write_raw_trust_apply_request(&old_endpoint, &TrustApplyRequest { decision: revoke }).await;

    // Assert exact post-commit / pre-publish boundary was hit in child daemon.
    let (_stdout, _hit_rest) = read_child_marker(stdout, "P0_1A_FAULT_HIT").await;
    pre.assert_unpublished(&old_endpoint).await;

    // Hard crash: real OS SIGKILL before EventBus::publish and before any HTTP response.
    let exit_status = child.kill_and_wait();
    assert_eq!(
        exit_status.signal(),
        Some(libc::SIGKILL),
        "child daemon must terminate via SIGKILL"
    );

    // Confirm the pre-crash SSE subscriber sees EOF with ZERO trust.changed frames delivered.
    pre.assert_unchanged_until_eof().await;

    // Reopen the exact same state directory with a fresh daemon instance (new boot ID).
    let mut restart_cfg = KernelConfig::new(&state_dir);
    restart_cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    restart_cfg.init_trust_if_missing = false;
    restart_cfg.node_path = Some(common::find_node_binary());
    let restarted = KernelDaemon::start(restart_cfg)
        .await
        .expect("restart daemon on crashed state_dir");
    assert_ne!(
        restarted.boot_id(),
        old_boot_id,
        "restarted daemon must have a fresh boot ID"
    );

    // 1. Durable revocation survived SIGKILL: trust.inspect valid, trust.list reports revision R+1.
    let authority: Authority =
        common::post_control(restarted.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(authority.generation.get(), 1);
    assert_eq!(authority.epoch.get(), 1);
    assert!(authority.roster.is_some());

    let evidence: Evidence = common::post_control(
        restarted.endpoint(),
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: pre.app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(
        evidence.revision.get(),
        pre.revision + 1,
        "durable revocation must survive SIGKILL and report revision R+1"
    );
    assert_eq!(evidence.records.len(), 2);

    // 2. trust.evaluate reflects revoked verdict, and session.start is rejected with 403 trust.untrusted.
    let verdict: Verdict = common::post_control(
        restarted.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    assert!(
        !verdict.trusted,
        "revoked app must remain untrusted after restart"
    );

    let start_body = to_string_canonical(&SessionStartRequest {
        app_cid: pre.app_cid.clone(),
        argv: vec![],
    })
    .unwrap();
    let start_resp = common::post_raw(
        restarted.endpoint(),
        "/v2/session/start",
        "application/json",
        start_body.as_bytes(),
    )
    .await;
    assert_eq!(start_resp.status, 403);
    assert_eq!(start_resp.failure().error.code, ErrorCode::TrustUntrusted);

    // 3. Old boot's SSE Last-Event-ID cursor is rejected with 409 events.invalidCursor.
    let resume_err = common::SseClient::connect(
        restarted.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(&pre.checkpoint_id),
    )
    .await
    .err()
    .expect("old boot Last-Event-ID must be rejected");
    assert_eq!(resume_err.status, 409);
    assert_eq!(
        resume_err.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );

    // 4. Fresh SSE subscription connects cleanly and reconciles with a new-boot checkpoint
    //    (no cross-boot event replay).
    let mut fresh_sse =
        common::SseClient::connect(restarted.endpoint(), "topics=*&sessions=*&roots=*", None)
            .await
            .expect("fresh SSE 200");
    let fresh_ckpt = fresh_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("new-boot checkpoint");
    assert_eq!(fresh_ckpt.event, "events.checkpoint");
    let fresh_id = fresh_ckpt.id.expect("fresh checkpoint cursor id");
    let (fresh_boot, fresh_seq) = parse_cursor_seq(&fresh_id);
    assert_eq!(fresh_boot, restarted.boot_id());
    assert_eq!(
        fresh_seq, 0,
        "new boot must start at seq 0 with no cross-boot replay"
    );

    restarted
        .shutdown()
        .await
        .expect("shutdown restarted daemon");
}

/// Round 1 (P0-1a) — Path C (Control):
/// Real OS SIGKILL immediately BEFORE the durable revocation commit transaction runs.
/// Confirms prior state is preserved (revision R, still approved, session.start succeeds)
/// and ZERO fictitious trust.changed events are emitted.
#[tokio::test]
async fn p0_1a_path_c_pre_commit_abort_preserves_prior_state_and_emits_no_event() {
    use std::os::unix::process::ExitStatusExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-p0-1a-path-c");
    let key_seed: u8 = 43;
    let keys = common::TestTrustKeys::generate(key_seed);

    let (mut child, stdout) = spawn_fault_child(&state_dir, key_seed, "before_commit", 2);
    let (stdout, ready_payload) = read_child_marker(stdout, "P0_1A_READY ").await;
    let mut parts = ready_payload.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id").to_string();

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize child state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive child endpoint");

    let mut pre = setup_quiescent_approved_state(&old_endpoint, &old_boot_id, &keys).await;

    // Issue revocation (2nd trust.apply call -> pauses immediately BEFORE SQLite commit).
    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let _caller_stream =
        write_raw_trust_apply_request(&old_endpoint, &TrustApplyRequest { decision: revoke }).await;

    // Assert pre-commit boundary was actually hit.
    let (_stdout, _hit_rest) = read_child_marker(stdout, "P0_1A_FAULT_HIT").await;
    pre.assert_unpublished(&old_endpoint).await;

    // While paused before commit, wait for a live periodic checkpoint on SSE to confirm
    // ZERO fictitious trust.changed events were emitted.
    let ckpt2 = pre
        .sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("periodic SSE checkpoint while paused pre-commit");
    assert_eq!(
        ckpt2.event, "events.checkpoint",
        "must emit zero trust.changed events before commit"
    );
    assert_eq!(
        ckpt2.id.as_ref(),
        Some(&pre.checkpoint_id),
        "event sequence must not advance when paused pre-commit"
    );

    // Abort the daemon before commit via real OS SIGKILL.
    let exit_status = child.kill_and_wait();
    assert_eq!(exit_status.signal(), Some(libc::SIGKILL));

    // Confirm SSE ends with EOF and zero trust.changed events.
    pre.assert_unchanged_until_eof().await;

    // Reopen the exact same state directory with a fresh daemon instance.
    let mut restart_cfg = KernelConfig::new(&state_dir);
    restart_cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    restart_cfg.init_trust_if_missing = false;
    restart_cfg.node_path = Some(common::find_node_binary());
    let restarted = KernelDaemon::start(restart_cfg)
        .await
        .expect("restart daemon after pre-commit abort");

    // 1. Revision remains R, prior approval remains effective, session.start succeeds.
    let authority: Authority =
        common::post_control(restarted.endpoint(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(authority.generation.get(), 1);
    assert_eq!(authority.epoch.get(), 1);
    assert!(authority.roster.is_some());

    let evidence: Evidence = common::post_control(
        restarted.endpoint(),
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: pre.app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(
        evidence.revision.get(),
        pre.revision,
        "revision must remain R when aborted pre-commit"
    );
    assert_eq!(evidence.records.len(), 1);

    let verdict: Verdict = common::post_control(
        restarted.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    assert!(
        verdict.trusted,
        "prior approval must remain effective after pre-commit abort"
    );

    let started: Snapshot = common::post_control(
        restarted.endpoint(),
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: pre.app_cid.clone(),
            argv: vec![],
        },
    )
    .await;
    assert_eq!(started.process.app_cid, pre.app_cid);

    restarted
        .shutdown()
        .await
        .expect("shutdown restarted daemon");
}

/// Child daemon entrypoint spawned by Path B and Path C via `std::env::current_exe()`.
#[ignore]
#[tokio::test]
async fn p0_1a_child_daemon_runner() {
    let state_dir = PathBuf::from(
        std::env::var("IPAB_P0_1A_STATE_DIR").expect("IPAB_P0_1A_STATE_DIR must be set"),
    );
    let key_seed: u8 = std::env::var("IPAB_P0_1A_KEY_SEED")
        .expect("IPAB_P0_1A_KEY_SEED must be set")
        .parse()
        .expect("numeric key seed");
    let target_point = match std::env::var("IPAB_P0_1A_FAULT_POINT")
        .expect("IPAB_P0_1A_FAULT_POINT must be set")
        .as_str()
    {
        "before_commit" => TrustApplyFaultPoint::BeforeCommit,
        "after_commit_before_publish" => TrustApplyFaultPoint::AfterCommitBeforePublish,
        other => panic!("unknown IPAB_P0_1A_FAULT_POINT: {other}"),
    };
    let arm_on_call: usize = std::env::var("IPAB_P0_1A_ARM_ON_CALL")
        .expect("IPAB_P0_1A_ARM_ON_CALL must be set")
        .parse()
        .expect("numeric arm_on_call");

    let keys = common::TestTrustKeys::generate(key_seed);
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = TrustApplyFaultHook::new(move |point| {
        if point == target_point {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == arm_on_call {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "P0_1A_FAULT_HIT");
                let _ = out.flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }
    });

    let mut cfg = KernelConfig::new(state_dir);
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(300);
    cfg.trust_apply_fault_hook = Some(hook);

    let running = KernelDaemon::start(cfg).await.expect("child daemon start");
    {
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "P0_1A_READY {} {}",
            running.boot_id(),
            running.device_id()
        )
        .expect("write ready marker");
        out.flush().expect("flush ready marker");
    }

    // Stay alive serving requests until parent sends SIGKILL.
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
