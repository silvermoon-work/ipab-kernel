#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipab_kernel::{
    Endpoint, KernelConfig, KernelDaemon, TrustApplyFaultHook, TrustApplyFaultPoint,
    TrustInstallFaultHook, TrustInstallFaultPoint, TrustLaunchFaultHook, TrustLaunchFaultPoint,
};
use ipab_protocol::v2::KernelInfo;
use ipab_protocol::{
    to_string_canonical, Authority, Cid, Empty, ErrorCode, Evidence, Id, Process,
    SessionListRequest, SessionListResponse, SessionStartRequest, SessionStopRequest, Snapshot,
    State, TrustApplyRequest, TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest,
    TrustInstallRequest, TrustListRequest, UInt, Verdict,
};
use tokio::sync::{oneshot, Notify};

const NODE_APP_SCRIPT: &str = "process.stdin.on('data', d => { if (d.toString().includes('\"stop\"')) process.exit(0); }); process.on('SIGTERM', () => process.exit(0)); setTimeout(() => process.exit(0), 30000);\n";

struct QuiescentPreState {
    app_cid: Cid,
    local_device: Id,
    revision: u64,
    checkpoint_seq: u64,
    sse: common::SseClient,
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
    peer: Option<(&Id, &ipab_protocol::PublicJwk)>,
    mount_path: &str,
) -> QuiescentPreState {
    let info: KernelInfo = common::post_control(endpoint, "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id;

    let app_cid =
        common::upload_and_commit_node_bundle(endpoint, mount_path, NODE_APP_SCRIPT).await;

    let mut members = vec![(&local_device, &keys.device_jwk)];
    if let Some(p) = peer {
        members.push(p);
    }
    let roster = keys.sign_roster(1, 1, &members);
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
        checkpoint_seq,
        sse,
    }
}

async fn post_session_start_raw(endpoint: &Endpoint, app_cid: &Cid) -> common::RawHttpResponse {
    let body = to_string_canonical(&SessionStartRequest {
        app_cid: app_cid.clone(),
        argv: vec![],
    })
    .expect("canonicalize SessionStartRequest");
    common::post_raw(
        endpoint,
        "/v2/session/start",
        "application/json",
        body.as_bytes(),
    )
    .await
}

async fn assert_ring_head(endpoint: &Endpoint, boot_id: &str, expected_seq: u64) {
    let mut probe = common::SseClient::connect(endpoint, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("fresh SSE subscription");
    let checkpoint = probe
        .next_event(Duration::from_secs(5))
        .await
        .expect("fresh SSE checkpoint");
    assert_eq!(checkpoint.event, "events.checkpoint");
    let id = checkpoint.id.expect("fresh checkpoint id");
    assert_eq!(parse_cursor_seq(&id), (boot_id, expected_seq));
}

/// A periodic checkpoint could have been buffered before the last HTTP response.
/// Fence the full transcript against the authoritative head after all requests.
async fn read_fenced_race_transcript(
    endpoint: &Endpoint,
    sse: &mut common::SseClient,
    boot_id: &str,
    initial_seq: u64,
    expect_session_running: bool,
) -> (Vec<(u64, TrustChangedEvent)>, Vec<(u64, Process)>, u64) {
    let expected_head = initial_seq + 1 + u64::from(expect_session_running);
    assert_ring_head(endpoint, boot_id, expected_head).await;
    let mut trust_events = Vec::new();
    let mut session_events = Vec::new();
    let mut last_business_seq = initial_seq;
    let mut last_ckpt_seq = initial_seq;

    for _ in 0..32 {
        let ev = sse
            .next_event(Duration::from_secs(5))
            .await
            .expect("SSE stream remained healthy");
        let id = ev.id.clone().expect("SSE event cursor id");
        let (boot, seq) = parse_cursor_seq(&id);
        assert_eq!(boot, boot_id, "SSE event boot_id must match daemon boot_id");

        match ev.event.as_str() {
            "trust.changed" => {
                assert_eq!(seq, last_business_seq + 1, "gap before trust.changed");
                last_business_seq = seq;
                let payload: TrustChangedEvent =
                    serde_json::from_str(&ev.data).expect("decode trust.changed");
                trust_events.push((seq, payload));
            }
            "session.stateChanged" => {
                assert_eq!(
                    seq,
                    last_business_seq + 1,
                    "gap before session.stateChanged"
                );
                last_business_seq = seq;
                let payload: Process =
                    serde_json::from_str(&ev.data).expect("decode session.stateChanged");
                session_events.push((seq, payload));
            }
            "events.checkpoint" => {
                assert!(
                    seq >= last_ckpt_seq,
                    "checkpoint seq {seq} regressed below {last_ckpt_seq}"
                );
                assert_eq!(seq, last_business_seq, "checkpoint skipped or regressed");
                last_ckpt_seq = seq;
                let got_trust = !trust_events.is_empty();
                let got_session = !expect_session_running || !session_events.is_empty();
                if got_trust && got_session && seq == expected_head {
                    return (trust_events, session_events, seq);
                }
            }
            other => panic!("unexpected SSE event in P0-1b transcript: {other}"),
        }
    }

    panic!(
        "did not observe fenced checkpoint after expected events (trust={}, session={})",
        trust_events.len(),
        session_events.len()
    );
}

async fn stop_session_and_await_exit(
    endpoint: &Endpoint,
    sse: &mut common::SseClient,
    boot_id: &str,
    session_id: &Id,
    mut last_seq: u64,
) {
    let stop_snap: Snapshot = common::post_control(
        endpoint,
        "/v2/session/stop",
        &SessionStopRequest {
            session_id: session_id.clone(),
        },
    )
    .await;
    assert_eq!(stop_snap.process.session_id, *session_id);

    let mut saw_exited = matches!(stop_snap.process.state, State::Exited { .. });
    if !saw_exited {
        for _ in 0..32 {
            let ev = sse
                .next_event(Duration::from_secs(5))
                .await
                .expect("SSE stream remained healthy during session.stop");
            let id = ev.id.clone().expect("SSE cursor id");
            let (boot, seq) = parse_cursor_seq(&id);
            assert_eq!(boot, boot_id);
            assert!(seq >= last_seq, "cursor seq regressed during teardown");
            last_seq = seq;
            if ev.event == "session.stateChanged" {
                let proc_ev: Process =
                    serde_json::from_str(&ev.data).expect("decode teardown session.stateChanged");
                if proc_ev.session_id == *session_id
                    && matches!(proc_ev.state, State::Exited { .. })
                {
                    saw_exited = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_exited,
        "expected running session to transition to Exited"
    );

    let list: SessionListResponse =
        common::post_control(endpoint, "/v2/session/list", &SessionListRequest {}).await;
    assert!(
        list.processes
            .iter()
            .all(|p| !matches!(p.state, State::Running | State::Stopping)),
        "no running/stopping sessions may remain after clean stop: {:?}",
        list.processes
    );
}

/// Round 2 (P0-1b) — Scenario 1:
/// Revocation (`trust.apply`) wins the shared `TrustGate` serialization lock against a racing
/// `session.start` that has already passed `precheck` and bundle materialization.
#[tokio::test]
async fn p0_1b_revocation_mutation_wins_rejects_racing_launch_with_zero_session_events() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(51);

    let armed = Arc::new(AtomicBool::new(false));
    let launch_hits = Arc::new(AtomicUsize::new(0));
    let mutation_hits = Arc::new(AtomicUsize::new(0));

    let launch_paused = Arc::new(Notify::new());
    let launch_resume = Arc::new(Notify::new());
    let (mutation_paused_tx, mutation_paused_rx) = oneshot::channel::<()>();
    let mutation_paused_tx = Arc::new(std::sync::Mutex::new(Some(mutation_paused_tx)));
    let (mutation_resume_tx, mutation_resume_rx) = std::sync::mpsc::channel::<()>();
    let mutation_resume_rx = Arc::new(std::sync::Mutex::new(mutation_resume_rx));

    let launch_hook = {
        let armed = Arc::clone(&armed);
        let launch_hits = Arc::clone(&launch_hits);
        let launch_paused = Arc::clone(&launch_paused);
        let launch_resume = Arc::clone(&launch_resume);
        TrustLaunchFaultHook::new(move |point| {
            let armed = Arc::clone(&armed);
            let launch_hits = Arc::clone(&launch_hits);
            let launch_paused = Arc::clone(&launch_paused);
            let launch_resume = Arc::clone(&launch_resume);
            async move {
                if point == TrustLaunchFaultPoint::BeforeAcquire && armed.load(Ordering::SeqCst) {
                    launch_hits.fetch_add(1, Ordering::SeqCst);
                    launch_paused.notify_one();
                    launch_resume.notified().await;
                } else if point == TrustLaunchFaultPoint::Contended {
                    launch_paused.notify_one();
                }
            }
        })
    };

    let apply_hook = {
        let armed = Arc::clone(&armed);
        let mutation_hits = Arc::clone(&mutation_hits);
        let mutation_paused_tx = Arc::clone(&mutation_paused_tx);
        let mutation_resume_rx = Arc::clone(&mutation_resume_rx);
        TrustApplyFaultHook::new(move |point| {
            if point == TrustApplyFaultPoint::AfterCommitBeforePublish
                && armed.load(Ordering::SeqCst)
            {
                mutation_hits.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = mutation_paused_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = mutation_resume_rx.lock().unwrap().recv();
            }
        })
    };

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1b-rev-mut-wins"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(250);
    cfg.trust_apply_fault_hook = Some(apply_hook);
    cfg.trust_launch_fault_hook = Some(launch_hook);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let mut pre = setup_quiescent_approved_state(
        running.endpoint(),
        running.boot_id(),
        &keys,
        None,
        "/apps/p0-1b-rev-mut",
    )
    .await;

    armed.store(true, Ordering::SeqCst);

    // 1. Start racing `session.start`; wait until it passes precheck + materialization and pauses
    //    immediately before acquiring the final `TrustGate` serialization lock.
    let endpoint_start = running.endpoint().clone();
    let app_cid_start = pre.app_cid.clone();
    let start_task =
        tokio::spawn(async move { post_session_start_raw(&endpoint_start, &app_cid_start).await });

    tokio::time::timeout(Duration::from_secs(10), launch_paused.notified())
        .await
        .expect("session.start must reach authorize_launch(BeforeAcquire)");
    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);

    // 2. Start racing `trust.apply` revocation; wait until it holds `TrustGate` after durable commit
    //    and before publishing `trust.changed`.
    let endpoint_revoke = running.endpoint().clone();
    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let revoke_task = tokio::spawn(async move {
        let body = to_string_canonical(&TrustApplyRequest { decision: revoke })
            .expect("canonicalize TrustApplyRequest");
        common::post_raw(
            &endpoint_revoke,
            "/v2/trust/apply",
            "application/json",
            body.as_bytes(),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), mutation_paused_rx)
        .await
        .expect("trust.apply must reach AfterCommitBeforePublish")
        .expect("mutation pause signal");
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    // 3. Release `session.start` so it contends on `TrustGate` while `trust.apply` still holds it.
    launch_resume.notify_one();
    tokio::time::timeout(Duration::from_secs(5), launch_paused.notified())
        .await
        .expect("launch must fail immediate acquisition while trust.apply holds the lock");
    assert_ring_head(running.endpoint(), running.boot_id(), pre.checkpoint_seq).await;

    // 4. Release `trust.apply` to publish `trust.changed` and drop `TrustGate`.
    mutation_resume_tx.send(()).expect("resume trust.apply");

    let (revoke_resp, start_resp) = tokio::join!(revoke_task, start_task);
    let revoke_resp = revoke_resp.expect("join trust.apply");
    let start_resp = start_resp.expect("join session.start");

    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    assert_eq!(revoke_resp.status, 200);
    let apply_body: TrustApplyResponse = revoke_resp.json();
    assert!(apply_body.changed);

    assert_eq!(start_resp.status, 403);
    assert_eq!(start_resp.failure().error.code, ErrorCode::TrustUntrusted);

    // 5. Verify raw fenced SSE transcript: exactly one `trust.changed` (R+1), ZERO `session.stateChanged`.
    let (trust_events, session_events, ckpt_seq) = read_fenced_race_transcript(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        pre.checkpoint_seq,
        false,
    )
    .await;
    assert_eq!(trust_events.len(), 1);
    assert_eq!(trust_events[0].0, pre.checkpoint_seq + 1);
    assert_eq!(trust_events[0].1.revision.get(), pre.revision + 1);
    assert_eq!(trust_events[0].1.epoch.get(), 1);
    assert_eq!(trust_events[0].1.generation.get(), 1);
    assert!(
        session_events.is_empty(),
        "rejected racing launch must emit ZERO session.stateChanged events, got: {session_events:?}"
    );
    assert_eq!(ckpt_seq, pre.checkpoint_seq + 1);

    let list: SessionListResponse = common::post_control(
        running.endpoint(),
        "/v2/session/list",
        &SessionListRequest {},
    )
    .await;
    assert!(list.processes.is_empty());

    let verdict: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    assert!(!verdict.trusted);

    running.shutdown().await.expect("clean daemon shutdown");
}

/// Round 2 (P0-1b) — Scenario 2:
/// `session.start` wins `TrustGate`, authorizes and spawns the OS child before releasing `TrustGate`;
/// the racing revocation (`trust.apply`) then commits & publishes `trust.changed`, and any subsequent
/// `session.start` is rejected (`403 trust.untrusted`).
#[tokio::test]
async fn p0_1b_revocation_launch_wins_runs_then_revokes_and_blocks_subsequent_launch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(52);

    let armed = Arc::new(AtomicBool::new(false));
    let launch_hits = Arc::new(AtomicUsize::new(0));
    let mutation_hits = Arc::new(AtomicUsize::new(0));

    let launch_paused = Arc::new(Notify::new());
    let launch_resume = Arc::new(Notify::new());
    let (mutation_arrived_tx, mutation_arrived_rx) = oneshot::channel::<()>();
    let mutation_arrived_tx = Arc::new(std::sync::Mutex::new(Some(mutation_arrived_tx)));

    let launch_hook = {
        let armed = Arc::clone(&armed);
        let launch_hits = Arc::clone(&launch_hits);
        let launch_paused = Arc::clone(&launch_paused);
        let launch_resume = Arc::clone(&launch_resume);
        TrustLaunchFaultHook::new(move |point| {
            let armed = Arc::clone(&armed);
            let launch_hits = Arc::clone(&launch_hits);
            let launch_paused = Arc::clone(&launch_paused);
            let launch_resume = Arc::clone(&launch_resume);
            async move {
                if point == TrustLaunchFaultPoint::AfterAuthorizeHoldingLock
                    && armed.swap(false, Ordering::SeqCst)
                {
                    launch_hits.fetch_add(1, Ordering::SeqCst);
                    launch_paused.notify_one();
                    launch_resume.notified().await;
                }
            }
        })
    };

    let apply_armed = Arc::new(AtomicBool::new(false));
    let apply_hook = {
        let apply_armed = Arc::clone(&apply_armed);
        let mutation_hits = Arc::clone(&mutation_hits);
        let mutation_arrived_tx = Arc::clone(&mutation_arrived_tx);
        TrustApplyFaultHook::new(move |point| {
            if point == TrustApplyFaultPoint::BeforeAcquire && apply_armed.load(Ordering::SeqCst) {
                mutation_hits.fetch_add(1, Ordering::SeqCst);
            } else if point == TrustApplyFaultPoint::Contended
                && apply_armed.swap(false, Ordering::SeqCst)
            {
                if let Some(tx) = mutation_arrived_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
        })
    };

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1b-rev-launch-wins"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(250);
    cfg.trust_apply_fault_hook = Some(apply_hook);
    cfg.trust_launch_fault_hook = Some(launch_hook);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let mut pre = setup_quiescent_approved_state(
        running.endpoint(),
        running.boot_id(),
        &keys,
        None,
        "/apps/p0-1b-rev-launch",
    )
    .await;

    armed.store(true, Ordering::SeqCst);
    apply_armed.store(true, Ordering::SeqCst);

    // 1. Start `session.start`; wait until it acquires `TrustGate`, authorizes, and pauses while
    //    holding `TrustGate` prior to OS child spawn.
    let endpoint_start = running.endpoint().clone();
    let app_cid_start = pre.app_cid.clone();
    let start_task =
        tokio::spawn(async move { post_session_start_raw(&endpoint_start, &app_cid_start).await });

    tokio::time::timeout(Duration::from_secs(10), launch_paused.notified())
        .await
        .expect("session.start must hold TrustGate at AfterAuthorizeHoldingLock");
    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);

    // 2. Start racing `trust.apply` revocation; wait until it enters `TrustGate::apply` and blocks
    //    on the `TrustGate` lock held by `session.start`.
    let endpoint_revoke = running.endpoint().clone();
    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let revoke_task = tokio::spawn(async move {
        let body = to_string_canonical(&TrustApplyRequest { decision: revoke })
            .expect("canonicalize TrustApplyRequest");
        common::post_raw(
            &endpoint_revoke,
            "/v2/trust/apply",
            "application/json",
            body.as_bytes(),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), mutation_arrived_rx)
        .await
        .expect("trust.apply must fail immediate acquisition while session.start holds TrustGate")
        .expect("mutation arrived signal");
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);
    assert!(
        !revoke_task.is_finished(),
        "trust.apply must remain blocked on TrustGate while session.start holds it"
    );
    assert_ring_head(running.endpoint(), running.boot_id(), pre.checkpoint_seq).await;

    // 3. Release `session.start` to spawn the OS child, release `TrustGate`, and let revocation commit.
    launch_resume.notify_one();

    let (start_resp, revoke_resp) = tokio::join!(start_task, revoke_task);
    let start_resp = start_resp.expect("join session.start");
    let revoke_resp = revoke_resp.expect("join trust.apply");

    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    assert_eq!(start_resp.status, 200);
    let snap: Snapshot = start_resp.json();
    assert_eq!(snap.process.app_cid, pre.app_cid);
    assert_eq!(snap.process.state, State::Running);
    let winning_session_id = snap.process.session_id.clone();

    assert_eq!(revoke_resp.status, 200);
    let apply_body: TrustApplyResponse = revoke_resp.json();
    assert!(apply_body.changed);

    // 4. Subsequent `session.start` must be rejected with `403 trust.untrusted`.
    let subsequent_resp = post_session_start_raw(running.endpoint(), &pre.app_cid).await;
    assert_eq!(subsequent_resp.status, 403);
    assert_eq!(
        subsequent_resp.failure().error.code,
        ErrorCode::TrustUntrusted
    );

    // 5. Verify raw fenced SSE transcript: one `session.stateChanged(Running)` for the winning
    //    session (none for the rejected subsequent launch) + one `trust.changed` (R+1).
    let (trust_events, session_events, ckpt_seq) = read_fenced_race_transcript(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        pre.checkpoint_seq,
        true,
    )
    .await;
    assert_eq!(trust_events.len(), 1);
    assert_eq!(trust_events[0].1.revision.get(), pre.revision + 1);
    assert_eq!(trust_events[0].1.epoch.get(), 1);
    assert_eq!(trust_events[0].1.generation.get(), 1);

    assert_eq!(
        session_events.len(),
        1,
        "expected exactly one session.stateChanged(Running), got: {session_events:?}"
    );
    assert_eq!(session_events[0].1.session_id, winning_session_id);
    assert_eq!(session_events[0].1.app_cid, pre.app_cid);
    assert_eq!(session_events[0].1.state, State::Running);

    let max_event_seq = trust_events[0].0.max(session_events[0].0);
    assert_eq!(ckpt_seq, max_event_seq);

    // 6. Cleanly stop the running Node child and shut down the daemon with zero orphan processes.
    stop_session_and_await_exit(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        &winning_session_id,
        ckpt_seq,
    )
    .await;
    running.shutdown().await.expect("clean daemon shutdown");
}

/// Round 2 (P0-1b) — Scenario 3:
/// Roster contraction with epoch reset (`trust.install`) wins the shared `TrustGate` serialization
/// lock against a racing `session.start` that has already passed `precheck` and materialization.
#[tokio::test]
async fn p0_1b_contraction_mutation_wins_rejects_racing_launch_with_zero_session_events() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(53);
    let peer_keys = common::TestTrustKeys::generate(153);
    let peer_device = Id::parse("00000000-0000-4000-8000-000000000153").expect("peer id");

    let armed = Arc::new(AtomicBool::new(false));
    let launch_hits = Arc::new(AtomicUsize::new(0));
    let mutation_hits = Arc::new(AtomicUsize::new(0));

    let launch_paused = Arc::new(Notify::new());
    let launch_resume = Arc::new(Notify::new());
    let (mutation_paused_tx, mutation_paused_rx) = oneshot::channel::<()>();
    let mutation_paused_tx = Arc::new(std::sync::Mutex::new(Some(mutation_paused_tx)));
    let (mutation_resume_tx, mutation_resume_rx) = std::sync::mpsc::channel::<()>();
    let mutation_resume_rx = Arc::new(std::sync::Mutex::new(mutation_resume_rx));

    let launch_hook = {
        let armed = Arc::clone(&armed);
        let launch_hits = Arc::clone(&launch_hits);
        let launch_paused = Arc::clone(&launch_paused);
        let launch_resume = Arc::clone(&launch_resume);
        TrustLaunchFaultHook::new(move |point| {
            let armed = Arc::clone(&armed);
            let launch_hits = Arc::clone(&launch_hits);
            let launch_paused = Arc::clone(&launch_paused);
            let launch_resume = Arc::clone(&launch_resume);
            async move {
                if point == TrustLaunchFaultPoint::BeforeAcquire && armed.load(Ordering::SeqCst) {
                    launch_hits.fetch_add(1, Ordering::SeqCst);
                    launch_paused.notify_one();
                    launch_resume.notified().await;
                } else if point == TrustLaunchFaultPoint::Contended {
                    launch_paused.notify_one();
                }
            }
        })
    };

    let install_hook = {
        let armed = Arc::clone(&armed);
        let mutation_hits = Arc::clone(&mutation_hits);
        let mutation_paused_tx = Arc::clone(&mutation_paused_tx);
        let mutation_resume_rx = Arc::clone(&mutation_resume_rx);
        TrustInstallFaultHook::new(move |point| {
            if point == TrustInstallFaultPoint::AfterCommitBeforePublish
                && armed.load(Ordering::SeqCst)
            {
                mutation_hits.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = mutation_paused_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = mutation_resume_rx.lock().unwrap().recv();
            }
        })
    };

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1b-con-mut-wins"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(250);
    cfg.trust_install_fault_hook = Some(install_hook);
    cfg.trust_launch_fault_hook = Some(launch_hook);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let mut pre = setup_quiescent_approved_state(
        running.endpoint(),
        running.boot_id(),
        &keys,
        Some((&peer_device, &peer_keys.device_jwk)),
        "/apps/p0-1b-con-mut",
    )
    .await;

    armed.store(true, Ordering::SeqCst);

    // 1. Start racing `session.start`; wait until it passes precheck + materialization and pauses
    //    at `authorize_launch(BeforeAcquire)`.
    let endpoint_start = running.endpoint().clone();
    let app_cid_start = pre.app_cid.clone();
    let start_task =
        tokio::spawn(async move { post_session_start_raw(&endpoint_start, &app_cid_start).await });

    tokio::time::timeout(Duration::from_secs(10), launch_paused.notified())
        .await
        .expect("session.start must reach authorize_launch(BeforeAcquire)");
    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);

    // 2. Start racing `trust.install` roster contraction (gen=2, epoch=2, removing local_device);
    //    wait until it holds `TrustGate` at `AfterCommitBeforePublish`.
    let endpoint_install = running.endpoint().clone();
    let contracted_roster = keys.sign_roster(2, 2, &[(&peer_device, &peer_keys.device_jwk)]);
    let install_task = tokio::spawn(async move {
        let body = to_string_canonical(&TrustInstallRequest {
            roster: contracted_roster,
        })
        .expect("canonicalize TrustInstallRequest");
        common::post_raw(
            &endpoint_install,
            "/v2/trust/install",
            "application/json",
            body.as_bytes(),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), mutation_paused_rx)
        .await
        .expect("trust.install must reach AfterCommitBeforePublish")
        .expect("mutation pause signal");
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    // 3. Release `session.start` so it contends on `TrustGate` while `trust.install` still holds it.
    launch_resume.notify_one();
    tokio::time::timeout(Duration::from_secs(5), launch_paused.notified())
        .await
        .expect("launch must fail immediate acquisition while trust.install holds the lock");
    assert_ring_head(running.endpoint(), running.boot_id(), pre.checkpoint_seq).await;

    // 4. Release `trust.install` to publish `trust.changed` and drop `TrustGate`.
    mutation_resume_tx.send(()).expect("resume trust.install");

    let (install_resp, start_resp) = tokio::join!(install_task, start_task);
    let install_resp = install_resp.expect("join trust.install");
    let start_resp = start_resp.expect("join session.start");

    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    assert_eq!(install_resp.status, 200);
    let auth: Authority = install_resp.json();
    assert_eq!(auth.generation.get(), 2);
    assert_eq!(auth.epoch.get(), 2);

    assert_eq!(start_resp.status, 403);
    assert_eq!(start_resp.failure().error.code, ErrorCode::TrustUntrusted);

    // 5. Verify raw fenced SSE transcript: exactly one `trust.changed` (R+1, epoch=2, gen=2),
    //    ZERO `session.stateChanged`.
    let (trust_events, session_events, ckpt_seq) = read_fenced_race_transcript(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        pre.checkpoint_seq,
        false,
    )
    .await;
    assert_eq!(trust_events.len(), 1);
    assert_eq!(trust_events[0].0, pre.checkpoint_seq + 1);
    assert_eq!(trust_events[0].1.revision.get(), pre.revision + 1);
    assert_eq!(trust_events[0].1.epoch.get(), 2);
    assert_eq!(trust_events[0].1.generation.get(), 2);
    assert!(
        session_events.is_empty(),
        "rejected racing launch must emit ZERO session.stateChanged events, got: {session_events:?}"
    );
    assert_eq!(ckpt_seq, pre.checkpoint_seq + 1);

    let list: SessionListResponse = common::post_control(
        running.endpoint(),
        "/v2/session/list",
        &SessionListRequest {},
    )
    .await;
    assert!(list.processes.is_empty());

    let verdict: Verdict = common::post_control(
        running.endpoint(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    assert!(!verdict.trusted);

    running.shutdown().await.expect("clean daemon shutdown");
}

/// Round 2 (P0-1b) — Scenario 4:
/// `session.start` wins `TrustGate`, authorizes and spawns the OS child before releasing `TrustGate`;
/// the racing roster contraction with epoch reset (`trust.install`) then commits & publishes
/// `trust.changed`, and any subsequent `session.start` is rejected (`403 trust.untrusted`).
#[tokio::test]
async fn p0_1b_contraction_launch_wins_runs_then_contracts_and_blocks_subsequent_launch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(54);
    let peer_keys = common::TestTrustKeys::generate(154);
    let peer_device = Id::parse("00000000-0000-4000-8000-000000000154").expect("peer id");

    let armed = Arc::new(AtomicBool::new(false));
    let launch_hits = Arc::new(AtomicUsize::new(0));
    let mutation_hits = Arc::new(AtomicUsize::new(0));

    let launch_paused = Arc::new(Notify::new());
    let launch_resume = Arc::new(Notify::new());
    let (mutation_arrived_tx, mutation_arrived_rx) = oneshot::channel::<()>();
    let mutation_arrived_tx = Arc::new(std::sync::Mutex::new(Some(mutation_arrived_tx)));

    let launch_hook = {
        let armed = Arc::clone(&armed);
        let launch_hits = Arc::clone(&launch_hits);
        let launch_paused = Arc::clone(&launch_paused);
        let launch_resume = Arc::clone(&launch_resume);
        TrustLaunchFaultHook::new(move |point| {
            let armed = Arc::clone(&armed);
            let launch_hits = Arc::clone(&launch_hits);
            let launch_paused = Arc::clone(&launch_paused);
            let launch_resume = Arc::clone(&launch_resume);
            async move {
                if point == TrustLaunchFaultPoint::AfterAuthorizeHoldingLock
                    && armed.swap(false, Ordering::SeqCst)
                {
                    launch_hits.fetch_add(1, Ordering::SeqCst);
                    launch_paused.notify_one();
                    launch_resume.notified().await;
                }
            }
        })
    };

    let install_armed = Arc::new(AtomicBool::new(false));
    let install_hook = {
        let install_armed = Arc::clone(&install_armed);
        let mutation_hits = Arc::clone(&mutation_hits);
        let mutation_arrived_tx = Arc::clone(&mutation_arrived_tx);
        TrustInstallFaultHook::new(move |point| {
            if point == TrustInstallFaultPoint::BeforeAcquire
                && install_armed.load(Ordering::SeqCst)
            {
                mutation_hits.fetch_add(1, Ordering::SeqCst);
            } else if point == TrustInstallFaultPoint::Contended
                && install_armed.swap(false, Ordering::SeqCst)
            {
                if let Some(tx) = mutation_arrived_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
        })
    };

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1b-con-launch-wins"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(250);
    cfg.trust_install_fault_hook = Some(install_hook);
    cfg.trust_launch_fault_hook = Some(launch_hook);

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let mut pre = setup_quiescent_approved_state(
        running.endpoint(),
        running.boot_id(),
        &keys,
        Some((&peer_device, &peer_keys.device_jwk)),
        "/apps/p0-1b-con-launch",
    )
    .await;

    armed.store(true, Ordering::SeqCst);
    install_armed.store(true, Ordering::SeqCst);

    // 1. Start `session.start`; wait until it acquires `TrustGate`, authorizes, and pauses while
    //    holding `TrustGate` prior to OS child spawn.
    let endpoint_start = running.endpoint().clone();
    let app_cid_start = pre.app_cid.clone();
    let start_task =
        tokio::spawn(async move { post_session_start_raw(&endpoint_start, &app_cid_start).await });

    tokio::time::timeout(Duration::from_secs(10), launch_paused.notified())
        .await
        .expect("session.start must hold TrustGate at AfterAuthorizeHoldingLock");
    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);

    // 2. Start racing `trust.install` roster contraction (gen=2, epoch=2, removing local_device);
    //    wait until it arrives at `BeforeAcquire` and blocks on `TrustGate`.
    let endpoint_install = running.endpoint().clone();
    let contracted_roster = keys.sign_roster(2, 2, &[(&peer_device, &peer_keys.device_jwk)]);
    let install_task = tokio::spawn(async move {
        let body = to_string_canonical(&TrustInstallRequest {
            roster: contracted_roster,
        })
        .expect("canonicalize TrustInstallRequest");
        common::post_raw(
            &endpoint_install,
            "/v2/trust/install",
            "application/json",
            body.as_bytes(),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), mutation_arrived_rx)
        .await
        .expect("trust.install must fail immediate acquisition while session.start holds TrustGate")
        .expect("mutation arrived signal");
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);
    assert!(
        !install_task.is_finished(),
        "trust.install must remain blocked on TrustGate while session.start holds it"
    );
    assert_ring_head(running.endpoint(), running.boot_id(), pre.checkpoint_seq).await;

    // 3. Release `session.start` to spawn the OS child, release `TrustGate`, and let contraction commit.
    launch_resume.notify_one();

    let (start_resp, install_resp) = tokio::join!(start_task, install_task);
    let start_resp = start_resp.expect("join session.start");
    let install_resp = install_resp.expect("join trust.install");

    assert_eq!(launch_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mutation_hits.load(Ordering::SeqCst), 1);

    assert_eq!(start_resp.status, 200);
    let snap: Snapshot = start_resp.json();
    assert_eq!(snap.process.app_cid, pre.app_cid);
    assert_eq!(snap.process.state, State::Running);
    let winning_session_id = snap.process.session_id.clone();

    assert_eq!(install_resp.status, 200);
    let auth: Authority = install_resp.json();
    assert_eq!(auth.generation.get(), 2);
    assert_eq!(auth.epoch.get(), 2);

    // 4. Subsequent `session.start` must be rejected with `403 trust.untrusted`.
    let subsequent_resp = post_session_start_raw(running.endpoint(), &pre.app_cid).await;
    assert_eq!(subsequent_resp.status, 403);
    assert_eq!(
        subsequent_resp.failure().error.code,
        ErrorCode::TrustUntrusted
    );

    // 5. Verify raw fenced SSE transcript: one `session.stateChanged(Running)` for the winning
    //    session (none for the rejected subsequent launch) + one `trust.changed` (R+1, epoch=2, gen=2).
    let (trust_events, session_events, ckpt_seq) = read_fenced_race_transcript(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        pre.checkpoint_seq,
        true,
    )
    .await;
    assert_eq!(trust_events.len(), 1);
    assert_eq!(trust_events[0].1.revision.get(), pre.revision + 1);
    assert_eq!(trust_events[0].1.epoch.get(), 2);
    assert_eq!(trust_events[0].1.generation.get(), 2);

    assert_eq!(
        session_events.len(),
        1,
        "expected exactly one session.stateChanged(Running), got: {session_events:?}"
    );
    assert_eq!(session_events[0].1.session_id, winning_session_id);
    assert_eq!(session_events[0].1.app_cid, pre.app_cid);
    assert_eq!(session_events[0].1.state, State::Running);

    let max_event_seq = trust_events[0].0.max(session_events[0].0);
    assert_eq!(ckpt_seq, max_event_seq);

    // 6. Cleanly stop the running Node child and shut down the daemon with zero orphan processes.
    stop_session_and_await_exit(
        running.endpoint(),
        &mut pre.sse,
        running.boot_id(),
        &winning_session_id,
        ckpt_seq,
    )
    .await;
    running.shutdown().await.expect("clean daemon shutdown");
}
