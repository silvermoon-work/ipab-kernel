#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use ipab_kernel::{Endpoint, KernelConfig, KernelDaemon};
use ipab_protocol::v2::KernelInfo;
use ipab_protocol::{
    to_string_canonical, Authority, Cid, Empty, ErrorCode, Id, SessionListRequest,
    SessionListResponse, SessionStartRequest, Snapshot, State, TrustApplyRequest,
    TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest, TrustInstallRequest, Verdict,
};
use tokio::time::timeout;

const BURST_APP_SCRIPT: &str = "// burst-app\nprocess.exit(0);\n";
const APPROVED_APP_SCRIPT: &str = "// steady-approved-app\nprocess.exit(0);\n";
const UNAPPROVED_APP_SCRIPT: &str = "// steady-unapproved-app\nprocess.exit(0);\n";
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const BURST_APPLY_MUTATIONS: usize = 600;
const BURST_INSTALL_MUTATIONS: usize = 600;
const TRUST_QUERY: &str = "topics=trust.*&sessions=*&roots=*";

async fn connect(endpoint: &Endpoint) -> Result<common::SseClient, common::RawHttpResponse> {
    timeout(
        REQUEST_DEADLINE,
        common::SseClient::connect(endpoint, TRUST_QUERY, None),
    )
    .await
    .expect("SSE handshake timed out")
}

fn assert_busy(resp: common::RawHttpResponse) {
    assert_eq!(resp.status, 503);
    assert_eq!(resp.failure().error.code, ErrorCode::KernelBusy);
}

async fn assert_saturated(endpoint: &Endpoint) {
    assert_busy(
        connect(endpoint)
            .await
            .err()
            .expect("third subscriber admitted"),
    );
}

async fn checkpoint(client: &mut common::SseClient, boot: &str) -> u64 {
    let frame = client
        .next_event(REQUEST_DEADLINE)
        .await
        .expect("SSE closed");
    assert_eq!(
        frame.event, "events.checkpoint",
        "unexpected business event"
    );
    let (id, seq) = parse_cursor_seq(frame.id.as_deref().expect("checkpoint id"));
    assert_eq!(id, boot);
    seq
}

async fn assert_eviction(
    endpoint: &Endpoint,
    boot: &str,
    healthy: &mut common::SseClient,
    stalled: &mut common::SseClient,
    base_revision: u64,
    burst: usize,
) -> usize {
    // Do not read or close the stalled socket until the server has freed a permit.
    let mut replacement = timeout(Duration::from_secs(3), async {
        loop {
            match connect(endpoint).await {
                Ok(client) => break client,
                Err(resp) => assert_busy(resp),
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("no permit reclaimed while stalled socket remained unread");
    let watermark = checkpoint(&mut replacement, boot).await;
    assert_saturated(endpoint).await;
    // Fence the exact count against trailing duplicates and prove healthy is still live.
    timeout(REQUEST_DEADLINE, async {
        while checkpoint(healthy, boot).await < watermark {}
    })
    .await
    .expect("healthy stream never reached replacement watermark");

    let received = timeout(Duration::from_secs(10), async {
        let mut count = 0;
        while let Some(frame) = stalled.next_event(Duration::from_secs(3)).await {
            if frame.event == "events.checkpoint" {
                continue;
            }
            assert_eq!(frame.event, "trust.changed");
            let event: TrustChangedEvent = serde_json::from_str(&frame.data).unwrap();
            count += 1;
            assert_eq!(event.revision.get(), base_revision + count as u64);
        }
        count
    })
    .await
    .expect("stalled subscriber failed to close");
    assert!(
        (1..burst).contains(&received),
        "expected a nonempty, incomplete burst prefix, got {received}/{burst}"
    );
    received
}

async fn probe_launch(endpoint: &Endpoint, approved: &Cid, unapproved: &Cid, launch: bool) {
    let (_, auth, rej, ok) = tokio::join!(
        post_control_bounded::<_, Empty>(endpoint, "/v2/kernel/ping", &Empty {}, REQUEST_DEADLINE),
        post_control_bounded::<_, Authority>(
            endpoint,
            "/v2/trust/inspect",
            &Empty {},
            REQUEST_DEADLINE
        ),
        post_session_start_bounded(endpoint, unapproved, REQUEST_DEADLINE),
        async {
            if launch {
                Some(post_session_start_bounded(endpoint, approved, REQUEST_DEADLINE).await)
            } else {
                None
            }
        }
    );
    assert_eq!(auth.generation.get(), 1);
    assert_eq!(auth.epoch.get(), 1);
    assert_eq!(rej.status, 403);
    assert_eq!(rej.failure().error.code, ErrorCode::TrustUntrusted);
    if let Some(ok) = ok {
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        assert_eq!(&ok.json::<Snapshot>().process.app_cid, approved);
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

async fn post_control_bounded<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    endpoint: &Endpoint,
    path: &str,
    req: &Req,
    deadline: Duration,
) -> Resp {
    timeout(deadline, common::post_control(endpoint, path, req))
        .await
        .unwrap_or_else(|_| panic!("POST {path} exceeded bounded deadline ({deadline:?})"))
}

async fn post_session_start_bounded(
    endpoint: &Endpoint,
    app_cid: &Cid,
    deadline: Duration,
) -> common::RawHttpResponse {
    let body = to_string_canonical(&SessionStartRequest {
        app_cid: app_cid.clone(),
        argv: vec![],
    })
    .expect("canonicalize SessionStartRequest");
    timeout(
        deadline,
        common::post_raw(
            endpoint,
            "/v2/session/start",
            "application/json",
            body.as_bytes(),
        ),
    )
    .await
    .unwrap_or_else(|_| panic!("POST /v2/session/start exceeded bounded deadline ({deadline:?})"))
}

async fn wait_for_no_running_sessions(endpoint: &Endpoint, deadline: Duration) {
    let start = Instant::now();
    loop {
        let list: SessionListResponse = post_control_bounded(
            endpoint,
            "/v2/session/list",
            &SessionListRequest {},
            REQUEST_DEADLINE,
        )
        .await;
        let running: Vec<_> = list
            .processes
            .into_iter()
            .filter(|p| p.state == State::Running)
            .collect();
        if running.is_empty() {
            return;
        }
        assert!(
            start.elapsed() < deadline,
            "sessions did not exit within {deadline:?}: {running:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// P0-1c: Under a burst of real `trust.changed` mutations published while holding
/// the shared `TrustGate` lock, a stalled SSE subscriber MUST be evicted cleanly
/// (finite EOF well before the final revision, reclaiming its subscription slot)
/// without blocking:
///   1. a concurrent healthy SSE subscriber (receives every revision monotonically, 0 drops),
///   2. ongoing `trust.apply` writes (all succeed within bounded deadlines),
///   3. concurrent `kernel.ping`, `trust.inspect`, and `session.start` launch authorization.
#[tokio::test]
async fn p0_1c_stalled_sse_subscriber_evicted_under_trust_apply_burst_without_blocking_healthy_or_launch(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(111);

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1c-apply"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(common::find_node_binary());
    // Bounded ring + short subscriber write timeout so real UDS backpressure and/or
    // ring eviction deterministically evicts the stalled subscriber without waiting 60s.
    cfg.event_ring_max_events = 64;
    cfg.subscriber_write_timeout = Duration::from_millis(400);
    cfg.checkpoint_interval = Duration::from_millis(250);
    // Exactly 2 subscription slots: stalled + healthy. Reclaiming the stalled slot
    // is verified post-eviction by connecting a 3rd probe subscriber while healthy stays open.
    cfg.max_subscriptions = 2;

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let endpoint = running.endpoint().clone();
    let boot_id = running.boot_id().to_string();

    let info: KernelInfo =
        post_control_bounded(&endpoint, "/v2/kernel/inspect", &Empty {}, REQUEST_DEADLINE).await;
    let local_device: Id = info.device_id;

    // Upload three real executable Node bundles:
    // - `burst_app_cid`: undergoes alternating approve/revoke mutations during the burst.
    // - `steady_approved_cid`: stays approved throughout to verify concurrent launch succeeds.
    // - `steady_unapproved_cid`: stays unapproved throughout to verify concurrent launch rejects.
    let burst_app_cid =
        common::upload_and_commit_node_bundle(&endpoint, "/apps/burst", BURST_APP_SCRIPT).await;
    let steady_approved_cid =
        common::upload_and_commit_node_bundle(&endpoint, "/apps/approved", APPROVED_APP_SCRIPT)
            .await;
    let steady_unapproved_cid =
        common::upload_and_commit_node_bundle(&endpoint, "/apps/unapproved", UNAPPROVED_APP_SCRIPT)
            .await;
    assert_ne!(burst_app_cid, steady_approved_cid);
    assert_ne!(burst_app_cid, steady_unapproved_cid);
    assert_ne!(steady_approved_cid, steady_unapproved_cid);

    // Install initial roster (generation=1, epoch=1 -> revision=1).
    let roster = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let auth: Authority = post_control_bounded(
        &endpoint,
        "/v2/trust/install",
        &TrustInstallRequest { roster },
        REQUEST_DEADLINE,
    )
    .await;
    assert_eq!(auth.generation.get(), 1);
    assert_eq!(auth.epoch.get(), 1);

    // Approve `steady_approved_cid` before subscribing (revision=2).
    let approve_steady = keys.sign_approve(
        1,
        &steady_approved_cid,
        None,
        1,
        ipab_trust::EMPTY_BARRIER_B64,
    );
    let steady_resp: TrustApplyResponse = post_control_bounded(
        &endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve_steady,
        },
        REQUEST_DEADLINE,
    )
    .await;
    assert!(steady_resp.changed);
    let base_revision = 2u64;

    // Connect TWO SSE subscribers to `GET /v2/events?topics=trust.*&sessions=*&roots=*`:
    // 1. Stalled subscriber: reads HTTP 200 + initial checkpoint, then performs ZERO reads.
    let mut stalled = connect(&endpoint).await.expect("stalled SSE 200");
    let stalled_initial_seq = checkpoint(&mut stalled, &boot_id).await;

    // 2. Healthy subscriber: actively drains all SSE frames concurrently.
    let mut healthy = connect(&endpoint).await.expect("healthy SSE 200");
    let healthy_initial_seq = checkpoint(&mut healthy, &boot_id).await;
    assert_eq!(healthy_initial_seq, stalled_initial_seq);
    assert_saturated(&endpoint).await;

    // Total `trust.changed` events expected on the healthy stream:
    // BURST_APPLY_MUTATIONS (alternating approve/revoke ending on revoke) + 1 final post-burst approve.
    let total_expected_events = BURST_APPLY_MUTATIONS + 1;

    // Spawn the healthy subscriber drain task so it continuously consumes every frame.
    let healthy_boot_id = boot_id.clone();
    let healthy_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(total_expected_events);
        let mut last_seq = healthy_initial_seq;
        while received.len() < total_expected_events {
            let ev = healthy
                .next_event(Duration::from_secs(10))
                .await
                .unwrap_or_else(|| {
                    panic!(
                        "healthy subscriber hit unexpected EOF after {}/{} events",
                        received.len(),
                        total_expected_events
                    )
                });
            let id = ev.id.clone().expect("SSE event has cursor id");
            let (ev_boot, seq) = parse_cursor_seq(&id);
            assert_eq!(ev_boot, healthy_boot_id);
            if ev.event == "events.checkpoint" {
                assert!(seq >= last_seq, "checkpoint cursor regressed");
                last_seq = seq;
                continue;
            }
            assert_eq!(
                ev.event, "trust.changed",
                "topics=trust.* must only emit trust.changed business events"
            );
            assert!(
                seq > last_seq,
                "healthy subscriber cursor seq must be strictly monotonic: {seq} <= {last_seq}"
            );
            last_seq = seq;
            let payload: TrustChangedEvent =
                serde_json::from_str(&ev.data).expect("decode TrustChangedEvent");
            received.push((seq, payload));
        }
        (healthy, received)
    });

    // Drive a burst of BURST_APPLY_MUTATIONS real, distinct trust.changed mutations
    // (alternating approve / revoke with monotonically increasing counters).
    let burst_start = Instant::now();
    let mutate = async |i: usize| {
        let counter = (i as u64) + 1;
        let decision = if i % 2 == 0 {
            let verdict: Verdict = post_control_bounded(
                &endpoint,
                "/v2/trust/evaluate",
                &TrustEvaluateRequest {
                    app_cid: burst_app_cid.clone(),
                    device_id: local_device.clone(),
                },
                REQUEST_DEADLINE,
            )
            .await;
            assert!(
                !verdict.trusted,
                "expected revoked/unapproved before approve #{counter}"
            );
            keys.sign_approve(
                1,
                &burst_app_cid,
                None,
                counter,
                &verdict.barrier.to_base64url(),
            )
        } else {
            keys.sign_revoke(1, &burst_app_cid, None, counter)
        };

        let resp: TrustApplyResponse = post_control_bounded(
            &endpoint,
            "/v2/trust/apply",
            &TrustApplyRequest { decision },
            REQUEST_DEADLINE,
        )
        .await;
        assert!(
            resp.changed,
            "burst mutation #{counter} must produce a distinct trust.changed event"
        );
    };
    // Bracket every concurrent probe round with completed writes, independent of CPU speed.
    mutate(0).await;
    let mut rounds = 0;
    for start in (1..BURST_APPLY_MUTATIONS - 1).step_by(20) {
        tokio::join!(
            async {
                for i in start..(start + 20).min(BURST_APPLY_MUTATIONS - 1) {
                    mutate(i).await;
                }
            },
            probe_launch(
                &endpoint,
                &steady_approved_cid,
                &steady_unapproved_cid,
                rounds % 4 == 0
            )
        );
        rounds += 1;
    }
    mutate(BURST_APPLY_MUTATIONS - 1).await;
    let burst_elapsed = burst_start.elapsed();

    // Post-burst deterministic launch authorization checks on `burst_app_cid`:
    // 1. After an even number of alternating approve/revoke steps, `burst_app_cid` is REVOKED.
    let revoked_launch =
        post_session_start_bounded(&endpoint, &burst_app_cid, REQUEST_DEADLINE).await;
    assert_eq!(
        revoked_launch.status, 403,
        "revoked burst app must be rejected with 403 post-burst"
    );
    assert_eq!(
        revoked_launch.failure().error.code,
        ErrorCode::TrustUntrusted
    );

    // 2. Apply one final approve (counter = BURST_APPLY_MUTATIONS + 1) -> must authorize 200 OK.
    let post_verdict: Verdict = post_control_bounded(
        &endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: burst_app_cid.clone(),
            device_id: local_device.clone(),
        },
        REQUEST_DEADLINE,
    )
    .await;
    assert!(!post_verdict.trusted);
    let final_approve = keys.sign_approve(
        1,
        &burst_app_cid,
        None,
        (BURST_APPLY_MUTATIONS as u64) + 1,
        &post_verdict.barrier.to_base64url(),
    );
    let final_apply: TrustApplyResponse = post_control_bounded(
        &endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: final_approve,
        },
        REQUEST_DEADLINE,
    )
    .await;
    assert!(final_apply.changed);

    let approved_launch =
        post_session_start_bounded(&endpoint, &burst_app_cid, REQUEST_DEADLINE).await;
    assert_eq!(
        approved_launch.status,
        200,
        "re-approved burst app must launch with 200 OK post-burst, got {}: {}",
        approved_launch.status,
        String::from_utf8_lossy(&approved_launch.body)
    );
    let launched_snap: Snapshot = approved_launch.json();
    assert_eq!(launched_snap.process.app_cid, burst_app_cid);

    // Verify healthy subscriber received EVERY single trust.changed event monotonically with 0 drops.
    let (mut healthy_client, healthy_events) = timeout(Duration::from_secs(10), healthy_task)
        .await
        .expect("healthy subscriber did not complete within deadline")
        .expect("healthy subscriber task panicked");
    assert_eq!(healthy_events.len(), total_expected_events);

    let final_revision = base_revision + (total_expected_events as u64);
    for (idx, (_seq, ev)) in healthy_events.iter().enumerate() {
        let expected_rev = base_revision + (idx as u64) + 1;
        assert_eq!(
            ev.revision.get(),
            expected_rev,
            "healthy subscriber gap/mismatch at index {idx}"
        );
        assert_eq!(ev.epoch.get(), 1);
        assert_eq!(ev.generation.get(), 1);
    }
    assert_eq!(
        healthy_events.last().unwrap().1.revision.get(),
        final_revision
    );

    let stalled_events = assert_eviction(
        &endpoint,
        &boot_id,
        &mut healthy_client,
        &mut stalled,
        base_revision,
        BURST_APPLY_MUTATIONS,
    )
    .await;

    eprintln!(
        "[P0-1c apply] burst={BURST_APPLY_MUTATIONS} elapsed={burst_elapsed:?} healthy={}/{} stalled_before_eof={stalled_events} probe_rounds={rounds}",
        healthy_events.len(),
        total_expected_events,
    );

    drop(healthy_client);
    drop(stalled);
    wait_for_no_running_sessions(&endpoint, Duration::from_secs(5)).await;
    timeout(Duration::from_secs(10), running.shutdown())
        .await
        .expect("daemon shutdown exceeded timeout")
        .expect("clean daemon shutdown");
}

/// P0-1c (trust.install): Under a burst of real `trust.install` epoch/generation rotations
/// published while holding the shared `TrustGate` lock, a stalled SSE subscriber MUST be
/// cleanly evicted without blocking a healthy subscriber, `trust.install`, `trust.inspect`,
/// or `kernel.ping`.
#[tokio::test]
async fn p0_1c_stalled_sse_subscriber_evicted_under_trust_install_burst_without_blocking() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = common::TestTrustKeys::generate(112);

    let mut cfg = KernelConfig::new(tmp.path().join("wb-p0-1c-install"));
    cfg.trust_root_jwk = Some(keys.root_jwk.clone());
    cfg.init_trust_if_missing = true;
    cfg.event_ring_max_events = 48;
    cfg.subscriber_write_timeout = Duration::from_millis(400);
    cfg.checkpoint_interval = Duration::from_millis(250);
    cfg.max_subscriptions = 2;

    let running = KernelDaemon::start(cfg).await.expect("start daemon");
    let endpoint = running.endpoint().clone();
    let boot_id = running.boot_id().to_string();

    let info: KernelInfo =
        post_control_bounded(&endpoint, "/v2/kernel/inspect", &Empty {}, REQUEST_DEADLINE).await;
    let local_device: Id = info.device_id;

    // Initial roster install (gen=1, epoch=1, rev=1).
    let r1 = keys.sign_roster(1, 1, &[(&local_device, &keys.device_jwk)]);
    let _: Authority = post_control_bounded(
        &endpoint,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
        REQUEST_DEADLINE,
    )
    .await;

    // Stalled subscriber: reads initial checkpoint then stops reading completely.
    let mut stalled = connect(&endpoint).await.expect("stalled SSE 200");
    let stalled_initial_seq = checkpoint(&mut stalled, &boot_id).await;

    // Healthy subscriber: drains all BURST_INSTALL_MUTATIONS frames concurrently.
    let mut healthy = connect(&endpoint).await.expect("healthy SSE 200");
    let healthy_initial_seq = checkpoint(&mut healthy, &boot_id).await;
    assert_eq!(healthy_initial_seq, stalled_initial_seq);
    assert_saturated(&endpoint).await;

    let healthy_boot_id = boot_id.clone();
    let healthy_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(BURST_INSTALL_MUTATIONS);
        let mut last_seq = healthy_initial_seq;
        while received.len() < BURST_INSTALL_MUTATIONS {
            let ev = healthy
                .next_event(Duration::from_secs(10))
                .await
                .unwrap_or_else(|| {
                    panic!(
                        "healthy subscriber hit unexpected EOF after {}/{} install events",
                        received.len(),
                        BURST_INSTALL_MUTATIONS
                    )
                });
            let id = ev.id.clone().expect("SSE event has cursor id");
            let (ev_boot, seq) = parse_cursor_seq(&id);
            assert_eq!(ev_boot, healthy_boot_id);
            if ev.event == "events.checkpoint" {
                assert!(seq >= last_seq, "checkpoint cursor regressed");
                last_seq = seq;
                continue;
            }
            assert_eq!(ev.event, "trust.changed");
            assert!(seq > last_seq, "cursor seq must be strictly monotonic");
            last_seq = seq;
            let payload: TrustChangedEvent =
                serde_json::from_str(&ev.data).expect("decode TrustChangedEvent");
            received.push(payload);
        }
        (healthy, received)
    });

    // Drive BURST_INSTALL_MUTATIONS real `trust.install` epoch/generation bumps.
    for i in 0..BURST_INSTALL_MUTATIONS {
        let gen = (i as u64) + 2;
        let epoch = (i as u64) + 2;
        let roster = keys.sign_roster(gen, epoch, &[(&local_device, &keys.device_jwk)]);
        let req = TrustInstallRequest { roster };
        let install = post_control_bounded::<_, Authority>(
            &endpoint,
            "/v2/trust/install",
            &req,
            REQUEST_DEADLINE,
        );
        let auth = if i % 25 == 1 {
            let (auth, _, observed) = tokio::join!(
                install,
                post_control_bounded::<_, Empty>(
                    &endpoint,
                    "/v2/kernel/ping",
                    &Empty {},
                    REQUEST_DEADLINE
                ),
                post_control_bounded::<_, Authority>(
                    &endpoint,
                    "/v2/trust/inspect",
                    &Empty {},
                    REQUEST_DEADLINE
                )
            );
            assert!((gen - 1..=gen).contains(&observed.generation.get()));
            assert_eq!(observed.generation.get(), observed.epoch.get());
            auth
        } else {
            install.await
        };
        assert_eq!(auth.generation.get(), gen);
        assert_eq!(auth.epoch.get(), epoch);
    }

    let (mut healthy_client, healthy_events) = timeout(Duration::from_secs(10), healthy_task)
        .await
        .expect("healthy subscriber timed out")
        .expect("healthy subscriber panicked");
    assert_eq!(healthy_events.len(), BURST_INSTALL_MUTATIONS);

    for (idx, ev) in healthy_events.iter().enumerate() {
        let expected = (idx as u64) + 2;
        assert_eq!(ev.revision.get(), expected);
        assert_eq!(ev.generation.get(), expected);
        assert_eq!(ev.epoch.get(), expected);
    }

    let stalled_events = assert_eviction(
        &endpoint,
        &boot_id,
        &mut healthy_client,
        &mut stalled,
        1,
        BURST_INSTALL_MUTATIONS,
    )
    .await;

    eprintln!(
        "[P0-1c install] burst={BURST_INSTALL_MUTATIONS} healthy={}/{} stalled_before_eof={stalled_events}",
        healthy_events.len(),
        BURST_INSTALL_MUTATIONS,
    );

    drop(healthy_client);
    drop(stalled);
    timeout(Duration::from_secs(10), running.shutdown())
        .await
        .expect("daemon shutdown exceeded timeout")
        .expect("clean daemon shutdown");
}
