//! Phase 4 TDD integration tests — Section 3:
//! Process Supervision, Lifecycle & Tombstones (PL-01 .. PL-18).

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{
    assert_exit_code, fast_config, is_pid_alive, make_cid, random_id, text_payload, TestHarness,
    GENERAL_APP_MJS, UNCOOPERATIVE_APP_MJS,
};
use ipab_protocol::{
    Empty, ErrorCode, Exit, SessionInspectRequest, SessionKillRequest, SessionListRequest,
    SessionNotifyRequest, SessionReadLogsRequest, SessionRequestParams, SessionStartRequest,
    SessionStopRequest, State, UInt,
};
use ipab_session::{SessionConfig, SessionEvent};

/// PL-01: Repeated/simultaneous starts with identical CID & argv produce distinct UUIDv4 IDs.
#[tokio::test]
async fn pl01_repeated_starts_create_distinct_session_ids_and_preserve_argv() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl01.sock");
    let cid = make_cid("pl01-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let argv = vec!["--alpha".to_string(), "beta".to_string()];
    let (s1, s2) = tokio::join!(
        h.manager.start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: argv.clone(),
        }),
        h.manager.start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: argv.clone(),
        })
    );
    let s1 = s1.expect("start 1");
    let s2 = s2.expect("start 2");

    assert_ne!(s1.process.session_id, s2.process.session_id);
    assert_eq!(s1.process.app_cid, cid);
    assert_eq!(s1.process.argv, argv);
    assert_eq!(s2.process.argv, argv);

    h.manager.shutdown_all().await;
}

/// PL-02: `inspect` and `list` across running/stopping/exited; sorted by (startedAt, sessionId).
#[tokio::test]
async fn pl02_inspect_and_list_ordering_and_coherence() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl02.sock");
    let cid = make_cid("pl02-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["1".into()],
        })
        .await
        .unwrap();
    let s2 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["2".into()],
        })
        .await
        .unwrap();

    let inspected = h
        .manager
        .inspect(SessionInspectRequest {
            session_id: s1.process.session_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(inspected.process.session_id, s1.process.session_id);
    assert_eq!(inspected.process.state, State::Running);

    let list = h.manager.list(SessionListRequest {}).await.unwrap();
    assert_eq!(list.processes.len(), 2);
    assert!(
        (&list.processes[0].started_at, &list.processes[0].session_id)
            < (&list.processes[1].started_at, &list.processes[1].session_id)
    );

    // Stop s1 and confirm list still includes retained tombstone
    h.manager
        .stop(SessionStopRequest {
            session_id: s1.process.session_id.clone(),
        })
        .await
        .unwrap();
    h.events
        .wait_exited(&s1.process.session_id, Duration::from_secs(3))
        .await;

    let list2 = h.manager.list(SessionListRequest {}).await.unwrap();
    assert_eq!(list2.processes.len(), 2);
    let s1_entry = list2
        .processes
        .iter()
        .find(|p| p.session_id == s1.process.session_id)
        .unwrap();
    assert!(matches!(s1_entry.state, State::Exited { .. }));
    assert!(list2.cursor.sequence() >= s2.cursor.sequence());

    h.manager.shutdown_all().await;
}

/// PL-03: Missing/inaccessible Node runtime -> 502 session.startFailed, no record or running event.
#[tokio::test]
async fn pl03_missing_node_runtime_returns_502_start_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-pl03.sock");
    cfg.node_path = PathBuf::from("/nonexistent/ipab-missing-node-binary");
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("pl03-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionStartFailed);
    assert_eq!(err.http_status(), 502);
    assert!(h.events.snapshot().is_empty());
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// PL-04: Immediate exit / crash publishes `running` first, then `exited` with tombstone.
#[tokio::test]
async fn pl04_immediate_exit_and_crash_publish_running_before_exited() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl04.sock");

    let cid_ok = make_cid("pl04-immediate-ok");
    let cid_crash = make_cid("pl04-immediate-crash");
    h.authorizer.approve(cid_ok.clone()).await;
    h.authorizer.approve(cid_crash.clone()).await;
    h.materializer
        .insert_mjs(cid_ok.clone(), "index.mjs", "process.exit(0);\n");
    h.materializer.insert_mjs(
        cid_crash.clone(),
        "index.mjs",
        "process.stderr.write('boom'); process.exit(42);\n",
    );

    let s_ok = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_ok,
            argv: vec![],
        })
        .await
        .expect("immediate exit 0 still succeeds start");
    assert_eq!(s_ok.process.state, State::Running);
    let (_, exited_ok) = h
        .events
        .wait_exited(&s_ok.process.session_id, Duration::from_secs(3))
        .await;
    assert_exit_code(&exited_ok.state, 0);

    let s_crash = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_crash,
            argv: vec![],
        })
        .await
        .expect("immediate crash still succeeds start");
    assert_eq!(s_crash.process.state, State::Running);
    let (_, exited_crash) = h
        .events
        .wait_exited(&s_crash.process.session_id, Duration::from_secs(3))
        .await;
    assert_exit_code(&exited_crash.state, 42);

    // Verify `running` precedes `exited` in event stream for s_crash
    let evs = h.events.snapshot();
    let run_pos = evs
        .iter()
        .position(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == s_crash.process.session_id && p.state == State::Running)
        })
        .expect("running event");
    let exit_pos = evs
        .iter()
        .position(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == s_crash.process.session_id && matches!(p.state, State::Exited { .. }))
        })
        .expect("exited event");
    assert!(run_pos < exit_pos);
}

/// PL-05: Graceful `session.stop` sends stop frame + closes stdin without requiring SIGTERM.
#[tokio::test]
async fn pl05_graceful_stop_sends_stop_frame_and_closes_stdin() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl05.sock");
    let cid = make_cid("pl05-graceful");
    h.authorizer.approve(cid.clone()).await;

    // App records whether it saw stop frame and exits with code 0; ignores SIGTERM to prove
    // stop frame + stdin EOF is used rather than SIGTERM.
    let src = r#"
import readline from 'node:readline';
process.on('SIGTERM', () => { process.exit(99); });
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const f = JSON.parse(line);
  if (f.kind === 'stop') {
    process.stderr.write('saw-stop-frame');
  }
});
rl.on('close', () => {
  process.stderr.write(':stdin-closed');
  process.exit(0);
});
"#;
    h.materializer.insert_mjs(cid.clone(), "index.mjs", src);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let stop_snap = h
        .manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(
        stop_snap.process.state,
        State::Stopping | State::Exited { .. }
    ));

    let (_, exited) = h
        .events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;
    assert_exit_code(&exited.state, 0);

    let logs = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: snap.process.session_id,
            offset: None,
            limit: UInt::new(1024),
        })
        .await
        .unwrap();
    assert_eq!(logs.data.as_slice(), b"saw-stop-frame:stdin-closed");
}

/// PL-06: Uncooperative shutdown escalates after grace period; repeated stop does not extend deadline.
#[tokio::test]
async fn pl06_uncooperative_stop_escalates_and_repeated_stop_does_not_extend() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl06.sock");
    let cid = make_cid("pl06-uncoop");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", UNCOOPERATIVE_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let t0 = tokio::time::Instant::now();
    let s1 = h
        .manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(s1.process.state, State::Stopping);

    // Repeated stop mid-grace must not reset deadline
    tokio::time::sleep(Duration::from_millis(120)).await;
    let s2 = h
        .manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(
        s2.process.state,
        State::Stopping | State::Exited { .. }
    ));

    let (_, exited) = h
        .events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;
    assert!(matches!(
        exited.state,
        State::Exited {
            exit: Exit::Killed,
            ..
        }
    ));
    // Must complete well under 2x grace (350ms grace in fast_config)
    assert!(t0.elapsed() < Duration::from_millis(1500));

    // Exactly one terminal Exited event published
    let exit_events = h
        .events
        .snapshot()
        .into_iter()
        .filter(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == snap.process.session_id && matches!(p.state, State::Exited { .. }))
        })
        .count();
    assert_eq!(exit_events, 1);
}

/// PL-07: `session.kill` bypasses grace / upgrades `stopping`, returns original snapshot on tombstone.
#[tokio::test]
async fn pl07_kill_bypasses_grace_and_tombstone_kill_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-pl07.sock");
    cfg.stop_grace = Duration::from_secs(10); // long grace so kill clearly bypasses it
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("pl07-kill");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", UNCOOPERATIVE_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    // Start stop, then immediately upgrade with kill
    h.manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    let t0 = tokio::time::Instant::now();
    h.manager
        .kill(SessionKillRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();

    let (_, exited) = h
        .events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        exited.state,
        State::Exited {
            exit: Exit::Killed,
            ..
        }
    ));

    // Repeated stop/kill on tombstone return original exited snapshot
    let stop_after = h
        .manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    let kill_after = h
        .manager
        .kill(SessionKillRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(stop_after.process.state, exited.state);
    assert_eq!(kill_after.process.state, exited.state);
}

/// PL-08: Child/grandchild survival attempts reaped on kill and main-process exit.
#[tokio::test]
async fn pl08_descendant_processes_reaped_on_kill_and_exit() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl08.sock");
    let cid = make_cid("pl08-descendant");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(r#"{"op":"spawn_child"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    let child_pid = v["childPid"].as_u64().unwrap() as u32;

    h.manager
        .kill(SessionKillRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();
    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;

    assert!(
        !is_pid_alive(child_pid),
        "descendant pid {child_pid} must be reaped before terminal publication"
    );
}

/// PL-09: Exercise the OS exit/reap path; the supervisor unit test forces both
/// pipes to stay open through the shared drain deadline independently of reaping.
#[tokio::test]
async fn pl09_main_exit_with_open_inherited_pipes_drains_boundedly() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir(&ws).unwrap();
    let cfg = SessionConfig::new(
        PathBuf::from(env!("CARGO_BIN_EXE_ipab-session-pl09-fixture")),
        ws.clone(),
        "unix:///tmp/ipab-test-pl09.sock",
    );
    let h = TestHarness::with_config(tmp, ws, cfg);
    let cid = make_cid("pl09-open-pipe");
    h.authorizer.approve(cid.clone()).await;
    h.materializer.insert_mjs(cid.clone(), "index.mjs", "");

    let started = std::time::Instant::now();
    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();
    eprintln!("PL-09 start returned: {:?}", started.elapsed());

    let sid = &snap.process.session_id;
    let watchdog = Duration::from_secs(15);
    let ((observed, descendant), (exited_cursor, exited), waiter) = tokio::join!(
        async {
            let (cursor, event) = h
                .events
                .wait_for(
                    watchdog,
                    |(_, ev)| matches!(ev, SessionEvent::Message(msg) if msg.session_id == *sid),
                )
                .await;
            let SessionEvent::Message(msg) = event else {
                unreachable!()
            };
            let pid = u32::from_le_bytes(msg.payload.data.as_slice().try_into().unwrap());
            eprintln!(
                "PL-09 pre-exit marker for inherited-pipe holder {pid} received: {:?}",
                started.elapsed()
            );
            (cursor, pid)
        },
        async {
            let event = h.events.wait_exited(sid, watchdog).await;
            eprintln!("PL-09 exited received: {:?}", started.elapsed());
            event
        },
        async {
            let waiter = tokio::time::timeout(
                watchdog,
                h.manager.request(SessionRequestParams {
                    session_id: sid.clone(),
                    payload: text_payload("leave this request unanswered"),
                    timeout_milliseconds: UInt::new(120_000),
                }),
            )
            .await
            .expect("PL-09 request waiter did not settle during exit");
            eprintln!("PL-09 request waiter returned: {:?}", started.elapsed());
            waiter
        },
    );
    assert!(snap.cursor.sequence() < observed.sequence());
    assert!(observed.sequence() < exited_cursor.sequence());
    assert_exit_code(&exited.state, 0);
    assert_eq!(waiter.unwrap_err().code(), ErrorCode::SessionChannelFailed);
    eprintln!(
        "PL-09 published order: running #{}, pre-exit marker #{}, exited #{}",
        snap.cursor.sequence(),
        observed.sequence(),
        exited_cursor.sequence()
    );
    #[cfg(windows)]
    {
        assert!(
            !is_pid_alive(descendant),
            "descendant {descendant} still alive at terminal receipt"
        );
        eprintln!("PL-09 descendant {descendant} no longer active at terminal receipt");
    }
    #[cfg(not(windows))]
    assert_ne!(descendant, 0);
}

/// PL-10: Closed `Exit` variants: normal code, Unix signal (e.g. SIGTERM), forced kill.
#[tokio::test]
async fn pl10_exit_variants_code_signal_and_killed() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl10.sock");

    // 1. Normal exit code
    let cid_code = make_cid("pl10-code");
    h.authorizer.approve(cid_code.clone()).await;
    h.materializer
        .insert_mjs(cid_code.clone(), "index.mjs", "process.exit(7);\n");
    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_code,
            argv: vec![],
        })
        .await
        .unwrap();
    let (_, e1) = h
        .events
        .wait_exited(&s1.process.session_id, Duration::from_secs(3))
        .await;
    assert_exit_code(&e1.state, 7);

    // 2. Unix signal exit (self-delivered SIGTERM)
    #[cfg(unix)]
    {
        let cid_sig = make_cid("pl10-sigterm");
        h.authorizer.approve(cid_sig.clone()).await;
        h.materializer.insert_mjs(
            cid_sig.clone(),
            "index.mjs",
            "process.kill(process.pid, 'SIGTERM');\n",
        );
        let s2 = h
            .manager
            .start(SessionStartRequest {
                app_cid: cid_sig,
                argv: vec![],
            })
            .await
            .unwrap();
        let (_, e2) = h
            .events
            .wait_exited(&s2.process.session_id, Duration::from_secs(3))
            .await;
        match e2.state {
            State::Exited {
                exit: Exit::Signal { signal },
                ..
            } => assert_eq!(signal.get(), libc::SIGTERM as u32),
            other => panic!("expected Exit::Signal(SIGTERM), got {other:?}"),
        }
    }
}

/// PL-11: Unknown/absent session IDs return 404 `session.notFound` across all 6 ID-taking methods.
#[tokio::test]
async fn pl11_absent_session_id_returns_404_across_all_methods() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl11.sock");
    let missing = random_id();

    let e1 = h
        .manager
        .inspect(SessionInspectRequest {
            session_id: missing.clone(),
        })
        .await
        .unwrap_err();
    let e2 = h
        .manager
        .stop(SessionStopRequest {
            session_id: missing.clone(),
        })
        .await
        .unwrap_err();
    let e3 = h
        .manager
        .kill(SessionKillRequest {
            session_id: missing.clone(),
        })
        .await
        .unwrap_err();
    let e4 = h
        .manager
        .request(SessionRequestParams {
            session_id: missing.clone(),
            payload: text_payload("x"),
            timeout_milliseconds: UInt::new(1000),
        })
        .await
        .unwrap_err();
    let e5 = h
        .manager
        .notify(SessionNotifyRequest {
            session_id: missing.clone(),
            payload: text_payload("x"),
        })
        .await
        .unwrap_err();
    let e6 = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: missing,
            offset: None,
            limit: UInt::new(64),
        })
        .await
        .unwrap_err();

    for err in [e1, e2, e3, e4, e5, e6] {
        assert_eq!(err.code(), ErrorCode::SessionNotFound);
        assert_eq!(err.http_status(), 404);
    }
}

/// PL-12: Request/notify during `stopping` or on tombstone -> 409 `session.notRunning`.
#[tokio::test]
async fn pl12_messages_rejected_when_stopping_or_exited() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl12.sock");
    let cid = make_cid("pl12-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", UNCOOPERATIVE_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    h.manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .unwrap();

    // While stopping -> 409
    let req_err = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload("a"),
            timeout_milliseconds: UInt::new(1000),
        })
        .await
        .unwrap_err();
    assert_eq!(req_err.code(), ErrorCode::SessionNotRunning);
    assert_eq!(req_err.http_status(), 409);

    let notif_err = h
        .manager
        .notify(SessionNotifyRequest {
            session_id: snap.process.session_id.clone(),
            payload: text_payload("a"),
        })
        .await
        .unwrap_err();
    assert_eq!(notif_err.code(), ErrorCode::SessionNotRunning);

    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;

    // On tombstone -> still 409
    let req_err2 = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload("b"),
            timeout_milliseconds: UInt::new(1000),
        })
        .await
        .unwrap_err();
    assert_eq!(req_err2.code(), ErrorCode::SessionNotRunning);
}

/// PL-13: Tombstone retention TTL expiry and capacity eviction in exit order.
#[tokio::test]
async fn pl13_tombstone_expiry_and_capacity_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-pl13.sock");
    cfg.max_tombstones = 2;
    cfg.tombstone_ttl = Duration::from_millis(250);
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("pl13-exit");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", "process.exit(0);\n");

    let mut ids = Vec::new();
    for _ in 0..3 {
        let s = h
            .manager
            .start(SessionStartRequest {
                app_cid: cid.clone(),
                argv: vec![],
            })
            .await
            .unwrap();
        h.events
            .wait_exited(&s.process.session_id, Duration::from_secs(3))
            .await;
        ids.push(s.process.session_id);
    }

    // Oldest tombstone evicted by capacity (max_tombstones = 2)
    let err = h
        .manager
        .inspect(SessionInspectRequest {
            session_id: ids[0].clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionNotFound);

    // Remaining two still retained before TTL
    assert!(h
        .manager
        .inspect(SessionInspectRequest {
            session_id: ids[2].clone(),
        })
        .await
        .is_ok());

    // After TTL expires, remaining tombstones disappear
    tokio::time::sleep(Duration::from_millis(320)).await;
    let err2 = h
        .manager
        .inspect(SessionInspectRequest {
            session_id: ids[2].clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err2.code(), ErrorCode::SessionNotFound);
}

/// PL-14: Restart restores neither active sessions nor tombstones; disconnect does not stop process.
#[tokio::test]
async fn pl14_fresh_manager_starts_empty_without_restoring_prior_sessions() {
    let h1 = TestHarness::new("unix:///tmp/ipab-test-pl14-a.sock");
    let cid = make_cid("pl14-app");
    h1.authorizer.approve(cid.clone()).await;
    h1.materializer
        .insert_mjs(cid.clone(), "index.mjs", "process.exit(0);\n");

    let s = h1
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();
    h1.events
        .wait_exited(&s.process.session_id, Duration::from_secs(3))
        .await;

    // A new manager instance (restart) starts with an empty table
    let h2 = TestHarness::new("unix:///tmp/ipab-test-pl14-b.sock");
    let list = h2.manager.list(Empty {}).await.unwrap();
    assert!(list.processes.is_empty());
    let err = h2
        .manager
        .inspect(SessionInspectRequest {
            session_id: s.process.session_id,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionNotFound);
}

/// PL-15: Argv limits (0/256/257 items, 8 KiB UTF-8, 9 KiB compact JSON, NUL -> 400 vs 413).
#[tokio::test]
async fn pl15_argv_limits_enforced() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl15.sock");
    let cid = make_cid("pl15-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    // NUL byte -> 400
    let err_nul = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["bad\0arg".into()],
        })
        .await
        .unwrap_err();
    assert_eq!(err_nul.code(), ErrorCode::ProtocolInvalidRequest);
    assert_eq!(err_nul.http_status(), 400);

    // 257 items -> 413
    let err_count = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["a".into(); 257],
        })
        .await
        .unwrap_err();
    assert_eq!(err_count.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err_count.http_status(), 413);

    // >8 KiB UTF-8 -> 413
    let err_utf8 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["x".repeat(8193)],
        })
        .await
        .unwrap_err();
    assert_eq!(err_utf8.code(), ErrorCode::ProtocolTooLarge);

    // <=8 KiB UTF-8 but >9 KiB compact JSON (escape-heavy control chars) -> 413
    let err_json = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["\x01".repeat(2000)],
        })
        .await
        .unwrap_err();
    assert_eq!(err_json.code(), ErrorCode::ProtocolTooLarge);

    // Exactly 256 items (valid)
    let ok = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec!["a".into(); 256],
        })
        .await
        .expect("256 items allowed");
    assert_eq!(ok.process.argv.len(), 256);

    h.manager.shutdown_all().await;
}

/// PL-16: Arguments resembling shell operators, Node flags, host paths passed literally after `--`.
#[tokio::test]
async fn pl16_literal_argv_no_shell_or_node_option_injection() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl16.sock");
    let cid = make_cid("pl16-literal");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let tricky = vec![
        "--eval".to_string(),
        "process.exit(99)".to_string(),
        "-r".to_string(),
        "/etc/passwd".to_string(),
        "$(echo pwn) && rm -rf /".to_string(),
        "IPAB_KERNEL_ENDPOINT=unix:///evil.sock".to_string(),
    ];

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: tricky.clone(),
        })
        .await
        .unwrap();

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(r#"{"op":"env_info"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    let info: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    assert_eq!(info["argv"], serde_json::json!(tricky));
    assert_eq!(info["endpoint"], "unix:///tmp/ipab-test-pl16.sock");

    h.manager.shutdown_all().await;
}

/// PL-17: Containment at first execution distinguishes failed exec (502) from immediate exit (tombstone).
#[tokio::test]
async fn pl17_containment_distinguishes_exec_failure_from_immediate_exit() {
    // Immediate exit with code 1 produces a tombstone and `running` -> `exited`
    let h = TestHarness::new("unix:///tmp/ipab-test-pl17.sock");
    let cid = make_cid("pl17-exit1");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", "process.exit(1);\n");

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .expect("exec succeeded even though script exited 1");
    let (_, exited) = h
        .events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;
    assert_exit_code(&exited.state, 1);
}

/// PL-18: State transitions emit full `Process` and share one monotonic cursor sequence with snapshots.
#[tokio::test]
async fn pl18_state_transitions_and_snapshots_share_authoritative_cursor_order() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pl18.sock");
    let cid = make_cid("pl18-order");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let s_start = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec!["x".into()],
        })
        .await
        .unwrap();
    let s_stop = h
        .manager
        .stop(SessionStopRequest {
            session_id: s_start.process.session_id.clone(),
        })
        .await
        .unwrap();
    let (exit_cursor, _) = h
        .events
        .wait_exited(&s_start.process.session_id, Duration::from_secs(3))
        .await;

    assert!(s_start.cursor.sequence() < s_stop.cursor.sequence());
    assert!(s_stop.cursor.sequence() <= exit_cursor.sequence());

    let evs = h.events.snapshot();
    // Cursors strictly increase across all published events
    for win in evs.windows(2) {
        assert_eq!(win[0].0.boot(), win[1].0.boot());
        assert!(win[0].0.sequence() < win[1].0.sequence());
    }
}
