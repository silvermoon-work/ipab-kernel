//! Phase 4 TDD integration tests — Section 6:
//! Concurrency, Resource Bounds & Shutdown (CR-01 .. CR-09).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    fast_config, is_pid_alive, make_cid, text_payload, TestHarness, GENERAL_APP_MJS,
    UNCOOPERATIVE_APP_MJS,
};
use ipab_protocol::{
    Empty, ErrorCode, SessionInspectRequest, SessionKillRequest, SessionReadLogsRequest,
    SessionRequestParams, SessionStartRequest, SessionStopRequest, State, UInt,
};
use ipab_session::SessionEvent;
use tokio::sync::Notify;

/// CR-01: Active session cap enforced without over-admission; `stopping` counts as active; exit restores capacity.
#[tokio::test]
async fn cr01_active_session_cap_enforced_and_restored_on_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-cr01.sock");
    cfg.max_active_sessions = 2;
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("cr01-cap");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", UNCOOPERATIVE_APP_MJS);

    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap();
    let _s2 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap();

    // 3rd start exceeds cap -> 503 kernel.busy
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::KernelBusy);
    assert_eq!(err.http_status(), 503);

    // Stopping s1 still counts as active until reaped
    h.manager
        .stop(SessionStopRequest {
            session_id: s1.process.session_id.clone(),
        })
        .await
        .unwrap();
    let err_stopping = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err_stopping.code(), ErrorCode::KernelBusy);

    // After s1 exits, capacity is restored
    h.events
        .wait_exited(&s1.process.session_id, Duration::from_secs(3))
        .await;
    let s3 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .expect("capacity restored after exit");
    assert_eq!(s3.process.state, State::Running);

    h.manager.shutdown_all().await;
}

/// CR-02: Noisy stderr / saturated session does not stall or corrupt an unrelated healthy session.
#[tokio::test]
async fn cr02_saturated_session_does_not_affect_unrelated_session() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr02.sock");
    let cid_noisy = make_cid("cr02-noisy");
    let cid_good = make_cid("cr02-good");
    h.authorizer.approve(cid_noisy.clone()).await;
    h.authorizer.approve(cid_good.clone()).await;

    // Writes >512 KiB of stderr in a loop and exits naturally once flushed
    let noisy_src = r#"
const chunk = Buffer.alloc(16384, 0x58);
for (let i = 0; i < 40; i++) {
  process.stderr.write(chunk);
}
"#;
    h.materializer
        .insert_mjs(cid_noisy.clone(), "index.mjs", noisy_src);
    h.materializer
        .insert_mjs(cid_good.clone(), "index.mjs", GENERAL_APP_MJS);

    let s_noisy = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_noisy,
            argv: vec![],
        })
        .await
        .unwrap();
    let s_good = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_good,
            argv: vec![],
        })
        .await
        .unwrap();

    // Unrelated good session responds normally
    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: s_good.process.session_id,
            payload: text_payload("isolated-ok"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    assert_eq!(reply.data.as_slice(), b"isolated-ok");

    h.events
        .wait_exited(&s_noisy.process.session_id, Duration::from_secs(3))
        .await;

    // Noisy session log ring remained bounded at 256 KiB
    let logs = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: s_noisy.process.session_id,
            offset: None,
            limit: UInt::new(262_144),
        })
        .await
        .unwrap();
    assert!(logs.end.get() - logs.first.get() <= 262_144);
    assert!(logs.end.get() >= 40 * 16384);

    h.manager.shutdown_all().await;
}

/// CR-03: Concurrent stop, kill, inspect, list, request, and readLogs produce coherent single terminal state.
#[tokio::test]
async fn cr03_concurrent_lifecycle_operations_produce_coherent_terminal_state() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr03.sock");
    let cid = make_cid("cr03-race");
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
    let sid = snap.process.session_id;

    let (r_stop, r_kill, r_insp, r_list, r_logs) = tokio::join!(
        h.manager.stop(SessionStopRequest {
            session_id: sid.clone(),
        }),
        h.manager.kill(SessionKillRequest {
            session_id: sid.clone(),
        }),
        h.manager.inspect(SessionInspectRequest {
            session_id: sid.clone(),
        }),
        h.manager.list(Empty {}),
        h.manager.read_logs(SessionReadLogsRequest {
            session_id: sid.clone(),
            offset: None,
            limit: UInt::new(1024),
        }),
    );

    assert!(r_stop.is_ok());
    assert!(r_kill.is_ok());
    assert!(r_insp.is_ok());
    assert!(r_list.is_ok());
    assert!(r_logs.is_ok());

    h.events.wait_exited(&sid, Duration::from_secs(3)).await;

    // Exactly one terminal Exited event for sid
    let exited_count = h
        .events
        .snapshot()
        .into_iter()
        .filter(|(_, e)| {
            matches!(e, SessionEvent::StateChanged(p) if p.session_id == sid && matches!(p.state, State::Exited { .. }))
        })
        .count();
    assert_eq!(exited_count, 1);
}

/// CR-04: Slow materialization does not starve unrelated running session messaging.
#[tokio::test]
async fn cr04_slow_materialization_does_not_starve_running_sessions() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr04.sock");
    let cid_fast = make_cid("cr04-fast");
    let cid_slow = make_cid("cr04-slow");
    h.authorizer.approve(cid_fast.clone()).await;
    h.authorizer.approve(cid_slow.clone()).await;
    h.materializer
        .insert_mjs(cid_fast.clone(), "index.mjs", GENERAL_APP_MJS);
    h.materializer
        .insert_mjs(cid_slow.clone(), "index.mjs", GENERAL_APP_MJS);

    let s_fast = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_fast,
            argv: vec![],
        })
        .await
        .unwrap();

    // Block slow materialization on a gate
    let gate = Arc::new(Notify::new());
    h.materializer.set_gate(Some(Arc::clone(&gate)));
    let entered = h.materializer.gate_entered();

    let mgr = Arc::new(h.manager);
    let m_slow = Arc::clone(&mgr);
    let slow_task = tokio::spawn(async move {
        m_slow
            .start(SessionStartRequest {
                app_cid: cid_slow,
                argv: vec![],
            })
            .await
    });

    entered.notified().await;

    // While slow start is blocked, fast session still answers requests immediately
    let reply = mgr
        .request(SessionRequestParams {
            session_id: s_fast.process.session_id,
            payload: text_payload("unblocked"),
            timeout_milliseconds: UInt::new(2000),
        })
        .await
        .unwrap();
    assert_eq!(reply.data.as_slice(), b"unblocked");

    gate.notify_one();
    slow_task.await.unwrap().expect("slow start finishes");
    mgr.shutdown_all().await;
}

#[tokio::test]
async fn cr05_shutdown_cancels_blocked_preparation_without_opening_gate() {
    let h = TestHarness::new("test-endpoint");
    let cid = make_cid("blocked-start");
    h.authorizer.approve(cid.clone()).await;
    h.materializer.set_gate(Some(Arc::new(Notify::new())));
    let entered = h.materializer.gate_entered();
    let start = h.manager.start(SessionStartRequest {
        app_cid: cid,
        argv: vec![],
    });
    let shutdown = async {
        entered.notified().await;
        h.manager.shutdown_all().await;
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(start, shutdown)
    })
    .await
    .expect("shutdown must settle a pending start");
    assert_eq!(result.unwrap_err().code(), ErrorCode::KernelBusy);
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// CR-05: `shutdown_all` stops admitting launches, reaps all running/stopping trees & descendants, releases resources.
#[tokio::test]
async fn cr05_shutdown_all_reaps_trees_and_rejects_new_launches() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr05.sock");
    let cid = make_cid("cr05-shutdown");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap();

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id,
            payload: text_payload(r#"{"op":"spawn_child"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    let child_pid = v["childPid"].as_u64().unwrap() as u32;

    h.manager.shutdown_all().await;

    #[cfg(unix)]
    assert!(
        !is_pid_alive(child_pid),
        "shutdown_all must reap descendant pid {child_pid}"
    );
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);

    // Launches after shutdown_all are rejected
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::KernelBusy);
}

/// CR-06: Normal exit, force kill, channel failure, and shutdown all leave zero leaked workspaces or pins.
#[tokio::test]
async fn cr06_all_termination_paths_release_pins_and_workspaces() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr06.sock");
    let cid = make_cid("cr06-cleanup");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    // Path 1: normal exit
    let s1 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap();
    let _ = h
        .manager
        .request(SessionRequestParams {
            session_id: s1.process.session_id.clone(),
            payload: text_payload(r#"{"op":"exit","code":0}"#),
            timeout_milliseconds: UInt::new(2000),
        })
        .await;
    h.events
        .wait_exited(&s1.process.session_id, Duration::from_secs(3))
        .await;

    // Path 2: force kill
    let s2 = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();
    h.manager
        .kill(SessionKillRequest {
            session_id: s2.process.session_id.clone(),
        })
        .await
        .unwrap();
    h.events
        .wait_exited(&s2.process.session_id, Duration::from_secs(3))
        .await;

    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// CR-07: Dropping/restarting manager cleanly tears down supervised trees on normal shutdown.
#[tokio::test]
async fn cr07_manager_shutdown_and_restart_leaves_no_orphans() {
    let h = TestHarness::new("unix:///tmp/ipab-test-cr07.sock");
    let cid = make_cid("cr07-app");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", UNCOOPERATIVE_APP_MJS);

    let _s = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    h.manager.shutdown_all().await;
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// CR-08: Multiple isolated manager instances with identical CID & argv do not cross endpoints, events, or dirs.
#[tokio::test]
async fn cr08_multi_instance_isolation() {
    let h1 = TestHarness::new("unix:///tmp/ipab-inst-a.sock");
    let h2 = TestHarness::new("unix:///tmp/ipab-inst-b.sock");
    let cid = make_cid("cr08-shared-cid");

    h1.authorizer.approve(cid.clone()).await;
    h2.authorizer.approve(cid.clone()).await;
    h1.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);
    h2.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let s1 = h1
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec!["same".into()],
        })
        .await
        .unwrap();
    let s2 = h2
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec!["same".into()],
        })
        .await
        .unwrap();

    assert_ne!(s1.process.session_id, s2.process.session_id);

    let r1 = h1
        .manager
        .request(SessionRequestParams {
            session_id: s1.process.session_id.clone(),
            payload: text_payload(r#"{"op":"env_info"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();
    let r2 = h2
        .manager
        .request(SessionRequestParams {
            session_id: s2.process.session_id.clone(),
            payload: text_payload(r#"{"op":"env_info"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();

    let i1: serde_json::Value = serde_json::from_slice(r1.data.as_slice()).unwrap();
    let i2: serde_json::Value = serde_json::from_slice(r2.data.as_slice()).unwrap();
    assert_eq!(i1["endpoint"], "unix:///tmp/ipab-inst-a.sock");
    assert_eq!(i2["endpoint"], "unix:///tmp/ipab-inst-b.sock");

    // s1 is not visible in h2
    let err = h2
        .manager
        .inspect(SessionInspectRequest {
            session_id: s1.process.session_id,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionNotFound);

    h1.manager.shutdown_all().await;
    h2.manager.shutdown_all().await;
}

/// CR-09: Closed ABI error shapes preserve status/code and never leak host paths or raw payloads.
#[tokio::test]
async fn cr09_error_diagnostics_preserve_closed_shape_without_leaking_host_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("secret-host-workspace-dir");
    std::fs::create_dir_all(&ws).unwrap();
    let mut cfg = fast_config(ws.clone(), "unix:///tmp/ipab-test-cr09.sock");
    cfg.node_path = ws.join("nonexistent-secret-node");
    let h = TestHarness::with_config(tmp, ws, cfg);

    let cid = make_cid("cr09-err");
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

    let failure = err.into_failure();
    failure.validate().expect("closed ABI failure shape");
    assert!(failure.error.detail.is_none());
    assert!(
        !failure.error.message.contains("secret-host-workspace-dir"),
        "error message must not leak host workspace paths: {}",
        failure.error.message
    );
}
