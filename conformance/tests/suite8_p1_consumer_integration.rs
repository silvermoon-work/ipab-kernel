//! P1 Real Consumer Integration Black-Box Regression Suite (Class A Invariants).
//!
//! Cross-platform native IPC conformance tests (Windows Named Pipe + Unix Domain Socket)
//! implementing the Class A kernel/client invariants approved in
//! `docs/test-plans/p1-consumer-integration.md`:
//! - `P1-TRU-01`..`05`: `trust.changed` exact-once mutation semantics, silence on noop/failure,
//!   closed 3-field payload without sensitive fields, simulated L1 Host immediate `trust.evaluate`
//!   recheck with grace-free `session.kill` for both `running` and `stopping` sessions, blocking
//!   new `session.start`, and zero false kills on unaffected/still-trusted sessions.
//! - `P1-REC-02`..`04`: SSE disconnect/reconnect with valid cursor replay + unconditional
//!   snapshot & full `trust.evaluate` reconciliation, `409 events.invalidCursor` recovery via
//!   `kernel.inspect` + `session.list` + minimum-watermark subscription rebuild, and cross-boot
//!   restart recovery with persistent trust state.
//! - `P1-XR-01`..`03`: Unique `IPAB_KERNEL_ENDPOINT` injection & multi-workbench isolation,
//!   `.bundle.yaml` 5-field manifest normalization & invalid-manifest rejection, and ABI §5.2
//!   malformed upstream child NDJSON frame failing in-flight requests and reaping the process tree.
//! - `P1-WAT-01`..`02`: Non-coalescing/non-starvation of `trust.changed` and `session.stateChanged`
//!   under concurrent `content.headChanged` bursts.
//!
//! Class B invariants requiring `ipab` main-repo Step 4 Host/Gateway integration are explicitly
//! NOT forged here.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{
    compute_barrier, derive_endpoint_path, find_node_binary, is_pid_alive, post_control, post_raw,
    upload_and_commit_node_bundle, workspace_root, DaemonProcess, SpawnOptions, SseClient,
    SseEvent, TestTrustFixture, WorkspaceTempDir,
};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, KernelInfo, Target,
};
use ipab_protocol::{
    from_slice_strict, to_string_canonical, Authority, Bytes, Change, Cid, Condition, Cursor,
    Empty, ErrorCode, Evidence, Id, Inspection, Node, Path as IpabPath, Payload, Receipt,
    SessionIdRequest, SessionListResponse, SessionRequestParams, SessionStartRequest, Signed,
    Snapshot, State, TrustApplyRequest, TrustApplyResponse, TrustChangedEvent,
    TrustEvaluateRequest, TrustInstallRequest, TrustListRequest, UInt, Verdict, U64,
};

fn make_payload(json: &serde_json::Value) -> Payload {
    Payload {
        data: Bytes::new(serde_json::to_vec(json).expect("encode json payload")),
    }
}

fn parse_sse_cursor(ev: &SseEvent) -> Cursor {
    let raw = ev
        .id
        .as_deref()
        .unwrap_or_else(|| panic!("SSE event {} is missing required `id` field", ev.event));
    Cursor::parse(raw)
        .unwrap_or_else(|e| panic!("SSE event {} has invalid cursor `{raw}`: {e:?}", ev.event))
}

fn tamper_jws_signature(jws: &Signed) -> Signed {
    let parts: Vec<&str> = jws.as_str().split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWS must have 3 segments");
    let mut sig_chars: Vec<char> = parts[2].chars().collect();
    sig_chars[0] = if sig_chars[0] == 'A' { 'B' } else { 'A' };
    let tampered_sig: String = sig_chars.into_iter().collect();
    Signed::parse(&format!("{}.{}.{}", parts[0], parts[1], tampered_sig))
        .expect("tampered JWS remains syntactically valid")
}

/// Simulated SSE consumer state machine used solely to verify the **kernel's cursor-preservation
/// and replay contract** when a consumer rejects malformed or truncated frames and reconnects at
/// its last valid cursor.
///
/// NOTE (honest test boundary): This does NOT substitute for real `@ipab/kernel-client` SSE parser
/// acceptance, which is independently covered under `packages/kernel-client/test/`.
struct SimulatedTrustSseResumeConsumer {
    pending: String,
    last_cursor: Option<Cursor>,
    accepted_revisions: Vec<u64>,
}

impl SimulatedTrustSseResumeConsumer {
    fn new() -> Self {
        Self {
            pending: String::new(),
            last_cursor: None,
            accepted_revisions: Vec::new(),
        }
    }

    fn feed_bytes(&mut self, chunk: &[u8]) -> Result<usize, String> {
        let text =
            std::str::from_utf8(chunk).map_err(|e| format!("invalid UTF-8 in SSE chunk: {e}"))?;
        self.pending.push_str(&text.replace("\r\n", "\n"));

        let mut accepted = 0usize;
        while let Some(pos) = self.pending.find("\n\n") {
            let raw_frame = self.pending[..pos].to_string();
            self.pending.drain(..pos + 2);

            let mut id: Option<&str> = None;
            let mut event: Option<&str> = None;
            let mut data: Option<&str> = None;
            for line in raw_frame.lines() {
                if let Some(v) = line.strip_prefix("id: ") {
                    id = Some(v);
                } else if let Some(v) = line.strip_prefix("event: ") {
                    event = Some(v);
                } else if let Some(v) = line.strip_prefix("data: ") {
                    data = Some(v);
                }
            }
            let raw_id = id.ok_or_else(|| "missing SSE id".to_string())?;
            let ev_name = event.ok_or_else(|| "missing SSE event".to_string())?;
            let raw_data = data.ok_or_else(|| "missing SSE data".to_string())?;
            let cursor = Cursor::parse(raw_id)
                .map_err(|e| format!("invalid SSE cursor `{raw_id}`: {e:?}"))?;

            if ev_name == "trust.changed" {
                let parsed: TrustChangedEvent = from_slice_strict(raw_data.as_bytes())
                    .map_err(|e| format!("invalid trust.changed payload: {e:?}"))?;
                self.accepted_revisions.push(parsed.revision.get());
                self.last_cursor = Some(cursor);
                accepted += 1;
            } else {
                self.last_cursor = Some(cursor);
                accepted += 1;
            }
        }
        Ok(accepted)
    }
}

/// Panic-safe RAII cleanup guard for OS processes spawned by tests (never substitutes for kernel
/// reaping assertions).
/// - On Windows: holds real OS process handles (`OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE)`)
///   and supports `disarm(pid)` / `disarm_all()`, eliminating PID-reuse mis-kill risk.
/// - On Unix: intentionally a no-op (never sends `SIGKILL` by bare numeric PID); test child/grandchild
///   processes carry an explicit 30s self-destruct timer plus kernel process-group reaping.
struct ProcessCleanupGuard {
    #[cfg(windows)]
    entries: Vec<(u32, windows_sys::Win32::Foundation::HANDLE)>,
}

impl ProcessCleanupGuard {
    fn new() -> Self {
        Self {
            #[cfg(windows)]
            entries: Vec::new(),
        }
    }

    fn track(&mut self, #[allow(unused_variables)] pid: u32) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{
                OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            };
            #[allow(unsafe_code)]
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
            if !handle.is_null() {
                self.entries.push((pid, handle));
            }
        }
    }

    fn disarm(&mut self, #[allow(unused_variables)] pid: u32) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            self.entries.retain(|&(entry_pid, handle)| {
                if entry_pid == pid {
                    #[allow(unsafe_code)]
                    unsafe {
                        CloseHandle(handle);
                    }
                    false
                } else {
                    true
                }
            });
        }
    }

    #[allow(dead_code)]
    fn disarm_all(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            for (_, handle) in self.entries.drain(..) {
                #[allow(unsafe_code)]
                unsafe {
                    CloseHandle(handle);
                }
            }
        }
    }
}

impl Drop for ProcessCleanupGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
            use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
            for (_, handle) in self.entries.drain(..) {
                #[allow(unsafe_code)]
                unsafe {
                    if WaitForSingleObject(handle, 0) == WAIT_TIMEOUT {
                        let _ = TerminateProcess(handle, 1);
                        let _ = WaitForSingleObject(handle, 2000);
                    }
                    CloseHandle(handle);
                }
            }
        }
    }
}

async fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    !is_pid_alive(pid)
}

async fn wait_for_session_exited(sock: &Path, session_id: &Id, timeout: Duration) -> Snapshot {
    let deadline = Instant::now() + timeout;
    loop {
        let snap: Snapshot = post_control(
            sock,
            "/v2/session/inspect",
            &SessionIdRequest {
                session_id: session_id.clone(),
            },
        )
        .await;
        if matches!(snap.process.state, State::Exited { .. }) {
            return snap;
        }
        assert!(
            Instant::now() < deadline,
            "session {} did not reach Exited within {:?} (state={:?})",
            session_id,
            timeout,
            snap.process.state
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn send_session_request(sock: &Path, session_id: &Id, body: &serde_json::Value) -> Payload {
    post_control(
        sock,
        "/v2/session/request",
        &SessionRequestParams {
            session_id: session_id.clone(),
            payload: make_payload(body),
            timeout_milliseconds: UInt::new(5000),
        },
    )
    .await
}

async fn commit_file(sock: &Path, path: &str, bytes: &[u8]) -> ContentCommitResponse {
    let rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", bytes)
        .await
        .json();
    post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse(path).unwrap(),
                cid: rec.cid,
                expect: Condition::Any,
            }],
        },
    )
    .await
}

async fn approve_app_global(
    sock: &Path,
    fixture: &TestTrustFixture,
    epoch: u64,
    app_cid: &Cid,
    device_id: &Id,
    counter: u64,
) {
    let v: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: device_id.clone(),
        },
    )
    .await;
    let approve = fixture.sign_approve(
        &fixture.hot_a,
        epoch,
        app_cid,
        None,
        counter,
        &v.barrier.to_base64url(),
    );
    let resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: approve },
    )
    .await;
    assert!(resp.changed, "fresh approval must mutate trust state");
}

/// P1-TRU-01, P1-TRU-02, P1-TRU-03 (Class A):
/// - Every actual trust mutation emits exactly one `trust.changed` with revision+1, epoch, generation.
/// - Higher-counter approval whose barrier is stale (trusted remains false) still mutates and emits once.
/// - Closed payload contains ONLY `epoch`, `generation`, `revision` canonical decimal strings,
///   with zero sensitive or extra fields.
/// - Idempotent replays, stale lower counters, invalid signatures, epoch conflicts emit ZERO events;
///   concurrent identical fresh writes emit exactly ONE event.
#[tokio::test]
async fn p1_tru_01_02_03_trust_changed_semantics_silence_and_closed_payload() {
    let tmp = WorkspaceTempDir::new("s8-p1-tru-01-03");
    let fixture = TestTrustFixture::generate(101);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb")).with_trust_root(&root_jwk))
            .await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let boot = info.cursor.boot().to_string();
    let dev_a = info.device_id.clone();
    let dev_b = Id::parse("22222222-2222-4222-8222-222222222222").unwrap();

    let app_rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"app")
        .await
        .json();
    let app_cid = app_rec.cid;

    let mut sse = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let init_cp = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(init_cp.event, "events.checkpoint");
    let init_cursor = parse_sse_cursor(&init_cp);
    assert_eq!(init_cursor.boot(), boot.as_str());
    assert_eq!(init_cursor.sequence().get(), 0);

    let assert_closed_trust_frame =
        |ev: &SseEvent, expected_seq: u64, rev: u64, epoch: u64, generation: u64| {
            let cur = parse_sse_cursor(ev);
            assert_eq!(cur.boot(), boot.as_str());
            assert_eq!(
                cur.sequence().get(),
                expected_seq,
                "business event sequence must be strictly contiguous"
            );
            let data = ev.data.as_str();
            let raw: serde_json::Value = serde_json::from_str(data).expect("valid JSON");
            let obj = raw.as_object().expect("JSON object");
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                vec!["epoch", "generation", "revision"],
                "trust.changed payload must be strictly closed to 3 fields"
            );
            for forbidden in [
                "signature",
                "members",
                "deviceId",
                "appCid",
                "action",
                "barrier",
                "counter",
                "trusted",
                "roster",
                "decision",
            ] {
                assert!(
                    !obj.contains_key(forbidden),
                    "trust.changed must not leak sensitive field {forbidden}"
                );
            }
            assert_eq!(obj["revision"].as_str(), Some(rev.to_string().as_str()));
            assert_eq!(obj["epoch"].as_str(), Some(epoch.to_string().as_str()));
            assert_eq!(
                obj["generation"].as_str(),
                Some(generation.to_string().as_str())
            );
            let parsed: TrustChangedEvent = from_slice_strict(data.as_bytes()).unwrap();
            assert_eq!(
                parsed,
                TrustChangedEvent {
                    revision: U64::new(rev),
                    epoch: U64::new(epoch),
                    generation: U64::new(generation),
                }
            );
        };

    // 1. Concurrent identical fresh install -> exactly 1 event (seq=1, rev=1, epoch=1, gen=1).
    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let install_r1 = TrustInstallRequest { roster: r1 };
    let (a1, a2): (Authority, Authority) = tokio::join!(
        post_control(sock, "/v2/trust/install", &install_r1),
        post_control(sock, "/v2/trust/install", &install_r1),
    );
    assert_eq!(a1, a2);
    let ev1 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev1.event, "trust.changed");
    assert_closed_trust_frame(&ev1, 1, 1, 1, 1);

    // 2. Roster expansion -> seq=2, rev=2, epoch=1, gen=2.
    let r2 = fixture.sign_roster(
        2,
        1,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_b, &fixture.hot_b.jwk)],
    );
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r2.clone() },
    )
    .await;
    let ev2 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev2.event, "trust.changed");
    assert_closed_trust_frame(&ev2, 2, 2, 1, 2);

    // 3. Epoch-reset contraction (epoch must exceed current generation=2) -> seq=3, rev=3, epoch=3, gen=4.
    let r3 = fixture.sign_roster(4, 3, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r3.clone() },
    )
    .await;
    let ev3 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev3.event, "trust.changed");
    assert_closed_trust_frame(&ev3, 3, 3, 3, 4);

    // 4. Concurrent identical fresh approval -> exactly 1 event (seq=4, rev=4).
    let empty_barrier = compute_barrier(&[], &[]);
    let appr10 = fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 10, &empty_barrier);
    let req_appr10 = TrustApplyRequest { decision: appr10 };
    let (res1, res2): (TrustApplyResponse, TrustApplyResponse) = tokio::join!(
        post_control(sock, "/v2/trust/apply", &req_appr10),
        post_control(sock, "/v2/trust/apply", &req_appr10),
    );
    assert_ne!(
        res1.changed, res2.changed,
        "concurrent identical fresh apply must mutate exactly once"
    );
    let ev4 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev4.event, "trust.changed");
    assert_closed_trust_frame(&ev4, 4, 4, 3, 4);

    // 5. Fresh revocation -> seq=5, rev=5.
    let rev1 = fixture.sign_revoke(&fixture.hot_a, 3, &app_cid, None, 1);
    let rev_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: rev1 },
    )
    .await;
    assert!(rev_resp.changed);
    let ev5 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev5.event, "trust.changed");
    assert_closed_trust_frame(&ev5, 5, 5, 3, 4);

    // 6. Higher-counter approval with stale barrier: trusted remains false, but mutation still emits seq=6, rev=6.
    let appr11 = fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 11, &empty_barrier);
    let appr11_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: appr11.clone(),
        },
    )
    .await;
    assert!(appr11_resp.changed);
    let v_still_untrusted: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_a.clone(),
        },
    )
    .await;
    assert!(!v_still_untrusted.trusted);
    let ev6 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(ev6.event, "trust.changed");
    assert_closed_trust_frame(&ev6, 6, 6, 3, 4);

    // 7. Silence checks (P1-TRU-02): idempotent install, idempotent apply, lower counter,
    //    rollback conflict, TAMPERED signature bits, and NON-MEMBER issuer -> ZERO trust.changed events.
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r3 },
    )
    .await;
    let dup_apply: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: appr11 },
    )
    .await;
    assert!(!dup_apply.changed);

    let lower_counter = fixture.sign_approve(&fixture.hot_a, 3, &app_cid, None, 5, &empty_barrier);
    let lower_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: lower_counter,
        },
    )
    .await;
    assert!(!lower_resp.changed);

    let rollback = post_raw(
        sock,
        "/v2/trust/install",
        "application/json",
        to_string_canonical(&TrustInstallRequest { roster: r2 })
            .unwrap()
            .as_bytes(),
    )
    .await;
    assert_eq!(rollback.status, 409);

    // Case A: Real tampered signature bytes on an active member (hot_a) decision -> 403 trust.invalidSignature.
    let valid_fresh = fixture.sign_revoke(&fixture.hot_a, 3, &app_cid, None, 20);
    let tampered_sig = tamper_jws_signature(&valid_fresh);
    let tampered_resp = post_raw(
        sock,
        "/v2/trust/apply",
        "application/json",
        to_string_canonical(&TrustApplyRequest {
            decision: tampered_sig,
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert_eq!(tampered_resp.status, 403);
    assert_eq!(
        tampered_resp.failure().error.code,
        ErrorCode::TrustInvalidSignature
    );

    // Case B: Non-member issuer (hot_b contracted out in epoch 3) -> 403 trust.invalidSignature.
    let non_member_issuer = fixture.sign_revoke(&fixture.hot_b, 3, &app_cid, None, 99);
    let non_member_resp = post_raw(
        sock,
        "/v2/trust/apply",
        "application/json",
        to_string_canonical(&TrustApplyRequest {
            decision: non_member_issuer,
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert_eq!(non_member_resp.status, 403);
    assert_eq!(
        non_member_resp.failure().error.code,
        ErrorCode::TrustInvalidSignature
    );

    // Fence: commit a content file; the VERY NEXT SSE event must be content.headChanged at seq=7,
    // followed by an events.checkpoint covering the fence cursor.
    let fence_commit = commit_file(sock, "/tru-fence.txt", b"fence").await;
    assert_eq!(
        fence_commit.cursor.sequence().get(),
        7,
        "business sequence must advance contiguously from 6 to 7 with zero stray trust events"
    );
    let fence_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(
        fence_ev.event, "content.headChanged",
        "noop/failed trust calls must emit zero trust.changed frames before the fence"
    );
    assert_eq!(parse_sse_cursor(&fence_ev), fence_commit.cursor);

    let checkpoint_ev = sse.next_event(Duration::from_secs(20)).await.unwrap();
    assert_eq!(checkpoint_ev.event, "events.checkpoint");
    assert_eq!(parse_sse_cursor(&checkpoint_ev), fence_commit.cursor);

    // Revision at quiescent point remains strictly 6.
    let evidence: Evidence = post_control(
        sock,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid,
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence.revision.get(), 6);

    // P1-TRU-03 simulated consumer cursor-preservation & kernel replay contract:
    // Verifies that when a consumer rejects malformed or truncated SSE frames without advancing
    // its cursor, reconnecting to the kernel at that preserved cursor cleanly replays subsequent
    // events. (Real `@ipab/kernel-client` SSE frame rejection is independently verified in
    // `packages/kernel-client/test/`.)
    let ev6_cursor = parse_sse_cursor(&ev6);
    let mut consumer = SimulatedTrustSseResumeConsumer::new();
    let valid_wire = format!(
        "id: {}\nevent: {}\ndata: {}\n\n",
        ev6_cursor, ev6.event, ev6.data
    );
    assert_eq!(consumer.feed_bytes(valid_wire.as_bytes()).unwrap(), 1);
    assert_eq!(consumer.last_cursor.as_ref(), Some(&ev6_cursor));
    assert_eq!(consumer.accepted_revisions, vec![6]);

    let malformed_frames: [(&str, &str); 5] = [
        (
            "sensitive-extra-field",
            r#"{"revision":"7","epoch":"3","generation":"4","appCid":"bafy..."}"#,
        ),
        (
            "leading-zero-u64",
            r#"{"revision":"07","epoch":"3","generation":"4"}"#,
        ),
        (
            "negative-u64",
            r#"{"revision":"-1","epoch":"3","generation":"4"}"#,
        ),
        (
            "numeric-non-string-u64",
            r#"{"revision":7,"epoch":"3","generation":"4"}"#,
        ),
        ("missing-generation", r#"{"revision":"7","epoch":"3"}"#),
    ];
    for (idx, (label, raw_json)) in malformed_frames.iter().enumerate() {
        let bogus_seq = 100 + idx as u64;
        let bad_wire =
            format!("id: {boot}:{bogus_seq}\nevent: trust.changed\ndata: {raw_json}\n\n");
        let res = consumer.feed_bytes(bad_wire.as_bytes());
        assert!(
            res.is_err(),
            "real SSE consumer must reject malformed trust.changed frame `{label}`"
        );
        assert_eq!(
            consumer.last_cursor.as_ref(),
            Some(&ev6_cursor),
            "malformed frame `{label}` must not advance consumer.last_cursor"
        );
    }

    // Truncated / incomplete frame at EOF (missing terminating `\n\n`): must NOT advance last_cursor.
    let truncated_wire =
        format!("id: {boot}:200\nevent: trust.changed\ndata: {{\"revision\":\"7\"");
    assert_eq!(consumer.feed_bytes(truncated_wire.as_bytes()).unwrap(), 0);
    assert_eq!(
        consumer.last_cursor.as_ref(),
        Some(&ev6_cursor),
        "truncated frame without \\n\\n must not advance consumer.last_cursor"
    );
    assert_eq!(consumer.accepted_revisions, vec![6]);

    // Reconnect using consumer's preserved last_cursor and confirm replay resumes at fence_commit (seq=7).
    let resume_id = consumer
        .last_cursor
        .as_ref()
        .expect("preserved cursor")
        .to_string();
    let mut resumed_sse = SseClient::connect(sock, "topics=*&sessions=*&roots=*", Some(&resume_id))
        .await
        .expect("SSE reconnect with preserved cursor 200");
    let resumed_ev = resumed_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("replayed event after preserved cursor");
    assert_eq!(resumed_ev.event, "content.headChanged");
    assert_eq!(parse_sse_cursor(&resumed_ev), fence_commit.cursor);
}

/// P1-TRU-04 & P1-TRU-05 (Kernel + Simulated L1 Host Consumer Black-Box Contract):
/// - Pure roster expansion emits `trust.changed`; Host re-evaluates all managed sessions and
///   kills ZERO still-trusted sessions (`P1-TRU-05`).
/// - Revoking App A emits `trust.changed`; Host immediately calls `trust.evaluate` for every
///   non-terminal managed session (`running` AND `stopping`), issues grace-free `session.kill`
///   on both App A sessions (escalating `stopping` without waiting for the 5s grace window),
///   verifies OS process exit via `is_pid_alive`, blocks new `session.start` with `403 trust.untrusted`,
///   and leaves unaffected App B running and responsive (`P1-TRU-04`).
#[tokio::test]
async fn p1_tru_04_05_consumer_recheck_kill_running_and_stopping_block_start_and_no_false_kill() {
    let tmp = WorkspaceTempDir::new("s8-p1-tru-04-05");
    let fixture = TestTrustFixture::generate(102);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let dev_a = info.device_id.clone();
    let dev_b = Id::parse("33333333-3333-4333-8333-333333333333").unwrap();

    // App A: answers `pid` requests, and when launched with `--ignore-stop` ignores `stop` frames
    // so it remains in `State::Stopping` during the 5s graceful stop window.
    let app_a_script = r#"
import readline from "node:readline";
const ignoreStop = process.argv.includes("--ignore-stop");
if (ignoreStop) {
  setInterval(() => {}, 1000);
}
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const reply = Buffer.from(JSON.stringify({ pid: process.pid, app: "A" })).toString("base64url");
    process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: { data: reply } }) + "\n");
  } else if (msg.kind === "stop" && !ignoreStop) {
    process.exit(0);
  }
});
"#;
    let app_b_script = r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const reply = Buffer.from(JSON.stringify({ pid: process.pid, app: "B" })).toString("base64url");
    process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: { data: reply } }) + "\n");
  } else if (msg.kind === "stop") {
    process.exit(0);
  }
});
"#;

    let app_a_cid = upload_and_commit_node_bundle(sock, "/apps/app-a", app_a_script).await;
    let app_b_cid = upload_and_commit_node_bundle(sock, "/apps/app-b", app_b_script).await;

    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;
    approve_app_global(sock, &fixture, 1, &app_a_cid, &dev_a, 1).await;
    approve_app_global(sock, &fixture, 1, &app_b_cid, &dev_a, 1).await;

    let sess_running: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_a_cid.clone(),
            argv: vec![],
        },
    )
    .await;
    let sess_stopping: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_a_cid.clone(),
            argv: vec!["--ignore-stop".to_string()],
        },
    )
    .await;
    let sess_unaffected: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_b_cid.clone(),
            argv: vec![],
        },
    )
    .await;

    let get_pid = |payload: Payload| -> u32 {
        let v: serde_json::Value = serde_json::from_slice(payload.data.as_slice()).unwrap();
        v["pid"].as_u64().unwrap() as u32
    };
    let pid_running = get_pid(
        send_session_request(
            sock,
            &sess_running.process.session_id,
            &serde_json::json!({"op":"pid"}),
        )
        .await,
    );
    let pid_stopping = get_pid(
        send_session_request(
            sock,
            &sess_stopping.process.session_id,
            &serde_json::json!({"op":"pid"}),
        )
        .await,
    );
    let pid_unaffected = get_pid(
        send_session_request(
            sock,
            &sess_unaffected.process.session_id,
            &serde_json::json!({"op":"pid"}),
        )
        .await,
    );
    assert!(is_pid_alive(pid_running));
    assert!(is_pid_alive(pid_stopping));
    assert!(is_pid_alive(pid_unaffected));

    let mut sse = SseClient::connect(sock, "topics=trust.changed&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let _ = sse.next_event(Duration::from_secs(3)).await.unwrap();

    // P1-TRU-05: Pure roster expansion emits trust.changed; recheck must NOT kill any still-trusted session.
    let r2 = fixture.sign_roster(
        2,
        1,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_b, &fixture.hot_b.jwk)],
    );
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r2 },
    )
    .await;
    let expand_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(expand_ev.event, "trust.changed");

    let list_after_expand: SessionListResponse =
        post_control(sock, "/v2/session/list", &Empty {}).await;
    for proc in &list_after_expand.processes {
        if !matches!(proc.state, State::Exited { .. }) {
            let verdict: Verdict = post_control(
                sock,
                "/v2/trust/evaluate",
                &TrustEvaluateRequest {
                    app_cid: proc.app_cid.clone(),
                    device_id: dev_a.clone(),
                },
            )
            .await;
            assert!(
                verdict.trusted,
                "pure expansion must not invalidate trusted app {}",
                proc.app_cid
            );
        }
    }
    assert!(is_pid_alive(pid_running));
    assert!(is_pid_alive(pid_stopping));
    assert!(is_pid_alive(pid_unaffected));

    // Record monotonic stop_t0 BEFORE sending session.stop so the original 5s graceful stop
    // deadline is measured accurately from stop initiation (Issue 1).
    let stop_t0 = Instant::now();
    let stopping_snap: Snapshot = post_control(
        sock,
        "/v2/session/stop",
        &SessionIdRequest {
            session_id: sess_stopping.process.session_id.clone(),
        },
    )
    .await;
    assert_eq!(stopping_snap.process.state, State::Stopping);
    assert!(
        is_pid_alive(pid_stopping),
        "stopping session OS process must still be alive before escalated kill"
    );

    // P1-TRU-04: Revoke App A -> receive trust.changed -> immediately evaluate & kill untrusted sessions.
    let revoke_t0 = Instant::now();
    let rev_a = fixture.sign_revoke(&fixture.hot_a, 1, &app_a_cid, None, 1);
    let rev_resp: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: rev_a },
    )
    .await;
    assert!(rev_resp.changed);

    let rev_ev = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(rev_ev.event, "trust.changed");

    // Simulated L1 Host consumer recheck loop across ALL non-terminal sessions (Running + Stopping).
    let active_list: SessionListResponse = post_control(sock, "/v2/session/list", &Empty {}).await;
    let mut killed_ids = Vec::new();
    for proc in &active_list.processes {
        if matches!(proc.state, State::Running | State::Stopping) {
            if proc.session_id == sess_stopping.process.session_id {
                assert_eq!(
                    proc.state,
                    State::Stopping,
                    "target session must still be in State::Stopping immediately prior to escalated kill"
                );
                assert!(
                    is_pid_alive(pid_stopping),
                    "target stopping OS PID must still be alive immediately prior to escalated kill"
                );
            }
            let verdict: Verdict = post_control(
                sock,
                "/v2/trust/evaluate",
                &TrustEvaluateRequest {
                    app_cid: proc.app_cid.clone(),
                    device_id: dev_a.clone(),
                },
            )
            .await;
            if !verdict.trusted {
                let _: Snapshot = post_control(
                    sock,
                    "/v2/session/kill",
                    &SessionIdRequest {
                        session_id: proc.session_id.clone(),
                    },
                )
                .await;
                killed_ids.push(proc.session_id.clone());
            }
        }
    }
    assert!(killed_ids.contains(&sess_running.process.session_id));
    assert!(killed_ids.contains(&sess_stopping.process.session_id));
    assert!(!killed_ids.contains(&sess_unaffected.process.session_id));

    // Confirm both App A sessions reach Exited and OS processes terminate strictly BEFORE the
    // original 5s graceful stop deadline measured from stop_t0.
    let _ = wait_for_session_exited(
        sock,
        &sess_running.process.session_id,
        Duration::from_secs(3),
    )
    .await;
    let _ = wait_for_session_exited(
        sock,
        &sess_stopping.process.session_id,
        Duration::from_secs(3),
    )
    .await;
    assert!(
        wait_for_pid_exit(pid_running, Duration::from_secs(3)).await,
        "running App A OS process must exit after grace-free kill"
    );
    assert!(
        wait_for_pid_exit(pid_stopping, Duration::from_secs(3)).await,
        "stopping App A OS process must exit immediately after escalated kill"
    );
    assert!(
        stop_t0.elapsed() < Duration::from_secs(4),
        "escalated kill of stopping session must finish strictly before original 5s stop grace from stop_t0 (elapsed_from_stop={:?}, elapsed_from_revoke={:?})",
        stop_t0.elapsed(),
        revoke_t0.elapsed()
    );
    assert!(
        revoke_t0.elapsed() < Duration::from_secs(3),
        "escalated kill must complete promptly after revoke_t0 (elapsed={:?})",
        revoke_t0.elapsed()
    );

    // Subsequent session.start for revoked App A must be rejected with 403 trust.untrusted.
    let start_revoked = post_raw(
        sock,
        "/v2/session/start",
        "application/json",
        to_string_canonical(&SessionStartRequest {
            app_cid: app_a_cid,
            argv: vec![],
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert_eq!(start_revoked.status, 403);
    assert_eq!(
        start_revoked.failure().error.code,
        ErrorCode::TrustUntrusted
    );

    // Unaffected App B remains Running, alive, and responsive.
    let unaffected_snap: Snapshot = post_control(
        sock,
        "/v2/session/inspect",
        &SessionIdRequest {
            session_id: sess_unaffected.process.session_id.clone(),
        },
    )
    .await;
    assert_eq!(unaffected_snap.process.state, State::Running);
    assert!(is_pid_alive(pid_unaffected));
    let ping_b = send_session_request(
        sock,
        &sess_unaffected.process.session_id,
        &serde_json::json!({"op":"pid"}),
    )
    .await;
    assert_eq!(get_pid(ping_b), pid_unaffected);

    // Clean up App B.
    let _: Snapshot = post_control(
        sock,
        "/v2/session/kill",
        &SessionIdRequest {
            session_id: sess_unaffected.process.session_id,
        },
    )
    .await;
    assert!(wait_for_pid_exit(pid_unaffected, Duration::from_secs(3)).await);
}

/// P1-REC-02, P1-REC-03, P1-REC-04 (Class A):
/// - Disconnect + valid cursor replay delivers strictly newer events, and consumer performs
///   unconditional snapshot + full `trust.evaluate` reconciliation even without 409.
/// - Ahead cursor returns `409 events.invalidCursor` before SSE; consumer rebuilds via
///   `kernel.inspect` + `session.list` + min watermark subscription and converges on live events.
/// - Daemon restart (new boot) rejects old boot cursor with `409 events.invalidCursor`, preserves
///   persistent trust state/revocation, resets session list to empty, and ensures old child exited.
#[tokio::test]
async fn p1_rec_02_03_04_reconnect_replay_reconcile_409_invalid_cursor_and_reboot_recovery() {
    let tmp = WorkspaceTempDir::new("s8-p1-rec-02-04");
    let state_dir = tmp.path().join("wb");
    let fixture = TestTrustFixture::generate(103);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(&state_dir)
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path().to_path_buf();

    let info0: KernelInfo = post_control(&sock, "/v2/kernel/inspect", &Empty {}).await;
    let boot1 = info0.cursor.boot().to_string();
    let dev_a = info0.device_id.clone();

    let script = r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const reply = Buffer.from(JSON.stringify({ pid: process.pid })).toString("base64url");
    process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: { data: reply } }) + "\n");
  }
});
"#;
    let app_cid = upload_and_commit_node_bundle(&sock, "/apps/rec", script).await;
    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        &sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;
    approve_app_global(&sock, &fixture, 1, &app_cid, &dev_a, 1).await;

    let started: Snapshot = post_control(
        &sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_cid.clone(),
            argv: vec![],
        },
    )
    .await;
    let pid_reply = send_session_request(
        &sock,
        &started.process.session_id,
        &serde_json::json!({"op":"pid"}),
    )
    .await;
    let old_child_pid = serde_json::from_slice::<serde_json::Value>(pid_reply.data.as_slice())
        .unwrap()["pid"]
        .as_u64()
        .unwrap() as u32;
    assert!(is_pid_alive(old_child_pid));

    // Subscribe SSE, capture last_cursor, then disconnect.
    let mut sse = SseClient::connect(&sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let cp0 = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(cp0.event, "events.checkpoint");
    let last_cursor = parse_sse_cursor(&cp0);
    assert_eq!(last_cursor.boot(), boot1.as_str());
    drop(sse);

    // While disconnected, commit content AND revoke app_cid.
    let c_while_off = commit_file(&sock, "/offline-commit.txt", b"v1").await;
    let rev = fixture.sign_revoke(&fixture.hot_a, 1, &app_cid, None, 1);
    let rev_resp: TrustApplyResponse = post_control(
        &sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: rev },
    )
    .await;
    assert!(rev_resp.changed);

    // Branch A: Reconnect with valid Last-Event-ID -> replays strictly newer same-boot events without 409.
    let mut reconnected = SseClient::connect(
        &sock,
        "topics=*&sessions=*&roots=*",
        Some(&last_cursor.to_string()),
    )
    .await
    .expect("valid cursor replay 200");
    let ev_a = reconnected
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    let cur_a = parse_sse_cursor(&ev_a);
    assert_eq!(ev_a.event, "content.headChanged");
    assert_eq!(cur_a, c_while_off.cursor);
    assert_eq!(cur_a.boot(), boot1.as_str());
    assert!(cur_a.sequence().get() > last_cursor.sequence().get());

    let ev_b = reconnected
        .next_event(Duration::from_secs(3))
        .await
        .unwrap();
    let cur_b = parse_sse_cursor(&ev_b);
    assert_eq!(ev_b.event, "trust.changed");
    assert_eq!(cur_b.boot(), boot1.as_str());
    assert!(cur_b.sequence().get() > cur_a.sequence().get());

    // Unconditional snapshot + full trust.evaluate reconciliation on reconnect (even without 409).
    let snap_k: ipab_protocol::v2::RootSnapshot = post_control(
        &sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let snap_s: SessionListResponse = post_control(&sock, "/v2/session/list", &Empty {}).await;
    assert_eq!(snap_k.head_cid, c_while_off.head_cid);
    assert_eq!(snap_s.processes.len(), 1);
    let verdict: Verdict = post_control(
        &sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: snap_s.processes[0].app_cid.clone(),
            device_id: dev_a.clone(),
        },
    )
    .await;
    assert!(!verdict.trusted);
    drop(reconnected);

    // Branch B: Ahead cursor -> 409 events.invalidCursor before SSE, then rebuild from min watermark
    // with a REAL mutation occurring between kernel.inspect and session.list (distinct snapshot watermarks).
    let ahead_cursor = format!("{boot1}:999999");
    let err_ahead = SseClient::connect(&sock, "topics=*&sessions=*&roots=*", Some(&ahead_cursor))
        .await
        .err()
        .expect("ahead cursor must reject with 409");
    assert_eq!(err_ahead.status, 409);
    assert_eq!(
        err_ahead.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );

    // Step 1: Take kernel.inspect snapshot.
    let rebuild_k: KernelInfo = post_control(&sock, "/v2/kernel/inspect", &Empty {}).await;
    // Step 2: Mutate content BETWEEN the two snapshot reads so their watermarks diverge.
    let gap_commit = commit_file(&sock, "/gap-between-snapshots.txt", b"gap").await;
    // Step 3: Take session.list snapshot at a strictly higher same-boot sequence.
    let rebuild_s: SessionListResponse = post_control(&sock, "/v2/session/list", &Empty {}).await;
    assert_eq!(rebuild_k.cursor.boot(), boot1.as_str());
    assert_eq!(rebuild_s.cursor.boot(), boot1.as_str());
    assert!(
        rebuild_k.cursor.sequence().get() < rebuild_s.cursor.sequence().get(),
        "snapshot watermarks must diverge due to inter-snapshot mutation ({} vs {})",
        rebuild_k.cursor.sequence().get(),
        rebuild_s.cursor.sequence().get()
    );
    let min_watermark = if rebuild_k.cursor.sequence().get() <= rebuild_s.cursor.sequence().get() {
        rebuild_k.cursor.clone()
    } else {
        rebuild_s.cursor.clone()
    };
    assert_eq!(min_watermark, rebuild_k.cursor);

    // Re-evaluate trust for all active sessions discovered in recovery snapshot.
    assert_eq!(rebuild_s.processes.len(), 1);
    let post_409_verdict: Verdict = post_control(
        &sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: rebuild_s.processes[0].app_cid.clone(),
            device_id: dev_a.clone(),
        },
    )
    .await;
    assert!(!post_409_verdict.trusted);

    let mut rebuilt_sse = SseClient::connect(
        &sock,
        "topics=*&sessions=*&roots=*",
        Some(&min_watermark.to_string()),
    )
    .await
    .expect("rebuilt SSE 200");

    // Trigger a live commit AFTER subscribing from min_watermark; we must observe BOTH
    // the inter-snapshot gap event AND the subsequent live event in strict cursor order.
    let c_live = commit_file(&sock, "/rebuilt-live.txt", b"live").await;
    let mut saw_gap = false;
    let mut saw_live = false;
    let mut prev_seq = min_watermark.sequence().get();
    for _ in 0..10 {
        let ev = rebuilt_sse
            .next_event(Duration::from_secs(3))
            .await
            .unwrap();
        let cur = parse_sse_cursor(&ev);
        assert_eq!(cur.boot(), boot1.as_str());
        if ev.event == "events.checkpoint" {
            assert!(cur.sequence().get() >= prev_seq);
            continue;
        }
        assert!(
            cur.sequence().get() > prev_seq,
            "rebuilt stream business sequence must strictly increase"
        );
        prev_seq = cur.sequence().get();
        if ev.event == "content.headChanged" && cur == gap_commit.cursor {
            saw_gap = true;
        } else if ev.event == "content.headChanged" && cur == c_live.cursor {
            saw_live = true;
            break;
        }
    }
    assert!(
        saw_gap,
        "rebuilt subscription from min watermark must deliver inter-snapshot gap event"
    );
    assert!(
        saw_live,
        "rebuilt subscription from min watermark must converge onto subsequent live event"
    );
    let converged_k: ipab_protocol::v2::RootSnapshot = post_control(
        &sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(converged_k.head_cid, c_live.head_cid);
    assert_eq!(converged_k.cursor, c_live.cursor);
    drop(rebuilt_sse);

    // Capture exact persistent trust evidence (revision + decision records) BEFORE restart.
    let evidence_before_reboot: Evidence = post_control(
        &sock,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid: app_cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(evidence_before_reboot.revision.get(), 3);
    assert!(
        !evidence_before_reboot.records.is_empty(),
        "trust.list must contain persisted decision records before restart"
    );

    // Branch C (P1-REC-03): Daemon restart -> new boot rejects old boot cursor with 409,
    // persistent trust state & exact decision records survive, session list is empty, old child exited.
    let old_boot_cursor = c_live.cursor.to_string();
    let _ = daemon.graceful_shutdown().await;
    assert!(
        wait_for_pid_exit(old_child_pid, Duration::from_secs(5)).await,
        "old managed child process must exit when daemon shuts down"
    );

    let daemon2 = DaemonProcess::spawn(
        SpawnOptions::new(&state_dir)
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock2 = daemon2.socket_path();

    let info2: KernelInfo = post_control(sock2, "/v2/kernel/inspect", &Empty {}).await;
    assert_ne!(
        info2.cursor.boot(),
        boot1.as_str(),
        "restarted daemon must allocate a fresh boot UUID"
    );

    let err_old_boot =
        SseClient::connect(sock2, "topics=*&sessions=*&roots=*", Some(&old_boot_cursor))
            .await
            .err()
            .expect("old boot cursor must reject with 409");
    assert_eq!(err_old_boot.status, 409);
    assert_eq!(
        err_old_boot.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );

    // Persistent trust state, exact revision, and item-by-item decision records survive reboot.
    let verdict_after_reboot: Verdict = post_control(
        sock2,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: dev_a,
        },
    )
    .await;
    assert!(!verdict_after_reboot.trusted);
    let evidence_after_reboot: Evidence = post_control(
        sock2,
        "/v2/trust/list",
        &TrustListRequest {
            app_cid,
            device_id: None,
            after: None,
            limit: UInt::new(16),
        },
    )
    .await;
    assert_eq!(
        evidence_after_reboot.revision, evidence_before_reboot.revision,
        "exact trust revision must survive reboot"
    );
    assert_eq!(
        evidence_after_reboot.records, evidence_before_reboot.records,
        "persisted trust decision records must match item-for-item across reboot"
    );

    // New boot does not resurrect old session.
    let list2: SessionListResponse = post_control(sock2, "/v2/session/list", &Empty {}).await;
    assert!(list2.processes.is_empty());
}

/// P1-XR-01 (Class A):
/// - Unique `IPAB_KERNEL_ENDPOINT` injected into spawned child matches the selected workbench's
///   exact native IPC endpoint and never leaks or falls back to a second isolated workbench.
#[tokio::test]
async fn p1_xr_01_endpoint_isolation_and_unique_env_injection() {
    let tmp = WorkspaceTempDir::new("s8-p1-xr-01");
    let fix_a = TestTrustFixture::generate(104);
    let fix_b = TestTrustFixture::generate(105);
    let root_a = fix_a.write_root_jwk_file(&tmp.path().join("root-a-dir").tap_mkdir());
    let root_b = fix_b.write_root_jwk_file(&tmp.path().join("root-b-dir").tap_mkdir());

    let daemon_a = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb-a"))
            .with_trust_root(&root_a)
            .with_node_path(find_node_binary()),
    )
    .await;
    let daemon_b = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb-b"))
            .with_trust_root(&root_b)
            .with_node_path(find_node_binary()),
    )
    .await;

    let sock_a = daemon_a.socket_path();
    let sock_b = daemon_b.socket_path();
    assert_ne!(sock_a, sock_b);

    // The v2 callback uses only the injected endpoint. The old SDK is exercised separately
    // against this same live endpoint to demonstrate the intentional wire break.
    let client_dist = workspace_root()
        .join("packages")
        .join("kernel-client")
        .join("dist")
        .join("index.js");
    assert!(
        client_dist.is_file(),
        "real @ipab/kernel-client dist artifact must exist at {}",
        client_dist.display()
    );
    let client_dist_json = serde_json::to_string(&client_dist.to_string_lossy().to_string())
        .expect("serialize kernel-client dist path");

    let shared_consumer_fn = format!(
        r#"
import {{ pathToFileURL }} from "node:url";
import http from "node:http";

function post(endpoint, path, input, media = "application/json") {{
  const body = Buffer.isBuffer(input) ? input : Buffer.from(JSON.stringify(input));
  return new Promise((resolve, reject) => {{
    const req = http.request({{
      socketPath: endpoint, path, method: "POST",
      headers: {{ "Content-Type": media, "Content-Length": body.length }},
    }}, async (res) => {{
      try {{
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (res.statusCode !== 200) throw new Error(value.error.code);
        resolve(value);
      }} catch (err) {{ reject(err); }}
    }});
    req.on("error", reject);
    req.end(body);
  }});
}}

async function runV2Consumer(markerPath, verifyLegacy = false) {{
  const endpoint = process.env.IPAB_KERNEL_ENDPOINT ?? "";
  const ipabKeys = Object.keys(process.env).filter((k) => k.startsWith("IPAB_")).sort();
  let legacyCode;
  if (verifyLegacy) {{
    const {{ KernelClient }} = await import(pathToFileURL({client_dist_json}).href);
    try {{
      await new KernelClient({{ endpoint }}).kernel.inspect();
    }} catch (err) {{
      legacyCode = err.code;
    }}
  }}
  const inspected = await post(endpoint, "/v2/kernel/inspect", {{}});
  const receipt = await post(endpoint, "/v2/content/file", Buffer.from("callback-marker-a"), "application/octet-stream");
  const committed = await post(endpoint, "/v2/content/commit", {{
    rootId: "main", expectedHead: null,
    changes: [{{ kind: "bind", path: markerPath, cid: receipt.cid, expect: {{ kind: "any" }} }}],
  }});
  return {{
    endpoint,
    ipabKeys,
    callbackDeviceId: inspected.deviceId,
    callbackHeadCid: committed.headCid,
    legacyCode,
  }};
}}
"#
    );

    let env_script = format!(
        r#"
import readline from "node:readline";
{shared_consumer_fn}
const rl = readline.createInterface({{ input: process.stdin, crlfDelay: Infinity }});
rl.on("line", async (line) => {{
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {{
    const result = await runV2Consumer("/child-callback-marker.txt", true);
    const reply = Buffer.from(JSON.stringify(result)).toString("base64url");
    process.stdout.write(JSON.stringify({{ kind: "response", id: msg.id, payload: {{ data: reply }} }}) + "\n");
  }} else if (msg.kind === "stop") {{
    process.exit(0);
  }}
}});
"#
    );
    let app_cid = upload_and_commit_node_bundle(sock_a, "/apps/env-probe", &env_script).await;
    let info_a: KernelInfo = post_control(sock_a, "/v2/kernel/inspect", &Empty {}).await;
    let info_b_before: KernelInfo = post_control(sock_b, "/v2/kernel/inspect", &Empty {}).await;
    let info_b_before_root: ipab_protocol::v2::RootSnapshot = post_control(
        sock_b,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let r_a = fix_a.sign_roster(1, 1, &[(&info_a.device_id, &fix_a.hot_a.jwk)]);
    let _: Authority = post_control(
        sock_a,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r_a },
    )
    .await;
    approve_app_global(sock_a, &fix_a, 1, &app_cid, &info_a.device_id, 1).await;

    let started: Snapshot = post_control(
        sock_a,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;
    let resp = send_session_request(
        sock_a,
        &started.process.session_id,
        &serde_json::json!({"op":"env"}),
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_slice(resp.data.as_slice()).unwrap();
    let injected = parsed["endpoint"]
        .as_str()
        .expect("IPAB_KERNEL_ENDPOINT must be injected");
    assert_eq!(
        injected,
        sock_a.to_string_lossy(),
        "child IPAB_KERNEL_ENDPOINT must match selected workbench endpoint exactly"
    );
    assert_ne!(injected, sock_b.to_string_lossy());
    assert_eq!(
        parsed["ipabKeys"],
        serde_json::json!(["IPAB_KERNEL_ENDPOINT"]),
        "child must receive ONLY IPAB_KERNEL_ENDPOINT among IPAB_* env keys"
    );
    assert_eq!(
        parsed["callbackDeviceId"].as_str(),
        Some(info_a.device_id.as_str()),
        "v2 callback over IPAB_KERNEL_ENDPOINT must hit workbench A"
    );
    assert_ne!(
        parsed["callbackDeviceId"].as_str(),
        Some(info_b_before.device_id.as_str())
    );
    assert!(
        parsed["callbackHeadCid"].as_str().is_some(),
        "v2 commit over IPAB_KERNEL_ENDPOINT must succeed on workbench A"
    );
    assert_eq!(parsed["legacyCode"], "protocol.unknownRoute");

    // Verify marker committed by child is visible on workbench A and absent (404) on workbench B.
    let marker_a: Inspection = post_control(
        sock_a,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/child-callback-marker.txt").unwrap(),
            },
        },
    )
    .await;
    assert!(matches!(marker_a.node, Node::File { .. }));

    let marker_b = post_raw(
        sock_b,
        "/v2/content/inspect",
        "application/json",
        to_string_canonical(&ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/child-callback-marker.txt").unwrap(),
            },
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert_eq!(marker_b.status, 404);

    // Workbench B remains completely isolated: zero sessions, unchanged headCid.
    let list_b: SessionListResponse = post_control(sock_b, "/v2/session/list", &Empty {}).await;
    assert!(list_b.processes.is_empty());
    let info_b_after: ipab_protocol::v2::RootSnapshot = post_control(
        sock_b,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_b_after.head_cid, info_b_before_root.head_cid);

    // Explicit unavailable endpoint negative branch using the exact same v2 callback:
    // must fail explicitly without silently falling back to workbench A, workbench B, or default instance.
    let info_a_before_dead: ipab_protocol::v2::RootSnapshot = post_control(
        sock_a,
        "/v2/root/inspect",
        &serde_json::json!({"rootId": "main"}),
    )
    .await;
    let dead_state_dir = tmp.path().join("wb-unstarted").tap_mkdir();
    let dead_endpoint = derive_endpoint_path(&dead_state_dir);
    let dead_probe_script = format!(
        r#"
{shared_consumer_fn}
try {{
  await runV2Consumer("/dead-endpoint-marker.txt");
  process.exit(0);
}} catch (err) {{
  process.stderr.write(`ENDPOINT_ERROR:${{err.code || err.message}}\n`);
  process.exit(42);
}}
"#
    );
    let dead_output = std::process::Command::new(find_node_binary())
        .arg("--input-type=module")
        .arg("-e")
        .arg(&dead_probe_script)
        .env("IPAB_KERNEL_ENDPOINT", &dead_endpoint)
        .output()
        .expect("spawn v2 consumer against unavailable endpoint");
    assert!(
        !dead_output.status.success(),
        "v2 consumer must exit non-zero when IPAB_KERNEL_ENDPOINT is unavailable"
    );
    let dead_stderr = String::from_utf8_lossy(&dead_output.stderr);
    assert!(
        dead_stderr.contains("ENDPOINT_ERROR:"),
        "v2 consumer must surface explicit endpoint error on stderr, got: {dead_stderr:?}"
    );

    // Neither workbench A nor workbench B experienced any side effects from the failed consumer.
    let info_a_after_dead: ipab_protocol::v2::RootSnapshot = post_control(
        sock_a,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_a_after_dead.head_cid, info_a_before_dead.head_cid);
    let info_b_post_fail: ipab_protocol::v2::RootSnapshot = post_control(
        sock_b,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_b_post_fail.head_cid, info_b_before_root.head_cid);
    let list_b_post_fail: SessionListResponse =
        post_control(sock_b, "/v2/session/list", &Empty {}).await;
    assert!(list_b_post_fail.processes.is_empty());

    let _: Snapshot = post_control(
        sock_a,
        "/v2/session/kill",
        &SessionIdRequest {
            session_id: started.process.session_id,
        },
    )
    .await;
}

/// P1-XR-02 (Class A):
/// - `.bundle.yaml` 5-field manifest normalization (`title`, `description`, `entry`, `type`, `preview`),
///   optional defaults (`description: ""`, `preview: None`), `version: 0` validated but not part of
///   the 5-field `Manifest`, and rejection of unknown keys, path traversal, and non-zero version
///   (staying `Node::Directory { invalid_manifest: true }` and never executable via `session.start`).
#[tokio::test]
async fn p1_xr_02_bundle_manifest_five_fields_and_rejection() {
    let tmp = WorkspaceTempDir::new("s8-p1-xr-02");
    let fixture = TestTrustFixture::generate(106);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    let dummy_file: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", b"{}")
        .await
        .json();
    let type_file: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        b"version: 0\ncontentType: application/json\n",
    )
    .await
    .json();

    // 1. Full 5 fields + version: 0
    let full_yaml = b"version: 0\ntitle: Full Bundle\ndescription: Complete manifest\nentry: index.mjs\ntype: type.yaml\npreview: preview.png\n";
    let full_m: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        full_yaml,
    )
    .await
    .json();
    let _: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/xr02/full/.bundle.yaml").unwrap(),
                    cid: full_m.cid,
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse("/xr02/full/index.mjs").unwrap(),
                    cid: dummy_file.cid.clone(),
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse("/xr02/full/type.yaml").unwrap(),
                    cid: type_file.cid.clone(),
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse("/xr02/full/preview.png").unwrap(),
                    cid: dummy_file.cid.clone(),
                    expect: Condition::Any,
                },
            ],
        },
    )
    .await;
    let insp_full: Inspection = post_control(
        sock,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/xr02/full").unwrap(),
            },
        },
    )
    .await;
    match insp_full.node {
        Node::Bundle { manifest, .. } => {
            assert_eq!(manifest.title, "Full Bundle");
            assert_eq!(manifest.description, "Complete manifest");
            assert_eq!(manifest.entry.as_str(), "index.mjs");
            assert_eq!(manifest.r#type.as_str(), "type.yaml");
            assert_eq!(
                manifest.preview.as_ref().map(|p| p.as_str()),
                Some("preview.png")
            );
            // Serialized manifest JSON must contain strictly the 5 ABI fields (no `version`).
            let raw = serde_json::to_value(&manifest).unwrap();
            let mut keys: Vec<&str> = raw
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                vec!["description", "entry", "preview", "title", "type"]
            );
        }
        other => panic!("expected Node::Bundle for full manifest, got {other:?}"),
    }

    // 2. Minimal required 3 fields -> description="", preview=None
    let min_yaml = b"title: Minimal\nentry: index.mjs\ntype: type.yaml\n";
    let min_m: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        min_yaml,
    )
    .await
    .json();
    let _: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/xr02/min/.bundle.yaml").unwrap(),
                    cid: min_m.cid,
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse("/xr02/min/index.mjs").unwrap(),
                    cid: dummy_file.cid.clone(),
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse("/xr02/min/type.yaml").unwrap(),
                    cid: type_file.cid.clone(),
                    expect: Condition::Any,
                },
            ],
        },
    )
    .await;
    let insp_min: Inspection = post_control(
        sock,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/xr02/min").unwrap(),
            },
        },
    )
    .await;
    match insp_min.node {
        Node::Bundle { manifest, .. } => {
            assert_eq!(manifest.title, "Minimal");
            assert_eq!(manifest.description, "");
            assert!(manifest.preview.is_none());
        }
        other => panic!("expected Node::Bundle for minimal manifest, got {other:?}"),
    }

    // 3. Invalid manifests: unknown field, path traversal to a REAL existing parent file,
    //    valid relative path with missing target, duplicate YAML keys, and version != 0.
    // Pre-create a real valid `/xr02/escape.mjs` in the parent directory so `../escape.mjs`
    // resolves to an actual file if traversal were not rejected.
    let escape_file: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        b"console.log('escaped');\n",
    )
    .await
    .json();
    let _: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/xr02/escape.mjs").unwrap(),
                cid: escape_file.cid,
                expect: Condition::Any,
            }],
        },
    )
    .await;

    let invalids: [(&str, &[u8], bool); 5] = [
        (
            "unknown-key",
            b"version: 0\ntitle: Bad\nentry: index.mjs\ntype: type.yaml\nextra: nope\n",
            true,
        ),
        (
            "traversal-existing-target",
            b"version: 0\ntitle: Bad\nentry: ../escape.mjs\ntype: type.yaml\n",
            true,
        ),
        (
            "missing-entry-target",
            b"version: 0\ntitle: Bad\nentry: missing.mjs\ntype: type.yaml\n",
            false,
        ),
        (
            "duplicate-key",
            b"version: 0\ntitle: First\ntitle: Second\nentry: index.mjs\ntype: type.yaml\n",
            true,
        ),
        (
            "bad-version",
            b"version: 1\ntitle: Bad\nentry: index.mjs\ntype: type.yaml\n",
            true,
        ),
    ];

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let r1 = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;

    for (idx, (name, yaml, bind_index)) in invalids.iter().enumerate() {
        let m_rec: Receipt = post_raw(sock, "/v2/content/file", "application/octet-stream", yaml)
            .await
            .json();
        let mount = format!("/xr02/invalid-{name}");
        let mut changes = vec![
            Change::Bind {
                path: IpabPath::parse(&format!("{mount}/.bundle.yaml")).unwrap(),
                cid: m_rec.cid,
                expect: Condition::Any,
            },
            Change::Bind {
                path: IpabPath::parse(&format!("{mount}/type.yaml")).unwrap(),
                cid: type_file.cid.clone(),
                expect: Condition::Any,
            },
        ];
        if *bind_index {
            changes.push(Change::Bind {
                path: IpabPath::parse(&format!("{mount}/index.mjs")).unwrap(),
                cid: dummy_file.cid.clone(),
                expect: Condition::Any,
            });
        }
        let _: ContentCommitResponse = post_control(
            sock,
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
                expected_head: None,
                changes,
            },
        )
        .await;
        let insp: Inspection = post_control(
            sock,
            "/v2/content/inspect",
            &ContentInspectRequest {
                target: Target::Root {
                    root_id: "main".into(),
                    path: IpabPath::parse(&mount).unwrap(),
                },
            },
        )
        .await;
        let invalid_cid = match insp.node {
            Node::Directory {
                invalid_manifest, ..
            } => {
                assert!(
                    invalid_manifest,
                    "invalid manifest {name} must set invalidManifest=true"
                );
                insp.cid
            }
            other => panic!("invalid manifest {name} must stay Directory, got {other:?}"),
        };

        // Even if approved, an invalid-manifest directory must NEVER start as an executable session.
        approve_app_global(
            sock,
            &fixture,
            1,
            &invalid_cid,
            &info.device_id,
            (idx + 1) as u64,
        )
        .await;
        let start_resp = post_raw(
            sock,
            "/v2/session/start",
            "application/json",
            to_string_canonical(&SessionStartRequest {
                app_cid: invalid_cid,
                argv: vec![],
            })
            .unwrap()
            .as_bytes(),
        )
        .await;
        assert_eq!(start_resp.status, 422);
        assert_eq!(
            start_resp.failure().error.code,
            ErrorCode::SessionInvalidProgram
        );
    }
}

/// P1-XR-03 (Class A — ABI §5.2 Kernel Malformed Upstream Frame):
/// - When a child process writes a malformed NDJSON frame to stdout, the kernel must fail
///   the waiting `session.request` with `502 session.channelFailed`, terminate the channel
///   (subsequent requests cannot reuse it), and reap the entire process tree (child + grandchild).
#[tokio::test]
async fn p1_xr_03_abi_5_2_malformed_child_frame_fails_inflight_and_reaps_tree() {
    let tmp = WorkspaceTempDir::new("s8-p1-xr-03");
    let fixture = TestTrustFixture::generate(107);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    let bad_frame_script = r#"
import { spawn } from "node:child_process";
import readline from "node:readline";

// Bounded 30s self-destruct (far longer than the 5s reaping assertion window) so an unexpected
// test panic can never leak an immortal orphan process.
const grandchild = spawn(process.execPath, ["-e", "setTimeout(() => process.exit(0), 30000)"], {
  stdio: "ignore",
});

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "request") {
    const req = JSON.parse(Buffer.from(msg.payload.data, "base64url").toString("utf8"));
    if (req.op === "pids") {
      const reply = Buffer.from(JSON.stringify({
        pid: process.pid,
        grandchildPid: grandchild.pid,
      })).toString("base64url");
      process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: { data: reply } }) + "\n");
    } else if (req.op === "corrupt") {
      // Emit a malformed upstream NDJSON frame per ABI §5.2.
      process.stdout.write("{malformed-json-frame\n");
    }
  }
});
"#;
    let app_cid = upload_and_commit_node_bundle(sock, "/apps/bad-frame", bad_frame_script).await;
    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let r1 = fixture.sign_roster(1, 1, &[(&info.device_id, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;
    approve_app_global(sock, &fixture, 1, &app_cid, &info.device_id, 1).await;

    let started: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid,
            argv: vec![],
        },
    )
    .await;
    let sid = started.process.session_id.clone();

    // First verify normal request works and capture child + grandchild OS PIDs.
    let pids_resp = send_session_request(sock, &sid, &serde_json::json!({"op":"pids"})).await;
    let pids_json: serde_json::Value = serde_json::from_slice(pids_resp.data.as_slice()).unwrap();
    let child_pid = pids_json["pid"].as_u64().unwrap() as u32;
    let grandchild_pid = pids_json["grandchildPid"].as_u64().unwrap() as u32;
    // Register RAII panic-safety guard (drops only after all kernel reaping assertions finish).
    let mut cleanup_guard = ProcessCleanupGuard::new();
    cleanup_guard.track(child_pid);
    cleanup_guard.track(grandchild_pid);
    assert!(is_pid_alive(child_pid));
    assert!(is_pid_alive(grandchild_pid));

    // Trigger malformed upstream frame: in-flight request MUST fail with 502 session.channelFailed.
    let corrupt_body = to_string_canonical(&SessionRequestParams {
        session_id: sid.clone(),
        payload: make_payload(&serde_json::json!({"op":"corrupt"})),
        timeout_milliseconds: UInt::new(5000),
    })
    .unwrap();
    let corrupt_resp = post_raw(
        sock,
        "/v2/session/request",
        "application/json",
        corrupt_body.as_bytes(),
    )
    .await;
    assert_eq!(corrupt_resp.status, 502);
    assert_eq!(
        corrupt_resp.failure().error.code,
        ErrorCode::SessionChannelFailed
    );

    // Session must transition to Exited and reap BOTH child and grandchild OS processes.
    let _ = wait_for_session_exited(sock, &sid, Duration::from_secs(5)).await;
    assert!(
        wait_for_pid_exit(child_pid, Duration::from_secs(5)).await,
        "child process must be reaped after malformed NDJSON frame"
    );
    cleanup_guard.disarm(child_pid);
    assert!(
        wait_for_pid_exit(grandchild_pid, Duration::from_secs(5)).await,
        "grandchild process must be reaped after malformed NDJSON frame"
    );
    cleanup_guard.disarm(grandchild_pid);

    // Subsequent request on broken session must be rejected (cannot reuse channel).
    let reuse_body = to_string_canonical(&SessionRequestParams {
        session_id: sid,
        payload: make_payload(&serde_json::json!({"op":"pids"})),
        timeout_milliseconds: UInt::new(2000),
    })
    .unwrap();
    let reuse_resp = post_raw(
        sock,
        "/v2/session/request",
        "application/json",
        reuse_body.as_bytes(),
    )
    .await;
    assert_eq!(reuse_resp.status, 409);
    assert_eq!(
        reuse_resp.failure().error.code,
        ErrorCode::SessionNotRunning
    );
}

/// P1-WAT-01 & P1-WAT-02 (Class A — Kernel SSE Non-Coalescing Under Content Burst):
/// - Interleaved `trust.changed` and `session.stateChanged` events must never be coalesced,
///   delayed, or dropped when rapid `content.headChanged` bursts are emitted on the same stream.
#[tokio::test]
async fn p1_wat_01_02_session_and_trust_events_not_coalesced_or_starved_by_content_burst() {
    let tmp = WorkspaceTempDir::new("s8-p1-wat-01-02");
    let fixture = TestTrustFixture::generate(108);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon = DaemonProcess::spawn(
        SpawnOptions::new(tmp.path().join("wb"))
            .with_trust_root(&root_jwk)
            .with_node_path(find_node_binary()),
    )
    .await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let boot = info.cursor.boot().to_string();
    let dev_a = info.device_id.clone();

    let app_script = r#"
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.kind === "stop") {
    process.exit(0);
  }
});
"#;
    let app_cid = upload_and_commit_node_bundle(sock, "/apps/wat", app_script).await;
    let r1 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let _: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r1 },
    )
    .await;

    let mut sse = SseClient::connect(sock, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("SSE 200");
    let init_cp = sse.next_event(Duration::from_secs(3)).await.unwrap();
    assert_eq!(init_cp.event, "events.checkpoint");
    let init_cur = parse_sse_cursor(&init_cp);
    assert_eq!(init_cur.boot(), boot.as_str());

    // Spawn concurrent SSE consumer task to record frames live DURING writes,
    // closing the observation window only after both the business fence AND a covering events.checkpoint.
    let (fence_tx, mut fence_rx) = tokio::sync::oneshot::channel::<Cursor>();
    let consumer_boot = boot.clone();
    let consumer = tokio::spawn(async move {
        let mut collected: Vec<(Instant, SseEvent, Cursor)> = Vec::new();
        let mut prev_business_seq = init_cur.sequence().get();
        let mut target_fence: Option<Cursor> = None;
        let mut saw_fence = false;

        loop {
            if target_fence.is_none() {
                if let Ok(fc) = fence_rx.try_recv() {
                    target_fence = Some(fc);
                }
            }
            let ev = sse
                .next_event(Duration::from_secs(20))
                .await
                .expect("SSE event before checkpoint-closed fence");
            let arrival = Instant::now();
            let cur = parse_sse_cursor(&ev);
            assert_eq!(
                cur.boot(),
                consumer_boot.as_str(),
                "SSE cursor boot must remain constant"
            );

            if target_fence.is_none() {
                if let Ok(fc) = fence_rx.try_recv() {
                    if collected
                        .iter()
                        .any(|(_, e, c)| e.event == "content.headChanged" && *c == fc)
                    {
                        saw_fence = true;
                    }
                    target_fence = Some(fc);
                }
            }

            if ev.event == "events.checkpoint" {
                assert!(
                    cur.sequence().get() >= prev_business_seq,
                    "events.checkpoint cursor must not regress ({} < {})",
                    cur.sequence().get(),
                    prev_business_seq
                );
                collected.push((arrival, ev, cur.clone()));
                if saw_fence {
                    if let Some(ref fc) = target_fence {
                        if cur.sequence().get() >= fc.sequence().get() {
                            break;
                        }
                    }
                }
                continue;
            }

            // Business events must have STRICTLY increasing sequence numbers.
            assert!(
                cur.sequence().get() > prev_business_seq,
                "business event `{}` sequence must strictly increase: {} <= {}",
                ev.event,
                cur.sequence().get(),
                prev_business_seq
            );
            prev_business_seq = cur.sequence().get();
            if ev.event == "content.headChanged" {
                if let Some(ref fc) = target_fence {
                    if cur == *fc {
                        saw_fence = true;
                    }
                }
            }
            collected.push((arrival, ev, cur));
        }
        collected
    });

    // Producer writes concurrently while SSE consumer drains live frames.
    for i in 0..4 {
        let _ = commit_file(sock, &format!("/burst/a-{i}.txt"), b"a").await;
    }
    approve_app_global(sock, &fixture, 1, &app_cid, &dev_a, 1).await;
    let started: Snapshot = post_control(
        sock,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_cid.clone(),
            argv: vec![],
        },
    )
    .await;
    let target_sid = started.process.session_id.clone();

    for i in 0..4 {
        let _ = commit_file(sock, &format!("/burst/b-{i}.txt"), b"b").await;
    }
    let rev = fixture.sign_revoke(&fixture.hot_a, 1, &app_cid, None, 1);
    let _: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: rev },
    )
    .await;
    let _: Snapshot = post_control(
        sock,
        "/v2/session/stop",
        &SessionIdRequest {
            session_id: target_sid.clone(),
        },
    )
    .await;
    let _ = wait_for_session_exited(sock, &target_sid, Duration::from_secs(3)).await;

    // Burst 3: keep writing content commits AFTER trust/session events so we can independently
    // verify that BOTH trust.changed and session.stateChanged arrived BEFORE content writes ended.
    for i in 0..4 {
        let _ = commit_file(sock, &format!("/burst/c-{i}.txt"), b"c").await;
    }

    // Final business fence -> notify concurrent consumer so it closes on covering events.checkpoint.
    let write_done_at = Instant::now();
    let fence = commit_file(sock, "/burst/fence.txt", b"done").await;
    let _ = fence_tx.send(fence.cursor.clone());

    let collected = consumer.await.expect("concurrent SSE consumer succeeded");

    let mut trust_revs = Vec::new();
    let mut session_states = Vec::new();
    let mut content_count = 0usize;
    let mut trust_arrived_during_writes = 0usize;
    let mut session_arrived_during_writes = 0usize;
    let mut saw_covering_checkpoint = false;

    for (arrival, ev, cur) in &collected {
        match ev.event.as_str() {
            "trust.changed" => {
                let t: TrustChangedEvent = from_slice_strict(ev.data.as_bytes()).unwrap();
                trust_revs.push(t.revision.get());
                if *arrival <= write_done_at {
                    trust_arrived_during_writes += 1;
                }
            }
            "session.stateChanged" => {
                let v: serde_json::Value = serde_json::from_str(&ev.data).unwrap();
                if v["sessionId"].as_str() == Some(target_sid.as_str()) {
                    session_states.push(v["state"]["kind"].as_str().unwrap().to_string());
                    if *arrival <= write_done_at {
                        session_arrived_during_writes += 1;
                    }
                }
            }
            "content.headChanged" => {
                content_count += 1;
            }
            "events.checkpoint" if cur.sequence().get() >= fence.cursor.sequence().get() => {
                saw_covering_checkpoint = true;
            }
            _ => {}
        }
    }

    assert_eq!(
        trust_arrived_during_writes, 2,
        "both trust.changed events must arrive live BEFORE content burst writes finish"
    );
    assert_eq!(
        session_arrived_during_writes, 3,
        "all 3 session.stateChanged events (running/stopping/exited) must arrive live BEFORE content burst writes finish"
    );
    assert!(
        saw_covering_checkpoint,
        "observation window must be closed by an events.checkpoint covering the fence cursor"
    );
    assert_eq!(
        trust_revs,
        vec![2, 3],
        "both interleaved trust.changed events must arrive intact without coalescing"
    );
    assert_eq!(
        session_states,
        vec![
            "running".to_string(),
            "stopping".to_string(),
            "exited".to_string()
        ],
        "session lifecycle for target sessionId must be strictly [running, stopping, exited] with no missing/duplicate/reordered states"
    );
    assert_eq!(
        content_count, 13,
        "all 13 content commits (4+4+4+1 fence) must be observed on healthy stream"
    );
}

trait TapMkdir {
    fn tap_mkdir(self) -> Self;
}

impl TapMkdir for std::path::PathBuf {
    fn tap_mkdir(self) -> Self {
        std::fs::create_dir_all(&self).expect("create dir");
        self
    }
}
